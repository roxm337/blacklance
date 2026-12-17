"""Regression tests for detection bugs that quietly shrank coverage.

Each test pins a failure where the code produced a clean result without
actually exercising the surface it claimed to test.
"""

import asyncio
import tempfile
from pathlib import Path

from state.manager import StateManager


def _state() -> StateManager:
    return StateManager(str(Path(tempfile.mkdtemp()) / "run" / "example.com"))


# ── XSS payload ladder ──────────────────────────────────────────

def test_xss_payload_ladder_binds_each_template():
    """Every payload shape must be reachable, not just the last one.

    The old comprehension closed over the loop variable, so all four
    callables ran the final template — three shapes were never sent.
    """
    from actions.web.xss import _payload_ladder, _payload_templates

    marker = "MARKER"
    expected = [make(marker) for make in _payload_templates()]
    actual = [make(marker) for make in _payload_ladder()]

    assert actual == expected
    assert len(set(actual)) == len(expected) == 4


# ── Blind SQLi method threading ─────────────────────────────────

def test_blind_sqli_honours_request_method():
    """A POST/PUT parameter tested with GET is a clean result for a
    surface that was never reached."""
    from core.verification_oracle import VerificationOracle

    oracle = VerificationOracle()
    calls = []

    async def fake_measure(url, method="GET", **kwargs):
        calls.append((url, method))
        return {"mean": 1.0, "stdev": 0.0, "min": 1.0, "max": 1.0,
                "samples": [1.0]}

    oracle.timing.measure = fake_measure  # type: ignore[assignment]

    asyncio.run(oracle.verify_blind_sqli(
        "https://example.test/item?id=1", "id",
        "' OR SLEEP(3)--", "' AND SLEEP(0)--", method="POST"))

    assert len(calls) == 2
    assert all(method == "POST" for _, method in calls), \
        "blind oracle dropped the caller's method"


# ── OpenAPI path parameters ─────────────────────────────────────

def test_swagger_named_path_param_becomes_probe_point():
    """`/api/users/{userId}` with a declared path param must emit a point;
    only the literal `{id}` shape used to be handled."""
    from core.probe_targets import iter_probe_points

    state = _state()
    state.add_asset(
        "api_endpoint",
        "api_endpoint:https://example.test/api/users/{userId}",
        "https://example.test/api/users/{userId}",
        confidence="FIRM", sources=["test"],
        attrs={"methods": ["GET"], "params": ["path:userId"]},
    )

    points = iter_probe_points(
        state, "https://example.test", "example.test")
    keys = {(p["url"], p["param"], p["method"]) for p in points}

    assert ("https://example.test/api/users/{userId}",
            "userId", "GET") in keys


# ── Sitemap liveness concurrency ────────────────────────────────

def test_sitemap_liveness_bounds_concurrency(monkeypatch):
    """The semaphore must actually gate the gather, or a large sitemap
    hits the target with every path in one burst."""
    import modules.sitemap as sitemap_module
    from modules.sitemap import SitemapExploit
    from core.site_profile import clear_profiles

    clear_profiles()

    async def fake_get_profile(origin, fetch):
        return None

    monkeypatch.setattr("core.site_profile.get_profile", fake_get_profile)

    active = 0
    peak = 0

    async def fake_curl(url, **kwargs):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.01)
        active -= 1
        return {"status": 200, "body": "distinct:" + url}

    monkeypatch.setattr(sitemap_module, "curl", fake_curl)

    state = _state()
    module = SitemapExploit(
        state, {"target": {"domain": "example.com"}})
    urls = [f"https://example.com/p{i}" for i in range(30)]

    result = asyncio.run(module._live_filter("https://example.com", urls))

    assert len(result) == 30
    assert peak <= 6, f"{peak} requests fired at once; semaphore not enforced"
