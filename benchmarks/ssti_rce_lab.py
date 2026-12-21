"""SSTI-to-RCE lab gate: Jinja2 template twin proves, variable twin stays clean.

Spawns the aiohttp Jinja2 twin in both modes, runs the real SSTIRCEScan
module against query, JSON-body and authenticated GET surfaces, and asserts:

- vulnerable twin: verified CRITICAL findings on all three surfaces;
- fixed twin: no finding (input rendered as data, never template source).

Skip, don't fail, when the lab is unavailable:
    .venv/bin/python -m pytest benchmarks/ssti_rce_lab.py -v
"""

import asyncio
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

pytestmark = pytest.mark.lab

VULN_URL = os.environ.get("OSINT_LAB_URL_VULN", "http://127.0.0.1:8541")
FIXED_URL = os.environ.get("OSINT_LAB_URL_FIXED", "http://127.0.0.1:8542")


def _reachable(url: str) -> bool:
    try:
        with urllib.request.urlopen(url + "/health", timeout=3) as response:
            return response.status == 200
    except Exception:
        return False


def _wait_port(url: str, timeout: float = 20.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _reachable(url):
            return True
        time.sleep(0.25)
    return False


class Twin:
    def __init__(self, mode: str, url: str):
        self.mode = mode
        self.url = url
        self.proc = None

    def start(self):
        env = dict(os.environ, TWIN_MODE=self.mode)
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "benchmarks.labs.ssti_rce_twin",
             "--host", "127.0.0.1",
             "--port", str(self.url.rsplit(":", 1)[1])],
            env=env, cwd=Path(__file__).resolve().parent.parent,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return _wait_port(self.url)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()


@pytest.fixture()
def twins():
    try:
        import jinja2  # noqa: F401  (twin runtime dependency)
    except Exception:
        pytest.skip("jinja2 not installed")
    import aiohttp  # noqa: F401  (twin runtime dependency)
    vuln = Twin("vuln", VULN_URL)
    fixed = Twin("fixed", FIXED_URL)
    if not vuln.start():
        pytest.skip(f"vulnerable twin unreachable at {VULN_URL}")
    if not fixed.start():
        vuln.stop()
        pytest.skip(f"fixed twin unreachable at {FIXED_URL}")
    yield vuln, fixed
    fixed.stop()
    vuln.stop()


def _module_config(base_url: str) -> dict:
    return {
        "target": {"domain": "127.0.0.1", "base_url": base_url},
        "auth": {"identities": [{
            "name": "admin",
            "bearer_token": "lab-token",
            "verify_url": base_url + "/me",
            "success_marker": "admin",
        }]},
        "modules": {"ssti_rce_scan": {
            "enabled": True,
            "max_points": 10,
        }},
        "paths": {},
        "waf": {"block_codes": [429, 503]},
    }


async def _run_against(base_url: str, tmp_path: Path):
    from modules.ssti_rce_scan import SSTIRCEScan
    from state.manager import StateManager
    from tools import wrappers
    wrappers.configure_http_limiter(max_concurrent=20, max_per_minute=100000)
    state = StateManager(str(tmp_path / "run" / "twin"))
    greet = f"{base_url}/greet?name=hello"
    state.add_asset("parameter", f"parameter:{greet}:name", "name",
                    confidence="FIRM", sources=["ssti-rce lab"],
                    attrs={"url": greet, "method": "GET"})
    api = f"{base_url}/api/greet"
    state.add_asset("api_endpoint", f"api_endpoint:{api}", api,
                    confidence="FIRM", sources=["ssti-rce lab"],
                    attrs={"methods": ["POST"], "params": ["body:name"]})
    admin = f"{base_url}/admin/greet?name=hello"
    state.add_asset("parameter", f"parameter:{admin}:name", "name",
                    confidence="FIRM", sources=["ssti-rce lab"],
                    attrs={"url": admin, "method": "GET"})
    module = SSTIRCEScan(state, _module_config(base_url))
    try:
        result = await module.run()
    finally:
        await wrappers.close_engine()
    return result, state


def test_ssti_rce_proven_on_vuln_and_absent_on_fixed(tmp_path, twins):
    vuln_result, vuln_state = asyncio.run(
        _run_against(VULN_URL, tmp_path / "vuln"))
    fixed_result, fixed_state = asyncio.run(
        _run_against(FIXED_URL, tmp_path / "fixed"))

    assert vuln_result == "done"
    proofs = [f for f in vuln_state.findings["findings"]
              if f.get("category") == "Remote Code Execution"]
    assert len(proofs) >= 3, (
        "vulnerable twin should prove GET, JSON-body and authenticated GET")
    assert all(f["verified"] is True for f in proofs)
    assert all(f["confidence"] == "CONFIRMED" for f in proofs)
    assert all(f["severity"] == "CRITICAL" for f in proofs)
    assert all(f["cwe"] == ["CWE-94"] for f in proofs)
    assert any(f["verification"]["location"] == "body" for f in proofs)
    assert any(f["verification"]["identity"] == "admin" for f in proofs)
    assert all(f["verification"]["engine"].startswith("jinja2")
               for f in proofs)

    assert fixed_result == "done"
    assert fixed_state.findings["findings"] == [], (
        "fixed twin must not evaluate template source from input")
