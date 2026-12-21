"""SSRF redirect-loop lab gate: canary disclosure on vuln, absent on fixed.

Spawns the loop server in-process and the aiohttp target twin in both modes,
runs the real SSRFScan module without OOB, and asserts:

- vulnerable twin: verified HIGH/CONFIRMED response-disclosure finding;
- fixed twin: no finding (the target never fetches the loop URL).

Skip, don't fail, when the lab is unavailable:
    .venv/bin/python -m pytest benchmarks/ssrf_redirect_lab.py -v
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

VULN_URL = os.environ.get("OSINT_LAB_URL_VULN", "http://127.0.0.1:8581")
FIXED_URL = os.environ.get("OSINT_LAB_URL_FIXED", "http://127.0.0.1:8582")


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
            [sys.executable, "-m", "benchmarks.labs.ssrf_redirect_twin",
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
    import aiohttp  # noqa: F401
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


def _module_config(base_url: str, loop_base: str) -> dict:
    return {
        "target": {"domain": "127.0.0.1", "base_url": base_url},
        "auth": {},
        "modules": {"ssrf_scan": {
            "enabled": True,
            "redirect_loop": True,
            "redirect_loop_base": loop_base,
            "redirect_loop_max_points": 2,
        }},
        "paths": {},
        "waf": {"block_codes": [429, 503]},
    }


async def _run_against(base_url: str, tmp_path: Path,
                       loop_base: str | None = None):
    from core.redirect_loop import RedirectLoopServer
    from modules.ssrf_scan import SSRFScan
    from state.manager import StateManager
    from tools import wrappers
    wrappers.configure_http_limiter(max_concurrent=20, max_per_minute=100000)
    state = StateManager(str(tmp_path / "run" / "twin"))
    url = f"{base_url}/fetch?url=x"
    state.add_asset("parameter", f"param:{url}:url", "url",
                    confidence="FIRM", sources=["ssrf-redirect lab"],
                    attrs={"url": url, "parameter": "url"})
    local_loop = None
    if not loop_base:
        local_loop = RedirectLoopServer("127.0.0.1", 0).start()
        loop_base = local_loop.base_url
    module = SSRFScan(state, _module_config(base_url, loop_base))
    try:
        result = await module.run()
    finally:
        await wrappers.close_engine()
        if local_loop is not None:
            local_loop.stop()
    return result, state


def test_redirect_loop_disclosure_proven_on_vuln_and_absent_on_fixed(
        tmp_path, twins):
    from core.redirect_loop import RedirectLoopServer
    loop = RedirectLoopServer("127.0.0.1", 0).start()
    try:
        vuln_result, vuln_state = asyncio.run(
            _run_against(VULN_URL, tmp_path / "vuln", loop.base_url))
        fixed_result, fixed_state = asyncio.run(
            _run_against(FIXED_URL, tmp_path / "fixed", loop.base_url))
    finally:
        loop.stop()

    assert vuln_result == "done"
    proofs = [f for f in vuln_state.findings["findings"]
              if f.get("category") == "SSRF"]
    assert len(proofs) == 1
    finding = proofs[0]
    assert finding["verified"] is True
    assert finding["confidence"] == "CONFIRMED"
    assert finding["severity"] == "HIGH"
    assert finding["verification"]["method"] == "ssrf_redirect_loop_disclosure"
    assert loop.hits

    assert fixed_result == "done"
    assert fixed_state.findings["findings"] == [], (
        "fixed twin must not fetch the redirect loop")
