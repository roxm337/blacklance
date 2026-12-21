"""Command-injection lab gate: shell twin proves, argv twin stays clean.

Spawns the aiohttp command-injection twin in both modes, runs the real
CommandInjectionScan module against query, JSON-body and authenticated
surfaces, and asserts:

- vulnerable twin: verified CRITICAL findings on all three surfaces;
- fixed twin: no finding (literal echo, no computed product).

Skip, don't fail, when the lab is unavailable:
    .venv/bin/python -m pytest benchmarks/command_injection_lab.py -v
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

VULN_URL = os.environ.get("OSINT_LAB_URL_VULN", "http://127.0.0.1:8521")
FIXED_URL = os.environ.get("OSINT_LAB_URL_FIXED", "http://127.0.0.1:8522")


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
            [sys.executable, "-m", "benchmarks.labs.command_injection_twin",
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
        "modules": {"command_injection_scan": {
            "time_based": False,
            "max_points": 10,
        }},
        "paths": {},
        "waf": {"block_codes": [429, 503]},
    }


async def _run_against(base_url: str, tmp_path: Path):
    from modules.command_injection_scan import CommandInjectionScan
    from state.manager import StateManager
    from tools import wrappers
    wrappers.configure_http_limiter(max_concurrent=20, max_per_minute=100000)
    state = StateManager(str(tmp_path / "run" / "twin"))
    ping = f"{base_url}/ping?host=127.0.0.1"
    state.add_asset("parameter", f"parameter:{ping}:host", "host",
                    confidence="FIRM", sources=["command-injection lab"],
                    attrs={"url": ping, "method": "GET"})
    run = f"{base_url}/api/run"
    state.add_asset("api_endpoint", f"api_endpoint:{run}", run,
                    confidence="FIRM", sources=["command-injection lab"],
                    attrs={"methods": ["POST"], "params": ["body:command"]})
    diag = f"{base_url}/admin/diag?cmd=status"
    state.add_asset("parameter", f"parameter:{diag}:cmd", "cmd",
                    confidence="FIRM", sources=["command-injection lab"],
                    attrs={"url": diag, "method": "GET"})
    module = CommandInjectionScan(state, _module_config(base_url))
    try:
        result = await module.run()
    finally:
        await wrappers.close_engine()
    return result, state


def test_command_injection_proven_on_vuln_and_absent_on_fixed(
        tmp_path, twins):
    vuln_result, vuln_state = asyncio.run(
        _run_against(VULN_URL, tmp_path / "vuln"))
    fixed_result, fixed_state = asyncio.run(
        _run_against(FIXED_URL, tmp_path / "fixed"))

    assert vuln_result == "done"
    proofs = [f for f in vuln_state.findings["findings"]
              if f.get("category") == "OS Command Injection"]
    assert len(proofs) >= 3, (
        "vulnerable twin should prove GET, JSON-body and authenticated GET")
    assert all(f["verified"] is True for f in proofs)
    assert all(f["confidence"] == "CONFIRMED" for f in proofs)
    assert all(f["severity"] == "CRITICAL" for f in proofs)
    params = {f["verification"]["param"] for f in proofs}
    assert {"host", "command", "cmd"} <= params
    assert any(f["verification"]["location"] == "body" for f in proofs)
    assert any(f["verification"]["identity"] == "admin" for f in proofs)

    assert fixed_result == "done"
    assert fixed_state.findings["findings"] == [], (
        "argv-only fixed twin must produce no command-injection finding")
