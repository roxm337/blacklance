"""Stored-XSS lab gate: raw HTML reflection vs escaped twin.

Spawns the stored-XSS twin in both modes, runs the real StoredXSS module
(real HTTP), and asserts:

- vulnerable twin: a verified HTML-context stored XSS finding;
- fixed twin: escaped storage produces no finding.

Skip, don't fail, when the lab is unavailable:
    .venv/bin/python -m pytest benchmarks/stored_xss_lab.py -v
"""

import asyncio
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

pytestmark = pytest.mark.lab

VULN_URL = os.environ.get("OSINT_LAB_URL_VULN", "http://localhost:8511")
FIXED_URL = os.environ.get("OSINT_LAB_URL_FIXED", "http://localhost:8512")


def _reachable(url: str) -> bool:
    try:
        with urllib.request.urlopen(url + "/", timeout=5) as r:
            return r.status == 200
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
            [sys.executable, "-m", "uvicorn",
             "benchmarks.labs.stored_xss_twin:app",
             "--host", "127.0.0.1",
             "--port", str(self.url.rsplit(":", 1)[1]),
             "--log-level", "warning"],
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
    uvicorn = shutil.which("uvicorn") or (
        Path(sys.executable).parent / "uvicorn")
    if not Path(uvicorn).exists():
        pytest.skip("uvicorn not installed")
    try:
        import fastapi  # noqa: F401
    except Exception:
        pytest.skip("fastapi not installed")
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
        "auth": {},
        "modules": {},
        "paths": {},
        "waf": {"block_codes": [429, 503]},
    }


async def _run_against(base_url: str, tmp_path: Path):
    from modules.stored_xss import StoredXSS
    from state.manager import StateManager
    from tools import wrappers
    wrappers.configure_http_limiter(max_concurrent=20, max_per_minute=100000)
    state = StateManager(str(tmp_path / "run" / "twin"))
    endpoint = f"{base_url}/api/Feedbacks"
    state.add_asset("api_endpoint", f"api_endpoint:{endpoint}", endpoint,
                    confidence="FIRM", sources=["stored-xss lab"], attrs={})
    module = StoredXSS(state, _module_config(base_url))
    try:
        result = await module.run()
    finally:
        await wrappers.close_engine()
    return result, state


def test_stored_xss_proven_vuln_absent_fixed(tmp_path, twins):
    vuln_result, vuln_state = asyncio.run(
        _run_against(VULN_URL, tmp_path / "vuln"))
    fixed_result, fixed_state = asyncio.run(
        _run_against(FIXED_URL, tmp_path / "fixed"))

    assert vuln_result == "done"
    proofs = [f for f in vuln_state.findings["findings"]
              if f.get("title") == "Stored / persistent XSS"]
    assert proofs, "vulnerable twin produced no stored XSS finding"
    assert proofs[0]["verified"] is True
    assert proofs[0]["confidence"] == "CONFIRMED"

    assert fixed_result == "done"
    assert fixed_state.findings["findings"] == [], (
        "escaped fixed twin must produce no stored XSS finding")
