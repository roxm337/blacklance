"""Deserialization lab gate: unsafe pickle/PHP sinks prove, fixed twin clean.

Spawns the aiohttp deserialization twin in both modes, runs the real
DeserializationScan module against discovered serialized URL values and a
suspicious JSON-body parameter, and asserts:

- vulnerable twin: PHP sink detection, pickle timing RCE on a discovered
  value, and pickle RCE on the fingerprinted JSON body;
- fixed twin: no findings (no parser errors, no sleep).

Skip, don't fail, when the lab is unavailable:
    .venv/bin/python -m pytest benchmarks/deserialization_lab.py -v
"""

import asyncio
import base64
import os
import pickle
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

pytestmark = pytest.mark.lab

VULN_URL = os.environ.get("OSINT_LAB_URL_VULN", "http://127.0.0.1:8531")
FIXED_URL = os.environ.get("OSINT_LAB_URL_FIXED", "http://127.0.0.1:8532")

PHP = 'a:1:{s:5:"probe";s:3:"bhs";}'
PICKLE = base64.b64encode(
    pickle.dumps({"probe": "bhs"}, protocol=4)).decode()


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
            [sys.executable, "-m", "benchmarks.labs.deserialization_twin",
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
        "auth": {},
        "modules": {"deserialization_scan": {
            "enabled": True,
            "pickle_rce": True,
            "sleep_seconds": 0.05,
            "fingerprint_params": True,
            "max_fingerprint_points": 5,
            "max_points": 5,
        }},
        "paths": {},
        "waf": {"block_codes": [429, 503]},
    }


async def _run_against(base_url: str, tmp_path: Path):
    from modules.deserialization_scan import DeserializationScan
    from state.manager import StateManager
    from tools import wrappers
    wrappers.configure_http_limiter(max_concurrent=20, max_per_minute=100000)
    state = StateManager(str(tmp_path / "run" / "twin"))
    pickle_url = f"{base_url}/load?data={PICKLE}"
    php_url = f"{base_url}/load?data={PHP}"
    for url in (pickle_url, php_url):
        state.add_asset("url", f"url:{url}", url,
                        confidence="FIRM", sources=["deserialization lab"],
                        attrs={})
    body_url = f"{base_url}/api/load"
    state.add_asset("api_endpoint", f"api_endpoint:{body_url}", body_url,
                    confidence="FIRM", sources=["deserialization lab"],
                    attrs={"methods": ["POST"], "params": ["body:data"]})
    module = DeserializationScan(state, _module_config(base_url))
    try:
        result = await module.run()
    finally:
        await wrappers.close_engine()
    return result, state


def test_deserialization_sinks_proven_on_vuln_and_absent_on_fixed(
        tmp_path, twins):
    vuln_result, vuln_state = asyncio.run(
        _run_against(VULN_URL, tmp_path / "vuln"))
    fixed_result, fixed_state = asyncio.run(
        _run_against(FIXED_URL, tmp_path / "fixed"))

    assert vuln_result == "done"
    proofs = [f for f in vuln_state.findings["findings"]
              if f.get("category") == "Insecure Deserialization"]
    assert len(proofs) >= 3, (
        "vulnerable twin should prove PHP sink, pickle URL RCE and JSON RCE")
    assert all(f["verified"] is True for f in proofs)
    assert all(f["confidence"] == "CONFIRMED" for f in proofs)
    critical = [f for f in proofs if f["severity"] == "CRITICAL"]
    high = [f for f in proofs if f["severity"] == "HIGH"]
    assert len(critical) >= 2
    assert high
    assert any("Python Pickle Code Execution" in f["title"]
               for f in critical)
    assert any(f["verification"]["location"] == "body" for f in critical)
    assert any(f["verification"]["format"] == "php" for f in high)

    assert fixed_result == "done"
    assert fixed_state.findings["findings"] == [], (
        "fixed twin must not produce deserialization findings")
