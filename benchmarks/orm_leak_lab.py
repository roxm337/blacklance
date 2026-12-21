"""ORM filter-leak lab gate: sensitive-field predicate differential.

Spawns the aiohttp ORM twin in both modes, runs the real ORMLeakScan module,
and asserts:

- vulnerable twin: verified HIGH finding for a sensitive-field predicate
  differential, with true rows > 0 and false rows 0;
- fixed twin: no finding (sensitive filters ignored).

Skip, don't fail, when the lab is unavailable:
    .venv/bin/python -m pytest benchmarks/orm_leak_lab.py -v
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

VULN_URL = os.environ.get("OSINT_LAB_URL_VULN", "http://127.0.0.1:8561")
FIXED_URL = os.environ.get("OSINT_LAB_URL_FIXED", "http://127.0.0.1:8562")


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
            [sys.executable, "-m", "benchmarks.labs.orm_leak_twin",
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


def _module_config(base_url: str) -> dict:
    return {
        "target": {"domain": "127.0.0.1", "base_url": base_url},
        "auth": {},
        "modules": {"orm_leak_scan": {
            "enabled": True,
            "max_surfaces": 5,
            "max_probes": 40,
        }},
        "paths": {},
        "waf": {"block_codes": [429, 503]},
    }


async def _run_against(base_url: str, tmp_path: Path):
    from modules.orm_leak_scan import ORMLeakScan
    from state.manager import StateManager
    from tools import wrappers
    wrappers.configure_http_limiter(max_concurrent=20, max_per_minute=100000)
    state = StateManager(str(tmp_path / "run" / "twin"))
    url = f"{base_url}/api/users"
    state.add_asset("api_endpoint", f"api_endpoint:{url}", url,
                    confidence="FIRM", sources=["orm-leak lab"],
                    attrs={"methods": ["GET"]})
    module = ORMLeakScan(state, _module_config(base_url))
    try:
        result = await module.run()
    finally:
        await wrappers.close_engine()
    return result, state


def test_orm_filter_leak_proven_on_vuln_and_absent_on_fixed(tmp_path, twins):
    vuln_result, vuln_state = asyncio.run(
        _run_against(VULN_URL, tmp_path / "vuln"))
    fixed_result, fixed_state = asyncio.run(
        _run_against(FIXED_URL, tmp_path / "fixed"))

    assert vuln_result == "done"
    proofs = [f for f in vuln_state.findings["findings"]
              if f.get("category") == "ORM Filter Leak"]
    assert len(proofs) == 1
    finding = proofs[0]
    assert finding["verified"] is True
    assert finding["confidence"] == "CONFIRMED"
    assert finding["severity"] == "HIGH"
    assert finding["verification"]["method"] == "orm_filter_predicate_differential"
    assert finding["verification"]["true_rows"] > 0
    assert finding["verification"]["false_rows"] == 0

    assert fixed_result == "done"
    assert fixed_state.findings["findings"] == [], (
        "fixed twin must ignore sensitive-field filters")
