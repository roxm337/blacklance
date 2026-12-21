"""LFI-to-RCE lab gate: real PHP include twin proves log poisoning.

Spawns PHP's built-in server with the LFI router in both modes, runs the real
LFIRCEScan module, and asserts:

- vulnerable twin: traversal reads /etc/passwd, the User-Agent PHP payload is
  written to the configured access log, inclusion executes it, and the module
  files a verified CRITICAL finding with the computed product;
- fixed twin: no finding.

Skip, don't fail, when PHP is unavailable:
    .venv/bin/python -m pytest benchmarks/lfi_rce_lab.py -v
"""

import asyncio
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

pytestmark = pytest.mark.lab

VULN_URL = os.environ.get("OSINT_LAB_URL_VULN", "http://127.0.0.1:8551")
FIXED_URL = os.environ.get("OSINT_LAB_URL_FIXED", "http://127.0.0.1:8552")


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


def _default_log(url: str) -> Path:
    port = url.rsplit(":", 1)[-1]
    return Path(tempfile.gettempdir()) / f"bhs-lfi-lab-{port}.log"


class Twin:
    def __init__(self, mode: str, url: str, log_path: Path | None = None):
        self.mode = mode
        self.url = url
        self.log_path = Path(log_path) if log_path else _default_log(url)
        self.proc = None

    def start(self):
        env = dict(os.environ, TWIN_MODE=self.mode,
                   TWIN_LOG=str(self.log_path))
        self.log_path.write_text("", encoding="utf-8")
        self.proc = subprocess.Popen(
            [shutil.which("php") or "php", "-S",
             f"127.0.0.1:{self.url.rsplit(':', 1)[1]}",
             "benchmarks/labs/lfi_twin.php"],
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
def twins(tmp_path):
    if not shutil.which("php"):
        pytest.skip("php not installed")
    vuln = Twin("vuln", VULN_URL, tmp_path / "vuln_access.log")
    fixed = Twin("fixed", FIXED_URL, tmp_path / "fixed_access.log")
    if not vuln.start():
        vuln.stop()
        pytest.skip(f"vulnerable twin unreachable at {VULN_URL}")
    if not fixed.start():
        vuln.stop()
        pytest.skip(f"fixed twin unreachable at {FIXED_URL}")
    yield vuln, fixed
    fixed.stop()
    vuln.stop()


def _module_config(base_url: str, log_path: Path) -> dict:
    return {
        "target": {"domain": "127.0.0.1", "base_url": base_url},
        "auth": {},
        "modules": {"lfi_rce_scan": {
            "enabled": True,
            "max_points": 5,
            "log_paths": [str(log_path)],
        }},
        "paths": {},
        "waf": {"block_codes": [429, 503]},
    }


async def _run_against(base_url: str, tmp_path: Path,
                       log_path: Path | None = None):
    from modules.lfi_rce_scan import LFIRCEScan
    from state.manager import StateManager
    from tools import wrappers
    wrappers.configure_http_limiter(max_concurrent=20, max_per_minute=100000)
    log_path = Path(log_path) if log_path else _default_log(base_url)
    state = StateManager(str(tmp_path / "run" / "twin"))
    url = f"{base_url}/view?file=about"
    state.add_asset("parameter", f"parameter:{url}:file", "file",
                    confidence="FIRM", sources=["lfi-rce lab"],
                    attrs={"url": url, "method": "GET"})
    module = LFIRCEScan(state, _module_config(base_url, log_path))
    try:
        result = await module.run()
    finally:
        await wrappers.close_engine()
    return result, state


def test_lfi_log_poisoning_proven_on_vuln_and_absent_on_fixed(
        tmp_path, twins):
    vuln, fixed = twins
    vuln_result, vuln_state = asyncio.run(
        _run_against(VULN_URL, tmp_path / "vuln", vuln.log_path))
    fixed_result, fixed_state = asyncio.run(
        _run_against(FIXED_URL, tmp_path / "fixed", fixed.log_path))

    assert vuln_result == "done"
    proofs = [f for f in vuln_state.findings["findings"]
              if f.get("category") == "Remote Code Execution"]
    assert len(proofs) == 1, "vulnerable PHP twin should prove log-poisoning RCE"
    finding = proofs[0]
    assert finding["verified"] is True
    assert finding["confidence"] == "CONFIRMED"
    assert finding["severity"] == "CRITICAL"
    assert finding["verification"]["method"] == "lfi_log_poisoning_computed"
    assert finding["verification"]["log"] == str(vuln.log_path)
    assert isinstance(finding["verification"]["computed"], int)
    assert "<?php" in vuln.log_path.read_text(encoding="utf-8")

    assert fixed_result == "done"
    assert fixed_state.findings["findings"] == [], (
        "fixed PHP twin must not confirm inclusion or execution")
