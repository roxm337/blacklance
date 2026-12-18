"""R9 causal-chain lab gate: real JWT actions over a real HTTP twin.

Chain: `/api/leak` --[auth.jwt.detect]--> leaked HS256 JWT
       then --[auth.jwt.none_alg/escalate]--> `/api/admin` with the detected
       token's payload replayed as alg=none.

Asserts:
- vulnerable twin: detect observes the token, its binding arms none_alg,
  none_alg confirms and an adoptable `identity_credential` is recorded;
- fixed twin: none_alg rejects the forged token, no verified finding and no
  adopted identity.

Skip, don't fail, when the lab is unavailable:
    .venv/bin/python -m pytest benchmarks/causal_lab.py -v
"""

import asyncio
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

pytestmark = pytest.mark.lab

VULN_URL = os.environ.get("OSINT_LAB_URL_VULN", "http://localhost:8513")
FIXED_URL = os.environ.get("OSINT_LAB_URL_FIXED", "http://localhost:8514")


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
             "benchmarks.labs.causal_twin:app",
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


@dataclass
class _Chain:
    nodes: dict
    edges: list
    summary: str = "causal jwt lab chain"


def _chain(base_url: str):
    from core.attack_graph import AttackEdge, AttackNode

    leak_url = f"{base_url}/api/leak"
    admin_url = f"{base_url}/api/admin"
    nodes = {
        "u": AttackNode(id="u", label="leak", node_type="url",
                        confidence="FIRM", attrs={"url": leak_url}),
        "v": AttackNode(id="v", label="admin", node_type="vuln",
                        confidence="FIRM",
                        attrs={"url": admin_url, "category": "jwt"}),
        "g": AttackNode(id="g", label="goal", node_type="goal",
                        confidence="FIRM", attrs={"url": admin_url}),
    }
    edges = [
        AttackEdge(source_id="u", target_id="v", edge_type="exploit",
                   action_id="auth.jwt.detect", likelihood=0.6, impact=0.4),
        AttackEdge(source_id="v", target_id="g", edge_type="escalate",
                   action_id="auth.jwt.none_alg", likelihood=0.6, impact=0.95),
    ]
    return _Chain(nodes=nodes, edges=edges)


def _config(base_url: str) -> dict:
    return {
        "target": {"domain": "127.0.0.1", "base_url": base_url},
        "auth": {},
        "modules": {},
        "paths": {},
        "waf": {"block_codes": [429, 503]},
        "chains": {"causal": {"enabled": True}},
    }


async def _run_against(base_url: str, tmp_path: Path):
    import actions  # noqa: F401 - register all actions
    from core.chain_executor import ChainExecutor
    from state.manager import StateManager
    from tools import wrappers
    wrappers.configure_http_limiter(max_concurrent=20, max_per_minute=100000)
    state = StateManager(str(tmp_path / "run" / "twin"))
    wrappers.configure_request_observer(state.record_request)
    executor = ChainExecutor(state, _config(base_url), causal=True)
    try:
        report = await executor.execute([_chain(base_url)])
    finally:
        wrappers.configure_request_observer(None)
        await wrappers.close_engine()
    return report, state


def test_causal_chain_proven_vuln_and_blocked_fixed(tmp_path, twins):
    vuln_report, vuln_state = asyncio.run(
        _run_against(VULN_URL, tmp_path / "vuln"))
    fixed_report, fixed_state = asyncio.run(
        _run_against(FIXED_URL, tmp_path / "fixed"))

    vuln_outcomes = {o.action_id: o for o in vuln_report.ran}
    assert "auth.jwt.detect" in vuln_outcomes
    assert "auth.jwt.none_alg" in vuln_outcomes
    assert vuln_outcomes["auth.jwt.none_alg"].confidence == "CONFIRMED"
    verified = [f for f in vuln_state.findings["findings"]
                if f.get("verified") is True]
    assert any("auth.jwt.none_alg" in f["title"] for f in verified), verified
    creds = vuln_state.get_assets_by_type("identity_credential")
    assert len(creds) == 1, "the proven access leg did not record an identity"
    assert creds[0]["attrs"]["token"].split(".")[0]  # none-alg header bound
    assert creds[0]["attrs"]["acquired_via"] == "escalate"

    fixed_outcomes = {o.action_id: o for o in fixed_report.ran}
    assert "auth.jwt.none_alg" not in fixed_outcomes, (
        "fixed twin must not prove alg=none escalation")
    assert any(o.action_id == "auth.jwt.none_alg"
               for o in fixed_report.skipped), fixed_report.skipped
    assert not [f for f in fixed_state.findings["findings"]
                if f.get("verified") is True]
    assert fixed_state.get_assets_by_type("identity_credential") == []
