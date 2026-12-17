"""Challenge-solve logging: attributable solves survive state and reports."""

import tempfile
from pathlib import Path

from core.reporting import build_report_bundle, render_markdown
from modules.base import BaseModule
from state.manager import StateManager


def _state():
    return StateManager(str(Path(tempfile.mkdtemp()) / "acme.test"))


def test_record_solve_assigns_ids_and_persists():
    path = str(Path(tempfile.mkdtemp()) / "acme.test")
    state = StateManager(path)
    first = state.record_solve(
        "Hidden path served: /admin", {"url": "/admin"},
        module_id="content_discovery", method="ffuf_dominant_group_served",
        evidence_refs=["EVIDENCE-0001"])
    second = state.record_solve("Login bypassed", module_id="auth_bypass")
    assert first["id"] == "SOLVE-0001"
    assert second["id"] == "SOLVE-0002"
    assert first["module_id"] == "content_discovery"
    assert first["evidence_refs"] == ["EVIDENCE-0001"]

    state.save()
    reloaded = StateManager(path)
    solves = reloaded.module["solves"]
    assert [s["id"] for s in solves] == ["SOLVE-0001", "SOLVE-0002"]
    assert reloaded.module["solve_seq"] == 2


def test_record_solve_rejects_empty_challenge():
    state = _state()
    assert state.record_solve("   ") == {}
    assert state.module["solves"] == []


def test_prune_module_findings_also_drops_that_modules_solves():
    state = _state()
    state.record_solve("solve a", module_id="content_discovery")
    state.record_solve("solve b", module_id="idor_differ")
    state.prune_module_findings("content_discovery")
    assert [s["challenge"] for s in state.module["solves"]] == ["solve b"]


def test_base_module_record_solve_uses_module_id():
    state = _state()

    class Demo(BaseModule):
        id = "demo_module"

    module = Demo(state, {"target": {"domain": "acme.test"}})
    entry = module.record_solve("demo challenge", {"x": 1}, method="demo")
    assert entry["module_id"] == "demo_module"
    assert entry["method"] == "demo"


def test_report_bundle_and_markdown_include_solves():
    state = _state()
    state.record_solve(
        "IDOR/BOLA read proven: alice->bob",
        {"url": "https://acme.test/api/invoices/2", "object": "2"},
        module_id="idor_differ", method="idor_cross_identity")
    state.save()

    bundle = build_report_bundle(state, "acme.test")
    assert bundle["summary"]["solves"] == 1
    assert bundle["solves"][0]["challenge"].startswith("IDOR/BOLA")
    markdown = render_markdown(bundle)
    assert "## Solved Challenges" in markdown
    assert "IDOR/BOLA read proven" in markdown
    assert "idor_cross_identity" in markdown
