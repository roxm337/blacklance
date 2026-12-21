"""R12 measured-quality metrics, state collection and local probes."""

import json
from pathlib import Path

from benchmarks.quality_harness import (
    TWIN_LABS,
    run_ambiguous_probe,
    run_negative_control,
    run_operational_probes,
)
from core.quality import (
    CaseResult,
    render_markdown,
    result_from_state,
    summarize,
    write_report,
)
from state.manager import StateManager


def test_summarize_precision_recall_cost_cleanup_and_operational():
    results = [
        CaseResult("v1", "mcp", "vulnerable", True, proof_count=1,
                   requests=10, cleanup_required=1, cleanup_verified=True),
        CaseResult("v2", "mcp", "vulnerable", True, proof_count=0,
                   requests=4, cleanup_required=1, cleanup_verified=False,
                   cleanup_outstanding=1),
        CaseResult("f1", "mcp", "fixed", False, proof_count=0, requests=5),
        CaseResult("n1", "cache", "negative_control", False, proof_count=1,
                   requests=2),
        CaseResult("a1", "xss", "ambiguous", False, proof_count=0,
                   candidate_count=2, requests=3),
        CaseResult("t1", "harness", "timeout", None, timed_out=True,
                   status="timeout"),
        CaseResult("c1", "harness", "cancellation", None, cancelled=True,
                   status="cancelled"),
        CaseResult("e1", "auth", "expired_auth", None,
                   expired_auth_rejected=True),
    ]

    summary = summarize(results)

    detection = summary["detection"]
    assert detection["cases"] == 5
    assert detection["expected_positive"] == 2
    assert detection["predicted_positive"] == 2
    assert detection["true_positive"] == 1
    assert detection["false_positive"] == 1
    assert detection["false_negative"] == 1
    assert detection["true_negative"] == 2
    assert detection["precision"] == 0.5
    assert detection["recall"] == 0.5

    assert summary["request_cost"] == {"total": 24, "mean": 3.0, "max": 10}
    assert summary["cleanup"] == {"cases": 2, "verified": 1,
                                  "success_rate": 0.5}
    assert summary["timeouts"] == 1
    assert summary["cancellations"] == 1
    assert summary["expired_auth"] == {"cases": 1, "rejected": 1}
    assert summary["by_capability"]["mcp"]["precision"] == 1.0
    assert summary["by_capability"]["mcp"]["recall"] == 0.5
    assert summary["by_capability"]["mcp"]["requests_total"] == 19


def test_write_report_emits_json_and_markdown(tmp_path):
    results = [
        CaseResult("v1", "api_workflows", "vulnerable", True,
                   proof_count=1, requests=9, cleanup_required=1,
                   cleanup_verified=True),
        CaseResult("f1", "api_workflows", "fixed", False,
                   proof_count=0, requests=4),
    ]
    paths = write_report(results, tmp_path)
    payload = json.loads(Path(paths["json"]).read_text())
    assert payload["summary"]["detection"]["precision"] == 1.0
    assert payload["summary"]["detection"]["recall"] == 1.0
    assert len(payload["cases"]) == 2
    markdown = Path(paths["markdown"]).read_text()
    assert "# Measured Assessment Quality (R12)" in markdown
    assert "| Precision | 100.0% |" in markdown
    assert "api_workflows_v1" not in markdown  # table uses case name v1
    assert "| v1 | api_workflows |" in markdown


def test_result_from_state_counts_proof_requests_and_cleanup(tmp_path):
    state = StateManager(str(tmp_path / "run"))
    state.add_finding("proved", "HIGH", "CONFIRMED", "Test", "d",
                      verified=True)
    state.add_finding("candidate", "LOW", "TENTATIVE", "Test", "d")
    state.record_request()
    state.record_request()
    mut_id = state.mutations.begin("mod", "http_write", {"url": "u"})
    state.mutations.record_rollback(mut_id, "verified",
                                    verification={"method": "re-read"})
    state.mutations.verify_cleanup(mut_id, {"method": "re-read"})

    result = result_from_state(state, case="case", capability="mod",
                               kind="vulnerable", expected_prove=True)
    assert result.proof_count == 1
    assert result.candidate_count == 1
    assert result.requests == 2
    assert result.cleanup_required == 1
    assert result.cleanup_outstanding == 0
    assert result.cleanup_verified is True

    state2 = StateManager(str(tmp_path / "run2"))
    state2.mutations.begin("mod", "http_write", {"url": "u"})
    result2 = result_from_state(state2, case="case2", capability="mod",
                                kind="vulnerable", expected_prove=True)
    assert result2.cleanup_outstanding == 1
    assert result2.cleanup_verified is False


def test_local_negative_and_ambiguous_probes_never_prove(tmp_path):
    negative = run_negative_control(tmp_path)
    assert negative.kind == "negative_control"
    assert negative.expected_prove is False
    assert negative.proof_count == 0

    ambiguous = run_ambiguous_probe(tmp_path)
    assert ambiguous.kind == "ambiguous"
    assert ambiguous.expected_prove is False
    assert ambiguous.proof_count == 0
    assert ambiguous.candidate_count >= 1


def test_operational_probes_are_honest():
    results = run_operational_probes(Path("/tmp"))
    by_kind = {result.kind: result for result in results}
    assert by_kind["timeout"].timed_out is True
    assert by_kind["cancellation"].cancelled is True
    assert by_kind["expired_auth"].expired_auth_rejected is True


def test_render_markdown_handles_undefined_rates():
    markdown = render_markdown([
        CaseResult("t", "harness", "timeout", None, timed_out=True)])
    assert "| Precision | n/a |" in markdown
    assert "| Recall | n/a |" in markdown


def test_stored_xss_twin_lab_is_registered():
    assert TWIN_LABS["stored_xss_lab"] == "stored_xss"
    assert TWIN_LABS["causal_lab"] == "auth.jwt.none_alg"
    assert TWIN_LABS["command_injection_lab"] == "command_injection_scan"
    assert TWIN_LABS["deserialization_lab"] == "deserialization_scan"
    assert TWIN_LABS["lfi_rce_lab"] == "lfi_rce_scan"
    assert TWIN_LABS["orm_leak_lab"] == "orm_leak_scan"
    assert TWIN_LABS["ssti_rce_lab"] == "ssti_rce_scan"
    assert TWIN_LABS["ssrf_redirect_lab"] == "ssrf_scan"
