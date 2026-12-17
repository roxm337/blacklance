"""Measured assessment quality (R12).

A lab result is captured in two layers:

* a vulnerable/fixed/ambiguous/negative-control detection case (expected
  proof vs observed proof -> precision/recall);
* operational cases (timeout, cancellation, expired-auth rejection) plus
  request cost and mutation-cleanup outcomes.

`summarize()` turns case results into a publishable report; `write_report()`
writes JSON + Markdown. This module never touches the network.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from core.persistence import atomic_json

DETECTION_KINDS = frozenset({
    "vulnerable", "fixed", "ambiguous", "negative_control",
})


@dataclass
class CaseResult:
    case: str
    capability: str
    kind: str
    expected_prove: Optional[bool] = None
    proof_count: int = 0
    candidate_count: int = 0
    requests: int = 0
    cleanup_required: int = 0
    cleanup_outstanding: int = 0
    cleanup_verified: bool = True
    timed_out: bool = False
    cancelled: bool = False
    expired_auth_rejected: Optional[bool] = None
    duration_ms: float = 0.0
    status: str = "done"
    notes: str = ""


def _field(result: Any, name: str, default: Any = None) -> Any:
    if isinstance(result, dict):
        return result.get(name, default)
    return getattr(result, name, default)


def result_from_state(state: Any, *, case: str, capability: str, kind: str,
                      expected_prove: Optional[bool],
                      duration_ms: float = 0.0, status: str = "done",
                      notes: str = "") -> CaseResult:
    """Build a CaseResult from a StateManager after a module run."""
    findings = list(state.findings.get("findings") or [])
    proof = sum(1 for finding in findings if finding.get("verified") is True)
    candidates = len(findings) - proof
    requests = int((state.module.get("stats") or {}).get("total_requests") or 0)
    records: list = []
    outstanding = 0
    try:
        records = list(state.mutations.read_records())
        outstanding = len(state.mutations.outstanding())
    except Exception:
        records = []
    begins = [record for record in records if record.get("kind") == "begin"]
    cleanup_verified = outstanding == 0
    if begins and cleanup_verified:
        for record in begins:
            try:
                cleanup = (state.mutations.current(record.get("id"))
                           or {}).get("cleanup") or {}
            except Exception:
                cleanup = {}
            if cleanup.get("status") not in ("verified", "not_required"):
                cleanup_verified = False
                break
    return CaseResult(
        case=case, capability=capability, kind=kind,
        expected_prove=expected_prove,
        proof_count=proof, candidate_count=candidates,
        requests=requests, cleanup_required=len(begins),
        cleanup_outstanding=outstanding,
        cleanup_verified=cleanup_verified,
        duration_ms=round(float(duration_ms), 2),
        status=status, notes=notes)


def _pr(tp: int, fp: int, fn: int) -> tuple:
    precision = round(tp / (tp + fp), 4) if (tp + fp) else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) else None
    return precision, recall


def _detection_counts(rows: list) -> dict:
    tp = fp = fn = tn = 0
    expected_positive = 0
    predicted_positive = 0
    for row in rows:
        kind = str(_field(row, "kind", ""))
        if kind not in DETECTION_KINDS:
            continue
        expected = _field(row, "expected_prove")
        if expected is None:
            continue
        predicted = int(_field(row, "proof_count", 0) or 0) > 0
        if expected:
            expected_positive += 1
            if predicted:
                tp += 1
            else:
                fn += 1
        else:
            if predicted:
                fp += 1
            else:
                tn += 1
        if predicted:
            predicted_positive += 1
    precision, recall = _pr(tp, fp, fn)
    return {
        "cases": tp + fp + fn + tn,
        "expected_positive": expected_positive,
        "predicted_positive": predicted_positive,
        "true_positive": tp, "false_positive": fp,
        "false_negative": fn, "true_negative": tn,
        "precision": precision, "recall": recall,
    }


def summarize(results: list) -> dict:
    """Aggregate case results into a publishable quality summary."""
    rows = [asdict(item) if isinstance(item, CaseResult) else dict(item)
            for item in (results or [])]
    detection = _detection_counts(rows)
    requests = [int(row.get("requests") or 0) for row in rows]
    total_requests = sum(requests)
    cleanup_rows = [row for row in rows if int(row.get("cleanup_required") or 0) > 0]
    cleanup_ok = sum(1 for row in cleanup_rows if row.get("cleanup_verified"))
    expired_rows = [row for row in rows
                    if row.get("expired_auth_rejected") is not None]
    by_capability: dict[str, dict] = {}
    for capability in sorted({str(row.get("capability") or "") for row in rows}):
        group = [row for row in rows
                 if str(row.get("capability") or "") == capability]
        cap_detection = _detection_counts(group)
        cap_requests = [int(row.get("requests") or 0) for row in group]
        by_capability[capability] = {
            "cases": len(group),
            "true_positive": cap_detection["true_positive"],
            "false_positive": cap_detection["false_positive"],
            "false_negative": cap_detection["false_negative"],
            "true_negative": cap_detection["true_negative"],
            "precision": cap_detection["precision"],
            "recall": cap_detection["recall"],
            "requests_total": sum(cap_requests),
            "requests_mean": (round(sum(cap_requests) / len(cap_requests), 2)
                              if cap_requests else 0.0),
        }
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "cases": len(rows),
        "detection": detection,
        "request_cost": {
            "total": total_requests,
            "mean": round(total_requests / len(rows), 2) if rows else 0.0,
            "max": max(requests) if requests else 0,
        },
        "cleanup": {
            "cases": len(cleanup_rows),
            "verified": cleanup_ok,
            "success_rate": (round(cleanup_ok / len(cleanup_rows), 4)
                             if cleanup_rows else None),
        },
        "timeouts": sum(1 for row in rows if row.get("timed_out")),
        "cancellations": sum(1 for row in rows if row.get("cancelled")),
        "expired_auth": {
            "cases": len(expired_rows),
            "rejected": sum(1 for row in expired_rows
                            if row.get("expired_auth_rejected") is True),
        },
        "by_capability": by_capability,
    }


def _fmt_rate(value) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def render_markdown(results: list, summary: dict | None = None) -> str:
    """Render the measured-quality report as Markdown."""
    summary = summary or summarize(results)
    detection = summary["detection"]
    lines = [
        "# Measured Assessment Quality (R12)",
        "",
        f"**Generated:** {summary['generated_at']}",
        f"**Cases:** {summary['cases']}",
        "",
        "## Detection",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Expected positive | {detection['expected_positive']} |",
        f"| Predicted positive | {detection['predicted_positive']} |",
        f"| True positives | {detection['true_positive']} |",
        f"| False positives | {detection['false_positive']} |",
        f"| False negatives | {detection['false_negative']} |",
        f"| True negatives | {detection['true_negative']} |",
        f"| Precision | {_fmt_rate(detection['precision'])} |",
        f"| Recall | {_fmt_rate(detection['recall'])} |",
        "",
        "## Cost, Cleanup, Operational Cases",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Total requests | {summary['request_cost']['total']} |",
        f"| Mean requests/case | {summary['request_cost']['mean']} |",
        f"| Max requests/case | {summary['request_cost']['max']} |",
        f"| Cleanup cases | {summary['cleanup']['cases']} |",
        f"| Cleanup verified | {summary['cleanup']['verified']} |",
        f"| Cleanup success rate | {_fmt_rate(summary['cleanup']['success_rate'])} |",
        f"| Timeout cases | {summary['timeouts']} |",
        f"| Cancellation cases | {summary['cancellations']} |",
        f"| Expired-auth cases | {summary['expired_auth']['cases']} |",
        f"| Expired-auth rejected | {summary['expired_auth']['rejected']} |",
        "",
        "## Per Capability",
        "",
        "| Capability | Cases | TP | FP | FN | TN | Precision | Recall | Requests |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for capability, data in summary["by_capability"].items():
        lines.append(
            f"| {capability or '-'} | {data['cases']} | "
            f"{data['true_positive']} | {data['false_positive']} | "
            f"{data['false_negative']} | {data['true_negative']} | "
            f"{_fmt_rate(data['precision'])} | {_fmt_rate(data['recall'])} | "
            f"{data['requests_total']} |")
    lines.extend([
        "",
        "## Cases",
        "",
        "| Case | Capability | Kind | Expected prove | Proof | Candidates | Requests | Cleanup | Status |",
        "|---|---|---|---|---:|---:|---:|---|---|",
    ])
    for row in results:
        data = asdict(row) if isinstance(row, CaseResult) else dict(row)
        lines.append(
            f"| {data.get('case', '')} | {data.get('capability', '')} | "
            f"{data.get('kind', '')} | {data.get('expected_prove')} | "
            f"{data.get('proof_count', 0)} | {data.get('candidate_count', 0)} | "
            f"{data.get('requests', 0)} | "
            f"{'ok' if data.get('cleanup_verified') else 'FAIL'} | "
            f"{data.get('status', '')} |")
    lines.append("")
    return "\n".join(lines)


def write_report(results: list, output_dir: str | Path) -> dict:
    """Write quality_report.json and quality_report.md; returns both paths."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    summary = summarize(results)
    rows = [asdict(item) if isinstance(item, CaseResult) else dict(item)
            for item in results]
    json_path = out / "quality_report.json"
    md_path = out / "quality_report.md"
    atomic_json(json_path, {"summary": summary, "cases": rows})
    md_path.write_text(render_markdown(rows, summary), encoding="utf-8")
    return {"json": str(json_path), "markdown": str(md_path),
            "summary": summary}
