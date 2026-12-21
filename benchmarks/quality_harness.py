"""R12 measured-quality harness.

Runs the vulnerable/fixed twin labs, local negative-control / ambiguous
probes, and operational probes (timeout, cancellation, expired-auth) and
publishes precision/recall, request cost and cleanup outcomes via
`core.quality.write_report`.

Only twin labs whose module exposes `Twin`, `VULN_URL`, `FIXED_URL` and
async `_run_against(base_url, tmp_path)` are auto-discovered. Run a subset:

    .venv/bin/python -m benchmarks.quality_harness \\
        --labs authorization_lab,orm_lab --output-dir reports/quality
"""

from __future__ import annotations

import argparse
import asyncio
import importlib
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from core.quality import CaseResult, result_from_state, summarize, write_report
from state.manager import StateManager

TWIN_LABS: dict[str, str] = {
    "ai_lab": "ai_conversation_audit",
    "authorization_lab": "idor_differ",
    "causal_lab": "auth.jwt.none_alg",
    "command_injection_lab": "command_injection_scan",
    "cspt_lab": "cspt_audit",
    "deserialization_lab": "deserialization_scan",
    "lfi_rce_lab": "lfi_rce_scan",
    "mcp_lab": "mcp_audit",
    "orm_lab": "orm_filter_audit",
    "orm_leak_lab": "orm_leak_scan",
    "race_lab": "business_logic",
    "schemathesis_lab": "api_workflows",
    "ssti_rce_lab": "ssti_rce_scan",
    "ssrf_redirect_lab": "ssrf_scan",
    "stored_xss_lab": "stored_xss",
    "websocket_lab": "websocket_audit",
}


def run_twin_lab(lab_name: str, tmp_path: Path) -> list[CaseResult]:
    """Run one vulnerable/fixed twin pair through its real module."""
    capability = TWIN_LABS.get(lab_name, lab_name)
    try:
        lab = importlib.import_module(f"benchmarks.{lab_name}")
    except Exception as exc:
        return [CaseResult(case=f"{lab_name}_import", capability=capability,
                           kind="vulnerable", expected_prove=None,
                           status="error", notes=str(exc)[:200])]
    if not all(hasattr(lab, name) for name in
               ("Twin", "_run_against", "VULN_URL", "FIXED_URL")):
        return []
    results: list[CaseResult] = []
    for mode, kind, expected in (("vuln", "vulnerable", True),
                                 ("fixed", "fixed", False)):
        url = str(getattr(lab, "VULN_URL" if mode == "vuln" else "FIXED_URL"))
        twin = lab.Twin(mode, url)
        if not twin.start():
            twin.stop()
            results.append(CaseResult(
                case=f"{lab_name}_{mode}", capability=capability, kind=kind,
                expected_prove=expected, status="skipped",
                notes=f"twin unreachable at {url}"))
            continue
        started = time.monotonic()
        try:
            run_result, state = asyncio.run(
                lab._run_against(url, tmp_path / mode))
            duration_ms = (time.monotonic() - started) * 1000
            results.append(result_from_state(
                state, case=f"{lab_name}_{mode}", capability=capability,
                kind=kind, expected_prove=expected,
                duration_ms=duration_ms,
                status=str(run_result or "done")))
        except Exception as exc:  # lab failure is a measured result, not a crash
            results.append(CaseResult(
                case=f"{lab_name}_{mode}", capability=capability, kind=kind,
                expected_prove=expected, status="error",
                duration_ms=(time.monotonic() - started) * 1000,
                notes=str(exc)[:300]))
        finally:
            twin.stop()
    return results


class _ProbeHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        from urllib.parse import parse_qs, urlparse
        parsed = urlparse(self.path)
        if parsed.path == "/search":
            value = parse_qs(parsed.query).get("q", [""])[0]
            body = f"<html><body><p>{value}</p></body></html>".encode()
        else:
            body = b"<html><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _local_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ProbeHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def run_negative_control(tmp_path: Path) -> CaseResult:
    """A benign page must produce no proof — a false positive here is fatal."""
    from modules.cache_audit import CacheAudit
    server, base = _local_server()
    try:
        state = StateManager(str(tmp_path / "negative_control"))
        config = {"target": {"domain": "127.0.0.1", "base_url": base},
                  "modules": {"cache_audit": {}}, "paths": {}, "auth": {}}
        started = time.monotonic()
        run_result = asyncio.run(CacheAudit(state, config).run())
        return result_from_state(
            state, case="negative_control", capability="cache_audit",
            kind="negative_control", expected_prove=False,
            duration_ms=(time.monotonic() - started) * 1000,
            status=str(run_result or "done"))
    finally:
        server.shutdown()
        server.server_close()


def run_ambiguous_probe(tmp_path: Path) -> CaseResult:
    """A reflected payload without execution is a candidate, never proof."""
    from modules.xss_scan import XSSScan
    server, base = _local_server()
    try:
        state = StateManager(str(tmp_path / "ambiguous"))
        url = f"{base}/search"
        state.add_asset("parameter", f"param:{url}:q", "q",
                        confidence="FIRM", sources=["harness"],
                        attrs={"url": url, "parameter": "q"})
        config = {"target": {"domain": "127.0.0.1", "base_url": base},
                  "modules": {"xss_scan": {"browser_confirm": False,
                                           "max_points": 1}},
                  "paths": {}, "auth": {}}
        started = time.monotonic()
        run_result = asyncio.run(XSSScan(state, config).run())
        return result_from_state(
            state, case="reflection_without_execution",
            capability="xss_scan", kind="ambiguous", expected_prove=False,
            duration_ms=(time.monotonic() - started) * 1000,
            status=str(run_result or "done"),
            notes="reflected input must stay a candidate without execution proof")
    finally:
        server.shutdown()
        server.server_close()


class _SlowModule:
    """Minimal module stand-in for timeout/cancellation probes."""

    id = "harness_timeout"

    async def run(self) -> str:
        await asyncio.sleep(5)
        return "done"


def run_operational_probes(tmp_path: Path) -> list[CaseResult]:
    """Timeout, cancellation and expired-auth honesty probes."""
    results: list[CaseResult] = []
    slow = _SlowModule()
    started = time.monotonic()
    try:
        asyncio.run(asyncio.wait_for(slow.run(), timeout=0.02))
        results.append(CaseResult(case="module_timeout",
                                  capability="harness", kind="timeout",
                                  timed_out=False, status="done"))
    except asyncio.TimeoutError:
        results.append(CaseResult(
            case="module_timeout", capability="harness", kind="timeout",
            timed_out=True, status="timeout",
            duration_ms=(time.monotonic() - started) * 1000))

    async def _cancel_probe() -> bool:
        task = asyncio.create_task(slow.run())
        await asyncio.sleep(0)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            return True
        return False

    cancelled = asyncio.run(_cancel_probe())
    results.append(CaseResult(
        case="module_cancellation", capability="harness",
        kind="cancellation", cancelled=cancelled,
        status="cancelled" if cancelled else "error"))

    from core.auth_harness import AuthHarness
    harness = AuthHarness({"auth": {"identities": {
        "expired": {"bearer_token": "tok",
                    "verify_url": "/",
                    "expires_at": "2000-01-01T00:00:00Z"}}}})
    identities = asyncio.run(harness.establish_all(""))
    identity = harness.identities.get("expired")
    rejected = bool(
        identity is not None and not identity.verified
        and "expired" in str(identity.verification_note or "").lower()
        and not identities)
    results.append(CaseResult(
        case="expired_auth", capability="auth_harness", kind="expired_auth",
        expired_auth_rejected=rejected, status="done" if rejected else "error",
        notes=(identity.verification_note if identity is not None else "")))
    return results


def run_all(output_dir: str | Path, *, labs: list[str] | None = None,
            probes: bool = True) -> dict:
    """Run selected twin labs + local probes and publish the report."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    results: list[CaseResult] = []
    work = Path(tempfile.mkdtemp(prefix="quality-", dir=str(out)))
    try:
        for lab_name in (labs if labs is not None else list(TWIN_LABS)):
            results.extend(run_twin_lab(lab_name, work / lab_name))
        if probes:
            results.append(run_negative_control(work))
            results.append(run_ambiguous_probe(work))
            results.extend(run_operational_probes(work))
    finally:
        import shutil
        shutil.rmtree(work, ignore_errors=True)
    write_report(results, out)
    return summarize(results)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="R12 measured-quality harness")
    parser.add_argument("--labs", default="",
                        help="comma-separated twin labs (default: all)")
    parser.add_argument("--output-dir", default="reports/quality")
    parser.add_argument("--no-probes", action="store_true")
    args = parser.parse_args(argv)
    labs = [name.strip() for name in args.labs.split(",") if name.strip()]
    summary = run_all(args.output_dir,
                      labs=labs or None, probes=not args.no_probes)
    import json
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
