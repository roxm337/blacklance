"""Stage 5: supplied cloud posture, artifact and IaC audit.

Prowler runs only when an operator supplies a cloud provider and its
credentials exist in the environment. Trivy, Grype, OSV-Scanner and Checkov
run only when operator-supplied targets/paths exist. A domain-only bug bounty
never triggers any of it.

Every tool is a scanner: entries are filed as TENTATIVE candidates with the
tool output preserved as evidence, never as confirmed findings.
"""

from __future__ import annotations

import os
from pathlib import Path

from modules.base import BaseModule
from tools.external import (checkov_scan, grype_scan, osv_scanner_scan,
                            prowler_scan, trivy_scan)


def provider_credentials_present(provider: str) -> bool:
    """True only when the environment actually holds provider credentials."""
    name = str(provider or "").strip().lower()
    if name == "aws":
        return bool(os.environ.get("AWS_PROFILE") or (
            os.environ.get("AWS_ACCESS_KEY_ID")
            and os.environ.get("AWS_SECRET_ACCESS_KEY")))
    if name == "azure":
        return bool(os.environ.get("AZURE_CLIENT_ID")
                    and os.environ.get("AZURE_CLIENT_SECRET")
                    and os.environ.get("AZURE_TENANT_ID"))
    if name in ("gcp", "google", "googlecloud"):
        return bool(os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
                    or os.environ.get("GOOGLE_CLOUD_PROJECT"))
    return False


class SuppliedAudit(BaseModule):
    id = "supplied_audit"
    name = "Supplied Cloud / IaC Audit"
    stage = 5
    detectability = "low"
    depends_on = []
    active = True

    async def run(self) -> str:
        cfg = self._cfg()
        if cfg.get("enabled", True) is False:
            self.state.skip_module(self.id, "disabled in config")
            return "skipped"

        provider = str(cfg.get("prowler_provider") or "").strip().lower()
        trivy_targets = _as_list(cfg.get("trivy_targets"))
        trivy_type = str(cfg.get("trivy_scan_type") or "fs").strip().lower()
        grype_targets = _as_list(cfg.get("grype_targets"))
        osv_targets = _as_list(cfg.get("osv_targets"))
        osv_type = str(cfg.get("osv_scan_type") or "auto").strip().lower()
        checkov_paths = _as_list(cfg.get("checkov_paths"))

        prowler_ready = bool(provider) and provider_credentials_present(provider)
        if provider and not prowler_ready:
            self.log(f"Prowler skipped: no {provider} credentials supplied")
        trivy_ready = [
            target for target in trivy_targets
            if str(target).strip()
            and (trivy_type == "image" or Path(str(target)).exists())
        ]
        grype_ready = [
            target for target in grype_targets if str(target).strip()
        ]
        osv_ready = [
            target for target in osv_targets if str(target).strip()
            and (osv_type == "image" or Path(str(target)).exists())
        ]
        checkov_ready = [
            path for path in checkov_paths if str(path).strip()
            and Path(str(path)).exists()
        ]
        if not (prowler_ready or trivy_ready or grype_ready or osv_ready
                or checkov_ready):
            self.state.skip_module(
                self.id,
                "no supplied cloud credentials or IaC/artifact targets")
            return "skipped"

        candidates = 0
        ran = 0
        if prowler_ready:
            try:
                timeout = int(cfg.get("prowler_timeout", 600) or 600)
            except (TypeError, ValueError):
                timeout = 600
            result = await prowler_scan(
                provider, profile=str(cfg.get("prowler_profile") or ""),
                timeout=timeout,
                extra_args=_as_list(cfg.get("prowler_extra_args")))
            rows = result.get("results", []) if isinstance(result, dict) else []
            evidence_id = self.state.add_evidence(
                self.id, "prowler", provider,
                {"results": rows,
                 "report_file": result.get("report_file", ""),
                 "exit_code": result.get("exit_code"),
                 "stderr": result.get("stderr", ""),
                 "error": result.get("error")})
            if result.get("available"):
                ran += 1
            for row in rows[:30]:
                self._file_candidate(
                    title=f"Prowler: {row.get('check_id') or row.get('title')}",
                    severity=row.get("severity"),
                    category="Cloud Posture",
                    description=(f"{row.get('title', '')}. "
                                 f"{str(row.get('description', ''))[:600]}"),
                    evidence=[f"check: {row.get('check_id', '')}",
                              f"resource: {row.get('resource', '')}",
                              f"region: {row.get('region', '')}",
                              f"account: {row.get('account', '')}"],
                    evidence_id=evidence_id,
                    asset_key=f"cloud:{provider}",
                    remediation="Remediate the failing Prowler check on the "
                                "supplied cloud account and re-run the posture scan.",
                )
                candidates += 1

        try:
            trivy_timeout = int(cfg.get("trivy_timeout", 300) or 300)
        except (TypeError, ValueError):
            trivy_timeout = 300
        for target in trivy_ready[:5]:
            result = await trivy_scan(
                str(target), scan_type=trivy_type, timeout=trivy_timeout)
            rows = result.get("results", []) if isinstance(result, dict) else []
            evidence_id = self.state.add_evidence(
                self.id, "trivy", str(target),
                {"scan_type": trivy_type, "results": rows,
                 "report_file": result.get("report_file", ""),
                 "exit_code": result.get("exit_code"),
                 "stderr": result.get("stderr", ""),
                 "error": result.get("error")})
            if result.get("available"):
                ran += 1
            for row in rows[:30]:
                kind = str(row.get("kind") or "finding")
                evidence = [f"target: {row.get('target', '')}",
                            f"id: {row.get('id', '')}"]
                if row.get("package"):
                    evidence.append(f"package: {row.get('package', '')} "
                                    f"{row.get('installed', '')} -> "
                                    f"{row.get('fixed', '') or 'no fix'}")
                self._file_candidate(
                    title=f"Trivy {kind}: {row.get('title', '')}",
                    severity=row.get("severity"),
                    category=("Infrastructure as Code"
                              if kind == "misconfiguration"
                              else "Vulnerability Scan"),
                    description=str(row.get("description", ""))[:800],
                    evidence=evidence,
                    evidence_id=evidence_id,
                    asset_key=(f"image:{target}" if trivy_type == "image"
                               else f"file:{target}"),
                    remediation="Update the affected package or fix the "
                                "misconfiguration in the supplied artifact.",
                )
                candidates += 1

        try:
            grype_timeout = int(cfg.get("grype_timeout", 300) or 300)
        except (TypeError, ValueError):
            grype_timeout = 300
        for target in grype_ready[:5]:
            result = await grype_scan(
                str(target), timeout=grype_timeout)
            rows = result.get("results", []) if isinstance(result, dict) else []
            evidence_id = self.state.add_evidence(
                self.id, "grype", str(target),
                {"results": rows,
                 "report_file": result.get("report_file", ""),
                 "exit_code": result.get("exit_code"),
                 "stderr": result.get("stderr", ""),
                 "error": result.get("error")})
            if result.get("available"):
                ran += 1
            for row in rows[:30]:
                evidence = [
                    f"target: {row.get('target', '') or target}",
                    f"id: {row.get('id', '')}",
                    f"match type: {row.get('match_type', '') or 'unknown'}",
                ]
                if row.get("package"):
                    evidence.append(
                        f"package: {row.get('package', '')} "
                        f"{row.get('installed', '')} -> "
                        f"{row.get('fixed', '') or 'no fix'}")
                if row.get("data_source"):
                    evidence.append(f"source: {row.get('data_source', '')}")
                self._file_candidate(
                    title=f"Grype vulnerability: {row.get('id', '')}",
                    severity=row.get("severity"),
                    category="Vulnerability Scan",
                    description=str(row.get("description", ""))[:800],
                    evidence=evidence,
                    evidence_id=evidence_id,
                    asset_key=f"artifact:{target}",
                    remediation="Update the affected package or fix the "
                                "artifact, then re-run Grype; CPE matches need "
                                "manual confirmation before reporting.",
                )
                candidates += 1

        try:
            osv_timeout = int(cfg.get("osv_timeout", 300) or 300)
        except (TypeError, ValueError):
            osv_timeout = 300
        for target in osv_ready[:5]:
            result = await osv_scanner_scan(
                str(target), scan_type=osv_type, timeout=osv_timeout)
            rows = result.get("results", []) if isinstance(result, dict) else []
            evidence_id = self.state.add_evidence(
                self.id, "osv_scanner", str(target),
                {"results": rows,
                 "scan_type": result.get("scan_type", osv_type),
                 "report_file": result.get("report_file", ""),
                 "exit_code": result.get("exit_code"),
                 "stderr": result.get("stderr", ""),
                 "error": result.get("error")})
            if result.get("available"):
                ran += 1
            for row in rows[:30]:
                evidence = [
                    f"target: {row.get('target', '') or target}",
                    f"id: {row.get('id', '')}",
                ]
                if row.get("aliases"):
                    evidence.append("aliases: "
                                    + ", ".join(row.get("aliases") or []))
                if row.get("package"):
                    evidence.append(
                        f"package: {row.get('package', '')} "
                        f"{row.get('installed', '')} "
                        f"({row.get('ecosystem', '')}) -> "
                        f"{row.get('fixed', '') or 'no fix'}")
                self._file_candidate(
                    title=f"OSV-Scanner: {row.get('title') or row.get('id', '')}",
                    severity=row.get("severity"),
                    category="Vulnerability Scan",
                    description=str(row.get("description", ""))[:800],
                    evidence=evidence,
                    evidence_id=evidence_id,
                    asset_key=f"artifact:{target}",
                    remediation="Update the affected dependency to the fixed "
                                "version, then re-run OSV-Scanner and Trivy.",
                )
                candidates += 1

        try:
            checkov_timeout = int(cfg.get("checkov_timeout", 300) or 300)
        except (TypeError, ValueError):
            checkov_timeout = 300
        framework = str(cfg.get("checkov_framework") or "")
        for path in checkov_ready[:5]:
            result = await checkov_scan(
                str(path), framework=framework, timeout=checkov_timeout)
            rows = result.get("results", []) if isinstance(result, dict) else []
            evidence_id = self.state.add_evidence(
                self.id, "checkov", str(path),
                {"results": rows,
                 "exit_code": result.get("exit_code"),
                 "stderr": result.get("stderr", ""),
                 "error": result.get("error")})
            if result.get("available"):
                ran += 1
            for row in rows[:30]:
                self._file_candidate(
                    title=f"Checkov: {row.get('title', '')}",
                    severity=row.get("severity"),
                    category="Infrastructure as Code",
                    description=(f"{row.get('check_type', '')} resource "
                                 f"{row.get('resource', '')} failed "
                                 f"{row.get('id', '')}"),
                    evidence=[f"file: {row.get('file', '')}",
                              f"resource: {row.get('resource', '')}",
                              f"check: {row.get('id', '')}",
                              f"type: {row.get('check_type', '')}"],
                    evidence_id=evidence_id,
                    asset_key=f"file:{path}",
                    remediation="Fix the failed IaC check and re-run Checkov "
                                "on the supplied path.",
                )
                candidates += 1

        self.state.add_asset(
            "supplied_audit",
            f"supplied_audit:{self.domain}",
            self.domain,
            confidence="FIRM",
            sources=[self.id],
            attrs={"tools_ran": ran, "candidates": candidates,
                   "prowler": prowler_ready,
                   "trivy_targets": len(trivy_ready),
                   "grype_targets": len(grype_ready),
                   "osv_targets": len(osv_ready),
                   "checkov_paths": len(checkov_ready)},
        )
        self.state.complete_module(self.id)
        self.log(f"Supplied audit: {ran} tool run(s), "
                 f"{candidates} candidate finding(s)")
        return "done"

    def _file_candidate(self, *, title: str, severity, category: str,
                        description: str, evidence: list, evidence_id: str,
                        asset_key: str, remediation: str) -> None:
        sev = str(severity or "INFO").upper()
        if sev not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            sev = "INFO"
        self.state.add_finding(
            title=title,
            severity=sev,
            confidence="TENTATIVE",
            category=category,
            description=(f"{description}\nScanner output — candidate only; "
                         "verify the resource/config before reporting."),
            evidence=evidence,
            evidence_refs=[evidence_id],
            asset_keys=[asset_key],
            remediation=remediation,
            verified=False,
        )

    def _cfg(self) -> dict:
        cfg = self.config.get("modules", {}).get(self.id, {})
        return cfg if isinstance(cfg, dict) else {}


def _as_list(value) -> list:
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if str(item).strip()]
    return []
