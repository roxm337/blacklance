"""Stage 5: supplied cloud posture, artifact and IaC audit.

Prowler runs only when an operator supplies a cloud provider and its
credentials exist in the environment. Syft, Trivy, Grype, OSV-Scanner and
Checkov run only when operator-supplied targets/paths exist. A domain-only
bug bounty never triggers any of it.

Every tool is a scanner: entries are filed as TENTATIVE candidates with the
tool output preserved as evidence, never as confirmed findings. Trivy, Grype
and OSV-Scanner vulnerability rows are deduplicated by CVE (or advisory id)
and artifact/package/version, then enriched with CISA KEV and FIRST EPSS.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from modules.base import BaseModule
from modules.exploit_lookup import kev_lookup_cves
from tools.external import (checkov_scan, grype_scan, osv_scanner_scan,
                            prowler_scan, syft_scan, trivy_scan)
from tools.wrappers import epss_score


CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
TOOL_LABEL = {"trivy": "Trivy", "grype": "Grype", "osv_scanner": "OSV-Scanner"}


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


def cve_ids(row: dict) -> list:
    """All CVE ids named by a scanner row, including advisory aliases."""
    values = [row.get("id", ""), row.get("cve", "")]
    values.extend(row.get("aliases") or [])
    found = set()
    for value in values:
        found.update(match.group(0).upper()
                     for match in CVE_RE.finditer(str(value or "")))
    return sorted(found)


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
        syft_targets = _as_list(cfg.get("syft_targets"))
        syft_format = str(cfg.get("syft_format") or "cyclonedx-json").strip().lower()
        trivy_targets = _as_list(cfg.get("trivy_targets"))
        trivy_type = str(cfg.get("trivy_scan_type") or "fs").strip().lower()
        grype_targets = _as_list(cfg.get("grype_targets"))
        osv_targets = _as_list(cfg.get("osv_targets"))
        osv_type = str(cfg.get("osv_scan_type") or "auto").strip().lower()
        checkov_paths = _as_list(cfg.get("checkov_paths"))

        prowler_ready = bool(provider) and provider_credentials_present(provider)
        if provider and not prowler_ready:
            self.log(f"Prowler skipped: no {provider} credentials supplied")
        syft_ready = [target for target in syft_targets if str(target).strip()]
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
        if not (prowler_ready or syft_ready or trivy_ready or grype_ready
                or osv_ready or checkov_ready):
            self.state.skip_module(
                self.id,
                "no supplied cloud credentials or IaC/artifact targets")
            return "skipped"

        candidates = 0
        ran = 0
        vuln_records: list[dict] = []
        sbom_files: list[str] = []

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

        # Syft first: generated SBOMs become default targets for Grype and
        # OSV-Scanner when those tools have no explicit targets.
        try:
            syft_timeout = int(cfg.get("syft_timeout", 300) or 300)
        except (TypeError, ValueError):
            syft_timeout = 300
        for target in syft_ready[:5]:
            result = await syft_scan(
                str(target), timeout=syft_timeout, sbom_format=syft_format)
            evidence_id = self.state.add_evidence(
                self.id, "syft", str(target),
                {"sbom_file": result.get("sbom_file", ""),
                 "format": result.get("format", syft_format),
                 "components": result.get("components", 0),
                 "exit_code": result.get("exit_code"),
                 "stderr": result.get("stderr", ""),
                 "error": result.get("error")})
            if result.get("available"):
                ran += 1
            sbom_file = str(result.get("sbom_file") or "")
            if sbom_file:
                sbom_files.append(sbom_file)
            self.log(f"  Syft {target}: {result.get('components', 0)} "
                     f"component(s), SBOM {sbom_file or 'not written'}")
        if not grype_ready and sbom_files:
            grype_ready = list(sbom_files)
        if not osv_ready and sbom_files:
            osv_ready = list(sbom_files)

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
                if kind == "misconfiguration":
                    self._file_candidate(
                        title=f"Trivy {kind}: {row.get('title', '')}",
                        severity=row.get("severity"),
                        category="Infrastructure as Code",
                        description=str(row.get("description", ""))[:800],
                        evidence=evidence,
                        evidence_id=evidence_id,
                        asset_key=(f"image:{target}"
                                   if trivy_type == "image"
                                   else f"file:{target}"),
                        remediation="Fix the misconfiguration in the supplied "
                                    "artifact and re-run Trivy.",
                    )
                    candidates += 1
                    continue
                vuln_records.append(self._vuln_record(
                    tool="trivy", row=row, target=str(target),
                    title=f"Trivy {kind}: {row.get('title', '')}",
                    description=str(row.get("description", ""))[:800],
                    evidence=evidence, evidence_id=evidence_id,
                    remediation="Update the affected package or fix the "
                                "artifact, then re-run Trivy/Grype."))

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
                vuln_records.append(self._vuln_record(
                    tool="grype", row=row, target=str(target),
                    title=f"Grype vulnerability: {row.get('id', '')}",
                    description=str(row.get("description", ""))[:800],
                    evidence=evidence, evidence_id=evidence_id,
                    remediation="Update the affected package or fix the "
                                "artifact, then re-run Grype; CPE matches "
                                "need manual confirmation before reporting."))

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
                vuln_records.append(self._vuln_record(
                    tool="osv_scanner", row=row, target=str(target),
                    title=f"OSV-Scanner: {row.get('title') or row.get('id', '')}",
                    description=str(row.get("description", ""))[:800],
                    evidence=evidence, evidence_id=evidence_id,
                    remediation="Update the affected dependency to the fixed "
                                "version, then re-run OSV-Scanner and Trivy."))

        merged = self._merge_records(vuln_records)
        await self._enrich_records(merged)
        for record in merged:
            self._file_vuln_record(record)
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
                   "syft_targets": len(syft_ready),
                   "sboms": len(sbom_files),
                   "trivy_targets": len(trivy_ready),
                   "grype_targets": len(grype_ready),
                   "osv_targets": len(osv_ready),
                   "checkov_paths": len(checkov_ready)},
        )
        self.state.complete_module(self.id)
        self.log(f"Supplied audit: {ran} tool run(s), "
                 f"{candidates} candidate finding(s), "
                 f"{len(merged)} deduped vulnerability record(s)")
        return "done"

    @staticmethod
    def _vuln_record(*, tool: str, row: dict, target: str, title: str,
                     description: str, evidence: list, evidence_id: str,
                     remediation: str) -> dict:
        return {
            "tool": tool,
            "row": row,
            "id": str(row.get("id") or row.get("title") or ""),
            "cves": cve_ids(row),
            "target": target,
            "package": str(row.get("package") or ""),
            "installed": str(row.get("installed") or ""),
            "fixed": str(row.get("fixed") or ""),
            "severity": str(row.get("severity") or "INFO").upper(),
            "title": title,
            "description": description,
            "evidence": list(evidence),
            "evidence_ids": [evidence_id] if evidence_id else [],
            "remediation": remediation,
            "sources": [tool],
            "intelligence": {},
        }

    @staticmethod
    def _merge_records(records: list[dict]) -> list[dict]:
        merged: dict[tuple, dict] = {}
        for record in records:
            primary = (record["cves"][0] if record["cves"]
                       else record["id"].upper() or record["title"].lower())
            key = (
                primary,
                str(record.get("target") or "").rstrip("/"),
                str(record.get("package") or "").lower(),
                str(record.get("installed") or ""),
            )
            existing = merged.get(key)
            if existing is None:
                merged[key] = record
                continue
            tool = record.get("tool") or (
                record.get("sources") or ["unknown"])[0]
            if tool not in existing["sources"]:
                existing["sources"].append(tool)
            for evidence_id in record.get("evidence_ids") or []:
                if evidence_id not in existing["evidence_ids"]:
                    existing["evidence_ids"].append(evidence_id)
            for line in record.get("evidence") or []:
                if line not in existing["evidence"]:
                    existing["evidence"].append(line)
            existing["cves"] = sorted(
                set(existing.get("cves") or []) | set(record.get("cves") or []))
            if SEVERITY_ORDER.get(record["severity"], 0) > SEVERITY_ORDER.get(
                    existing["severity"], 0):
                existing["severity"] = record["severity"]
                existing["title"] = record["title"]
            if not existing.get("fixed") and record.get("fixed"):
                existing["fixed"] = record["fixed"]
            if len(record.get("description") or "") > len(
                    existing.get("description") or ""):
                existing["description"] = record["description"]
        return list(merged.values())

    async def _enrich_records(self, records: list[dict]) -> None:
        all_cves = sorted({cve for record in records
                           for cve in record.get("cves") or []})
        if not all_cves:
            return
        kev = {}
        scores = {}
        try:
            kev = await kev_lookup_cves(all_cves, self.config) or {}
        except Exception:
            kev = {}
        try:
            scores = await epss_score(all_cves) or {}
        except Exception:
            scores = {}
        for record in records:
            intel = {"cves": list(record.get("cves") or [])}
            cves = record.get("cves") or []
            if any(cve in kev for cve in cves):
                intel["kev"] = True
            epss_values = []
            for cve in cves:
                try:
                    value = float((scores.get(cve) or {}).get("epss") or 0.0)
                except (TypeError, ValueError):
                    value = 0.0
                if value:
                    epss_values.append(value)
            if epss_values:
                intel["epss"] = max(epss_values)
            record["intelligence"] = intel

    def _file_vuln_record(self, record: dict) -> None:
        sources = [TOOL_LABEL.get(tool, tool)
                   for tool in record.get("sources") or []]
        if len(sources) > 1:
            primary = (record["cves"][0] if record.get("cves")
                       else record.get("id") or record.get("title"))
            title = (f"Vulnerability ({' + '.join(sources)}): {primary}")
        else:
            title = record["title"]
        evidence = list(record.get("evidence") or [])
        evidence.append("reported by: " + ", ".join(record.get("sources") or []))
        intel = record.get("intelligence") or {}
        if intel.get("kev"):
            evidence.append("CISA KEV: yes")
        if intel.get("epss") is not None:
            try:
                evidence.append(f"EPSS: {float(intel['epss']):.3f}")
            except (TypeError, ValueError):
                pass
        self._file_candidate(
            title=title,
            severity=record.get("severity"),
            category="Vulnerability Scan",
            description=record.get("description", ""),
            evidence=evidence,
            evidence_ids=record.get("evidence_ids") or [],
            asset_key=f"artifact:{record.get('target', '')}",
            remediation=record.get("remediation") or (
                "Update the affected package and re-run the scanners."),
            intelligence=intel,
        )

    def _file_candidate(self, *, title: str, severity, category: str,
                        description: str, evidence: list, evidence_id: str = "",
                        evidence_ids=None, asset_key: str, remediation: str,
                        intelligence: dict | None = None) -> None:
        sev = str(severity or "INFO").upper()
        if sev not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            sev = "INFO"
        refs = list(evidence_ids or ([evidence_id] if evidence_id else []))
        self.state.add_finding(
            title=title,
            severity=sev,
            confidence="TENTATIVE",
            category=category,
            description=(f"{description}\nScanner output — candidate only; "
                         "verify the resource/config before reporting."),
            evidence=evidence,
            evidence_refs=refs,
            asset_keys=[asset_key],
            remediation=remediation,
            verified=False,
            intelligence=intelligence or None,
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
