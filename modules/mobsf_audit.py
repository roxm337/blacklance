"""Stage 5: MobSF static analysis for APK/IPA artifacts supplied in scope.

MobSF is GPL-3.0, so this module never links or imports it: `tools/mobsf.py`
talks to its REST API with a bare `Authorization: <key>` header, starts an
ephemeral container when no `base_url` is configured, uses a 900 s scan
timeout, and always calls `delete_scan` (and removes the container) after
each artifact. Only `.apk` / `.ipa` files are accepted; nothing runs when no
artifact is in scope.

MobSF is a scanner: its entries are filed as TENTATIVE candidates with the
raw report kept as evidence, never as confirmed findings.
"""

from pathlib import Path

from modules.base import BaseModule
from tools.mobsf import is_mobile_artifact, parse_mobsf_report, scan_artifact


_SEVERITY = {"high": "HIGH", "warning": "MEDIUM", "warn": "MEDIUM",
             "info": "LOW", "low": "LOW"}


class MobSFMobileAudit(BaseModule):
    id = "mobsf_audit"
    name = "MobSF Mobile Static Analysis"
    stage = 5
    detectability = "low"
    depends_on = []
    active = True

    async def run(self) -> str:
        cfg = self._cfg()
        if cfg.get("enabled", True) is False:
            self.state.skip_module(self.id, "disabled in config")
            return "skipped"
        raw_artifacts = cfg.get("artifacts") or []
        if isinstance(raw_artifacts, str):
            raw_artifacts = [raw_artifacts]
        artifacts = [Path(str(p)) for p in raw_artifacts
                     if is_mobile_artifact(str(p))]
        existing = [p for p in artifacts if p.is_file()]
        if not existing:
            self.state.skip_module(
                self.id,
                "no APK/IPA artifact in scope "
                "(set modules.mobsf_audit.artifacts)")
            return "skipped"
        api_key = str(cfg.get("api_key") or "").strip()
        if not api_key:
            import os
            api_key = str(os.environ.get("MOBSF_API_KEY") or "").strip()
        if not api_key:
            self.state.skip_module(
                self.id,
                "MobSF API key not configured "
                "(modules.mobsf_audit.api_key or MOBSF_API_KEY)")
            return "skipped"

        base_url = str(cfg.get("base_url") or "").strip()
        image = str(cfg.get("container_image")
                    or "opensecurity/mobile-security-framework-mobsf@sha256:03343c048aa9991b264ecb6ebe702ef3fece00f17a080001e4371639947cc1c0")
        try:
            timeout = int(cfg.get("scan_timeout", 900) or 900)
        except (TypeError, ValueError):
            timeout = 900
        start_container = (
            cfg.get("start_container", True) is not False and not base_url)

        scanned = 0
        candidates = 0
        for artifact in existing[:10]:
            if self.should_stop(reserve=15):
                break
            result = await scan_artifact(
                str(artifact), base_url=base_url, api_key=api_key,
                container_image=image, timeout=timeout,
                start_container=start_container)
            evidence_id = self.state.add_evidence(
                self.id, "mobsf", str(artifact),
                {"artifact": str(artifact),
                 "hash": result.get("hash", ""),
                 "scan_type": result.get("scan_type", ""),
                 "findings": result.get("findings", []),
                 "cleanup": result.get("cleanup", {}),
                 "report_excerpt": str(result.get("report", ""))[:10000],
                 "error": result.get("error")})
            if not result.get("available"):
                self.log(f"  MobSF skipped {artifact.name}: "
                         f"{result.get('error', 'unavailable')}")
                continue
            if result.get("error"):
                self.log(f"  MobSF error on {artifact.name}: "
                         f"{result['error']}")
            report = result.get("report") or {}
            findings = parse_mobsf_report(report)
            scanned += 1
            file_hash = str(result.get("hash") or artifact.stem)
            for finding in findings[:50]:
                sev_key = str(finding.get("severity") or "info").lower()
                if sev_key == "secure":
                    continue
                severity = _SEVERITY.get(sev_key, "LOW")
                evidence_lines = [
                    f"Artifact: {artifact.name}",
                    f"Hash: {file_hash}",
                ]
                if finding.get("cwe"):
                    evidence_lines.append(f"CWE: {finding['cwe']}")
                if finding.get("masvs"):
                    evidence_lines.append(f"MASVS: {finding['masvs']}")
                if finding.get("evidence"):
                    evidence_lines.append(
                        f"Evidence: {str(finding['evidence'])[:500]}")
                self.state.add_finding(
                    title=f"MobSF static candidate: "
                          f"{finding['title']} ({artifact.name})",
                    severity=severity,
                    confidence="TENTATIVE",
                    category="Mobile Security",
                    description=(
                        f"{finding.get('description') or finding['title']}\n"
                        "MobSF static-analysis output — candidate only; "
                        "confirm the code path in the app before reporting."),
                    evidence=evidence_lines,
                    evidence_refs=[evidence_id],
                    asset_keys=[f"mobile_app:{file_hash}"],
                    remediation=(
                        "Review the reported manifest/code fact and remediate "
                        "it in the mobile build before release."),
                    verified=False,
                )
                candidates += 1

        self.state.add_asset(
            "mobsf_scan",
            f"mobsf_scan:{self.domain}",
            self.domain,
            confidence="FIRM",
            sources=[self.id],
            attrs={"artifacts_scanned": scanned,
                   "candidates": candidates},
        )
        self.state.complete_module(self.id)
        self.log(f"MobSF static analysis: {scanned} artifact(s), "
                 f"{candidates} candidate finding(s)")
        return "done"

    def _cfg(self) -> dict:
        cfg = self.config.get("modules", {}).get(self.id, {})
        return cfg if isinstance(cfg, dict) else {}
