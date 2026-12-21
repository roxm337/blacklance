"""Stage 4: Nuclei vulnerability scan with technology-targeted templates."""

import re
import time

from core.nuclei_template_audit import audit_template_file
from modules.base import BaseModule
from tools.external import (nuclei_scan, nuclei_templates_info,
                            nuclei_update_templates, tool_available)


CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)

SEVERITY_MAP = {
    "INFO": "INFO",
    "LOW": "LOW",
    "MEDIUM": "MEDIUM",
    "HIGH": "HIGH",
    "CRITICAL": "CRITICAL",
}

# Tags to always run (passive/low-noise)
BASE_TAGS = ["osint", "exposure", "misconfiguration", "token-spray", "default-login"]

# Highest-signal, fastest tags first. A run that is cut short by the module
# deadline keeps the credential/exposure batches instead of dying inside one
# giant invocation with zero findings to show for it.
TAG_BATCHES = [
    ["token-spray", "default-login"],
    ["osint"],
    ["exposure"],
    ["misconfiguration"],
]

# Tags to run when specific tech is detected
TECH_TAG_MAP = {
    "WordPress": ["wordpress", "wp-plugin", "wp-theme"],
    "Joomla": ["joomla"],
    "Drupal": ["drupal"],
    "Spring Boot": ["springboot", "actuator"],
    "Jenkins": ["jenkins"],
    "GitLab": ["gitlab"],
    "Kibana": ["kibana", "elastic"],
    "Grafana": ["grafana"],
    "Jupyter": ["jupyter"],
    "Exchange": ["exchange"],
    "Citrix": ["citrix"],
    "Fortinet": ["fortinet"],
    "VMware": ["vmware"],
    "Kubernetes": ["kubernetes", "k8s"],
    "Docker": ["docker"],
    "Apache": ["apache"],
    "Nginx": ["nginx"],
    "IIS": ["iis"],
    "PHP": ["php"],
    "Laravel": ["laravel"],
    "Next.js": ["nextjs"],
    "Django": ["django"],
    "Rails": ["rails", "ruby"],
    "Express": ["nodejs", "express"],
    "ASP.NET": ["aspnet", "iis"],
    "Angular": ["angular"],
    "Vue.js": ["vuejs"],
}


class NucleiScan(BaseModule):
    id = "nuclei_scan"
    name = "Nuclei Vulnerability Scan"
    stage = 5
    detectability = "high"
    depends_on = ["tech_detection"]
    active = True

    async def run(self) -> str:
        self.log("Running authorized nuclei scan...")
        if not tool_available("nuclei"):
            self.state.skip_module(self.id, "nuclei not installed")
            return "skipped"

        nuclei_cfg = self._cfg()
        template_info = await self._template_freshness(nuclei_cfg)

        target_url = self.base_url
        rate_limit = self.config.get("rate_limits", {}).get("scan", {}).get("per_minute", 10)

        # Determine technology-specific tags from detected tech
        webapp_assets = self.state.get_assets_by_type("webapp")
        detected_tech = set()
        for asset in webapp_assets:
            attrs = asset.get("attrs", {})
            cms = attrs.get("cms", "")
            server = attrs.get("server", "")
            vendor_products = attrs.get("vendor_products", [])
            framework = attrs.get("framework", "")
            for tech_name in [cms, server, framework] + vendor_products:
                if tech_name:
                    detected_tech.add(str(tech_name).split(" ")[0])
        # The tech playbook fingerprints stacks precisely (Next.js, Django,
        # Rails, Spring Boot…) — use its labels so nuclei runs the right
        # templates even when the coarse webapp attrs missed the framework.
        for stack in self.state.get_assets_by_type("tech_stack"):
            for label in (stack.get("attrs", {}) or {}).get("labels", []) or []:
                detected_tech.add(str(label))

        # Build tag list. Do not add the broad "cve" tag to first-pass scans;
        # it creates a very large template run. Use detected tech tags first.
        tech_tags = []
        for tech, tags in TECH_TAG_MAP.items():
            if any(tech.lower() in dt.lower() for dt in detected_tech):
                self.log(f"  Adding tags for {tech}: {tags}")
                tech_tags.extend(tags)
        tech_tags = sorted(set(tech_tags))

        groups = [list(batch) for batch in TAG_BATCHES]
        if tech_tags:
            groups.append(tech_tags)

        # Time-box: the orchestrator kills the module at its deadline and
        # anything buffered in memory dies with it, so findings land per
        # batch and the run stops while there is still time to write them.
        try:
            deadline = float(self.config.get("module_timeout", 300) or 300)
        except (TypeError, ValueError):
            deadline = 300.0
        nuclei_cfg = self._cfg()
        max_seconds = nuclei_cfg.get("max_seconds")
        try:
            max_seconds = float(max_seconds) if max_seconds else deadline - 60.0
        except (TypeError, ValueError):
            max_seconds = deadline - 60.0
        batch_cap = nuclei_cfg.get("batch_seconds", 150)
        try:
            batch_cap = float(batch_cap or 150)
        except (TypeError, ValueError):
            batch_cap = 150.0
        started = time.monotonic()
        stop_at = started + max(60.0, max_seconds)

        seen = set()
        all_matches = []
        low_info_all = []
        finding_counts = {}
        tags_used = []
        for position, group in enumerate(groups):
            remaining = stop_at - time.monotonic()
            batches_left = len(groups) - position
            if remaining < 40:
                self.log(f"  Time-box hit with {batches_left} tag group(s) "
                         f"unrun ({remaining:.0f}s left) — keeping what landed")
                break
            batch_timeout = max(40.0, min(batch_cap, (remaining - 20.0) / batches_left))
            self.log(f"  Batch {position + 1}/{len(groups)} tags "
                     f"{','.join(group)} (timeout {batch_timeout:.0f}s)...")
            try:
                result = await nuclei_scan(
                    target_url,
                    rate_limit=rate_limit,
                    timeout=int(batch_timeout),
                    tags=group,
                    severity=["low", "medium", "high", "critical"],
                )
            except Exception as exc:
                self.log(f"  Batch {','.join(group)} raised: {exc} — continuing")
                continue
            batch_matches = result.get("results", []) or []
            if result.get("error") == "timeout" and not batch_matches:
                self.log(f"  Batch {','.join(group)} timed out with no "
                         "matches — continuing with the next batch")
                continue
            fresh = []
            for match in batch_matches:
                key = (match.get("template_id", ""), match.get("matched_at", ""))
                if key not in seen:
                    seen.add(key)
                    fresh.append(match)
            if not fresh:
                continue
            tags_used.extend(group)
            all_matches.extend(fresh)
            low_info_all.extend(
                await self._record_matches(fresh, finding_counts, target_url,
                                           group, detected_tech, rate_limit))

        # Targeted per-CVE pass: a CVE already attached to a finding (version
        # correlation, KEV intel, validator output) gets its own template run
        # by id. The broad "cve" tag pass below scans thousands of unrelated
        # templates; this one runs the handful that can actually match.
        if self._cfg().get("per_cve", True):
            low_info_all.extend(
                await self._per_cve_pass(target_url, rate_limit, stop_at,
                                         seen, finding_counts, detected_tech))

        if self._allow_full_cve_pass(target_url, webapp_assets):
            remaining = stop_at - time.monotonic()
            if remaining > 150:
                cve_timeout = int(min(600, remaining - 45))
                self.log(f"  Confirmed apex CVE scan enabled "
                         f"(timeout {cve_timeout}s)")
                try:
                    result = await nuclei_scan(
                        target_url,
                        rate_limit=rate_limit,
                        timeout=cve_timeout,
                        tags=["cve"],
                        severity=["medium", "high", "critical"],
                    )
                except Exception as exc:
                    self.log(f"  CVE batch raised: {exc}")
                    result = {"results": []}
                cve_matches = result.get("results", []) or []
                fresh = []
                for match in cve_matches:
                    key = (match.get("template_id", ""), match.get("matched_at", ""))
                    if key not in seen:
                        seen.add(key)
                        fresh.append(match)
                if fresh:
                    tags_used.append("cve")
                    all_matches.extend(fresh)
                    low_info_all.extend(
                        await self._record_matches(fresh, finding_counts,
                                                   target_url, ["cve"],
                                                   detected_tech, rate_limit))
            else:
                self.log(f"  Skipping CVE pass: only {remaining:.0f}s left in "
                         "the time-box")

        # One consolidated LOW/INFO appendix, not one per batch: per-batch
        # summaries share a title and would otherwise merge with a stale
        # count while the evidence kept growing underneath it.
        if low_info_all:
            summary_evidence = self.state.add_evidence(
                self.id, "nuclei", target_url,
                {"target": target_url, "tags_used": sorted(set(tags_used)),
                 "low_info_matches": len(low_info_all)},
            )
            self.state.add_finding(
                title=f"Nuclei: {len(low_info_all)} Low/Info Matches",
                severity="LOW",
                confidence="FIRM",
                category="Vulnerability Scan",
                description=(f"Nuclei found {len(low_info_all)} "
                             "low/informational matches."),
                evidence=[
                    f"{m.get('template_id')}: {m.get('matched_at')}"
                    for m in low_info_all[:30]
                ],
                evidence_refs=[summary_evidence],
                remediation="Review low/info findings for false positive triage.",
                asset_keys=[f"webapp:{target_url}"],
            )
            finding_counts["LOW"] = finding_counts.get("LOW", 0) + 1

        self.state.add_asset(
            "nuclei_scan",
            f"nuclei:{self.domain}",
            self.domain,
            confidence="CONFIRMED",
            sources=["nuclei"],
            attrs={
                "total_matches": len(all_matches),
                "by_severity": finding_counts,
                "tags_used": sorted(set(tags_used)),
                "detected_tech": sorted(detected_tech),
                "templates_dir": template_info.get("dir", ""),
                "templates_count": template_info.get("templates", 0),
                "templates_age_days": template_info.get("age_days"),
                "templates_refreshed": template_info.get("refreshed", False),
            },
        )
        self.state.complete_module(self.id)
        self.log(
            f"nuclei: {len(all_matches)} matches — "
            + " | ".join(f"{sev}:{cnt}" for sev, cnt in sorted(finding_counts.items()))
        )
        return "done"

    def _candidate_cves(self) -> list:
        """CVE ids already attached to a finding, for targeted template runs."""
        found = set()
        for finding in (self.state.findings or {}).get("findings", []) or []:
            blob = " ".join(str(item) for item in [
                finding.get("title", ""),
                finding.get("description", ""),
                *(finding.get("evidence") or []),
            ])
            found.update(m.group(0).upper() for m in CVE_RE.finditer(blob))
            for cve in (finding.get("intelligence") or {}).get("cves") or []:
                if CVE_RE.match(str(cve)):
                    found.add(str(cve).upper())
        return sorted(found)

    @staticmethod
    def _match_intel(match: dict, intel_by_cve: dict | None) -> dict | None:
        found = CVE_RE.search(str(match.get("template_id", "") or ""))
        if not found:
            return None
        cve = found.group(0).upper()
        intel = dict((intel_by_cve or {}).get(cve) or {})
        cves = list(intel.get("cves") or [])
        if cve not in cves:
            cves.append(cve)
        intel["cves"] = cves
        return intel

    async def _per_cve_pass(self, target_url: str, rate_limit: int,
                            stop_at: float, seen: set, finding_counts: dict,
                            detected_tech: set) -> list:
        """Run the templates that name a CVE we already have a reason to test."""
        cfg = self._cfg()
        candidates = self._candidate_cves()
        if not candidates:
            return []
        try:
            limit = int(cfg.get("per_cve_max", 0) or 0)
            per_seconds = int(cfg.get("per_cve_seconds", 90) or 90)
        except (TypeError, ValueError):
            limit, per_seconds = 0, 90
        if limit > 0:
            candidates = candidates[:limit]
        self.log(f"  Per-CVE pass: {', '.join(candidates)}")

        intel_by_cve = {}
        try:
            from modules.exploit_lookup import kev_lookup_cves
            for cve, entry in (await kev_lookup_cves(
                    candidates, self.config)).items():
                intel_by_cve[cve] = {"kev": True, "cve": cve,
                                     "kev_name": entry.get("name", "")}
        except Exception as exc:  # KEV is an enrichment, never a blocker
            self.log(f"  Per-CVE KEV lookup failed: {exc}")

        low_info = []
        for cve in candidates:
            remaining = stop_at - time.monotonic()
            if remaining < 45:
                self.log(f"  Per-CVE pass stopped at {cve}: time-box")
                break
            timeout = int(max(30, min(per_seconds, remaining - 20)))
            try:
                result = await nuclei_scan(
                    target_url,
                    rate_limit=rate_limit,
                    timeout=timeout,
                    ids=[cve],
                    severity=["low", "medium", "high", "critical"],
                )
            except Exception as exc:
                self.log(f"  Per-CVE {cve} raised: {exc}")
                continue
            fresh = []
            for match in result.get("results", []) or []:
                key = (match.get("template_id", ""), match.get("matched_at", ""))
                if key not in seen:
                    seen.add(key)
                    fresh.append(match)
            if not fresh:
                continue
            low_info.extend(await self._record_matches(
                fresh, finding_counts, target_url, [f"cve:{cve}"],
                detected_tech, rate_limit, intel_by_cve=intel_by_cve))
        return low_info

    async def _record_matches(self, matches: list, finding_counts: dict,
                                target_url: str, tags: list, detected_tech: set,
                                rate_limit: int,
                                intel_by_cve: dict | None = None) -> list:
        """Persist one batch of matches as evidence + findings immediately.

        Findings land per batch rather than at the end of the run, so a
        module deadline kills at most the in-flight batch instead of the
        whole scan. Returns the batch's LOW/INFO matches: those accumulate
        into a single appendix at the end of the run.
        """
        evidence_id = self.state.add_evidence(
            self.id,
            "nuclei",
            target_url,
            {
                "target": target_url,
                "tags_used": list(tags),
                "detected_tech": sorted(detected_tech),
                "total_matches": len(matches),
            },
        )

        validated = 0
        for match in matches:
            severity = SEVERITY_MAP.get(str(match.get("severity", "INFO")).upper(), "INFO")
            finding_counts[severity] = finding_counts.get(severity, 0) + 1
            intelligence = self._match_intel(match, intel_by_cve)

            # Create individual findings for HIGH/CRITICAL
            if severity in ("HIGH", "CRITICAL"):
                template_severity = severity
                confirmed, validation_note = (False, "")
                template_audit = None
                if self._cfg().get("template_audit", True) is not False:
                    template_path = str(match.get("template_path") or "")
                    if template_path:
                        template_audit = audit_template_file(template_path)
                weak_template = bool(template_audit
                                     and template_audit.get("weak"))
                if weak_template:
                    rules = ", ".join(
                        w.get("rule", "") for w in
                        template_audit.get("warnings", []))
                    validation_note = f"weak matcher audit: {rules}"
                elif validated < 5:
                    validated += 1
                    confirmed, validation_note = await self._revalidate_match(
                        match, rate_limit)
                # Only a template that fired twice independently keeps its
                # claimed HIGH/CRITICAL severity. A single scanner match is a
                # candidate and is downgraded to MEDIUM.
                effective_severity = (template_severity if confirmed
                                      else "MEDIUM")
                description = (
                    f"Nuclei template {match.get('template_id')} matched at "
                    f"{match.get('matched_at')}"
                    f"{' twice independently' if confirmed else ''}."
                )
                if weak_template:
                    description += (
                        " Weak matcher audit flagged this template; it was "
                        "not promoted to CONFIRMED and stays a candidate.")
                elif not confirmed:
                    description += (
                        " Single scanner match — downgraded to MEDIUM "
                        "until independently confirmed.")
                evidence = [
                    f"Template: {match.get('template_id')}",
                    f"Matched: {match.get('matched_at')}",
                    f"Type: {match.get('type', 'http')}",
                    f"Revalidation: {validation_note}",
                ]
                if template_audit and template_audit.get("warnings"):
                    evidence.append(
                        "Template audit: " + "; ".join(
                            f"{w.get('rule')}: {w.get('message')}"
                            for w in template_audit.get("warnings", [])))
                if match.get("template_path"):
                    evidence.append(f"Template path: {match['template_path']}")
                if match.get("curl_command"):
                    evidence.append(f"Curl: {match['curl_command'][:200]}")
                self.state.add_finding(
                    title=(f"Nuclei [{template_severity}"
                           f"{'' if confirmed else ' candidate'}]: "
                           f"{match.get('name') or match.get('template_id')}"),
                    severity=effective_severity,
                    confidence="CONFIRMED" if confirmed else "FIRM",
                    category="Vulnerability Scan",
                    description=description,
                    evidence=evidence,
                    evidence_refs=[evidence_id],
                    remediation="Review matched template, validate exploitability, apply vendor fix.",
                    asset_keys=[f"webapp:{target_url}"],
                    verified=confirmed,
                    verification={"method": "nuclei_template_rerun",
                                  "template": match.get("template_id", ""),
                                  "url": match.get("matched_at", "")}
                    if confirmed else {},
                    intelligence=intelligence,
                )
            elif severity == "MEDIUM":
                self.state.add_finding(
                    title=f"Nuclei [MEDIUM]: {match.get('name') or match.get('template_id')}",
                    severity="MEDIUM",
                    confidence="FIRM",
                    category="Vulnerability Scan",
                    description=f"Template {match.get('template_id')} matched {match.get('matched_at')}.",
                    evidence=[
                        f"Template: {match.get('template_id')}",
                        f"Matched: {match.get('matched_at')}",
                    ],
                    evidence_refs=[evidence_id],
                    remediation="Review and remediate according to template description.",
                    asset_keys=[f"webapp:{target_url}"],
                    intelligence=intelligence,
                )

        # LOW/INFO matches accumulate for one end-of-run appendix.
        return [m for m in matches
                if SEVERITY_MAP.get(str(m.get("severity", "INFO")).upper())
                in ("LOW", "INFO")]

    async def _revalidate_match(self, match: dict, rate_limit: int
                                ) -> tuple:
        """Re-run one template against one URL: same template-id firing
        twice independently is confirmation; anything else stays FIRM
        with the reason recorded. Capped by the caller (5 per batch)."""
        template_id = str(match.get("template_id", "") or "")
        target = str(match.get("matched_at", "") or "")
        if not template_id or not target:
            return False, "missing template or target, skipped"
        try:
            result = await nuclei_scan(
                target,
                rate_limit=rate_limit,
                timeout=120,
                templates=template_id,
                severity=[str(match.get("severity", "high")).lower()],
            )
        except Exception as exc:
            return False, f"re-run raised: {exc}"
        for rerun in result.get("results", []) or []:
            if str(rerun.get("template_id", "")) == template_id:
                return True, (f"template {template_id} matched again at "
                               f"{rerun.get('matched_at', target)}")
        return False, (f"template {template_id} did not re-fire "
                       f"({result.get('error') or 'no match'})")

    def _cfg(self) -> dict:
        cfg = self.config.get("modules", {}).get(self.id, {})
        return cfg if isinstance(cfg, dict) else {}

    def _allow_full_cve_pass(self, target_url: str, webapp_assets: list[dict]) -> bool:
        nuclei_cfg = self._cfg()
        if nuclei_cfg.get("full_cve") is False:
            return False
        if nuclei_cfg.get("full_cve_on_confirmed_apex", True) is False:
            return False
        for asset in webapp_assets:
            if asset.get("value") == target_url and asset.get("confidence") == "CONFIRMED":
                return True
        return False

    async def _template_freshness(self, nuclei_cfg: dict) -> dict:
        """Report template age; refresh first only when asked.

        Templates freeze at image build, so a month-old image scans
        with a month-old CVE list and nothing says so. The age lands
        in evidence either way; a stale set logs a warning, not a
        finding — old templates miss things, they do not invent them.
        Refresh is opt-in: it downloads hundreds of megabytes and
        phones home to GitHub, which some engagements do not want.
        """
        info = await nuclei_templates_info()
        if not info.get("available", True):
            self.log("  templates: status unknown "
                     f"({info.get('error', 'nuclei missing')})")
            return info
        try:
            max_age = float(nuclei_cfg.get("max_age_days", 30) or 30)
        except (TypeError, ValueError):
            max_age = 30.0
        if nuclei_cfg.get("update_templates") is True:
            self.log("  templates: refresh requested, updating...")
            try:
                updated = await nuclei_update_templates(timeout=600)
            except Exception as exc:
                self.log(f"  templates: refresh failed: {exc}")
                updated = {"available": False}
            if updated.get("available", True) and \
                    updated.get("exit_code", 0) == 0:
                info = await nuclei_templates_info()
                info["refreshed"] = True
                self.log(f"  templates: refreshed "
                         f"({info.get('templates', 0)} templates)")
            else:
                self.log("  templates: refresh failed, scanning with "
                         "what is installed")
        age = info.get("age_days")
        if age is not None and age > max_age:
            self.log(f"  templates: {age:.0f} days old "
                     f"(>{max_age:.0f}d) — CVE coverage is stale; set "
                     f"nuclei.update_templates: true or rebuild the image")
        else:
            self.log(f"  templates: {info.get('templates', 0)} installed, "
                     f"age {age if age is not None else '?'} days")
        return info
