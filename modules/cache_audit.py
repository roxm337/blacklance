"""Stage 4: Web cache poisoning probe.

A cache serves one stored response to many users. If the application reflects
an *unkeyed* request input — a header the cache ignores when computing its key
— into a cacheable response, an attacker poisons that cached entry for every
subsequent visitor (redirect to attacker host, injected script, broken page).

The check is the PortSwigger methodology, made black-box-safe:
  1. baseline GET — record what the response reflects and whether it is
     cacheable (Cache-Control, Age, X-Cache, CDN cache headers).
  2. resend with an unkeyed header (X-Forwarded-Host/Scheme/…) carrying a
     unique marker.
  3. a finding fires only when the *unique marker* comes back in the body or a
     redirect target AND the response is cacheable — reflection alone is not
     poisoning, and a cacheable-but-unreflected response is not either.

Every probe is a GET; nothing is actually left poisoned (the marker host does
not resolve), and the module does not hammer — a handful of headers once.
"""

import re
import uuid

from core.site_profile import get_profile
from core.validators import inject_param
from modules.base import BaseModule
from tools.external import tool_available, wcvs_scan
from tools.wrappers import curl, curl_with_status

# Unkeyed inputs a cache commonly ignores but an app commonly trusts.
UNKEYED_HEADERS = (
    "X-Forwarded-Host",
    "X-Forwarded-Scheme",
    "X-Forwarded-Server",
    "X-Host",
    "X-Forwarded-Port",
    "X-Original-URL",
)

# Header substrings that mark a response as cache-served/cacheable.
_CACHE_SIGNALS = (
    "x-cache", "age:", "cf-cache-status", "x-vercel-cache", "x-drupal-cache",
    "x-proxy-cache", "x-varnish", "cache-control: public",
    "cache-control: max-age", "cache-control: s-maxage",
)


def cacheable_signals(headers_text: str) -> list:
    """Cache indicators present in a response's headers (lowercased hits)."""
    low = (headers_text or "").lower()
    return [s for s in _CACHE_SIGNALS if s in low]


# WCVS report techniques our own marker oracle can independently reproduce.
_HEADER_TECHNIQUES = frozenset({"Headers", "Forward/Host Headers"})
_PARAM_TECHNIQUES = frozenset({"Parameters"})
_HEADER_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,63}$")
_PARAM_NAME_RE = re.compile(r"^[A-Za-z0-9_.\[\]-]{1,64}$")


def candidate_vectors(technique: str, identifier: str) -> list:
    """Map a WCVS (technique, identifier) pair to (kind, name) probes.

    WCVS encodes identifiers as `header X-Forwarded-Host`,
    `parameter q`, or a bare header list joined with ` and `. Techniques the
    marker oracle cannot reproduce (CSS, DOS, smuggling, response splitting)
    return [] and stay unproven evidence, never a finding.
    """
    raw = str(identifier or "").strip()
    if not raw or raw.lower() == "n/a" or "response splitting" in raw.lower():
        return []
    if technique in _HEADER_TECHNIQUES:
        if raw.lower().startswith("header "):
            raw = raw[7:].strip()
        names = [n.strip() for n in re.split(r"\s+and\s+", raw) if n.strip()]
        return [("header", n) for n in names if _HEADER_NAME_RE.match(n)]
    if technique in _PARAM_TECHNIQUES:
        if raw.lower().startswith("parameter "):
            raw = raw[10:].strip()
        if _PARAM_NAME_RE.match(raw):
            return [("parameter", raw)]
    return []


class CacheAudit(BaseModule):
    id = "cache_audit"
    name = "Web Cache Poisoning Probe"
    stage = 4
    detectability = "low"
    depends_on = ["tech_detection"]

    async def run(self) -> str:
        cfg = self._cfg()
        if cfg.get("enabled", True) is False:
            self.state.skip_module(self.id, "disabled in config")
            return "skipped"

        base = self.base_url
        self._profile = await self._baseline(base)

        targets = self._targets(base)
        tested = 0
        for url in targets[:8]:
            if self.should_stop(reserve=8):
                break
            tested += 1
            await self._probe(url)

        # WCVS is a candidate generator only. Every hit it returns is
        # re-proven with our own marker-and-cacheable oracle; tool output is
        # never filed. Bounded to the configured number of targets, crawler
        # off.
        wcvs_candidates = 0
        if cfg.get("wcvs", True) is not False:
            if not tool_available("wcvs"):
                self.log("wcvs not installed — native cache probes only")
            else:
                try:
                    wcvs_limit = int(cfg.get("wcvs_max_targets", 1))
                except (TypeError, ValueError):
                    wcvs_limit = 1
                for url in targets[:max(0, wcvs_limit)]:
                    if self.should_stop(reserve=10):
                        break
                    wcvs_candidates += len(await self._wcvs_sweep(url))

        self.state.complete_module(self.id)
        self.log(f"Cache poisoning probe: {tested} URL(s)"
                 + (f", {wcvs_candidates} wcvs candidate(s)"
                    if wcvs_candidates else ""))
        return "done"

    def _targets(self, base: str) -> list:
        urls = [base]
        for atype in ("webapp", "url"):
            for asset in self.state.get_assets_by_type(atype):
                v = str(asset.get("value", "")).strip()
                if v.startswith(("http://", "https://")) and v not in urls:
                    urls.append(v)
        return urls

    async def _baseline(self, base: str):
        async def fetch(path: str):
            r = await curl_with_status(base.rstrip("/") + path,
                                       follow_redirects=True)
            return (r.get("status", 0), r.get("body", "") or "",
                    r.get("content_type", "") or "")
        try:
            return await get_profile(base, fetch)
        except Exception:  # noqa: BLE001
            return None

    async def _probe(self, url: str) -> bool:
        signals = await self._cache_signals(url)
        if not signals:
            return False  # not cacheable → poisoning does not persist

        for header in UNKEYED_HEADERS:
            if self.should_stop(reserve=6):
                break
            reflected_in = await self._send_marker(url, header=header)
            if not reflected_in:
                continue
            self._file_poisoning(url, "header", header, reflected_in, signals)
            return True  # one confirmed vector per URL is enough
        return False

    async def _cache_signals(self, url: str) -> list:
        """Cache indicators from a baseline GET (empty = not cacheable)."""
        try:
            base_resp = await curl(url, output="full", timeout=12)
        except Exception:  # noqa: BLE001
            return []
        return cacheable_signals(str(base_resp.get("headers", "")))

    async def _send_marker(self, url: str, header: str = "",
                           param: str = "") -> str:
        """Send a unique marker via one header or param; return where it
        came back ("redirect Location" / "response body") or ""."""
        marker = f"wcp{uuid.uuid4().hex[:10]}.example"
        if param:
            target = inject_param(url, param, marker)
            headers = {}
        else:
            target = url
            headers = {header: marker} if header else {}
        try:
            resp = await curl(target, output="full", timeout=12,
                              headers=headers)
        except Exception:  # noqa: BLE001
            return ""
        body = resp.get("body", "") or ""
        headers_text = str(resp.get("headers", ""))
        for line in headers_text.splitlines():
            if line.lower().startswith("location:"):
                if marker in line.split(":", 1)[1]:
                    return "redirect Location"
                break
        if marker in body:
            return "response body"
        return ""

    def _file_poisoning(self, url: str, kind: str, identifier: str,
                        reflected_in: str, signals: list,
                        source: str = "native") -> None:
        noun = "header" if kind == "header" else "parameter"
        self.state.add_finding(
            title=f"Web cache poisoning via unkeyed {noun}",
            severity="HIGH", confidence="FIRM",
            category="Security Misconfiguration",
            description=f"The response reflects the unkeyed request {noun} "
                        f"{identifier} into the {reflected_in}, and the response "
                        f"is cacheable ({', '.join(signals[:3])}). An "
                        f"attacker can poison the shared cache entry for "
                        f"every visitor of this URL.",
            evidence=[f"URL: {url}",
                      f"{identifier}: <marker> reflected in {reflected_in}",
                      f"cache signals: {', '.join(signals[:4])}"],
            remediation="Do not reflect forwarding headers into responses; "
                        "include them in the cache key or strip them at the "
                        "edge; set Cache-Control: private where appropriate.",
            asset_keys=[f"webapp:{self.base_url}"],
            verification={"method": f"cache_poison_unkeyed_{noun}",
                          "url": url, noun: identifier,
                          "source": source})

    async def _wcvs_sweep(self, url: str) -> list:
        """Run WCVS as a candidate generator, then re-prove every hit.

        Candidates that our marker oracle independently reproduces become
        findings (source `wcvs_reproved`); the rest stay recorded as
        unproven evidence. WCVS output alone never files a finding.
        """
        cfg = self._cfg()
        try:
            timeout = int(cfg.get("wcvs_timeout", 300) or 300)
        except (TypeError, ValueError):
            timeout = 300
        try:
            result = await wcvs_scan(url, timeout=timeout)
        except Exception as exc:  # noqa: BLE001
            self.log(f"wcvs failed on {url}: {exc}")
            return []
        candidates = result.get("results") or []
        reproven = 0
        unproven = []
        for candidate in candidates[:20]:
            if self.should_stop(reserve=8):
                break
            if await self._reprove_candidate(url, candidate):
                reproven += 1
            else:
                unproven.append(candidate)
        self.state.add_evidence(
            self.id, "wcvs", url,
            {"results": candidates,
             "reproven_by_oracle": reproven,
             "unproven": unproven,
             "report_file": result.get("report_file", ""),
             "report_found": result.get("report_found", False),
             "exit_code": result.get("exit_code"),
             "error": result.get("error")},
        )
        self.log(f"  wcvs candidates on {url}: {len(candidates)} "
                 f"({reproven} re-proven)")
        return candidates

    async def _reprove_candidate(self, url: str, candidate: dict) -> bool:
        target = str(candidate.get("url") or "").strip()
        if not target.startswith(("http://", "https://")):
            target = url
        vectors = candidate_vectors(
            str(candidate.get("technique") or ""),
            str(candidate.get("identifier") or ""),
        )
        if not vectors:
            return False
        signals = await self._cache_signals(target)
        if not signals:
            return False
        for kind, name in vectors:
            if self.should_stop(reserve=6):
                return False
            reflected_in = await self._send_marker(
                target,
                header=name if kind == "header" else "",
                param=name if kind == "parameter" else "")
            if not reflected_in:
                continue
            self._file_poisoning(
                target, kind, name, reflected_in, signals,
                source="wcvs_reproved")
            return True
        return False

    def _cfg(self) -> dict:
        cfg = self.config.get("modules", {}).get(self.id, {})
        return cfg if isinstance(cfg, dict) else {}
