"""Stage 5: Insecure deserialization — sink detection and pickle execution.

Two active paths, both proof-based:

  * discovered serialized values — query values already present in crawled
    URLs/assets that parse as PHP, Python pickle, Java or .NET streams are
    tampered structurally; only a parser-specific error that reproduces twice
    becomes a finding. Python pickle candidates are then escalated to a
    timing proof: a pickle whose `__reduce__` runs `sleep` must cost seconds
    over its zero-second control twice.
  * suspicious parameter names — parameters named like serialized state
    (`data`, `payload`, `session`, `viewstate`, ...) receive benign PHP,
    Python and Java serialized values, then corrupted copies. A sink is only
    reported when the tampered copy produces the parser error and the benign
    value does not.

No gadget is generated and no data is read or written; the only code executed
on a vulnerable target is the local `sleep` used as the timing canary.
"""

from __future__ import annotations

import base64
import pickle
import time
from urllib.parse import parse_qsl, urlparse

from actions.web.deserialization import (
    _maybe_b64,
    format_of,
    probe_deserialize_detect,
    probe_pickle_rce,
)
from core.auth_harness import AuthHarness
from core.probe_targets import iter_probe_points, point_request
from modules.base import BaseModule
from tools.wrappers import curl


SUSPICIOUS_PARAMS = frozenset({
    "data", "payload", "state", "session", "token", "auth", "object", "obj",
    "serialized", "serialized_data", "pickle", "viewstate", "__viewstate",
    "prefs", "profile", "remember", "cookie", "blob", "msg", "message",
    "record", "item", "doc", "document", "body", "params", "arguments",
})

_JAVA_SEED = base64.b64encode(
    b"\xac\xed\x00\x05\x74\x00\x03bhs").decode()
_PHP_SEED = 'a:1:{s:5:"probe";s:3:"bhs";}'
_PY_SEED = base64.b64encode(
    pickle.dumps({"probe": "bhs"}, protocol=4)).decode()

BENIGN_SEEDS = (
    ("php", _PHP_SEED),
    ("python", _PY_SEED),
    ("java", _JAVA_SEED),
)


class DeserializationScan(BaseModule):
    id = "deserialization_scan"
    name = "Insecure Deserialization Scan"
    stage = 5
    detectability = "high"
    depends_on = ["parameter_discovery"]
    active = True

    async def run(self) -> str:
        cfg = self._cfg()
        if cfg.get("enabled", True) is False:
            self.state.skip_module(self.id, "disabled in config")
            return "skipped"

        try:
            max_points = int(cfg.get("max_points", 0) or 0)
        except (TypeError, ValueError):
            max_points = 0
        try:
            max_fingerprint = int(
                cfg.get("max_fingerprint_points", 12) or 12)
        except (TypeError, ValueError):
            max_fingerprint = 12
        try:
            sleep_seconds = float(cfg.get("sleep_seconds", 6) or 6)
        except (TypeError, ValueError):
            sleep_seconds = 6.0
        pickle_rce = cfg.get("pickle_rce", True) is not False
        fingerprint = cfg.get("fingerprint_params", True) is not False
        require_identity = cfg.get("require_identity", False) is True

        discovered = self._discovered_candidates()
        if max_points > 0:
            discovered = discovered[:max_points]
        fingerprint_points = (
            self._fingerprint_points(max_fingerprint) if fingerprint else [])
        if not discovered and not fingerprint_points:
            self.state.skip_module(
                self.id, "no serialized values or suspicious parameters")
            return "skipped"

        try:
            _guard_deadline = float(
                self.config.get("module_timeout", 300) or 300)
        except (TypeError, ValueError):
            _guard_deadline = 300.0
        _stop_at = time.monotonic() + max(60.0, _guard_deadline - 30.0)

        identity = await self._primary_identity()
        if identity is None and require_identity:
            self.state.skip_module(
                self.id, "require_identity is true but no verified identity")
            return "skipped"
        identity_name = identity.name if identity is not None else None
        identity_headers = (
            dict(identity.request_headers() or {})
            if identity is not None else {})

        reported = 0
        tested_points = set()
        for candidate in discovered:
            if time.monotonic() >= _stop_at:
                break
            point = candidate["point"]
            tested_points.add(self._point_key(point))
            if await self._test_candidate(
                    point, candidate["value"], candidate["format"],
                    identity_name=identity_name,
                    identity_headers=identity_headers,
                    discovered=True, pickle_rce=pickle_rce,
                    sleep_seconds=sleep_seconds):
                reported += 1

        for point in fingerprint_points:
            if time.monotonic() >= _stop_at:
                break
            if self._point_key(point) in tested_points:
                continue
            for fmt, seed in BENIGN_SEEDS:
                if await self._test_candidate(
                        point, seed, fmt,
                        identity_name=identity_name,
                        identity_headers=identity_headers,
                        discovered=False, pickle_rce=pickle_rce,
                        sleep_seconds=sleep_seconds):
                    reported += 1
                    break

        self.state.complete_module(self.id)
        self.log(f"Deserialization: {reported} confirmed")
        return "done"

    def _cfg(self) -> dict:
        cfg = self.config.get("modules", {}).get(self.id, {})
        return cfg if isinstance(cfg, dict) else {}

    @staticmethod
    def _point_key(point: dict) -> tuple:
        return (str(point.get("url") or ""),
                str(point.get("param") or ""),
                str(point.get("method") or "GET").upper())

    async def _primary_identity(self):
        harness = AuthHarness(self.config)
        harness.mutations = self.state.mutations
        harness.adopt_discovered(self.state, log=self.log)
        try:
            identities = await harness.establish_all(self.base_url)
        except Exception:
            identities = []
        return identities[0] if identities else None

    def _discovered_candidates(self) -> list:
        """Find serialized values already present in crawled URLs/assets."""
        candidates = []
        seen = set()

        def add(url: str, param: str, value: str, method: str,
                json_body: list | None, source: str):
            value = str(value or "").strip()
            if not value or not url or not param:
                return
            fmt = format_of(_maybe_b64(value), value)
            if not fmt:
                return
            key = (url, param, method.upper(), value)
            if key in seen:
                return
            seen.add(key)
            point = {
                "url": url,
                "param": param,
                "method": method.upper(),
                "json_body": list(json_body or []),
                "source": source,
            }
            candidates.append({
                "point": point, "value": value, "format": fmt,
                "source": source,
            })

        for asset_type in ("url", "api_endpoint", "endpoint", "web_path",
                           "js_file", "parameter"):
            for asset in self.state.get_assets_by_type(asset_type):
                attrs = asset.get("attrs", {}) or {}
                asset_value = str(asset.get("value", "") or "").strip()
                if asset_type == "parameter":
                    url = str(attrs.get("url", "") or "").strip()
                    param = str(asset_value
                                or attrs.get("parameter", "") or "").strip()
                    if not url or not param:
                        continue
                    if url.startswith(("http://", "https://")) \
                            and not self.in_scope(url):
                        continue
                    method = str(attrs.get("method", "GET") or "GET")
                    for key in ("value", "sample", "example", "default"):
                        add(url, param, str(attrs.get(key) or ""), method,
                            [], f"parameter_{key}")
                    try:
                        query = urlparse(url).query
                    except ValueError:
                        query = ""
                    for name, value in parse_qsl(
                            query, keep_blank_values=True):
                        if name == param:
                            add(url, param, value, method, [],
                                "parameter_asset")
                    continue

                if not asset_value.startswith(("http://", "https://")):
                    continue
                if not self.in_scope(asset_value):
                    continue
                try:
                    query = urlparse(asset_value).query
                except ValueError:
                    continue
                method = str(attrs.get("method", "GET") or "GET")
                for name, value in parse_qsl(query, keep_blank_values=True):
                    add(asset_value, name, value, method, [], asset_type)
        return candidates

    def _fingerprint_points(self, limit: int) -> list:
        points = []
        for point in iter_probe_points(
                self.state, self.base_url, self.domain):
            method = str(point.get("method", "GET")).upper()
            param = str(point.get("param", "") or "").lower()
            if method not in ("GET", "POST", "PUT", "PATCH"):
                continue
            if param not in SUSPICIOUS_PARAMS:
                continue
            points.append(point)
            if limit > 0 and len(points) >= limit:
                break
        return points

    async def _test_candidate(self, point: dict, value: str, fmt_hint: str,
                              *, identity_name: str | None,
                              identity_headers: dict, discovered: bool,
                              pickle_rce: bool,
                              sleep_seconds: float) -> bool:
        url, param = point["url"], point["param"]
        method = str(point.get("method") or "GET").upper()
        location = point_request(point, value).get("location", "query")

        async def fetch(candidate: str, timeout: int = 15):
            req = point_request(point, candidate)
            headers = dict(req.get("headers") or {})
            if identity_headers:
                headers.update(identity_headers)
            kwargs = {
                "method": str(req.get("method") or "GET").upper(),
                "output": "full",
                "follow_redirects": False,
                "timeout": timeout,
            }
            if headers:
                kwargs["headers"] = headers
            if req.get("data"):
                kwargs["data"] = req["data"]
            if identity_name:
                kwargs["identity"] = identity_name
            start = time.monotonic()
            try:
                raw = await curl(req["url"], **kwargs)
            except Exception as exc:
                raw = {"status": 0, "body": "", "error": str(exc)}
            return time.monotonic() - start, raw

        detect = await probe_deserialize_detect(fetch, value)
        detected = bool(detect.get("confirmed"))
        detected_fmt = str(
            (detect.get("data") or {}).get("format") or fmt_hint)

        rce = None
        if (pickle_rce and detected_fmt == "python"
                and (discovered or detected)):
            rce = await probe_pickle_rce(
                fetch, value, sleep_seconds=sleep_seconds)
        if rce and rce.get("confirmed"):
            self._file_rce(url, param, method, location, identity_name,
                           rce, detected, detect)
            return True
        if detected:
            self._file_detection(url, param, method, location, identity_name,
                                 detect)
            return True
        return False

    def _base_evidence(self, url: str, param: str, method: str,
                       location: str, identity_name: str | None) -> list:
        evidence = [
            f"URL: {url}",
            f"Parameter: {param}",
            f"Method: {method}",
            f"Location: {location}",
        ]
        if identity_name:
            evidence.append(f"Identity: {identity_name}")
        return evidence

    def _file_detection(self, url: str, param: str, method: str,
                        location: str, identity_name: str | None,
                        outcome: dict) -> None:
        data = dict(outcome.get("data") or {})
        fmt = str(data.get("format") or "")
        tamper = str(data.get("tamper") or "")
        error = str(data.get("error") or "")
        evidence = self._base_evidence(
            url, param, method, location, identity_name)
        evidence.extend([
            f"Format: {fmt}",
            f"Tamper: {tamper}",
            f"Parser error: {error}",
        ])
        verification = {
            "method": "deserialization_parser_error",
            "url": url,
            "param": param,
            "method_http": method,
            "location": location,
            "format": fmt,
            "tamper": tamper,
            "deserializer_error": error,
            "identity": identity_name or "",
        }
        self.state.add_finding(
            title=f"Insecure Deserialization ({fmt}): {param}",
            severity="HIGH",
            confidence="CONFIRMED",
            category="Insecure Deserialization",
            description=(
                f"A structurally corrupted {fmt} serialized value on "
                f"{location} parameter {param} made the target return a "
                f"parser-specific deserialization error (`{error}`), while "
                "the untouched value did not. The parameter reaches a live "
                "deserializer."),
            evidence=evidence,
            remediation=(
                "Do not accept serialized objects from untrusted input. Use "
                "a data-only format such as JSON with a strict schema, or a "
                "signed/allowlisted deserializer with no gadget classes."),
            asset_keys=[f"url:{url}"],
            verified=True,
            verification=verification,
        )

    def _file_rce(self, url: str, param: str, method: str, location: str,
                  identity_name: str | None, outcome: dict,
                  detected: bool, detect: dict) -> None:
        data = dict(outcome.get("data") or {})
        control = data.get("control_seconds")
        probes = data.get("probe_seconds") or []
        evidence = self._base_evidence(
            url, param, method, location, identity_name)
        evidence.extend([
            "Format: python-pickle",
            f"Control: {control}s",
            f"Sleep probes: {probes}s",
        ])
        verification = {
            "method": "pickle_timing_differential",
            "url": url,
            "param": param,
            "method_http": method,
            "location": location,
            "format": "python-pickle",
            "control_seconds": control,
            "probe_seconds": probes,
            "deserialization_detected": detected,
            "identity": identity_name or "",
        }
        if detected:
            detected_data = dict(detect.get("data") or {})
            verification["deserializer_error"] = detected_data.get("error", "")
            evidence.append(
                f"Parser error: {detected_data.get('error', '')}")
        self.state.add_finding(
            title=f"Python Pickle Code Execution: {param}",
            severity="CRITICAL",
            confidence="CONFIRMED",
            category="Insecure Deserialization",
            description=(
                f"A pickle payload on {location} parameter {param} executed "
                f"a sleep canary: the sleeping pickle cost {probes} seconds "
                f"over the {control}s zero-second control and reproduced on "
                "a second probe. The target unpickles attacker-controlled "
                "data and executes object reducers."),
            evidence=evidence,
            remediation=(
                "Never unpickle untrusted input. Use JSON or another "
                "data-only format; if pickle is unavoidable, use a restricted "
                "unpickler with an explicit class allowlist."),
            asset_keys=[f"url:{url}"],
            verified=True,
            verification=verification,
        )
