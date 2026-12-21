"""Stage 5: LFI → code execution — log poisoning with computed proof.

`PathTraversal` proves file reads. This module escalates file-like parameters
to code execution using the same `web.lfi.rce` oracle as the chain action:

  1. the parameter must read `/etc/passwd` (POSIX or macOS format);
  2. a PHP arithmetic payload is written into an access log through the
     User-Agent header;
  3. the log is included through the same parameter and the target must
     return the computed product while the raw `<?php` source is absent.

A confirmed result is filed CRITICAL / CONFIRMED. `log_paths` can be set for
lab or custom log locations; the default covers common Apache/nginx paths.
"""

from __future__ import annotations

import time

from actions.web.rce import probe_lfi_rce
from core.auth_harness import AuthHarness
from core.probe_targets import iter_probe_points, point_request
from modules.base import BaseModule
from modules.path_traversal import _FILE_PARAMS
from tools.wrappers import curl


class LFIRCEScan(BaseModule):
    id = "lfi_rce_scan"
    name = "LFI to RCE Scan"
    stage = 5
    detectability = "high"
    depends_on = ["parameter_discovery"]
    active = True

    async def run(self) -> str:
        cfg = self._cfg()
        if cfg.get("enabled", True) is False:
            self.state.skip_module(self.id, "disabled in config")
            return "skipped"

        points = [
            p for p in iter_probe_points(
                self.state, self.base_url, self.domain)
            if str(p.get("method", "GET")).upper()
            in ("GET", "POST", "PUT", "PATCH")
            and str(p.get("param", "") or "").lower() in _FILE_PARAMS
        ]
        if not points:
            self.state.skip_module(self.id, "no file-like parameters")
            return "skipped"

        try:
            max_points = int(cfg.get("max_points", 20) or 20)
        except (TypeError, ValueError):
            max_points = 20
        if max_points > 0:
            points = points[:max_points]

        log_paths = cfg.get("log_paths")
        if not isinstance(log_paths, (list, tuple)) or not log_paths:
            log_paths = None

        try:
            _guard_deadline = float(
                self.config.get("module_timeout", 300) or 300)
        except (TypeError, ValueError):
            _guard_deadline = 300.0
        _stop_at = time.monotonic() + max(60.0, _guard_deadline - 30.0)

        identity = await self._primary_identity()
        if identity is None and cfg.get("require_identity", False) is True:
            self.state.skip_module(
                self.id, "require_identity is true but no verified identity")
            return "skipped"
        identity_name = identity.name if identity is not None else None
        identity_headers = (
            dict(identity.request_headers() or {})
            if identity is not None else {})

        reported = 0
        for point in points:
            if time.monotonic() >= _stop_at:
                break
            if await self._test_point(
                    point, log_paths=log_paths,
                    identity_name=identity_name,
                    identity_headers=identity_headers):
                reported += 1

        self.state.complete_module(self.id)
        self.log(f"LFI to RCE: {reported} confirmed")
        return "done"

    def _cfg(self) -> dict:
        cfg = self.config.get("modules", {}).get(self.id, {})
        return cfg if isinstance(cfg, dict) else {}

    async def _primary_identity(self):
        harness = AuthHarness(self.config)
        harness.mutations = self.state.mutations
        harness.adopt_discovered(self.state, log=self.log)
        try:
            identities = await harness.establish_all(self.base_url)
        except Exception:
            identities = []
        return identities[0] if identities else None

    async def _test_point(self, point: dict, *, log_paths, identity_name,
                          identity_headers: dict) -> bool:
        url, param = point["url"], point["param"]
        method = str(point.get("method") or "GET").upper()
        location = point_request(point, "1").get("location", "query")

        async def fetch(value: str, timeout: int = 15, extra_headers=None):
            req = point_request(point, value)
            headers = dict(req.get("headers") or {})
            if identity_headers:
                headers.update(identity_headers)
            if extra_headers:
                headers.update(extra_headers)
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

        outcome = await probe_lfi_rce(fetch, log_paths=log_paths)
        if not outcome.get("confirmed"):
            return False

        data = dict(outcome.get("data") or {})
        log_path = str(data.get("log") or "")
        computed = data.get("computed")
        payload = str(data.get("payload") or "")
        evidence = [
            f"URL: {url}",
            f"Parameter: {param}",
            f"Method: {method}",
            f"Location: {location}",
            f"Poisoned log: {log_path}",
            f"User-Agent payload: {payload}",
            f"Computed product: {computed}",
            f"HTTP status: {data.get('status')}",
        ]
        if identity_name:
            evidence.append(f"Identity: {identity_name}")

        self.state.add_finding(
            title=f"LFI to RCE (log poisoning): {param}",
            severity="CRITICAL",
            confidence="CONFIRMED",
            category="Remote Code Execution",
            description=(
                f"The {location} parameter {param} reads local files and "
                f"includes the poisoned log {log_path}; the included PHP "
                f"computed {computed} while the raw `<?php` source was "
                "absent, proving code execution."),
            evidence=evidence,
            remediation=(
                "Resolve file parameters against a fixed allowlist of "
                "basenames inside one base directory; never pass user input "
                "to include/require, and disable remote/local inclusion of "
                "uploaded or logged content."),
            asset_keys=[f"url:{url}"],
            verified=True,
            verification={
                "method": "lfi_log_poisoning_computed",
                "url": url,
                "param": param,
                "method_http": method,
                "location": location,
                "log": log_path,
                "computed": computed,
                "identity": identity_name or "",
            },
        )
        return True
