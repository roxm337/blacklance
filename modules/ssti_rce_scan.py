"""Stage 5: SSTI → code execution — engine-specific computed proof.

`SSTIScan` proves template evaluation with arithmetic. This module runs the
engine-specific code-execution chains the `web.ssti.rce` action uses across
every discovered parameterized surface (query, path placeholder, JSON body),
with a verified identity when configured.

The oracle is computed execution: a chain must make the target evaluate
`echo $((a*b))` and return the product while the operands are absent from the
response. Reflected template text is never execution. A confirmed result is
filed CRITICAL / CONFIRMED with the engine, payload and computed value.
"""

from __future__ import annotations

import time

from actions.web.rce import probe_ssti_rce
from core.auth_harness import AuthHarness
from core.probe_targets import iter_probe_points, point_request
from modules.base import BaseModule
from tools.wrappers import curl


class SSTIRCEScan(BaseModule):
    id = "ssti_rce_scan"
    name = "SSTI to RCE Scan"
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
            in ("GET", "POST", "PUT", "PATCH") and p.get("param")
        ]
        if not points:
            self.state.skip_module(self.id, "no parameterized URLs")
            return "skipped"

        try:
            max_points = int(cfg.get("max_points", 0) or 0)
        except (TypeError, ValueError):
            max_points = 0
        if max_points > 0:
            points = points[:max_points]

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
                    point, identity_name=identity_name,
                    identity_headers=identity_headers):
                reported += 1

        self.state.complete_module(self.id)
        self.log(f"SSTI to RCE: {reported} confirmed")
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

    async def _test_point(self, point: dict, *, identity_name: str | None,
                          identity_headers: dict) -> bool:
        url, param = point["url"], point["param"]
        method = str(point.get("method") or "GET").upper()
        location = point_request(point, "1").get("location", "query")

        async def fetch(value: str, timeout: int = 15):
            req = point_request(point, value)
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

        outcome = await probe_ssti_rce(fetch)
        if not outcome.get("confirmed"):
            return False

        data = dict(outcome.get("data") or {})
        engine = str(data.get("engine") or "template")
        computed = data.get("computed")
        payload = str(data.get("payload") or "")

        evidence = [
            f"URL: {url}",
            f"Parameter: {param}",
            f"Method: {method}",
            f"Location: {location}",
            f"Engine chain: {engine}",
            f"Payload: {payload}",
            f"Computed product: {computed}",
            f"HTTP status: {data.get('status')}",
        ]
        if identity_name:
            evidence.append(f"Identity: {identity_name}")

        self.state.add_finding(
            title=f"SSTI to RCE ({engine}): {param}",
            severity="CRITICAL",
            confidence="CONFIRMED",
            category="Remote Code Execution",
            description=(
                f"An engine-specific template chain on {location} parameter "
                f"{param} ran a shell command and returned the computed "
                f"product {computed}. The payload operands were absent from "
                "the response, so reflection cannot explain the value."),
            evidence=evidence,
            remediation=(
                "Never render user input as a template. Use logic-less "
                "templates with autoescaping, pass data as variables, and "
                "sandbox the engine with no attribute or module access."),
            asset_keys=[f"url:{url}"],
            verified=True,
            verification={
                "method": "ssti_rce_computed_product",
                "url": url,
                "param": param,
                "method_http": method,
                "location": location,
                "engine": engine,
                "computed": computed,
                "payload": payload,
                "identity": identity_name or "",
            },
        )
        return True
