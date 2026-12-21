"""Stage 5: OS command injection — computed proof, not reflection.

The stage scanner used to stop at SSTI/SQLi/XSS/SSRF/NoSQL and left command
execution to the chain executor. This module runs the same computed-value
oracles the `web.cmd_injection` action uses, across every discovered
parameterized surface (query, path placeholder, JSON body), using a verified
identity when one is configured.

Two proofs, never a reflection:

  * output-based — the target evaluates `$((a*b))` and returns the product
    while the operands are absent from the baseline;
  * time-based blind — a sleep payload costs at least 60% of its delay over
    its own control on two independent probes.

A confirmed result is filed CRITICAL / CONFIRMED with the exact separator and
payload; a reflection or an unreachable endpoint is never promoted.
"""

from __future__ import annotations

import time

from actions.web.rce import probe_cmd_injection
from core.auth_harness import AuthHarness
from core.probe_targets import iter_probe_points, point_request
from modules.base import BaseModule
from tools.wrappers import curl


class CommandInjectionScan(BaseModule):
    id = "command_injection_scan"
    name = "OS Command Injection Scan"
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
            sleep_seconds = float(cfg.get("sleep_seconds", 6) or 6)
        except (TypeError, ValueError):
            sleep_seconds = 6.0
        time_based = cfg.get("time_based", True) is not False
        require_identity = cfg.get("require_identity", False) is True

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
        for point in points:
            if time.monotonic() >= _stop_at:
                break
            if await self._test_point(
                    point, identity_name=identity_name,
                    identity_headers=identity_headers,
                    time_based=time_based, sleep_seconds=sleep_seconds):
                reported += 1

        self.state.complete_module(self.id)
        self.log(f"OS command injection: {reported} confirmed")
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

    async def _fetch(self, point: dict, value: str, *, timeout: int,
                     identity_name: str | None,
                     identity_headers: dict) -> tuple:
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

    async def _test_point(self, point: dict, *, identity_name: str | None,
                          identity_headers: dict, time_based: bool,
                          sleep_seconds: float) -> bool:
        url, param = point["url"], point["param"]
        method = str(point.get("method") or "GET").upper()

        async def fetch(value: str, timeout: int = 15):
            return await self._fetch(
                point, value, timeout=timeout,
                identity_name=identity_name,
                identity_headers=identity_headers)

        outcome = await probe_cmd_injection(
            fetch, sleep_seconds=sleep_seconds, time_based=time_based)
        if not outcome.get("confirmed"):
            return False

        data = dict(outcome.get("data") or {})
        technique = str(data.get("technique") or "output")
        label = "time-based blind" if technique == "time" else "output-based"
        location = point_request(point, "1").get("location", "query")
        payload = str(data.get("payload") or "")
        separator = str(data.get("separator") or "")

        if technique == "time":
            control = data.get("control_seconds")
            probes = data.get("probe_seconds") or []
            description = (
                f"A sleep payload on {location} parameter {param} cost "
                f"{probes} seconds over a {control}s control and reproduced "
                "on a second probe: the target runs attacker-controlled "
                "shell syntax even though no command output is reflected.")
        else:
            computed = data.get("computed")
            description = (
                f"A shell payload on {location} parameter {param} made the "
                f"target compute and return {computed}; the operands were "
                "absent from the baseline, so reflection cannot explain the "
                "value.")
        description += (
            " Confirmed by the computed-value oracle; raw payload reflection "
            "alone was rejected.")

        evidence = [
            f"URL: {url}",
            f"Parameter: {param}",
            f"Method: {method}",
            f"Location: {location}",
            f"Separator: {separator}",
            f"Payload: {payload}",
        ]
        if technique == "time":
            evidence.append(
                f"Control: {data.get('control_seconds')}s; "
                f"probes: {data.get('probe_seconds')}s")
        else:
            evidence.append(f"Computed product: {data.get('computed')}")
            evidence.append(f"HTTP status: {data.get('status')}")
        if identity_name:
            evidence.append(f"Identity: {identity_name}")

        verification = {
            "method": ("command_injection_time_differential"
                       if technique == "time"
                       else "command_injection_output_differential"),
            "url": url,
            "param": param,
            "method_http": method,
            "location": location,
            "technique": technique,
            "separator": separator,
            "payload": payload,
            "identity": identity_name or "",
        }
        if technique == "time":
            verification.update({
                "control_seconds": data.get("control_seconds"),
                "probe_seconds": data.get("probe_seconds"),
            })
        else:
            verification["computed"] = data.get("computed")

        self.state.add_finding(
            title=f"OS Command Injection ({label}): {param}",
            severity="CRITICAL",
            confidence="CONFIRMED",
            category="OS Command Injection",
            description=description,
            evidence=evidence,
            remediation=(
                "Never interpolate request data into a shell string. Invoke "
                "programs through an argv-based API with a fixed binary, "
                "validate against a strict allowlist, and drop shell "
                "metacharacters at the boundary."),
            asset_keys=[f"url:{url}"],
            verified=True,
            verification=verification,
        )
        return True
