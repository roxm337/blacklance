"""Stage 5: ORM filter leak — boolean predicate extraction detector.

A filter parameter that accepts a user-controlled field and operator lets a
caller test predicates against sensitive model fields. The safe proof is a
boolean differential, not value extraction:

  baseline   collection without the filter returns rows
  true       predicate over a sensitive field matches (rows returned)
  false      impossible predicate over the same field returns no rows
  repeat     both sides reproduce

That proves the sensitive field is filterable while storing no secret values.
Supports Django/Beego-style ``field__regex=...`` and bracket-style
``filter[field][$regex]=...`` expressions across discovered filter parameters
and collection URLs. Only fields in the configured sensitive list are tested.
"""

from __future__ import annotations

import re
import secrets
import time
from urllib.parse import urlparse

from core.auth_harness import AuthHarness
from modules.base import BaseModule
from modules.orm_filter_audit import param_vector, rows_of, with_param
from tools.wrappers import curl


DEFAULT_FILTER_PARAMS = ("q", "filter", "search", "where", "query")
DEFAULT_SENSITIVE_FIELDS = (
    "password", "password_hash", "passwd", "salt", "secret",
    "reset_token", "api_key", "token", "otp", "mfa_secret",
)


class ORMLeakScan(BaseModule):
    id = "orm_leak_scan"
    name = "ORM Filter Leak Scan"
    stage = 5
    detectability = "medium"
    depends_on = ["parameter_discovery"]
    active = True

    async def run(self) -> str:
        cfg = self._cfg()
        if cfg.get("enabled", True) is False:
            self.state.skip_module(self.id, "disabled in config")
            return "skipped"

        surfaces = self._surfaces(cfg)
        if not surfaces:
            self.state.skip_module(self.id, "no collection filter surfaces")
            return "skipped"

        try:
            max_probes = int(cfg.get("max_probes", 40) or 40)
        except (TypeError, ValueError):
            max_probes = 40
        try:
            _guard_deadline = float(
                self.config.get("module_timeout", 300) or 300)
        except (TypeError, ValueError):
            _guard_deadline = 300.0
        _stop_at = time.monotonic() + max(60.0, _guard_deadline - 30.0)

        fields = tuple(
            str(f).strip().lower() for f in (
                cfg.get("sensitive_fields") or DEFAULT_SENSITIVE_FIELDS)
            if str(f).strip())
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
        probes = 0
        for url, param in surfaces:
            if time.monotonic() >= _stop_at or probes >= max_probes:
                break
            outcome = await self._probe_surface(
                url, param, fields, identity_name, identity_headers,
                max_probes=max_probes, probes_used=probes,
                stop_at=_stop_at)
            probes += outcome.get("probes", 0)
            if outcome.get("finding"):
                reported += 1

        self.state.complete_module(self.id)
        self.log(f"ORM filter leak: {reported} confirmed")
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

    def _surfaces(self, cfg: dict) -> list[tuple]:
        max_surfaces = max(1, int(cfg.get("max_surfaces", 8) or 8))
        params = tuple(
            str(p).strip() for p in (
                cfg.get("filter_params") or DEFAULT_FILTER_PARAMS)
            if str(p).strip())
        found: list[tuple] = []
        seen = set()

        def add(url: str, param: str):
            if not url or not param:
                return
            key = (url, param)
            if key in seen:
                return
            seen.add(key)
            found.append(key)

        for asset in self.state.get_assets_by_type("parameter"):
            attrs = asset.get("attrs", {}) or {}
            name = str(asset.get("value", "") or "").strip()
            url = str(attrs.get("url", "") or "").strip()
            if not url.startswith(("http://", "https://")) \
                    or not self.in_scope(url):
                continue
            if param_vector(name) == "inclusion":
                add(url, name)

        for url in self._collection_urls():
            for name in params:
                add(url, name)

        return found[:max_surfaces]

    def _collection_urls(self) -> list[str]:
        out, seen = [], set()
        for asset_type in ("api_endpoint", "url", "webapp"):
            for asset in self.state.get_assets_by_type(asset_type):
                value = str(asset.get("value") or "").strip()
                if not value.startswith(("http://", "https://")):
                    continue
                if not self.in_scope(value):
                    continue
                path = urlparse(value).path
                if path and re.search(r"/\d+(/|$)", path):
                    continue
                if value not in seen:
                    seen.add(value)
                    out.append(value)
                if len(out) >= 20:
                    return out
        if self.base_url not in seen:
            out.append(self.base_url)
        return out

    async def _fetch(self, url: str, identity_name: str | None,
                     identity_headers: dict | None = None) -> dict:
        kwargs = {"output": "full", "timeout": 15}
        if identity_headers:
            kwargs["headers"] = dict(identity_headers)
        if identity_name:
            kwargs["identity"] = identity_name
        try:
            return await curl(url, **kwargs)
        except Exception as exc:
            return {"status": 0, "body": "", "error": str(exc)}

    @staticmethod
    def _syntaxes(field: str, token: str) -> list[tuple]:
        return [
            ("django_regex",
             f"{field}__regex=^.*",
             f"{field}__regex=^zzabsent{token}$"),
            ("django_startswith",
             f"{field}__startswith=",
             f"{field}__startswith=zzabsent{token}"),
            ("bracket_regex",
             f"filter[{field}][$regex]=^.*",
             f"filter[{field}][$regex]=^zzabsent{token}$"),
        ]

    async def _probe_surface(self, url: str, param: str, fields: tuple,
                             identity_name: str | None,
                             identity_headers: dict, *, max_probes: int,
                             probes_used: int, stop_at: float) -> dict:
        baseline = await self._fetch(url, identity_name, identity_headers)
        baseline_rows = len(rows_of(str(baseline.get("body") or "")))
        if baseline_rows <= 0:
            return {"probes": 1, "finding": False}
        probes = 1
        token = secrets.token_hex(4)
        for field in fields:
            for label, true_value, false_value in self._syntaxes(field, token):
                if probes + 4 > max_probes or time.monotonic() >= stop_at:
                    return {"probes": probes, "finding": False}
                true_url = with_param(url, param, true_value)
                false_url = with_param(url, param, false_value)
                true_resp = await self._fetch(true_url, identity_name, identity_headers)
                false_resp = await self._fetch(false_url, identity_name, identity_headers)
                probes += 2
                true_rows = len(rows_of(str(true_resp.get("body") or "")))
                false_rows = len(rows_of(str(false_resp.get("body") or "")))
                if true_rows <= 0 or false_rows != 0:
                    continue
                true_again = await self._fetch(true_url, identity_name, identity_headers)
                false_again = await self._fetch(false_url, identity_name, identity_headers)
                probes += 2
                if (len(rows_of(str(true_again.get("body") or ""))) != true_rows
                        or len(rows_of(str(false_again.get("body") or ""))) != 0):
                    continue
                self._file_finding(
                    url, param, field, label, baseline_rows, true_rows,
                    identity_name)
                return {"probes": probes, "finding": True}
        return {"probes": probes, "finding": False}

    def _file_finding(self, url: str, param: str, field: str, syntax: str,
                      baseline_rows: int, true_rows: int,
                      identity_name: str | None) -> None:
        evidence = [
            f"URL: {url}",
            f"Filter parameter: {param}",
            f"Sensitive field: {field}",
            f"Syntax: {syntax}",
            f"Baseline rows: {baseline_rows}",
            f"True predicate rows: {true_rows}",
            "Impossible predicate rows: 0",
        ]
        if identity_name:
            evidence.append(f"Identity: {identity_name}")
        self.state.add_finding(
            title=f"ORM filter leak: sensitive field '{field}' filterable via '{param}'",
            severity="HIGH",
            confidence="CONFIRMED",
            category="ORM Filter Leak",
            description=(
                f"Filter parameter '{param}' evaluated a predicate on "
                f"sensitive model field '{field}'. A true predicate returned "
                f"{true_rows} row(s), an impossible predicate returned 0, and "
                f"the baseline returned {baseline_rows}; both sides reproduced. "
                "This proves the field is exposed to user-controlled filter "
                "expressions. No field values were extracted."),
            evidence=evidence,
            remediation=(
                "Do not accept user-controlled field names or operators in "
                "filters. Map request parameters to an explicit allowlist of "
                "non-sensitive fields and safe operators, and reject "
                "relational traversal and sensitive model attributes."),
            asset_keys=[f"url:{url}"],
            verified=True,
            verification={
                "method": "orm_filter_predicate_differential",
                "url": url,
                "param": param,
                "field": field,
                "syntax": syntax,
                "baseline_rows": baseline_rows,
                "true_rows": true_rows,
                "false_rows": 0,
                "identity": identity_name or "",
            },
        )
