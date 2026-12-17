"""Stage 5: Mass assignment / over-posting on the attacker's own account.

An API that binds whatever the client sends lets a user set fields the UI never
exposes: `role=admin`, `is_verified=true`, `credits=999999`. The interesting
property is that it needs only *one* identity, because the test writes to the
attacker's own record. That is also the safety property: this module never
touches anybody else's object, so it cannot become an IDOR by accident.

Two things keep it honest:

- It only counts a field the server *echoes back* changed. An endpoint that
  silently drops unknown keys is the common case and must stay silent.
- It restores every value it changes and verifies the restore, so a probe
  cannot leave the operator's test account elevated.
"""

import json

from core.auth_harness import AuthHarness, Identity
from core.mutations import OwnedObject
from modules.base import BaseModule


# Fields a client has no business setting on itself. Split by what an accepted
# write actually means, because "I can set my own nickname" and "I can make
# myself an admin" are not the same report.
CRITICAL_FIELDS = {
    "admin", "is_admin", "role", "roles",
    "is_staff", "staff", "superuser", "is_superuser",
    "permissions", "owner_id", "user_id", "tenant_id", "org_id",
    "account_id", "group_id",
}
# Billing/verification knobs: real money or trust impact when writable,
# but not identity takeover — these file HIGH, not CRITICAL.
HIGH_FIELDS = {
    "is_verified", "verified", "email_verified", "account_type",
    "plan", "subscription", "tier", "is_premium", "premium",
    "credits", "balance", "quota", "limit", "seats", "discount",
    "price_cents",
}
PRIVILEGE_FIELDS = CRITICAL_FIELDS | HIGH_FIELDS

# Sentinels per JSON type. Each is chosen to be obviously synthetic so that a
# response echoing it back cannot be mistaken for real data.
PROBE_VALUES = {
    "bool": True,
    "int": 987654321,
    "string": "ma-probe-8f21c4",
}

# What gets written back afterwards. An endpoint that was willing to bind an
# arbitrary field is, almost by definition, doing a partial update, so simply
# omitting the key leaves the probe in place — the rollback has to name the
# field and ask for it to be reset.
NEUTRAL_VALUES = {
    "bool": False,
    "int": 0,
    "string": "",
}

SELF_PATHS = (
    "/api/me", "/api/user", "/api/profile", "/api/account",
    "/api/v1/me", "/api/v1/user", "/api/v1/profile",
    "/api/users/me", "/api/self", "/me", "/profile",
)


class MassAssignment(BaseModule):
    id = "mass_assignment"
    name = "Mass Assignment"
    stage = 5
    detectability = "medium"
    depends_on = ["idor_differ"]
    active = True

    async def run(self) -> str:
        cfg = self._cfg()
        if not cfg.get("enabled"):
            self.state.skip_module(
                self.id,
                "disabled — it writes to the configured account; set "
                "modules.mass_assignment.enabled: true to run",
            )
            return "skipped"

        harness = AuthHarness(self.config)
        harness.mutations = self.state.mutations
        harness.adopt_discovered(self.state, log=self.log)
        identities = await harness.establish_all(self._base_url())
        if not identities:
            self.state.skip_module(self.id, "no verified identity to test with")
            return "skipped"

        attacker = identities[0]
        target = await self._self_endpoint(harness, attacker, cfg)
        if not target:
            self.state.skip_module(
                self.id,
                "no readable self-object endpoint (set modules.mass_assignment.endpoints)",
            )
            return "skipped"

        before = await self._get_json(harness, attacker.name, target)
        if not isinstance(before, dict):
            self.state.skip_module(self.id, f"self endpoint is not JSON: {target}")
            return "skipped"

        # Absolutised like the read target: a configured "write_endpoint" is
        # almost always written the way recon reports it, i.e. as a path, and a
        # relative path handed straight to the HTTP client resolves to nothing.
        write_url = self._absolute(str(cfg.get("write_endpoint") or target)) \
            or target
        method = str(cfg.get("method") or "PATCH").upper()
        if method not in ("PATCH", "PUT", "POST"):
            self.state.skip_module(self.id, f"unsupported method: {method}")
            return "skipped"

        findings = await self._probe_fields(
            harness, attacker, target, write_url, before, cfg, method,
        )
        for finding in findings:
            self.state.add_finding(**finding)

        await self._retry_outstanding(harness, write_url, method)

        self.state.complete_module(self.id)
        self.log(f"mass assignment: {len(findings)} writable field(s)")
        return "done"

    async def _retry_outstanding(self, harness: AuthHarness, write_url: str,
                                 method: str):
        """Resume path: re-attempt cleanup recorded but never verified.

        Only rows this module owns are retried; a retry only ever writes the
        neutral value and never re-applies the probe.
        """
        try:
            outstanding = self.state.mutations.outstanding()
        except Exception:
            self.log("mass assignment: mutation ledger unavailable; "
                     "outstanding cleanup not retried")
            return
        for record in outstanding:
            if record.get("module_id") != self.id:
                continue
            identity = record.get("identity")
            owned = record.get("owned_objects") or []
            if not identity or not owned:
                continue
            for obj in owned:
                field = obj.get("identifier")
                neutral = obj.get("neutral_value")
                probe = obj.get("probe_value")
                if field is None:
                    continue
                payload = {field: neutral}
                await self._write(harness, identity, write_url, payload,
                                  method)
                verified = await self._get_json(harness, identity, write_url)
                gone = isinstance(verified, dict) and verified.get(field) != probe
                verification = {
                    "method": "re-read", "field": field,
                    "now": (verified or {}).get(field, "<absent>"),
                }
                self.state.mutations.record_rollback(
                    record.get("id"),
                    "verified" if gone else "failed",
                    verification=verification)
                if gone:
                    self.state.mutations.verify_cleanup(
                        record.get("id"), verification)
                    self.log(f"mass assignment: verified leftover cleanup of "
                             f"{field} on {identity}")
                else:
                    self.state.mutations.mark_failed(
                        record.get("id"),
                        f"re-read still shows probe value on {field}")

    # ── Discovery ────────────────────────────────────────────────

    async def _self_endpoint(self, harness: AuthHarness, attacker: Identity,
                             cfg: dict) -> str:
        """The URL that returns the attacker's own record.

        A configured object URL is preferred: recon already knows it, and it
        doubles as the write target. Otherwise fall back to the usual `/me`
        shapes, which are cheap and get the baseline but are often read-only.
        """
        for candidate in cfg.get("endpoints") or []:
            url = self._absolute(str(candidate))
            if url:
                return url
        for path in SELF_PATHS:
            url = self._absolute(path)
            if not url:
                continue
            result = await self._get(harness, attacker.name, url)
            if result.get("status") == 200 and result.get("body"):
                return url
        return ""

    # ── Probing ──────────────────────────────────────────────────

    async def _probe_fields(self, harness: AuthHarness, attacker: Identity,
                            target: str, write_url: str, before: dict,
                            cfg: dict, method: str) -> list:
        findings = []
        candidates = self._candidates(before, cfg)
        for field in candidates:
            probe_type = self._probe_type_for(field, before, cfg)
            outcome = await self._probe_field(
                harness, attacker, target, write_url, before, field,
                cfg, method, probe_type=probe_type,
            )
            if outcome:
                findings.append(outcome)
        return findings

    def _candidates(self, before: dict, cfg: dict) -> list:
        """Fields worth trying, worst first.

        A field the account already sees is skipped when it is ordinary
        profile data (`name`, `email`): re-setting it proves nothing. A
        visible privilege/billing field is NOT skipped — `role: "user"`
        becoming writable is the `user -> admin` case, and skipping visible
        fields missed it entirely.
        """
        configured = cfg.get("fields")
        fields = list(configured) if configured else list(PRIVILEGE_FIELDS)
        return [
            f for f in fields
            if f and (f not in before or f in PRIVILEGE_FIELDS)
        ]

    @staticmethod
    def _value_type(value) -> str:
        if isinstance(value, bool):
            return "bool"
        if isinstance(value, (int, float)):
            return "int"
        if isinstance(value, str):
            return "string"
        return "bool"

    def _probe_type_for(self, field: str, before: dict, cfg: dict) -> str:
        """Pick the probe type per field.

        An explicit `probe_type` config wins. Otherwise a field already
        present uses its own observed type (`role: "user"` gets a string
        probe, `is_admin: false` gets bool True); an absent field keeps the
        historical default `bool`.
        """
        configured = str(cfg.get("probe_type") or "")
        if configured in PROBE_VALUES:
            return configured
        if field in before:
            return self._value_type(before[field])
        return "bool"

    async def _probe_field(self, harness: AuthHarness, attacker: Identity,
                           target: str, write_url: str, before: dict,
                           field: str, cfg: dict, method: str,
                           probe_type: str = ""):
        """Set one field, see whether it sticks, then put it back."""
        probe_type = probe_type or str(cfg.get("probe_type") or "bool")
        if probe_type not in PROBE_VALUES:
            probe_type = "bool"
        probe = PROBE_VALUES[probe_type]
        payload = dict(before)
        payload[field] = probe

        neutral = (before[field] if field in before
                   else NEUTRAL_VALUES[probe_type])
        # R8: the mutation is on record BEFORE the write leaves, with the
        # pre-probe read as before-state and the field as the owned object.
        mut_id = self.state.mutations.begin(
            self.id, "http_write",
            {"url": write_url, "method": method},
            identity=attacker.name,
            before_state={field: before.get(field, "<absent>")},
            owned_objects=[OwnedObject(
                type="user_field", identifier=field,
                probe_value=probe, neutral_value=neutral)],
        )

        write = await self._write(harness, attacker.name, write_url,
                                  payload, method)
        if write.get("status", 0) >= 400:
            # Nothing was written (the endpoint refused), so nothing to undo.
            self.state.mutations.record_rollback(
                mut_id, "refused",
                verification={"method": "http_status",
                              "status": write.get("status", 0)})
            self.state.mutations.mark_not_required(
                mut_id, f"write refused with status {write.get('status', 0)}")
            return None

        after = await self._get_json(harness, attacker.name, target)
        if not isinstance(after, dict) or after.get(field) != probe:
            # The server accepted the request but did not keep the value. That
            # is a working whitelist, not a finding.
            restored = await self._restore(harness, attacker.name, write_url,
                                           after, method, field, probe,
                                           probe_type=probe_type,
                                           neutral=neutral)
            self._record_mutation_outcome(mut_id, restored)
            return None

        restored = await self._restore(harness, attacker.name, write_url,
                                       after, method, field, probe,
                                       probe_type=probe_type,
                                       neutral=neutral)
        self._record_mutation_outcome(mut_id, restored)
        return self._finding(field, probe, before, after, restored, write_url,
                             method, target)

    def _record_mutation_outcome(self, mut_id: str, restored: dict):
        """Ledger rows for a rollback whose success was re-checked."""
        verification = {
            "method": "re-read",
            "field": restored.get("field"),
            "now": restored.get("now"),
        }
        self.state.mutations.record_rollback(
            mut_id, "verified" if restored.get("ok") else "failed",
            verification=verification)
        if restored.get("ok"):
            self.state.mutations.verify_cleanup(mut_id, verification)
        else:
            self.state.mutations.mark_failed(
                mut_id,
                f"re-read still shows the probe on {restored.get('field')}")

    async def _restore(self, harness: AuthHarness, identity_name: str,
                       write_url: str, current: dict, method: str,
                       field: str = "", probe=None, probe_type: str = "",
                       neutral=None):
        """Write the record back to its prior/neutral value and confirm the
        probe is gone.

        `current` is the record as it stands *after* the probe, so the probe
        value is still in it. Writing that back verbatim would re-apply the very
        field this is undoing, and omitting the key does nothing at all against a
        partial update. So the field is named explicitly and set to its prior
        value (visible field) or neutral sentinel (new field), and the result is
        re-read to check the probe is gone rather than assumed gone.
        """
        if not probe_type:
            probe_type = str(self._cfg().get("probe_type") or "bool")
        if probe_type not in NEUTRAL_VALUES:
            probe_type = "bool"
        reset_value = (neutral if neutral is not None
                       else NEUTRAL_VALUES[probe_type])
        payload = dict(current)
        if field:
            payload[field] = reset_value
        result = await self._write(harness, identity_name, write_url,
                                   payload, method)
        verified = await self._get_json(harness, identity_name, write_url)
        ok = isinstance(verified, dict)
        if ok and probe is not None:
            ok = verified.get(field) != probe
        return {
            "ok": ok,
            "field": field,
            "status": result.get("status", 0),
            "neutral_value": reset_value if field else None,
            "now": (verified or {}).get(field, "<absent>"),
        }

    def _finding(self, field: str, probe, before: dict, after: dict,
                 restored: dict, write_url: str, method: str,
                 target: str) -> dict:
        elevated = field in CRITICAL_FIELDS
        existed = field in before
        title = (f"Mass assignment: {field} is writable on the caller's own "
                 f"account ({write_url})")
        if existed:
            change = (f"the value was {before.get(field)!r} before the request "
                      f"and is now {after.get(field)!r}, returned by {target}")
        else:
            change = ("the value was absent before the request and is now "
                      f"returned by {target}")
        description = (
            f"The endpoint binds client-supplied fields without checking whether "
            f"the caller may set them. Sending {method} to {write_url} with "
            f"{field}={probe!r} changed the stored record: {change}."
        )
        if not restored.get("ok"):
            description += (
                " The original value could NOT be restored automatically, so the "
                f"{field} field still needs a manual rollback."
            )
        elif existed:
            description += (
                f" The probe value was reset to {restored['now']!r}."
            )
        elif restored.get("now") is not None:
            description += (
                f" The probe value was reset to {restored['now']!r}; the field may "
                "now exist on the account where it did not before."
            )
        return {
            "title": title,
            "severity": "CRITICAL" if elevated else "HIGH",
            "confidence": "CONFIRMED",
            "category": "Mass Assignment",
            "description": description,
            "evidence": [json.dumps({
                "endpoint": write_url,
                "method": method,
                "field": field,
                "probe_value": probe,
                "before": before.get(field, "<absent>"),
                "after": after.get(field),
                "restored": restored,
            })],
            "asset_keys": [f"url:{write_url}"],
            "remediation": (
                "Build the update payload from an explicit allowlist of the "
                "fields the caller is permitted to change, rather than binding "
                "the request body. Authorise every field, not just the resource."
            ),
            "verified": True,
        }

    # ── Plumbing ─────────────────────────────────────────────────

    def _base_url(self) -> str:
        return str(self.target.get("base_url")
                   or (self.base_url if self.domain else ""))

    def _absolute(self, path: str) -> str:
        path = (path or "").strip()
        if not path:
            return ""
        if path.startswith(("http://", "https://")):
            return path
        base = self._base_url().rstrip("/")
        return f"{base}/{path.lstrip('/')}" if base else ""

    async def _get(self, harness: AuthHarness, identity_name: str, url: str) -> dict:
        result = await harness.request(identity_name, url, method="GET")
        if result.get("status", 0) in self._waf_codes():
            self.state.record_waf_block(url, result.get("status", 0))
        return result

    async def _get_json(self, harness: AuthHarness, identity_name: str,
                        url: str):
        result = await self._get(harness, identity_name, url)
        if result.get("status", 0) != 200 or not result.get("body"):
            return None
        try:
            return json.loads(result["body"])
        except (TypeError, ValueError):
            return None

    async def _write(self, harness: AuthHarness, identity_name: str, url: str,
                     payload: dict, method: str) -> dict:
        result = await harness.request(
            identity_name, url, method=method,
            headers={"Content-Type": "application/json"},
            data=json.dumps(payload),
        )
        if result.get("status", 0) in self._waf_codes():
            self.state.record_waf_block(url, result.get("status", 0))
        return result

    def _waf_codes(self) -> set:
        codes = (self.waf_config or {}).get("block_codes") or [429, 503]
        return set(codes) if isinstance(codes, (list, tuple, set)) else {429, 503}

    def _cfg(self) -> dict:
        cfg = self.config.get("modules", {}).get(self.id, {})
        return cfg if isinstance(cfg, dict) else {}
