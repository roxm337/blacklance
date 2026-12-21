"""Stage 5: HTTP request smuggling, graded as what it actually is.

Pipeline: ambiguity pre-filter first (a server that 400-rejects dual
Content-Length/Transfer-Encoding headers cannot be desynced this way,
so smuggler never runs there), then manual CL.TE, TE.CL and H2.CL/H2.TE desync oracles on one
socket (a smuggled prefix surfacing in the next response is proof),
then smuggler's fuzzer output recorded honestly as TENTATIVE candidates
for the ambiguous-but-unproven remainder.

Smuggling is a disagreement between a front-end proxy and a back-end
server about where one request ends and the next begins. Anything this
module emits without a desync stays TENTATIVE until a person has seen
it — the impact if real is severe, but the tool has not shown a desync
that survives scrutiny.
"""

import secrets
import socket
from urllib.parse import urlparse

from core import http_smuggle
from core.opsec import OpsecPolicy
from modules.base import BaseModule
from tools.external import smuggler_scan, smugglex_scan, tool_available


def format_smugglex_candidate(hit: dict) -> str:
    """One compact evidence line for a smugglex vulnerable check."""
    parts = [str(hit.get("check_type") or "?")]
    if hit.get("confidence"):
        parts.append(f"confidence={hit['confidence']}")
    signals = hit.get("detection_signals") or []
    if signals:
        parts.append("signals=" + ",".join(str(s) for s in signals))
    if hit.get("normal_status") or hit.get("attack_status"):
        parts.append(f"status={hit.get('normal_status', '')}"
                     f"->{hit.get('attack_status', '')}")
    if (hit.get("normal_duration_ms") is not None
            or hit.get("attack_duration_ms") is not None):
        parts.append(f"ms={hit.get('normal_duration_ms')}"
                     f"->{hit.get('attack_duration_ms')}")
    return " | ".join(parts)


def h2_verdict(responses: dict, marker: str) -> tuple:
    """The ghost must answer the *next* stream; stream 1 may echo it."""
    victim = responses.get(3) or {}
    body = victim.get("body", "") or ""
    if marker and marker in body:
        return True, (f"stream 3 answered the ghost path "
                      f"(HTTP {victim.get('status', 0)})")
    return False, (f"no marker on stream 3 "
                   f"(HTTP {victim.get('status', 0)}, {len(body)} bytes)")


class HTTPSmuggling(BaseModule):
    id = "http_smuggling"
    name = "HTTP Smuggling Scan"
    stage = 5
    detectability = "high"
    depends_on = ["tech_detection"]
    active = True

    async def run(self) -> str:
        cfg = self._cfg()
        if cfg.get("enabled", True) is False:
            self.state.skip_module(self.id, "disabled in config")
            return "skipped"

        targets = self._targets()
        if not targets:
            targets = [self.base_url]

        # The native oracles (CL.TE/TE.CL, H2, h2c) are our own sockets and
        # need no binary. Only the candidate sweep does.
        have_smuggler = tool_available("smuggler")
        if not have_smuggler:
            self.log("smuggler not installed — native desync oracles only")

        # smugglex widens the candidate surface (H2/h2c and TE breadth) but
        # never confirms: core/http_smuggle.py stays the sole prover. It can
        # poison shared caches, so it is admitted through the run's opsec
        # posture like any other high-detectability operation.
        smugglex_enabled = cfg.get("smugglex", True) is not False
        have_smugglex = smugglex_enabled and tool_available("smugglex")
        if smugglex_enabled and not have_smugglex:
            self.log("smugglex not installed — smuggler candidate sweep only")
        smugglex_policy = OpsecPolicy(self.config) if have_smugglex else None
        smugglex_state = {"blocked": False}

        async def run_smugglex(target: str) -> int:
            if not have_smugglex or smugglex_state["blocked"]:
                return 0
            decision = smugglex_policy.admit("high")
            if not decision.allowed:
                smugglex_state["blocked"] = True
                self.log(f"  smugglex gated by opsec: {decision.reason}")
                return 0
            return await self._smugglex_sweep(target)

        limit = int(cfg.get("max_targets", 0) or 0)
        confirmed = 0
        reported = 0
        for target in (targets if limit <= 0 else targets[:limit]):
            if cfg.get("h2_connect") is True:
                await self._h2_connect_probe(target)
            ambiguous, ambiguity_note = await self._ambiguous(target)
            if not ambiguous:
                self.log(f"  {target}: strict header handling "
                         f"({ambiguity_note}) — smuggler would be noise here")
                target_confirmed = False
                if cfg.get("h2", True) and await self._h2_desync(target):
                    confirmed += 1
                    target_confirmed = True
                elif cfg.get("h2c", True) and await self._h2c_desync(target):
                    confirmed += 1
                    target_confirmed = True
                if not target_confirmed:
                    reported += await run_smugglex(target)
                continue
            if await self._desync_oracle(target, "cl_te"):
                confirmed += 1
                continue
            if cfg.get("te_cl", True) and await self._desync_oracle(
                    target, "te_cl"):
                confirmed += 1
                continue
            # Same two disagreements, with the Transfer-Encoding line spelled
            # so one hop parses it and the other does not. Only attempted
            # after the plain framing failed; capped because each variant is
            # two more requests per target.
            # `max_te_variants` counts obfuscations only; 0 means try them all.
            variant_cap = int(cfg.get("max_te_variants", 0) or 0)
            order = (http_smuggle.variants(variant_cap + 1)
                     if variant_cap > 0
                     else http_smuggle.variants(0))
            variant_hit = False
            for variant in order:
                if variant == "plain":
                    continue
                for mode in ("cl_te", "te_cl"):
                    if await self._desync_oracle(
                            target, mode, variant=variant):
                        variant_hit = True
                        break
                if variant_hit:
                    break
            if variant_hit:
                confirmed += 1
                continue
            if cfg.get("h2", True) and await self._h2_desync(target):
                confirmed += 1
                continue
            if cfg.get("h2c", True) and await self._h2c_desync(target):
                confirmed += 1
                continue
            reported += await run_smugglex(target)
            if have_smuggler:
                reported += await self._smuggler_sweep(target)

        self.state.complete_module(self.id)
        self.log(f"HTTP smuggling: {confirmed} desync-confirmed, "
                 f"{reported} unconfirmed candidates")
        return "done"

    async def _smuggler_sweep(self, target: str) -> int:
        result = await smuggler_scan(target, timeout=300)
        hits = result.get("results", [])
        evidence_id = self.state.add_evidence(
            self.id, "smuggler", target,
            {"results": hits, "stdout": result.get("stdout", ""),
             "exit_code": result.get("exit_code"),
             "stderr": result.get("stderr", "")},
        )
        if not hits:
            return 0
        self.state.add_finding(
            title=f"HTTP smuggling candidate: {target}",
            # Unconfirmed. The impact if real is severe, but the tool has not
            # shown a desync that survives scrutiny.
            severity="MEDIUM",
            confidence="TENTATIVE",
            category="HTTP Request Smuggling",
            description=(
                f"smuggler returned {len(hits)} candidate line(s) for "
                f"{target}. This is a fuzzer's output, not a confirmed "
                "desync: a request-smuggling bug needs a front-end and "
                "a back-end server that disagree on request boundaries, "
                "and that has not been shown here. Reproduce it with a "
                "controlled two-request sequence before treating it as "
                "a finding — the impact if genuine is high, so it is "
                "worth the hour."
            ),
            evidence=[str(hit) for hit in hits[:15]],
            evidence_refs=[evidence_id],
            remediation=(
                "Normalise HTTP parsing between front end and back end: "
                "reject ambiguous Content-Length/Transfer-Encoding "
                "combinations, and use a single parser with identical "
                "rules on both hops."
            ),
            verified=False,
        )
        return len(hits)

    async def _smugglex_sweep(self, target: str) -> int:
        """Record smugglex's vulnerable checks as TENTATIVE candidates only.

        core/http_smuggle.py remains the sole prover: a smugglex hit never
        becomes a CONFIRMED finding. If the tool errors, the module continues.
        """
        cfg = self._cfg()
        try:
            timeout = int(cfg.get("smugglex_timeout", 300) or 300)
        except (TypeError, ValueError):
            timeout = 300
        try:
            result = await smugglex_scan(target, timeout=timeout)
        except Exception as exc:  # broke helper must not fail the module
            self.log(f"  smugglex failed on {target}: {exc}")
            return 0
        hits = result.get("results", []) if isinstance(result, dict) else []
        evidence_id = self.state.add_evidence(
            self.id, "smugglex", target,
            {"results": hits,
             "report_file": result.get("report_file", ""),
             "exit_code": result.get("exit_code"),
             "stderr": result.get("stderr", ""),
             "error": result.get("error")},
        )
        if not hits:
            return 0
        self.state.add_finding(
            title=f"HTTP smuggling candidate (smugglex): {target}",
            severity="MEDIUM",
            confidence="TENTATIVE",
            category="HTTP Request Smuggling",
            description=(
                f"smugglex reported {len(hits)} vulnerable check(s) for "
                f"{target}. This is a scanner candidate, not a confirmed "
                "desync: core/http_smuggle.py is the sole prover and has not "
                "surfaced a ghost request here. Reproduce with a controlled "
                "two-request sequence before treating it as a finding — the "
                "impact if genuine is high, so it is worth the hour."
            ),
            evidence=[format_smugglex_candidate(h) for h in hits[:15]],
            evidence_refs=[evidence_id],
            remediation=(
                "Normalise HTTP parsing between front end and back end: "
                "reject ambiguous Content-Length/Transfer-Encoding "
                "combinations, and use a single parser with identical "
                "rules on both hops."
            ),
            verified=False,
        )
        return len(hits)

    def _cfg(self) -> dict:
        cfg = self.config.get("modules", {}).get(self.id, {})
        return cfg if isinstance(cfg, dict) else {}

    def _connection(self, url: str, timeout: int = 15, alpn=None):
        """One raw connection, plain or TLS (shared with the action)."""
        return http_smuggle.connection(url, timeout=timeout, alpn=alpn)

    @staticmethod
    def _read_response(sock, timeout: int = 10) -> tuple:
        """Read one full HTTP response off a socket (shared with the action)."""
        return http_smuggle.read_response(sock, timeout=timeout)

    async def _ambiguous(self, target: str) -> tuple:
        """Does the server accept dual Content-Length + Transfer-Encoding?

        A 400/501 rejection means strict parsing: smuggling through header
        ambiguity is off the table and running the fuzzer only produces noise.
        Returns (ambiguous, note).
        """
        return await http_smuggle.probe_ambiguity(target)

    @staticmethod
    def _smuggle_prefix(mode: str, host: str, path: str, marker: str) -> str:
        return http_smuggle.smuggle_prefix(mode, host, path, marker)

    async def _desync_oracle(self, target: str, mode: str = "cl_te",
                             variant: str = "plain") -> bool:
        """Desync proof on one socket, for one framing disagreement.

        Delegates the wire dance to `core.http_smuggle` and keeps the module's
        evidence/finding contract: only a ghost that answers as its own request
        (or more responses than requests) is filed as confirmed.
        """
        proven, note, marker = await http_smuggle.desync_probe(
            target, mode, connect=self._connection,
            read=self._read_response, variant=variant)
        label = "TE.CL" if mode == "te_cl" else "CL.TE"
        if variant and variant != "plain":
            label = f"{label}/{variant}"
        evidence_id = self.state.add_evidence(
            self.id, f"{mode}_desync_oracle", target,
            {"marker": marker, "result": note, "proven": proven,
             "variant": variant},
        )
        if proven:
            self.state.add_finding(
                title=f"HTTP Request Desync Confirmed ({label}): {target}",
                severity="HIGH",
                confidence="CONFIRMED",
                category="HTTP Request Smuggling",
                description=(
                    f"A {label} desync oracle against {target} surfaced a "
                    f"ghost response ({note}). The front end and back end "
                    f"disagree on request boundaries: requests can be "
                    f"smuggled past the front end."
                ),
                evidence=[f"Target: {target}", f"Marker: {marker}",
                          f"Oracle: {note}"],
                evidence_refs=[evidence_id],
                remediation=(
                    "Normalise HTTP parsing between front end and back end: "
                    "reject ambiguous Content-Length/Transfer-Encoding "
                    "combinations, and use a single parser with identical "
                    "rules on both hops."
                ),
                verified=True,
                verification={"method": f"{mode}_desync_oracle",
                                  "url": target,
                                  "marker": marker,
                                  "variant": variant},
            )
            self.log(f"  {label} DESYNC CONFIRMED on {target} ({note})")
        return proven

    def _h2_prefix(self, mode: str, host: str, marker: str) -> str:
        ghost = f"GET /{marker} HTTP/1.1\r\nHost: {host}\r\n\r\n"
        if mode == "h2_te":
            return (f"{len(ghost):x}\r\n{ghost}\r\n0\r\n\r\n")
        return ghost

    async def _h2_desync(self, target: str) -> bool:
        """H2.CL / H2.TE: does the smuggled prefix answer the next stream?

        The proof is stream-bound: the ghost path appears in stream 3's
        response, which is the request we sent *after* the ambiguous one.
        An echo on stream 1 (the attacker's own POST) is not counted — a
        server is allowed to reflect a body it received without ever
        desyncing. No ALPN h2 means this probe simply does not apply.
        """
        import asyncio as _asyncio

        for mode in ("h2_cl", "h2_te", "h2_dup_cl"):
            try:
                proven, note = await _asyncio.wait_for(
                    _asyncio.to_thread(self._h2_probe, target, mode),
                    timeout=45)
            except Exception as exc:
                # One mode failing (a reset stream, a TLS quirk) says nothing
                # about the other; keep going instead of abandoning the pair.
                self.log(f"  {mode} probe failed for {target}: {exc}")
                continue
            if proven:
                self._record_h2_proof(target, mode, note, "HTTP/2")
                return True
            if note.startswith("no h2"):
                self.log(f"  {target}: {note}")
                return False
        return False

    async def _h2c_desync(self, target: str) -> bool:
        """H2 over cleartext prior knowledge, using the same stream oracle.

        An https target negotiates h2 through ALPN and is already covered by
        `_h2_desync`; this path exists for http:// targets, where a mesh or a
        misconfigured edge may still speak HTTP/2 with no ALPN at all.
        """
        import asyncio as _asyncio

        if (urlparse(target).scheme or "http").lower() != "http":
            return False
        supported, note = await http_smuggle.h2c_supported(target)
        self.state.add_evidence(
            self.id, "h2c_supported", target,
            {"supported": supported, "result": note})
        if not supported:
            return False
        for mode in ("h2_cl", "h2_te", "h2_dup_cl"):
            try:
                proven, verdict = await _asyncio.wait_for(
                    _asyncio.to_thread(self._h2_probe, target, mode),
                    timeout=45)
            except Exception as exc:
                self.log(f"  h2c {mode} probe failed for {target}: {exc}")
                continue
            if proven:
                self._record_h2_proof(target, mode, verdict, "HTTP/2 (h2c)")
                return True
        return False

    async def _h2_connect_probe(self, target: str) -> bool:
        """Detect whether the endpoint accepts an HTTP/2 CONNECT tunnel."""
        import asyncio as _asyncio

        cfg = self._cfg()
        authority = str(cfg.get("h2_connect_authority") or "").strip()
        try:
            accepted, status, note = await _asyncio.wait_for(
                _asyncio.to_thread(
                    http_smuggle.h2_connect_probe, target, authority),
                timeout=30)
        except Exception as exc:
            self.log(f"  h2 CONNECT probe failed for {target}: {exc}")
            return False
        evidence_id = self.state.add_evidence(
            self.id, "h2_connect", target,
            {"authority": authority, "accepted": accepted,
             "status": status, "note": note})
        if not accepted:
            return False
        custom = bool(authority)
        self.state.add_finding(
            title=f"HTTP/2 CONNECT tunnel accepted: {target}",
            severity="HIGH" if custom else "MEDIUM",
            confidence="FIRM",
            category="SSRF",
            description=(
                f"The endpoint accepted an HTTP/2 CONNECT request for "
                f"authority {authority or 'the target itself'} (HTTP {status}). "
                "A CONNECT-capable edge can tunnel arbitrary TCP streams; "
                "confirm whether the configured authority is reachable from "
                "the proxy and whether policy intended to allow it."
            ),
            evidence=[f"Target: {target}",
                      f"Authority: {authority or '(target host)'}",
                      f"Status: {status}", f"Oracle: {note}"],
            evidence_refs=[evidence_id],
            remediation="Reject HTTP/2 CONNECT on public web endpoints unless "
                        "it is a deliberate forward proxy; if required, "
                        "restrict authority destinations to an allowlist.",
            verified=False,
            verification={"method": "h2_connect_tunnel",
                          "url": target,
                          "authority": authority or "",
                          "status": status},
        )
        self.log(f"  HTTP/2 CONNECT accepted on {target} (HTTP {status})")
        return True

    def _record_h2_proof(self, target: str, mode: str, note: str,
                         label: str) -> None:
        self.state.add_finding(
            title=f"{label} Request Desync Confirmed: {target}",
            severity="HIGH",
            confidence="CONFIRMED",
            category="HTTP Request Smuggling",
            description=(
                f"An {label} {mode.upper()} probe against {target} "
                "made the response to the next stream carry the "
                f"smuggled path ({note}). The HTTP/2 front end and the "
                "HTTP/1.1 back end disagree on request boundaries, "
                "so a request can be smuggled past the edge."
            ),
            evidence=[f"Target: {target}", f"Mode: {mode}",
                      f"Oracle: {note}"],
            remediation=(
                "Reject H2 requests whose content-length does not "
                "match the DATA frames and strip Transfer-Encoding "
                "on the H2-to-HTTP/1.1 hop; normalise framing in one "
                "parser."
            ),
            verified=True,
            verification={"method": f"{mode}_desync_oracle",
                          "url": target},
        )
        self.log(f"  {label} {mode.upper()} DESYNC CONFIRMED on {target}")

    def _h2_probe(self, target: str, mode: str) -> tuple:
        import h2.config
        import h2.connection
        import h2.events
        import time

        marker = f"h2ghost-{secrets.token_hex(4)}"
        parsed = urlparse(target)
        scheme = (parsed.scheme or "http").lower()
        path = parsed.path or "/"
        try:
            sock, host = self._connection(target, timeout=15, alpn=["h2"])
        except OSError as exc:
            return False, f"no h2: {exc}"
        config = h2.config.H2Configuration(
            client_side=True, header_encoding="utf-8",
            validate_outbound_headers=False,
            normalize_outbound_headers=False)
        conn = h2.connection.H2Connection(config=config)
        responses = {1: {"status": 0, "body": ""},
                     3: {"status": 0, "body": ""}}
        ended = set()
        try:
            http_smuggle.account_raw_socket(2)
            conn.initiate_connection()
            sock.sendall(conn.data_to_send())
            headers = [
                (":method", "POST"), (":path", path),
                (":scheme", scheme), (":authority", host),
            ]
            if mode == "h2_te":
                headers.append(("transfer-encoding", "chunked"))
            elif mode == "h2_dup_cl":
                headers.append(("content-length", "0"))
                headers.append(("content-length", "1"))
            else:
                headers.append(("content-length", "0"))
            conn.send_headers(1, headers, end_stream=False)
            conn.send_data(1, self._h2_prefix(mode, host, marker).encode(),
                           end_stream=True)
            conn.send_headers(3, [
                (":method", "GET"), (":path", "/"),
                (":scheme", scheme), (":authority", host),
            ], end_stream=True)
            sock.sendall(conn.data_to_send())

            deadline = time.time() + 10
            while time.time() < deadline and len(ended) < 2:
                sock.settimeout(max(0.5, deadline - time.time()))
                try:
                    data = sock.recv(65535)
                except (socket.timeout, OSError):
                    break
                if not data:
                    break
                for event in conn.receive_data(data):
                    if isinstance(event, h2.events.ResponseReceived):
                        status = dict(event.headers).get(":status")
                        if event.stream_id in responses:
                            responses[event.stream_id]["status"] = int(
                                status or 0)
                    elif isinstance(event, h2.events.DataReceived):
                        if event.stream_id in responses:
                            responses[event.stream_id]["body"] += \
                                event.data.decode("utf-8", errors="replace")
                        conn.acknowledge_received_data(
                            event.flow_controlled_length, event.stream_id)
                    elif isinstance(event, (h2.events.StreamEnded,
                                            h2.events.StreamReset)):
                        ended.add(event.stream_id)
                pending = conn.data_to_send()
                if pending:
                    sock.sendall(pending)
        finally:
            try:
                sock.close()
            except OSError:
                pass

        return h2_verdict(responses, marker)

    def _targets(self) -> list[str]:
        targets = []
        for asset_type in ("webapp", "url"):
            for asset in self.state.get_assets_by_type(asset_type):
                value = str(asset.get("value", "")).strip()
                if value.startswith(("http://", "https://")) and value not in targets:
                    targets.append(value)
        return targets
