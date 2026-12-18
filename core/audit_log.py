"""Append-only, tamper-evident engagement audit log.

Every decision and action in an engagement is written to a JSONL file as a
record chained to the previous record via SHA-256. `AuditLog.verify()`
checks the sequence, record hashes and links.

Schema per line (one JSON object per line):

    {"seq": 1, "ts": "...", "event": "...", "data": {...},
     "prev": "<sha256 of previous record>", "hash": "<sha256 of this record>"}

The hash covers the canonical serialization of every other field. A live
writer can detect replacement of its previous history. Detecting a valid
prefix after a restart requires an independently trusted last hash.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Optional

from core.ledger_integrity import ZERO_HASH, digest, verify_chain
from core.persistence import file_lock
from core.redaction import sanitize as _sanitize
from core.redaction import truncate as _truncate


class AuditLogError(Exception):
    pass


class AuditLog:
    """Thread-safe append-only audit log with a SHA-256 hash chain."""

    def __init__(self, path: str | Path, *, verify_existing: bool = True):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._seq = 0
        self._last_hash = ZERO_HASH
        self._file = None

        with file_lock(self.path.with_suffix(self.path.suffix + ".lock")):
            if self.path.exists():
                if verify_existing:
                    state = self.verify()
                    if not state["ok"]:
                        raise AuditLogError(
                            f"existing audit log is corrupted at seq {state.get('broken_at_seq')}"
                        )
                    self._seq, self._last_hash = state["records"], state["last_hash"]
                else:
                    self._load_tail()
            self._tail_signature = self._signature()

    def _signature(self):
        try:
            stat = self.path.stat()
            return stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns
        except FileNotFoundError:
            return None

    # ── lifecycle ─────────────────────────────────────────────────

    def _load_tail(self):
        """Recover seq and last_hash from the trailing record of an existing log."""
        last = None
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    last = json.loads(line)
        if last:
            self._seq = int(last.get("seq", 0))
            self._last_hash = last.get("hash", ZERO_HASH)

    def open(self) -> "AuditLog":
        if self._file is None or self._file.closed:
            self._file = self.path.open("a", encoding="utf-8")
        return self

    def close(self):
        with self._lock:
            if self._file and not self._file.closed:
                self._file.flush()
                self._file.close()
                self._file = None

    def __enter__(self) -> "AuditLog":
        return self.open()

    def __exit__(self, *exc):
        self.close()

    # ── writing ───────────────────────────────────────────────────

    def record(self, event: str, data: Optional[dict] = None) -> int:
        """Append a record and return its sequence number."""
        with self._lock, file_lock(self.path.with_suffix(self.path.suffix + ".lock")):
            if self._signature() != self._tail_signature:
                integrity = self.verify()
                if (not integrity["ok"] or not self.path.exists()
                        or integrity["records"] < self._seq):
                    raise AuditLogError("Audit log changed or was corrupted before append")
                self._seq, self._last_hash = integrity["records"], integrity["last_hash"]
                if self._file and not self._file.closed:
                    self._file.close()
            self.open()
            sequence = self._seq + 1
            payload = {
                "seq": sequence,
                "ts": _now(),
                "event": _sanitize(event),
                # Redact at the final persistence boundary so typed events,
                # generic events and future callers receive the same OPSEC
                # treatment. The sanitized representation is what the hash
                # chain authenticates.
                "data": _sanitize(data or {}),
                "prev": self._last_hash,
            }
            h = digest(payload)
            payload["hash"] = h
            line = json.dumps(payload, sort_keys=True)
            self._file.write(line + "\n")
            self._file.flush()
            self._last_hash = h
            self._seq = sequence
            self._tail_signature = self._signature()
            return self._seq

    # ── verification ──────────────────────────────────────────────

    def verify(self) -> dict:
        return verify_chain(self.path, self._seq, self._last_hash)

    def read_records(self) -> list[dict]:
        if not self.path.exists():
            return []
        records = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    records.append(json.loads(line))
        return records

    # ── typed events ──────────────────────────────────────────────

    def engagement_start(self, target: str, mode: str) -> int:
        return self.record("engagement.start", {
            "target": target, "mode": mode,
        })

    def engagement_end(self, summary: dict) -> int:
        return self.record("engagement.end", summary)

    def plan(self, plan: dict) -> int:
        safe = {
            "focus": plan.get("focus", ""),
            "hypothesis_count": len(plan.get("hypotheses", [])),
            "hypotheses": [
                {
                    "id": h.get("id"),
                    "title": h.get("title"),
                    "target": h.get("target"),
                    "action_id": h.get("action_id"),
                    "assigned_to": h.get("assigned_to"),
                }
                for h in plan.get("hypotheses", [])[:25]
            ],
            "module_sequence": plan.get("module_sequence", []),
            "watch_items": plan.get("watch_items", []),
        }
        return self.record("plan", safe)

    def action(self, action_id: str, target: str, params: dict,
               risk: str, result: dict) -> int:
        return self.record("action", {
            "action_id": action_id,
            "target": target,
            "risk": risk,
            "params": params,
            "result": _truncate(result),
        })

    def budget(self, summary: dict) -> int:
        return self.record("budget", summary)

    def operation(self, op: dict) -> int:
        """Typed event for a terminal operation result (see core/results.py)."""
        return self.record("operation.result", op)


def _now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()
