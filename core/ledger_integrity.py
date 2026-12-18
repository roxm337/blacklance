"""Integrity checks for local, newline-delimited audit records.

A running writer remembers its last committed hash. After a restart, a
trusted external reference is needed to detect a replaced or shortened chain
that is internally consistent.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ZERO_HASH = "0" * 64


def digest(payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def verify_chain(path: Path, known_seq: int, known_hash: str) -> dict:
    """Check every field and require the writer's known prefix to remain intact."""
    count = 0
    previous = ZERO_HASH

    def failure(reason, sequence):
        return {"ok": False, "records": count, "broken_at_seq": sequence, "reason": reason}

    try:
        stream = path.open("rb")
    except FileNotFoundError:
        if known_seq:
            return failure("missing log", 1)
        return {"ok": True, "records": 0, "last_hash": previous}
    except OSError:
        return failure("unreadable log", 1)

    try:
        with stream:
            for line in stream:
                if not line.strip():
                    continue
                count += 1
                # An append must never join two JSON objects on the same line.
                if not line.endswith(b"\n"):
                    return failure("incomplete record", count)
                try:
                    row = json.loads(line.decode("utf-8"), object_pairs_hook=_unique_fields)
                    if not isinstance(row, dict):
                        return failure("invalid record", count)
                    if type(row.get("seq")) is not int or row["seq"] != count:
                        return failure("non-contiguous sequence", count)
                    if row.get("prev") != previous:
                        return failure("broken chain link", count)
                    stored = row.pop("hash", None)
                    if stored != digest(row):
                        return failure("hash mismatch", count)
                except (ValueError, RecursionError):
                    return failure("invalid JSON", count)
                if count == known_seq and stored != known_hash:
                    return failure("previously observed history changed", count)
                previous = stored
    except OSError:
        return failure("unreadable log", count + 1)

    if count < known_seq:
        return failure("truncated log", count + 1)
    return {"ok": True, "records": count, "last_hash": previous}
