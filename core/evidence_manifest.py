"""Evidence manifests and external anchors (R10).

Local hashes detect accidental corruption and local tampering, but they are
not signatures: an attacker who replaces the evidence, the manifest and the
anchor together leaves a self-consistent store. The anchor exists so the
operator can copy one small file to an external system; only then does the
record gain an out-of-store reference point.

The anchor file says this explicitly. Nothing here claims signing or
protection against whole-store replacement.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from core.persistence import atomic_json

MANIFEST_NAME = "evidence-manifest.json"
ANCHOR_NAME = "evidence-anchor.json"
ANCHOR_NOTE = (
    "This anchor contains a local manifest hash. A local hash is not a "
    "signature and does not protect against whole-store replacement. Copy "
    "this file to an external system to anchor the record."
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def local_file(root: Path, relative: str) -> Path:
    """Resolve a saved relative file without following links out of its record."""
    if not isinstance(relative, str) or not relative or "\x00" in relative:
        raise ValueError("Invalid record path")
    name = Path(relative)
    if name.anchor or ".." in name.parts:
        raise ValueError("Invalid record path")
    root = root.resolve()
    path = root / name
    if path.resolve() != path or not path.is_file():
        raise ValueError("Missing or redirected record file")
    return path


def checked_evidence(root: Path, item: dict) -> tuple[Path, bytes]:
    """Validate the same bytes that the local viewer will parse."""
    path = local_file(root, item.get("path"))
    data = path.read_bytes()
    if ("sha256" in item and hashlib.sha256(data).hexdigest() != item["sha256"]
            or "size_bytes" in item and len(data) != item["size_bytes"]):
        raise ValueError("Evidence differs from the stored record")
    return path, data


def validate_index(state, files=None) -> None:
    """Do not replace an indexed digest with the hash of already altered bytes."""
    root = _root(state)
    index = getattr(state, "evidence", {}) or {}
    recorded = {entry["path"]: entry for entry in files} if files is not None else None
    for item in index.get("items", []):
        if "sha256" not in item:
            # Legacy items cannot establish the original content.
            continue
        try:
            path = local_file(root, item.get("path"))
            if recorded is None:
                digest, size = _sha256(path), path.stat().st_size
            else:
                entry = recorded[str(path.relative_to(root))]
                digest, size = entry["sha256"], entry["size_bytes"]
        except (KeyError, OSError, RuntimeError, ValueError) as exc:
            raise ValueError("Missing or unreadable indexed evidence") from exc
        if digest != item["sha256"] or size != item.get("size_bytes", size):
            raise ValueError("Indexed evidence has changed since collection")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _root(state) -> Path:
    return Path(state.output_dir).resolve()


def _candidate_paths(state, extra_paths: Iterable) -> list[Path]:
    root = _root(state)
    evidence_dir = Path(getattr(state, "evidence_dir",
                                root / "evidence")).resolve()
    if not evidence_dir.is_relative_to(root):
        raise ValueError("Invalid evidence directory")
    paths: list[Path] = []
    if evidence_dir.exists():
        paths.extend(path for path in evidence_dir.rglob("*")
                     if path.is_file())
    snapshot = root / "state" / "snapshot.json"
    if snapshot.is_file():
        paths.append(snapshot)
    for item in extra_paths or []:
        try:
            path = Path(item).resolve()
        except (TypeError, ValueError):
            continue
        if path.is_file():
            paths.append(path)
    unique = {path for path in paths
              if path.name not in (MANIFEST_NAME, ANCHOR_NAME)}
    return sorted(unique)


def build_manifest(state, extra_paths: Iterable = ()) -> dict:
    """Hash evidence, the state snapshot and any extra report artifacts."""
    root = _root(state)
    files = []
    for path in _candidate_paths(state, extra_paths):
        try:
            relative = str(path.relative_to(root))
        except ValueError:
            continue
        path = local_file(root, relative)
        files.append({
            "path": relative,
            "sha256": _sha256(path),
            "size_bytes": path.stat().st_size,
        })
    validate_index(state, files)
    manifest = {
        "schema_version": 1,
        "generated_at": _now(),
        "file_count": len(files),
        "total_bytes": sum(entry["size_bytes"] for entry in files),
        "files": files,
    }
    canonical = json.dumps(manifest, sort_keys=True,
                           separators=(",", ":")).encode("utf-8")
    manifest["manifest_sha256"] = hashlib.sha256(canonical).hexdigest()
    return manifest


def write_manifest(state, extra_paths: Iterable = ()) -> dict:
    """Write the manifest and its external-anchor file; return both paths."""
    manifest = build_manifest(state, extra_paths)
    root = _root(state)
    manifest_path = root / MANIFEST_NAME
    anchor_path = root / ANCHOR_NAME
    atomic_json(manifest_path, manifest)
    anchor = {
        "schema_version": 1,
        "manifest": MANIFEST_NAME,
        "manifest_sha256": manifest["manifest_sha256"],
        "generated_at": manifest["generated_at"],
        "note": ANCHOR_NOTE,
    }
    atomic_json(anchor_path, anchor)
    return {"path": str(manifest_path), "anchor": str(anchor_path),
            "manifest": manifest}


def verify_manifest(state, manifest_path: str | Path = "",
                    anchor_path: str | Path = "") -> dict:
    """Recompute every hash and verify the manifest and anchor linkage."""
    root = _root(state)
    manifest_file = Path(manifest_path) if manifest_path \
        else root / MANIFEST_NAME
    anchor_file = Path(anchor_path) if anchor_path else root / ANCHOR_NAME
    try:
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"ok": False, "reason": "manifest missing or unreadable"}
    files = manifest.get("files") if isinstance(manifest, dict) else None
    if not isinstance(files, list):
        return {"ok": False, "reason": "manifest has no file list"}

    changed, missing = [], []
    seen = set()
    total = 0
    for entry in files:
        if not isinstance(entry, dict):
            changed.append("<invalid entry>")
            continue
        relative = entry.get("path")
        size = entry.get("size_bytes")
        if (not isinstance(relative, str) or not relative or relative in seen
                or type(size) is not int or size < 0):
            changed.append("<invalid entry>")
            continue
        seen.add(relative)
        total += size
        try:
            path = local_file(root, relative)
            if _sha256(path) != entry.get("sha256") or path.stat().st_size != size:
                changed.append(relative)
        except (ValueError, RuntimeError, OSError):
            missing.append(relative)

    stored = str(manifest.get("manifest_sha256") or "")
    canonical = json.dumps(
        {key: value for key, value in manifest.items()
         if key != "manifest_sha256"},
        sort_keys=True, separators=(",", ":")).encode("utf-8")
    manifest_ok = (manifest.get("schema_version") == 1
                   and manifest.get("file_count") == len(files)
                   and manifest.get("total_bytes") == total
                   and stored == hashlib.sha256(canonical).hexdigest())

    try:
        anchor = json.loads(anchor_file.read_text(encoding="utf-8"))
        anchor_ok = (isinstance(anchor, dict) and anchor.get("schema_version") == 1
                     and anchor.get("manifest") == MANIFEST_NAME
                     and anchor.get("manifest_sha256") == stored)
    except (OSError, ValueError):
        anchor_ok = False

    return {
        "ok": bool(manifest_ok and not changed and not missing
                   and anchor_ok),
        "files_checked": len(files),
        "changed": changed,
        "missing": missing,
        "manifest_ok": manifest_ok,
        "anchor_ok": anchor_ok,
    }
