"""MobSF REST client — static APK/IPA analysis without linking GPL code.

MobSF is GPL-3.0. This module never imports MobSF code: it talks to the REST
API only (bare `Authorization: <key>` header), starts an ephemeral container
when no `base_url` is supplied, uses a 900 s scan timeout, and always calls
`delete_scan` (and removes the container) after the artifact is scanned.

Only `.apk` / `.ipa` files are accepted; everything else is refused before
any upload happens.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import socket
from pathlib import Path

import httpx

MOBSF_IMAGE = ("opensecurity/mobile-security-framework-mobsf@"
               "sha256:03343c048aa9991b264ecb6ebe702ef3fece00f17a080001e4371639947cc1c0")
SCAN_TIMEOUT = 900
UPLOAD_TIMEOUT = 120
READY_TIMEOUT = 120

_ALLOWED_SUFFIXES = (".apk", ".ipa")


def is_mobile_artifact(path: str) -> bool:
    return str(path or "").lower().endswith(_ALLOWED_SUFFIXES)


def _auth_headers(api_key: str) -> dict:
    """MobSF's REST API uses the bare key, never `Bearer <key>`."""
    key = str(api_key or "").strip()
    return {"Authorization": key} if key else {}


def parse_mobsf_report(report) -> list[dict]:
    """Flatten the report's appsec findings into candidate dicts."""
    if not isinstance(report, dict):
        return []
    raw = report.get("appsec")
    if isinstance(raw, dict):
        items = []
        for bucket in ("high", "warning", "info"):
            entries = raw.get(bucket)
            if isinstance(entries, list):
                for entry in entries:
                    if isinstance(entry, dict):
                        items.append({**entry, "severity": entry.get("severity")
                                      or bucket})
        raw = items if items else raw.get("findings")
    if not isinstance(raw, list):
        return []
    findings = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        title = str(entry.get("title") or entry.get("name") or "").strip()
        if not title:
            continue
        severity = str(entry.get("severity") or entry.get("stat") or "info").lower()
        findings.append({
            "title": title,
            "description": str(entry.get("description")
                               or entry.get("desc") or ""),
            "severity": severity,
            "cwe": str(entry.get("cwe") or ""),
            "masvs": str(entry.get("masvs") or ""),
            "evidence": str(entry.get("evidence") or ""),
        })
    return findings


async def _docker(args: list, timeout: int = 60) -> dict:
    """Run a docker CLI command (container lifecycle only)."""
    try:
        proc = await asyncio.create_subprocess_exec(
            "docker", *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
    except (OSError, asyncio.TimeoutError) as exc:
        return {"exit_code": -1, "stdout": "", "stderr": str(exc),
                "error": str(exc)}
    return {
        "exit_code": proc.returncode,
        "stdout": (out or b"").decode("utf-8", errors="replace"),
        "stderr": (err or b"").decode("utf-8", errors="replace"),
        "error": None,
    }


def _free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def _new_client(timeout: float):
    """Transport factory (overridable in tests)."""
    return httpx.AsyncClient(
        timeout=httpx.Timeout(timeout, connect=15.0, write=60.0),
        follow_redirects=False,
    )


async def _wait_ready(base_url: str, timeout: int = READY_TIMEOUT) -> bool:
    deadline = asyncio.get_event_loop().time() + timeout
    while asyncio.get_event_loop().time() < deadline:
        try:
            async with _new_client(10) as client:
                await client.get(f"{base_url}/api/v1/scans")
            return True
        except Exception:
            await asyncio.sleep(1.0)
    return False


async def start_ephemeral_mobsf(image: str = MOBSF_IMAGE,
                                timeout: int = READY_TIMEOUT) -> dict:
    """Start a disposable MobSF container and wait for its REST API."""
    port = _free_port()
    name = f"osint-mobsf-{secrets.token_hex(8)}"
    result = await _docker([
        "run", "-d", "--rm", "--name", name,
        "-p", f"127.0.0.1:{port}:8000", image,
    ])
    if result.get("exit_code") != 0:
        return {"available": False, "container": "", "base_url": "",
                "error": result.get("stderr") or result.get("error")
                or "docker run failed"}
    base_url = f"http://127.0.0.1:{port}"
    if not await _wait_ready(base_url, timeout=timeout):
        await stop_ephemeral_mobsf(name)
        return {"available": False, "container": "", "base_url": "",
                "error": "MobSF container did not become ready"}
    return {"available": True, "container": name, "base_url": base_url,
            "error": None}


async def stop_ephemeral_mobsf(container: str) -> bool:
    if not container:
        return True
    result = await _docker(["rm", "-f", container], timeout=30)
    return result.get("exit_code") in (0, None)


async def _upload(client, base_url: str, headers: dict,
                  artifact: Path) -> dict:
    data = artifact.read_bytes()
    try:
        response = await client.post(
            f"{base_url}/api/v1/upload", headers=headers,
            files={"file": (artifact.name, data, "application/octet-stream")},
            timeout=UPLOAD_TIMEOUT)
    except Exception as exc:
        return {"error": f"upload failed: {exc}"}
    if response.status_code != 200:
        return {"error": f"upload HTTP {response.status_code}: "
                         f"{response.text[:200]}"}
    try:
        payload = response.json()
    except ValueError:
        return {"error": "upload returned non-JSON"}
    if not isinstance(payload, dict):
        return {"error": "upload returned unexpected JSON"}
    file_hash = str(payload.get("hash") or payload.get("md5") or "")
    scan_type = str(payload.get("scan_type")
                    or artifact.suffix.lstrip(".")).lower()
    if not file_hash:
        return {"error": "upload response had no hash"}
    return {"hash": file_hash, "scan_type": scan_type, "upload": payload}


async def _delete_scan(client, base_url: str, headers: dict, file_hash: str) -> bool:
    try:
        response = await client.post(
            f"{base_url}/api/v1/delete_scan", headers=headers,
            data={"hash": file_hash}, timeout=60)
        return response.status_code == 200
    except Exception:
        return False


async def scan_artifact(artifact_path: str, base_url: str = "",
                        api_key: str = "", container_image: str = MOBSF_IMAGE,
                        timeout: int = SCAN_TIMEOUT,
                        start_container: bool = True) -> dict:
    """Upload, scan, collect the report and delete_scan — one artifact.

    Ephemeral when `base_url` is empty (container started and removed on the
    same path). `delete_scan` is attempted in `finally` whenever an upload
    hash was obtained.
    """
    artifact = Path(str(artifact_path or ""))
    if not is_mobile_artifact(artifact.name):
        return {"available": False, "findings": [], "error":
                "only .apk or .ipa artifacts are accepted"}
    if not artifact.is_file():
        return {"available": False, "findings": [],
                "error": f"artifact not found: {artifact}"}
    key = str(api_key or os.environ.get("MOBSF_API_KEY", "") or "").strip()
    if not key:
        return {"available": False, "findings": [],
                "error": "MobSF API key required (config or MOBSF_API_KEY)"}
    headers = _auth_headers(key)
    started_container = ""
    if not base_url:
        if not start_container:
            return {"available": False, "findings": [],
                    "error": "no MobSF base_url and ephemeral start disabled"}
        started = await start_ephemeral_mobsf(image=container_image)
        if not started.get("available"):
            return {"available": False, "findings": [],
                    "error": started.get("error") or "MobSF container failed"}
        base_url = str(started["base_url"]).rstrip("/")
        started_container = str(started.get("container") or "")
    else:
        base_url = base_url.rstrip("/")

    file_hash = ""
    deleted = False
    container_removed = True
    report = {}
    error = ""
    findings = []
    try:
        async with _new_client(float(timeout)) as client:
            uploaded = await _upload(client, base_url, headers, artifact)
            if uploaded.get("error"):
                error = uploaded["error"]
            else:
                file_hash = uploaded["hash"]
                scan_type = uploaded["scan_type"]
                try:
                    response = await client.post(
                        f"{base_url}/api/v1/scan", headers=headers,
                        data={"hash": file_hash, "scan_type": scan_type},
                        timeout=timeout)
                except Exception as exc:
                    error = f"scan failed: {exc}"
                else:
                    if response.status_code != 200:
                        error = (f"scan HTTP {response.status_code}: "
                                 f"{response.text[:200]}")
                    else:
                        try:
                            report = response.json()
                        except ValueError:
                            error = "scan returned non-JSON"
                        else:
                            findings = parse_mobsf_report(report)
                deleted = await _delete_scan(
                    client, base_url, headers, file_hash)
    finally:
        if started_container:
            container_removed = await stop_ephemeral_mobsf(started_container)

    return {
        "available": True,
        "artifact": str(artifact),
        "hash": file_hash,
        "scan_type": (str(report.get("scan_type") or "") or
                      (artifact.suffix.lstrip(".").lower())),
        "report": report,
        "findings": findings,
        "cleanup": {"delete_scan": deleted,
                    "ephemeral_container": started_container or "",
                    "container_removed": container_removed},
        "error": error or None,
    }
