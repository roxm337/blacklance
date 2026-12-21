"""R11 release artifacts: provenance, CycloneDX SBOM and license inventory.

Generates deterministic release metadata from the checkout and the installed
Python environment:
  * provenance.json        — version, git commit/branch/dirty, hashes, base pins
  * sbom.cdx.json          — CycloneDX 1.5 (Python distributions + scanner tools)
  * license_inventory.json / .md — license counts and owner-review queue

Never touches the network. `--check` fails on malformed VERSION, a version
that conflicts with an exact git tag, an unpinned Dockerfile base image, a
floating scanner install (`@latest`, `releases/latest`) or a tool/template
missing from `docker/tool_versions.json`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Conservative tool license inventory. Anything not listed is UNKNOWN and is
# queued for the owner's licensing decision rather than guessed.
TOOL_LICENSES = {
    "amass": "Apache-2.0",
    "arjun": "AGPL-3.0",
    "assetfinder": "MIT",
    "cmseek": "GPL-3.0",
    "corsy": "GPL-3.0",
    "gowitness": "GPL-3.0",
    "graphql-cop": "MIT",
    "gxss": "GPL-3.0",
    "interactsh-client": "MIT",
    "joomscan": "GPL-3.0",
    "jsluice": "MIT",
    "maigret": "MIT",
    "masscan": "AGPL-3.0",
    "paramspider": "MIT",
    "schemathesis": "MIT",
    "smuggler": "MIT",
    "subzy": "GPL-2.0",
    "uro": "Apache-2.0",
    "whatweb": "GPL-2.0",
    "wcvs": "Apache-2.0",
    "smugglex": "MIT",
    "clairvoyance": "MIT",
    "dnsreaper": "AGPL-3.0",
    "phpggc": "Apache-2.0",
    "ysoserial": "BSD-3-Clause",
    "grpcurl": "BSD-3-Clause",
    "trivy": "Apache-2.0",
    "grype": "Apache-2.0",
    "osv-scanner": "Apache-2.0",
    "syft": "Apache-2.0",
    "prowler": "Apache-2.0",
    "checkov": "Apache-2.0",
    "sqlmap": "GPL-2.0",
    "trufflehog": "AGPL-3.0",
    "gitleaks": "MIT",
    "semgrep": "LGPL-2.1",
    "dalfox": "MIT",
    "openredirex": "MIT",
    "kr": "AGPL-3.0",
    "nuclei": "MIT",
    "httpx": "MIT",
    "subfinder": "MIT",
    "katana": "MIT",
    "naabu": "MIT",
    "dnsx": "MIT",
    "ffuf": "MIT",
    "gau": "MIT",
    "hakrawler": "MIT",
    "gobuster": "Apache-2.0",
    "feroxbuster": "MIT",
    "testssl.sh": "GPL-2.0",
    "theHarvester": "GPL-2.0",
    "mobsf": "GPL-3.0",
}

REVIEW_LICENSES = {"AGPL-3.0", "GPL-2.0", "GPL-3.0", "LGPL-2.1", "UNKNOWN"}

TOOL_VERSION_FILE = Path("docker") / "tool_versions.json"
FLOATING_MARKERS = (
    ("@latest", "unpinned Go module (@latest)"),
    ("releases/latest", "floating GitHub release lookup (releases/latest)"),
    ("nuclei -update-templates", "unpinned nuclei template update"),
)


def load_tool_versions(root: Path = ROOT) -> dict:
    path = Path(root) / TOOL_VERSION_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _sha256(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


def _git(*args: str) -> str:
    try:
        out = subprocess.run(["git", *args], cwd=ROOT, capture_output=True,
                             text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return out.stdout.strip() if out.returncode == 0 else ""


def read_version(root: Path = ROOT) -> str:
    path = Path(root) / "VERSION"
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    return "0.0.0+local"


def docker_base_images(text: str) -> list[dict]:
    images = []
    for index, line in enumerate(str(text or "").splitlines(), 1):
        match = re.match(r"^\s*FROM\s+(\S+)", line, re.IGNORECASE)
        if not match:
            continue
        image = match.group(1)
        pinned = "@sha256:" in image and bool(
            re.search(r"@sha256:[0-9a-f]{64}$", image))
        images.append({"line": index, "image": image, "pinned": pinned})
    return images


def check_release(root: Path = ROOT) -> list[str]:
    problems: list[str] = []
    version = read_version(root)
    if not re.match(r"^\d+\.\d+\.\d+(?:[-+].+)?$", version):
        problems.append(f"VERSION is not SemVer: {version!r}")
    tag = _git("describe", "--tags", "--exact-match")
    if tag and version not in ("0.0.0+local",):
        expected = tag[1:] if tag.startswith("v") else tag
        if expected != version:
            problems.append(f"VERSION {version} != git tag {tag}")
    dockerfile = Path(root) / "docker" / "Dockerfile.tools"
    if dockerfile.exists():
        docker_text = dockerfile.read_text()
        for item in docker_base_images(docker_text):
            if not item["pinned"]:
                problems.append(
                    f"Dockerfile.tools:{item['line']} base image not pinned by "
                    f"digest: {item['image']}")
        for marker, description in FLOATING_MARKERS:
            if marker in docker_text:
                problems.append(
                    f"Dockerfile.tools uses {description} ({marker})")
    versions = load_tool_versions(root)
    if (Path(root) / TOOL_VERSION_FILE).exists() or versions:
        if not versions:
            problems.append(f"{TOOL_VERSION_FILE} is not valid JSON")
        else:
            try:
                from tools.external import DOCKER_TOOLS
            except Exception:
                DOCKER_TOOLS = frozenset()
            tool_map = versions.get("tools")
            if not isinstance(tool_map, dict):
                problems.append(f"{TOOL_VERSION_FILE} missing tools map")
                tool_map = {}
            for tool in sorted(DOCKER_TOOLS):
                version = str(tool_map.get(tool, "") or "").strip()
                if not version or version == "unpinned":
                    problems.append(
                        f"{TOOL_VERSION_FILE} has no pinned version for {tool}")
            templates = versions.get("templates")
            if not isinstance(templates, dict) or not templates or any(
                    not str(v or "").strip() or str(v) == "unpinned"
                    for v in templates.values()):
                problems.append(
                    f"{TOOL_VERSION_FILE} templates are missing/unpinned")
            if dockerfile.exists():
                source_text = dockerfile.read_text() + "\n" + str(
                    (Path(root) / "tools" / "mobsf.py").read_text()
                    if (Path(root) / "tools" / "mobsf.py").exists() else "")
                for tool, version in sorted((tool_map or {}).items()):
                    version = str(version or "")
                    if version and version != "unpinned" \
                            and version not in source_text:
                        problems.append(
                            f"Dockerfile.tools does not contain pinned "
                            f"version for {tool}: {version}")
                if isinstance(templates, dict):
                    for name, version in sorted(templates.items()):
                        version = str(version or "")
                        if version and version != "unpinned" \
                                and version not in dockerfile.read_text():
                            problems.append(
                                f"Dockerfile.tools does not contain pinned "
                                f"template for {name}: {version}")
    return problems


def _python_license(metadata) -> str:
    # PEP 639 SPDX expression (modern wheels omit the legacy License
    # classifier; without this most packages read as UNKNOWN).
    expression = str(metadata.get("License-Expression") or "").strip()
    if expression:
        return expression
    for classifier in metadata.get_all("Classifier") or []:
        if classifier.startswith("License ::"):
            return classifier.rsplit("::", 1)[-1].strip()
    raw = str(metadata.get("License") or "").strip().splitlines()
    if raw:
        text = raw[0].strip()
        if len(text) <= 64:
            return text
    return "UNKNOWN"


def python_components() -> list[dict]:
    from importlib import metadata as importlib_metadata
    components = []
    for dist in importlib_metadata.distributions():
        meta = dist.metadata
        name = str(meta.get("Name") or "").strip()
        if not name:
            continue
        version = str(dist.version or "").strip()
        license_name = _python_license(meta)
        components.append({
            "type": "library",
            "name": name,
            "version": version,
            "licenses": [{"license": {"name": license_name}}],
            "purl": f"pkg:pypi/{name.lower()}@{version}",
        })
    return sorted(components, key=lambda item: item["name"].lower())


def tool_components(root: Path = ROOT) -> list[dict]:
    try:
        from tools.external import DOCKER_TOOLS
    except Exception:
        DOCKER_TOOLS = frozenset()
    pinned = load_tool_versions(root)
    tool_versions = pinned.get("tools") if isinstance(
        pinned.get("tools"), dict) else {}
    components = []
    for tool in sorted(DOCKER_TOOLS):
        license_name = TOOL_LICENSES.get(tool, "UNKNOWN")
        components.append({
            "type": "application",
            "name": tool,
            "version": str(tool_versions.get(tool) or "unpinned"),
            "licenses": [{"license": {"name": license_name}}],
            "properties": [
                {"name": "osint:tool_kind", "value": "scanner"},
                {"name": "osint:license_review",
                 "value": "required" if license_name in REVIEW_LICENSES
                 else "ok"},
            ],
        })
    # Always include the REST-only MobSF image even though it has no binary.
    mobsf_image = str(pinned.get("mobsf_image") or "").strip()
    components.append({
        "type": "application",
        "name": "mobsf",
        "version": mobsf_image.split("@")[-1] if mobsf_image else "unpinned",
        "licenses": [{"license": {"name": TOOL_LICENSES["mobsf"]}}],
        "properties": [
            {"name": "osint:tool_kind", "value": "rest_image"},
            {"name": "osint:license_review", "value": "required"},
        ],
    })
    return sorted(components, key=lambda item: item["name"].lower())


def template_components(root: Path = ROOT) -> list[dict]:
    pinned = load_tool_versions(root)
    templates = pinned.get("templates")
    if not isinstance(templates, dict):
        return []
    components = []
    for name, version in sorted(templates.items()):
        components.append({
            "type": "data",
            "name": str(name),
            "version": str(version),
            "properties": [
                {"name": "osint:tool_kind", "value": "template"},
            ],
        })
    return components


def license_inventory(python_parts: list[dict],
                      tool_parts: list[dict]) -> dict:
    counts: dict[str, int] = {}
    review: list[dict] = []
    for part in python_parts + tool_parts:
        names = [entry.get("license", {}).get("name", "UNKNOWN")
                 for entry in part.get("licenses") or []]
        name = names[0] if names else "UNKNOWN"
        counts[name] = counts.get(name, 0) + 1
        if name in REVIEW_LICENSES or "UNKNOWN" in name.upper():
            review.append({
                "name": part.get("name"),
                "kind": part.get("type"),
                "license": name,
                "decision": "owner review required",
            })
    return {
        "counts": dict(sorted(counts.items())),
        "review_required": sorted(
            review, key=lambda item: (str(item.get("license")),
                                      str(item.get("name")))),
        "review_count": len(review),
        "note": ("Scan-only tools are subprocess/container boundaries; no GPL/"
                 "AGPL code is linked. Licensing choice remains the owner's."),
    }


def build_manifest(root: Path = ROOT) -> dict:
    root = Path(root)
    version = read_version(root)
    dockerfile = root / "docker" / "Dockerfile.tools"
    docker_text = dockerfile.read_text() if dockerfile.exists() else ""
    base_images = docker_base_images(docker_text)
    python_parts = python_components()
    tool_parts = tool_components(root)
    template_parts = template_components(root)
    commit = _git("rev-parse", "HEAD")
    branch = _git("rev-parse", "--abbrev-ref", "HEAD")
    dirty = bool(_git("status", "--porcelain"))
    provenance = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "version": version,
        "python": platform.python_version(),
        "git_commit": commit,
        "git_branch": branch,
        "git_dirty": dirty,
        "requirements_sha256": _sha256(root / "requirements.txt"),
        "setup_sha256": _sha256(root / "setup.py"),
        "dockerfile_sha256": _sha256(dockerfile),
        "docker_base_images": base_images,
        "docker_base_pinned": bool(base_images) and all(
            item["pinned"] for item in base_images),
        "tools": [part["name"] for part in tool_parts],
        "templates": {part["name"]: part["version"]
                      for part in template_parts},
        "check_problems": check_release(root),
    }
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": provenance["generated_at"],
            "component": {
                "type": "application",
                "name": "osint-agent",
                "version": version,
            },
            "properties": [
                {"name": "osint:git_commit", "value": commit},
                {"name": "osint:python", "value": provenance["python"]},
                {"name": "osint:version", "value": version},
            ],
        },
        "components": python_parts + tool_parts + template_parts,
    }
    licenses = license_inventory(python_parts, tool_parts)
    return {"provenance": provenance, "sbom": sbom,
            "license_inventory": licenses}


def write_manifest(out_dir: str | Path, root: Path = ROOT) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    manifest = build_manifest(root)
    sbom_path = out / "sbom.cdx.json"
    prov_path = out / "provenance.json"
    lic_json = out / "license_inventory.json"
    lic_md = out / "license_inventory.md"
    sbom_path.write_text(json.dumps(manifest["sbom"], indent=2, default=str),
                         encoding="utf-8")
    prov_path.write_text(json.dumps(manifest["provenance"], indent=2,
                                    default=str), encoding="utf-8")
    lic_json.write_text(json.dumps(manifest["license_inventory"], indent=2),
                        encoding="utf-8")
    lines = [
        "# License Inventory",
        "",
        f"Generated: {manifest['provenance']['generated_at']}",
        "",
        "## Counts",
        "",
        "| License | Components |",
        "|---|---:|",
    ]
    for name, count in manifest["license_inventory"]["counts"].items():
        lines.append(f"| {name} | {count} |")
    lines.extend([
        "",
        "## Owner Review Queue",
        "",
        "| Component | Kind | License | Decision |",
        "|---|---|---|---|",
    ])
    for item in manifest["license_inventory"]["review_required"]:
        lines.append(
            f"| {item['name']} | {item['kind']} | {item['license']} | "
            f"{item['decision']} |")
    lines.extend(["", manifest["license_inventory"]["note"], ""])
    lic_md.write_text("\n".join(lines), encoding="utf-8")
    return {"sbom": str(sbom_path), "provenance": str(prov_path),
            "license_json": str(lic_json), "license_markdown": str(lic_md),
            "provenance_data": manifest["provenance"],
            "license_inventory": manifest["license_inventory"]}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="R11 release manifest")
    parser.add_argument("--out", default="dist/release-manifest")
    parser.add_argument("--check", action="store_true",
                        help="fail on release alignment / Docker pin problems")
    args = parser.parse_args(argv)
    problems = check_release()
    if args.check and problems:
        for problem in problems:
            print(f"CHECK FAILED: {problem}", file=sys.stderr)
        return 1
    result = write_manifest(args.out)
    print(json.dumps({
        "files": {key: result[key] for key in
                  ("sbom", "provenance", "license_json", "license_markdown")},
        "version": result["provenance_data"]["version"],
        "docker_base_pinned": result["provenance_data"]["docker_base_pinned"],
        "review_required": result["license_inventory"]["review_count"],
        "problems": problems,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
