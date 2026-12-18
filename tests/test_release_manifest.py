"""R11 release artifacts: provenance, CycloneDX SBOM, license inventory."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import release_manifest as rm  # noqa: E402

PINNED = ("FROM golang:1-bookworm@sha256:" + "a" * 64 + " AS gobuilder\n"
          "FROM ubuntu:24.04@sha256:" + "b" * 64 + "\n")


def test_docker_base_images_detects_pins_and_unpinned():
    images = rm.docker_base_images(PINNED)
    assert [item["pinned"] for item in images] == [True, True]
    unpinned = rm.docker_base_images("FROM ubuntu:24.04\n")
    assert unpinned[0]["pinned"] is False


def test_check_release_flags_bad_version_unpinned_docker_and_tag(monkeypatch, tmp_path):
    monkeypatch.setattr(rm, "_git", lambda *args: "")
    (tmp_path / "docker").mkdir()
    (tmp_path / "docker" / "Dockerfile.tools").write_text("FROM ubuntu:24.04\n")
    (tmp_path / "VERSION").write_text("not-semver")
    problems = rm.check_release(tmp_path)
    assert any("SemVer" in problem for problem in problems)
    assert any("not pinned by digest" in problem for problem in problems)

    (tmp_path / "VERSION").write_text("1.2.3")
    (tmp_path / "docker" / "Dockerfile.tools").write_text(PINNED)
    assert rm.check_release(tmp_path) == []

    monkeypatch.setattr(rm, "_git", lambda *args: "v1.2.4")
    problems = rm.check_release(tmp_path)
    assert any("!= git tag v1.2.4" in problem for problem in problems)


def test_build_manifest_has_sbom_provenance_and_license_queue(monkeypatch):
    monkeypatch.setattr(rm, "_git", lambda *args: (
        "abc123" if args[:1] == ("rev-parse",) and args[1:2] == ("HEAD",)
        else ("main" if args[1:2] == ("--abbrev-ref",) else "")))
    manifest = rm.build_manifest(ROOT)
    provenance = manifest["provenance"]
    assert provenance["version"] == rm.read_version(ROOT)
    assert provenance["python"]
    assert provenance["docker_base_pinned"] is True
    pin_lines = provenance["docker_base_images"]
    assert pin_lines and all(item["pinned"] for item in pin_lines)

    sbom = manifest["sbom"]
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    names = {component["name"] for component in sbom["components"]}
    assert {"nuclei", "dnsreaper", "phpggc", "ysoserial", "mobsf"} <= names
    assert any(component["type"] == "library"
               for component in sbom["components"])

    inventory = manifest["license_inventory"]
    review = {item["name"]: item for item in inventory["review_required"]}
    assert review["dnsreaper"]["license"] == "AGPL-3.0"
    assert review["dnsreaper"]["decision"] == "owner review required"
    assert "trufflehog" in review
    assert inventory["counts"]["Apache-2.0"] >= 1


def test_write_manifest_emits_json_and_markdown(tmp_path):
    result = rm.write_manifest(tmp_path)
    for key in ("sbom", "provenance", "license_json", "license_markdown"):
        assert Path(result[key]).is_file()
    sbom = json.loads(Path(result["sbom"]).read_text())
    prov = json.loads(Path(result["provenance"]).read_text())
    licenses = json.loads(Path(result["license_json"]).read_text())
    assert sbom["bomFormat"] == "CycloneDX"
    assert prov["docker_base_pinned"] is True
    assert licenses["review_count"] >= 1
    markdown = Path(result["license_markdown"]).read_text()
    assert "# License Inventory" in markdown
    assert "## Owner Review Queue" in markdown
    assert "AGPL-3.0" in markdown


def test_scanner_and_template_versions_are_pinned_in_sbom():
    from tools.external import DOCKER_TOOLS

    versions = rm.load_tool_versions(ROOT)
    assert set(versions["tools"]) == set(DOCKER_TOOLS)
    assert all(str(v).strip() and v != "unpinned"
               for v in versions["tools"].values())
    components = {c["name"]: c for c in rm.tool_components(ROOT)}
    assert all(c["version"] != "unpinned" for c in components.values())
    assert components["nuclei"]["version"] == "v3.11.1"
    assert components["schemathesis"]["version"] == "4.36.3"
    assert components["dnsreaper"]["version"] == "2.0.3"
    assert components["mobsf"]["version"].startswith("sha256:")
    templates = {c["name"]: c for c in rm.template_components(ROOT)}
    assert templates["nuclei-templates"]["version"] == "v10.5.4"
    assert templates["nuclei-templates"]["type"] == "data"
    assert templates["gf-patterns"]["version"] == (
        "f686f06ae647726578920084c894100d702496cc")
    manifest = rm.build_manifest(ROOT)
    assert manifest["provenance"]["templates"]["nuclei-templates"] == "v10.5.4"
    names = {c["name"] for c in manifest["sbom"]["components"]}
    assert {"nuclei-templates", "gf-patterns"} <= names


def test_dockerfile_pins_match_manifest_and_have_no_floating_installs():
    versions = rm.load_tool_versions(ROOT)
    dockerfile = (ROOT / "docker" / "Dockerfile.tools").read_text()
    mobsf_source = (ROOT / "tools" / "mobsf.py").read_text()
    for marker, _description in rm.FLOATING_MARKERS:
        assert marker not in dockerfile, f"floating install marker: {marker}"
    for tool, version in versions["tools"].items():
        assert version in dockerfile or version in mobsf_source, (
            f"{tool} version {version!r} not present in Dockerfile")
    for name, version in versions["templates"].items():
        assert version in dockerfile, f"{name} pin missing from Dockerfile"


def test_check_release_flags_dynamic_pins_and_missing_versions(tmp_path):
    (tmp_path / "docker").mkdir()
    (tmp_path / "VERSION").write_text("1.2.3")
    (tmp_path / "docker" / "tool_versions.json").write_text(json.dumps({
        "tools": {"nuclei": "unpinned"}, "templates": {}}))
    (tmp_path / "docker" / "Dockerfile.tools").write_text(
        PINNED + "RUN go install example.com/tool@latest\n")
    monkeypatch_git = lambda *args: ""
    original = rm._git
    rm._git = monkeypatch_git
    try:
        problems = rm.check_release(tmp_path)
    finally:
        rm._git = original
    assert any("@latest" in p for p in problems), problems
    assert any("no pinned version for nuclei" in p for p in problems), problems
    assert any("no pinned version for schemathesis" in p for p in problems), problems
    assert any("templates are missing/unpinned" in p for p in problems), problems


def test_python_license_reads_spdx_license_expression():
    class Meta:
        def get_all(self, key):
            return []

        def get(self, key, default=None):
            values = {"License-Expression": "BSD-3-Clause",
                      "License": "BSD-3-Clause"}
            return values.get(key, default)

    assert rm._python_license(Meta()) == "BSD-3-Clause"


def test_check_release_flags_literal_version_drift(tmp_path):
    import shutil

    (tmp_path / "docker").mkdir()
    (tmp_path / "VERSION").write_text("1.2.3")
    shutil.copy(ROOT / "docker" / "tool_versions.json",
                tmp_path / "docker" / "tool_versions.json")
    (tmp_path / "docker" / "Dockerfile.tools").write_text(PINNED)
    original = rm._git
    rm._git = lambda *args: ""
    try:
        problems = rm.check_release(tmp_path)
    finally:
        rm._git = original
    assert any("does not contain pinned version for nuclei" in p
               for p in problems), problems
    assert any("does not contain pinned template for nuclei-templates" in p
               for p in problems), problems
