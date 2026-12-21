"""Nuclei template proof audit and scanner integration."""

import asyncio
from unittest.mock import patch

from core.nuclei_template_audit import (
    audit_template,
    audit_template_file,
    audit_templates_dir,
)
from modules.nuclei_scan import NucleiScan
from state.manager import StateManager


WEAK_STATUS = """
id: weak-status
info:
  name: Weak status template
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}/admin"
    matchers:
      - type: status
        status:
          - 200
"""

WEAK_GENERIC = """
id: weak-generic
info:
  name: Weak generic word
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}/login"
    matchers:
      - type: word
        part: body
        words:
          - "admin"
          - "login"
"""

STRONG_LAYERED = """
id: strong-layered
info:
  name: Strong layered template
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}/vuln"
    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
      - type: word
        part: body
        words:
          - "VulnApp Management Console v2.1.0"
"""

STRONG_DSL = """
id: strong-dsl
info:
  name: Strong computed DSL
  severity: high
http:
  - method: POST
    path:
      - "{{BaseURL}}/run"
    matchers:
      - type: dsl
        dsl:
          - "md5(randstr) == body_md5"
"""

WEAK_DSL = """
id: weak-dsl
info:
  name: Weak generic DSL
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: dsl
        dsl:
          - "contains(body, 'admin')"
"""

WEAK_VERSION = """
id: weak-version
info:
  name: Version only
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: regex
        part: body
        regex:
          - 'WordPress [0-9]+\\.[0-9]+'
"""


def test_status_only_template_is_high_risk():
    result = audit_template(WEAK_STATUS)
    assert result["weak"] is True
    assert result["risk"] == "high"
    assert result["warnings"][0]["rule"] == "status_only"


def test_generic_word_only_template_is_high_risk():
    result = audit_template(WEAK_GENERIC)
    assert result["weak"] is True
    assert result["risk"] == "high"
    assert result["warnings"][0]["rule"] == "generic_word_only"


def test_layered_and_computed_templates_are_not_flagged():
    assert audit_template(STRONG_LAYERED)["weak"] is False
    assert audit_template(STRONG_DSL)["weak"] is False


def test_generic_dsl_and_version_regex_are_flagged():
    dsl = audit_template(WEAK_DSL)
    assert dsl["weak"] is True
    assert dsl["warnings"][0]["rule"] == "weak_dsl"

    version = audit_template(WEAK_VERSION)
    assert version["weak"] is True
    assert version["warnings"][0]["rule"] == "version_only_regex"


def test_no_matchers_is_flagged():
    result = audit_template("""
id: no-matchers
info:
  name: No matchers
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
""")
    assert result["weak"] is True
    assert result["warnings"][0]["rule"] == "no_matchers"


def test_audit_template_file_and_directory(tmp_path):
    weak = tmp_path / "weak.yaml"
    weak.write_text(WEAK_STATUS, encoding="utf-8")
    strong = tmp_path / "strong.yaml"
    strong.write_text(STRONG_LAYERED, encoding="utf-8")
    assert audit_template_file(weak)["weak"] is True
    assert audit_template_file(strong)["weak"] is False
    summary = audit_templates_dir(tmp_path)
    assert summary["scanned"] == 2
    assert summary["weak"] == 1
    assert summary["by_rule"]["status_only"] == 1


def test_scanner_downgrades_weak_template_without_revalidation(tmp_path):
    weak = tmp_path / "weak.yaml"
    weak.write_text(WEAK_STATUS, encoding="utf-8")
    state = StateManager(str(tmp_path / "run" / "example.com"))
    module = NucleiScan(state, {
        "target": {"domain": "example.com"},
        "modules": {"nuclei_scan": {"template_audit": True}},
    })
    calls = []

    async def fake_reval(match, rate_limit):
        calls.append(match)
        return True, "should not be called"

    match = {
        "template_id": "weak-status",
        "template_path": str(weak),
        "name": "Weak status template",
        "severity": "HIGH",
        "type": "http",
        "matched_at": "https://example.com/admin",
    }
    with patch.object(module, "_revalidate_match", new=fake_reval):
        asyncio.run(module._record_matches(
            [match], {}, "https://example.com", ["cve"], set(), 10))

    assert calls == []
    findings = state.findings["findings"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding["severity"] == "MEDIUM"
    assert finding["confidence"] == "FIRM"
    assert finding["verified"] is False
    assert any("Template audit: status_only" in item
               for item in finding["evidence"])
    assert "Weak matcher audit" in finding["description"]


def test_parse_nuclei_jsonl_keeps_template_path():
    from tools.external import parse_nuclei_jsonl
    results = parse_nuclei_jsonl(
        '{"template-id":"x","template-path":"/templates/x.yaml",'
        '"info":{"name":"X","severity":"high"},'
        '"matched-at":"https://example.com"}\n')
    assert results[0]["template_path"] == "/templates/x.yaml"
