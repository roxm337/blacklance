"""Proof-quality audit for Nuclei templates.

Nuclei matches are only as strong as their matchers. A template that checks
for HTTP 200, a single generic word ("admin", "login", "index"), or a bare
version regex can fire on unrelated software and reflected input. This module
audits YAML templates for those weak shapes and returns structured warnings
that the scanner uses before promoting a match to CONFIRMED.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml


GENERIC_WORDS = frozenset({
    "admin", "login", "signin", "index", "welcome", "dashboard", "error",
    "errors", "ok", "success", "test", "true", "false", "root", "home",
    "panel", "default", "enabled", "installed", "version", "phpinfo",
    "wordpress", "joomla", "drupal", "apache", "nginx", "iis", "server",
    "html", "body", "title", "found", "not found", "404", "200", "302",
    "500", "unauthorized", "forbidden", "redirect", "submit", "search",
    "user", "users", "guest", "account", "page", "main", "hello", "world",
    "example", "demo", "sample", "data", "json", "xml", "text", "response",
    "result", "results", "api", "v1", "app", "application", "web", "site",
})

_IGNORED_KEYS = frozenset({
    "id", "info", "variables", "flow", "self-contained",
    "stop-at-first-match", "tags",
})


def _is_generic(word: str) -> bool:
    text = re.sub(r"[^a-z0-9 _./-]+", "", str(word or "").lower()).strip()
    if not text or "{{" in text:
        return False
    if text in GENERIC_WORDS:
        return True
    if len(text) <= 4 and text.isalnum():
        return True
    return False


def _version_only(regex: str) -> bool:
    text = str(regex or "")
    if "{{" in text or len(text) > 120:
        return False
    if not re.search(r"\\d|\[0-9\]|\[\\d\]", text):
        return False
    return not any(token in text.lower() for token in (
        "exec", "rce", "eval", "system", "md5", "sha", "unauthorized",
        "alert(", "success", "marker"))


def _generic_dsl(dsl: str) -> bool:
    low = str(dsl or "").lower()
    if any(token in low for token in (
            "randstr", "md5(", "sha1(", "sha256(", "status_code",
            "len(", "regex(", "base64(", "hex_encode", "to_lower(")):
        return False
    words = re.findall(r"['\"]([^'\"]+)['\"]", str(dsl or ""))
    if not words:
        return False
    return all(_is_generic(word) for word in words)


def _requests_of(template: dict) -> list[tuple]:
    requests = []
    for key, value in template.items():
        if key in _IGNORED_KEYS:
            continue
        if isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    requests.append((str(key), item))
        elif isinstance(value, dict):
            # Some protocols use a single mapping rather than a list.
            if "matchers" in value or "extractors" in value:
                requests.append((str(key), value))
    return requests


def audit_template(template, path: str = "") -> dict:
    """Audit one parsed or serialized Nuclei template.

    Returns ``{id, name, severity, path, weak, risk, warnings}`` where each
    warning is ``{rule, severity, message}``. A template with layered
    matchers, a computed/DSL proof, or an OOB marker is not flagged.
    """
    if isinstance(template, str):
        try:
            template = yaml.safe_load(template)
        except Exception as exc:
            return {"id": "", "name": "", "severity": "", "path": str(path),
                    "weak": False, "risk": "none", "warnings": [],
                    "error": f"yaml parse failed: {str(exc)[:160]}"}
    if not isinstance(template, dict):
        return {"id": "", "name": "", "severity": "", "path": str(path),
                "weak": False, "risk": "none", "warnings": [],
                "error": "template is not a mapping"}

    info = template.get("info") if isinstance(template.get("info"), dict) else {}
    template_id = str(template.get("id") or "")
    warnings = []
    requests = _requests_of(template)
    web_protocols = {"http", "websocket"}
    total_matchers = 0
    web_requests = [(p, r) for p, r in requests if p in web_protocols]
    seen_rules = set()

    def warn(rule: str, severity: str, message: str):
        key = (rule, message)
        if key in seen_rules:
            return
        seen_rules.add(key)
        warnings.append({"rule": rule, "severity": severity,
                         "message": message})

    for protocol, request in requests:
        matchers = request.get("matchers") or []
        if isinstance(matchers, dict):
            matchers = [matchers]
        matchers = [m for m in matchers if isinstance(m, dict)]
        if protocol in web_protocols:
            total_matchers += len(matchers)
        if protocol not in web_protocols or len(matchers) != 1:
            continue
        matcher = matchers[0]
        mtype = str(matcher.get("type") or "").lower()
        if mtype == "status":
            warn("status_only", "high",
                 f"{protocol}: matches on HTTP status alone")
        elif mtype == "word":
            words = [str(w) for w in (matcher.get("words") or [])]
            if words and all(_is_generic(word) for word in words):
                warn("generic_word_only", "high",
                     f"{protocol}: matches only generic word(s): "
                     + ", ".join(words[:5]))
            elif len(words) == 1:
                warn("single_word_only", "medium",
                     f"{protocol}: matches on a single word without status "
                     "or computed proof")
        elif mtype == "regex":
            regexes = [str(r) for r in (matcher.get("regex") or [])]
            if regexes and all(_version_only(r) for r in regexes):
                warn("version_only_regex", "medium",
                     f"{protocol}: matches only a version-shaped regex")
        elif mtype == "dsl":
            dsls = [str(d) for d in (matcher.get("dsl") or [])]
            if dsls and all(_generic_dsl(d) for d in dsls):
                warn("weak_dsl", "high",
                     f"{protocol}: DSL only checks generic reflected text")

    if web_requests and total_matchers == 0:
        warn("no_matchers", "high",
             "template sends web requests but has no matchers")
    if not requests:
        warn("no_requests", "medium",
             "template has no protocol requests recognized by the audit")

    risk = "none"
    if warnings:
        risk = "high" if any(w["severity"] == "high" for w in warnings) else "medium"
    return {
        "id": template_id,
        "name": str(info.get("name") or ""),
        "severity": str(info.get("severity") or "").upper(),
        "path": str(path),
        "weak": bool(warnings),
        "risk": risk,
        "warnings": warnings,
    }


def audit_template_file(path: str | Path) -> dict:
    path_obj = Path(str(path or ""))
    if not path_obj.is_file():
        return {"id": "", "name": "", "severity": "", "path": str(path_obj),
                "weak": False, "risk": "none", "warnings": [],
                "error": "template file not found"}
    try:
        text = path_obj.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return {"id": "", "name": "", "severity": "", "path": str(path_obj),
                "weak": False, "risk": "none", "warnings": [],
                "error": f"read failed: {str(exc)[:160]}"}
    return audit_template(text, str(path_obj))


def audit_templates_dir(directory: str | Path, max_files: int = 0) -> dict:
    """Audit YAML templates under a directory; bounded for large template sets."""
    root = Path(str(directory or ""))
    if not root.is_dir():
        return {"scanned": 0, "weak": 0, "by_rule": {}, "templates": [],
                "error": "template directory not found"}
    files = sorted(
        path for path in root.rglob("*")
        if path.is_file() and path.suffix.lower() in (".yaml", ".yml"))
    if max_files > 0:
        files = files[:max_files]
    weak = []
    by_rule: dict[str, int] = {}
    for path in files:
        result = audit_template_file(path)
        if not result.get("weak"):
            continue
        weak.append(result)
        for warning in result["warnings"]:
            rule = warning["rule"]
            by_rule[rule] = by_rule.get(rule, 0) + 1
    return {
        "scanned": len(files),
        "weak": len(weak),
        "by_rule": by_rule,
        "templates": weak[:100],
        "truncated": len(weak) > 100,
    }
