"""I6 — clairvoyance schema enumeration and GraphQL field-suggestion probes.

Clairvoyance is candidate-only: it runs after our own field-suggestion prompt
already proved the leak, and its recovered schema is recorded as evidence and
an asset, never as a finding on its own.
"""

import asyncio
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

import modules.graphql_module as gm
from actions.api import graphql as gql
from actions.registry import ActionContext, ActionRegistry
from modules.graphql_module import GraphQLAudit
from state.manager import StateManager
from tools import external
from tools.external import clairvoyance_scan, parse_clairvoyance_schema


SCHEMA = {
    "data": {"__schema": {
        "queryType": {"name": "Query"},
        "types": [
            {"name": "Query", "kind": "OBJECT", "fields": [
                {"name": "user"}, {"name": "orders"}]},
            {"name": "User", "kind": "OBJECT", "fields": [
                {"name": "id"}, {"name": "email"}]},
            {"name": "__Schema", "kind": "OBJECT", "fields": [{"name": "types"}]},
            {"name": "UserInput", "kind": "INPUT_OBJECT", "inputFields": [
                {"name": "name"}]},
        ],
    }},
}


def test_parse_clairvoyance_schema_summarises_non_introspection_types():
    summary = parse_clairvoyance_schema(SCHEMA)
    assert summary["types"] == ["Query", "User", "UserInput"]
    assert summary["type_count"] == 3
    assert summary["field_count"] == 5  # 2 + 2 fields + 1 inputField


def test_parse_clairvoyance_schema_tolerates_garbage():
    empty = {"types": [], "type_count": 0, "field_count": 0}
    assert parse_clairvoyance_schema(None) == empty
    assert parse_clairvoyance_schema("not json") == empty
    assert parse_clairvoyance_schema({"data": None}) == empty


def test_clairvoyance_missing_tool(monkeypatch):
    monkeypatch.setattr(external, "tool_available", lambda name: False)
    result = asyncio.run(clairvoyance_scan("https://t.test/graphql"))
    assert result["available"] is False
    assert result["error"] == "missing"


def test_clairvoyance_scan_bounded_args_and_report(monkeypatch, tmp_path):
    out_dir = tmp_path / "reports"
    calls = []

    async def fake_run(args, timeout=120, stdin_data=""):
        calls.append(args)
        out_path = args[args.index("-o") + 1]
        Path(out_path).write_text(json.dumps(SCHEMA), encoding="utf-8")
        return {"stdout": "", "stderr": "", "exit_code": 0, "error": None}

    monkeypatch.setattr(external, "tool_available", lambda name: True)
    monkeypatch.setattr(external, "run_command", fake_run)

    result = asyncio.run(clairvoyance_scan(
        "https://t.test/graphql", output_dir=str(out_dir), timeout=60,
        wordlist="wordlists/graphql.txt",
        headers={"Authorization": "Bearer x"}, concurrency=3))

    args = calls[0]
    assert args[0] == "clairvoyance"
    assert args[1] == "https://t.test/graphql"
    assert args[args.index("-o") + 1].startswith(str(out_dir))
    assert args[args.index("-c") + 1] == "3"
    assert args[args.index("-p") + 1] == "slow"
    assert "-k" in args
    assert args[args.index("-w") + 1] == "wordlists/graphql.txt"
    assert "Authorization: Bearer x" in args
    assert result["available"] is True
    assert result["types"] == ["Query", "User", "UserInput"]
    assert result["type_count"] == 3
    assert result["field_count"] == 5


# ── module plug ─────────────────────────────────────────────────

def _state():
    return StateManager(str(Path(tempfile.mkdtemp()) / "g.test"))


def _config(module_cfg=None):
    return {"target": {"domain": "g.test", "base_url": "https://g.test"},
            "modules": {"graphql_audit": dict(module_cfg or {})}}


def test_module_records_clairvoyance_as_evidence_and_asset_not_finding():
    state = _state()
    module = GraphQLAudit(state, _config())

    async def fake_scan(endpoint, **kwargs):
        return {"available": True, "schema": SCHEMA,
                "types": ["Query", "User", "UserInput"], "type_count": 3,
                "field_count": 5, "report_file": "r.json",
                "exit_code": 0, "error": None}

    with patch.object(gm, "tool_available", lambda name: True), \
         patch.object(gm, "clairvoyance_scan", new=fake_scan):
        asyncio.run(module._clairvoyance_enumerate("https://g.test/graphql"))

    assert state.findings["findings"] == []
    assert any(item["type"] == "clairvoyance"
               for item in state.evidence["items"])
    assets = state.get_assets_by_type("graphql_schema")
    assert assets and assets[0]["attrs"]["type_count"] == 3
    assert assets[0]["confidence"] == "TENTATIVE"


def test_module_clairvoyance_can_be_disabled():
    state = _state()
    module = GraphQLAudit(state, _config({"clairvoyance": False}))

    async def boom(*args, **kwargs):
        raise AssertionError("clairvoyance must not run when disabled")

    with patch.object(gm, "tool_available", lambda name: True), \
         patch.object(gm, "clairvoyance_scan", new=boom):
        asyncio.run(module._clairvoyance_enumerate("https://g.test/graphql"))

    assert not any(item["type"] == "clairvoyance"
                   for item in state.evidence["items"])


def test_module_skips_clairvoyance_when_binary_missing():
    state = _state()
    module = GraphQLAudit(state, _config())
    with patch.object(gm, "tool_available", lambda name: False):
        asyncio.run(module._clairvoyance_enumerate("https://g.test/graphql"))
    assert state.evidence["items"] == []


# ── field-suggestion action ─────────────────────────────────────

def _ctx(**params):
    return ActionContext(action_id="api.graphql.field_suggest",
                         params={"url": "https://t.test/graphql", **params},
                         target="https://t.test/graphql")


def test_field_suggest_action_registered_under_api_namespace():
    names = [m.id for m in ActionRegistry.list_by_category("api")]
    assert "api.graphql.field_suggest" in names


def test_field_suggest_action_extracts_suggestions(monkeypatch):
    seen = []

    async def fake_curl(url, method="GET", headers=None, data=None, **kw):
        seen.append({"data": data, "method": method})
        return {"status": 200, "headers": "",
                "body": json.dumps({"errors": [{
                    "message": ('Cannot query field "usr" on type "Query". '
                                'Did you mean "user" or "users"?')}]})}

    monkeypatch.setattr(gql, "curl", fake_curl)
    result = asyncio.run(gql.graphql_field_suggest(_ctx(field="usr")))

    assert result.success is True
    assert result.confidence == "FIRM"
    assert result.data["suggestions"] == ["user", "users"]
    assert "__typename usr" in seen[0]["data"]
    assert seen[0]["method"] == "POST"


def test_field_suggest_action_refuses_non_graphql_and_no_suggestions(monkeypatch):
    async def non_graphql(url, **kw):
        return {"status": 200, "headers": "", "body": '{"ok": true}'}

    monkeypatch.setattr(gql, "curl", non_graphql)
    result = asyncio.run(gql.graphql_field_suggest(_ctx()))
    assert result.success is False
    assert "not a GraphQL endpoint" in result.error

    async def no_suggestion(url, **kw):
        return {"status": 200, "headers": "",
                "body": json.dumps({"errors": [
                    {"message": "Cannot query field \"x\" on type \"Query\"."}]})}

    monkeypatch.setattr(gql, "curl", no_suggestion)
    result = asyncio.run(gql.graphql_field_suggest(_ctx()))
    assert result.success is False
    assert "no field suggestions" in result.error


def test_field_suggest_action_validates_inputs(monkeypatch):
    called = []

    async def fake_curl(url, **kw):
        called.append(url)
        return {"status": 200, "body": "{}"}

    monkeypatch.setattr(gql, "curl", fake_curl)
    assert asyncio.run(gql.graphql_field_suggest(
        ActionContext(action_id="api.graphql.field_suggest", params={},
                      target=""))).error == "url is required"
    assert asyncio.run(gql.graphql_field_suggest(
        _ctx(field="bad field"))).error == "field must be a GraphQL name"
    assert called == []
