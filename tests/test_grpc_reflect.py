"""I7 — grpcurl reflection + method enumeration as a SAFE action."""

import asyncio

import actions.api.grpc as grpc_action
from actions.api.grpc import grpc_reflect
from actions.registry import ActionContext, ActionRegistry
from core.action_routing import action_for_category
from core.attack_graph import GRAPH_NODE_TYPES
from tools import external
from tools.external import (
    _grpc_authority,
    grpcurl_reflect,
    parse_grpcurl_names,
)


def test_parse_grpcurl_names_ignores_prose_and_errors():
    text = "grpc.health.v1.Health\nacme.Echo\n\nFailed to list: x\nspaced line\n"
    assert parse_grpcurl_names(text) == ["grpc.health.v1.Health", "acme.Echo"]


def test_grpc_authority_handles_url_and_hostport():
    assert _grpc_authority("https://api.example.test:8443") == (
        "api.example.test:8443", False)
    assert _grpc_authority("http://127.0.0.1:50051") == (
        "127.0.0.1:50051", True)
    assert _grpc_authority("grpc.example.test") == (
        "grpc.example.test:443", False)
    assert _grpc_authority("") == ("", False)


def test_grpcurl_reflect_missing_tool(monkeypatch):
    monkeypatch.setattr(external, "tool_available", lambda name: False)
    result = asyncio.run(grpcurl_reflect("grpc.example.test:443"))
    assert result["available"] is False
    assert result["error"] == "missing"


def test_grpcurl_reflect_lists_methods_and_describes(monkeypatch):
    calls = []

    async def fake_run(args, timeout=120, stdin_data=""):
        calls.append(args)
        assert args[0] == "grpcurl"
        if args[-2:] == ["example.test:443", "list"]:
            return {"stdout": "grpc.health.v1.Health\nacme.Echo\n",
                    "stderr": "", "exit_code": 0, "error": None}
        if len(args) >= 3 and args[-2] == "list":
            service = args[-1]
            body = ("Check\nWatch\n" if "Health" in service
                    else "Echo\n")
            return {"stdout": body, "stderr": "", "exit_code": 0, "error": None}
        if len(args) >= 3 and args[-2] == "describe":
            return {"stdout": f"service {args[-1]} {{ ... }}",
                    "stderr": "", "exit_code": 0, "error": None}
        return {"stdout": "", "stderr": "", "exit_code": 1,
                "error": "unexpected"}

    monkeypatch.setattr(external, "tool_available", lambda name: True)
    monkeypatch.setattr(external, "run_command", fake_run)

    result = asyncio.run(grpcurl_reflect(
        "https://example.test", max_time=10, max_services=2))

    first = calls[0]
    assert first[1] == "-insecure"
    assert first[2:4] == ["-max-time", "10"]
    assert first[-2:] == ["example.test:443", "list"]
    assert result["services"] == ["grpc.health.v1.Health", "acme.Echo"]
    assert result["methods"]["grpc.health.v1.Health"] == ["Check", "Watch"]
    assert result["methods"]["acme.Echo"] == ["Echo"]
    assert result["method_count"] == 3
    assert "service grpc" in result["describe"]["grpc.health.v1.Health"]
    assert len(calls) == 5  # list + (list, describe) x 2


def test_grpcurl_reflect_plaintext_target(monkeypatch):
    calls = []

    async def fake_run(args, timeout=120, stdin_data=""):
        calls.append(args)
        return {"stdout": "acme.Echo\n" if args[-1] == "list" else "",
                "stderr": "", "exit_code": 0, "error": None}

    monkeypatch.setattr(external, "tool_available", lambda name: True)
    monkeypatch.setattr(external, "run_command", fake_run)
    asyncio.run(grpcurl_reflect("http://127.0.0.1:50051", max_services=0))
    assert "-plaintext" in calls[0]
    assert "-insecure" not in calls[0]
    assert calls[0][-2] == "127.0.0.1:50051"


# ── action + routing ────────────────────────────────────────────

def _ctx(**params):
    return ActionContext(action_id="api.grpc.reflect",
                         params={"url": "https://example.test", **params},
                         target="https://example.test")


def test_action_is_registered_in_api_namespace():
    names = [m.id for m in ActionRegistry.list_by_category("api")]
    assert "api.grpc.reflect" in names


def test_action_returns_observation_not_finding(monkeypatch):
    async def fake_reflect(target, **kwargs):
        return {
            "available": True, "authority": "example.test:443",
            "plaintext": False,
            "services": ["acme.Echo"],
            "service_count": 1,
            "methods": {"acme.Echo": ["Echo"]},
            "method_count": 1,
            "describe": {"acme.Echo": "service acme.Echo { rpc Echo(...) }"},
        }

    monkeypatch.setattr(grpc_action, "grpcurl_reflect", fake_reflect)
    result = asyncio.run(grpc_reflect(_ctx(max_services=3)))

    assert result.success is True
    assert result.confidence == "FIRM"
    assert result.data["services"] == ["acme.Echo"]
    assert result.data["methods"]["acme.Echo"] == ["Echo"]
    assert result.evidence["grpc_reflection"] is True


def test_action_refuses_when_reflection_returns_nothing(monkeypatch):
    async def fake_reflect(target, **kwargs):
        return {"available": True, "services": [], "methods": {},
                "describe": {}, "stderr": "Failed to list services"}

    monkeypatch.setattr(grpc_action, "grpcurl_reflect", fake_reflect)
    result = asyncio.run(grpc_reflect(_ctx()))
    assert result.success is False
    assert "no services" in result.error

    result = asyncio.run(grpc_reflect(
        ActionContext(action_id="api.grpc.reflect", params={}, target="")))
    assert result.error == "target is required"


def test_action_routes_and_graph_accepts_grpc_nodes():
    assert action_for_category("gRPC Reflection Enabled") == "api.grpc.reflect"
    assert action_for_category("grpc-api") == "api.grpc.reflect"
    assert "grpc_endpoint" in GRAPH_NODE_TYPES
