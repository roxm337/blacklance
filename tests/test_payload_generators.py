"""I9 — PHPGGC / ysoserial.net offline payload generation, gated and inert.

Both actions only build an artifact: they send nothing to a target, sit
outside the probe/routing tables, and refuse unless chains.allow_high_risk
is explicitly true on the action context.
"""

import asyncio
import base64
import hashlib

import actions.web.deserialization as de
from actions.registry import ActionContext, ActionRegistry
from core.action_routing import CATEGORY_ACTIONS, PROBE_ACTIONS
from core.chain_executor import HIGH_RISK_ALTERNATES
from tools import external
from tools.external import phpggc_generate, ysoserial_generate

B64 = base64.b64encode(b"serialized-payload-bytes").decode()


def _ctx(action_id, allow=None, **params):
    config = None
    if allow is not None:
        config = {"chains": {"allow_high_risk": allow}}
    return ActionContext(action_id=action_id, params=params,
                         target="", config=config)


def test_payload_actions_refuse_without_high_risk_gate(monkeypatch):
    called = []

    async def boom(*args, **kwargs):
        called.append(args)
        return {"available": True, "payload": B64}

    monkeypatch.setattr(de, "phpggc_generate", boom)
    monkeypatch.setattr(de, "ysoserial_generate", boom)

    for allow in (None, False):
        result = asyncio.run(de.phpggc_payload(
            _ctx("web.deserialize.phpggc", allow, chain="Monolog/RCE1")))
        assert result.success is False
        assert "chains.allow_high_risk" in result.error

    result = asyncio.run(de.ysoserial_payload(
        _ctx("web.deserialize.ysoserial", False, gadget="TypeConfuseDelegate")))
    assert result.success is False
    assert "chains.allow_high_risk" in result.error
    assert called == []


def test_phpggc_action_generates_artifact_when_allowed(monkeypatch):
    async def fake_gen(chain, **kwargs):
        return {"available": True, "tool": "phpggc", "payload": B64,
                "chain": chain, "function": kwargs.get("function"),
                "encoding": "base64", "payload_bytes": 23,
                "sha256": "abc123"}

    monkeypatch.setattr(de, "phpggc_generate", fake_gen)
    result = asyncio.run(de.phpggc_payload(
        _ctx("web.deserialize.phpggc", True, chain="Monolog/RCE1",
             function="system", arguments="id", fast_destruct=True)))

    assert result.success is True
    assert result.confidence == "FIRM"
    assert result.data["payload"] == B64
    assert result.data["chain"] == "Monolog/RCE1"
    assert result.evidence["generated_payload"] is True
    assert result.evidence["sha256"] == "abc123"


def test_ysoserial_action_generates_artifact_and_surfaces_errors(monkeypatch):
    async def fake_gen(gadget, **kwargs):
        return {"available": True, "tool": "ysoserial.net", "payload": B64,
                "gadget": gadget, "formatter": kwargs.get("formatter"),
                "encoding": "base64", "payload_bytes": 23,
                "sha256": "def456"}

    monkeypatch.setattr(de, "ysoserial_generate", fake_gen)
    result = asyncio.run(de.ysoserial_payload(
        _ctx("web.deserialize.ysoserial", True, gadget="TypeConfuseDelegate",
             formatter="BinaryFormatter", command="calc")))
    assert result.success is True
    assert result.data["gadget"] == "TypeConfuseDelegate"
    assert result.evidence["tool"] == "ysoserial.net"

    async def missing(*args, **kwargs):
        return {"available": False, "payload": "", "error": "missing"}

    monkeypatch.setattr(de, "ysoserial_generate", missing)
    result = asyncio.run(de.ysoserial_payload(
        _ctx("web.deserialize.ysoserial", True, gadget="X")))
    assert result.success is False
    assert "missing" in result.error


def test_payload_actions_are_registered_high_risk_and_never_auto_fired():
    for action_id in ("web.deserialize.phpggc", "web.deserialize.ysoserial"):
        entry = ActionRegistry.get(action_id)
        assert entry is not None
        meta = entry[0]
        assert meta.risk.value == "HIGH"
        assert meta.result_kind == "observation"
        assert meta.produces == "GeneratedPayload"
    assert "web.deserialize.phpggc" not in PROBE_ACTIONS
    assert "web.deserialize.ysoserial" not in PROBE_ACTIONS
    routed = {action for _token, action in CATEGORY_ACTIONS}
    assert "web.deserialize.phpggc" not in routed
    assert "web.deserialize.ysoserial" not in routed
    alternates = {a for alts in HIGH_RISK_ALTERNATES.values() for a in alts}
    assert "web.deserialize.phpggc" not in alternates
    assert "web.deserialize.ysoserial" not in alternates


# ── tool wrappers ───────────────────────────────────────────────

def test_phpggc_generate_builds_offline_args_and_digest(monkeypatch):
    calls = []

    async def fake_run(args, timeout=120, stdin_data=""):
        calls.append(args)
        return {"stdout": B64 + "\n", "stderr": "", "exit_code": 0,
                "error": None}

    monkeypatch.setattr(external, "tool_available", lambda name: True)
    monkeypatch.setattr(external, "run_command", fake_run)

    result = asyncio.run(phpggc_generate(
        "Monolog/RCE1", function="system", arguments="id",
        fast_destruct=True))

    assert calls[0] == ["phpggc", "-b", "-f", "Monolog/RCE1", "system", "id"]
    assert result["available"] is True
    assert result["payload"] == B64
    assert result["payload_bytes"] == len(b"serialized-payload-bytes")
    assert result["sha256"] == hashlib.sha256(
        b"serialized-payload-bytes").hexdigest()


def test_phpggc_rejects_bad_names(monkeypatch):
    monkeypatch.setattr(external, "tool_available", lambda name: True)
    result = asyncio.run(phpggc_generate("--flag"))
    assert result["available"] is False
    assert "invalid gadget chain" in result["error"]
    result = asyncio.run(phpggc_generate("Monolog/RCE1", function="sys;tem"))
    assert result["available"] is False


def test_ysoserial_generate_builds_offline_args(monkeypatch):
    calls = []

    async def fake_run(args, timeout=120, stdin_data=""):
        calls.append(args)
        return {"stdout": B64, "stderr": "", "exit_code": 0, "error": None}

    monkeypatch.setattr(external, "tool_available", lambda name: True)
    monkeypatch.setattr(external, "run_command", fake_run)
    result = asyncio.run(ysoserial_generate(
        "TypeConfuseDelegate", formatter="BinaryFormatter", command="calc"))
    assert calls[0] == ["ysoserial", "-g", "TypeConfuseDelegate",
                        "-f", "BinaryFormatter", "-o", "base64",
                        "-c", "calc"]
    assert result["tool"] == "ysoserial.net"
    assert result["payload"] == B64
    assert len(result["sha256"]) == 64


def test_payload_generators_missing_tool(monkeypatch):
    monkeypatch.setattr(external, "tool_available", lambda name: False)
    assert asyncio.run(phpggc_generate("Monolog/RCE1"))["available"] is False
    assert asyncio.run(ysoserial_generate("X"))["available"] is False
