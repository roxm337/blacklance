"""TLS verification plumbing: engine, curl fallback and config."""

import asyncio

import tools.http_engine as engine_mod
import tools.wrappers as wrappers
from tools.http_engine import HttpEngine


def test_http_engine_ca_bundle_and_verify_toggle(monkeypatch):
    calls = []
    real_context = engine_mod.ssl.create_default_context

    def fake_context(**kwargs):
        calls.append(kwargs)
        return real_context()

    monkeypatch.setattr(engine_mod.ssl, "create_default_context", fake_context)

    async def run():
        engine = HttpEngine(verify_tls=True, ca_bundle="/tmp/custom-ca.pem")
        connector = engine._ensure_connector()
        assert connector is not None
        assert calls == [{"cafile": "/tmp/custom-ca.pem"}]
        await engine.close()

        calls.clear()
        engine = HttpEngine(verify_tls=False)
        connector = engine._ensure_connector()
        assert connector is not None
        assert calls == [], "verify_tls=False must not build a verifying context"
        await engine.close()

    asyncio.run(run())


def test_configure_http_session_passes_tls_to_engine(monkeypatch):
    monkeypatch.setattr(wrappers, "_engine", None)
    saved = (wrappers._HTTP_VERIFY_TLS, wrappers._HTTP_CA_BUNDLE)
    try:
        wrappers.configure_http_session({"http": {
            "verify_tls": False, "ca_bundle": "/tmp/ca.pem"}})
        assert wrappers._HTTP_VERIFY_TLS is False
        assert wrappers._HTTP_CA_BUNDLE == "/tmp/ca.pem"
        engine = wrappers.get_engine()
        assert engine.verify_tls is False
        assert engine.ca_bundle == "/tmp/ca.pem"

        # Changing config on an existing engine updates its TLS settings.
        wrappers.configure_http_session({"http": {
            "verify_tls": True, "ca_bundle": "/tmp/other.pem"}})
        assert engine.verify_tls is True
        assert engine.ca_bundle == "/tmp/other.pem"
    finally:
        asyncio.run(wrappers.close_engine())
        wrappers._HTTP_VERIFY_TLS, wrappers._HTTP_CA_BUNDLE = saved


def _fake_subprocess(captured):
    class Proc:
        returncode = 0

        async def communicate(self):
            return b"200", b""

    async def fake_exec(*args, **kwargs):
        captured.append(list(args))
        return Proc()
    return fake_exec


def test_curl_subprocess_uses_verify_flag_or_cacert(monkeypatch):
    captured = []
    monkeypatch.setattr(wrappers.asyncio, "create_subprocess_exec",
                        _fake_subprocess(captured))
    saved = (wrappers._HTTP_VERIFY_TLS, wrappers._HTTP_CA_BUNDLE)
    try:
        wrappers._HTTP_VERIFY_TLS = False
        wrappers._HTTP_CA_BUNDLE = ""
        asyncio.run(wrappers._curl_subprocess(
            "https://example.test/", output="status", use_cookies=False))
        assert "-k" in captured[-1]

        wrappers._HTTP_VERIFY_TLS = True
        wrappers._HTTP_CA_BUNDLE = "/tmp/ca.pem"
        asyncio.run(wrappers._curl_subprocess(
            "https://example.test/", output="status", use_cookies=False))
        cmd = captured[-1]
        assert "-k" not in cmd
        assert cmd[cmd.index("--cacert") + 1] == "/tmp/ca.pem"
    finally:
        wrappers._HTTP_VERIFY_TLS, wrappers._HTTP_CA_BUNDLE = saved
