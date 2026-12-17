"""Command retry policy: transient retries, never normal non-zero exits."""

import asyncio

import pytest

import tools.external as external
import tools.wrappers as wrappers


class _Proc:
    def __init__(self, out=b"ok", err=b"", rc=0):
        self._out = out
        self._err = err
        self.returncode = rc

    async def communicate(self, input=None):
        return self._out, self._err


@pytest.fixture(autouse=True)
def _restore_policy():
    saved = (external._TOOL_RETRIES, external._TOOL_RETRY_BACKOFF_MS)
    yield
    external._TOOL_RETRIES, external._TOOL_RETRY_BACKOFF_MS = saved


def test_configure_tool_backend_sets_retry_policy():
    external.configure_tool_backend({"tools": {
        "retries": 2, "retry_backoff_ms": 10}})
    assert external._TOOL_RETRIES == 2
    assert external._TOOL_RETRY_BACKOFF_MS == 10


def test_run_command_retries_transient_spawn_error(monkeypatch):
    external._TOOL_RETRIES = 1
    external._TOOL_RETRY_BACKOFF_MS = 0
    attempts = {"n": 0}

    async def fake_exec(*args, **kwargs):
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise OSError("transient spawn failure")
        return _Proc()

    monkeypatch.setattr(external.asyncio, "create_subprocess_exec", fake_exec)
    result = asyncio.run(external.run_command(["tool", "--flag"]))
    assert attempts["n"] == 2
    assert result["exit_code"] == 0
    assert result["error"] is None


def test_run_command_does_not_retry_clean_nonzero_exit(monkeypatch):
    external._TOOL_RETRIES = 2
    external._TOOL_RETRY_BACKOFF_MS = 0
    attempts = {"n": 0}

    async def fake_exec(*args, **kwargs):
        attempts["n"] += 1
        return _Proc(out=b"findings", rc=1)

    monkeypatch.setattr(external.asyncio, "create_subprocess_exec", fake_exec)
    result = asyncio.run(external.run_command(["scanner"]))
    assert attempts["n"] == 1, "non-zero exit is a normal scanner result"
    assert result["exit_code"] == 1
    assert result["error"] is None


def test_run_command_retries_timeout_then_succeeds(monkeypatch):
    external._TOOL_RETRIES = 1
    external._TOOL_RETRY_BACKOFF_MS = 0
    attempts = {"n": 0}

    class _SlowProc:
        returncode = 0

        async def communicate(self, input=None):
            raise asyncio.TimeoutError()

    async def fake_exec(*args, **kwargs):
        attempts["n"] += 1
        return _SlowProc() if attempts["n"] == 1 else _Proc()

    async def no_terminate(proc, args):
        return None

    monkeypatch.setattr(external.asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(external, "terminate_tool", no_terminate)
    result = asyncio.run(external.run_command(["tool"], timeout=1))
    assert attempts["n"] == 2
    assert result["error"] is None
    assert result["stdout"] == "ok"


def test_run_command_default_retries_zero(monkeypatch):
    external._TOOL_RETRIES = 0
    external._TOOL_RETRY_BACKOFF_MS = 0
    attempts = {"n": 0}

    async def fake_exec(*args, **kwargs):
        attempts["n"] += 1
        raise OSError("spawn failed")

    monkeypatch.setattr(external.asyncio, "create_subprocess_exec", fake_exec)
    result = asyncio.run(external.run_command(["tool"]))
    assert attempts["n"] == 1
    assert result["error"] == "spawn failed"


def test_bash_retries_transient_error(monkeypatch):
    external._TOOL_RETRIES = 1
    external._TOOL_RETRY_BACKOFF_MS = 0
    attempts = {"n": 0}

    async def fake_shell(*args, **kwargs):
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise OSError("shell spawn failed")
        return _Proc()

    monkeypatch.setattr(wrappers.asyncio, "create_subprocess_shell", fake_shell)
    result = asyncio.run(wrappers.bash("echo hi"))
    assert attempts["n"] == 2
    assert result["stdout"] == "ok"
