"""Local ledger integrity and privacy checks using synthetic records only."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.audit_log import AuditLog, AuditLogError
from core.mutations import MutationLedger, MutationLedgerError
from core.results import OperationsLedger, OperationsLedgerError, Outcome, ResultKind


@pytest.fixture(params=[
    (AuditLog, AuditLogError),
    (OperationsLedger, OperationsLedgerError),
    (MutationLedger, MutationLedgerError),
])
def ledger(request, tmp_path):
    cls, error = request.param
    log = cls(tmp_path / "events.jsonl")
    yield log, error
    log.close()


def append(log, value):
    if isinstance(log, AuditLog):
        log.record("example", {"label": value})
    elif isinstance(log, OperationsLedger):
        log.refuse({"id": value}, "cancelled", "Example")
    else:
        log.begin("example", "config_change", {"label": value})


def test_extra_fields_are_covered(ledger):
    log, _ = ledger
    append(log, "sample")
    row = json.loads(log.path.read_text())
    row["unexpected"] = "changed"
    log.path.write_text(json.dumps(row) + "\n")
    assert not log.verify()["ok"]


def test_live_writer_rejects_another_valid_history(ledger, tmp_path):
    log, error = ledger
    append(log, "original")
    other = type(log)(tmp_path / "other.jsonl")
    try:
        append(other, "unrelated")
        append(other, "second")
    finally:
        other.close()
    other.path.replace(log.path)
    before = log.path.read_bytes()
    with pytest.raises(error):
        append(log, "should not appear")
    assert log.path.read_bytes() == before


def test_valid_prefix_cannot_hide_lost_tail_from_existing_reader(ledger):
    log, _ = ledger
    append(log, "first")
    prefix = log.path.read_bytes()
    append(log, "last")
    log.path.write_bytes(prefix)
    assert not log.verify()["ok"]
    log.path.unlink()
    assert not log.verify()["ok"]


@pytest.mark.parametrize("damage", ["invalid-encoding", "duplicate-key", "missing-newline"])
def test_invalid_physical_rows_fail_closed(ledger, damage):
    log, error = ledger
    append(log, "first")
    body = log.path.read_bytes()
    if damage == "invalid-encoding":
        body += b"\xff\n"
    elif damage == "duplicate-key":
        body = b'{"seq":42,' + body[1:]
    else:
        body = body.rstrip(b"\n")
    log.path.write_bytes(body)
    assert log.verify()["ok"] is False
    with pytest.raises(error):
        type(log)(log.path)
    with pytest.raises(error):
        append(log, "next")
    assert log.path.read_bytes() == body


def test_independent_writers_accept_a_shared_prefix(ledger):
    log, _ = ledger
    append(log, "one")
    other = type(log)(log.path)
    try:
        append(other, "two")
        append(log, "three")
        assert other.verify()["ok"]
        assert [row["seq"] for row in log.read_records()] == [1, 2, 3]
    finally:
        other.close()


def test_reopened_writer_recovers_verified_tail(ledger):
    log, _ = ledger
    append(log, "one")
    log.close()
    reopened = type(log)(log.path)
    try:
        append(reopened, "two")
        first, second = reopened.read_records()
        assert second["seq"] == 2 and second["prev"] == first["hash"]
        assert reopened.verify()["ok"]
    finally:
        reopened.close()


def test_credentials_do_not_survive_final_serialization(ledger):
    log, _ = ledger
    details = {
        "clientSecret": "fixture-private-1",
        "Proxy-Authorization": "Basic fixture-private-2",
        "nested": [{"accessToken": "fixture-private-3"}],
        "description": "Authorization: Basic fixture-private-4",
        "endpoint": "https://member:fixture-private-5@example.invalid/",
        "message": "eyJabcdefghi.abcdefghij.fixture-private-6",
        "debug": "token=fixture-private-8 sessionId=fixture-private-9",
        "url": "https://example.invalid/?apiKey=fixture-private-10&tab=recent",
        "token_count": 19,
    }
    if isinstance(log, AuditLog):
        log.record("example", details)
    elif isinstance(log, OperationsLedger):
        operation = log.start({"id": "local", "metadata": details})
        operation.finish(Outcome.COMPLETED, ResultKind.OBSERVATION, error=details)
    else:
        log.begin("example", "config_change", details, identity="Bearer fixture-private-7")
    text = log.path.read_text()
    assert "fixture-private" not in text
    assert "token_count" in text and "example.invalid" in text and "tab=recent" in text
    assert log.verify()["ok"]
    assert details["clientSecret"] == "fixture-private-1"


def test_serialized_and_embedded_values_are_scrubbed(tmp_path):
    text = json.dumps({"password": "private phrase", "outer": [
        {"refreshToken": "private-value", "Authorization": "Basic private-key"}],
        "token_count": 12, "safe": "visible"})
    with AuditLog(tmp_path / "example.jsonl") as log:
        log.record("review", {"payload": text, "message": "password=private-test label=kept"})
        row = log.read_records()[0]
        assert "private" not in json.dumps(row)
        clean = json.loads(row["data"]["payload"])
        assert clean["safe"] == "visible" and clean["token_count"] == 12
        assert "label=kept" in row["data"]["message"]
        assert log.verify()["ok"]
