"""HTTP/2 CONNECT and extra desync-mode tests."""

import asyncio
import tempfile
from unittest.mock import patch

from core.http_smuggle import h2_connect_headers
from modules.http_smuggling import HTTPSmuggling
from state.manager import StateManager


def _config(**cfg):
    return {
        "target": {"domain": "example.test", "base_url": "https://example.test"},
        "auth": {"identities": []},
        "waf": {"block_codes": [429, 503]},
        "modules": {"http_smuggling": cfg},
    }


def test_h2_connect_headers_omit_scheme_and_path():
    assert h2_connect_headers("127.0.0.1:6379") == [
        (":method", "CONNECT"), (":authority", "127.0.0.1:6379")]


def test_h2_connect_probe_files_finding_when_accepted():
    state = StateManager(tempfile.mkdtemp())
    module = HTTPSmuggling(state, _config(
        h2_connect=True, h2_connect_authority="127.0.0.1:6379"))
    with patch("modules.http_smuggling.http_smuggle.h2_connect_probe",
               return_value=(True, 200, "CONNECT accepted (HTTP 200)")):
        accepted = asyncio.run(module._h2_connect_probe(
            "https://example.test/"))
    assert accepted is True
    finding = state.findings["findings"][0]
    assert finding["severity"] == "HIGH"
    assert finding["category"] == "SSRF"
    assert finding["confidence"] == "FIRM"
    assert finding["verified"] is False
    assert finding["verification"]["method"] == "h2_connect_tunnel"
    assert finding["verification"]["authority"] == "127.0.0.1:6379"


def test_h2_connect_rejected_is_negative():
    state = StateManager(tempfile.mkdtemp())
    module = HTTPSmuggling(state, _config(h2_connect=True))
    with patch("modules.http_smuggling.http_smuggle.h2_connect_probe",
               return_value=(False, 405, "CONNECT rejected (HTTP 405)")):
        accepted = asyncio.run(module._h2_connect_probe(
            "https://example.test/"))
    assert accepted is False
    assert state.findings["findings"] == []


def test_h2_desync_tries_dup_cl_as_third_mode():
    state = StateManager(tempfile.mkdtemp())
    module = HTTPSmuggling(state, _config())
    calls = []

    def probe(target, mode):
        calls.append(mode)
        if mode == "h2_dup_cl":
            return True, "next stream answered with hopefully404"
        return False, "negative"

    with patch.object(HTTPSmuggling, "_h2_probe", side_effect=probe):
        proven = asyncio.run(module._h2_desync("https://example.test/"))
    assert proven is True
    assert calls == ["h2_cl", "h2_te", "h2_dup_cl"]
    assert state.findings["findings"][0]["verification"]["method"] == \
        "h2_dup_cl_desync_oracle"
