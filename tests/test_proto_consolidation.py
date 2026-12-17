"""X1 — prototype-pollution modules consolidated behind one id.

`client_proto_pollution` is no longer registered; the client-side browser
probe runs as the `client` pass of `prototype_pollution` (and still accepts
the legacy `modules.client_proto_pollution` config section).
"""

import asyncio
import tempfile
from pathlib import Path
from unittest.mock import patch

import modules
from modules.prototype_pollution import PrototypePollution
from state.manager import StateManager


def test_only_one_prototype_pollution_id_is_registered():
    assert "prototype_pollution" in modules.MODULE_REGISTRY
    assert "client_proto_pollution" not in modules.MODULE_REGISTRY


def _state():
    return StateManager(str(Path(tempfile.mkdtemp()) / "acme.test"))


def _config(proto_cfg, extra_modules=None):
    modules_cfg = {"prototype_pollution": dict(proto_cfg)}
    modules_cfg.update(extra_modules or {})
    return {"target": {"domain": "acme.test", "base_url": "https://acme.test"},
            "modules": modules_cfg}


def test_client_pass_runs_under_prototype_pollution_id():
    state = _state()
    config = _config({"endpoints": [""], "client": {"enabled": True,
                                                    "max_pages": 2}})
    calls = []

    async def fake_client(owner, cfg):
        calls.append((owner.id, dict(cfg)))
        return {"status": "done", "reported": 1, "reason": ""}

    with patch("modules.client_proto_pollution.run_client_probe",
               new=fake_client):
        status = asyncio.run(PrototypePollution(state, config).run())

    assert status == "done"
    assert "prototype_pollution" in state.module["completed"]
    assert calls and calls[0][0] == "prototype_pollution"
    assert calls[0][1]["max_pages"] == 2


def test_legacy_client_proto_pollution_config_is_still_honoured():
    state = _state()
    config = _config({"endpoints": [""]},
                     {"client_proto_pollution": {"max_pages": 3,
                                                 "wait_ms": 500}})
    calls = []

    async def fake_client(owner, cfg):
        calls.append(dict(cfg))
        return {"status": "done", "reported": 0, "reason": ""}

    with patch("modules.client_proto_pollution.run_client_probe",
               new=fake_client):
        status = asyncio.run(PrototypePollution(state, config).run())

    assert status == "done"
    assert calls and calls[0]["max_pages"] == 3


def test_no_endpoints_and_no_client_config_still_skips():
    state = _state()
    config = _config({"endpoints": [""]})
    status = asyncio.run(PrototypePollution(state, config).run())
    assert status == "skipped"
    skipped = [e for e in state.module["skipped"]
               if e.get("module_id") == "prototype_pollution"]
    assert skipped and "endpoint" in skipped[0]["reason"]
