"""Coverage-aware negative-retest collection.

A prior finding/asset resolves only when the module(s) that could re-observe
it completed in THIS assessment. A skipped, timed-out or un-run module leaves
absence as untested.
"""

import json
from pathlib import Path

from core.history import annotate_assets, coverage_retests, empty
from core.reporting import write_report_bundle
from state.manager import StateManager


def test_coverage_retests_selects_only_completed_owners():
    history, _ = annotate_assets([
        {"key": "url:https://example.com/a", "type": "url",
         "value": "a", "sources": ["m1"]},
        {"key": "url:https://example.com/b", "type": "url",
         "value": "b", "sources": ["m1", "m2"]},
        {"key": "url:https://example.com/c", "type": "url", "value": "c"},
    ], empty(), run_id="first")
    history["findings"] = {
        "fp-a": {"title": "A", "module_id": "m1"},
        "fp-b": {"title": "B", "module_id": "m2"},
        "fp-c": {"title": "C", "module_id": ""},
        "fp-r": {"title": "R", "module_id": "reporting"},
    }

    coverage = coverage_retests(history,
                                {"m1", "reporting", "risk_prioritization"})

    assert coverage["findings"] == {"fp-a"}
    assert coverage["assets"] == {"url:https://example.com/a"}
    # Report/synthesis modules never provide target coverage.
    assert coverage["completed_modules"] == ["m1"]


def _first_run(state):
    run = state.begin_module_run("content_discovery")
    state.add_finding(
        title="Hidden path", severity="HIGH", confidence="FIRM",
        category="Content Discovery", description="fixture",
        asset_keys=["url:https://example.com/admin"])
    state.finish_module_run(run, "done")
    state.complete_module("content_discovery")


def test_completed_module_resolves_absent_finding(tmp_path):
    state = StateManager(str(tmp_path / "run" / "example.com"))
    _first_run(state)
    first = write_report_bundle(state, "example.com")
    doc = json.loads(Path(first["regression"]).read_text())
    assert doc["counts"]["new"] == 1

    # Second run of the same module prunes its old finding and reproduces
    # nothing; because the module completed, absence is a negative retest.
    run = state.begin_module_run("content_discovery")
    state.finish_module_run(run, "done")
    state.complete_module("content_discovery")
    assert state.findings["findings"] == []

    second = write_report_bundle(state, "example.com")
    doc = json.loads(Path(second["regression"]).read_text())
    assert doc["counts"]["resolved"] == 1
    assert doc["counts"]["untested"] == 0
    assert doc["coverage"]["retested_findings"] == 1
    assert "content_discovery" in doc["coverage"]["completed_modules"]


def test_timed_out_or_uncompleted_module_leaves_absence_untested(tmp_path):
    state = StateManager(str(tmp_path / "run" / "example.com"))
    _first_run(state)
    write_report_bundle(state, "example.com")

    run = state.begin_module_run("content_discovery")
    state.finish_module_run(run, "timeout")  # non-done strips completed
    assert "content_discovery" not in state.module["completed"]

    second = write_report_bundle(state, "example.com")
    doc = json.loads(Path(second["regression"]).read_text())
    assert doc["counts"]["untested"] == 1
    assert doc["counts"]["resolved"] == 0
    assert doc["coverage"]["retested_findings"] == 0


def test_asset_resolves_only_when_all_recorded_sources_completed(tmp_path):
    state = StateManager(str(tmp_path / "run" / "example.com"))
    state.add_asset("url", "url:https://example.com/a",
                    "https://example.com/a", confidence="FIRM",
                    sources=["subdomain_enum"])
    write_report_bundle(state, "example.com")

    # The asset disappears in a later run and its only source completed.
    state.assets["nodes"] = []
    state.complete_module("subdomain_enum")
    paths = write_report_bundle(state, "example.com")
    doc = json.loads(Path(paths["regression"]).read_text())
    assert doc["assets"]["counts"]["resolved"] == 1
    assert doc["coverage"]["retested_assets"] == 1
