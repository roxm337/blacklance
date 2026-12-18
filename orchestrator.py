#!/usr/bin/env python3
"""OSINT Agent Orchestrator — LLM-powered or autonomous recon pipeline."""

import asyncio
import argparse
import sys
import yaml
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import logging
from state.manager import StateManager
from modules import MODULE_REGISTRY, get_all_module_ids
from tools.wrappers import (
    close_engine, configure_http_budget, configure_http_limiter,
    configure_http_session, configure_request_observer,
    curl_with_status, engine_stats,
)
from tools.external import configure_tool_backend, configure_tool_budget
from core.attack_graph import AttackGraph, AttackPath
from core.surface import seed_surface
from core.budget_manager import BudgetManager, BudgetExceededError
from core.results import (Outcome, ResultKind, reset_op_context,
                          set_op_context)
from actions import ActionRegistry, ActionContext, list_actions
from actions.registry import ActionMeta, RiskLevel
from core.verification_oracle import configure_oob

logger = logging.getLogger("osint-agent")

logging.basicConfig(level=logging.INFO, format="%(message)s")


def probe_chains_first(graph, chains, proposed):
    """Put the planner's own probes ahead of every chain the graph offers.

    `find_chains` scores a path by multiplying likelihood by impact, so a
    proposed probe edge — 0.3 likelihood, 0.9 impact — scores 0.27 and falls
    under the 0.3 floor the chain search is called with. Arming these edges
    used to happen only when `chains` came back empty, which is exactly what
    happened while the graph held nothing else: the plan ran because there
    was nothing to crowd it out. Once the seeder started finding an S3 bucket
    and archived JavaScript, the graph returned 38 chains, the arming branch
    was skipped, the 25 proposed probes were printed and then never executed,
    and the run rediscovered no SQL injection that earlier sections had
    already proved on the same target. A plan that is printed and not run is
    the same failure as one that was never made, so the probes are now
    spliced in unconditionally, deduplicated against the chains, and lead the
    queue the executor takes its window from.

    Returns `(chains, probe_chains)` — the new list and the part of it that
    came from the plan, so the caller can report both counts honestly.
    """
    if not proposed:
        return list(chains), []
    already = {(edge.source_id, edge.target_id, edge.action_id)
               for path in chains for edge in path.edges}
    probe_chains = []
    for edge in proposed:
        if edge.source_id not in graph.nodes or edge.target_id not in graph.nodes:
            continue
        if (edge.source_id, edge.target_id, edge.action_id) in already:
            continue
        already.add((edge.source_id, edge.target_id, edge.action_id))
        probe_chains.append(AttackPath(
            nodes=[graph.nodes[edge.source_id], graph.nodes[edge.target_id]],
            edges=[edge],
            score=round(edge.likelihood * edge.impact, 3),
            summary=f"{graph.nodes[edge.source_id].label} "
                    f"--[{edge.edge_type}]--> "
                    f"{graph.nodes[edge.target_id].label}",
        ))
    if not probe_chains:
        return list(chains), []
    return probe_chains + list(chains), probe_chains


def _deep_merge(base: dict, override: dict) -> dict:
    """Recursively layer `override` over `base`.

    Nested mappings merge key by key; anything else — a list of identities, a
    scalar, an explicitly empty value — is taken whole from the override, so a
    config file can still *replace* a list rather than have it unioned.
    """
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def _dep_inputs_grew(state, dep_id: str) -> bool:
    """A finished dependency runs again only when new assets landed since
    its last finished run. Without this, every dependent re-triggers the
    same sweep: on quiet targets parameter_discovery ran 10x and
    wayback_machine 3x, each paying full tool timeouts for identical
    empty results. Runs are recorded finished whatever the outcome
    (done/skipped/blocked/timeout), so this also gates retries."""
    runs = [r for r in state.module.get("runs", [])
            if r.get("module_id") == dep_id and r.get("finished_at")]
    if not runs:
        return True
    last_assets = runs[-1].get("assets_after")
    if last_assets is None:
        return True
    return len(state.assets.get("nodes", [])) > last_assets


def _no_probe_hint(risk_ceiling: str) -> str:
    """Follow-up when no probes were proposed. Raising the ceiling only
    helps while detection actions are locked out (SAFE/LOW); at MEDIUM+
    the honest answer is that the surface holds no testable parameters."""
    if risk_ceiling in ("SAFE", "LOW"):
        return "Raise with --max-risk MEDIUM to run detection actions."
    return ("Detection actions are allowed at this ceiling — "
            "the surface holds no testable parameters.")


class Orchestrator:
    """Main orchestrator. Runs all modules in stage order."""

    @property
    def audit(self):
        if getattr(self, "_audit", None) is None:
            from core.audit_log import AuditLog
            self._audit = AuditLog(self.state.state_dir / "engagement.audit.jsonl")
            self.state.audit = self._audit
        return self._audit

    @audit.setter
    def audit(self, value):
        self._audit = value

    @staticmethod
    def _read_config_file(path: str) -> dict:
        """Read one YAML file as a dict, or {} if it is absent or unreadable."""
        p = Path(path)
        if not p.exists():
            return {}
        try:
            loaded = yaml.safe_load(p.read_text())
        except Exception as e:
            print(f"Warning: Could not load config: {e}")
            return {}
        return loaded if isinstance(loaded, dict) else {}

    def __init__(self, target: str, output_dir: str,
                 config_path: str = "config.yaml",
                 mode: str = "auto", resume_budget: bool = False,
                 run_mode: str = "fresh", assessment_id: str = None,
                 from_assessment: str = None, active: bool | None = None):
        self.raw_target = target
        self.output_dir = Path(output_dir)
        self.config = self._load_config(config_path)
        # "active" is a capability flag, not a run mode. Conflating the two
        # made `--active --mode llm` silently run deterministic modules.
        self.active = (mode == "active") if active is None else bool(active)
        self.mode = "auto" if mode == "active" else mode  # auto | llm | module
        self._surface_seeded = False

        # Extract domain from URL if target is a full URL
        parsed = urlparse(target if "://" in target else f"//{target}")
        self.domain = parsed.hostname or target.strip().rstrip("/").split("/")[0]
        self.target = self.domain

        # Set target
        self.config["target"]["domain"] = self.domain
        # Normalise to a fetchable URL before modules see it. `target` is
        # whatever the user typed, so `-t localhost:3000` reached every module
        # as the scheme-less string "localhost:3000"; each then fell back to
        # `https://{domain}` and dialled 443, which is why a module that works
        # when called directly reported 0 files analysed under the CLI. Store
        # the resolved form and keep the literal in `target_input`.
        self.config["target"]["target_input"] = target
        self.config["target"]["raw_url"] = self.base_url
        self.config["target"]["scheme"] = urlparse(self.base_url).scheme
        self.config["target"]["mode"] = self.mode
        self.config["target"]["active"] = self.active

        from core.assessments import AssessmentStore, AssessmentLease
        if resume_budget and run_mode != "resume":
            raise ValueError("--resume-budget requires --run-mode resume and --assessment")
        self.assessment_store = AssessmentStore(self.output_dir, self.base_url)
        # Canonical aliases must keep artifact filenames and host-level dedup stable.
        self.domain = urlparse(self.assessment_store.origin).hostname
        self.target = self.domain
        self.config["target"]["domain"] = self.domain
        self.assessment = self.assessment_store.select(
            run_mode, assessment_id=assessment_id, parent_id=from_assessment)
        self._assessment_lease = AssessmentLease(self.assessment.directory)
        self.run_mode = run_mode
        try:
            self._initialize_assessment_runtime()
        except BaseException:
            self.close()
            raise

        self.execute_chains = False
        self.max_risk = "DESTRUCTIVE"
        self.max_actions = 0
        self.max_chains = 0

    def _initialize_assessment_runtime(self):
        self.state = StateManager(str(self.assessment.directory))
        if self.state.module.get("assessment") != self.assessment.metadata:
            raise ValueError("Assessment metadata does not match its committed state")
        self.config["assessment"] = dict(self.assessment.metadata)
        from core.audit_log import AuditLog
        self.audit = AuditLog(self.state.state_dir / "engagement.audit.jsonl")
        self.state.audit = self.audit
        from core.results import OperationsLedger, configure_wire_recorder
        self.operations = OperationsLedger(
            self.state.state_dir / "operations.jsonl")
        # Transport hooks report wire accounting into the ledger, attributed
        # to whichever operation the calling context is bound to.
        configure_wire_recorder(self.operations.note_accounting)
        from core.mutations import MutationLedger
        self.mutations = MutationLedger(
            self.state.state_dir / "mutations.jsonl")
        self.state._mutations = self.mutations
        # A resumed assessment retains its counters. Fresh/retest cannot be
        # turned into budget resume by an old operator-local configuration.
        self.config.setdefault("budget_limits", {})["resume"] = self.run_mode == "resume"

        # One budget follows the engagement through modules, pentest chains and
        # autonomous agents. Counters are atomically checkpointed after every
        # reservation so an interrupted run can be resumed deliberately.
        self.budget = BudgetManager(
            self.config,
            checkpoint_path=self.state.state_dir / "budget.json",
        )
        # OPSEC posture (gap #4): a detectability ceiling + weighted noise
        # budget + optional pacing, read from `opsec:`. Permissive by default
        # (no ceiling, unlimited budget, no pacing), so a run without the
        # config block behaves exactly as before.
        from core.opsec import OpsecPolicy
        self.opsec = OpsecPolicy(self.config)
        recovered = self.state.recover_interrupted_runs() if self.run_mode == "resume" else []
        if recovered:
            self.state.save()
        self.audit.record("assessment.open", {
            "assessment": self.assessment.metadata, "lifecycle": self.run_mode,
            "interrupted_runs": recovered,
        })
        configure_http_budget(self.budget)
        configure_tool_budget(self.budget)
        # Count wire requests from modules, pentest actions and agents alike.
        # BaseModule installs this too, but chain execution runs outside a
        # module and used to leave `stats.total_requests` frozen.
        configure_request_observer(self.state.record_request)

        configure_oob(self.config)

    def close(self):
        if getattr(self, "_closed", False):
            return
        self._closed = True
        audit = getattr(self, "_audit", None)
        operations = getattr(self, "operations", None)
        lease = getattr(self, "_assessment_lease", None)
        try:
            state = getattr(self, "state", None)
            if state is not None:
                try:
                    state.prune_orphan_evidence(min_age_seconds=3600)
                except Exception as exc:
                    logger.warning("Orphan evidence sweep failed: %s", exc)
            budget = getattr(self, "budget", None)
            if budget is not None:
                budget.checkpoint()
        finally:
            try:
                if audit is not None:
                    audit.close()
            finally:
                if operations is not None:
                    operations.close()
                if lease is not None:
                    lease.close()

    def _require_open(self):
        if getattr(self, "_closed", False):
            raise ValueError("Assessment executor is closed; resume it with a new Orchestrator")

    def _load_config(self, path: str) -> dict:
        """Load YAML config, laying the given file over `config.yaml`.

        `-c` used to *replace* the whole configuration. The file an operator
        actually writes for a scoped run carries only what differs — identities
        for two test accounts — and passing it deleted every wordlist,
        threshold and module switch in the product along with everything it
        meant to set. `misconfig_probes` then reported "Checking 0 of 0 paths"
        and `content_discovery` skipped its wordlist, both as green
        completions, because the config no longer contained the lists they
        read. Merge instead: the file wins where it speaks and the rest stays.
        """
        override = self._read_config_file(path)
        # The default config is this file; merging it onto itself is a no-op,
        # so skip it rather than depend on that arithmetic.
        try:
            is_default = Path(path).resolve() == Path("config.yaml").resolve()
        except OSError:
            is_default = False
        base = {} if is_default else self._read_config_file("config.yaml")
        if not base and (not is_default or not override):
            # config.yaml is gitignored, so fresh clones do not have one.
            # Without this the merge base is empty and a scoped -c run
            # silently loses every wordlist — the exact defect this
            # layering exists to prevent. The example is the product
            # defaults; it lives next to this file, not in CWD.
            from osint_agent_resources import resource_path
            example = resource_path("config.example.yaml")
            base = self._read_config_file(str(example))
        if not override:
            if base:
                return base
        elif base:
            override = _deep_merge(base, override)
        if override:
            return override
        # Default config
        return {
            "target": {"domain": "", "mode": "active"},
            "paths": {"output_dir": "reports", "state_dir": "reports/services/{origin_key}/assessments/{assessment_id}/state"},
            "rate_limits": {"default": {"concurrent": 5, "per_minute": 60}},
            "detectability": {"default": "high"},
            "waf": {"block_codes": [503, 429], "honeypot_codes": [500]},
            "modules": {"auto_run": True, "max_consecutive_empty": 5},
            "wordlists": {"subdomains": [], "misconfig_paths": [], "wp_paths": [],
                          "bucket_prefixes": [""], "bucket_suffixes": [""],
                          "cloud_providers": {}},
        }

    def print_preflight(self, context: dict | None = None) -> dict:
        """Backend/LLM/budget/identity readiness, printed before modules run.

        Called once from main() so every entry path (auto, llm, module,
        pentest, agent) reports the same readiness block.
        """
        from core.preflight import preflight
        report = preflight(self.config, context)
        print(f"\n  READINESS")
        for line in report["warnings"]:
            print(f"  ⚠ {line}")
        for line in report["notices"]:
            print(f"  • {line}")
        print()
        return report

    async def run_all(self):
        """Run all modules in sequence."""
        self._require_open()
        # Configure rate limiter from config
        rl = self.config.get("rate_limits", {}).get("http", {})
        configure_http_limiter(
            max_concurrent=rl.get("concurrent", 5),
            max_per_minute=rl.get("per_minute", 60),
        )
        configure_http_session(self.config)
        configure_tool_backend(self.config)

        print(f"\n{'='*60}")
        print(f"  OSINT Agent — {self.target}")
        label = self.mode.upper()
        if self.active:
            label += " + ACTIVE"
        print(f"  Mode: {label}")
        print(f"  Assessment: {self.state.module.get('assessment', {}).get('assessment_id', 'legacy')}")
        print(f"  Output: {self.state.output_dir}")
        print(f"{'='*60}\n")

        # The surface seeder read the target's own bundles before the modules
        # ran. It used to be pentest-only, so in a normal pipeline the module
        # that most needs it never saw it: `idor_differ` reported "Testing 0
        # object endpoint(s)" on a target whose entire access-control surface
        # is object references. The derived templates are the input that makes
        # two-session comparison possible at all.
        await self._seed_surface()

        module_ids = get_all_module_ids()

        for module_id in module_ids:
            if not self.budget.check():
                print(f"  Budget exhausted — stopping pipeline: "
                      f"{', '.join(self.budget.state.exceeded)}")
                break
            # Skip if already completed
            if self.state.is_module_complete(module_id):
                print(f"  ⏭ {module_id}: already complete, skipping "
                      f"(use a fresh assessment or retest to run again)")
                self.operations.refuse(
                    {"kind": "module", "id": module_id}, "already_complete",
                    "module already complete in this assessment",
                    target=self._safe_base_url())
                continue

            entry = MODULE_REGISTRY.get(module_id)
            if not entry:
                continue

            # Auto mode is genuinely passive. A specifically requested module
            # remains an explicit operator choice and is handled by run_module.
            if entry.get("active") and not self.active:
                self.state.skip_module(
                    module_id, "active module requires --active")
                self.operations.refuse(
                    {"kind": "module", "id": module_id}, "active_gated",
                    "active module requires --active", target=self._safe_base_url())
                continue

            # The OPSEC gate lives in `_run_module`, not here: the pipeline
            # loop is only one of four ways a module starts, and a ceiling
            # enforced at one caller but not `--module`, the LLM loop or an
            # auto-run dependency is not a ceiling. Admission also charges the
            # noise budget, so it must happen where the module actually runs.

            # Check dependencies
            deps = entry.get("depends_on", [])
            missing_deps = [d for d in deps if not self.state.is_module_complete(d)]
            if missing_deps:
                # Auto-run dependencies if not done — but a finished
                # dependency runs again only on new inputs, or quiet
                # targets pay for the same empty sweep per dependent.
                for dep_id in missing_deps:
                    if dep_id in module_ids \
                            and _dep_inputs_grew(self.state, dep_id):
                        await self._run_module(dep_id)

            # Run module
            await self._run_module(module_id)

        # Summary
        summary = self.state.summary()
        print(f"\n{'='*60}")
        print(f"  INVESTIGATION COMPLETE")
        print(f"  Target: {self.target}")
        print(f"  Assets: {summary['assets']}")
        print(f"  Findings: {summary['findings']}")
        print(f"  Requests: {summary['total_requests']}")
        print(f"  Completed: {len(summary['modules_completed'])} modules")
        print(f"  Report: {self.state.output_dir / f'{self.target}_report.md'}")
        from core.preflight import coverage_lines
        for line in coverage_lines(self.state):
            print(f"  {line}")
        print(f"{'='*60}\n")

        self.state.save()

    async def run_llm(self):
        """Run investigation guided by LLM decisions."""
        self._require_open()
        from agents.orchestrator_agent import LLMOrchestrator

        rl = self.config.get("rate_limits", {}).get("http", {})
        configure_http_limiter(
            max_concurrent=rl.get("concurrent", 5),
            max_per_minute=rl.get("per_minute", 60),
        )
        configure_http_session(self.config)

        agent = LLMOrchestrator(self.state, self.config, budget=self.budget)

        print(f"\n{'='*60}")
        print(f"  OSINT Agent — {self.target}")
        print(f"  Mode: LLM ({agent.model})")
        print(f"  Assessment: {self.state.module.get('assessment', {}).get('assessment_id', 'legacy')}")
        print(f"  Output: {self.state.output_dir}")
        print(f"{'='*60}\n")

        max_iterations = 30
        for iteration in range(max_iterations):
            if not self.budget.check():
                print(f"  Budget exhausted — stopping LLM orchestration: "
                      f"{', '.join(self.budget.state.exceeded)}")
                break
            decision = await agent.decide_next()
            logger.info(f"LLM decision: {decision}")

            if decision == "COMPLETE":
                print("\n  LLM: Investigation complete.")
                break

            if decision.startswith("RUN_MODULE:"):
                module_id = decision.split(":", 1)[1].strip()
                if module_id not in MODULE_REGISTRY:
                    logger.info(f"  LLM requested unknown module: {module_id}")
                    self.operations.refuse(
                        {"kind": "module", "id": module_id}, "unknown_module",
                        "LLM requested an unregistered module",
                        target=self._safe_base_url())
                    continue
                if MODULE_REGISTRY[module_id].get("active") and not self.config.get("target", {}).get("active", False):
                    self.state.skip_module(module_id, "active module requires --active")
                    self.operations.refuse(
                        {"kind": "module", "id": module_id}, "active_gated",
                        "active module requires --active",
                        target=self._safe_base_url())
                    continue
                if self.state.is_module_complete(module_id):
                    logger.info(f"  {module_id} already complete, skipping.")
                    self.operations.refuse(
                        {"kind": "module", "id": module_id}, "already_complete",
                        "module already complete in this assessment",
                        target=self._safe_base_url())
                    continue
                await self._run_module(module_id)

        summary = self.state.summary()
        print(f"\n{'='*60}")
        print(f"  INVESTIGATION COMPLETE (LLM mode)")
        print(f"  Target: {self.target}")
        print(f"  Assets: {summary['assets']}")
        print(f"  Findings: {summary['findings']}")
        print(f"  Requests: {summary['total_requests']}")
        print(f"  Completed: {len(summary['modules_completed'])} modules")
        print(f"  Report: {self.state.output_dir / f'{self.target}_report.md'}")
        from core.preflight import coverage_lines
        for line in coverage_lines(self.state):
            print(f"  {line}")
        print(f"{'='*60}\n")

        self.state.save()

    @property
    def base_url(self) -> str:
        """The target as a fetchable URL, port included.

        `self.domain` is `urlparse(...).hostname`, which drops the port. That
        is the right shape for a directory name and the wrong shape for a
        request, so `localhost:3000` would otherwise be dialled as
        `http://localhost/` — port 80, nothing there, a silent empty scan.
        """
        target = self.config.get("target") or {}
        # `target_input` is what the user literally typed, so it has to be
        # checked before `raw_url`: during __init__ this property is read
        # before `raw_url` has been rewritten, and picking up a stale value
        # from the config file is how `localhost:3000` became something else.
        raw = str(target.get("target_input") or target.get("raw_url") or "").strip()
        from core.assessments import target_url
        return target_url(raw or f"https://{self.domain}")

    async def _seed_surface(self):
        """Add declared API surface to state when recon has not found any.

        Reads the target's own JavaScript rather than guessing at common
        paths. A guess that happens to be right is indistinguishable from a
        guess that was never checked, and a guess that is wrong generates
        findings about an endpoint the target does not have.
        """
        if self.state.assets.get("nodes"):
            return None

        base = self.base_url
        async def fetch_text(url):
            result = await curl_with_status(url, timeout=20)
            return int(result.get("status", 0) or 0), str(result.get("body", "") or "")

        print(f"  No surface in state — reading API surface from {base}")
        try:
            seed = await seed_surface(fetch_text, base)
        except Exception as exc:  # noqa: BLE001 - seeding must never abort a run
            print(f"  Surface seeding failed: {exc}")
            return None

        for url, param, source in seed.seeded_params(base):
            self.state.add_asset(
                asset_type="endpoint", key=url, value=url,
                confidence="CONFIRMED", sources=[source],
                attrs={"url": url, "param": param},
            )
        for url in seed.urls(base, limit=40):
            self.state.add_asset(
                asset_type="endpoint", key=url, value=url,
                confidence="CONFIRMED", sources=["surface-seed: declared in bundle"],
                attrs={"url": url},
            )

        # Object references, kept TENTATIVE because the template is
        # reassembled from two halves of a class body rather than written down
        # whole. A collection endpoint with no way to address an individual
        # record gives an authorisation tester nothing to test, so recording
        # that one exists matters more than being certain of its exact shape.
        for url, template in seed.object_refs(base):
            self.state.add_asset(
                asset_type="endpoint", key=url, value=url,
                confidence="TENTATIVE",
                sources=["surface-seed: derived from service base path"],
                attrs={"url": url, "template": template, "object_ref": True},
            )

        s = seed.summary()
        self.state.save()
        param_pairs = len(seed.seeded_params(base))
        print(f"  Seeded {param_pairs} parameterised endpoint(s) and "
              f"{s['api_paths']} path(s) from {s['scripts_fetched']} script(s)")
        if s["injectable_params"]:
            print(f"  Declared parameter(s): {', '.join(s['injectable_params'])}")
        if s["object_templates"]:
            print(f"  Derived object reference(s) (access-control surface): "
                  f"{', '.join(s['object_templates'][:6])}"
                  f"{' …' if len(s['object_templates']) > 6 else ''}")
        if s["parameterised_names_unknown"]:
            print(f"  Parameterised, names not in bundle: "
                  f"{len(s['parameterised_names_unknown'])} path(s)")
        if s["truncated"]:
            print("  Surface truncated at the seeder's limits.")
        if not seed.paths:
            print("  No API surface declared in the target's scripts — nothing to probe.")
        return seed

    async def run_pentest(self):
        """Post-OSINT pentesting mode: build attack graph, discover chains, execute actions."""
        self._require_open()
        print(f"\n{'='*60}")
        print(f"  PENTEST MODE — Attack Graph + Action Library")
        print(f"  Target: {self.target}")
        print(f"{'='*60}\n")

        # --pentest can run without run_all; configure the transport here or
        # the seeder/actions inherit an unconfigured session and limiter.
        rl = self.config.get("rate_limits", {}).get("http", {})
        configure_http_limiter(
            max_concurrent=rl.get("concurrent", 5),
            max_per_minute=rl.get("per_minute", 60),
        )
        configure_http_session(self.config)
        configure_tool_backend(self.config)

        # Init budget
        # A graph built only from prior recon is empty on a fresh target, and
        # an empty graph reports zero findings while looking indistinguishable
        # from a clean one. Read the surface out of the target's own assets
        # before giving up on it.
        await self._seed_surface()

        # Build attack graph from current state
        graph = AttackGraph(self.state, config=self.config)
        graph.build()
        graph.save(str(self.state.output_dir / "attack_graph.json"))
        action_count = ActionRegistry.size()
        print(f"  Attack graph: {len(graph.nodes)} nodes, {len(graph.edges)} edges")
        print(f"  Actions available: {action_count}")
        print(f"  Budget: {self.budget.max_requests} requests, {self.budget.max_wall_clock}s wall clock\n")

        # Print action inventory
        print(f"  Registered actions:")
        for meta in sorted(list_actions(), key=lambda m: m.id):
            print(f"    [{meta.risk.value:12s}] {meta.id:30s} {meta.description[:60]}")
        print()

        # Propose probes before looking for chains. Edges built only from
        # already-confirmed vulns meant a clean scan produced zero chains, so
        # the executor was never aimed at anything and `--execute` had nothing
        # to prove. A (url, param) pair is worth testing before we know
        # anything is wrong with it: the action is the oracle.
        proposed = graph.propose_test_edges(
            max_edges=self.max_actions, risk_ceiling=str(self.max_risk))
        plan = getattr(graph, "probe_plan", {})
        # Re-save: the first write happens before planning, so without this the
        # persisted graph has no `probe_plan` and no answer to the only
        # question anyone asks about a quiet scan — what was tried, and why
        # the rest was not.
        graph.save(str(self.state.output_dir / "attack_graph.json"))
        if proposed:
            print(f"  Proposed {len(proposed)} probe(s) on testable surface "
                  f"(risk ceiling {plan.get('risk_ceiling')}, "
                  f"{plan.get('surfaces_considered')} surface(s) considered)")
        elif plan.get("surfaces_considered"):
            # Say why, rather than letting "0 chains" stand in for "nothing
            # was even attempted". A scan that tested nothing and a scan that
            # found nothing must not look alike.
            print(f"  No probes proposed at risk ceiling "
                  f"{plan.get('risk_ceiling')}, over "
                  f"{plan['surfaces_considered']} testable surface(s):")
            for reason, count in sorted(plan.get("not_proposed", {}).items()):
                print(f"    - {reason} ({count})")
            print(f"  {_no_probe_hint(plan.get('risk_ceiling', 'LOW'))}")
            print()

        # Find exploit chains
        chains = graph.find_chains(max_depth=12, min_score=0.3)
        if graph.chain_search.get("truncated"):
            print("  Graph search reached its expansion limit; chain coverage is partial.")
        graph.save(str(self.state.output_dir / "attack_graph.json"))
        graph_chains = len(chains)
        chains, probe_chains = probe_chains_first(graph, chains, proposed)
        if probe_chains:
            print(f"  Built {len(probe_chains)} probe chain(s) from the "
                  f"{len(proposed)} proposed edge(s), ahead of "
                  f"{graph_chains} graph chain(s).")

        if not chains:
            print("  No exploit chains found.")
            if not proposed:
                print("  Nothing was proposed and nothing was skipped: the "
                      "graph holds no testable surface.")
                print("  Tip: run recon with --active first, or check the "
                      "seeder output above.")
            chains_found = 0
        else:
            chains_found = len(chains)
            print(f"  Chains to execute: {chains_found} "
                  f"({len(probe_chains)} planned probe(s), "
                  f"{graph_chains} at score >= 0.3):")
            print()
            for i, path in enumerate(chains[:10], 1):
                print(f"  Chain #{i} (score: {path.score:.3f})")
                print(f"    {path.summary}")
                print()

        # Actually prove them. This is the step that used to be missing: the
        # chains above were printed and nothing was ever run against the
        # target, so every finding stayed a claim.
        report = await self._execute_chains(chains, probe_count=len(probe_chains))

        # Summary
        budget_summary = self.budget.summary() if hasattr(self, 'budget') else {}
        print(f"{'='*60}")
        print(f"  PENTEST COMPLETE")
        print(f"  Attack chains found: {chains_found}")
        if report is not None:
            print(f"  Edges proven: {report.proven}  ({report.summary()})")
        print(f"  Budget used: {budget_summary.get('requests', 'N/A')}")
        print(f"  Attack graph: {self.state.output_dir / 'attack_graph.json'}")
        print(f"{'='*60}\n")

    async def _execute_chains(self, chains, probe_count: int = 0):
        """Run the proving action for each chain edge, under risk and budget."""
        from core.chain_executor import ChainExecutor

        if not self.execute_chains:
            print("  Chain execution is off. Pass --execute to prove chains.")
            return None

        ceiling = RiskLevel(str(self.max_risk).upper())
        executor = ChainExecutor(
            self.state, self.config, budget=self.budget,
            audit=self.audit, operations=self.operations,
            max_risk=ceiling, max_actions=self.max_actions,
        )
        print(f"  Executing chains (risk ceiling: {ceiling.value}, "
              f"{self.max_actions or 'unlimited'} actions)")
        # The window covers the planner's probes in full plus `--max-chains`
        # graph chains. The executor takes the first N chains it is handed, so
        # with `--max-chains 10` a plan of 25 probes would lose 15 of them to
        # whatever the graph happened to score highest — on the benchmark
        # target, archived JavaScript and an S3 bucket. The action budget is
        # what limits cost; this only decides whose request gets spent first.
        report = await executor.execute(
            chains,
            max_chains=(self.max_chains + probe_count) if self.max_chains else 0)

        # Persist what the executor just proved. `ChainExecutor` writes into
        # `state.findings` in memory, but the only `save()` on this path ran
        # before execution, so a run that proved a SQL injection printed
        # `PROVEN web.sqli.detect -> FINDING-0001` and then left an empty
        # `findings.json` on disk. The console showed a result that no report,
        # no re-run and no scoring pass could ever see.
        self.state.save()

        for outcome in report.ran:
            if outcome.finding_id:
                print(f"    PROVEN  {outcome.action_id} -> {outcome.finding_id} "
                      f"[{outcome.confidence}] {outcome.impact or outcome.detail}")
            else:
                print(f"    ran     {outcome.action_id}: {outcome.detail}")
        for outcome in report.blocked:
            print(f"    BLOCKED {outcome.action_id}: {outcome.detail}")
        for outcome in report.skipped:
            print(f"    skip    {outcome.action_id}: {outcome.detail}")
        for outcome in report.unarmable:
            print(f"    NO ARM  {outcome.action_id}: {outcome.detail}")
        if report.unarmable:
            print(f"    ({len(report.unarmable)} edge(s) had an action but not "
                  "enough data to run it — coverage was incomplete, not clean.)")

        # Refresh the deliverable, not just the state. On `--active --pentest`
        # the reporting module ran before the graph did, so a proven finding
        # existed in `findings.json` while every report artifact still ended
        # at "no confirmed exploitation". Rewriting the bundle here keeps the
        # report, SARIF, DefectDojo export and PoCs aligned with the run that
        # just proved something.
        if report.ran:
            try:
                from core.reporting import write_report_bundle
                paths = write_report_bundle(self.state, self.target)
                print(f"  Report refreshed: {paths['report']}")
            except Exception as exc:  # noqa: BLE001 - reporting must not void results
                print(f"  Report refresh failed: {exc}")
        print()
        return report

    async def run_module(self, module_id: str):
        """Run a single module by ID."""
        self._require_open()
        rl = self.config.get("rate_limits", {}).get("http", {})
        configure_http_limiter(
            max_concurrent=rl.get("concurrent", 5),
            max_per_minute=rl.get("per_minute", 60),
        )
        configure_http_session(self.config)
        configure_tool_backend(self.config)

        entry = MODULE_REGISTRY.get(module_id)
        if not entry:
            print(f"Unknown module: {module_id}")
            print(f"Available: {', '.join(MODULE_REGISTRY.keys())}")
            self.operations.refuse(
                {"kind": "module", "id": module_id}, "unknown_module",
                "no such registered module", target=self._safe_base_url())
            return
        await self._run_module(module_id)

    def _last_module_reason(self, module_id: str, key: str) -> str:
        """Most recent skip/block reason for a module (state holds the why)."""
        entries = [e for e in self.state.module.get(key, [])
                   if e.get("module_id") == module_id]
        return entries[-1].get("reason", "") if entries else ""

    def _budget_snapshot(self) -> dict:
        """Engagement counter snapshot for op terminal rows."""
        b = getattr(self, "budget", None)
        if b is None:
            return {}
        s = b.state
        return {
            "requests_used": s.requests_used,
            "external_commands_used": s.external_commands_used,
            "llm_calls_used": s.llm_calls_used,
            "actions_used": s.actions_used,
        }

    def _safe_base_url(self) -> str:
        """base_url without raising on partially constructed instances."""
        try:
            return self.base_url
        except Exception:
            return ""

    def _opsec_posture(self):
        """The run's OPSEC policy, created lazily for partially built instances.

        Every real Orchestrator gets one in `_initialize_assessment_runtime`;
        this fallback keeps lightweight test doubles and resumed executors
        working without silently disabling the gate.
        """
        policy = getattr(self, "opsec", None)
        if policy is None:
            from core.opsec import OpsecPolicy
            policy = OpsecPolicy(getattr(self, "config", {}) or {})
            self.opsec = policy
        return policy

    def _opsec_admit(self, module_id: str, entry: dict) -> bool:
        """Admit one module under the detectability ceiling / noise budget.

        Called from `_run_module`, the single funnel for the pipeline, the
        explicit `--module` path, the LLM loop and auto-run dependencies, so
        the posture is charged where the module actually runs. A refusal is
        recorded as `opsec_gated` and the caller moves on; under the default
        (permissive) policy this is a no-op and costs nothing.
        """
        if entry is None:
            return True
        decision = self._opsec_posture().admit(
            entry.get("detectability", "high"))
        if decision.allowed:
            return True
        self.state.skip_module(module_id, decision.reason)
        self.operations.refuse(
            {"kind": "module", "id": module_id}, "opsec_gated",
            decision.reason, target=self._safe_base_url())
        print(f"  ⏭ {module_id}: {decision.reason}")
        return False

    async def _run_module(self, module_id: str):
        """Internal: instantiate and run a module."""
        self._require_open()
        if getattr(self, "audit", None) is None:
            from core.audit_log import AuditLog
            self.audit = AuditLog(self.state.state_dir / "engagement.audit.jsonl")
            self.state.audit = self.audit
        if getattr(self, "operations", None) is None:
            from core.results import OperationsLedger
            state_dir = getattr(self.state, "state_dir", None)
            if state_dir is None:
                import tempfile
                state_dir = Path(tempfile.mkdtemp(prefix="osint-ops-"))
            self.operations = OperationsLedger(
                Path(state_dir) / "operations.jsonl")

        # OPSEC gate, before any work (including the surface seeder): refuse a
        # module louder than the ceiling or once the noise budget is spent, and
        # pace the run before the operation starts. Placing it here covers every
        # entry point — pipeline, --module, LLM RUN_MODULE, auto-run deps — and
        # charges only modules that are actually going to run.
        if not self._opsec_admit(module_id, MODULE_REGISTRY.get(module_id)):
            return
        await self._opsec_posture().pace()

        # Seed once per process, whichever entry point got us here. `--module`
        # skips `run_all`, so without this a single-module invocation never
        # sees the object references the seeder derives from the bundle.
        if (module_id not in ("reporting", "risk_prioritization", "bounty_submission", "attack_planner")
                and not getattr(self, "_surface_seeded", False)):
            self._surface_seeded = True
            await self._seed_surface()

        # Module boundary is also a limiter boundary. A probe cancelled inside
        # the previous module must never starve this one: recreating the
        # limiter releases any slot a cancellation/timeout left behind, while
        # the cancellation-safe RateLimiter.__aenter__ prevents the leak.
        rl = self.config.get("rate_limits", {}).get("http", {})
        configure_http_limiter(
            max_concurrent=rl.get("concurrent", 5),
            max_per_minute=rl.get("per_minute", 60),
        )

        entry = MODULE_REGISTRY[module_id]
        module_class = entry["class"]
        module = module_class(self.state, self.config)
        module.budget = getattr(self, "budget", None)
        run_id = self.state.begin_module_run(
            module_id,
            detectability=entry.get("detectability", ""),
            stage=entry.get("stage", 0),
        )
        self.audit.record("module.start", {"module_id": module_id, "run_id": run_id})
        op = self.operations.start(
            {"kind": "module", "id": module_id},
            transport="module", target=self._safe_base_url())
        op_token = set_op_context(op)

        print(f"\n[{module.stage}] {module.name} ({module_id})")
        print(f"  Detectability: {entry['detectability']}")

        # A module with no deadline is a module that decides how long the run
        # takes. `open_redirect` once held the pipeline for seven minutes
        # without producing a line of output, which reads as a hang and, worse,
        # silently ends the run before the modules after it are reached.
        deadline = self.config.get("module_timeout", 300)
        try:
            deadline = float(deadline)
        except (TypeError, ValueError):
            deadline = 300.0
        if deadline <= 0:
            deadline = 300.0

        # Arm the cooperative I/O deadline a margin before the hard guillotine
        # so modules stop making requests, flush their findings, and run any
        # teardown while there is still time — then clear it so nothing runs
        # deadline-bound outside a module. The `wait_for` below stays as the
        # backstop for the rare module that blocks without touching I/O.
        import time as _time
        from core.deadline import set_deadline, clear_deadline
        margin = min(30.0, max(10.0, deadline * 0.1))
        module.deadline = _time.monotonic() + deadline
        set_deadline(_time.monotonic() + deadline - margin)

        try:
            result = await asyncio.wait_for(module.run(), timeout=deadline)

            if result == "done":
                print(f"  ✓ Complete")
                op.finish(Outcome.COMPLETED, ResultKind.OBSERVATION,
                          budget_reserved=self._budget_snapshot())
            elif result == "skipped":
                reason = self._last_module_reason(module_id, "skipped")
                print(f"  — Skipped: {reason}" if reason else "  — Skipped")
                op.finish(Outcome.COMPLETED, ResultKind.UNSUPPORTED,
                          error={"code": "module_skipped",
                                 "message": reason or "no reason recorded"},
                          budget_reserved=self._budget_snapshot())
            elif result == "blocked":
                reason = self._last_module_reason(module_id, "blocked")
                print(f"  ✗ Blocked: {reason}" if reason else "  ✗ Blocked")
                op.finish(Outcome.FAILED, ResultKind.ERROR,
                          error={"code": "module_blocked",
                                 "message": reason or "no reason recorded"},
                          budget_reserved=self._budget_snapshot())
            self.state.finish_module_run(run_id, result or "unknown")
        except asyncio.TimeoutError:
            # Say the coverage is partial. A timeout recorded as "done" or
            # silently dropped both understate the gap in the same direction.
            print(f"  ⏱ Timed out after {deadline:.0f}s — coverage from this "
                  f"module is incomplete")
            op.finish(Outcome.TIMED_OUT, ResultKind.ERROR,
                      error={"code": "timeout",
                             "message": f"exceeded {deadline:.0f}s module deadline"},
                      budget_reserved=self._budget_snapshot())
            self.state.finish_module_run(
                run_id, "timeout",
                f"exceeded {deadline:.0f}s module deadline")
        except BudgetExceededError as e:
            # Budget exhaustion is a planned stop, not a module fault. Record
            # it as a partial run (the findings written before the cap are
            # kept) WITHOUT blocking the module or printing a traceback, and
            # let the run loop halt cleanly on its next budget check instead
            # of every remaining module raising the same error in turn.
            print(f"  ⏹ Budget reached — stopping with partial coverage: {e}")
            op.finish(Outcome.FAILED, ResultKind.ERROR,
                      error={"code": "budget_exceeded", "message": str(e)},
                      budget_reserved=self._budget_snapshot())
            self.state.finish_module_run(run_id, "stopped", str(e))
        except asyncio.CancelledError:
            op.finish(Outcome.CANCELLED, ResultKind.ERROR,
                      error={"code": "cancelled",
                             "message": "execution cancelled"},
                      budget_reserved=self._budget_snapshot())
            self.state.finish_module_run(run_id, "cancelled", "execution cancelled")
            raise
        except Exception as e:
            print(f"  ✗ Error: {e}")
            import traceback
            traceback.print_exc()
            op.finish(Outcome.FAILED, ResultKind.ERROR,
                      error={"code": "module_error", "message": str(e)},
                      budget_reserved=self._budget_snapshot())
            self.state.block_module(module_id, str(e))
            self.state.finish_module_run(run_id, "error", str(e))
        finally:
            if not op.is_finished:
                op.finish(Outcome.FAILED, ResultKind.ERROR,
                          error={"code": "unhandled_termination",
                                 "message": "module run terminated without a typed result"},
                          budget_reserved=self._budget_snapshot())
            reset_op_context(op_token)
            clear_deadline()
            terminal = getattr(op, "_terminal_row", None)
            annotate = getattr(self.state, "annotate_module_run", None)
            audit_operation = getattr(self.audit, "operation", None)
            if terminal is not None:
                if annotate is not None:
                    annotate(run_id, terminal)
                if audit_operation is not None:
                    audit_operation({
                        "op_id": terminal.get("op_id"),
                        "caller": terminal.get("caller"),
                        "outcome": terminal.get("outcome"),
                        "result_kind": terminal.get("result_kind"),
                        "accounting": terminal.get("accounting"),
                        "evidence_refs": terminal.get("evidence_refs"),
                        "error": terminal.get("error"),
                    })
            self.audit.record("module.end", {
                "module_id": module_id, "run_id": run_id,
                "run": next((run for run in self.state.module.get("runs", [])
                             if run.get("id") == run_id), {}),
            })
            self.state.save()


async def main():
    parser = argparse.ArgumentParser(
        description="OSINT Agent — Automated Reconnaissance Pipeline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Full auto recon (passive)
  python orchestrator.py -t example.com

  # Active recon (includes port scan, high-detectability probes)
  python orchestrator.py -t example.com --active

  # Single module
  python orchestrator.py -t example.com --module email_security

  # LLM-guided mode (requires API key in config or env)
  python orchestrator.py -t example.com --mode llm

  # Pentest mode: build attack graph + run action library
  python orchestrator.py -t example.com --pentest

  # Pentest and prove the chains (choose the desired risk ceiling explicitly)
  python orchestrator.py -t example.com --pentest --execute --max-risk LOW

  # Raise the ceiling. This is what unlocks sqlmap, cloud metadata and the
  # rest, so it should be a deliberate choice rather than a default.
  python orchestrator.py -t example.com --pentest --execute --max-risk MEDIUM

  # Pentest with active vuln scanning first
  python orchestrator.py -t example.com --active --pentest

  # Multi-agent assessment (exploit and verify are plan-only by default)
  python orchestrator.py -t example.com --agent

  # Allow agent action execution, still bounded by the risk ceiling
  python orchestrator.py -t example.com --agent --execute --max-risk MEDIUM

  # Full autonomous engagement: deterministic recon + attack graph first
  python orchestrator.py -t example.com --agent --active --pentest --execute --max-risk DESTRUCTIVE

  # List available modules
  python orchestrator.py -t example.com --list-modules

  # List available actions
  python orchestrator.py -t example.com --list-actions

  # Custom output dir
  python orchestrator.py -t example.com -o ./reports
        """
    )
    parser.add_argument("-t", "--target", required=True, help="Target domain")
    parser.add_argument("-o", "--output", default="reports", help="Output directory")
    parser.add_argument("-c", "--config", default="config.yaml", help="Config file")
    parser.add_argument("--active", action="store_true",
                        help="Enable active mode (active probing, port scans, vuln scanners)")
    parser.add_argument("--module", help="Run a single module only")
    parser.add_argument("--mode", default="auto",
                        choices=["auto", "llm"],
                        help="Run mode: auto (deterministic) or llm (LLM-guided)")
    parser.add_argument("--list-modules", action="store_true",
                        help="List all available modules")
    parser.add_argument("--list-actions", action="store_true",
                        help="List all registered pentesting actions")
    parser.add_argument("--pentest", action="store_true",
                        help="Post-OSINT attack graph analysis + action execution")
    parser.add_argument("--execute", action="store_true",
                        help="Allow pentest proving actions and autonomous agent "
                             "exploit/verify actions. Without this they are plan-only.")
    parser.add_argument("--max-risk", default="DESTRUCTIVE",
                        choices=["SAFE", "LOW", "MEDIUM", "HIGH", "DESTRUCTIVE"],
                        help="Risk ceiling for executed actions (default: "
                             "DESTRUCTIVE).")
    parser.add_argument("--max-actions", type=int, default=None,
                        help="Cap on actions executed per engagement "
                             "(default: config budget_limits.max_actions; "
                             "explicit 0 = unlimited)")
    parser.add_argument("--max-chains", type=int, default=0,
                        help="Cap on chains executed per engagement "
                             "(default: 0 = unlimited)")
    parser.add_argument("--resume-budget", action="store_true",
                        help="Compatibility flag; requires selected assessment resume")
    parser.add_argument("--run-mode", choices=["fresh", "resume", "retest"], default="fresh",
                        help="Assessment lifecycle: fresh (default), resume a selected ID, or retest a baseline")
    parser.add_argument("--assessment", help="Assessment ID (required for resume; optional new ID otherwise)")
    parser.add_argument("--from-assessment", help="Baseline ID for a new retest assessment")
    parser.add_argument("--list-assessments", action="store_true", help="List assessments for this exact origin, without scanning")
    parser.add_argument("--import-legacy", metavar="DIRECTORY", help="Copy inactive legacy results into an origin-bound assessment, then exit")
    parser.add_argument("--agent", action="store_true",
                        help="Autonomous multi-agent engagement. Combine with "
                             "--active and/or --pentest to run deterministic "
                             "recon and the attack graph first. Exploitation is "
                             "plan-only unless --execute is supplied.")
    parser.add_argument("--phase", choices=["plan", "recon", "vuln", "exploit", "verify", "report"],
                        help="Run a single agent phase")
    parser.add_argument("--tools", action="store_true",
                        help="List available external tools")
    parser.add_argument("--check-config", action="store_true",
                        help="Show config coverage for known keys and exit")
    parser.add_argument("--install-tools", nargs="*",
                        help="Install missing external tools (optionally by category)")

    args = parser.parse_args()

    if args.list_assessments or args.import_legacy:
        from core.assessments import AssessmentStore
        try:
            store = AssessmentStore(args.output, args.target)
            if args.import_legacy:
                if args.run_mode != "fresh" or args.from_assessment:
                    parser.error("Legacy import cannot be combined with resume/retest")
                selected = store.import_legacy(args.import_legacy, assessment_id=args.assessment)
                print(f"Imported assessment: {selected.id}\nOrigin: {store.origin}\nOutput: {selected.directory}")
            else:
                print(f"Assessments for {store.origin}:")
                for item in store.list():
                    print(f"  {item.id}  {item.metadata['created_at']}  {item.metadata['kind']}")
        except (ValueError, OSError) as exc:
            parser.error(str(exc))
        return

    if args.tools:
        from tools.tool_manager import ToolManager
        loader = object.__new__(Orchestrator)
        tm = ToolManager(loader._load_config(args.config))
        summary = tm.summary()
        print(f"\nExternal tools ({summary['available']}/{summary['total']} "
              f"available{tm.backend_note}):")
        if tm.backend_warning:
            print(f"  ⚠ {tm.backend_warning}")
        for t in sorted(summary['available_tools']):
            print(f"  ✓ {t}")
        for t in sorted(summary['missing_tools']):
            print(f"  ✗ {t}")
        if "via docker image" in tm.backend_note:
            print("\n  Add tools by rebuilding the image: "
                  "docker build -f docker/Dockerfile.tools "
                  "-t osint-tools:latest .")
        else:
            print(f"\n  Installer: {summary['installer']}")
        print()
        return

    if args.install_tools is not None:
        from tools.tool_manager import ToolManager
        tm = ToolManager()
        tm.scan()
        category = args.install_tools[0] if args.install_tools else None
        if category:
            print(f"Installing missing tools in category: {category}...")
        else:
            print("Installing all missing tools...")
        results = asyncio.run(tm.install_missing(category))
        for r in results:
            print(f"  {'✓' if r['success'] else '✗'} {r.get('message', r.get('error', '?'))}")
        return

    if args.list_actions:
        print(f"\nRegistered pentesting actions ({ActionRegistry.size()}):")
        for meta in sorted(list_actions(), key=lambda m: m.id):
            tools = f" [{','.join(meta.tools)}]" if meta.tools else ""
            print(f"  [{meta.risk.value:12s}] {meta.id:30s} {meta.description[:60]}{tools}")
        print()
        return

    if args.list_modules:
        print("\nAvailable modules:")
        for mid in get_all_module_ids():
            entry = MODULE_REGISTRY[mid]
            kind = " [ACTIVE]" if entry.get("active") else ""
            print(f"  {mid:25s} (stage {entry['stage']}, "
                  f"{entry['detectability']}){kind}")
        print()
        return

    if args.check_config:
        from core.config_doctor import coverage as _coverage
        loader = object.__new__(Orchestrator)
        loaded_config = loader._load_config(args.config)
        print(f"\nConfig coverage ({args.config} over config.yaml, "
              f"env OSINT_TOOLS_BACKEND/OSINT_TOOLS_IMAGE wins at runtime):")
        missing = 0
        for dotted, present, value, why in _coverage(loaded_config):
            mark = "set" if present else "default"
            if not present:
                missing += 1
            print(f"  [{mark:7s}] {dotted} = {value!r}\n"
                  f"           {why}")
        print(f"\n  {missing} key(s) on defaults — copy them from "
              f"config.example.yaml to tune.\n")
        return

    if args.config != "config.yaml" and not Path(args.config).is_file():
        print(f"  config: file not found: {args.config} (using built-in defaults)")
    mode = args.mode
    if (args.module in ("reporting", "risk_prioritization", "bounty_submission", "attack_planner")
            and not args.pentest and args.run_mode != "resume") or (
                args.phase == "report" and args.run_mode != "resume"):
        parser.error("Post-processing requires --run-mode resume --assessment ID")
    try:
        orchestrator = Orchestrator(
            target=args.target, output_dir=args.output, config_path=args.config,
            mode=mode, active=bool(args.active),
            resume_budget=bool(args.resume_budget),
            run_mode=args.run_mode, assessment_id=args.assessment,
            from_assessment=args.from_assessment)
    except (ValueError, OSError, RuntimeError) as exc:
        parser.error(str(exc))
    orchestrator.execute_chains = bool(args.execute)
    orchestrator.max_risk = args.max_risk
    # An omitted flag must not overwrite budget_limits.max_actions with 0.
    if args.max_actions is not None:
        orchestrator.budget.configure_action_limit(args.max_actions)
    orchestrator.max_actions = orchestrator.budget.max_actions
    orchestrator.max_chains = args.max_chains
    print(f"\nAssessment: {orchestrator.assessment.id} ({args.run_mode})")
    print(f"Origin: {orchestrator.assessment_store.origin}")
    print(f"Output: {orchestrator.state.output_dir}\n")

    # Stale configs run new features on invisible code defaults. Say so
    # once, up front — silent when the file covers everything.
    from core.config_doctor import doctor as _doctor
    for warning in _doctor(orchestrator.config):
        print(f"  config: {warning}")

    # Readiness once, up front, for every entry path (auto, llm, module,
    # pentest, agent): backend health, LLM posture, budgets, identities.
    orchestrator.print_preflight({
        "mode": mode,
        "execute": bool(args.execute),
        "max_risk": args.max_risk,
        "max_actions": orchestrator.max_actions,
        "agent": bool(args.agent or args.phase),
    })

    if args.pentest and args.execute and args.max_risk not in ("SAFE", "LOW"):
        print(f"\n  Chain execution enabled, risk ceiling {args.max_risk}.")
        print("  Only run this against targets you are authorised to test.\n")

    try:
        if args.agent or args.phase:
            from agents.agent_supervisor import AgentSupervisor

            # Agent mode used to return before the deterministic pipeline, so
            # --active/--pentest were silently ignored and the supervisor only
            # saw the URL asset. Run the requested phases first: the agents
            # then plan from real recon surface and attack-graph edges.
            if args.agent and not args.phase:
                if args.active:
                    await orchestrator.run_all()
                if args.pentest:
                    await orchestrator.run_pentest()

            # Seed the normalized target URL for agent-only runs. Using the
            # literal --target here reintroduced scheme-less values such as
            # "example.com", which the HTTP engine refuses to fetch.
            target_url = orchestrator.base_url
            if "?" in target_url and "=" in target_url:
                from urllib.parse import urlparse, parse_qs
                parsed = urlparse(target_url)
                url_without_params = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                orchestrator.state.add_asset(
                    "url", f"url:{url_without_params}", url_without_params,
                    confidence="CONFIRMED", sources=["user_target"],
                )
                for param in parse_qs(parsed.query):
                    orchestrator.state.add_asset(
                        "parameter", f"param:{url_without_params}:{param}", param,
                        confidence="CONFIRMED", sources=["user_target"],
                        attrs={"url": url_without_params},
                    )
            else:
                orchestrator.state.add_asset(
                    "url", f"url:{target_url}", target_url,
                    confidence="CONFIRMED", sources=["user_target"],
                )

            supervisor = AgentSupervisor(
                orchestrator.state,
                orchestrator.config,
                audit=orchestrator.audit,
                budget=orchestrator.budget,
                execute=bool(args.execute),
                max_risk=RiskLevel(args.max_risk),
                max_actions=orchestrator.max_actions,
            )

            if args.phase:
                result = await supervisor.run_single_phase(args.phase)
                print(f"\nPhase '{args.phase}' complete.")
            else:
                result = await supervisor.run_full_engagement()
                # The reporting module ran before the agents. Verification can
                # add confirmed findings afterwards, so refresh every exported
                # artifact rather than leave the report at the recon snapshot.
                try:
                    from core.reporting import write_report_bundle
                    paths = write_report_bundle(orchestrator.state, orchestrator.target)
                    print(f"  Report refreshed: {paths['report']}\n")
                except Exception as exc:  # noqa: BLE001 - reporting must not void results
                    print(f"  Report refresh failed: {exc}\n")
            return

        if args.pentest:
            # Run the requested surface pass first, then attack graph.
            if args.module:
                await orchestrator.run_module(args.module)
            elif mode == "llm":
                await orchestrator.run_llm()
            elif orchestrator.active:
                await orchestrator.run_all()
            await orchestrator.run_pentest()
        elif args.module:
            await orchestrator.run_module(args.module)
        elif mode == "llm":
            await orchestrator.run_llm()
        else:
            await orchestrator.run_all()
    finally:
        try:
            await _close_http()
        finally:
            try:
                orchestrator.state.save()
            finally:
                orchestrator.close()


async def _close_http() -> None:
    """Report connection-pool usage, then release the pool."""
    stats = engine_stats()
    if stats.get("requests"):
        total = stats["requests"]
        opened = stats.get("connections_opened", 0)
        reused = stats.get("connections_reused", 0)
        share = (reused / total * 100) if total else 0.0
        print(f"\n{'='*60}")
        print(f"HTTP: {total} requests over {opened} connections "
              f"({reused} served from the pool, {share:.0f}%)")
    await close_engine()


def cli():
    """Synchronous entry point for console_scripts."""
    async def run():
        import signal
        loop = asyncio.get_running_loop()
        task = asyncio.current_task()
        try:
            loop.add_signal_handler(signal.SIGTERM, task.cancel)
        except (NotImplementedError, RuntimeError):
            pass
        try:
            await main()
        finally:
            try:
                loop.remove_signal_handler(signal.SIGTERM)
            except (NotImplementedError, RuntimeError):
                pass

    try:
        asyncio.run(run())
    except (KeyboardInterrupt, asyncio.CancelledError):
        raise SystemExit(130)


if __name__ == "__main__":
    cli()
