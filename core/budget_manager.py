"""Budget Manager — enforces engagement-level resource caps.

Caps:
  - max_requests: total HTTP requests across all actions
  - max_wall_clock_seconds: total runtime before forced stop
  - max_llm_calls: total LLM inference calls
  - max_concurrent_actions: actions running at the same time
"""

from __future__ import annotations

import json
import logging
import math
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from threading import Lock

from core.persistence import atomic_json

logger = logging.getLogger(__name__)


@dataclass
class BudgetState:
    requests_used: int = 0
    llm_calls_used: int = 0
    actions_used: int = 0
    external_commands_used: int = 0
    wall_start: float = 0.0
    wall_end: float = 0.0
    errored: bool = False
    exceeded: list[str] = field(default_factory=list)


class BudgetExceededError(Exception):
    pass


def _limit(value) -> int:
    """Only an absent limit or an explicit zero can mean unlimited."""
    if value is None:
        return 0
    if isinstance(value, str) and value.strip().isdecimal():
        value = int(value)
    if type(value) is not int or value < 0:
        raise ValueError("Budget limits must be non-negative integers")
    return value


class BudgetManager:
    """Per-engagement resource accounting.

    Caps are operator-set convenience limits, not safety policy. A limit of 0
    (or absent) means unlimited for that dimension.
    """

    def __init__(self, config: dict | None = None,
                 checkpoint_path: str | Path | None = None):
        cfg = config or {}
        self.assessment = cfg.get("assessment")
        limits = cfg.get("budget_limits", {})

        self.max_requests = _limit(limits.get("max_requests"))
        self.max_wall_clock = _limit(limits.get("max_wall_clock_seconds"))
        self.max_llm_calls = _limit(limits.get("max_llm_calls"))
        self.max_external_commands = _limit(limits.get("max_external_commands"))
        self.max_actions = _limit(limits.get("max_actions"))
        self.resume = bool(limits.get("resume", False))
        # Concurrency still needs a real value for the semaphore; it is a
        # throughput knob rather than a cap, so it falls back to 5.
        self.max_concurrent_actions = _limit(limits.get("max_concurrent_actions")) or 5

        self.state = BudgetState(wall_start=time.time())
        self._started = time.monotonic()
        self._prior_seconds = 0.0
        self._lock = Lock()
        self._semaphore = None
        self._checkpoint_path = (Path(checkpoint_path)
                                 if checkpoint_path else None)
        if self.resume:
            self._load_checkpoint()
        self.checkpoint()

    def _load_checkpoint(self) -> None:
        """Restore counters explicitly, excluding time spent while stopped."""
        path = self._checkpoint_path
        if path is None or not path.exists():
            return
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict) or not isinstance(payload.get("state"), dict):
                raise ValueError("Invalid budget checkpoint shape")
            counters = payload["state"]
            if self.assessment:
                # Refuse partial, fractional or negative usage instead of granting
                # a new allowance when reading a damaged assessment checkpoint.
                if type(payload.get("version")) is not int or payload["version"] != 1:
                    raise ValueError("Unknown checkpoint version")
                for key in ("requests_used", "llm_calls_used", "actions_used",
                            "external_commands_used"):
                    value = counters.get(key)
                    if type(value) is not int or value < 0:
                        raise ValueError("Invalid usage counter")
                seconds = payload.get("elapsed_seconds")
                if (type(seconds) not in (float, int) or not math.isfinite(seconds)
                        or seconds < 0):
                    raise ValueError("Invalid elapsed time")
            self.state.requests_used = max(0, int(counters.get("requests_used", 0) or 0))
            self.state.llm_calls_used = max(0, int(counters.get("llm_calls_used", 0) or 0))
            self.state.actions_used = max(0, int(counters.get("actions_used", 0) or 0))
            self.state.external_commands_used = max(
                0, int(counters.get("external_commands_used", 0) or 0))
            self._prior_seconds = max(0.0, float(payload.get("elapsed_seconds", 0) or 0))
            self.state.wall_start -= self._prior_seconds
            self.state.errored = bool(counters.get("errored", False))
            exceeded = counters.get("exceeded", [])
            self.state.exceeded = ([str(item) for item in exceeded]
                                   if isinstance(exceeded, list) else [])
        except (OSError, ValueError, TypeError, OverflowError):
            if self.assessment:
                raise RuntimeError("Selected assessment has an invalid budget checkpoint")
            # A corrupt checkpoint must not prevent a new controlled run.
            self.state = BudgetState(wall_start=time.time())
            return
        if self.assessment and payload.get("assessment") != self.assessment:
            raise RuntimeError("Budget checkpoint belongs to a different assessment")

    def _checkpoint_locked(self) -> None:
        path = self._checkpoint_path
        if path is None:
            return
        payload = {
            "version": 1,
            "assessment": self.assessment,
            "updated_at": time.time(),
            "elapsed_seconds": self.elapsed(),
            "state": asdict(self.state),
            "limits": {
                "max_requests": self.max_requests,
                "max_wall_clock_seconds": self.max_wall_clock,
                "max_llm_calls": self.max_llm_calls,
                "max_external_commands": self.max_external_commands,
                "max_actions": self.max_actions,
                "max_concurrent_actions": self.max_concurrent_actions,
            },
        }
        atomic_json(path, payload)

    def checkpoint(self) -> None:
        """Atomically persist current counters for crash recovery."""
        with self._lock:
            self._checkpoint_locked()

    @property
    def semaphore(self):
        if self._semaphore is None:
            from asyncio import Semaphore
            self._semaphore = Semaphore(self.max_concurrent_actions)
        return self._semaphore

    def _time_limit(self) -> list[str]:
        elapsed = self.elapsed()
        if self.max_wall_clock and elapsed >= self.max_wall_clock:
            return [f"wall clock ({elapsed:.0f}s/{self.max_wall_clock}s)"]
        return []

    def _deny_locked(self, reasons: list[str]) -> None:
        self.state.exceeded = reasons
        self.state.errored = True
        try:
            self._checkpoint_locked()
        except OSError:
            # A reporting failure must not turn an exhausted budget into an
            # unhandled storage exception or an allowed reservation.
            logger.exception("Could not persist exhausted budget")

    def check(self) -> bool:
        """Return False on exhaustion, even if recording the denial fails."""
        with self._lock:
            reasons = self._time_limit()
            for label, used, limit in (
                ("requests", self.state.requests_used, self.max_requests),
                ("LLM calls", self.state.llm_calls_used, self.max_llm_calls),
                ("external commands", self.state.external_commands_used, self.max_external_commands),
                ("actions", self.state.actions_used, self.max_actions),
            ):
                if limit and used >= limit:
                    reasons.append(f"{label} ({used}/{limit})")
            if reasons:
                self._deny_locked(reasons)
                return False
            return True

    def raise_if_exceeded(self) -> bool:
        """check() that raises for controlled call sites (agents) that handle
        BudgetExceededError themselves and stop gracefully."""
        if not self.check():
            raise BudgetExceededError(
                f"Budget exceeded: {', '.join(self.state.exceeded)}")
        return True

    def record_request(self, count: int = 1):
        if type(count) is not int or count < 0:
            raise ValueError("Request count must be a non-negative integer")
        with self._lock:
            self.state.requests_used += count
            self._checkpoint_locked()

    def consume_request(self, count: int = 1) -> int:
        """Atomically reserve request budget before network I/O.

        ``check()`` followed by ``record_request()`` is racy when modules issue
        concurrent probes: several coroutines can all observe the last slot and
        then overshoot the engagement ceiling.  The HTTP wrapper calls this
        method immediately before dispatch so the cap is shared by every module
        and agent using the common transport.
        """
        if type(count) is not int or count < 1:
            raise ValueError("Reservation size must be a positive integer")
        with self._lock:
            self._require_capacity("requests", self.state.requests_used, self.max_requests, count)
            self.state.requests_used += count
            self._checkpoint_locked()
            return self.state.requests_used

    def _require_capacity(self, label: str, used: int, limit: int, count: int = 1):
        """Called under the accounting lock, before changing any counter."""
        reasons = self._time_limit()
        if limit and used + count > limit:
            reasons.append(f"{label} ({used}/{limit})")
        if reasons:
            self._deny_locked(reasons)
            raise BudgetExceededError(f"Budget exceeded: {', '.join(reasons)}")

    def record_llm_call(self):
        with self._lock:
            self.state.llm_calls_used += 1
            self._checkpoint_locked()

    def consume_llm_call(self) -> int:
        """Atomically reserve one inference before contacting a provider."""
        with self._lock:
            self._require_capacity("LLM calls", self.state.llm_calls_used, self.max_llm_calls)
            self.state.llm_calls_used += 1
            self._checkpoint_locked()
            return self.state.llm_calls_used

    def record_action(self):
        return self.consume_action()

    def configure_action_limit(self, count: int) -> None:
        """Apply the CLI engagement action cap to the shared budget."""
        with self._lock:
            self.max_actions = _limit(count)
            self._checkpoint_locked()

    def consume_action(self) -> int:
        """Atomically reserve one registered action execution."""
        with self._lock:
            self._require_capacity("actions", self.state.actions_used, self.max_actions)
            self.state.actions_used += 1
            self._checkpoint_locked()
            return self.state.actions_used

    def consume_external_command(self) -> int:
        """Atomically reserve one external-tool process launch."""
        with self._lock:
            self._require_capacity("external commands", self.state.external_commands_used,
                                   self.max_external_commands)
            self.state.external_commands_used += 1
            self._checkpoint_locked()
            return self.state.external_commands_used

    def elapsed(self) -> float:
        return self._prior_seconds + (time.monotonic() - self._started)

    def summary(self) -> dict:
        return {
            "requests": f"{self.state.requests_used}/{self.max_requests or '∞'}",
            "wall_clock": f"{self.elapsed():.0f}s/{self.max_wall_clock or '∞'}s",
            "llm_calls": f"{self.state.llm_calls_used}/{self.max_llm_calls or '∞'}",
            "actions": f"{self.state.actions_used}/{self.max_actions or '∞'}",
            "external_commands": (
                f"{self.state.external_commands_used}/"
                f"{self.max_external_commands or '∞'}"),
            "errored": self.state.errored,
            "exceeded": self.state.exceeded,
        }
