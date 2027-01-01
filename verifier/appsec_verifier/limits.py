"""Execution bounds enforced outside the model (VER-015, VER-051): total requests, cost,
model calls, wall-clock time and the request rate. Reaching a bound raises
LimitExceeded so the caller stops the affected work rather than pressing on;
the rate is kept by waiting, not by refusing. `max_attempts` bounds the agent
steps per finding and is applied by the agent loop (agent/loop.py).

Every bound must be a finite positive number; only `rate_rps` may be 0, which
turns the rate limit off. A negative or zero cap, or an unknown key in
data/limits.yaml, is a ValueError, so no bound is lost to a typo or a sign.
`requests` counts the requests actually sent; a refused one is not counted. A
cost that is not a finite number of at least 0 cannot be bounded, so it ends
every further model call of the run as if the ceiling were reached.

In an interactive run `RunBudget.ask_ceiling` asks the operator for a higher
cost ceiling when the run reaches it (budget_prompt.py); only an amount the
operator typed raises it, and each raise is kept in `ceiling_raises`. No other
limit is raised this way.

A run that tests several findings at the same time (VER-065) shares one
`RunBudget`: its counters, the request rate and the question for a higher
ceiling are serialised, the finding a model call is charged to is kept per
thread, and `cancel` ends the run's remaining requests and model calls. A
paid model call holds a share of the cost ceiling until its cost is counted
(`model_slot`): on a host that stops a call at its allowance, once the
run's first calls have shown what a call costs and while another finding can
be tested beside it (`add_testers`), a share of CALL_SHARE_FACTOR times the
dearest call so far, so such calls run at the same time while the unreserved
rest covers two shares; otherwise, and near the ceiling, the whole rest, one
call at a time. A
deadline can interrupt only the main thread; a worker thread the runner marks
(`worker_thread`) checks it when the bounded work returns, and that work must
carry the timeout itself (the model call, the request to the target).
"""

from __future__ import annotations

import math
import signal
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass

import yaml

from .version_info import resource_root


class LimitExceeded(Exception):
    def __init__(self, kind: str, detail: str):
        super().__init__(detail)
        # "requests" | "cost" | "time" | "attempts" | "calls" | "window" | "finding-cost" | "stagnation"
        self.kind = kind

    def rationale(self) -> str:
        """The result's reason. A test agent that made no progress was stopped, not held at a budget, so its stop
        is not called a limit (VER-036)."""
        return f"stopped: {self}" if self.kind == "stagnation" else f"stopped by limit: {self}"


class _DeadlineExpired(BaseException):
    """Not swallowed by SDK/tool handlers for ordinary exceptions (VER-036)."""

    def __init__(self, kind):
        self.kind = kind


MAX_PARALLEL = 8        # findings a run may test at the same time (VER-065)
# Without --parallel, as AppSec Analyzer's execution_limits: four, and two on a subscription whose rate limits the
# Verifier does not know.
DEFAULT_PARALLEL = 4
SUBSCRIPTION_PARALLEL = 2
# On a host that stops a call at its allowance, a model call may spend this multiple of the dearest call of the run so
# far while others run beside it. Replaying the recorded runs four findings at a time, no call of some 6,200 cost more
# than that; at four times one did. The run's first calls run alone, so that the dearest call is known.
CALL_SHARE_FACTOR = 5.0
CALLS_BEFORE_SHARING = 3
_worker = threading.local()


@contextmanager
def worker_thread():
    """Mark the current thread as a worker of a run that tests findings at the same time (VER-065)."""
    _worker.active = True
    try:
        yield
    finally:
        _worker.active = False


def deadline_left() -> float | None:
    """Seconds until the innermost deadline of this worker thread; None without one or off a worker thread."""
    until = getattr(_worker, "until", None)
    return None if until is None else max(0.0, until - time.monotonic())


@contextmanager
def execution_deadline(seconds: float, *, kind: str = "time"):
    """Interrupt synchronous work, including blocked I/O; restore enclosing timers.

    The CLI runs on the main thread. Refuse execution where a real interrupt is
    unavailable instead of leaving a worker running after a thread timeout. The
    exception is a marked worker thread (`worker_thread`): its work carries its
    own timeout, and the deadline is checked when that work returns.
    """
    if seconds <= 0:
        raise LimitExceeded(kind, "execution deadline reached")
    if getattr(_worker, "active", False):
        outer = getattr(_worker, "until", None)
        until = time.monotonic() + seconds
        _worker.until = until if outer is None else min(until, outer)
        try:
            yield
        finally:
            _worker.until = outer
        if time.monotonic() >= until:
            raise LimitExceeded(kind, "execution deadline reached")
        return
    if not hasattr(signal, "setitimer") or threading.current_thread() is not threading.main_thread():
        raise LimitExceeded(kind, "execution deadlines require a POSIX main thread")
    started = time.monotonic()
    previous = signal.getsignal(signal.SIGALRM)
    old_delay, old_interval = signal.getitimer(signal.ITIMER_REAL)
    outer_first = old_delay > 0 and old_delay <= seconds
    fired = False

    def expired(signum, frame):
        nonlocal fired
        fired = True
        if outer_first and callable(previous):
            previous(signum, frame)
        raise _DeadlineExpired(kind)

    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, min(seconds, old_delay) if old_delay > 0 else seconds)
    try:
        try:
            yield
        except _DeadlineExpired as exc:
            raise LimitExceeded(exc.kind, "execution deadline reached") from None
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        if old_delay > 0 and not (fired and outer_first):
            signal.setitimer(signal.ITIMER_REAL, max(0.000001, old_delay - (time.monotonic() - started)), old_interval)


_MAY_BE_ZERO = ("rate_rps", "finding_cost_fraction", "min_finding_cost_usd")


@dataclass
class Limits:
    cost_limit_usd: float = 10.0
    max_requests: int = 2000
    max_attempts: int = 12
    max_calls: int = 500
    max_duration_s: float = 1800
    rate_rps: float = 5
    # VER-051: a single finding may spend at most this share of the run's cost ceiling, never below the floor,
    # so one finding cannot drain the budget before later findings are reached. 0 turns the per-finding cap off.
    finding_cost_fraction: float = 0.25
    min_finding_cost_usd: float = 0.50

    def __post_init__(self):
        for name in self.__dataclass_fields__:
            value = getattr(self, name)
            whole = name in ("max_requests", "max_attempts", "max_calls")
            if (isinstance(value, bool) or not isinstance(value, int if whole else int | float)
                    or not math.isfinite(value)):
                raise ValueError(f"limit {name} must be a{' whole' if whole else ''} number, not {value!r}")
            if value < 0 or (value == 0 and name not in _MAY_BE_ZERO):
                raise ValueError(f"limit {name} must be greater than 0, not {value!r}"
                                 + (" (0 turns only the rate limit off)" if value == 0 else ""))

    @classmethod
    def load(cls, overrides: dict | None = None) -> Limits:
        """Defaults from data/limits.yaml, with any provided overrides applied."""
        with open(resource_root() / "data" / "limits.yaml", encoding="utf-8") as fh:
            doc = (yaml.safe_load(fh) or {}).get("limits", {})
        unknown = sorted(set(doc) - set(cls.__dataclass_fields__))
        if unknown:
            raise ValueError(f"data/limits.yaml names limits that are not enforced: {', '.join(unknown)}")
        base = {f: doc[f] for f in cls.__dataclass_fields__ if f in doc}
        base.update({k: v for k, v in (overrides or {}).items() if v is not None})
        return cls(**base)


class RunBudget:
    """Tracks consumption against the limits. `clock` and `sleep` are injectable for tests."""

    def __init__(self, limits: Limits, clock=time.monotonic, sleep=time.sleep):
        self.limits = limits
        self._clock = clock
        self._sleep = sleep
        self.start = clock()
        self.requests = 0
        self.cost = 0.0
        self.calls = 0
        self._next_request_at: float | None = None
        self._cost_unknown = False
        self.lock = threading.RLock()      # counters and the ceiling question, for findings tested together
        self._paid_call = threading.Condition(threading.Lock())    # paid model calls and the shares they hold
        self._reserved = 0.0
        self._in_flight = 0
        self._alone = False         # a call holds the whole rest
        self._testers = 0           # the runner's workers that can still test a finding (`add_testers`)
        self._paid_calls = 0        # model calls that reported a cost, and the dearest of them
        self._dearest_call = 0.0
        self._pace_lock = threading.Lock()  # one request rate for the run (VER-065)
        self._local = threading.local()     # the finding this thread's model calls are charged to
        self.cancelled = False
        self._finding_costs = {}  # VER-051: all variants and reviews share the finding's spend.
        self.ask_ceiling = None         # interactive run: budget -> a higher ceiling the operator typed, or None
        self.ceiling_raises: list[dict] = []    # {"from": USD, "to": USD} per raise the operator approved
        self.fallbacks: dict[tuple, int] = {}   # (fallback model, refusal category) -> calls it answered (VER-017)

    @property
    def _finding_id(self):
        return getattr(self._local, "finding", None)

    def begin_finding(self, finding_id: str | None = None) -> None:
        """Activate a finding's cumulative accounting, including interleaved variants and reviews (VER-051), for
        the calling thread. Without an id, start a fresh anonymous finding for standalone callers."""
        self._local.finding = finding_id if finding_id is not None else object()
        with self.lock:
            self._finding_costs.setdefault(self._finding_id, 0.0)

    def cancel(self) -> None:
        """End the run: no time is left, so no further request or model call starts (VER-015, VER-065)."""
        self.cancelled = True

    def finding_cost_cap(self) -> float | None:
        """USD a single finding may spend: a share of the run ceiling, never below the floor, or None when the
        per-finding cap is off (no run cost ceiling, or the share set to 0)."""
        ceiling, share = self.limits.cost_limit_usd, self.limits.finding_cost_fraction
        if not ceiling or not share:
            return None
        return max(self.limits.min_finding_cost_usd, ceiling * share)

    def check_finding_cost(self) -> None:
        """Stop the finding under test, not the run, once it has spent its per-finding share (VER-051)."""
        cap = self.finding_cost_cap()
        if cap is not None and self._finding_costs.get(self._finding_id, 0.0) >= cap:
            raise LimitExceeded("finding-cost", f"per-finding spend cap ${cap:.2f} reached")

    def pace(self) -> None:
        """Wait until the next request may be sent under `rate_rps`: requests are
        spaced at least 1/rate_rps seconds apart, with no burst (VER-015)."""
        if not self.limits.rate_rps or self.limits.rate_rps <= 0:
            return
        with self._pace_lock:
            now = self._clock()
            if self._next_request_at is not None and now < self._next_request_at:
                self._sleep(min(self._next_request_at - now, self.remaining_time()))
                self.check_time()
                now = self._next_request_at
            self._next_request_at = now + 1.0 / self.limits.rate_rps

    def note_call(self) -> None:
        """Count one model call; refuse it once the run's call cap is reached."""
        with self.lock:
            if self.cancelled:
                raise LimitExceeded("time", "the run was interrupted")
            if self.limits.max_calls and self.calls >= self.limits.max_calls:
                raise LimitExceeded("calls", f"model call cap {self.limits.max_calls} reached")
            self.check_finding_cost()
            self.calls += 1

    @contextmanager
    def model_slot(self, profile, *, capped: bool = False):
        """Hold a paid model call's share of the cost ceiling until its cost is counted (VER-015, VER-065). On a host
        that stops a call at the allowance it is given (`capped`), once CALLS_BEFORE_SHARING calls reported their
        cost and while another finding can be tested beside it, a call takes CALL_SHARE_FACTOR times the dearest of
        them while the unreserved rest covers two such shares, so its calls run at the same time; otherwise, and near
        the ceiling, a call waits until no other runs and may use all of the rest (`call_allowance`). A run that
        tests one finding at a time takes no share: no call can start beside it, so a share would only cut it
        short. The subscription CLIs report no spend and take no share."""
        if profile in ("codex-cli", "copilot-cli"):
            yield
            return
        with self._paid_call:
            while True:
                remaining = self.remaining_cost()
                free = (math.inf if remaining is None else remaining) - self._reserved
                portion = CALL_SHARE_FACTOR * self._dearest_call
                if (capped and not self._alone and self._testers > 1 and self._paid_calls >= CALLS_BEFORE_SHARING
                        and portion > 0 and free >= 2 * portion):
                    allowance = portion
                    break
                if self._in_flight == 0:
                    allowance = None
                    break
                self.check_time()
                left = deadline_left()
                if left is not None and left <= 0:
                    raise LimitExceeded("time", "model call wait reached its deadline")
                self._paid_call.wait(min(t for t in (0.25, self.remaining_time(), left) if t is not None))
            share = allowance or 0.0
            self._alone = allowance is None
            self._reserved += share
            self._in_flight += 1
        self._local.allowance = allowance
        try:
            yield
        finally:
            self._local.allowance = None
            with self._paid_call:
                self._reserved -= share
                self._in_flight -= 1
                if allowance is None:
                    self._alone = False
                self._paid_call.notify_all()

    def add_testers(self, n: int) -> None:
        """The runner's workers that can still test a finding change by `n` (VER-065). A model call takes a share of
        the ceiling only while more than one can, since only then can another call start beside it."""
        with self._paid_call:
            self._testers += n
            self._paid_call.notify_all()

    def call_allowance(self) -> float | None:
        """USD this thread's model call may spend: its share while others run beside it, else what is left under
        the cost ceiling (None when it is unbounded)."""
        allowance = getattr(self._local, "allowance", None)
        return allowance if allowance is not None else self.remaining_cost()

    def holds_rest(self) -> bool:
        """Whether this thread's model call was given all that is left under the cost ceiling, not a share."""
        return getattr(self._local, "allowance", None) is None

    def call_reached_ceiling(self) -> None:
        """A call stopped at the rest of the ceiling it was given has reached the ceiling (VER-015): ask for a
        higher one where the run may, else stop at the cost limit."""
        with self.lock:
            self._ceiling_reached("cost ceiling reached: a model call stopped at the rest of it")

    def note_fallback(self, fallback: dict) -> None:
        """Count a call the host's fallback model answered after the chosen model refused (VER-017)."""
        key = (str(fallback.get("fallback_model") or "unknown"), fallback.get("refusal_category") or None)
        with self.lock:
            self.fallbacks[key] = self.fallbacks.get(key, 0) + 1

    def fallback_summary(self) -> list[dict]:
        """The calls each fallback model answered, most first: ``{model, refusal_category, calls}``."""
        with self.lock:
            items = sorted(self.fallbacks.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1] or ""))
        return [{"model": model, **({"refusal_category": category} if category else {}), "calls": calls}
                for (model, category), calls in items]

    def remaining_cost(self) -> float | None:
        """USD left under the cost ceiling, or None when it is unbounded."""
        if not self.limits.cost_limit_usd:
            return None
        return max(0.0, self.limits.cost_limit_usd - self.cost)

    def note_request(self) -> None:
        with self.lock:
            if self.cancelled:
                raise LimitExceeded("time", "the run was interrupted")
            if self.limits.max_requests and self.requests >= self.limits.max_requests:
                raise LimitExceeded("requests", f"request cap {self.limits.max_requests} reached")
            self.requests += 1

    def note_cost(self, usd: float) -> None:
        with self.lock:        # the question for a higher ceiling is asked once at a time; other findings wait
            self._note_cost(usd)

    def _note_cost(self, usd: float) -> None:
        if self._cost_unknown or isinstance(usd, bool) or not isinstance(usd, int | float) \
                or not math.isfinite(usd) or usd < 0:
            self._cost_unknown = True
            raise LimitExceeded("cost", "a model call reported no usable cost, so the spending can no longer "
                                        "be bounded")
        self.cost += usd
        if usd > 0:
            self._paid_calls += 1
            self._dearest_call = max(self._dearest_call, usd)
        if self._finding_id is not None:
            self._finding_costs[self._finding_id] += usd
        if self.limits.cost_limit_usd and self.cost > self.limits.cost_limit_usd:
            self._ceiling_reached(f"cost ceiling ${self.limits.cost_limit_usd:.2f} exceeded")

    def check_cost(self) -> None:
        """Before a model call: none once the cost ceiling is reached or a cost could not be bounded."""
        with self.lock:
            self._note_cost(0.0)
            if self.limits.cost_limit_usd and self.cost >= self.limits.cost_limit_usd:
                self._ceiling_reached("cost ceiling reached")

    def _ceiling_reached(self, detail: str) -> None:
        """Stop at the cost ceiling, unless the operator, asked in an interactive run, typed a higher one."""
        ceiling = self.limits.cost_limit_usd
        higher = self.ask_ceiling(self) if self.ask_ceiling is not None else None
        if higher is None or not higher > max(ceiling, self.cost):
            raise LimitExceeded("cost", detail)
        self.ceiling_raises.append({"from": ceiling, "to": higher})
        self.limits.cost_limit_usd = higher

    def check_time(self) -> None:
        if self.cancelled:
            raise LimitExceeded("time", "the run was interrupted")
        if self.limits.max_duration_s and (self._clock() - self.start) >= self.limits.max_duration_s:
            raise LimitExceeded("time", f"run time budget {self.limits.max_duration_s}s exceeded")

    def remaining_time(self) -> float | None:
        """Seconds left in the run time budget, or None when it is unbounded."""
        if self.cancelled:
            return 0.0
        if not self.limits.max_duration_s:
            return None
        return max(0.0, self.limits.max_duration_s - (self._clock() - self.start))
