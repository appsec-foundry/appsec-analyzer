"""One bounded, receipted semantic job of the existing assessment controller.

This module has no pipeline, role registry or publication decision. The
controller supplies the role, instructions, contract, scope and successor.
Cached outputs confer no source authority and are revalidated before use.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
import stat
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from jsonschema import Draft202012Validator
from shared._atomic_io import atomic_write_json
from shared.assessment_sources import cites_admitted_sources, set_admitted_hashes

from appsec_analyzer.execution_limits import DEFAULT_MAX_PARALLEL, DIVISIBLE_MAX_PARALLEL, validate_max_parallel
from runtime.analyst_host import HostCancelled, HostTimeout, TransportError
from runtime.assessment_host import (
    MAX_EXCHANGES,
    ExchangeError,
    ExchangeResult,
    InvalidHostReply,
    ModelAnswerFailure,
    exchange_limits,
    run_exchange,
)
from runtime.model_secrets import ModelSecretError
from runtime.multi_repo_discovery import (
    MAX_CALL_SECONDS,
    SHARED_FAILURES,
    BudgetedHost,
    BudgetExhausted,
    DiscoveryBudget,
    TimeBudgetExhausted,
)

ROOT = Path(__file__).resolve().parents[2]
RECEIPT_SCHEMA = ROOT / "schemas/assessment-job-receipt.schema.json"
MAX_ARTIFACT_BYTES = 2_097_152
# 1,600 component analyses/verifications, 4,096 connection reviews, and
# bounded architecture/boundary/report jobs, each with at most six exchanges.
MAX_ASSESSMENT_CALLS = (1600 * 2 + 4096 + 500 + 16 * 4 + 16) * MAX_EXCHANGES
MAX_ASSESSMENT_SECONDS = 43_200
# Local composition, validation and publication need time even after the last call.
FINALIZATION_SECONDS = 120
# A pending job reserves the average accepted job of its role plus half again,
# which leaves room for corrections without multiplying one outlier across
# every pending batch.
COST_HEADROOM = 1.5
# The lowest ceiling a call gets from its role's measurement. No call cost more than USD 0.42 in the two
# Juice Shop runs of 2026-10-31, where a flat USD 2 per running call left one call running above USD 14.
MIN_MEASURED_CALL_USD = 0.5
# The report reserves this many times the largest survey job once a survey job is accepted: Run 1667's
# largest was USD 0.56 and the report USD 0.57, one correction included, against a flat USD 2.
REPORT_SURVEY_JOBS = 2
# Until the report has a measurement of its own, it reserves twice the longest job of the session, but at least
# this. In the eight runs of 2026-10-30 to 2026-11-12 that reached it, the report job took 69 to 136 s.
MIN_REPORT_SECONDS = 300
REPORT_JOB = "stage2:security-architecture"
SUMMARY_JOB = "stage2:management-summary"
# Request identity of the controller-set citation hashes and missing repositories (`set_admitted_hashes`).
ADMITTED_HASHES = "admitted-hashes-2"
# Request keys that name how the controller processes an answer, not what the model is asked. A
# resume after a plugin change that alters only these checks the stored answer again (REQ-016):
# today's normalizer runs on the stored artifact, not on the model's original answer, so a fix that
# needs the original answer must also change the question, for example its instructions or schema.
POST_PROCESSING = ("normalizer", "source_hashes")


def digest(value) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()


@dataclass
class AssessmentBudget(DiscoveryBudget):
    """Aggregate the full assessment rather than the discovery phase alone."""

    max_parallel: int = field(default=DEFAULT_MAX_PARALLEL, kw_only=True)
    # Whether max_parallel is the analyzer's default rather than a value the user chose.
    parallel_is_default: bool = field(default=False, kw_only=True)
    # The run's component count, known after the architecture.
    components: int | None = field(default=None, kw_only=True)
    subscription_label: str = field(default="ChatGPT subscription", kw_only=True)
    # Whether the USD amounts value Claude subscription usage at API prices; display wording only.
    api_prices: bool = field(default=False, kw_only=True)
    # The worst case of one call on an API host, which sends no call whose ceiling is below it; 0 for CLI hosts.
    call_floor_usd: float = field(default=0.0, kw_only=True)

    def max_inflight(self) -> int:
        return self.workers

    @property
    def workers(self) -> int:
        """The parallel jobs a pool runs: the default of four becomes three where three components divide evenly."""
        if (
            self.parallel_is_default
            and self.max_parallel == DEFAULT_MAX_PARALLEL
            and self.components
            and self.components % DIVISIBLE_MAX_PARALLEL == 0
        ):
            return DIVISIBLE_MAX_PARALLEL
        return self.max_parallel

    def __post_init__(self):
        try:
            validate_max_parallel(self.max_parallel)
        except ValueError as exc:
            raise ExchangeError(str(exc)) from None
        if (
            type(self.subscription) is not bool
            or type(self.subscription_label) is not str
            or not self.subscription_label
            or (
                self.subscription
                and (self.max_usd is not None or self.call_usd is not None or self.spent_usd is not None)
            )
            or (
                not self.subscription
                and (
                    any(
                        type(v) not in (int, float) or not math.isfinite(v) or v <= 0
                        for v in (self.max_usd, self.call_usd)
                    )
                    or self.call_usd > self.max_usd
                    or self.spent_usd != 0
                )
            )
            or type(self.max_calls) is not int
            or not 1 <= self.max_calls <= MAX_ASSESSMENT_CALLS
            or type(self.timeout_s) is not int
            or not 1 <= self.timeout_s <= MAX_ASSESSMENT_SECONDS
            or self.calls != 0
        ):
            raise ExchangeError("Invalid full-assessment budget")
        self.deadline = time.monotonic() + self.timeout_s
        self._clocks = (time.monotonic(), time.time())
        self.failed = False
        # What jobs reused from an earlier run charged to this one; the closing line names it.
        self.reused_calls, self.reused_usd = 0, 0.0
        self.init_retries()
        self.required = {}
        self.observed = {}
        self.survey_model_seconds = 0.0
        self.survey_jobs_measured = 0
        self.survey_wait_seconds = 0.0
        # The most one accepted job of each role cost; the report reserve reads the survey's,
        # and it stands in for a role whose calls this session has not measured, as after a resume.
        self.largest_job = {}
        # The most one finished call of each role cost; it bounds the role's calls near the limit.
        self.largest_call = {}
        self.reserve_completion = False
        self.on_budget_increase = None
        # Controller-set shares of optional work, {group: (usd, calls)}. They
        # live in memory only; the controller recomputes them on resume.
        self.holds = {}

    def request_more_budget(self, should_stop) -> bool:
        if self.subscription or self.on_budget_increase is None or self.unsettled or self._inflight or should_stop():
            return False
        group, _role, optional = getattr(self._local, "job", (None, None, False))
        # While source analysis is pending, its reserve shrinks with every
        # accepted batch, and the controller retries the optional job's budget
        # gap afterwards; asking now would pause the run for nothing.
        if optional and any(key not in (group, REPORT_JOB) for key in self.required):
            return False
        # A hold divides the money that is left; it never asks for more.
        if optional and self.holds:
            return False
        previous = self.max_usd
        self.on_budget_increase(should_stop)
        return self.max_usd > previous

    def hold(self, group, usd, calls):
        """Keep `usd` and `calls` for `group`'s optional jobs until `release(group)`.

        Only optional jobs of other groups see less; required work outranks a
        hold, and the completion reserve still applies to every job. A
        subscription run holds calls only (`usd` is None). A hold may exceed
        what is left: other optional jobs then become budget gaps, and the held
        group spends only what is actually available.
        """
        if (
            type(group) is not str
            or not group
            or type(calls) is not int
            or calls < 0
            or (
                usd is not None
                if self.subscription
                else type(usd) not in (int, float) or not math.isfinite(usd) or usd < 0
            )
        ):
            raise ExchangeError("Invalid budget hold")
        with self._lock:
            self.holds[group] = (0.0 if self.subscription else float(usd), calls)

    def release(self, group):
        with self._lock:
            self.holds.pop(group, None)

    def _held_for_others(self, index):
        """What other groups hold against the current optional job: 0 usd, 1 calls."""
        group, _role, optional = getattr(self._local, "job", (None, None, False))
        if not optional:
            return 0
        return sum(held[index] for key, held in self.holds.items() if key != group)

    def plan_completion(self):
        """Protect the required renderer; only the controller may change this plan."""
        self.reserve_completion = True
        self.plan_required(REPORT_JOB, "secarch_renderer", 1)

    def plan_required(self, group, role, count):
        with self._lock:
            if count:
                self.required[group] = (role, count)
            else:
                self.required.pop(group, None)

    @contextmanager
    def job(self, group, role, optional):
        self._local.job = (group, role, optional)
        self._local.job_model_seconds = 0.0
        try:
            yield
        finally:
            del self._local.job
            del self._local.job_model_seconds

    def _record_usage(self, usage, seconds=0.0):
        super()._record_usage(usage, seconds)
        if hasattr(self._local, "job_model_seconds"):
            self._local.job_model_seconds += seconds

    def job_model_seconds(self):
        return self._local.job_model_seconds

    def accepted(self, group, role, usd, seconds=None, *, model_seconds=None):
        """Learn only from accepted jobs under this run's fixed model selection."""
        with self._lock:
            cost, jobs, duration = self.observed.get(role, (0.0, 0, 0.0))
            # Subscription completion reserves use calls and time only.
            estimate = 0.0 if self.subscription else usd
            self.observed[role] = (cost + estimate, jobs + 1, max(duration, seconds or 0.0))
            self.largest_job[role] = max(self.largest_job.get(role, 0.0), estimate)
            if role == "stride_analyzer" and seconds is not None:
                active = seconds if model_seconds is None else model_seconds
                self.survey_model_seconds += active
                self.survey_jobs_measured += 1
                self.survey_wait_seconds = max(self.survey_wait_seconds, seconds - active)
            if group in self.required:
                planned_role, count = self.required[group]
                self.plan_required(group, planned_role, count - 1)

    def usage_mark(self) -> dict:
        """Calls run and money spent so far by this session, and how much of it the hosts itemised.

        Jobs reused from an earlier run are not part of it, except in ``total_usd``, what the run has
        cost so far. Amounts count finished calls only. The console takes the difference of two marks
        to say what a step cost, and sets ``total_usd`` against ``max_usd``.
        """
        with self._lock:
            return {
                "calls": self.calls - self.reused_calls,
                "usd": None if self.subscription else self.settled_usd - self.reused_usd,
                "total_usd": None if self.subscription else self.settled_usd,
                "max_usd": None if self.subscription else self.max_usd,
                "api_prices": self.api_prices,
                "subscription": self.subscription,
                "itemised": sum(row["calls"] for row in self.ledger.values()),
                "tokens": sum(self.tokens(row) for row in self.ledger.values()),
            }

    def job_usd(self, role, fallback_role):
        """The reserved cost of one more job of ``role``, measured on ``fallback_role`` while ``role`` has none."""
        if not self.observed.get(role, (0.0, 0, 0.0))[1]:
            role = fallback_role
        return self._estimate(role)[0]

    def _estimate(self, role):
        cost, jobs, seconds = self.observed.get(role, (0.0, 0, 0.0))
        # A cold role keeps a full call allowance. Measurements include all
        # exchanges of a job, so earlier corrections are part of the average.
        allowance = 0.0 if self.subscription else (max(0.05, COST_HEADROOM * cost / jobs) if cost else self.call_usd)
        return allowance, 2 * seconds if seconds else MAX_CALL_SECONDS

    def call_allowance(self):
        """The ceiling of the next call: the full one while it fits every free worker, else what the role measured.

        A running call holds its ceiling in `spent_usd`, so a flat ceiling far above what calls cost stops
        the run's parallelism long before the money ends. The ceiling binds one call, so one call is the
        measure; a job's several calls would hold two to three times what a call costs. A role without a
        measurement keeps the full ceiling, and an API host's worst case stays the lower bound. Every
        ceiling is still reserved in full and enforced by the host; a call stopped at a measured one is
        repeated once (`invoke`).
        """
        _group, role, _optional = getattr(self._local, "job", (None, None, False))
        largest = self.largest_call.get(role) or self.largest_job.get(role)
        if not largest or getattr(self._local, "full_ceiling", False):
            return self.call_usd
        if self.available_usd() >= max(1, self.workers - self._inflight) * self.call_usd:
            return self.call_usd
        return min(self.call_usd, max(self.call_floor_usd, MIN_MEASURED_CALL_USD, COST_HEADROOM * largest))

    def _measured_call(self, usd):
        _group, role, _optional = getattr(self._local, "job", (None, None, False))
        with self._lock:
            self.largest_call[role] = max(self.largest_call.get(role, 0.0), usd)

    def _report_usd(self, role, usd):
        """What the report reserves: its own measurement, else what the survey's jobs say about the run's size."""
        surveyed = self.largest_job.get("stride_analyzer")
        if self.observed.get(role, (0.0, 0, 0.0))[1] or not surveyed:
            return usd
        return min(usd, max(MIN_MEASURED_CALL_USD, REPORT_SURVEY_JOBS * surveyed))

    def _report_seconds(self, role, seconds):
        """What the report reserves in time: its own measurement, else twice the longest job of this session.

        A resumed run measures only the jobs it runs itself; while it has measured none, the call limit stays.
        """
        longest = max((measured for _usd, _jobs, measured in self.observed.values()), default=0.0)
        if self.observed.get(role, (0.0, 0, 0.0))[2] or not longest:
            return seconds
        return min(seconds, max(MIN_REPORT_SECONDS, 2 * longest))

    def _optional_usd(self, role):
        """What an optional job of ``role`` must find above the reserves before it starts."""
        if self.observed.get(role, (0.0, 0, 0.0))[0]:
            return self._estimate(role)[0]
        # A cold optional role is expected to cost what this run's accepted
        # jobs cost on average, so the money above the reserves is not held
        # back for a full call allowance. Reserves keep the full allowance.
        cost = sum(usd for usd, _jobs, _seconds in self.observed.values())
        jobs = sum(count for _usd, count, _seconds in self.observed.values())
        return min(self.call_usd, max(0.05, COST_HEADROOM * cost / jobs)) if cost else self.call_usd

    def _reserve(self):
        group, _role, optional = getattr(self._local, "job", (None, None, False))
        dollars, serial = 0.0, 0.0
        parallel_count = 0
        for key, (role, count) in self.required.items():
            # Required source analysis protects the report; optional work also
            # protects every remaining STRIDE batch. Running calls are already
            # charged, so this deliberately errs on the conservative side.
            if key == group or (not optional and key != REPORT_JOB):
                continue
            usd, seconds = self._estimate(role)
            if key == REPORT_JOB:
                usd, seconds = self._report_usd(role, usd), self._report_seconds(role, seconds)
            dollars += count * usd
            if role == "stride_analyzer":
                parallel_count += count
            else:
                serial += count * seconds
        if dollars:
            # An API host admits the last reserved call only with its worst case left.
            dollars += self.call_floor_usd
        # The last, partially filled worker group still needs a full job slot.
        parallel_seconds = 0.0
        if parallel_count:
            parallel = (
                2 * self.survey_model_seconds / self.survey_jobs_measured
                if self.survey_jobs_measured
                else MAX_CALL_SECONDS
            )
            # The elapsed time has already been charged to the deadline. Keep
            # headroom for one further delay, not for one in every worker wave.
            parallel_seconds = math.ceil(parallel_count / self.workers) * parallel + self.survey_wait_seconds
        return dollars, math.ceil(serial + parallel_seconds) + FINALIZATION_SECONDS

    def available_usd(self):
        if self.subscription:
            return 0.0
        available = super().available_usd() - self._held_for_others(0)
        if not self.reserve_completion:
            return available
        reserved, _ = self._reserve()
        available -= reserved
        group, role, optional = getattr(self._local, "job", (None, None, False))
        # Once the required report is accepted, its unused reserve can fund
        # the summary even below a full estimated job. Admission still caps
        # every exchange at the actual remainder and enforces time/call limits.
        finishing_summary = group == SUMMARY_JOB and role == "ms_renderer" and REPORT_JOB not in self.required
        if optional and not finishing_summary and available + 1e-9 < self._optional_usd(role):
            return 0.0
        return available

    @contextmanager
    def operator_wait(self):
        """Hold the run's time limit while it waits for the operator's answer.

        The run is stopped meanwhile: no model call runs or starts. Its time,
        sleep of the machine included, does not count against the limit (REQ-016).
        """
        self._charge_sleep()
        started = time.monotonic()
        try:
            yield
        finally:
            with self._lock:
                self.deadline += time.monotonic() - started
                self._clocks = (time.monotonic(), time.time())

    def _charge_sleep(self):
        """Take the time the machine slept off the deadline.

        The monotonic clock stops during suspend, but the run's limit
        (`expires_at`) is wall time: a run must not wake up and keep going
        after it expired.
        """
        with self._lock:
            monotonic, wall = time.monotonic(), time.time()
            slept = (wall - self._clocks[1]) - (monotonic - self._clocks[0])
            if slept > 0:
                self.deadline -= slept
            self._clocks = (monotonic, wall)

    def call_seconds(self):
        seconds = self.remaining_seconds()
        if self.reserve_completion:
            _, reserved = self._reserve()
            seconds = math.floor(self.deadline - time.monotonic() - reserved)
            if seconds < 1:
                raise TimeBudgetExhausted("Assessment time budget reserved for required completion work")
        return seconds

    def call_limit(self):
        limit = self.max_calls - self._held_for_others(1)
        if not self.reserve_completion:
            return limit
        group, _role, optional = getattr(self._local, "job", (None, None, False))
        reserved = sum(
            2 * count for key, (_, count) in self.required.items() if key != group and (optional or key == REPORT_JOB)
        )
        return limit - reserved

    def remaining_seconds(self):
        # Every individual exchange still has the existing one-hour ceiling.
        self._charge_sleep()
        try:
            return min(3600, super().remaining_seconds())
        except HostCancelled as exc:
            raise TimeBudgetExhausted("Assessment aggregate time budget exhausted") from exc


def _read_json(path: Path):
    try:
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_ARTIFACT_BYTES:
            raise ExchangeError("Assessment artifact is not a bounded regular file")
        return json.loads(path.read_text(encoding="utf-8"))
    except ExchangeError:
        raise
    except (OSError, ValueError):
        raise ExchangeError("Assessment artifact is unreadable or malformed") from None


def _ranges(slices) -> list[dict]:
    return [{k: row[k] for k in ("repository_id", "path", "sha256", "start_line", "end_line")} for row in slices]


def _job_id(role, selector) -> str:
    return "job-" + digest({"role": role, "selector": selector})[:24]


def _with_admitted_hashes(scope, normalize):
    """The role's ``normalize`` after the controller has set each admitted citation's content hash."""

    def derive(artifact):
        artifact = set_admitted_hashes(scope, artifact)
        return artifact if normalize is None else normalize(artifact)

    return derive


class AssessmentJobs:
    def __init__(
        self,
        scope,
        directory,
        budget,
        host_factory,
        should_stop,
        checkpoint,
        *,
        cache=None,
        prompt_capacity=None,
        diagnostics=None,
        redo_stale=False,
        failure_debug=None,
    ):
        """`cache` holds an earlier, unfinished run's accepted jobs (see assessment_state.CACHE_NAME).

        A cached job is adopted only when it still matches its request and
        passes today's acceptance checks: its calls and cost are charged to
        this run before it moves into `directory`, so every receipt there is
        covered by the run's accounting. A cached job that no longer fits is
        discarded and redone. A receipt in `directory` stays strict, unless
        `redo_stale` says the run resumed after a plugin change (REQ-016): a
        receipt that no longer fits is then redone as well, and the cost it
        recorded stays in the run's accounting. A changed artifact still stops.

        Where a job may be redone, a receipt whose question to the model is
        unchanged and whose request differs only in `POST_PROCESSING` is kept
        when today's normalizer leaves the stored artifact as it is and today's
        acceptance checks pass; its receipt then names today's request.
        """
        self.scope = scope
        self.directory = Path(directory)
        self.redo_stale = redo_stale
        # Calls and cost of this run's own stale receipts redone after a plugin change, shared by views.
        self.redone = {"calls": 0, "usd": 0.0}
        self.budget = budget
        self.host_factory = host_factory
        self.prompt_capacity = prompt_capacity
        self.diagnostics = diagnostics
        # The private debug file of failed jobs (REQ-050); it needs the diagnostics' call records.
        self.failure_debug = failure_debug if diagnostics is not None else None
        self.should_stop = should_stop
        # MR-16: concurrent jobs share receipts, timing and the checkpoint file.
        self._lock = threading.RLock()

        def locked_checkpoint():
            with self._lock:
                checkpoint()

        self.checkpoint = locked_checkpoint
        self.scope_sha256 = scope.inventory()["scope_sha256"]
        if self.directory.exists() and not stat.S_ISDIR(self.directory.lstat().st_mode):
            raise ExchangeError("Assessment job directory must be a real directory")
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.directory.chmod(0o700)
        self.cache = None
        if cache is not None and Path(cache).exists():
            if not stat.S_ISDIR(Path(cache).lstat().st_mode):
                raise ExchangeError("Assessment job cache must be a real directory")
            self.cache = Path(cache)
        # Wall time and calls per role of the jobs this session ran; a reused
        # job counts as reused, since its time was spent in an earlier run.
        self.timing: dict[str, dict] = {}
        # Jobs this object reused and ran; a view counts only its own, so the
        # console can mark a component whose every job was reused.
        self.reused, self.ran = 0, 0
        # Only accepted in-memory results enter a budget interruption report.
        # Shared by component views; no receipt is trusted merely by reading it.
        self.accepted_results: dict[str, dict] = {}
        # Optional jobs replaced after a model failure, in run order (OR-39).
        self.gaps: list[dict] = []
        # Controller-owned progress callback, shared by forked component jobs.
        self.on_gap = None
        # Called after each job taken over from an earlier run's accepted result, also from forked jobs.
        self.on_reused = None
        # Run warnings the controller derives from accepted jobs, in run order.
        self.notes: list[str] = []
        # Coverage statements that need no action, such as files no target covered:
        # {component, files, text}; the console collapses them unless --verbose,
        # and the model records them as meta.unexamined_source.
        self.infos: list[dict] = []
        # One event per surrounding pool, set after a failure: no further job starts (MR-16).
        self.halts = ()

    def context_limit(self, instructions, schema):
        from runtime.assessment_host import context_capacity

        return context_capacity(instructions, schema, self.prompt_capacity)

    def view(self):
        """Jobs for one concurrently analyzed component, with its own notes and gaps (MR-16).

        Receipts, accounting and timing stay shared; `join` appends the view's
        notes and gaps, so the caller keeps component order whatever finishes first.
        """
        child = copy.copy(self)
        child.notes, child.gaps, child.infos = [], [], []
        child.reused, child.ran = 0, 0
        return child

    def join(self, child) -> None:
        self.notes.extend(child.notes)
        self.gaps.extend(child.gaps)
        self.infos.extend(child.infos)
        self.reused += child.reused
        self.ran += child.ran

    def _record(self, role: str, *, seconds: float | None = None, calls: int = 0) -> None:
        with self._lock:
            row = self.timing.setdefault(role, {"jobs": 0, "reused": 0, "calls": 0, "seconds": 0.0})
            if seconds is None:
                row["reused"] += 1
                self.reused += 1
            else:
                row["jobs"] += 1
                row["calls"] += calls
                row["seconds"] += seconds
                self.ran += 1

    def job_counts(self) -> tuple[int, int]:
        """Jobs reused and jobs run so far in this session, across all views."""
        with self._lock:
            return sum(row["reused"] for row in self.timing.values()), sum(row["jobs"] for row in self.timing.values())

    def has_accepted(self, role, selector) -> bool:
        """Whether an accepted receipt of this job waits for reuse, in this run or in the cache.

        For estimates only: whether the receipt still matches is decided when the
        job runs, so a job whose request changed runs again despite it.
        """
        name = _job_id(role, selector) + ".receipt.json"
        for folder in (self.directory, self.cache):
            if folder is None or not (folder / name).is_file():
                continue
            try:
                receipt = _read_json(folder / name)
            except ExchangeError:
                return False
            return isinstance(receipt, dict) and receipt.get("scope_sha256") == self.scope_sha256
        return False

    def execute(self, **kwargs):
        """Return the accepted artifact of one controller-selected job."""
        return self.exchange(**kwargs).artifact

    def _gap(self, gap):
        self.gaps.append(gap)
        if self.on_gap is not None:
            self.on_gap(dict(gap))

    def _remember(self, role, selector, group, artifact):
        findings = []
        threats = artifact.get("threats", []) if role == "stride_analyzer" else []
        for threat in threats[:200]:
            evidence = threat.get("evidence") or {}
            findings.append(
                {
                    "title": str(threat.get("title", ""))[:300],
                    "repository_id": evidence.get("repository_id", ""),
                    "file": evidence.get("file", ""),
                    "line": evidence.get("line", 1),
                }
            )
        with self._lock:
            self.accepted_results[selector] = {
                "role": role,
                "selector": selector,
                "budget_group": group,
                "finding_count": len(threats),
                "findings": findings,
            }

    def exchange(self, **kwargs):
        from runtime.assessment_diagnostics import failure_fields, job_failure_summary, safe_reason

        trace = self.diagnostics.job(kwargs["role"], kwargs["selector"]) if self.diagnostics else None
        if trace:
            trace.emit("job_start")
        try:
            return self._exchange(**kwargs, trace=trace)
        except BaseException as error:
            self._debug(trace, error, "stopped the run", kwargs["role"], kwargs["selector"], kwargs.get("context"))
            error.assessment_role = kwargs["role"]
            if isinstance(error, ModelAnswerFailure):
                context = kwargs.get("context") or {}
                component = context.get("component") or {}
                error.assessment_job = {
                    "role": kwargs["role"],
                    "selector": kwargs["selector"],
                    "label": safe_reason(str(component.get("name") or context.get("label") or "")),
                    "subject": "Component" if component.get("name") else "Repository",
                    "reason": safe_reason(str(error)),
                }
                if trace:
                    error.diagnostic_path = self.diagnostics.path
            if trace:
                trace.emit("job_failed", **failure_fields(error))
                # A spent budget names the limit, not the job that reached it.
                if isinstance(error, (ExchangeError, TransportError, HostCancelled)) and not isinstance(
                    error, BudgetExhausted
                ):
                    # Keep exception type, accounting and retry metadata intact. The job id finds the job
                    # in the diagnostics and the debug file.
                    detail = job_failure_summary(error, trace.fields["selector"])
                    error.args = (
                        f"{trace.fields['job_id']} {trace.fields['role']} {trace.fields['selector']}: {detail}",
                    )
            raise

    def _debug(self, trace, error, outcome, role, selector, context) -> None:
        """Record a failed job in the debug file, before its message is shortened for the console."""
        from runtime.failure_debug import worth_recording

        if self.failure_debug is not None and trace is not None and worth_recording(error):
            self.failure_debug.record(
                trace.calls, error, outcome=outcome, role=role, selector=selector, context=context
            )

    def _exchange(
        self,
        *,
        role,
        selector,
        instructions,
        context,
        schema,
        allowed_sources,
        validate,
        normalize=None,
        on_failure=None,
        preload=(),
        budget_group=None,
        trace=None,
        salvage=None,
        shared_context_keys=0,
        constrain_response=None,
    ):
        """Execute or resume one job, including its accepted retrieval receipt.

        ``normalize`` derives controller-known fields of each complete result
        before review (see ``run_exchange``); the receipt records the
        normalized artifact. Its identity joins the request, so a changed
        normalizer redoes the job instead of failing a resumed one. When every
        citation of the contract can carry its repository and content hash,
        the controller first sets each admitted citation's hash, and a missing
        repository when one admitted repository holds the file, for every role
        (`set_admitted_hashes`), and that step joins the identity as well.

        ``preload`` slices reach the first packet (see ``run_exchange``) and
        join the request identity, as does ``salvage``, which may keep part
        of a result still rejected after the last correction.
        ``shared_context_keys`` only places the prompt's cache blocks (see
        ``run_exchange``); the text stays the same, so it stays out of the identity.

        ``on_failure(reason)`` makes the job optional (decision OR-39): when
        the model returns no acceptable result, a call times out after its
        retries, a request is withheld because it could not be masked safely,
        or the host fails with its cost settled, the job returns that
        deterministic replacement instead of stopping the run, records the gap
        in ``gaps`` and writes no receipt, so a later run retries it. A scope or
        receipt breach, a cancellation and unsettled accounting still stop the
        run. A planned budget stop uses the same explicit replacement before
        another optional call can spend the completion reserve.
        """
        if self.should_stop() or any(halt.is_set() for halt in self.halts):
            # A stop request is an interruption the run can resume, not a failure.
            raise HostCancelled("Assessment cancelled")
        group = budget_group or selector
        self.budget.remaining_seconds()
        request = {
            "role": role,
            "selector": selector,
            "scope_sha256": self.scope_sha256,
            "instructions_sha256": hashlib.sha256(instructions.encode()).hexdigest(),
            "schema_sha256": digest(schema),
            "context": context,
            "allowed_sources": sorted(allowed_sources),
        }
        from shared._injection import is_injection

        injection_depth = None
        # REQ-056: the second review round reads as far for every finding as a review of injections does.
        if role == "evidence_verifier" and (
            "open_questions" in context or any(is_injection(row) for row in context.get("findings", []))
        ):
            injection_depth = context.get("assessment_depth", "standard")
        limits = exchange_limits(injection_depth, preload)
        if injection_depth:
            request["injection_limits"] = list(limits)
        if normalize is not None:
            request["normalizer"] = getattr(normalize, "version", None) or normalize.__qualname__
        if salvage is not None:
            request["salvage"] = getattr(salvage, "version", None) or salvage.__qualname__
        if preload:
            request["preload"] = [list(key) for key in preload]
        if cites_admitted_sources(schema):
            request["source_hashes"] = ADMITTED_HASHES
            normalize = _with_admitted_hashes(self.scope, normalize)
        request_sha256 = digest(request)
        question_sha256 = digest({key: value for key, value in request.items() if key not in POST_PROCESSING})
        if trace:
            trace.calls.request_sha256 = request_sha256
            trace.emit("job_request", request_sha256=request_sha256)
        job_id = _job_id(role, selector)
        artifact_path = self.directory / f"{job_id}.json"
        receipt_path = self.directory / f"{job_id}.receipt.json"
        validator = Draft202012Validator(json.loads(RECEIPT_SCHEMA.read_text(encoding="utf-8")))

        def accept(artifact, ranges):
            error = next(iter(Draft202012Validator(schema).iter_errors(artifact)), None)
            if error is not None:
                # The path names the contract's own keys and indices, never a value.
                where = "/".join(str(part) for part in error.absolute_path) or "the root"
                raise ExchangeError(f"Assessment job artifact violates its output contract at {where}")
            for row in ranges:
                if (row["repository_id"], row["path"]) not in allowed_sources:
                    raise ExchangeError("Assessment receipt contains an unauthorized source")
                captured = self.scope.read(row["repository_id"], row["path"], row["start_line"], row["end_line"])
                if captured["sha256"] != row["sha256"]:
                    raise ExchangeError("Assessment receipt refers to changed source")
            validate(artifact, ranges)

        found_path, found_artifact, inherited = receipt_path, artifact_path, False
        if not (receipt_path.exists() or receipt_path.is_symlink()) and self.cache is not None:
            found_path, found_artifact, inherited = (
                self.cache / receipt_path.name,
                self.cache / artifact_path.name,
                True,
            )
        if found_path.exists() or found_path.is_symlink():
            receipt = _read_json(found_path)
            _, reads, calls = limits
            valid = (
                validator.is_valid(receipt)
                and receipt["calls"] <= calls
                and len(receipt["source_ranges"]) <= len(preload) + reads
            )
            matches = (
                valid
                and receipt["schema_version"] == (2 if self.budget.subscription else 1)
                and receipt["job_id"] == job_id
                and receipt["role"] == role
                and receipt["scope_sha256"] == self.scope_sha256
            )
            current = matches and receipt["request_sha256"] == request_sha256
            # A stale cached job is redone; a stale receipt of this run only after a plugin change.
            redo = inherited or self.redo_stale
            if not current and not redo:
                raise ExchangeError("Assessment job receipt is stale or belongs to another request")
            # Only the post-processing changed: the stored answer is checked again instead of asked again.
            revalidate = matches and not current and receipt.get("question_sha256") == question_sha256
            if (current or revalidate) and inherited and not found_artifact.is_file():
                current = revalidate = False
            if current or revalidate:
                artifact = _read_json(found_artifact)
                # A changed artifact is tampering, not a changed request: never redo it silently.
                if digest(artifact) != receipt["artifact_sha256"]:
                    raise ExchangeError("Assessment job artifact changed after acceptance")
                if (
                    revalidate
                    and normalize is not None
                    and digest(normalize(copy.deepcopy(artifact))) != digest(artifact)
                ):
                    # Today's processing would change the accepted answer, so the model is asked again.
                    revalidate = False
                if current or revalidate:
                    try:
                        accept(artifact, receipt["source_ranges"])
                    except ValueError:
                        if not redo:
                            raise
                        current = revalidate = False
            if current or revalidate:
                if inherited:
                    # Charge before the receipt joins this run's jobs, so its accounting
                    # covers every receipt there; the receipt moves last.
                    with self.budget._lock:
                        if self.budget.subscription and self.budget.calls + receipt["calls"] > self.budget.max_calls:
                            raise BudgetExhausted("Cached job calls exceed the selected subscription call limit")
                        self.budget.calls += receipt["calls"]
                        self.budget.reused_calls += receipt["calls"]
                        if not self.budget.subscription:
                            self.budget.spent_usd += receipt["usd"]
                            self.budget.reused_usd += receipt["usd"]
                    self.checkpoint()
                    os.replace(found_artifact, artifact_path)
                    os.replace(found_path, receipt_path)
                if revalidate:
                    # The receipt now names today's request, so a later resume matches it directly.
                    receipt = {**receipt, "request_sha256": request_sha256, "question_sha256": question_sha256}
                    validator.validate(receipt)
                    atomic_write_json(receipt_path, receipt)
                    receipt_path.chmod(0o600)
                slices = tuple(
                    self.scope.read(r["repository_id"], r["path"], r["start_line"], r["end_line"])
                    for r in receipt["source_ranges"]
                )
                self._record(role)
                self.budget.accepted(group, role, receipt["usd"])
                self._remember(role, selector, group, artifact)
                if trace:
                    trace.emit("job_reused", **({"revalidated": True} if revalidate else {}))
                if self.on_reused is not None:
                    self.on_reused()
                return ExchangeResult(copy.deepcopy(artifact), slices, receipt["calls"], receipt["usd"])
            if valid and not inherited:
                # This run already paid for the replaced answer; the closing summary names that cost.
                with self._lock:
                    self.redone["calls"] += receipt["calls"]
                    self.redone["usd"] += receipt["usd"] or 0.0
            found_path.unlink()
            found_artifact.unlink(missing_ok=True)

        # Persist the call reservation before the host starts. The caller's
        # checkpoint retains failed/unknown accounting and owns resume policy.
        def factory(ceiling):
            self.checkpoint()
            transport = self.host_factory(role, ceiling)
            return trace.wrap(transport) if trace else transport

        def review(artifact, slices):
            accept(copy.deepcopy(artifact), _ranges(slices))

        started = time.monotonic()
        try:
            with self.budget.job(group, role, on_failure is not None):
                result = run_exchange(
                    BudgetedHost(factory, self.budget),
                    self.scope,
                    instructions=instructions,
                    context=context,
                    artifact_schema=schema,
                    allowed_sources=allowed_sources,
                    timeout_s=self.budget.remaining_seconds(),
                    should_stop=self.should_stop,
                    review=review,
                    normalize=normalize,
                    preload=preload,
                    context_limit_bytes=self.context_limit(instructions, schema),
                    salvage=salvage,
                    shared_context_keys=shared_context_keys,
                    constrain_response=constrain_response,
                    prompt_capacity=self.prompt_capacity,
                    injection_depth=injection_depth,
                )
                model_seconds = self.budget.job_model_seconds()
        except BudgetExhausted as exc:
            if on_failure is None or self.budget.unsettled or self.should_stop():
                raise
            # The console names the time limit when time, not money, was what ran short.
            timed = isinstance(exc, TimeBudgetExhausted)
            reason = f"{'time' if timed else 'budget'} reserved for required completion work"
            self._gap(
                {
                    "role": role,
                    "selector": selector,
                    "budget_group": group,
                    "reason": reason,
                    "budget": True,
                    **({"limit": "time"} if timed else {}),
                }
            )
            self._record(role, seconds=time.monotonic() - started)
            if trace:
                trace.emit("job_replaced", reason="budget_reserved")
            return ExchangeResult(on_failure(str(exc)), (), 0, None)
        except (ModelAnswerFailure, InvalidHostReply, HostTimeout, TransportError, ModelSecretError) as exc:
            # Account failures and exhausted shared cooldowns must stop optional jobs too.
            operator = isinstance(exc, TransportError) and exc.reason in SHARED_FAILURES | {
                "authentication_failed",
                "billing_error",
                "quota_exhausted",
            }
            replaceable = not operator and (
                isinstance(exc, (ModelAnswerFailure, InvalidHostReply, HostTimeout, ModelSecretError))
                or not self.budget.unsettled
            )
            if on_failure is None or not replaceable or self.should_stop():
                if isinstance(exc, HostTimeout):
                    # Name the job, so a hang that survived its retry can be traced.
                    raise HostTimeout(f"{selector}: {exc}") from None
                raise
            from runtime.assessment_diagnostics import failure_fields

            failure = failure_fields(exc)
            self._debug(trace, exc, "replaced; the run continued without this check", role, selector, context)
            reason = re.sub(r"\s+", " ", str(exc))[:300]
            self._gap(
                {
                    "role": role,
                    "selector": selector,
                    "budget_group": group,
                    "reason": reason,
                    "failure_code": failure["reason"],
                    **({"refusal_category": failure["refusal_category"]} if "refusal_category" in failure else {}),
                }
            )
            self._record(role, seconds=time.monotonic() - started)
            if trace:
                trace.emit("job_replaced", **failure)
            return ExchangeResult(on_failure(reason), (), 0, None)
        ranges = _ranges(result.source_slices)
        artifact = copy.deepcopy(result.artifact)
        accept(artifact, ranges)
        receipt = {
            "schema_version": 2 if self.budget.subscription else 1,
            "job_id": job_id,
            "role": role,
            "scope_sha256": self.scope_sha256,
            "request_sha256": request_sha256,
            "question_sha256": question_sha256,
            "artifact_sha256": digest(artifact),
            "source_ranges": ranges,
            "calls": result.calls,
            "usd": result.usd,
        }
        validator.validate(receipt)
        atomic_write_json(artifact_path, artifact)
        artifact_path.chmod(0o600)
        atomic_write_json(receipt_path, receipt)
        receipt_path.chmod(0o600)
        self.checkpoint()
        elapsed = time.monotonic() - started
        self._record(role, seconds=elapsed, calls=result.calls)
        self.budget.accepted(group, role, result.usd, elapsed, model_seconds=model_seconds)
        self._remember(role, selector, group, artifact)
        if trace:
            trace.emit("job_accepted", calls=result.calls)
        return ExchangeResult(artifact, result.source_slices, result.calls, result.usd)
