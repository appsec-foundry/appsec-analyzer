"""Owned state and cumulative budgets for one admitted headless assessment.

The existing orchestration controller owns phases and completion gates. This
helper only holds its output lock, persists accounting, and checks resume
identity. No value read here grants a model source or publication authority.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
import secrets
import shutil
import stat
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator
from shared._atomic_io import atomic_write_json, atomic_write_text
from shared.artifact_names import LEGACY_MODEL, MODEL

from appsec_analyzer.artifacts import MAX_DELIVERABLE_BYTES
from runtime import acquire_lock
from runtime.analyst_host import HostCancelled, TransportError
from runtime.assessment_host import ExchangeError
from runtime.assessment_jobs import RECEIPT_SCHEMA, AssessmentBudget, _read_json, digest
from runtime.multi_repo_discovery import SHARED_FAILURES, BudgetExhausted
from runtime.multi_repo_scope import AssessmentScope

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "schemas/multi-repo-state.schema.json"
STATE_NAME = ".assessment-state.json"
# Written by runtime/legacy_import.py when a docs/security assessment was imported.
IMPORT_NAME = ".assessment-import.json"
# `assess-stop` names the run to stop here; the run reads it at each checkpoint.
STOP_NAME = ".assessment-stop"
# The run's issues and the diagnoses derived from them, where report-error and
# diagnose-run read them. Each run replaces them, so they never block a start.
RUN_ISSUES_NAME = ".run-issues.json"
RUN_DIAGNOSTIC_NAMES = (RUN_ISSUES_NAME, ".run-issues-fixes.json", ".run-bugs.json")
# The progress feed the skill passes as --progress-file. The controller replaces
# it before this check runs, so it never blocks a start.
PROGRESS_NAME = ".assessment-progress.jsonl"
# The console copy of `assess --console-log`, and of `--console-log html`. Each
# run with the option replaces or, with --resume, continues it; it never blocks a start.
CONSOLE_LOG_NAME = "console.log"
CONSOLE_HTML_NAME = "console.html"
# The session hooks log into an existing assessment directory without any run
# holding it (decision AS-1), for example between an import and the launch, so
# their files never block a start.
SESSION_HOOK_NAMES = (
    ".hook-events.log",
    ".appsec-trace.log",
    ".active-tool-calls",
    ".agent-lifecycle.lock",
    ".activity-throttle",
    ".session-agent-map",
    ".assessment-summary-emitted",
)
# User-owned tool metadata can share an output directory: the controller neither
# reads it as input nor writes it. Keep the names and entry types explicit so an
# unknown hidden file, a report or a linked path still goes through ownership checks.
OUTPUT_METADATA_DIRECTORIES = frozenset({".claude", ".codex", ".cursor", ".vscode", ".idea", ".git"})
OUTPUT_METADATA_FILES = frozenset({".git", ".gitignore", ".gitattributes", ".editorconfig", "AGENTS.md", "CLAUDE.md"})
WORK_NAME = ".assessment-work"
PARTIAL_REPORT = "budget-report.md"
# What a refused resume names when its recorded identity no longer matches.
_IDENTITY_LABELS = (
    ("scope_sha256", "the selected source code"),
    ("configuration_sha256", "the assessment settings"),
    ("runtime_sha256", "the plugin version"),
    ("limits", "the budget or time limits"),
)
# The controller keeps accepted job receipts under the work directory. Only
# receipts this run accounted for live in jobs/; an unfinished earlier run's
# accepted jobs wait in cache/ until a job adopts or discards them, so the
# resume check never counts a receipt the run's accounting has not charged.
JOBS_NAME = "jobs"
# Deterministic results of an unchanged source and plugin (scanner output), which a new run may reuse.
DERIVED_NAME = "derived"
CACHE_NAME = "cache"
# The changelog of the completed assessment a new scan replaces (REQ-017).
# It lives under the work directory, so a resume and a restart after an
# interruption still continue it; --rebuild drops it with the earlier run.
HISTORY_NAME = "history.json"
# The saved platform settings check (appsec_analyzer/platform_settings/phase.py, ARTIFACT).
PLATFORM_NAME = "platform-settings.json"
MAX_STATE_BYTES = 2_097_152


class AssessmentPaused(Exception):
    """The run stopped at a requested phase boundary; --resume continues it."""

    def __init__(self, number: int, total: int, phase: str):
        super().__init__(f"paused after phase {number}/{total} ({phase})")
        self.number, self.total, self.phase = number, total, phase


def _real_directory(path: Path, *, create=False):
    """Reject links in the controller-selected writable path and its parents."""
    for parent in reversed((path, *path.parents)):
        if parent.exists() or parent.is_symlink():
            if not stat.S_ISDIR(parent.lstat().st_mode):
                raise ExchangeError("Assessment output contains a non-directory or link")
        elif create:
            parent.mkdir(mode=0o700)
        else:
            raise ExchangeError("Assessment output directory is missing")


def _read_state(path: Path):
    try:
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or metadata.st_size > MAX_STATE_BYTES:
            raise ExchangeError("Assessment state must be a bounded regular file")
        state = json.loads(path.read_text(encoding="utf-8"))
        if not Draft202012Validator(json.loads(SCHEMA.read_text())).is_valid(state):
            raise ExchangeError("Assessment state violates its contract")
        return state
    except ExchangeError:
        raise
    except (OSError, ValueError):
        raise ExchangeError("Assessment state is unreadable or malformed") from None


def _time_used(state: dict) -> int:
    """Seconds of its time limit a run used; a pause between its attempts does not count (REQ-016).

    A state written before this rule has no such record; its working time stands in.
    """
    return state.get("time_used_seconds", state.get("worked_seconds", 0))


def _accepted_steps(directory: Path) -> int:
    """How many accepted steps a work directory holds for a later run."""
    accepted = set()
    for folder in (directory / JOBS_NAME, directory / CACHE_NAME):
        if folder.is_dir() and not folder.is_symlink():
            accepted |= {receipt.name for receipt in folder.glob("job-*.receipt.json")}
    return len(accepted)


def _stop_record(error: BaseException) -> dict:
    """The step and failure code that ended an attempt: fixed values, never error text."""
    from runtime.assessment_diagnostics import failure_fields

    fields = {"reason": failure_fields(error)["reason"], "role": getattr(error, "assessment_role", None)}
    return {
        key: value
        for key, value in fields.items()
        if isinstance(value, str) and re.fullmatch(r"[a-z0-9_]{1,64}", value)
    }


def _deliverable(output: Path, name: str) -> str:
    # The controller supplies public basenames, never source/model paths.
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name):
        raise ExchangeError("Assessment deliverable must have a controller-selected basename")
    target = output / name
    try:
        metadata = target.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_DELIVERABLE_BYTES:
            raise ExchangeError("Assessment deliverable must be a bounded regular file")
        return hashlib.sha256(target.read_bytes()).hexdigest()
    except OSError:
        raise ExchangeError("Assessment deliverable is missing or unreadable") from None


def _is_atomic_temp(name: str) -> bool:
    """Whether ``name`` is a leftover temporary file of ``atomic_write_text``: ``.<target>.tmp-<random>``."""
    return name.startswith(".") and ".tmp-" in name


def _is_output_metadata(path: Path) -> bool:
    """Recognize metadata without opening its contents or following links."""
    if path.name not in OUTPUT_METADATA_DIRECTORIES and path.name not in OUTPUT_METADATA_FILES:
        return False
    try:
        mode = path.lstat().st_mode
    except OSError:
        return False
    return (path.name in OUTPUT_METADATA_DIRECTORIES and stat.S_ISDIR(mode)) or (
        path.name in OUTPUT_METADATA_FILES and stat.S_ISREG(mode)
    )


class AssessmentState:
    # The lock is refreshed on this clock, independent of job progress, and
    # states the threshold after which a holder that stopped refreshing it (a
    # process killed with its session) no longer blocks the directory.
    HEARTBEAT_SECONDS = 20
    STALE_AFTER_SECONDS = 60

    def __init__(
        self, scope, *, configuration, runtime_sha256, budget, resume=False, replace=False, resume_blocker=None
    ):
        if not isinstance(scope, AssessmentScope) or not isinstance(budget, AssessmentBudget):
            raise ExchangeError("Assessment lifecycle requires an admitted scope and full budget")
        if not isinstance(runtime_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", runtime_sha256):
            raise ExchangeError("Assessment lifecycle requires the trusted runtime fingerprint")
        self.scope, self.budget, self.resume, self.replace = scope, budget, resume, replace
        # Why --resume could not continue the run and took it over as a new run (REQ-016); set by `_open`
        # or by a caller that already knows.
        self.resume_blocker = resume_blocker
        # Component workers poll `should_stop` concurrently; one checkpoint at a time.
        self._checkpoint_lock = threading.RLock()
        self.output = scope.output
        self.path = self.output / STATE_NAME
        self.directory = self.output / WORK_NAME
        self._history = None
        self._superseded = {}
        self.lock = self.output / ".appsec-lock"
        self.identity = {
            "scope_sha256": scope.inventory()["scope_sha256"],
            "configuration_sha256": digest(configuration),
            "runtime_sha256": runtime_sha256,
            "limits": {
                "max_usd": budget.max_usd,
                "call_usd": budget.call_usd,
                "max_calls": budget.max_calls,
                "timeout_s": budget.timeout_s,
            },
        }
        self.operator_profile = copy.deepcopy(configuration.get("operator_profile"))
        self.state = None
        # Set when --resume continues an unfinished run after only the plugin changed (REQ-016).
        self.runtime_changed = False
        self.cancelled = False
        self._held = False
        self._last_heartbeat = 0.0
        # Working seconds of the earlier attempts a resume continues; pauses between them do not count.
        self.worked_before = 0
        # Start of the unfinished run whose accepted jobs a new run took into its cache, its working
        # seconds, and its model calls and USD spent.
        self.reused_run_started = None
        self.reused_run_worked = 0
        self.reused_run_calls = 0
        self.reused_run_usd = 0.0
        self._attempt_started = time.monotonic()

    @contextmanager
    def hold(self):
        if self._held:
            raise ExchangeError("Assessment lifecycle is already active")
        self.scope.verify_unchanged()
        _real_directory(self.output, create=True)
        with acquire_lock.serialization_guard(self.output):
            self._open()
            self.worked_before = self.state.get("worked_seconds", 0)
            self._attempt_started = time.monotonic()
            self._held = True
            now = int(time.time())
            acquire_lock._write_lock(
                self.lock, os.getpid(), now, self.state["run_id"], acquired_ts=now, stale_after=self.STALE_AFTER_SECONDS
            )
            self.lock.chmod(0o600)
            beating = threading.Event()

            def heartbeat():
                warned = False
                while not beating.wait(self.HEARTBEAT_SECONDS):
                    try:
                        self.checkpoint()
                    except ExchangeError:
                        # The run's own checkpoints report a lost lock.
                        return
                    except Exception as error:  # noqa: BLE001 - a passing failure must not end the heartbeat
                        # Without a heartbeat another start would take the lock as stale.
                        if not warned:
                            warned = True
                            print(
                                f"⚠ assessment heartbeat could not save progress, retrying: {type(error).__name__}",
                                file=sys.stderr,
                            )

            beat = threading.Thread(target=heartbeat, daemon=True)
            beat.start()
            try:
                self.checkpoint()
                yield self
            except BaseException as error:
                with self._checkpoint_lock:
                    self.state["status"] = (
                        "interrupted"
                        if isinstance(error, (HostCancelled, KeyboardInterrupt, AssessmentPaused, BudgetExhausted))
                        or (isinstance(error, TransportError) and error.reason in SHARED_FAILURES)
                        else "failed"
                    )
                    self.state["stop"] = _stop_record(error)
                    self.checkpoint()
                raise
            else:
                with self._checkpoint_lock:
                    if self.state["status"] != "complete":
                        self.state["status"] = "interrupted"
                        self.checkpoint()
            finally:
                beating.set()
                # A heartbeat still writing would recreate the released lock, or leave
                # its staging file behind when the process exits during the write.
                beat.join()
                if self._stop_requested():
                    (self.output / STOP_NAME).unlink(missing_ok=True)
                acquire_lock.release_lock(self.lock, self.state["run_id"])
                self._held = False

    def _open(self):
        self._check_lock()
        lock_state, _ = acquire_lock._classify_lock(self.lock)
        if lock_state == "fresh":
            raise ExchangeError("Assessment output belongs to another live run")
        if self.resume:
            if not (self.path.exists() or self.path.is_symlink()):
                raise ExchangeError(
                    "This output directory holds no assessment to resume; run without --resume to start one"
                )
            self.state = _read_state(self.path)
        if self.resume:
            earlier = self.state["identity"]
            # REQ-016: a changed plugin alone continues an unfinished run with its
            # time left, limits and accounting; the job layer rechecks each accepted job.
            self.runtime_changed = (
                earlier != self.identity
                and self.state["status"] != "complete"
                and {**earlier, "runtime_sha256": self.identity["runtime_sha256"]} == self.identity
            )
            if earlier != self.identity and not self.runtime_changed and self.state["status"] == "complete":
                raise ExchangeError(
                    f"Assessment cannot resume: {self._changed(earlier)} changed since it started. "
                    "A new scan is required: run again without --resume"
                )
            # An unfinished run that cannot continue is taken over as a new run, which reuses the
            # accepted steps that still match, instead of refusing --resume.
            self.resume_blocker = self.resume_blocker or self._resume_blocker(earlier)
            if self.resume_blocker:
                self.runtime_changed = False
                self.resume = False
        if self.resume:
            self.budget.max_usd = self._authorized_budget(self.state)
            accounting = self.state["accounting"]
            if not self.budget.subscription and not math.isfinite(accounting["spent_usd"]):
                raise ExchangeError("Assessment resume cost accounting is invalid")
            left = self.budget.timeout_s - _time_used(self.state)
            if accounting["unavailable"]:
                raise ExchangeError(
                    "Assessment resume cannot reconcile an unfinished cost reservation; rerun the same "
                    "command without --resume, which reuses every accepted job that still matches"
                )
            if (
                accounting["calls"] > self.budget.max_calls
                or (not self.budget.subscription and accounting["spent_usd"] > self.budget.max_usd)
                or left < 1
            ):
                raise ExchangeError("Assessment resume budget is exhausted")
            _real_directory(self.directory)
            self._check_receipts(accounting)
            self.budget.calls = accounting["calls"]
            self.budget.spent_usd = accounting["spent_usd"]
            # Older states did not record what reused jobs charged.
            self.budget.reused_calls = accounting.get("reused_calls", 0)
            self.budget.reused_usd = accounting.get("reused_usd") or 0.0
            # The run goes on with the time it had left when it stopped; `expires_at` is this attempt's deadline.
            self.budget.deadline = time.monotonic() + left
            self.state["expires_at"] = int(time.time()) + left
            for name, expected in self.state["deliverables"].items():
                if _deliverable(self.output, name) != expected:
                    raise ExchangeError("Assessment deliverable changed after completion")
            if self.runtime_changed:
                # Only after every check passed, so a refused resume leaves the state as it was.
                self.state["identity"]["runtime_sha256"] = self.identity["runtime_sha256"]
            if self.state["status"] != "complete":
                self.state["status"] = "running"
                self.state.pop("stop", None)
        else:
            self._discard_unfinished_run()
            now = int(time.time())
            self.state = {
                "schema_version": 2 if self.budget.subscription else 1,
                "run_id": "assessment-" + secrets.token_hex(16),
                "identity": copy.deepcopy(self.identity),
                "started_at": now,
                "expires_at": now + self.budget.timeout_s,
                "status": "running",
                "accounting": {"calls": 0, "spent_usd": self.budget.spent_usd, "unavailable": False},
                "deliverables": {},
            }
            if self.operator_profile is not None:
                self.state["operator_profile"] = self.operator_profile
            if self.reused_run_started is not None:
                # The run continues the work of the one it takes over, so its working time counts on.
                self.state["worked_seconds"] = self.reused_run_worked
            if self._superseded:
                self.state["superseded"] = self._superseded
            self.directory.mkdir(mode=0o700, exist_ok=True)
            if self._history is not None:
                atomic_write_json(self.directory / HISTORY_NAME, self._history)

    @property
    def history_path(self) -> Path | None:
        """The changelog this run continues, or None when it starts a new history."""
        path = self.directory / HISTORY_NAME
        return path if path.is_file() and not path.is_symlink() else None

    def _earlier_history(self, earlier) -> list | None:
        """The changelog of the earlier run's own, unchanged model deliverable.

        A run before the publication rename recorded its model under the legacy name.
        """
        name = MODEL if MODEL in earlier["deliverables"] else LEGACY_MODEL
        try:
            if _deliverable(self.output, name) != earlier["deliverables"].get(name):
                return None
            changelog = yaml.safe_load((self.output / name).read_text(encoding="utf-8")).get("changelog")
        except (ExchangeError, OSError, ValueError, AttributeError, yaml.YAMLError):
            return None
        if isinstance(changelog, list) and changelog and all(isinstance(entry, dict) for entry in changelog):
            return changelog
        return None

    def _resume_blocker(self, earlier) -> str | None:
        """Why an unfinished run cannot be continued as it is, or None."""
        if earlier != self.identity and not self.runtime_changed:
            return f"{self._changed(earlier)} changed since it started"
        if self.state["status"] != "complete":
            if _time_used(self.state) >= self.budget.timeout_s:
                return "its time limit has passed"
            if self.state["accounting"]["unavailable"]:
                return "an unfinished cost reservation cannot be reconciled"
        return None

    def _changed(self, identity) -> str:
        """Name what differs between a stored run identity and this one."""
        changed = [label for key, label in _IDENTITY_LABELS if identity.get(key) != self.identity.get(key)]
        if not changed:
            return "its identity"
        return changed[0] if len(changed) == 1 else ", ".join(changed[:-1]) + " and " + changed[-1]

    def _new_run_hint(self, identity) -> str:
        """How a new run takes over an unfinished run that cannot resume, and what it reuses.

        A job is reused only for unchanged source, so changed source repeats every step.
        """
        again = "run the same command without --resume"
        if identity.get("scope_sha256") != self.identity["scope_sha256"]:
            return f"{again} for a new scan; it repeats every model step because the source changed"
        accepted = _accepted_steps(self.directory)
        if not accepted:
            return f"{again} for a new scan"
        return (
            f"{again}: a new run with this command's limits reuses every accepted step whose inputs are "
            f"unchanged ({accepted} accepted so far)"
        )

    def _discard_unfinished_run(self):
        """Clear what an unfinished earlier assessment left, or refuse a fresh start.

        Only its own state file and work directory qualify, and only while the
        state is not complete. Its accepted jobs move to the cache that the job
        layer rechecks against each new request; --rebuild drops them with the
        cache, so no session reuses them. A completed run is replaced when it
        owns every assessment file, as with --rebuild, and its changelog carries
        over. Recognized tool metadata is left untouched; any other file still
        blocks, so a fresh start never erases a user's file. The refusal names
        why the earlier run cannot continue. Earlier results stay in place
        until this run completes (`superseded`).

        In a sole checkout's `docs/security` (MR-6) only the controller's own
        files count: inputs and a legacy report beside them are kept as they are.
        """
        leftovers = {
            child.name
            for child in self.output.iterdir()
            # A killed run leaves its stop request or a half-written atomic or lock file behind.
            if child.name != STOP_NAME
            and not _is_atomic_temp(child.name)
            and not acquire_lock.is_staged_lock(child.name, self.lock.name)
            and not _is_output_metadata(child)
        } - {
            ".appsec-lock",
            ".appsec-lock.guard",
            *RUN_DIAGNOSTIC_NAMES,
            *SESSION_HOOK_NAMES,
            PROGRESS_NAME,
            CONSOLE_LOG_NAME,
            CONSOLE_HTML_NAME,
        }
        if self.scope.output_in_checkout():
            leftovers &= self._own_names()
        if not leftovers:
            return
        owned = {STATE_NAME, WORK_NAME}
        if STATE_NAME in leftovers:
            try:
                unfinished = _read_state(self.path)
            except ExchangeError:
                unfinished = None
            if unfinished is not None and unfinished["status"] == "complete":
                unfinished = None
            if unfinished is not None:
                # Deliverables an interrupted publication already moved into
                # place belong to the run as long as their bytes are unchanged,
                # and so do the earlier results it kept until its completion.
                kept = self._kept(unfinished)
                owned |= self._unchanged(unfinished.get("publishing", {})) | set(kept)
                if self.scope.output_in_checkout():
                    # MR-6: an edited deliverable is kept until publication overwrites it.
                    leftovers &= owned
            if unfinished is not None and leftovers <= owned:
                if WORK_NAME in leftovers:
                    # Accepted jobs become a cache the job layer rechecks
                    # against each new request; everything else is cleared.
                    _real_directory(self.directory)
                    keep = set() if self.replace else {JOBS_NAME, CACHE_NAME, DERIVED_NAME}
                    for child in self.directory.iterdir():
                        if child.name == HISTORY_NAME and not self.replace and self.history_path:
                            continue
                        # The platform check compares its new result with this one before the cached jobs are
                        # rechecked, so an unchanged platform keeps their requests unchanged.
                        if child.name == PLATFORM_NAME and not self.replace:
                            if child.is_file() and not child.is_symlink():
                                continue
                        if child.name in keep:
                            _real_directory(child)
                        elif child.is_dir() and not child.is_symlink():
                            shutil.rmtree(child)
                        else:
                            child.unlink()
                    if not self.replace:
                        self._move_jobs_to_cache()
                        cache = self.directory / CACHE_NAME
                        if cache.is_dir() and any(cache.glob("job-*.receipt.json")):
                            self.reused_run_started = unfinished["started_at"]
                            self.reused_run_worked = unfinished.get("worked_seconds", 0)
                            accounting = unfinished["accounting"]
                            self.reused_run_calls = accounting["calls"]
                            self.reused_run_usd = accounting["spent_usd"]
                for name in sorted(leftovers - {STATE_NAME, WORK_NAME} - set(kept)):
                    (self.output / name).unlink()
                self._superseded = kept
                return
        if STATE_NAME in leftovers or IMPORT_NAME in leftovers:
            try:
                earlier = _read_state(self.path) if STATE_NAME in leftovers else self._imported_run()
            except ExchangeError:
                earlier = None
            # A new scan replaces a completed run as --rebuild does, under the
            # same ownership check, but continues its history.
            replaces = earlier is not None and (self.replace or earlier["status"] == "complete")
            if replaces and not self.replace:
                self._history = self._earlier_history(earlier)
            foreign = self._remove_earlier_run(earlier, leftovers) if replaces else None
            if foreign == []:
                return
            self._history = None
            fresh = "choose another --output or move the conflicting files"
            if earlier is None:
                message = f"holds an unreadable earlier assessment; {fresh}"
            elif foreign is not None:
                shown = self._paths(foreign)
                message = f"holds files the earlier assessment did not write or that changed since ({shown}); {fresh}"
            else:
                # An unfinished run that owned every file was cleared above, so
                # other files remain; --rebuild would keep them as well.
                shown = self._paths(sorted(leftovers - owned))
                fresh = "for a new scan, move those files or choose another --output"
                if earlier["identity"] != self.identity:
                    message = (
                        "holds an unfinished assessment that cannot be continued because "
                        f"{self._changed(earlier['identity'])} changed since it started, beside files it did not "
                        f"write or that changed since ({shown}). Move those files, then "
                        f"{self._new_run_hint(earlier['identity'])}; or choose another --output"
                    )
                else:
                    message = (
                        "holds an unfinished assessment beside files it did not write or that changed "
                        f"since ({shown}). Add --resume to continue it, or {fresh}"
                    )
            raise ExchangeError("This output directory " + message)
        raise ExchangeError(
            f"A fresh assessment needs an empty output directory apart from recognized tool metadata, "
            f"and this one contains conflicting entries ({self._paths(sorted(leftovers))}); "
            "choose another --output or move the conflicting entries"
        )

    def _paths(self, names) -> str:
        """Up to three of the sorted ``names`` as full paths, so hidden files are easy to find."""
        return ", ".join(str(self.output / name) for name in names[:3]) + (", ..." if len(names) > 3 else "")

    def _move_jobs_to_cache(self):
        """Move each accepted job (artifact and receipt) of the earlier run into the cache.

        A newer job replaces a cached one of the same id as a pair; an artifact
        without a receipt, or a receipt without an artifact, was never accepted
        and is dropped.
        """
        jobs, cache = self.directory / JOBS_NAME, self.directory / CACHE_NAME
        if not jobs.is_dir():
            return
        cache.mkdir(mode=0o700, exist_ok=True)
        _real_directory(cache)
        for artifact in sorted(jobs.glob("job-*.json")):
            if artifact.name.endswith(".receipt.json"):
                continue
            receipt = artifact.with_name(artifact.name.removesuffix(".json") + ".receipt.json")
            if not receipt.is_file():
                continue
            (cache / artifact.name).unlink(missing_ok=True)
            (cache / receipt.name).unlink(missing_ok=True)
            os.replace(artifact, cache / artifact.name)
            os.replace(receipt, cache / receipt.name)
        shutil.rmtree(jobs)

    def _own_names(self) -> set[str]:
        """The state, work directory and recorded deliverables of an earlier run."""
        names = {STATE_NAME, WORK_NAME}
        if self.path.is_file():
            try:
                state = _read_state(self.path)
                names |= (
                    set(state["deliverables"]) | set(state.get("publishing", {})) | set(state.get("superseded", {}))
                )
            except ExchangeError:
                pass
        return names

    def _unchanged(self, recorded) -> set[str]:
        """The recorded deliverables whose bytes in the output are unchanged."""
        names = set()
        for name, expected in recorded.items():
            try:
                if _deliverable(self.output, name) == expected:
                    names.add(name)
            except ExchangeError:
                continue
        return names

    def _kept(self, earlier) -> dict[str, str]:
        """The earlier results that stay in place until this run completes.

        These are a completed run's deliverables, or the results an unfinished
        run kept for the same reason, as long as their bytes are unchanged.
        """
        recorded = dict(earlier.get("superseded", {}))
        if earlier["status"] == "complete":
            recorded.update(earlier["deliverables"])
        return {name: recorded[name] for name in sorted(self._unchanged(recorded))}

    def _remove_earlier_run(self, earlier, leftovers) -> list[str]:
        """Remove an earlier assessment for --rebuild when it owns every assessed entry.

        Owned are its state, its work directory and each recorded deliverable,
        published, still being published or kept, whose bytes are unchanged.
        Leftovers already exclude recognized tool metadata. Any other or edited
        file keeps the directory, so a rebuild never erases a user's file.
        Earlier results stay in place until this run completes.
        Returns the other files, sorted; an empty list means the earlier run
        was removed.
        """
        kept = self._kept(earlier)
        owned = {STATE_NAME, WORK_NAME, IMPORT_NAME} | set(kept)
        owned |= self._unchanged({**earlier.get("publishing", {}), **earlier["deliverables"]})
        if self.scope.output_in_checkout():
            # MR-6: an edited deliverable is kept until publication overwrites it.
            leftovers &= owned
        if not leftovers <= owned:
            return sorted(leftovers - owned)
        if WORK_NAME in leftovers:
            _real_directory(self.directory)
            shutil.rmtree(self.directory)
        for name in sorted(leftovers - {STATE_NAME, WORK_NAME} - set(kept)):
            (self.output / name).unlink()
        self._superseded = kept
        return []

    def _imported_run(self):
        """An imported legacy assessment, shaped as the completed run it replaces.

        Its identity is this run's own: an import has none, and a completed
        run is replaced whatever its identity.
        """
        from runtime.legacy_import import read_receipt

        receipt = read_receipt(self.output)
        if receipt is None:
            raise ExchangeError("Assessment import receipt is unreadable or malformed")
        return {"status": "complete", "identity": self.identity, "deliverables": receipt["deliverables"]}

    def _check_receipts(self, accounting):
        """Require state accounting to cover every accepted job receipt.

        State also retains reservations of failed calls, so it may exceed the
        receipt totals but never fall below them.
        """
        jobs = self.directory / JOBS_NAME
        if not (jobs.exists() or jobs.is_symlink()):
            return
        _real_directory(jobs)
        validator = Draft202012Validator(json.loads(RECEIPT_SCHEMA.read_text(encoding="utf-8")))
        calls, costs = 0, []
        try:
            entries = sorted(entry.name for entry in os.scandir(jobs))
        except OSError:
            raise ExchangeError("Assessment job receipts are unreadable") from None
        for name in entries:
            if not name.endswith(".receipt.json"):
                continue
            match = re.fullmatch(r"(job-[0-9a-f]{24})\.receipt\.json", name)
            receipt = _read_json(jobs / name)
            if (
                match is None
                or not validator.is_valid(receipt)
                or receipt["job_id"] != match.group(1)
                or receipt["scope_sha256"] != self.identity["scope_sha256"]
                or receipt["schema_version"] != (2 if self.budget.subscription else 1)
                or (not self.budget.subscription and not math.isfinite(receipt["usd"]))
            ):
                raise ExchangeError("Assessment job receipt is foreign or malformed")
            calls += receipt["calls"]
            if not self.budget.subscription:
                costs.append(receipt["usd"])
            # Stop as soon as receipts exceed the state; this bounds the scan.
            if calls > accounting["calls"]:
                break
        spent = math.fsum(costs)
        if calls > accounting["calls"] or (
            not self.budget.subscription and spent > accounting["spent_usd"] + 1e-9 * max(1.0, spent)
        ):
            raise ExchangeError("Assessment resume accounting is below its accepted job receipts")

    def _check_lock(self):
        # Link-safe, bounded checks precede any read or in-place write.
        if self.lock.exists() or self.lock.is_symlink():
            metadata = self.lock.lstat()
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or metadata.st_size > 4096:
                raise ExchangeError("Assessment liveness lock is not a bounded regular file")

    @staticmethod
    def _authorized_budget(state):
        limit = state["identity"]["limits"]["max_usd"]
        for approval in state.get("budget_authorizations", []):
            raised = approval["max_usd"]
            if approval["previous_max_usd"] != limit or not math.isfinite(raised) or raised <= limit:
                raise ExchangeError("Assessment budget authorization history is invalid")
            limit = raised
        return limit

    def approve_budget_increase(self, amount):
        """Persist an explicit terminal approval before admission can spend it."""
        with self.budget._lock, self._checkpoint_lock:
            if (
                not self._held
                or self.budget.subscription
                or self.cancelled
                or self.budget.failed
                or type(amount) not in (int, float)
                or not math.isfinite(amount)
                or amount <= self.budget.max_usd
                or len(self.state.get("budget_authorizations", [])) >= 16
            ):
                raise ExchangeError("Assessment budget increase is invalid or unavailable")
            self.budget.remaining_seconds()
            previous = self.state
            self.state = copy.deepcopy(previous)
            self.state.setdefault("budget_authorizations", []).append(
                {"previous_max_usd": self.budget.max_usd, "max_usd": amount, "approved_at": int(time.time())}
            )
            try:
                self._authorized_budget(self.state)
                self.checkpoint()
                if self.cancelled:
                    raise HostCancelled("Assessment cancelled")
            except BaseException:
                self.state = previous
                raise
            self.budget.max_usd = amount

    def checkpoint(self):
        with self._checkpoint_lock:
            self._checkpoint()

    def _checkpoint(self):
        self._check_lock()
        if not self._held or acquire_lock.read_run_id(self.lock) != self.state["run_id"]:
            raise ExchangeError("Assessment no longer owns its output lock")
        _real_directory(self.output)
        _real_directory(self.directory)
        self.state["accounting"] = {
            "calls": self.budget.calls,
            "spent_usd": self.budget.spent_usd,
            "unavailable": self.budget.failed,
            "reused_calls": self.budget.reused_calls,
            "reused_usd": None if self.budget.subscription else self.budget.reused_usd,
        }
        self.state["worked_seconds"] = self.worked_before + int(time.monotonic() - self._attempt_started)
        # What the time limit counted so far, time the machine slept during an attempt included (REQ-016).
        left = self.budget.deadline - time.monotonic()
        self.state["time_used_seconds"] = min(self.budget.timeout_s, max(0, math.ceil(self.budget.timeout_s - left)))
        Draft202012Validator(json.loads(SCHEMA.read_text())).validate(self.state)
        atomic_write_json(self.path, self.state)
        self.path.chmod(0o600)
        now = int(time.time())
        acquire_lock._write_lock(
            self.lock, os.getpid(), now, self.state["run_id"], stale_after=self.STALE_AFTER_SECONDS
        )
        self.lock.chmod(0o600)
        self._last_heartbeat = time.monotonic()
        # A signal cannot reach a run in another PID namespace, such as one
        # started from a different sandboxed command; the request file can.
        if self._stop_requested():
            self.cancelled = True

    def _stop_requested(self) -> bool:
        """Whether `assess-stop` asked this run to stop: a small file naming its run ID, never a link."""
        try:
            descriptor = os.open(self.output / STOP_NAME, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            return False
        with os.fdopen(descriptor, "rb") as stream:
            return stream.read(256).decode("utf-8", "replace").strip() == self.state["run_id"]

    def should_stop(self):
        if not self._held:
            raise ExchangeError("Assessment lifecycle is not active")
        with self._checkpoint_lock:
            if time.monotonic() - self._last_heartbeat >= 10:
                self.checkpoint()
        return self.cancelled

    def publishing(self, deliverables):
        """Record the deliverables before publication moves them into the output.

        A run that stops before `complete` then still owns them, so a fresh
        start or --rebuild removes them instead of treating them as a user's.
        """
        with self._checkpoint_lock:
            self.state["publishing"] = dict(deliverables)
            self.checkpoint()

    def complete(self, deliverables):
        """Record exact deliverables after the controller's existing final gates."""
        if self.budget.failed or not deliverables:
            raise ExchangeError("Assessment cannot complete without accounted, gated deliverables")
        # Outside the checkpoint lock: the budget's lock comes first.
        self.budget.remaining_seconds()
        self.scope.verify_unchanged()
        deliverable_records = {name: _deliverable(self.output, name) for name in deliverables}
        # The heartbeat saves the state from its own thread; it must never save a half-changed one.
        with self._checkpoint_lock:
            self.state["deliverables"] = deliverable_records
            self.state.pop("publishing", None)
            # Earlier results that publication did not overwrite end with this run.
            superseded = self.state.pop("superseded", {})
            for name in sorted(self._unchanged(superseded) - set(self.state["deliverables"])):
                (self.output / name).unlink()
            self.state.pop("partial_report", None)
            (self.directory / PARTIAL_REPORT).unlink(missing_ok=True)
            self.state["status"] = "complete"
            self.checkpoint()

    def budget_report(self, jobs, *, time_limit=False):
        """Publish a separate incomplete snapshot, never a canonical threat model.

        Called while this session still owns its lock, after component workers
        joined. Only results accepted or revalidated in this session qualify.
        No cached file, failed answer or render draft is promoted here.
        """
        import html

        from validators.redact_known_secrets import _STRING_LITERAL_RE
        from validators.secret_scan import mask_text, scan_text

        if self.cancelled or self.budget.failed:
            raise ExchangeError("Cannot publish an incomplete report with unsettled accounting or cancellation")
        self.scope.verify_unchanged()
        self.checkpoint()
        rows = sorted(jobs.accepted_results.values(), key=lambda row: row["selector"])
        findings = [finding for row in rows for finding in row["findings"]][:200]
        for finding in findings:
            self.scope.read(finding["repository_id"], finding["file"], finding["line"], finding["line"])
        count = sum(row["finding_count"] for row in rows)
        # Redact against the captured source, without reopening arbitrary paths.
        secrets_found = set()
        for repo in self.scope.repositories:
            for data in repo.files.values():
                secrets_found.update(
                    hit.value for hit in scan_text(data.decode("utf-8", errors="replace")) if hit.value
                )
            # A candidate may name a credential literal the generic scanner
            # cannot classify. Remove every literal at its evidence line.
            for finding in findings:
                if finding["repository_id"] != repo.repository_id:
                    continue
                data = repo.files.get(finding["file"])
                lines = data.decode("utf-8", errors="replace").splitlines() if data else []
                if 0 < finding["line"] <= len(lines):
                    secrets_found.update(m.group(2) for m in _STRING_LITERAL_RE.finditer(lines[finding["line"] - 1]))

        def clean(value):
            text = str(value)
            for secret in sorted(secrets_found, key=len, reverse=True):
                if len(secret) >= 4:
                    text = text.replace(secret, "[REDACTED]")
            text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]", "", text)
            return " ".join(mask_text(text)[0].split())

        partial = {
            "status": "incomplete",
            "reason": "budget",
            "accepted_jobs": [{"role": clean(r["role"]), "selector": clean(r["selector"])} for r in rows[:500]],
            "omitted_jobs": max(0, len(rows) - 500),
            "findings": [{**f, "title": clean(f["title"]), "file": clean(f["file"])} for f in findings],
            "omitted_findings": count - len(findings),
            "remaining_jobs": [
                {"selector": clean(key), "role": role, "jobs": number}
                for key, (role, number) in sorted(self.budget.required.items())
            ],
        }
        # This optional state field is also the report's structured contract.
        candidate = {**self.state, "partial_report": partial}
        Draft202012Validator(json.loads(SCHEMA.read_text())).validate(candidate)

        def md(value):
            # Render all source/model strings as inert single-line text.
            return re.sub(r"([\\`*{}_\[\]()#+.!|>-])", r"\\\1", html.escape(str(value)))

        lines = [
            f"# Incomplete assessment: {'time' if time_limit else 'budget'} limit",
            "",
            "This is an incomplete snapshot, not a completed threat model or security verdict.",
            "Required analysis or report work remains. Any normal output files are not an accepted result of this attempt.",
            "",
            (
                f"{self.budget.subscription_label}: {self.budget.calls} model calls; monetary cost is unavailable."
                if self.budget.subscription
                else f"{'Usage at API prices' if self.budget.api_prices else 'Accounted cost'}: "
                f"USD {self.budget.spent_usd:.2f}; limit: USD {self.budget.max_usd:.2f}."
            ),
            "",
            "## Accepted steps",
            "",
            *[f"- {md(r['role'])}: {md(r['selector'])}" for r in partial["accepted_jobs"]],
            "",
            "## Preliminary finding candidates",
            "",
            "These candidates passed their source-analysis contracts; independent verification, merging and final ratings may be missing.",
            "Scanner-only findings and later review changes are not consolidated in this snapshot.",
            "",
            *[
                f"- {md(f['title'])} ({md(f['repository_id'])}, {md(f['file'])}:{f['line']})"
                for f in partial["findings"]
            ],
            "",
            f"Additional accepted steps omitted: {partial['omitted_jobs']}; additional candidates omitted: {partial['omitted_findings']}.",
            "",
            "## Remaining work",
            "",
            *[f"- {md(r['selector'])}: {r['jobs']} required job(s)" for r in partial["remaining_jobs"]],
            "- Any stages not reached still require execution; the outstanding job list is a plan, not complete coverage.",
            "- Final model validation, report quality checks and publication have not completed.",
            "",
            "## Continue",
            "",
            (
                "Increase --max-calls or --max-duration as needed and rerun without --resume or --rebuild to reuse compatible accepted jobs."
                if self.budget.subscription
                else "Increase --hard-budget or --max-duration as needed and rerun without --resume or --rebuild to reuse compatible accepted jobs."
            ),
            "The accounting includes reused jobs. --resume keeps the original limits and cannot replenish an exhausted budget.",
            "",
        ]
        # Use the sanitized projection throughout, including the Markdown list.
        clean_report = "\n".join(lines)
        for secret in sorted(secrets_found, key=len, reverse=True):
            if len(secret) >= 4:
                clean_report = clean_report.replace(secret, "[REDACTED]")
        text = mask_text(clean_report)[0]
        if scan_text(text):
            raise ExchangeError("Incomplete report did not pass secret redaction")
        self.scope.verify_unchanged()
        path = self.directory / PARTIAL_REPORT
        atomic_write_text(path, text)
        path.chmod(0o600)
        with self._checkpoint_lock:
            self.state["partial_report"] = partial
            self.checkpoint()
        return path


def unfinished_run(output: Path, budget: AssessmentBudget) -> dict | None:
    """What a start without --resume or --rebuild can offer for an unfinished run in `output`.

    None when the directory holds no readable unfinished run or another live
    run owns it. `resume_blocked` names why continuing cannot succeed from
    what the state records, or is None; changed source or settings are still
    checked when the resume opens, and a changed plugin alone does not block it.
    """
    path = output / STATE_NAME
    if not path.is_file() or path.is_symlink():
        return None
    try:
        state = _read_state(path)
    except ExchangeError:
        return None
    if state["status"] == "complete" or acquire_lock._classify_lock(output / ".appsec-lock")[0] == "fresh":
        return None
    accounting = state["accounting"]
    limits = {
        "max_usd": budget.max_usd,
        "call_usd": budget.call_usd,
        "max_calls": budget.max_calls,
        "timeout_s": budget.timeout_s,
    }
    try:
        max_usd = AssessmentState._authorized_budget(state)
    except ExchangeError:
        max_usd = None
    if accounting["unavailable"]:
        blocked = "an unfinished cost reservation cannot be reconciled"
    elif state["identity"]["limits"] != limits:
        blocked = "the budget or time limits differ from its original limits"
    elif _time_used(state) >= budget.timeout_s:
        blocked = "its original time limit is used up"
    elif accounting["calls"] >= budget.max_calls or (
        not budget.subscription and (max_usd is None or accounting["spent_usd"] >= max_usd)
    ):
        blocked = "its original budget is exhausted"
    else:
        blocked = None
    work = output / WORK_NAME
    history = work / HISTORY_NAME
    return {
        "status": state["status"],
        "started_at": state["started_at"],
        "resume_blocked": blocked,
        "spent_usd": accounting["spent_usd"],
        "calls": accounting["calls"],
        "worked_seconds": state.get("worked_seconds", 0),
        "stop": state.get("stop", {}),
        "accepted": _accepted_steps(work),
        "history": history.is_file() and not history.is_symlink(),
    }
