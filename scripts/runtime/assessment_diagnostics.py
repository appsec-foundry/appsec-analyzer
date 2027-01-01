"""Private, bounded diagnostics shared by every full-assessment model host.

Only controller metadata and sanitized rejection reasons enter this log. Prompts,
model answers, source excerpts, provider bodies and stderr are never recorded.
Warnings of finished scanners and steps go, masked, to ``step-warnings.log`` beside it.
Each job's calls are kept in memory only for the private debug file of failed
jobs (``failure_debug``), which lives beside this log.
"""

from __future__ import annotations

import faulthandler
import hashlib
import io
import json
import os
import re
import signal
import stat
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

from validators.secret_scan import mask_text

from runtime.analyst_host import HostCancelled, HostTimeout, TransportError

MAX_REASON = 4000
MAX_LOG_BYTES = 8 * 1024 * 1024
# A run that records no event for this long may be stuck in one step. A timer
# signal then interrupts the process, on Linux its main thread, and faulthandler
# writes the interrupted thread's own stack to STALL_STACKS beside the event log
# from inside the signal, so it lands even while a step blocks the interpreter
# (a runaway regular expression, a hung read). The stack of every thread follows
# once the main thread runs Python again. faulthandler is never asked for another
# thread's stack while that thread runs: it reads the frames without the
# interpreter lock, and a busy main thread made that crash the whole run with a
# segmentation fault (exit 139). Stacks name only code locations, never prompts,
# answers or source text.
STALL_SECONDS = 15 * 60
STALL_STACKS = "stall-stacks.txt"
# What finished scanners and steps wrote to standard error, such as skipped or dropped entries.
STEP_WARNINGS = "step-warnings.log"
STALL_SIGNAL = getattr(signal, "SIGALRM", None)
FAILURE_CODES = frozenset(
    {
        "transport",
        "connection_timeout",
        "connection_failed",
        "stream_disconnected",
        "tls_error",
        "model_unavailable",
        "timeout",
        "authentication_failed",
        "billing_error",
        "quota_exhausted",
        "rate_limit",
        "server_error",
        "api_error",
        "invalid_request",
        "invalid_response",
        "invalid_response_stream",
        "invalid_response_envelope",
        "invalid_response_payload",
        "unexpected_host_item",
        "incomplete_response",
        "no_result",
        "no_structured_output",
        "model_refusal",
        "response_too_large",
        "request_too_large",
        "output_token_limit",
        "budget_exhausted",
        "host_unavailable",
        "host_arguments",
        "host_configuration",
        "host_exit",
        "host_failure",
        "error",
        "error_max_budget_usd",
        "error_max_turns",
        "error_max_structured_output_retries",
        "error_during_execution",
        "dns_unavailable",
        "tls_failed",
        "model_not_available",
        "destination_denied",
        "invalid_timeout",
        "invalid_metadata",
        "access_denied",
        "model_metadata_unavailable",
        "metadata_request_failed",
        # A reason outside this list; it names no cause it cannot vouch for.
        "unclassified",
    }
)


class DiagnosticCapture(io.TextIOBase):
    """Drain text output while retaining only a bounded tail; ``also`` receives the same text."""

    def __init__(self, also: DiagnosticCapture | None = None):
        self.text = ""
        self.also = also

    def write(self, text):
        self.text = (self.text + text[-16384:])[-16384:]
        if self.also is not None:
            self.also.write(text)
        return len(text)


class ScannerFailure(ValueError):
    """A fixed scanner identity and classification.

    ``output`` holds the end of the scanner's raw output for the private debug file only (REQ-050).
    """

    def __init__(
        self,
        scanner: str,
        reason: str,
        exit_code: int | None = None,
        repository_id: str | None = None,
        output: str = "",
    ):
        self.scanner, self.reason, self.exit_code, self.output = scanner, reason, exit_code, output
        self.repository_id = repository_id
        super().__init__(
            (f"{repository_id}: " if repository_id else "")
            + f"{scanner} scanner failed: {reason}"
            + (f" (exit {exit_code})" if exit_code is not None else "")
        )


def safe_reason(reason: str) -> str:
    """Keep structural validation detail, without quoted values or terminal control codes."""
    raw = str(reason)
    if len(raw) > 16384:
        return "Validation detail omitted: diagnostic input limit exceeded [reason truncated]"
    text, _ = mask_text(raw)
    # An apostrophe after a letter or digit, as in "component's", opens no quoted value.
    text = re.sub(r"(?<![A-Za-z0-9])'[^']*'|\"[^\"]*\"|`[^`]*`", "[value]", text)
    text = re.sub(r"https?://\S+|(?<!\w)/(?:[^\s:]+/)+[^\s:]*", "[location]", text)
    text = " ".join("".join(c if c.isprintable() else " " for c in text).split())
    if len(text) > MAX_REASON:
        text = text[: MAX_REASON // 2] + " … [reason truncated] … " + text[-MAX_REASON // 2 :]
    return text


def identifier(value: str) -> str:
    value = str(value)
    if (
        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,179}", value)
        and "://" not in value
        and mask_text(value)[0] == value
    ):
        return value
    return "id-" + hashlib.sha256(value.encode(errors="backslashreplace")).hexdigest()[:24]


def failure_fields(error: BaseException) -> dict:
    from appsec_analyzer.terminal import code_location

    if isinstance(error, ScannerFailure):
        fields = {"scanner": error.scanner, "reason": error.reason, "exit_code": error.exit_code}
        if error.repository_id:
            fields["repository_id"] = identifier(error.repository_id)
        return fields
    if isinstance(error, TransportError):
        result = {"reason": error.reason if error.reason in FAILURE_CODES else "unclassified"}
        category = getattr(error, "refusal_category", None)
        if result["reason"] == "model_refusal" and type(category) is str:
            from runtime.analyst_host import refusal_category

            result["refusal_category"] = refusal_category(category)
        for key in ("exit_code", "http_status"):
            value = getattr(error, key, None)
            if type(value) is int and -255 <= value <= 599:
                result[key] = value
        issue = getattr(error, "response_issue", None)
        if error.reason == "invalid_response_payload" and type(issue) is dict:
            kind, path, rule = issue.get("kind"), issue.get("path"), issue.get("rule")
            if (
                type(kind) is str
                and kind
                in {"schema", "ambiguous_union", "duplicate_member", "duplicate_declared_member", "nesting_limit"}
                and (
                    type(path) is str
                    and len(path) <= 512
                    and re.fullmatch(r"/[A-Za-z0-9_*/~.-]*", path)
                    and mask_text(path)[0] == path
                )
            ):
                result["response_issue"] = {"kind": kind, "path": path}
                if type(rule) is str and rule in {
                    "type",
                    "enum",
                    "pattern",
                    "required",
                    "additionalProperties",
                    "anyOf",
                    "minItems",
                    "maxItems",
                    "minLength",
                    "maxLength",
                    "minimum",
                    "maximum",
                    "multipleOf",
                }:
                    result["response_issue"]["rule"] = rule
        return result
    if isinstance(error, HostTimeout):
        return {"reason": "timeout"}
    if isinstance(error, (HostCancelled, KeyboardInterrupt)):
        return {"reason": "cancelled"}
    # Review and schema failures are controller-authored; arbitrary exceptions
    # (including provider-library failures) must not bring their text into logs.
    from runtime.assessment_host import MAX_JOB_EXCHANGES, ExchangeError, ModelAnswerFailure

    if isinstance(error, ExchangeError):
        fields = {"reason": "validation", "detail": safe_reason(str(error))}
        if isinstance(error, ModelAnswerFailure):
            for field, value in (
                ("exchanges", error.calls_used),
                ("source_read_rounds", error.read_rounds),
                ("rejected_results", error.attempts),
            ):
                if type(value) is int and 0 <= value <= MAX_JOB_EXCHANGES:
                    fields[field] = value
            trail = attempt_trail(error)
            if trail:
                fields["attempt_trail"] = trail
        return fields
    result = {"reason": "internal_error"}
    # The type and Analyzer's own code location name the place without the exception's text.
    result["exception"] = identifier(type(error).__name__)
    if where := code_location(error):
        result["location"] = where
    if isinstance(error, OSError) and type(error.errno) is int:
        result["errno"] = error.errno
    return result


def attempt_trail(error) -> list[dict]:
    """Each rejected result of a failed exchange: the rejecting check, its counts and the corrections tried."""
    rows = []
    for entry in list(getattr(error, "trail", ()))[:12]:
        if not isinstance(entry, dict):
            continue
        row = {key: safe_reason(str(entry.get(key) or ""))[:300] for key in ("check", "summary")}
        for key in ("violations", "citation_anchors"):
            if type(entry.get(key)) is int and 0 <= entry[key] <= 10_000:
                row[key] = entry[key]
        row["corrections"] = [safe_reason(str(path))[:80] for path in list(entry.get("corrections") or [])[:4]]
        rows.append(row)
    return rows


# Plain cause or recovery advice per failure code, written here and never taken from provider prose.
FAILURE_HINTS = {
    "request_too_large": "the request must be reduced before retrying",
    "invalid_request": "the host rejected the request or output schema; correct it before retrying",
    "connection_timeout": "the selected CLI provider timed out; check connectivity and provider availability",
    "connection_failed": "the selected CLI provider could not maintain its connection; check connectivity",
    "stream_disconnected": "the selected CLI provider ended before completion; no answer was accepted",
    "tls_error": "the selected CLI provider could not verify its secure connection; check certificates",
    "model_unavailable": "check that the selected model is supported for this account and host",
    "model_not_available": "the endpoint did not find the selected model; check the model name and the endpoint",
    "authentication_failed": (
        "the API rejected the credential; renew an external token such as ANTHROPIC_AUTH_TOKEN "
        "or sign in again (Claude, Codex CLI, or Copilot CLI)"
    ),
    "billing_error": (
        "the account or its gateway budget has no usage left; check provider billing "
        "or ask the gateway administrator to raise or reset the budget"
    ),
    "quota_exhausted": "wait for the subscription allowance to reset",
    "host_arguments": "check that the installed host CLI supports Analyzer's required options",
    "host_configuration": "check the operator-owned host configuration",
    "no_result": (
        "the host ended without a structured result and named no known cause; check the host installation and login"
    ),
    "rate_limit": "wait for provider capacity",
    "invalid_response": "the host returned an invalid structured answer; check the private diagnostic feed",
    "invalid_response_stream": "the selected CLI returned malformed structured output; check its supported version",
    "invalid_response_envelope": "the model's final answer did not have the required form",
    "invalid_response_payload": "the model's final answer was invalid or ambiguous",
    "unexpected_host_item": "Codex emitted a tool or unsupported item; check CLI isolation before retrying",
    "incomplete_response": "Codex did not return one completed turn with a final answer",
    "error_max_budget_usd": "a model call reached its spending limit before it returned a valid answer",
    "error_max_structured_output_retries": "the model's answers kept failing the output schema",
    "error_max_turns": "a model call reached its turn limit before it returned a valid answer",
    "error_during_execution": "the host stopped during the call; check the host installation",
    "output_token_limit": "the model's answer exceeded its output token limit",
    "model_refusal": (
        "the model declined the request under its usage policy; "
        "choose another model for this step or narrow the analyzed scope"
    ),
    "error": "the host ended the call with an unnamed error; check the host login and the private diagnostic feed",
    "unclassified": "the failure has no known cause; check the private diagnostic feed",
    "timeout": "a model call exceeded its time limit",
    "validation": "a result failed validation",
}


def status_suffix(fields: dict) -> str:
    """The HTTP status and a non-zero host exit code of a classified failure, as `` (HTTP 422, exit 1)``."""
    parts = []
    if type(fields.get("http_status")) is int:
        parts.append(f"HTTP {fields['http_status']}")
    if type(fields.get("exit_code")) is int and fields["exit_code"] != 0:
        parts.append(f"exit {fields['exit_code']}")
    return f" ({', '.join(parts)})" if parts else ""


# Analyzer's own fixed messages for a host failure without a code; host or provider text never matches.
TRANSPORT_DETAILS = {
    "host executable not found": "the host program was not found; check its installation and PATH",
    "host could not be started": "the host program could not be started; check its installation",
    "explore copy is missing": "the private source copy for exploring calls is missing; run again without --resume",
    "Model call cost is unavailable": "the host reported no valid cost for a finished call; check the host version",
    "Host returned invalid cost accounting": "the host reported invalid cost accounting; check the host version",
    "Subscription host returned unexpected monetary accounting": (
        "a subscription host reported a monetary cost; check the selected profile"
    ),
}


def job_failure_summary(error: BaseException, selector: str = "") -> str:
    """The console's reason for a failed job: a fixed code with recovery advice, never host or provider text."""
    from runtime.assessment_host import InvalidHostReply

    if isinstance(error, TransportError):
        return transport_summary(error)
    text = str(error)
    if selector and text.startswith(f"{selector}: "):
        text = text[len(selector) + 2 :]
    if isinstance(error, HostTimeout):
        return f"timeout; {safe_reason(text)}; then continue compatible work with --resume"
    if isinstance(error, InvalidHostReply):
        return f"invalid_response; {safe_reason(text)}"
    return safe_reason(text)


def transport_summary(error: TransportError) -> str:
    """Operator recovery advice from fixed codes, never from provider prose."""
    fields = failure_fields(error)
    reason = fields["reason"]
    label = reason + status_suffix(fields)
    if reason in ("request_too_large", "invalid_request"):
        return f"{label}; {FAILURE_HINTS[reason]}; --resume alone does not fix it"
    if reason == "model_refusal":
        from runtime.analyst_host import refusal_hint

        return f"{label}; {refusal_hint(fields.get('refusal_category'))}; --resume repeats the same request"
    if reason == "no_result":
        from runtime.analyst_host import no_result_hint

        return f"{label}; {no_result_hint(fields.get('exit_code'))}; then continue compatible work with --resume"
    issue = fields.get("response_issue")
    detail = f"; {issue['kind']} ({issue.get('rule', 'decode')}) at {issue['path']}" if issue else ""
    hint = FAILURE_HINTS.get(reason, "check the selected host")
    if reason == "transport":
        message = str(error)
        hint = next((text for key, text in TRANSPORT_DETAILS.items() if message.startswith(key)), hint)
    return label + "; " + hint + detail + "; then continue compatible work with --resume"


# The diagnostic log of the assessment this process runs, for steps that do not carry it.
_step_log: DiagnosticLog | None = None


def keep_step_warnings(step: str, text: str) -> None:
    """Keep what a finished step wrote to standard error in the running assessment's private diagnostics."""
    if _step_log is not None and text.strip():
        _step_log.step_warnings(step, text)


class DiagnosticLog:
    def __init__(self, directory: Path, run_id: str):
        directory.mkdir(mode=0o700, exist_ok=True)
        metadata = directory.lstat()
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
            raise OSError("diagnostic directory must be private and owned")
        self.directory = Path(tempfile.mkdtemp(prefix="attempt-", dir=directory))
        self.path = self.directory / "events.jsonl"
        fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        self.run_id = identifier(run_id)
        self.lock = threading.RLock()
        self.calls = 0
        self.disabled = False
        stacks = self.directory / STALL_STACKS
        self._stacks = os.fdopen(os.open(stacks, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "w")
        self._watching = self._start_watch()
        self.emit("attempt_start")

    def _start_watch(self) -> bool:
        """Install the stall watch, which needs a timer signal and the main thread; without them there is none."""
        if (
            STALL_SIGNAL is None
            or not hasattr(signal, "setitimer")
            or threading.current_thread() is not threading.main_thread()
        ):
            return False
        # Registered again, faulthandler keeps its old state and would not see the signal after signal.signal below.
        faulthandler.unregister(STALL_SIGNAL)
        self._previous_handler = signal.signal(STALL_SIGNAL, self._all_stacks)
        # chain: after the main thread's own stack, the signal reaches _all_stacks.
        faulthandler.register(STALL_SIGNAL, file=self._stacks, all_threads=False, chain=True)
        return True

    def _stop_watch(self) -> None:
        if not self._watching:
            return
        self._watching = False
        signal.setitimer(signal.ITIMER_REAL, 0)
        faulthandler.unregister(STALL_SIGNAL)
        if threading.current_thread() is threading.main_thread():
            previous = self._previous_handler
            signal.signal(STALL_SIGNAL, signal.SIG_DFL if previous is None else previous)

    def _all_stacks(self, signum, frame) -> None:
        """Every thread's stack, read in the main thread once it runs Python again, holding the interpreter lock."""
        if self._stacks.closed:
            return
        names = {thread.ident: thread.name for thread in threading.enumerate()}
        lines = ["", "Every thread, once the main thread ran Python again:"]
        for ident, stack in sys._current_frames().items():
            lines.append(f"Thread {names.get(ident, '?')} ({ident:#x}) (most recent call first):")
            lines.extend(
                f'  File "{place.filename}", line {place.lineno} in {place.name}'
                for place in reversed(traceback.extract_stack(stack))
            )
        try:
            self._stacks.write("\n".join(lines) + "\n")
            self._stacks.flush()
        except (OSError, ValueError):
            pass

    def emit(self, event: str, **fields) -> None:
        with self.lock:
            # Each event restarts the wait; a stalled step gets one dump, so the file stays small.
            if self._watching and not self._stacks.closed:
                signal.setitimer(signal.ITIMER_REAL, STALL_SECONDS)
            if self.disabled:
                return
            row = {
                "event": event,
                "run_id": self.run_id,
                "attempt_id": self.directory.name,
                "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                **fields,
            }
            data = (json.dumps(row, ensure_ascii=True, allow_nan=False) + "\n").encode()
            try:
                fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "ab") as stream:
                    info = os.fstat(stream.fileno())
                    if (
                        not stat.S_ISREG(info.st_mode)
                        or info.st_nlink != 1
                        or info.st_uid != os.getuid()
                        or info.st_mode & 0o077
                        or info.st_size + len(data) > MAX_LOG_BYTES
                    ):
                        raise OSError("diagnostic file unavailable or full")
                    stream.write(data)
            except OSError:
                self.disabled = True
                print(
                    "⚠ assessment diagnostics disabled: private log unavailable or size limit reached", file=sys.stderr
                )

    def hold_step_warnings(self) -> None:
        """Receive the warnings of this process's steps until the log is closed."""
        global _step_log
        _step_log = self

    def step_warnings(self, step: str, text: str) -> None:
        """Append a finished step's warnings, masked, to a file of their own: they can name source files,
        which the event log must not. The event log names only the step."""
        from runtime.failure_debug import message

        body = message(mask_text(text)[0]).strip()
        data = f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}  {step}\n{body}\n\n".encode(
            errors="backslashreplace"
        )
        with self.lock:
            path = self.directory / STEP_WARNINGS
            try:
                flags = os.O_CREAT | os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
                with os.fdopen(os.open(path, flags, 0o600), "ab") as stream:
                    info = os.fstat(stream.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_size + len(data) > MAX_LOG_BYTES:
                        return
                    stream.write(data)
            except OSError:
                return
            self.emit("step_warnings", step=identifier(step.replace(" ", "-")), file=STEP_WARNINGS)

    def close(self) -> None:
        """Stop the stall watch; name a recorded stack in the event log, or drop the empty file."""
        global _step_log
        if _step_log is self:
            _step_log = None
        with self.lock:
            if self._stacks.closed:
                return
            self._stop_watch()
            self._stacks.close()
            stacks = self.directory / STALL_STACKS
            if stacks.stat().st_size:
                self.emit("stall_stacks_recorded", file=STALL_STACKS, after_seconds=STALL_SECONDS)
            else:
                stacks.unlink()

    def job(self, role: str, selector: str):
        return JobTrace(self, role, selector)


class JobTrace:
    def __init__(self, log: DiagnosticLog, role: str, selector: str):
        self.log = log
        from runtime.assessment_jobs import digest
        from runtime.failure_debug import CallLog

        self.fields = {
            "role": identifier(role),
            "selector": identifier(selector),
            "job_id": "job-" + digest({"role": role, "selector": selector})[:24],
        }
        # Requests and answers of this job for the debug file; dropped with the trace once the job ends.
        self.calls = CallLog()

    def emit(self, event: str, **fields):
        self.log.emit(event, **self.fields, **fields)

    def wrap(self, transport):
        with self.log.lock:
            self.log.calls += 1
            call_id = f"call-{self.log.calls:06d}"
        return RecordedTransport(transport, self, call_id)


class RecordedTransport:
    def __init__(self, inner, trace: JobTrace, call_id: str):
        self.inner, self.trace, self.call_id = inner, trace, call_id
        host = getattr(inner, "inner", inner)
        self.host_fields = {"host": identifier(type(host).__name__)}
        model = getattr(host, "model", None) or getattr(getattr(host, "profile", None), "model", None)
        if isinstance(model, str):
            self.host_fields["model"] = identifier(model)
        events_path = getattr(host, "events_path", None)
        if isinstance(events_path, Path):
            self.host_fields["host_event_attempt"] = identifier(events_path.parent.name)
            self.host_fields["host_event_file"] = identifier(events_path.name)
        bind = getattr(inner, "bind_diagnostic", None)
        if callable(bind):
            bind(f"{trace.fields['job_id']} {trace.fields['selector']} {call_id}")

    def invoke(self, system, prompt, schema, timeout_s, should_stop):
        self.trace.emit("call_start", call_id=self.call_id, **self.host_fields)
        self.entry = self.trace.calls.start(self.call_id, self.host_fields, system, prompt, schema)
        started = time.monotonic()
        try:
            reply = self.inner.invoke(system, prompt, schema, timeout_s, should_stop)
        except BaseException as error:
            self.trace.calls.failed(self.entry, error, time.monotonic() - started)
            self.trace.emit(
                "call_failed",
                call_id=self.call_id,
                seconds=round(time.monotonic() - started, 3),
                **failure_fields(error),
            )
            raise
        self.trace.calls.answered(self.entry, reply, time.monotonic() - started)
        self.trace.emit("call_returned", call_id=self.call_id, seconds=round(time.monotonic() - started, 3))
        return reply

    def on_correction(self, reason: str):
        from runtime.failure_debug import message

        entry = getattr(self, "entry", None)
        if entry is not None:
            entry["rejection"] = message(reason)
        self.trace.emit("answer_rejected", call_id=self.call_id, detail=safe_reason(reason))
        notice = getattr(self.inner, "on_correction", None)
        if callable(notice):
            notice(reason)
