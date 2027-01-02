"""Full assessments retain correlated diagnostics without retaining model inputs."""

import json
import re
import signal
import stat
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from runtime import assessment_diagnostics as diagnostics
from runtime.analyst_host import HostReply, TransportError
from runtime.assessment_host import ExchangeError

from tests.test_assessment_jobs import setup


def records(log):
    return [json.loads(line) for line in log.path.read_text().splitlines()]


def test_rejected_output_schema_needs_correction_before_retry():
    message = diagnostics.transport_summary(TransportError("PRIVATE_PROVIDER_TEXT", reason="invalid_request"))
    assert "output schema" in message and "correct it before retrying" in message
    assert "--resume alone does not fix it" in message
    assert "PRIVATE" not in message


@pytest.mark.parametrize("reason", ["error_max_budget_usd", "error_max_structured_output_retries", "error_max_turns"])
def test_a_host_limit_is_reported_by_its_own_name_not_as_a_transport_failure(reason):
    error = TransportError("PRIVATE_PROVIDER_TEXT", reason=reason, usd=2.08, exit_code=1)
    assert diagnostics.failure_fields(error) == {"reason": reason, "exit_code": 1}
    message = diagnostics.transport_summary(error)
    assert message.startswith(reason + " (exit 1); ") and "check the selected host" not in message
    assert message.endswith("--resume") and "PRIVATE" not in message


@pytest.mark.parametrize(("exit_code", "named"), [(-9, "SIGKILL"), (137, "SIGKILL"), (-15, "SIGTERM"), (1, None)])
def test_a_missing_result_summary_names_a_signal_only_when_the_exit_code_shows_one(exit_code, named):
    error = TransportError("PRIVATE_PROVIDER_TEXT", reason="no_result", exit_code=exit_code)
    message = diagnostics.transport_summary(error)
    assert message.startswith("no_result") and message.endswith("then continue compatible work with --resume")
    assert "PRIVATE" not in message
    if named:
        assert named in message and "login" not in message
    else:
        assert diagnostics.FAILURE_HINTS["no_result"] in message


@pytest.mark.parametrize(
    ("fields", "label"),
    [
        ({"http_status": 422, "exit_code": 1}, "billing_error (HTTP 422, exit 1); "),
        ({"http_status": 422}, "billing_error (HTTP 422); "),
        ({"exit_code": 0}, "billing_error; "),
        ({}, "billing_error; "),
    ],
)
def test_the_summary_names_the_http_status_and_a_non_zero_exit_code(fields, label):
    error = TransportError("PRIVATE_PROVIDER_TEXT Budget has been exceeded", reason="billing_error", **fields)
    message = diagnostics.transport_summary(error)
    assert message.startswith(label) and "gateway" in message
    assert "PRIVATE" not in message and "exceeded" not in message


def test_an_invalid_http_status_is_not_shown():
    error = TransportError("PRIVATE_PROVIDER_TEXT", reason="error", http_status=999)
    assert diagnostics.transport_summary(error).startswith("error; ")


@pytest.mark.parametrize(
    ("message", "hint"),
    [
        ("host executable not found", "the host program was not found"),
        ("Model call cost is unavailable; the run can continue", "no valid cost for a finished call"),
        ("Host returned invalid cost accounting", "invalid cost accounting"),
        ("PRIVATE host text: host executable not found", "check the selected host"),
    ],
)
def test_a_transport_failure_names_analyzers_own_cause_but_never_host_text(message, hint):
    summary = diagnostics.transport_summary(TransportError(message))
    assert summary.startswith("transport; ") and hint in summary and "PRIVATE" not in summary


def test_a_timeout_names_its_code_once_and_the_selector_not_twice():
    from runtime.analyst_host import HostTimeout

    error = HostTimeout("stride:component-a: host call exceeded its time limit")
    summary = diagnostics.job_failure_summary(error, "stride:component-a")
    assert summary == "timeout; host call exceeded its time limit; then continue compatible work with --resume"


def test_an_invalid_reply_names_its_code():
    from runtime.assessment_host import InvalidHostReply

    summary = diagnostics.job_failure_summary(InvalidHostReply("host reply is not one JSON object"), "s")
    assert summary == "invalid_response; host reply is not one JSON object"


def test_a_failure_code_nobody_declared_is_reported_as_unclassified():
    error = TransportError("PRIVATE_PROVIDER_TEXT", reason="some_new_host_code")
    assert diagnostics.failure_fields(error) == {"reason": "unclassified"}
    message = diagnostics.transport_summary(error)
    assert message.startswith("unclassified; ") and "transport" not in message


@pytest.mark.parametrize(
    "issue",
    [
        None,
        "PRIVATE",
        {"kind": []},
        {"kind": "schema", "path": "/payload/PRIVATE\n\x1b[31m", "rule": "pattern"},
        {"kind": "schema", "path": "/" + "a" * 600, "rule": "pattern"},
    ],
)
def test_payload_diagnostics_reject_malformed_metadata(issue):
    error = TransportError("PRIVATE_PROVIDER_TEXT", reason="invalid_response_payload", response_issue=issue)
    assert diagnostics.failure_fields(error) == {"reason": "invalid_response_payload"}
    assert "PRIVATE" not in diagnostics.transport_summary(error)


def test_parallel_calls_keep_job_identity_and_never_log_inputs_or_answers(tmp_path):
    log = diagnostics.DiagnosticLog(tmp_path / "diagnostics", "assessment-test")

    class Host:
        def invoke(self, *args):
            return HostReply({"private_answer": "MODEL_CONTENT"}, 0.01)

    def call(number):
        log.job("stride_analyzer", f"component-{number}").wrap(Host()).invoke(
            "PRIVATE_SYSTEM", "PRIVATE_SOURCE", {"private_schema": True}, 5, lambda: False
        )

    with ThreadPoolExecutor(max_workers=4) as workers:
        list(workers.map(call, range(12)))
    rows = records(log)
    starts = [row for row in rows if row["event"] == "call_start"]
    assert len({row["call_id"] for row in starts}) == 12
    assert len({row["job_id"] for row in starts}) == 12
    for start in starts:
        end = next(row for row in rows if row["event"] == "call_returned" and row["call_id"] == start["call_id"])
        assert end["job_id"] == start["job_id"] and end["selector"] == start["selector"]
        assert end["run_id"] == "assessment-test" and end["attempt_id"] == log.directory.name
    text = log.path.read_text()
    assert not any(value in text for value in ("PRIVATE_", "MODEL_CONTENT", "private_schema", "private_answer"))
    assert log.directory.stat().st_mode & 0o777 == 0o700
    assert log.path.stat().st_mode & 0o777 == 0o600


def test_required_failure_retains_selector_role_and_long_rejection(tmp_path):
    reason = "Evidence validation: " + "missing anchor; " * 15 + "threats/4/evidence/line: not executable"

    def reject(*args):
        raise ExchangeError(reason)

    reply = {"action": "complete", "reads": [], "artifact": {"result": "not accepted"}}
    jobs, _, kwargs, _ = setup(tmp_path, replies=[reply] * 3, validate=reject)
    jobs.diagnostics = log = diagnostics.DiagnosticLog(tmp_path / "diagnostics", "assessment-test")
    kwargs["selector"] = "component-gateway"
    with pytest.raises(ExchangeError, match="architecture_analyst component-gateway") as caught:
        jobs.execute(**kwargs)
    assert caught.value.attempts == 3
    assert str(caught.value.rejection) == reason
    assert caught.value.assessment_job["selector"] == "component-gateway"
    assert caught.value.diagnostic_path == log.path
    rows = records(log)
    rejections = [row for row in rows if row["event"] == "answer_rejected"]
    assert len(rejections) == 2 and all(reason == row["detail"] for row in rejections)
    assert rows[-1]["event"] == "job_failed" and reason in rows[-1]["detail"]
    assert rows[-1]["exchanges"] == 3 and rows[-1]["source_read_rounds"] == 0
    assert rows[-1]["rejected_results"] == 3
    assert not list(jobs.directory.glob("*.receipt.json"))


def test_accepted_and_reused_jobs_share_receipt_identity(tmp_path):
    jobs, host, kwargs, _ = setup(tmp_path)
    jobs.diagnostics = log = diagnostics.DiagnosticLog(tmp_path / "diagnostics", "assessment-test")
    jobs.execute(**kwargs)
    jobs.execute(**kwargs)
    receipt = json.loads(next(jobs.directory.glob("*.receipt.json")).read_text())
    rows = records(log)
    assert host.calls == 1
    assert rows[-1]["event"] == "job_reused"
    assert all(row["job_id"] == receipt["job_id"] for row in rows if "job_id" in row)
    assert any(row["event"] == "job_accepted" for row in rows)


def test_optional_model_failure_is_recorded_as_replacement(tmp_path):
    reply = {"action": "complete", "reads": [], "artifact": {"result": "not accepted"}}

    def reject(*args):
        raise ExchangeError("Evidence is missing")

    jobs, _, kwargs, _ = setup(tmp_path, replies=[reply] * 3, validate=reject)
    jobs.diagnostics = log = diagnostics.DiagnosticLog(tmp_path / "diagnostics", "assessment-test")
    assert jobs.execute(**kwargs, on_failure=lambda reason: {"result": "fallback"}) == {"result": "fallback"}
    assert records(log)[-1]["event"] == "job_replaced"
    assert jobs.gaps[0]["failure_code"] == records(log)[-1]["reason"] == "validation"
    assert not list(jobs.directory.glob("*.receipt.json"))


@pytest.mark.parametrize(
    "reason",
    [
        "host_arguments",
        "invalid_response_stream",
        "invalid_response_envelope",
        "invalid_response_payload",
        "unexpected_host_item",
        "incomplete_response",
    ],
)
def test_host_failure_logs_fixed_classification_and_exit_code_without_raw_text(tmp_path, reason):
    log = diagnostics.DiagnosticLog(tmp_path / "diagnostics", "assessment-test")

    class Host:
        def invoke(self, *args):
            raise TransportError("RAW_PROVIDER_SECRET", reason=reason, exit_code=7)

    with pytest.raises(TransportError):
        log.job("recon_scanner", "discovery").wrap(Host()).invoke("s", "p", {}, 5, lambda: False)
    row = records(log)[-1]
    assert row["reason"] == reason and row["exit_code"] == 7
    assert "RAW_PROVIDER_SECRET" not in log.path.read_text()


def test_verbose_corrections_keep_job_call_identity_and_the_detailed_reason(tmp_path):
    from orchestrator.orchestration_controller import _AssessmentConsole, _ReportedTransport

    lines = []
    console = _AssessmentConsole(True, write=lines.append, live=False)
    console.step("Surveying component: Gateway (1/1)")
    trace = diagnostics.DiagnosticLog(tmp_path / "diagnostics", "assessment-test").job(
        "stride_analyzer", "component-gateway"
    )
    transport = trace.wrap(
        _ReportedTransport(object(), lambda text: console.call(text, "stride_analyzer", "reviewed-model"))
    )
    detail = "Missing evidence: " + "check source range; " * 12 + "threats/5/evidence/line is blank"
    transport.on_correction(detail)
    text = "\n".join(lines)
    assert "component-gateway" in text and "call-000001" in text and trace.fields["job_id"] in text
    assert "threats/5/evidence/line is blank" in text
    assert console.corrections["survey"] == 1


def test_required_transport_failure_keeps_recovery_advice_and_accounting(tmp_path):
    jobs, host, kwargs, _ = setup(tmp_path)
    jobs.diagnostics = log = diagnostics.DiagnosticLog(tmp_path / "diagnostics", "assessment-test")

    def fail(*args):
        raise TransportError("RAW_PROVIDER_SECRET", reason="authentication_failed", usd=0, exit_code=1, http_status=401)

    host.invoke = fail
    with pytest.raises(TransportError) as caught:
        jobs.execute(**kwargs)
    assert caught.value.reason == "authentication_failed" and caught.value.exit_code == 1
    assert caught.value.usd == 0
    assert caught.value.http_status == 401
    assert "sign in again" in str(caught.value) and "--resume" in str(caught.value)
    assert "architecture_analyst one" in str(caught.value)
    assert "RAW_PROVIDER_SECRET" not in str(caught.value) + log.path.read_text()
    assert records(log)[-1]["http_status"] == 401


@pytest.mark.parametrize("error", [OSError("PRIVATE_LOCATION"), RuntimeError("PRIVATE_INTERNAL_VALUE")])
def test_unexpected_failures_never_log_raw_exception_text(tmp_path, error):
    log = diagnostics.DiagnosticLog(tmp_path / "diagnostics", "assessment-test")

    class Host:
        def invoke(self, *args):
            raise error

    with pytest.raises(type(error)):
        log.job("stride_analyzer", "component-gateway").wrap(Host()).invoke("s", "p", {}, 5, lambda: False)
    assert records(log)[-1]["reason"] == "internal_error"
    assert "PRIVATE_" not in log.path.read_text()


def test_reasons_keep_structural_detail_and_remove_values_locations_and_control_codes():
    raw = "threats/4/evidence: expected 'PRIVATE_SOURCE' at /home/user/private/file.py; password='synthetic-secret-123'\n\x1b[2J FORGED"
    cleaned = diagnostics.safe_reason(raw)
    assert cleaned.startswith("threats/4/evidence: expected")
    assert all(value not in cleaned for value in ("PRIVATE_SOURCE", "/home/user", "synthetic-secret-123", "\n", "\x1b"))
    assert "[value]" in cleaned and "[location]" in cleaned
    assert diagnostics.identifier("component\nFORGED") != "component\nFORGED"
    assert diagnostics.identifier("/private/location").startswith("id-")


def test_an_apostrophe_inside_a_word_is_no_quote_and_quoted_values_stay_hidden():
    """A possessive such as "component's" kept a rejection unreadable: the text up to the next apostrophe vanished."""
    reason = diagnostics.safe_reason(
        "The investigation's findings[3].evidence lies outside the component's own files; "
        "expected 'PRIVATE_SOURCE' near the job's anchor"
    )
    assert "The investigation's findings[3].evidence lies outside the component's own files" in reason
    assert "PRIVATE_SOURCE" not in reason and "expected [value] near the job's anchor" in reason
    # A quoted value right after a possessive is hidden as well; before, the possessive opened the quote.
    assert "PRIVATE" not in diagnostics.safe_reason("the component's 'PRIVATE' value")


def test_oversized_rejection_marks_truncation_and_keeps_the_tail():
    reason = diagnostics.safe_reason("start " + "invalid anchor; " * 600 + "decisive final violation")
    assert "[reason truncated]" in reason and reason.endswith("decisive final violation")
    assert len(reason) < diagnostics.MAX_REASON + 100


def test_multiline_quoted_values_and_oversized_inputs_cannot_leak_fragments():
    assert "PRIVATE" not in diagnostics.safe_reason("evidence invalid: 'PRIVATE\nSOURCE' violates the rule")
    assert "PRIVATE" not in diagnostics.safe_reason("evidence invalid: 'PRIVATE\"VALUE' violates the rule")
    huge = diagnostics.safe_reason("PRIVATE_SOURCE" * 3000)
    assert "PRIVATE" not in huge and "[reason truncated]" in huge


def test_resume_attempts_preserve_earlier_records(tmp_path):
    first = diagnostics.DiagnosticLog(tmp_path / "diagnostics", "assessment-test")
    first.emit("attempt_failed", reason="timeout")
    before = first.path.read_bytes()
    resumed = diagnostics.DiagnosticLog(tmp_path / "diagnostics", "assessment-test")
    assert first.path != resumed.path and first.path.read_bytes() == before


@pytest.mark.parametrize(
    "kind,event,reason",
    [
        ("cancel", "attempt_interrupted", "cancelled"),
        ("pause", "attempt_interrupted", "paused"),
        ("timeout", "attempt_failed", "timeout"),
    ],
)
def test_session_distinguishes_operator_stops_from_model_failures(tmp_path, kind, event, reason):
    from orchestrator import orchestration_controller as controller
    from runtime.analyst_host import HostCancelled, HostTimeout
    from runtime.assessment_jobs import AssessmentBudget
    from runtime.assessment_state import AssessmentPaused
    from runtime.multi_repo_scope import admit

    from tests.test_multi_repo_controller import checkout

    roots = [tmp_path / "caller", tmp_path / "receiver"]
    for root in roots:
        checkout(root)
    scope = admit([str(root) for root in roots], str(tmp_path / "out"))
    error = {
        "cancel": HostCancelled("cancelled"),
        "pause": AssessmentPaused(1, 8, "Reconnaissance"),
        "timeout": HostTimeout("model call exceeded its time limit"),
    }[kind]
    with pytest.raises(type(error)):
        with controller._assessment_session(
            scope,
            ["--no-requirements"],
            budget=AssessmentBudget(2, 0.05, 60, 3600),
            host_factory=lambda *args: pytest.fail("This lifecycle check must not dispatch a model call"),
            model="haiku",
        ) as (_cfg, _state, jobs):
            log = jobs.diagnostics
            raise error
    assert records(log)[-1]["event"] == event and records(log)[-1]["reason"] == reason


def test_linked_diagnostic_directory_is_refused(tmp_path):
    external = tmp_path / "external"
    external.mkdir()
    linked = tmp_path / "diagnostics"
    linked.symlink_to(external, target_is_directory=True)
    with pytest.raises(OSError):
        diagnostics.DiagnosticLog(linked, "assessment-test")
    assert list(external.iterdir()) == []


def test_log_limit_warns_once_and_never_stops_model_work(tmp_path, monkeypatch, capsys):
    log = diagnostics.DiagnosticLog(tmp_path / "diagnostics", "assessment-test")
    before = log.path.read_bytes()
    monkeypatch.setattr(diagnostics, "MAX_LOG_BYTES", len(before))
    log.emit("call_start")
    log.emit("call_start")
    assert log.path.read_bytes() == before
    assert capsys.readouterr().err.count("diagnostics disabled") == 1


def test_replaced_log_link_cannot_write_to_another_file(tmp_path, capsys):
    log = diagnostics.DiagnosticLog(tmp_path / "diagnostics", "assessment-test")
    external = tmp_path / "external"
    external.write_text("unchanged")
    log.path.unlink()
    log.path.symlink_to(external)
    log.emit("call_start")
    assert external.read_text() == "unchanged"
    assert "diagnostics disabled" in capsys.readouterr().err


@pytest.mark.parametrize("category, named", [("cyber", True), ("unspecified", False), ("PRIVATE text\n", False)])
def test_a_model_refusal_names_its_category_and_the_remedy_without_provider_text(category, named):
    error = TransportError("PRIVATE_PROVIDER_TEXT", reason="model_refusal", usd=0.01, refusal_category=category)
    fields = diagnostics.failure_fields(error)
    assert fields["reason"] == "model_refusal"
    assert fields["refusal_category"] == ("cyber" if named else "unspecified")
    message = diagnostics.transport_summary(error)
    assert message.startswith("model_refusal; the model declined the request under its usage policy")
    assert ("category: cyber" in message) is named
    assert "choose another model" in message and "--resume repeats the same request" in message
    assert "PRIVATE" not in message and "check the host login" not in message


def test_only_a_model_refusal_carries_a_refusal_category():
    error = TransportError("x", reason="rate_limit", refusal_category="cyber")
    assert error.refusal_category is None and "refusal_category" not in diagnostics.failure_fields(error)


def test_a_stalled_step_leaves_every_thread_stack_beside_the_event_log(tmp_path, monkeypatch):
    monkeypatch.setattr(diagnostics, "STALL_SECONDS", 0.2)
    log = diagnostics.DiagnosticLog(tmp_path / "diagnostics", "assessment-test")
    try:
        time.sleep(1.5)  # no event: the step looks stuck
    finally:
        log.close()
    stacks = log.directory / diagnostics.STALL_STACKS
    assert "test_a_stalled_step_leaves_every_thread_stack_beside_the_event_log" in stacks.read_text()
    assert stat.S_IMODE(stacks.stat().st_mode) == 0o600
    last = records(log)[-1]
    assert (last["event"], last["file"]) == ("stall_stacks_recorded", diagnostics.STALL_STACKS)


def test_a_run_that_keeps_recording_events_leaves_no_stack_file(tmp_path, monkeypatch):
    monkeypatch.setattr(diagnostics, "STALL_SECONDS", 1.0)
    log = diagnostics.DiagnosticLog(tmp_path / "diagnostics", "assessment-test")
    try:
        for _ in range(6):
            time.sleep(0.25)
            log.emit("job_start", role="recon_scanner", selector="discovery:repo")
    finally:
        log.close()
    assert not (log.directory / diagnostics.STALL_STACKS).exists()
    assert "stall_stacks_recorded" not in {row["event"] for row in records(log)}
    log.close()  # a second close changes nothing


def _busy_compiling(seconds: float) -> None:
    """Python work that keeps the main thread's frames changing, as adoption did on Strapi."""
    end = time.monotonic() + seconds
    number = 0
    while time.monotonic() < end:
        number += 1
        re.compile(f"(?:a{number}|b{number})+c")
        re.purge()


def test_a_stall_while_the_main_thread_works_records_every_stack_and_the_run_goes_on(tmp_path, monkeypatch):
    # Reading a busy thread's frames from faulthandler's watchdog thread crashed such runs with exit 139.
    monkeypatch.setattr(diagnostics, "STALL_SECONDS", 0.2)
    stop = threading.Event()
    helper = threading.Thread(target=stop.wait, name="job-worker", daemon=True)
    helper.start()
    log = diagnostics.DiagnosticLog(tmp_path / "diagnostics", "assessment-test")
    try:
        _busy_compiling(1.0)
    finally:
        log.close()
        stop.set()
    text = (log.directory / diagnostics.STALL_STACKS).read_text()
    assert text.count("_busy_compiling") >= 2  # the signal's own dump and the dump of every thread
    assert "Thread job-worker" in text and "Thread MainThread" in text
    assert records(log)[-1]["event"] == "stall_stacks_recorded"


def test_a_log_opened_while_another_is_still_open_records_the_main_threads_own_stack(tmp_path, monkeypatch):
    monkeypatch.setattr(diagnostics, "STALL_SECONDS", 0.2)
    left_open = diagnostics.DiagnosticLog(tmp_path / "first", "assessment-first")
    log = diagnostics.DiagnosticLog(tmp_path / "second", "assessment-second")
    try:
        _busy_compiling(0.6)
    finally:
        log.close()
        left_open.close()
    assert (log.directory / diagnostics.STALL_STACKS).read_text().count("_busy_compiling") >= 2


def test_closing_stops_the_timer_and_restores_the_previous_handler(tmp_path, monkeypatch):
    monkeypatch.setattr(diagnostics, "STALL_SECONDS", 30)
    previous = signal.getsignal(signal.SIGALRM)
    log = diagnostics.DiagnosticLog(tmp_path / "diagnostics", "assessment-test")
    assert signal.getitimer(signal.ITIMER_REAL)[0] > 0
    log.close()
    assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)
    assert signal.getsignal(signal.SIGALRM) == previous


def test_a_log_opened_outside_the_main_thread_has_no_stall_watch(tmp_path, monkeypatch):
    monkeypatch.setattr(diagnostics, "STALL_SECONDS", 0.1)
    with ThreadPoolExecutor(max_workers=1) as pool:
        log = pool.submit(diagnostics.DiagnosticLog, tmp_path / "diagnostics", "assessment-test").result()
    time.sleep(0.3)
    log.emit("job_start", role="recon_scanner", selector="discovery:repo")
    log.close()
    assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)
    assert not (log.directory / diagnostics.STALL_STACKS).exists()
