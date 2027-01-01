"""Assessment ownership, unchanged-state resume and retained cost reservations."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from contextlib import nullcontext
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from runtime import acquire_lock
from runtime.analyst_host import HostCancelled, HostReply, TransportError
from runtime.assessment_host import ExchangeError
from runtime.assessment_jobs import AssessmentBudget, AssessmentJobs
from runtime.assessment_state import CACHE_NAME, STOP_NAME, AssessmentState, unfinished_run
from runtime.multi_repo_scope import AssessmentScope, ScopeError, admit


@pytest.fixture
def scope(tmp_path):
    roots = []
    for label in ("frontend", "backend"):
        root = tmp_path / label
        root.mkdir()
        subprocess.run(["git", "init", "-q", "-b", "main", str(root)], check=True)
        (root / "app.py").write_text("print('neutral fixture')\n")
        subprocess.run(["git", "-C", str(root), "add", "app.py"], check=True)
        subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
                "commit",
                "-qm",
                "Fixture",
            ],
            check=True,
        )
        roots.append(str(root))
    return admit(roots, str(tmp_path / "reports"))


def lifecycle(scope, **overrides):
    options = {
        "configuration": {"stride_model": "haiku"},
        "runtime_sha256": "a" * 64,
        "budget": AssessmentBudget(1.0, 0.05, 10, 60),
    }
    options.update(overrides)
    return AssessmentState(scope, **options)


def stored(scope):
    return json.loads((scope.output / ".assessment-state.json").read_text())


@pytest.mark.parametrize("time_limit", [False, True])
@pytest.mark.parametrize("api_prices", [False, True])
def test_budget_report_is_incomplete_redacted_and_resumable(scope, api_prices, time_limit):
    from types import SimpleNamespace

    from runtime.multi_repo_discovery import BudgetExhausted

    state = lifecycle(scope, budget=AssessmentBudget(1.0, 0.05, 10, 60, api_prices=api_prices))
    state.budget.plan_completion()
    repo = scope.repositories[0]
    jobs = SimpleNamespace(
        accepted_results={
            "stride:example": {
                "role": "stride_analyzer",
                "selector": "stride:example",
                "finding_count": 1,
                "findings": [
                    {
                        "title": "<img src=x> [click](https://example.invalid) neutral fixture",
                        "repository_id": repo.repository_id,
                        "file": "app.py",
                        "line": 1,
                    }
                ],
            }
        }
    )
    with pytest.raises(BudgetExhausted), state.hold():
        path = state.budget_report(jobs, time_limit=time_limit)
        text = path.read_text()
        assert text.startswith(f"# Incomplete assessment: {'time' if time_limit else 'budget'} limit\n")
        assert "not a completed threat model" in text
        assert f"{'Usage at API prices' if api_prices else 'Accounted cost'}: USD 0.00; limit: USD 1.00." in text
        assert "neutral fixture" not in text and "REDACTED" in text
        assert "<img" not in text and "[click](" not in text
        assert not (scope.output / "threat-model.md").exists()
        raise BudgetExhausted("cost limit")
    assert stored(scope)["status"] == "interrupted"
    assert stored(scope)["partial_report"]["status"] == "incomplete"
    assert stored(scope)["deliverables"] == {}
    with lifecycle(scope, resume=True).hold():
        pass


@pytest.mark.parametrize("invalid", ["scope", "accounting", "cancelled", "contract"])
def test_budget_report_refuses_invalid_security_context(scope, invalid):
    from types import SimpleNamespace

    state = lifecycle(scope)
    with state.hold():
        jobs = SimpleNamespace(accepted_results={})
        if invalid == "scope":
            (scope.repositories[0].root / "app.py").write_text("print('changed')\n")
        elif invalid == "accounting":
            state.budget.failed = True
        elif invalid == "cancelled":
            state.cancelled = True
        else:
            jobs.accepted_results["bad"] = {
                "selector": "bad",
                "role": "stride_analyzer",
                "finding_count": 1,
                "findings": [{"title": "bad", "repository_id": "foreign", "file": "a", "line": 0}],
            }
        from jsonschema import ValidationError

        with pytest.raises((ExchangeError, ScopeError, ValidationError)):
            state.budget_report(jobs)
        assert not (state.directory / "budget-report.md").exists()


def test_interrupted_session_releases_lock_and_resumes_same_identity(scope):
    initial = lifecycle(scope)
    with initial.hold():
        assert acquire_lock.read_run_id(initial.lock) == initial.state["run_id"]
        initial.budget.calls, initial.budget.spent_usd = 2, 0.03
        initial.checkpoint()
    assert not initial.lock.exists()
    assert stored(scope)["status"] == "interrupted"
    resumed = lifecycle(scope, resume=True)
    with resumed.hold():
        assert resumed.state["run_id"] == initial.state["run_id"]
        assert resumed.budget.calls == 2 and resumed.budget.spent_usd == 0.03
        assert resumed.budget.deadline <= initial.budget.deadline + 1


def test_resume_keeps_what_reused_jobs_charged_and_an_older_state_starts_at_zero(scope):
    initial = lifecycle(scope)
    with initial.hold():
        initial.budget.calls, initial.budget.spent_usd = 2, 0.03
        initial.budget.reused_calls, initial.budget.reused_usd = 1, 0.01
        initial.checkpoint()
    with lifecycle(scope, resume=True).hold() as resumed:
        assert (resumed.budget.reused_calls, resumed.budget.reused_usd) == (1, 0.01)
    # A state written before these fields existed still resumes; it names no reused cost.
    state = stored(scope)
    del state["accounting"]["reused_calls"], state["accounting"]["reused_usd"]
    (scope.output / ".assessment-state.json").write_text(json.dumps(state))
    with lifecycle(scope, resume=True).hold() as resumed:
        assert (resumed.budget.reused_calls, resumed.budget.reused_usd) == (0, 0.0)
        assert resumed.budget.calls == 2


def test_budget_holds_are_never_persisted_and_start_empty_on_resume(scope):
    initial = lifecycle(scope)
    with initial.hold():
        initial.budget.hold("open-review", 0.5, 3)
        initial.budget.calls, initial.budget.spent_usd = 1, 0.01
        initial.checkpoint()
        assert "hold" not in json.dumps(stored(scope))
        assert stored(scope)["accounting"].keys() == {"calls", "spent_usd", "unavailable", "reused_calls", "reused_usd"}
    # The controller recomputes holds for a resumed run.
    resumed = lifecycle(scope, resume=True)
    with resumed.hold():
        assert resumed.budget.holds == {} and resumed.budget.calls == 1


def test_worked_time_continues_across_attempts_without_the_pause_between_them(scope, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    with lifecycle(scope).hold():
        clock[0] += 30
    assert stored(scope)["worked_seconds"] == 30
    # The pause before the resume does not count.
    clock[0] += 3600
    resumed = lifecycle(scope, resume=True)
    with resumed.hold():
        assert resumed.worked_before == 30
        clock[0] += 12
    assert stored(scope)["worked_seconds"] == 42
    fresh = lifecycle(scope)
    with fresh.hold():
        assert fresh.worked_before == 0


def test_approved_budget_is_persisted_before_use_and_restored_on_resume(scope):
    state = lifecycle(scope)
    with state.hold():
        state.approve_budget_increase(2.5)
        assert stored(scope)["budget_authorizations"][0]["max_usd"] == 2.5
        assert state.budget.max_usd == 2.5
        assert stored(scope)["identity"]["limits"]["max_usd"] == 1.0
        state.budget.spent_usd = 1.2
    resumed = lifecycle(scope, resume=True)
    with resumed.hold():
        assert resumed.budget.max_usd == 2.5 and resumed.budget.spent_usd == 1.2


@pytest.mark.parametrize("answer,expected_calls", [("2.00\n", 1), ("\n", 0)])
def test_explicit_terminal_answer_controls_admission_and_persistence(scope, monkeypatch, answer, expected_calls):
    from runtime.interactive_budget import BudgetPrompt

    state = lifecycle(scope)
    with state.hold():
        state.budget.spent_usd = 0.97
        prompt = BudgetPrompt(state, report=lambda text: None, pause=lambda value: None, role_labels={})
        monkeypatch.setattr(prompt, "_readline", lambda stop: answer)
        state.budget.on_budget_increase = prompt

        class Host:
            def invoke(self, *args):
                assert stored(scope)["budget_authorizations"][-1]["max_usd"] == 2.0
                return HostReply({"action": "complete", "reads": [], "artifact": {"ok": True}}, 0.01)

        jobs = AssessmentJobs(
            scope,
            state.directory / "jobs",
            state.budget,
            lambda role, ceiling: Host(),
            state.should_stop,
            state.checkpoint,
        )
        result = jobs.execute(
            role="architect_reviewer",
            selector="test",
            instructions="trusted",
            context={},
            schema={"type": "object", "required": ["ok"]},
            allowed_sources=frozenset(),
            validate=lambda artifact, ranges: None,
            on_failure=lambda reason: {"ok": False},
        )
        assert result["ok"] == bool(expected_calls)
        assert state.budget.calls == expected_calls
        assert bool(stored(scope).get("budget_authorizations")) == bool(expected_calls)


@pytest.mark.parametrize("amount", [0, 1.0, -1, float("nan"), float("inf"), True, "2"])
def test_budget_approval_rejects_invalid_or_non_increasing_limits(scope, amount):
    state = lifecycle(scope)
    with state.hold():
        with pytest.raises(ExchangeError, match="budget increase"):
            state.approve_budget_increase(amount)
        assert state.budget.max_usd == 1.0 and not state.state.get("budget_authorizations")


def test_failed_approval_persistence_never_authorizes_spending(scope, monkeypatch):
    state = lifecycle(scope)
    with state.hold():
        with monkeypatch.context() as patch:
            patch.setattr(state, "checkpoint", lambda: (_ for _ in ()).throw(OSError("write failed")))
            with pytest.raises(OSError):
                state.approve_budget_increase(2.0)
        assert state.budget.max_usd == 1.0 and not state.state.get("budget_authorizations")


def test_resume_rejects_a_broken_budget_authorization_chain(scope):
    state = lifecycle(scope)
    with state.hold():
        state.approve_budget_increase(2.0)
    document = stored(scope)
    document["budget_authorizations"][0]["previous_max_usd"] = 0.5
    state.path.write_text(json.dumps(document))
    with pytest.raises(ExchangeError, match="authorization history"), lifecycle(scope, resume=True).hold():
        pass


@pytest.mark.parametrize("context", ["cancelled", "unsettled", "inflight"])
def test_budget_approval_requires_settled_active_work(scope, context):
    state = lifecycle(scope)
    with state.hold():
        if context == "cancelled":
            state.cancelled = True
        elif context == "unsettled":
            state.budget.failed = True
        else:
            state.budget._inflight = 1
        with pytest.raises(ExchangeError, match="budget increase"):
            state.approve_budget_increase(2.0)
        assert state.budget.max_usd == 1.0
        state.budget._inflight = 0


def test_complete_session_binds_deliverables_and_detects_later_changes(scope):
    state = lifecycle(scope)
    with state.hold():
        (scope.output / "threat-model.yaml").write_text("version: 2\n")
        state.complete(["threat-model.yaml"])
    assert stored(scope)["status"] == "complete"
    with lifecycle(scope, resume=True).hold() as resumed:
        assert resumed.state["status"] == "complete"
    (scope.output / "threat-model.yaml").write_text("version: modified\n")
    with pytest.raises(ExchangeError, match="changed after completion"):
        with lifecycle(scope, resume=True).hold():
            pytest.fail("Altered deliverables must not be accepted")


@pytest.mark.parametrize(
    "field,value,named",
    [
        ("configuration", {"stride_model": "sonnet"}, "the assessment settings changed"),
        ("budget", AssessmentBudget(2.0, 0.05, 10, 60), "the budget or time limits changed"),
    ],
)
def test_changed_settings_take_the_run_over_and_name_the_change(scope, field, value, named):
    with lifecycle(scope).hold() as first:
        pass
    with lifecycle(scope, resume=True, **{field: value}).hold() as taken:
        # --resume continues as a new run that reuses accepted steps (REQ-016).
        assert not taken.resume and taken.state["run_id"] != first.state["run_id"]
        assert taken.resume_blocker == f"{named} since it started"


def _plugin_change_jobs(state, host_factory):
    # As the controller does: every session may adopt cached jobs of an earlier unfinished run,
    # and a resume after a plugin change redoes its own stale jobs.
    return AssessmentJobs(
        state.scope,
        state.directory / "jobs",
        state.budget,
        host_factory,
        state.should_stop,
        state.checkpoint,
        cache=state.directory / CACHE_NAME,
        redo_stale=state.runtime_changed,
    )


def _plugin_change_job(selector, instructions):
    return dict(
        role="recon_scanner",
        selector=selector,
        instructions=instructions,
        context={},
        schema={"type": "object", "required": ["ok"], "properties": {"ok": {"const": True}}},
        allowed_sources=frozenset(),
        validate=lambda a, r: None,
    )


def _interrupted_with_two_jobs(scope):
    """An interrupted run that accepted two jobs at USD 0.01 each, its dispatch log and host factory."""
    dispatched = []

    class Host:
        def __init__(self, role):
            self.role = role

        def invoke(self, *args):
            dispatched.append(self.role)
            return HostReply({"action": "complete", "reads": [], "artifact": {"ok": True}}, 0.01)

    def factory(role, ceiling):
        return Host(role)

    first = lifecycle(scope)
    with first.hold():
        jobs = _plugin_change_jobs(first, factory)
        jobs.execute(**_plugin_change_job("kept", "same prompt"))
        jobs.execute(**_plugin_change_job("changed", "old prompt"))
    assert stored(scope)["status"] == "interrupted" and len(dispatched) == 2
    return first, dispatched, factory


def test_resume_after_a_plugin_change_continues_the_run_and_redoes_only_changed_jobs(scope):
    first, dispatched, factory = _interrupted_with_two_jobs(scope)
    earlier = stored(scope)
    earlier["worked_seconds"] = 780
    (scope.output / ".assessment-state.json").write_text(json.dumps(earlier))

    resumed = lifecycle(scope, resume=True, runtime_sha256="b" * 64)
    with resumed.hold():
        assert resumed.resume and resumed.runtime_changed
        # REQ-016: the same run goes on with the time it had left, its accounting and elapsed time.
        assert resumed.state["run_id"] == first.state["run_id"]
        assert resumed.state["started_at"] == earlier["started_at"]
        left = resumed.budget.timeout_s - earlier["time_used_seconds"]
        assert abs(resumed.state["expires_at"] - (time.time() + left)) <= 2
        assert resumed.worked_before == 780
        jobs = _plugin_change_jobs(resumed, factory)
        jobs.execute(**_plugin_change_job("kept", "same prompt"))
        assert len(dispatched) == 2  # reused without a call or a second charge
        assert resumed.budget.calls == 2 and resumed.budget.spent_usd == pytest.approx(0.02)
        jobs.execute(**_plugin_change_job("changed", "new prompt"))
        assert len(dispatched) == 3  # only the job whose request changed ran again
        # The replaced answer's cost stays counted; the repeated job adds its own.
        assert resumed.budget.calls == 3 and resumed.budget.spent_usd == pytest.approx(0.03)
        # The closing summary names what the earlier attempt's redone answer cost.
        assert jobs.redone == {"calls": 1, "usd": pytest.approx(0.01)}
    assert stored(scope)["identity"]["runtime_sha256"] == "b" * 64
    assert stored(scope)["worked_seconds"] >= 780


def test_resume_after_a_plugin_change_still_stops_on_a_changed_artifact(scope):
    _, dispatched, factory = _interrupted_with_two_jobs(scope)
    for artifact in (scope.output / ".assessment-work" / "jobs").glob("job-*.json"):
        if not artifact.name.endswith(".receipt.json"):
            artifact.write_text(json.dumps({"ok": True, "added": 1}))
    resumed = lifecycle(scope, resume=True, runtime_sha256="b" * 64)
    with pytest.raises(ExchangeError, match="artifact changed after acceptance"):
        with resumed.hold():
            _plugin_change_jobs(resumed, factory).execute(**_plugin_change_job("kept", "same prompt"))
    assert len(dispatched) == 2


def _processing_change(derive=None, validate=None):
    """The `kept` job after a plugin change that adds only a normalizer, the processing of its answer."""

    def normalize(artifact):
        return derive(artifact) if derive else artifact

    normalize.version = "kept-2"
    job = {**_plugin_change_job("kept", "same prompt"), "normalize": normalize}
    if validate is not None:
        job["validate"] = validate
    return job


def _kept_receipt(scope):
    from runtime.assessment_jobs import _job_id

    return scope.output / ".assessment-work" / "jobs" / f"{_job_id('recon_scanner', 'kept')}.receipt.json"


def test_resume_after_a_processing_change_checks_the_stored_answer_instead_of_asking_again(scope):
    _, dispatched, factory = _interrupted_with_two_jobs(scope)
    before = json.loads(_kept_receipt(scope).read_text())
    resumed = lifecycle(scope, resume=True, runtime_sha256="b" * 64)
    with resumed.hold():
        jobs = _plugin_change_jobs(resumed, factory)
        assert jobs.execute(**_processing_change()) == {"ok": True}
        # REQ-016: the still valid answer is kept without a call or a second charge.
        assert len(dispatched) == 2 and jobs.redone == {"calls": 0, "usd": 0.0}
        assert resumed.budget.calls == 2 and resumed.budget.spent_usd == pytest.approx(0.02)
        after = json.loads(_kept_receipt(scope).read_text())
        assert after["request_sha256"] != before["request_sha256"]
        assert after["question_sha256"] == before["question_sha256"]
        assert {k: v for k, v in after.items() if k != "request_sha256"} == {
            k: v for k, v in before.items() if k != "request_sha256"
        }
        # The receipt names today's request, so a session without a further change reuses it strictly.
        strict = AssessmentJobs(
            resumed.scope, resumed.directory / "jobs", resumed.budget, factory, resumed.should_stop, resumed.checkpoint
        )
        assert strict.execute(**_processing_change()) == {"ok": True} and len(dispatched) == 2


@pytest.mark.parametrize("cause", ["processing changes the answer", "fails today's checks", "no fingerprint"])
def test_resume_after_a_processing_change_redoes_a_stored_answer_that_no_longer_fits(scope, cause):
    _, dispatched, factory = _interrupted_with_two_jobs(scope)

    def derive(artifact):
        artifact["note"] = "derived today"
        return artifact

    def today(artifact, ranges):
        if artifact.get("v") != 2:
            raise ValueError("answer of the earlier attempt")

    class Fresh:
        def invoke(self, *args):
            dispatched.append("recon_scanner")
            return HostReply({"action": "complete", "reads": [], "artifact": {"ok": True, "v": 2}}, 0.01)

    job, host = _processing_change(), factory
    if cause == "processing changes the answer":
        job = _processing_change(derive=derive)
    elif cause == "fails today's checks":
        job, host = _processing_change(validate=today), lambda role, ceiling: Fresh()
    else:
        # A receipt written before the question fingerprint existed cannot show an unchanged question.
        receipt = json.loads(_kept_receipt(scope).read_text())
        del receipt["question_sha256"]
        _kept_receipt(scope).write_text(json.dumps(receipt))
    resumed = lifecycle(scope, resume=True, runtime_sha256="b" * 64)
    with resumed.hold():
        jobs = _plugin_change_jobs(resumed, host)
        jobs.execute(**job)
        assert len(dispatched) == 3
        assert jobs.redone == {"calls": 1, "usd": pytest.approx(0.01)}
        assert resumed.budget.calls == 3 and resumed.budget.spent_usd == pytest.approx(0.03)


def test_resume_after_a_processing_change_still_stops_on_a_changed_artifact(scope):
    _, dispatched, factory = _interrupted_with_two_jobs(scope)
    artifact = _kept_receipt(scope).with_name(_kept_receipt(scope).name.replace(".receipt", ""))
    artifact.write_text(json.dumps({"ok": True, "added": 1}))
    resumed = lifecycle(scope, resume=True, runtime_sha256="b" * 64)
    with pytest.raises(ExchangeError, match="artifact changed after acceptance"):
        with resumed.hold():
            _plugin_change_jobs(resumed, factory).execute(**_processing_change())
    assert len(dispatched) == 2


def test_a_new_run_adopts_a_cached_answer_after_a_processing_change(scope):
    _, dispatched, factory = _interrupted_with_two_jobs(scope)
    with lifecycle(scope, runtime_sha256="b" * 64).hold() as fresh:
        assert not fresh.resume
        jobs = _plugin_change_jobs(fresh, factory)
        assert jobs.execute(**_processing_change()) == {"ok": True}
        # Adopted from the unfinished run and charged to this one, as an unchanged cached job is.
        assert len(dispatched) == 2 and fresh.budget.reused_calls == 1
        assert fresh.budget.spent_usd == pytest.approx(0.01) and jobs.redone == {"calls": 0, "usd": 0.0}
        receipt = json.loads(_kept_receipt(scope).read_text())
        assert receipt["question_sha256"] and not (fresh.directory / CACHE_NAME / _kept_receipt(scope).name).exists()


def _utc(epoch):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(epoch))


@pytest.mark.parametrize("runtime_changed", [False, True])
def test_the_header_names_a_resumed_run_with_its_start_work_spending_and_deadline(scope, runtime_changed):
    from orchestrator.orchestration_controller import _assessment_continuation

    _interrupted_with_two_jobs(scope)
    earlier = stored(scope)
    earlier["worked_seconds"] = 47 * 60
    (scope.output / ".assessment-state.json").write_text(json.dumps(earlier))
    resumed = lifecycle(scope, resume=True, runtime_sha256="b" * 64 if runtime_changed else "a" * 64)
    with resumed.hold():
        key, value = _assessment_continuation(resumed, resumed.budget)
    first, *rest = value.split("\n")
    assert key == "Resumed"
    assert first.startswith(f"continues the run started {_utc(earlier['started_at'])} · 47m worked · USD 0.02 spent")
    # The deadline is this attempt's: the time the run had left from now on (REQ-016).
    assert first.endswith(_utc(resumed.state["expires_at"])[-9:])
    changed = "the plugin changed, so accepted steps are checked again and redone only if they no longer fit"
    assert rest == ([changed] if runtime_changed else [])


def test_the_header_names_the_unfinished_run_a_new_run_reuses(scope):
    from orchestrator.orchestration_controller import _assessment_continuation

    first, _, _ = _interrupted_with_two_jobs(scope)
    earlier = stored(scope)
    # The unfinished run worked 1h10m; the new run continues that time.
    earlier["worked_seconds"] = 4200
    (scope.output / ".assessment-state.json").write_text(json.dumps(earlier))
    with lifecycle(scope).hold() as fresh:
        assert fresh.state["run_id"] != first.state["run_id"]
        assert fresh.worked_before == 4200 and not fresh.resume
        assert _assessment_continuation(fresh, fresh.budget) == (
            "Earlier run",
            # Reused steps are charged to the new run, so the header says so, and what the earlier run spent.
            f"reuses matching steps of the unfinished run from {_utc(earlier['started_at'])} · "
            f"USD {earlier['accounting']['spent_usd']:.2f}, counted toward the limit",
        )
    assert stored(scope)["worked_seconds"] >= 4200
    # A run without earlier accepted jobs, and one that rebuilt, reuse nothing.
    with lifecycle(scope, replace=True).hold() as rebuilt:
        assert _assessment_continuation(rebuilt, rebuilt.budget) is None


def test_a_new_run_keeps_derived_results_and_a_rebuild_drops_them(scope):
    from runtime.assessment_state import DERIVED_NAME

    first, _, _ = _interrupted_with_two_jobs(scope)
    derived = first.directory / DERIVED_NAME
    derived.mkdir()
    (derived / "scan-x.json").write_text("{}")
    with lifecycle(scope, resume=True, configuration={"stride_model": "sonnet"}).hold() as taken:
        assert (taken.directory / DERIVED_NAME / "scan-x.json").is_file()
    with lifecycle(scope, replace=True).hold() as rebuilt:
        assert not (rebuilt.directory / DERIVED_NAME).exists()


def test_the_header_says_resume_and_why_it_runs_as_a_new_run(scope):
    from orchestrator.orchestration_controller import _assessment_continuation

    _interrupted_with_two_jobs(scope)
    with lifecycle(scope, resume=True, configuration={"stride_model": "sonnet"}).hold() as taken:
        key, value = _assessment_continuation(taken, taken.budget)
        first, second = value.split("\n")
        assert key == "Resumed" and first.startswith("continues the unfinished run started ")
        assert second.startswith("The assessment settings changed since it started, so it runs as a new run: ")
        assert "steps that still match are taken over without model calls" in second


def test_the_header_says_resume_when_no_step_can_be_taken_over(scope):
    from orchestrator.orchestration_controller import _assessment_continuation

    with lifecycle(scope).hold():
        pass
    with lifecycle(scope, resume=True, configuration={"stride_model": "sonnet"}).hold() as taken:
        key, value = _assessment_continuation(taken, taken.budget)
        assert key == "Resumed" and "no accepted step could be taken over" in value


def test_job_counts_tell_reused_from_run_jobs_per_view_and_in_total(scope):
    first, dispatched, factory = _interrupted_with_two_jobs(scope)
    with lifecycle(scope).hold() as fresh:
        jobs = _plugin_change_jobs(fresh, factory)
        # Both earlier jobs wait in the cache; whether a request still matches is decided when it runs.
        assert jobs.has_accepted("recon_scanner", "kept") and jobs.has_accepted("recon_scanner", "changed")
        assert not jobs.has_accepted("recon_scanner", "never-run")
        reused, ran = jobs.view(), jobs.view()
        reused.execute(**_plugin_change_job("kept", "same prompt"))
        ran.execute(**_plugin_change_job("changed", "new prompt"))
        assert len(dispatched) == 3
        assert (reused.reused, reused.ran, ran.reused, ran.ran) == (1, 0, 0, 1)
        assert jobs.job_counts() == (1, 1)
        # A view that ran jobs in views of its own does not count as fully reused.
        jobs.join(reused)
        jobs.join(ran)
        assert (jobs.reused, jobs.ran) == (1, 1)
        # Adopted into this run's jobs, the reused receipt still counts as accepted.
        assert jobs.has_accepted("recon_scanner", "kept")


def test_resume_takes_over_after_a_plugin_change_together_with_changed_settings(scope):
    with lifecycle(scope).hold():
        pass
    with lifecycle(
        scope, resume=True, configuration={"stride_model": "sonnet"}, runtime_sha256="b" * 64
    ).hold() as taken:
        assert not taken.resume and not taken.runtime_changed
        assert taken.resume_blocker == "the assessment settings and the plugin version changed since it started"


@pytest.mark.parametrize("replace", [False, True])
def test_a_new_run_keeps_the_saved_platform_check_unless_it_rebuilds(scope, replace):
    with lifecycle(scope).hold() as first:
        saved = first.directory / "platform-settings.json"
        saved.write_text("{}")
    with lifecycle(scope, replace=replace, runtime_sha256="b" * 64).hold():
        assert saved.exists() is not replace


def test_a_new_run_removes_a_linked_platform_check(scope, tmp_path):
    with lifecycle(scope).hold() as first:
        saved = first.directory / "platform-settings.json"
        saved.symlink_to(tmp_path / "elsewhere")
    with lifecycle(scope, runtime_sha256="b" * 64).hold():
        assert not saved.is_symlink()


def test_platform_check_name_matches_its_producer():
    from runtime.assessment_state import PLATFORM_NAME

    from appsec_analyzer.platform_settings.phase import ARTIFACT

    assert PLATFORM_NAME == ARTIFACT


def test_a_new_run_after_a_plugin_change_reuses_only_unchanged_jobs(scope):
    first, dispatched, factory = _interrupted_with_two_jobs(scope)
    renewed = lifecycle(scope, runtime_sha256="b" * 64)
    with renewed.hold():
        assert not renewed.resume and not renewed.runtime_changed
        assert renewed.state["run_id"] != first.state["run_id"]
        assert renewed.state["identity"]["runtime_sha256"] == "b" * 64
        jobs = _plugin_change_jobs(renewed, factory)
        jobs.execute(**_plugin_change_job("kept", "same prompt"))
        jobs.execute(**_plugin_change_job("changed", "new prompt"))
        assert len(dispatched) == 3  # only the job whose request changed ran again
        assert renewed.budget.calls == 2 and renewed.budget.spent_usd == pytest.approx(0.02)


@pytest.mark.parametrize("subscription", [False, True])
def test_runtime_change_cannot_reset_exhausted_resume_limits(scope, subscription):
    def budget():
        return (
            AssessmentBudget(None, None, 10, 60, subscription=True, spent_usd=None)
            if subscription
            else AssessmentBudget(1, 1, 10, 60)
        )

    configuration = (
        {"operator_profile": {"schema_version": 1, "definition_sha256": "a" * 64, "models": {}, "adapter": "codex-cli"}}
        if subscription
        else {}
    )
    first = lifecycle(scope, budget=budget(), configuration=configuration)
    with first.hold():
        first.budget.calls = 11
        if not subscription:
            first.budget.spent_usd = 1.5
    previous = stored(scope)
    path = scope.output / ".assessment-state.json"
    path.write_text(json.dumps(previous))
    with pytest.raises(ExchangeError, match="resume budget is exhausted"):
        with lifecycle(
            scope, budget=budget(), configuration=configuration, resume=True, runtime_sha256="b" * 64
        ).hold():
            pytest.fail("Runtime changes must not extend exhausted money, calls or deadlines")
    assert stored(scope) == previous


def test_resume_after_a_plugin_change_still_refuses_a_completed_run_or_unknown_cost(scope):
    with lifecycle(scope).hold() as state:
        (scope.output / "threat-model.yaml").write_text("version: 2\n")
        state.complete(["threat-model.yaml"])
    with pytest.raises(ExchangeError, match="the plugin version changed .*run again without --resume"):
        with lifecycle(scope, resume=True, runtime_sha256="b" * 64).hold():
            pytest.fail("A completed run must not be continued after a plugin change")
    # Unchanged plugin: a completed run still reopens as before.
    with lifecycle(scope, resume=True).hold() as reopened:
        assert not reopened.runtime_changed


def test_resume_after_a_plugin_change_takes_over_unknown_cost_as_a_new_run(scope):
    with lifecycle(scope).hold():
        pass
    recorded = stored(scope)
    recorded["accounting"]["unavailable"] = True
    (scope.output / ".assessment-state.json").write_text(json.dumps(recorded))
    with lifecycle(scope, resume=True, runtime_sha256="b" * 64).hold() as taken:
        assert not taken.resume and not taken.runtime_changed
        assert taken.resume_blocker == "an unfinished cost reservation cannot be reconciled"
        # The unknown cost is not refunded: the new run starts its own accounting.
        assert taken.state["accounting"]["unavailable"] is False


def test_changed_source_cannot_resume_or_complete(scope):
    with lifecycle(scope).hold() as state:
        (scope.repositories[0].root / "app.py").write_text("print('changed')\n")
        (scope.output / "threat-model.yaml").write_text("version: 2\n")
        with pytest.raises(ScopeError, match="changed"):
            state.complete(["threat-model.yaml"])
    with pytest.raises(ScopeError, match="changed"):
        with lifecycle(scope, resume=True).hold():
            pytest.fail("Changed source must not resume")


def test_changed_source_takes_the_run_over_without_promising_reuse(scope):
    with lifecycle(scope).hold():
        pass
    (scope.repositories[0].root / "app.py").write_text("print('changed')\n")
    changed = admit([str(repository.root) for repository in scope.repositories], str(scope.output))
    with lifecycle(changed, resume=True).hold() as taken:
        assert not taken.resume
        assert taken.resume_blocker == "the selected source code changed since it started"
        assert taken.reused_run_started is None


def test_cost_reservation_is_durable_before_dispatch_and_unknown_cost_blocks_resume(scope):
    state = lifecycle(scope)

    class BrokenHost:
        def invoke(self, *args):
            assert stored(scope)["accounting"] == {
                "calls": 1,
                "spent_usd": 0.05,
                "unavailable": True,
                "reused_calls": 0,
                "reused_usd": 0.0,
            }
            raise RuntimeError("backend failed")

    with pytest.raises(RuntimeError, match="backend failed"):
        with state.hold():
            jobs = AssessmentJobs(
                scope,
                state.directory / "jobs",
                state.budget,
                lambda role, ceiling: BrokenHost(),
                state.should_stop,
                state.checkpoint,
            )
            jobs.execute(
                role="recon_scanner",
                selector="one",
                instructions="trusted",
                context={},
                schema={"type": "object"},
                allowed_sources=frozenset(),
                validate=lambda a, r: None,
            )
    assert stored(scope)["status"] == "failed"
    assert stored(scope)["accounting"]["unavailable"] is True
    with lifecycle(scope, resume=True).hold() as taken:
        assert not taken.resume and taken.resume_blocker == "an unfinished cost reservation cannot be reconciled"


def test_a_refused_call_with_a_reported_cost_leaves_the_run_resumable(scope):
    state = lifecycle(scope)

    class RefusingHost:
        def invoke(self, *args):
            raise TransportError("host call failed: authentication_failed", reason="authentication_failed", usd=0.0)

    with pytest.raises(TransportError, match="--resume"):
        with state.hold():
            AssessmentJobs(
                scope,
                state.directory / "jobs",
                state.budget,
                lambda role, ceiling: RefusingHost(),
                state.should_stop,
                state.checkpoint,
            ).execute(
                role="recon_scanner",
                selector="one",
                instructions="trusted",
                context={},
                schema={"type": "object"},
                allowed_sources=frozenset(),
                validate=lambda a, r: None,
            )
    assert stored(scope)["status"] == "failed"
    assert stored(scope)["accounting"] == {
        "calls": 1,
        "spent_usd": 0.0,
        "unavailable": False,
        "reused_calls": 0,
        "reused_usd": 0.0,
    }
    with lifecycle(scope, resume=True).hold() as resumed:
        assert resumed.budget.calls == 1 and resumed.budget.spent_usd == 0.0


@pytest.mark.parametrize(
    "pause_reason",
    [
        None,
        "rate_limit",
        "server_error",
        "dns_unavailable",
        "connection_failed",
        "connection_timeout",
        "stream_disconnected",
    ],
)
def test_validated_cached_job_survives_resume_without_dispatch_or_extra_cost(scope, pause_reason):
    state = lifecycle(scope)
    schema = {
        "type": "object",
        "additionalProperties": False,
        "required": ["ok"],
        "properties": {"ok": {"const": True}},
    }
    kwargs = dict(
        role="recon_scanner",
        selector="one",
        instructions="trusted",
        context={},
        schema=schema,
        allowed_sources=frozenset(),
        validate=lambda a, r: None,
    )

    class Host:
        def invoke(self, *args):
            return HostReply({"action": "complete", "reads": [], "artifact": {"ok": True}}, 0.01)

    with pytest.raises(TransportError) if pause_reason else nullcontext(), state.hold():
        jobs = AssessmentJobs(
            scope,
            state.directory / "jobs",
            state.budget,
            lambda role, ceiling: Host(),
            state.should_stop,
            state.checkpoint,
        )
        assert jobs.execute(**kwargs) == {"ok": True}

        if pause_reason:
            raise TransportError(pause_reason, reason=pause_reason, usd=0)
    assert stored(scope)["status"] == "interrupted" and not state.lock.exists()
    assert stored(scope)["deliverables"] == {}

    def no_host(role, ceiling):
        pytest.fail("Accepted job must resume without another dispatch")

    with lifecycle(scope, resume=True).hold() as resumed:
        jobs = AssessmentJobs(
            scope, resumed.directory / "jobs", resumed.budget, no_host, resumed.should_stop, resumed.checkpoint
        )
        assert jobs.execute(**kwargs) == {"ok": True}
        assert resumed.budget.calls == 1 and resumed.budget.spent_usd == pytest.approx(0.01)


def test_existing_user_files_are_preserved_and_block_fresh_assessment(scope):
    scope.output.mkdir()
    original = scope.output / "notes.txt"
    original.write_text("preserve")
    with pytest.raises(ExchangeError, match="empty output"):
        with lifecycle(scope).hold():
            pytest.fail("Fresh assessment must not erase unrelated output")
    assert original.read_text() == "preserve"
    assert not (scope.output / ".assessment-state.json").exists()


@pytest.mark.parametrize(
    "name,kind",
    [
        (".claude", "directory"),
        (".codex", "directory"),
        (".cursor", "directory"),
        (".vscode", "directory"),
        (".idea", "directory"),
        (".git", "directory"),
        (".git", "file"),
        (".gitignore", "file"),
        (".gitattributes", "file"),
        (".editorconfig", "file"),
        ("AGENTS.md", "file"),
        ("CLAUDE.md", "file"),
    ],
)
def test_output_metadata_is_preserved_and_not_recorded_as_a_deliverable(scope, name, kind):
    scope.output.mkdir()
    metadata = scope.output / name
    if kind == "directory":
        metadata.mkdir()
        metadata = metadata / "settings.json"
    metadata.write_text("User-owned metadata; never analysis instructions.\n")
    before = metadata.stat()
    with lifecycle(scope).hold() as state:
        (scope.output / "appsec-assessment.md").write_text("report\n")
        state.complete(["appsec-assessment.md"])
    assert metadata.read_text() == "User-owned metadata; never analysis instructions.\n"
    assert metadata.stat().st_ino == before.st_ino
    assert metadata.stat().st_mtime_ns == before.st_mtime_ns
    assert set(stored(scope)["deliverables"]) == {"appsec-assessment.md"}


@pytest.mark.parametrize("earlier", ["interrupted", "completed"])
@pytest.mark.parametrize("replace", [False, True])
def test_output_metadata_never_blocks_restarting_or_rebuilding_a_run(scope, earlier, replace):
    if earlier == "completed":
        _completed(scope)
    else:
        _fail(lifecycle(scope))
    metadata = scope.output / ".claude"
    metadata.mkdir()
    settings = metadata / "settings.json"
    settings.write_text("preserve\n")
    with lifecycle(scope, replace=replace).hold() as state:
        (scope.output / "appsec-assessment.md").write_text("new report\n")
        state.complete(["appsec-assessment.md"])
    assert settings.read_text() == "preserve\n"
    assert not (scope.output / "threat-model.md").exists()


@pytest.mark.parametrize(
    "name,kind",
    [
        ("notes.txt", "file"),
        (".private-notes", "file"),
        (".unknown-tool", "directory"),
        ("appsec-assessment.md", "file"),
        (".claude", "file"),
        (".gitignore", "directory"),
        (".assessment-work", "directory"),
    ],
)
def test_output_metadata_does_not_hide_conflicting_or_unknown_entries(scope, name, kind):
    scope.output.mkdir()
    (scope.output / ".codex").mkdir()
    conflicting = scope.output / name
    if kind == "directory":
        conflicting.mkdir()
    else:
        conflicting.write_text("preserve\n")
    with pytest.raises(ExchangeError, match=re.escape(str(conflicting))):
        with lifecycle(scope).hold():
            pytest.fail("Metadata must not hide an unrelated or reserved entry")
    assert conflicting.exists()
    assert not (scope.output / ".assessment-state.json").exists()


@pytest.mark.parametrize("name", [".claude", ".codex", ".git", ".gitignore", "AGENTS.md"])
@pytest.mark.parametrize("dangling", [False, True])
def test_linked_output_metadata_is_not_exempted(scope, tmp_path, name, dangling):
    scope.output.mkdir()
    external = tmp_path / "external"
    if not dangling:
        external.mkdir()
        (external / "keep.txt").write_text("preserve\n")
    (scope.output / name).symlink_to(external)
    with pytest.raises(ExchangeError, match=re.escape(str(scope.output / name))):
        with lifecycle(scope).hold():
            pytest.fail("A metadata name must not exempt a link")
    assert (scope.output / name).is_symlink()
    if not dangling:
        assert (external / "keep.txt").read_text() == "preserve\n"


def test_an_earlier_scans_run_diagnostics_never_block_a_fresh_assessment(scope):
    from runtime.assessment_state import RUN_DIAGNOSTIC_NAMES

    scope.output.mkdir()
    for name in RUN_DIAGNOSTIC_NAMES:
        (scope.output / name).write_text("{}")
    with lifecycle(scope).hold():
        pass
    # Only a run that holds the directory replaces them; the lifecycle itself keeps them.
    assert all((scope.output / name).is_file() for name in RUN_DIAGNOSTIC_NAMES)


@pytest.mark.parametrize("earlier", ["none", "completed"])
def test_session_hook_files_never_block_a_start(scope, earlier):
    """Hooks log, and the controller opens its progress feed, before the run holds the directory.

    An earlier run with --console-log leaves its console log there."""
    from runtime.assessment_state import CONSOLE_HTML_NAME, CONSOLE_LOG_NAME, PROGRESS_NAME, SESSION_HOOK_NAMES

    names = (*SESSION_HOOK_NAMES, PROGRESS_NAME, CONSOLE_LOG_NAME, CONSOLE_HTML_NAME)
    if earlier == "completed":
        _completed(scope)
    scope.output.mkdir(exist_ok=True)
    for name in names:
        (scope.output / name).write_text("hook\n")
    with lifecycle(scope).hold() as state:
        assert state.state["status"] == "running"
    # The earlier report stays until a new run completes.
    assert (scope.output / "threat-model.md").exists() is (earlier == "completed")
    assert all((scope.output / name).exists() for name in names)


def _fail(state):
    with pytest.raises(RuntimeError):
        with state.hold():
            (state.directory / "jobs").mkdir()
            (state.directory / "jobs" / "job-000000000000000000000000.json").write_text("{}")
            (state.directory / "context").mkdir()
            raise RuntimeError("stage failed")


@pytest.mark.parametrize("finish", ["failed", "interrupted"])
def test_fresh_start_clears_an_unfinished_run_but_keeps_its_job_cache(scope, finish):
    """Accepted jobs stay reusable; the job layer rechecks each against its new request."""
    first = lifecycle(scope)
    if finish == "failed":
        _fail(first)
    else:
        with first.hold():
            pass
    assert stored(scope)["status"] == finish
    if finish == "failed":
        (first.directory / "jobs" / "job-000000000000000000000000.receipt.json").write_text("{}")
        (first.directory / "jobs" / "job-111111111111111111111111.json").write_text("{}")
    with lifecycle(scope).hold() as fresh:
        assert fresh.state["run_id"] != first.state["run_id"]
        assert fresh.state["accounting"]["calls"] == 0
        assert not (fresh.directory / "context").exists()
        if finish == "failed":
            cached = {path.name for path in (fresh.directory / CACHE_NAME).iterdir()}
            # The accepted pair is cached; an artifact without a receipt was never accepted.
            assert cached == {"job-000000000000000000000000.json", "job-000000000000000000000000.receipt.json"}
            assert not (fresh.directory / "jobs").exists()


@pytest.mark.parametrize("rebuild", [False, True])
def test_resume_after_a_fresh_start_that_never_reached_a_cached_job(scope, rebuild):
    """A cached job a paused fresh start never reached stays out of the resume check.

    Without --rebuild a later session adopts it and charges its cost; with
    --rebuild it is gone and the job is redone.
    """
    _accept_job(scope, usd=0.02)
    with lifecycle(scope, replace=rebuild).hold():
        pass  # paused before the job was reached
    dispatched = []

    class Host:
        def invoke(self, *args):
            dispatched.append(args)
            return HostReply({"action": "complete", "reads": [], "artifact": {"ok": True}}, 0.03)

    with lifecycle(scope, resume=True).hold() as resumed:
        _plugin_change_jobs(resumed, lambda role, ceiling: Host()).execute(
            role="recon_scanner",
            selector="one",
            instructions="trusted",
            context={},
            schema={"type": "object"},
            allowed_sources=frozenset(),
            validate=lambda a, r: None,
        )
        assert len(dispatched) == (1 if rebuild else 0)
        assert resumed.budget.spent_usd == pytest.approx(0.03 if rebuild else 0.02)
    with lifecycle(scope, resume=True).hold():
        pass  # the adopted or redone receipt is covered by the accounting


# A completed run that owns every remaining file is replaced by a new scan
# (REQ-017); test_rebuild_keeps_a_directory_with_edited_or_foreign_files
# covers a completed run beside an edited or foreign file.
@pytest.mark.parametrize("extra", ["user-file", "malformed-state"])
def test_fresh_start_still_refuses_a_report_or_foreign_files(scope, extra):
    _fail(lifecycle(scope))
    preserved = scope.output / ".assessment-state.json"
    if extra == "user-file":
        preserved = scope.output / "notes.txt"
        preserved.write_text("preserve")
    else:
        preserved.write_text("not json")
    before = preserved.read_bytes()
    with pytest.raises(ExchangeError, match="choose another --output") as refused:
        with lifecycle(scope).hold():
            pytest.fail("A fresh start must not erase a report or foreign file")
    if extra == "user-file":
        # --rebuild would keep the foreign file as well, so only --resume is offered.
        assert f"({preserved}). Add --resume to continue it" in str(refused.value)
        assert "--rebuild" not in str(refused.value)
    assert preserved.read_bytes() == before
    assert (scope.output / ".assessment-work").is_dir()


def test_fresh_start_does_not_follow_a_linked_work_directory(scope, tmp_path):
    first = lifecycle(scope)
    _fail(first)
    target = tmp_path / "external"
    target.mkdir()
    (target / "keep.txt").write_text("preserve")
    shutil.rmtree(first.directory)
    first.directory.symlink_to(target)
    with pytest.raises(ExchangeError, match="non-directory or link"):
        with lifecycle(scope).hold():
            pytest.fail("A linked work directory must not be cleared")
    assert (target / "keep.txt").read_text() == "preserve"


def test_live_ordinary_lock_blocks_multi_repo_assessment(scope):
    scope.output.mkdir()
    acquire_lock._write_lock(scope.output / ".appsec-lock", os.getpid(), int(time.time()), "ordinary-run")
    with pytest.raises(ExchangeError, match="another live run"):
        with lifecycle(scope).hold():
            pytest.fail("Output already has a live owner")


def test_held_multi_repo_guard_blocks_ordinary_cli_and_concurrent_controller(scope):
    with lifecycle(scope).hold():
        result = subprocess.run(
            [sys.executable, str(acquire_lock.__file__), str(scope.output / ".appsec-lock"), "--run-id=other"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert result.returncode == 1 and "LOCK_BLOCKED" in result.stdout
        with pytest.raises(acquire_lock.LockBusy):
            with lifecycle(scope, resume=True).hold():
                pytest.fail("Concurrent controller must not enter")


@pytest.mark.parametrize("target", [".appsec-lock", ".appsec-lock.guard"])
def test_external_links_are_rejected_without_modifying_target(scope, tmp_path, target):
    scope.output.mkdir()
    original = tmp_path / "external"
    original.write_text("preserve")
    (scope.output / target).symlink_to(original)
    with pytest.raises((ExchangeError, acquire_lock.LockBusy)):
        with lifecycle(scope).hold():
            pytest.fail("Linked lock must not confer ownership")
    assert original.read_text() == "preserve"


@pytest.mark.parametrize("target", [".appsec-lock", ".appsec-lock.guard"])
def test_hard_linked_locks_cannot_modify_an_external_file(scope, tmp_path, target):
    scope.output.mkdir()
    original = tmp_path / "external"
    original.write_text("preserve")
    os.link(original, scope.output / target)
    with pytest.raises((ExchangeError, acquire_lock.LockBusy)):
        with lifecycle(scope).hold():
            pytest.fail("Hard-linked locks must not confer ownership")
    assert original.read_text() == "preserve"


def test_symlinked_work_directory_cannot_resume(scope, tmp_path):
    with lifecycle(scope).hold() as initial:
        pass
    initial.directory.rmdir()
    initial.directory.symlink_to(tmp_path)
    with pytest.raises(ExchangeError, match="non-directory or link"):
        with lifecycle(scope, resume=True).hold():
            pytest.fail("Work directory must remain private")


def test_expired_resume_takes_the_run_over_with_the_new_time_limit(scope):
    with lifecycle(scope).hold():
        pass
    state = stored(scope)
    state["time_used_seconds"] = state["identity"]["limits"]["timeout_s"]
    (scope.output / ".assessment-state.json").write_text(json.dumps(state))
    with lifecycle(scope, resume=True).hold() as taken:
        assert not taken.resume and taken.resume_blocker == "its time limit has passed"
        assert taken.state["expires_at"] > time.time()


@pytest.mark.parametrize("recorded", ["time_used_seconds", "worked_seconds"])
def test_a_pause_between_attempts_does_not_count_against_the_time_limit(scope, recorded):
    """REQ-016: a run stopped by a rate limit and resumed hours later keeps the time it had not used.

    Juice Shop, 2026-11-12: a resume 3 h 16 min after the stop kept a deadline 25 minutes away. A state written
    before the rule has no record of the time used and counts its working time.
    """
    with lifecycle(scope).hold():
        pass
    state = stored(scope)
    state.pop("time_used_seconds", None)
    state.update({recorded: 20, "status": "interrupted"})
    state["started_at"] = int(time.time()) - 3 * 3600
    state["expires_at"] = state["started_at"] + 60
    (scope.output / ".assessment-state.json").write_text(json.dumps(state))
    assert unfinished_run(scope.output, AssessmentBudget(1.0, 0.05, 10, 60))["resume_blocked"] is None
    with lifecycle(scope, resume=True).hold() as resumed:
        assert resumed.resume and resumed.resume_blocker is None
        assert resumed.state["run_id"] == state["run_id"] and resumed.state["started_at"] == state["started_at"]
        assert 38 <= resumed.budget.deadline - time.monotonic() <= 40
        assert abs(resumed.state["expires_at"] - (time.time() + 40)) <= 2
    assert stored(scope)["time_used_seconds"] >= 20


def test_resume_of_a_completed_run_with_changed_settings_still_needs_a_new_scan(scope):
    with lifecycle(scope).hold() as state:
        (scope.output / "threat-model.yaml").write_text("version: 2\n")
        state.complete(["threat-model.yaml"])
    with pytest.raises(ExchangeError, match="A new scan is required: run again without --resume"):
        with lifecycle(scope, resume=True, configuration={"stride_model": "sonnet"}).hold():
            pytest.fail("A completed run is not continued")


def test_resume_without_a_run_in_the_output_still_says_so(scope):
    with pytest.raises(ExchangeError, match="holds no assessment to resume"):
        with lifecycle(scope, resume=True).hold():
            pytest.fail("Nothing to resume")


@pytest.mark.parametrize("change", ["nonfinite", "negative-time-used", "extra-field"])
def test_malformed_accounting_or_lifecycle_cannot_resume(scope, change):
    with lifecycle(scope).hold():
        pass
    state = stored(scope)
    if change == "nonfinite":
        state["accounting"]["spent_usd"] = float("nan")
    elif change == "negative-time-used":
        # The time limit counts the time used (REQ-016); a negative record would extend it.
        state["time_used_seconds"] = -60
    else:
        state["model_selected_command"] = "ignored-command"
    (scope.output / ".assessment-state.json").write_text(json.dumps(state))
    with pytest.raises(ExchangeError):
        with lifecycle(scope, resume=True).hold():
            pytest.fail("Invalid lifecycle input must not reach a host")


def test_cancellation_records_interruption_and_releases_output(scope):
    with pytest.raises(HostCancelled):
        with lifecycle(scope).hold() as state:
            state.cancelled = True
            assert state.should_stop() is True
            raise HostCancelled("cancelled")
    assert stored(scope)["status"] == "interrupted"
    assert not (scope.output / ".appsec-lock").exists()


@pytest.mark.parametrize("name", ["../source.py", "/tmp/outside", ".hidden", "model\n.yaml"])
def test_untrusted_deliverable_names_cannot_select_paths(scope, name):
    with lifecycle(scope).hold() as state:
        with pytest.raises(ExchangeError, match="controller-selected basename"):
            state.complete([name])


def test_missing_deliverables_cannot_mark_complete(scope):
    with lifecycle(scope).hold() as state:
        with pytest.raises(ExchangeError, match="gated deliverables"):
            state.complete([])
        assert state.state["status"] == "running"


def test_output_ancestor_link_is_rejected(scope, tmp_path):
    link = tmp_path / "output-link"
    link.symlink_to(tmp_path, target_is_directory=True)
    untrusted = AssessmentScope(scope.repositories, link / "report")
    with pytest.raises(ExchangeError, match="non-directory or link"):
        with lifecycle(untrusted).hold():
            pytest.fail("Linked output ancestry must not be admitted")


def _accept_job(scope, selector="one", usd=0.01):
    """Run one accepted job and return its receipt path."""

    class Host:
        def invoke(self, *args):
            return HostReply({"action": "complete", "reads": [], "artifact": {"ok": True}}, usd)

    with lifecycle(scope).hold() as state:
        jobs = AssessmentJobs(
            scope,
            state.directory / "jobs",
            state.budget,
            lambda role, ceiling: Host(),
            state.should_stop,
            state.checkpoint,
        )
        jobs.execute(
            role="recon_scanner",
            selector=selector,
            instructions="trusted",
            context={},
            schema={"type": "object"},
            allowed_sources=frozenset(),
            validate=lambda a, r: None,
        )
    (receipt,) = (state.directory / "jobs").glob("*.receipt.json")
    return receipt


def _rewrite_accounting(scope, calls, spent):
    state = stored(scope)
    state["accounting"].update(calls=calls, spent_usd=spent)
    (scope.output / ".assessment-state.json").write_text(json.dumps(state))


@pytest.mark.parametrize(("selector", "calls", "spent"), [("one", 0, 0.0), ("one", 1, 0.0), ("renamed", 0, 0.02)])
def test_resume_rejects_accounting_below_accepted_receipts(scope, selector, calls, spent):
    _accept_job(scope, selector, usd=0.02)
    _rewrite_accounting(scope, calls, spent)
    with pytest.raises(ExchangeError, match="below its accepted job receipts"):
        with lifecycle(scope, resume=True).hold():
            pytest.fail("Lowered accounting must not refund accepted calls")


@pytest.mark.parametrize("change", ["unreadable", "foreign-scope", "renamed-job", "link"])
def test_resume_rejects_unreadable_or_foreign_receipts(scope, tmp_path, change):
    receipt = _accept_job(scope)
    document = json.loads(receipt.read_text())
    if change == "unreadable":
        receipt.write_text("{not json")
    elif change == "foreign-scope":
        document["scope_sha256"] = "0" * 64
        receipt.write_text(json.dumps(document))
    elif change == "renamed-job":
        receipt.rename(receipt.with_name("job-" + "f" * 24 + ".receipt.json"))
    else:
        outside = tmp_path / "outside.json"
        outside.write_text(json.dumps(document))
        receipt.unlink()
        receipt.symlink_to(outside)
    with pytest.raises(ExchangeError):
        with lifecycle(scope, resume=True).hold():
            pytest.fail("Unverifiable receipts must not resume")


def test_resume_accepts_accounting_that_retains_extra_reservations(scope):
    _accept_job(scope, usd=0.01)
    # A failed call's reservation stays in state without a receipt.
    _rewrite_accounting(scope, 3, 0.11)
    with lifecycle(scope, resume=True).hold() as resumed:
        assert resumed.budget.calls == 3 and resumed.budget.spent_usd == pytest.approx(0.11)


def _completed(scope, **changes):
    with lifecycle(scope, **changes).hold() as state:
        (scope.output / "threat-model.md").write_text("report\n")
        state.complete(["threat-model.md"])


@pytest.mark.parametrize("changes", [{}, {"runtime_sha256": "b" * 64}, {"configuration": {"stride_model": "sonnet"}}])
def test_a_new_scan_replaces_a_completed_run_and_carries_its_changelog(scope, changes):
    """REQ-017: a new scan needs no --rebuild and continues the replaced run's history."""
    with lifecycle(scope).hold() as state:
        (scope.output / "threat-model.yaml").write_text("changelog:\n- date: '2026-10-17'\n")
        state.complete(["threat-model.yaml"])
    with lifecycle(scope, **changes).hold() as fresh:
        assert fresh.state["status"] == "running"
        assert set(fresh.state["superseded"]) == {"threat-model.yaml"}
        assert json.loads(fresh.history_path.read_text()) == [{"date": "2026-10-17"}]


def test_rebuild_replaces_only_an_earlier_run_that_owns_every_file(scope):
    _completed(scope)
    with lifecycle(scope, runtime_sha256="b" * 64, replace=True).hold() as fresh:
        assert fresh.state["status"] == "running"
        assert set(fresh.state["superseded"]) == {"threat-model.md"}
        assert not (fresh.directory / "jobs").exists()
        assert fresh.history_path is None


@pytest.mark.parametrize("replace", [False, True])
def test_the_earlier_report_stays_until_a_new_run_completes(scope, replace):
    _completed(scope)
    with pytest.raises(RuntimeError):
        with lifecycle(scope, replace=replace).hold():
            raise RuntimeError("new scan fails")
    assert (scope.output / "threat-model.md").read_text() == "report\n"
    # The next attempt keeps it as well, and its completion removes what it did not overwrite.
    with lifecycle(scope, replace=replace).hold() as state:
        assert (scope.output / "threat-model.md").read_text() == "report\n"
        (scope.output / "threat-model.yaml").write_text("new: model\n")
        state.complete(["threat-model.yaml"])
    assert not (scope.output / "threat-model.md").exists()
    assert "superseded" not in stored(scope)


@pytest.mark.parametrize("replace", [True, False])
@pytest.mark.parametrize("extra", ["edited-report", "user-file"])
def test_rebuild_keeps_a_directory_with_edited_or_foreign_files(scope, extra, replace):
    _completed(scope)
    kept = scope.output / ("threat-model.md" if extra == "edited-report" else "notes.txt")
    kept.write_text("mine\n")
    with pytest.raises(ExchangeError, match=rf"did not write or that changed since \({re.escape(str(kept))}\)"):
        with lifecycle(scope, replace=replace).hold():
            pytest.fail("A new scan must not erase a user's file")
    assert kept.read_text() == "mine\n" and (scope.output / ".assessment-state.json").exists()


def _published_then_stopped(scope, text="new report\n"):
    """A run whose publication moved its report into place but stopped before `complete`."""
    with pytest.raises(RuntimeError):
        with lifecycle(scope).hold() as state:
            state.publishing({"threat-model.md": hashlib.sha256(text.encode()).hexdigest()})
            (scope.output / "threat-model.md").write_text(text)
            raise RuntimeError("stopped before complete")


@pytest.mark.parametrize("replace", [False, True])
def test_a_fresh_start_removes_what_an_unfinished_publication_moved_into_place(scope, replace):
    _published_then_stopped(scope)
    assert "publishing" in stored(scope) and stored(scope)["status"] == "failed"
    with lifecycle(scope, replace=replace).hold() as fresh:
        # The unfinished report never stands beside the new run as if complete.
        assert not (scope.output / "threat-model.md").exists()
        assert "publishing" not in fresh.state


def test_an_edited_unfinished_publication_is_kept_and_named(scope):
    _published_then_stopped(scope)
    (scope.output / "threat-model.md").write_text("mine\n")
    for replace in (False, True):
        with pytest.raises(ExchangeError, match=rf"\({re.escape(str(scope.output / 'threat-model.md'))}\)") as refused:
            with lifecycle(scope, replace=replace).hold():
                pytest.fail("A new scan must not erase an edited report")
        assert "--rebuild" not in str(refused.value)
        assert (scope.output / "threat-model.md").read_text() == "mine\n"


def test_an_edited_unfinished_publication_in_a_sole_checkout_stays_in_place(scope, tmp_path):
    reports = tmp_path / "frontend" / "docs" / "security"
    reports.mkdir(parents=True)
    sole = admit([str(tmp_path / "frontend")], str(reports), minimum=1)
    assert sole.output_in_checkout()
    _published_then_stopped(sole)
    (reports / "threat-model.md").write_text("mine\n")
    # MR-6: an edited deliverable is kept until publication overwrites it.
    with lifecycle(sole).hold() as fresh:
        assert fresh.state["status"] == "running"
    assert (reports / "threat-model.md").read_text() == "mine\n"


def test_resume_without_an_assessment_says_so(scope):
    with pytest.raises(ExchangeError, match="holds no assessment to resume; run without --resume"):
        with lifecycle(scope, resume=True).hold():
            pytest.fail("Nothing to resume")
    assert not (scope.output / ".assessment-state.json").exists()


def _accept_step(scope):
    jobs = scope.output / ".assessment-work" / "jobs"
    jobs.mkdir(parents=True, exist_ok=True)
    (jobs / "job-accepted.receipt.json").write_text("{}")


def _rewrite_state(scope, **fields):
    (scope.output / ".assessment-state.json").write_text(json.dumps({**stored(scope), **fields}))


def _restart_choice(scope, answers, budget=None):
    from types import SimpleNamespace

    from orchestrator.orchestration_controller import _assessment_restart_choice

    replies, shown = iter(answers), []
    choice = _assessment_restart_choice(
        SimpleNamespace(output=str(scope.output)),
        budget or AssessmentBudget(1.0, 0.05, 10, 60),
        readline=lambda: next(replies, ""),  # "" is end of input
        write=shown.append,
    )
    return choice, "".join(shown)


@pytest.mark.parametrize(
    ("answers", "expected"),
    [(["1\n"], "resume"), (["3\n"], "rebuild"), (["\n"], None), ([], None), (["x\n", "9\n", "4\n", "3\n"], None)],
)
def test_an_unfinished_run_asks_and_only_an_explicit_answer_resumes_or_rebuilds(scope, answers, expected):
    from orchestrator.orchestration_controller import _RESTART_CHOSEN

    with lifecycle(scope).hold():
        pass
    _accept_step(scope)
    choice, shown = _restart_choice(scope, answers)
    assert choice == expected
    assert f"An unfinished assessment is stored in {scope.output}" in shown
    assert "  Interrupted.\n  Started " in shown and "1 accepted step. Spent so far: USD 0.00." in shown
    assert "1  Continue it (--resume)" in shown and "3  Start from scratch (--rebuild)" in shown
    # Reused steps are charged to the new run, so the default says so.
    assert "their cost counts toward the new limit" in shown
    # The effect of the answer is confirmed; after end of input, which echoes no line end, on a line of its own.
    assert shown.endswith(("[2]: \n" if not answers else "[2]: ") + _RESTART_CHOSEN[expected] + "\n")


def test_the_question_shows_before_input_is_read_and_ignores_keys_typed_earlier(scope, monkeypatch):
    """The question reaches a terminal at once, and only an answer typed after it counts."""
    import termios
    from types import SimpleNamespace

    from orchestrator.orchestration_controller import _assessment_restart_choice

    with lifecycle(scope).hold():
        pass
    _accept_step(scope)
    events = []

    class Terminal:
        def write(self, text):
            events.append(("write", text))

        def flush(self):
            events.append(("flush",))

        def readline(self, limit):
            events.append(("read",))
            return "1\n"

    monkeypatch.setattr(sys, "stderr", Terminal())
    monkeypatch.setattr(sys, "stdin", Terminal())
    monkeypatch.setattr(termios, "tcflush", lambda stream, queue: events.append(("discard", queue)))
    choice = _assessment_restart_choice(SimpleNamespace(output=str(scope.output)), AssessmentBudget(1.0, 0.05, 10, 60))
    assert choice == "resume"
    asked = next(index for index, event in enumerate(events) if event[0] == "write" and event[1].startswith("Choose"))
    assert events[asked + 1 : asked + 4] == [("flush",), ("discard", termios.TCIFLUSH), ("read",)]


def test_the_question_omits_a_resume_that_cannot_succeed(scope):
    with lifecycle(scope).hold():
        pass
    _accept_step(scope)
    choice, shown = _restart_choice(scope, ["1\n", "1\n", "1\n"], budget=AssessmentBudget(2.0, 0.05, 10, 60))
    assert choice is None
    assert "1  Continue it: not available, the budget or time limits differ" in shown
    assert "--resume)" not in shown and "Choose 2 or 3 [2]:" in shown


def test_the_question_says_where_and_why_the_run_stopped(scope):
    error = TransportError("PRIVATE_PROVIDER_TEXT", reason="invalid_response_payload")
    error.assessment_role = "architecture_analyst"
    with pytest.raises(TransportError), lifecycle(scope).hold():
        raise error
    assert stored(scope)["stop"] == {"reason": "invalid_response_payload", "role": "architecture_analyst"}
    assert "PRIVATE_PROVIDER_TEXT" not in (scope.output / ".assessment-state.json").read_text()
    _accept_step(scope)
    _rewrite_state(scope, worked_seconds=146)
    _, shown = _restart_choice(scope, ["\n"])
    assert (
        "  Failed after 2 min in the architecture step: the model's final answer was invalid or ambiguous.\n" in shown
    )


def test_the_question_names_only_known_codes(scope):
    with lifecycle(scope).hold():
        pass
    _accept_step(scope)
    _rewrite_state(scope, status="failed", stop={"reason": "made_up_code", "role": "made_up_role"})
    _, shown = _restart_choice(scope, ["\n"])
    assert "  Failed.\n" in shown and "made_up" not in shown


def test_text_in_the_stop_codes_is_rejected_with_the_state(scope):
    with lifecycle(scope).hold():
        pass
    _accept_step(scope)
    _rewrite_state(scope, status="failed", stop={"reason": "\u001b[2Jsign in at https://example.test"})
    assert _restart_choice(scope, ["\n"]) == (None, "")


def test_a_run_that_died_is_not_shown_as_running(scope):
    with lifecycle(scope).hold():
        pass
    _accept_step(scope)
    _rewrite_state(scope, status="running", worked_seconds=600)
    _, shown = _restart_choice(scope, ["\n"])
    assert "  Ended unexpectedly after 10 min.\n" in shown and "Running" not in shown


def test_a_run_with_nothing_to_reuse_starts_without_a_question(scope):
    with pytest.raises(TransportError), lifecycle(scope).hold():
        raise TransportError("PRIVATE_PROVIDER_TEXT", reason="rate_limit")
    # The waiting "3" answers nothing, so it cannot start a rebuild.
    choice, shown = _restart_choice(scope, ["3\n"])
    assert choice is None
    assert shown == ""


def test_a_run_without_accepted_steps_but_with_history_asks_without_promising_reuse(scope):
    with lifecycle(scope).hold():
        pass
    (scope.output / ".assessment-work" / "history.json").write_text("[]")
    choice, shown = _restart_choice(scope, ["\n"])
    assert choice is None
    assert "0 accepted steps." in shown and "reus" not in shown
    assert "  2  Start a new run with this command's limits (default)\n" in shown
    assert "  3  Start from scratch (--rebuild): history is deleted\n" in shown
    assert shown.endswith("Starting a new run.\n")


def test_a_resumed_run_forgets_why_the_last_attempt_stopped(scope):
    with pytest.raises(TransportError), lifecycle(scope).hold():
        raise TransportError("PRIVATE_PROVIDER_TEXT", reason="rate_limit")
    assert stored(scope)["stop"] == {"reason": "rate_limit"}
    with lifecycle(scope, resume=True).hold():
        assert "stop" not in stored(scope)


def test_no_question_without_an_unfinished_run(scope):
    assert _restart_choice(scope, ["3\n"]) == (None, "")
    _completed(scope)
    assert _restart_choice(scope, ["3\n"]) == (None, "")


def test_held_lock_heartbeats_on_its_own_clock(scope, monkeypatch):
    monkeypatch.setattr(AssessmentState, "HEARTBEAT_SECONDS", 0.05)
    state = lifecycle(scope)
    with state.hold():
        assert acquire_lock._read_stale_after(state.lock) == AssessmentState.STALE_AFTER_SECONDS
        acquire_lock._write_lock(state.lock, os.getpid(), 1, state.state["run_id"])
        deadline = time.monotonic() + 5
        while acquire_lock._parse_lock(state.lock)[1] == 1 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert acquire_lock._parse_lock(state.lock)[1] > 1
        assert acquire_lock._read_stale_after(state.lock) == AssessmentState.STALE_AFTER_SECONDS
    assert not state.lock.exists()


def test_a_passing_heartbeat_failure_is_reported_once_and_the_heartbeat_goes_on(scope, monkeypatch, capsys):
    """A heartbeat that silently ended let another start take the live run's lock as stale."""
    monkeypatch.setattr(AssessmentState, "HEARTBEAT_SECONDS", 0.05)
    real = acquire_lock._write_lock
    failures = {"left": 3}

    def flaky(*args, **kwargs):
        if threading.current_thread() is not threading.main_thread() and failures["left"]:
            failures["left"] -= 1
            raise OSError("disk briefly unavailable")
        return real(*args, **kwargs)

    monkeypatch.setattr(acquire_lock, "_write_lock", flaky)
    state = lifecycle(scope)
    with state.hold():
        acquire_lock._write_lock(state.lock, os.getpid(), 1, state.state["run_id"])
        deadline = time.monotonic() + 5
        while acquire_lock._parse_lock(state.lock)[1] == 1 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert failures["left"] == 0
        assert acquire_lock._parse_lock(state.lock)[1] > 1
    warnings = [line for line in capsys.readouterr().err.splitlines() if "heartbeat" in line]
    assert warnings == ["⚠ assessment heartbeat could not save progress, retrying: OSError"]


def test_a_heartbeat_never_saves_a_half_completed_state(scope, monkeypatch):
    """Completion changes several fields; the heartbeat thread must see all of them or none."""
    monkeypatch.setattr(AssessmentState, "HEARTBEAT_SECONDS", 0.01)
    from runtime import assessment_state as module

    seen = []
    original = module.atomic_write_json

    def record(path, value, *args, **kwargs):
        if value.get("status") == "complete" or value.get("deliverables"):
            seen.append((value.get("status"), bool(value.get("deliverables"))))
        return original(path, value, *args, **kwargs)

    monkeypatch.setattr(module, "atomic_write_json", record)
    state = lifecycle(scope)
    with state.hold():
        (scope.output / "threat-model.md").write_text("report\n")
        unchanged = state._unchanged

        def slow_unchanged(*args, **kwargs):
            time.sleep(0.1)  # heartbeats are due meanwhile
            return unchanged(*args, **kwargs)

        monkeypatch.setattr(state, "_unchanged", slow_unchanged)
        state.complete(["threat-model.md"])
    assert seen and all(entry == ("complete", True) for entry in seen)


def test_a_heartbeat_still_writing_finishes_before_the_lock_is_released(scope, monkeypatch):
    """Otherwise its write recreates the released lock, or a process exit leaves its staging file."""
    monkeypatch.setattr(AssessmentState, "HEARTBEAT_SECONDS", 0.05)
    real = acquire_lock._write_lock
    writing, heartbeats = threading.Event(), []

    def slow_heartbeat(*args, **kwargs):
        if threading.current_thread() is not threading.main_thread() and state.state["status"] == "complete":
            heartbeats.append(threading.current_thread())
            writing.set()
            time.sleep(0.3)
        return real(*args, **kwargs)

    monkeypatch.setattr(acquire_lock, "_write_lock", slow_heartbeat)
    state = lifecycle(scope)
    with state.hold():
        (scope.output / "threat-model.md").write_text("report\n")
        state.complete(["threat-model.md"])
        assert writing.wait(5)
    heartbeats[0].join(5)
    assert not state.lock.exists()
    assert not [path.name for path in scope.output.iterdir() if acquire_lock.is_staged_lock(path.name, state.lock.name)]


@pytest.mark.parametrize("request_kind", ["this-run", "other-run", "link"])
def test_a_stop_request_reaches_the_run_at_its_next_checkpoint(scope, tmp_path, request_kind):
    """`assess-stop` cannot signal a run in another PID namespace; the run reads its request instead."""
    state = lifecycle(scope)
    stop = scope.output / STOP_NAME
    with pytest.raises(HostCancelled), state.hold():
        run_id = state.state["run_id"]
        if request_kind == "this-run":
            stop.write_text(run_id + "\n")
        elif request_kind == "other-run":
            stop.write_text("assessment-other\n")
        else:
            (tmp_path / "elsewhere").write_text(run_id + "\n")
            stop.symlink_to(tmp_path / "elsewhere")
        state.checkpoint()
        # Only a request naming this run, in a regular file, stops it.
        assert state.cancelled is (request_kind == "this-run")
        raise HostCancelled("stopped")
    # A consumed request never stops the next run; another run's request is not this run's to remove.
    assert {"this-run": not stop.exists(), "other-run": stop.is_file(), "link": stop.is_symlink()}[request_kind]


def test_subscription_state_resume_and_monetary_tampering(scope):
    def subscription_state(**kwargs):
        return lifecycle(
            scope,
            configuration={
                "operator_profile": {
                    "schema_version": 1,
                    "definition_sha256": "a" * 64,
                    "models": {},
                    "adapter": "codex-cli",
                }
            },
            budget=AssessmentBudget(None, None, 10, 60, spent_usd=None, subscription=True),
            **kwargs,
        )

    state = subscription_state()
    with state.hold():
        state.budget.calls = 2
        state.checkpoint()
        document = stored(scope)
        assert document["schema_version"] == 2
        assert document["accounting"]["spent_usd"] is None
        assert document["identity"]["limits"]["max_usd"] is None
        with pytest.raises(ExchangeError, match="increase"):
            state.approve_budget_increase(50)
    resumed = subscription_state(resume=True)
    with resumed.hold():
        assert resumed.budget.calls == 2 and resumed.budget.spent_usd is None
    document = stored(scope)
    document["accounting"]["spent_usd"] = 0
    (scope.output / ".assessment-state.json").write_text(json.dumps(document))
    with pytest.raises(ExchangeError, match="contract"), subscription_state(resume=True).hold():
        pass


def test_a_new_run_that_cannot_write_its_state_leaves_the_earlier_run_usable(scope, monkeypatch):
    from runtime import assessment_state

    first, _, _ = _interrupted_with_two_jobs(scope)
    real = assessment_state.atomic_write_json

    def disk_full(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(assessment_state, "atomic_write_json", disk_full)
    with pytest.raises(OSError):
        with lifecycle(scope, configuration={"stride_model": "sonnet"}).hold():
            pass
    monkeypatch.setattr(assessment_state, "atomic_write_json", real)
    assert stored(scope)["run_id"] == first.state["run_id"]
    with lifecycle(scope, configuration={"stride_model": "sonnet"}).hold() as again:
        assert again.state["run_id"] != first.state["run_id"]


def test_a_killed_run_leaves_a_stop_request_and_temp_files_that_do_not_block_a_new_run(scope):
    first, _, _ = _interrupted_with_two_jobs(scope)
    (scope.output / STOP_NAME).write_text(first.state["run_id"] + "\n")
    (scope.output / ".assessment-state.json.tmp-abc123").write_text("{")
    # The lock's staging file, left when the process ended between writing and renaming it.
    (scope.output / "..appsec-lock.3608647.136667391393792.tmp").write_text("1\n1\n")
    with lifecycle(scope, configuration={"stride_model": "sonnet"}).hold() as taken:
        assert taken.state["run_id"] != first.state["run_id"]
    (scope.output / "notes.txt").write_text("mine")
    with pytest.raises(ExchangeError, match="notes.txt"):
        with lifecycle(scope, replace=True).hold():
            pass


def test_a_takeover_blocked_by_a_foreign_file_names_its_path_and_the_new_run(scope):
    _interrupted_with_two_jobs(scope)
    (scope.output / "notes.txt").write_text("mine")
    with pytest.raises(ExchangeError) as refused:
        with lifecycle(scope, configuration={"stride_model": "sonnet"}).hold():
            pytest.fail("A foreign file must block the takeover")
    message = str(refused.value)
    assert f"({scope.output / 'notes.txt'}). Move those files, then run the same command without --resume" in message
    assert "accepted so far" in message
    assert (scope.output / "notes.txt").read_text() == "mine"
