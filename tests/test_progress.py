"""The run's progress on the console in the look of AppSec Analyzer: one grid line per finding bound,
step, refused step and stopping limit; a live status line only on a terminal and a heartbeat off it;
no escape sequence from the assessment or the model and no credential value on the console
(VER-005, VER-016, VER-017)."""

from __future__ import annotations

import io
import os
import re
import sys
from types import SimpleNamespace

import pytest
import yaml

from appsec_verifier import cli
from appsec_verifier.agent import AgentProbe
from appsec_verifier.limits import Limits, RunBudget
from appsec_verifier.loader import FindingPlan
from appsec_verifier.progress import ParallelProgress, RunProgress, _StatusGuard, duration, short_model
from appsec_verifier.scope import ScopeGuard
from appsec_verifier.verify.probes import ProbeContext, ProbeRegistry, ProbeResult
from appsec_verifier.verify.runner import run_verification

HOSTILE = "\x1b]0;pwned\x07\x1b[2J"
SGR = re.compile(r"\x1b\[[0-9;]*m")


class Tty(io.StringIO):
    def isatty(self):
        return True


class Clock:
    def __init__(self):
        self.now = 1_800_000_000.0

    def __call__(self):
        return self.now


@pytest.fixture(autouse=True)
def slow_ticker(monkeypatch):
    """The tests call `tick` themselves; the background ticker must not draw in between."""
    monkeypatch.setattr(RunProgress, "TICK_SECONDS", 3600)
    monkeypatch.setattr(RunProgress, "HEARTBEAT_SECONDS", 120)


def _plan(id="T-1", cls="access-control", title="Basket of another user readable", status="dynamic"):
    return FindingPlan(id=id, cwe="CWE-639", severity="high", title=title, match_key="a.ts|CWE-639",
                       instance="a.ts:1", status=status, cls=cls, reason="r")


def _rows(stream) -> list[str]:
    return stream.getvalue().splitlines()


def _unruled(rows: list[str]) -> list[str]:
    """The rows without the line under a category's heading (VER-026)."""
    return [row for row in rows if not re.fullmatch(r"─+", row)]


def test_durations_read_like_the_analyzer():
    assert [duration(s) for s in (0, 45, 185, 3725)] == ["0s", "45s", "3m05s", "1h02m"]


def test_time_left_counts_down_while_a_run_goes_on_rather_than_up():
    """ETA is the mean time of the finished runs for each run still to come, less what the run under test has
    already used; it held elapsed / done, which grew with every second of the run under test."""
    clock = Clock()
    start = clock.now
    progress = RunProgress(io.StringIO(), model="m", timing=lambda: (clock.now - start, 7200), clock=clock, env={})
    progress.begin([_plan("T-1"), _plan("T-2"), _plan("T-3"), _plan("T-4"), _plan("T-5")])
    progress.finding(_plan("T-1"))
    clock.now += 600
    progress.finished(_plan("T-1"), ProbeResult(verdict="inconclusive"))
    progress.finding(_plan("T-2"))
    assert progress._run(clock.now)[2] == "~40m"
    clock.now += 240
    assert progress._run(clock.now)[2] == "~36m"            # the run under test has used 4 of its 10 minutes
    clock.now += 600
    assert progress._run(clock.now)[2] == "~30m"            # it outlasts the mean: the three after it remain
    progress.finished(_plan("T-2"), ProbeResult(verdict="inconclusive"))  # 14 minutes, a mean of 12
    assert progress._run(clock.now)[2] == "~36m"
    progress.close()


@pytest.mark.parametrize("detail", ["compact", "verbose", "quiet"])
def test_estimate_excludes_preflight_and_warns_once_without_capping_at_the_budget(detail):
    clock, out = Clock(), io.StringIO()
    budget = RunBudget(Limits(max_duration_s=1800), clock=clock)
    clock.now += 7
    progress = RunProgress(out, clock=clock, env={}, detail=detail,
                           timing=lambda: (clock() - budget.start, budget.remaining_time()))
    plans = [_plan(f"T-{i}") for i in range(5)]
    progress.begin(plans)
    assert progress._run(clock()) == ("0%", "7s", "", "29m53s")
    for plan in plans[:2]:
        progress.finding(plan)
        clock.now += 600
        progress.finished(plan, ProbeResult(verdict="inconclusive", rationale="no proof"))
    assert out.getvalue().count("exceeds the remaining time budget") == 1
    assert "40m00s" in out.getvalue() and "19m53s" in out.getvalue()
    assert progress._run(clock()) == ("40%", "20m07s", "~30m", "9m53s")
    clock.now += 548
    assert progress._run(clock()) == ("40%", "29m15s", "~20m", "45s")
    clock.now += 45
    assert progress._run(clock()) == ("40%", "30m00s", "~20m", "0s")
    progress.finding(plans[2], agent=False)
    assert progress._run(clock()) == ("40%", "30m00s", "", "0s")
    progress.close()


def test_buffered_parallel_entries_keep_their_budget_at_event_time():
    from appsec_verifier.progress import ParallelProgress

    clock, out = Clock(), io.StringIO()
    start = clock()
    inner = RunProgress(out, clock=clock, env={}, timing=lambda: (clock() - start, 120 - (clock() - start)))
    progress = ParallelProgress(inner)
    plan = _plan()
    progress.begin([plan, _plan("T-2")])
    progress.start_unit()
    with inner.paused():
        clock.now += 20
        progress.finding(plan)
        clock.now += 40
        progress.finished(plan, ProbeResult(verdict="inconclusive", rationale="no proof"))
        clock.now += 30
    progress.end_unit()
    inner.close()
    assert next(row for row in _rows(out) if " start " in row).split()[5:7] == ["20s", "1m40s"]
    assert next(row for row in _rows(out) if " done " in row).split()[5:8] == ["1m00s", "~1m", "1m00s"]
    assert "exceeds the remaining time budget" not in out.getvalue()


def test_off_a_terminal_each_event_is_one_plain_grid_line():
    out, clock = io.StringIO(), Clock()
    start = clock.now
    progress = RunProgress(out, model="claude-sonnet-5-5", clock=clock, env={},
                           timing=lambda: (clock.now - start, 1740 - (clock.now - start)))
    progress.begin([_plan(), _plan("T-2")])
    progress.finding(_plan())
    clock.now += 20
    progress.step({"step": 1, "tool": "http_request", "args": {"method": "GET", "path": "/rest/basket/2",
                                                                "role": "alice"},
                   "result": {"status": 200, "length": 512}})
    clock.now += 40
    progress.step({"step": 2, "verdict": "confirmed"})
    result = ProbeResult(verdict="confirmed", confidence="high", rationale="a read b",
                         proof={"checked": True, "steps": [1, 2]})
    progress.agent_finished(_plan(), result)
    progress.finished(_plan(), result)
    progress.close()
    header, gap, heading, start, agent, step, finished, proof, done, footer = _unruled(_rows(out))[1:]
    assert header.split() == ["TIME", "FINDING", "EVENT", "PROGRESS", "ELAPSED", "ETA", "BUDGET", "DETAIL"]
    # VER-026: the category stands before its findings, and after them what they showed and the time it took.
    assert gap == "" and heading == "Access control: testing 2 findings"
    assert footer == "Access control: 1 of 1 verified · 1m00s"
    assert start.split()[1:7] == ["1/2", "T-1", "start", "0%", "0s", "29m00s"]
    assert start.endswith("Basket of another user readable · high")
    assert agent.split()[3] == "agent" and agent.endswith("▶ test agent started · Sonnet 5.5 · no identities")
    assert step.endswith("step 1 · Sending a request to the target · GET /rest/basket/2 as alice → 200 · 512 B")
    assert finished.split()[3] == "agent" and finished.endswith("■ test agent finished · 2 steps · 1m00s")
    assert proof.split()[3] == "result"
    assert proof.endswith("✓ verified: access differs between identities · steps 1, 2")
    assert done.split()[1:8] == ["1/2", "T-1", "done", "50%", "1m00s", "~1m", "28m00s"]
    assert done.endswith("● verified (high) · 1m00s · a read b")
    assert "\x1b" not in out.getvalue()


def test_the_proof_line_names_the_form_and_a_qa_objection_has_its_own_line():
    """T-058 (run 133): the comparison without credentials is not "access differs between identities", and the
    technical QA's record, which has no step number, shows its first objection instead of "step None"."""
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={})
    progress.begin([_plan()])
    progress.finding(_plan())
    progress.step({"step": None, "tool": "technical_review", "note": "Technical QA: needs-attention",
                   "result": {"status": "needs-attention", "issues": [
                       {"code": "interpretation", "detail": "jwt.pub is a public key.", "question": "?"}]}})
    result = ProbeResult(verdict="confirmed", confidence="medium", rationale="served",
                         proof={"checked": True, "steps": [4, 5, 6], "form": "comparison-without-credentials"})
    progress.agent_finished(_plan(), result)
    progress.close()
    text = "\n".join(_rows(out))
    assert "step None" not in text
    assert "Technical QA: needs-attention · jwt.pub is a public key." in text
    assert "✓ verified: same answer without credentials, unlike a random path · steps 4, 5, 6" in text


@pytest.mark.parametrize("verdict, shown", [("blocked-by-control", "the application refused the attack"),
                                            ("not-reproducible", "the attack showed no effect")])
def test_a_checked_negative_verdict_says_its_proof_was_checked_in_grey(monkeypatch, verdict, shown):
    """Run 162 showed "✗ no proof" in yellow above a blocked verdict whose proof the Verifier had checked (VER-013): the
    proof line says it was checked and what the refusal showed, in the grey of a result not verified."""
    monkeypatch.setenv("COLUMNS", "400")
    out = Tty()
    progress = RunProgress(out, clock=Clock(), env={}, live=False)
    st = progress.st
    progress.begin([_plan()])
    progress.finding(_plan())
    result = ProbeResult(verdict=verdict, rationale="bob got 403 for every basket", proof={"checked": True,
                                                                                         "steps": [2, 3]})
    progress.agent_finished(_plan(), result)
    proof = _rows(out)[-1]
    assert SGR.sub("", proof).endswith(f"✓ not verified: {shown} · steps 2, 3") and "undecided" not in proof
    assert st("✓ not verified", "muted", "bold") in proof and st("result ", "muted") in proof


def test_a_plan_that_raises_the_step_bound_says_so():
    """VER-015: a first plan whose proof needs more steps than are left raises the bound; the plan line names it, so
    a later step past the announced bound is no surprise."""
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={})
    progress.begin([_plan()])
    progress.finding(_plan())
    progress.step({"step": 7, "tool": "plan_test", "args": {"path": "/api/Cards/:id"},
                   "result": {"accepted": True, "max_steps": 16}})
    progress.close()
    assert "test plan · /api/Cards/:id · ≤16 steps" in " ".join(out.getvalue().split())


def test_a_stopped_technical_qa_says_why():
    """Runs 154, 156 and 159 showed "Technical QA: stopped" without the reason: a model call that failed."""
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={})
    progress.begin([_plan()])
    progress.finding(_plan())
    progress.step({"step": None, "tool": "technical_review", "note": "Technical QA: stopped",
                   "result": {"status": "stopped", "issues": [],
                              "reason": "Technical QA stopped: Claude CLI call failed: model_refused (exit 1)."}})
    progress.close()
    assert "Technical QA stopped: Claude CLI call failed: model_refused (exit 1)." in " ".join(out.getvalue().split())


def test_the_start_line_names_the_requests_and_the_verdict_colour_is_seen_from_the_finding(monkeypatch):
    from appsec_verifier.endpoints import Endpoint

    monkeypatch.setenv("COLUMNS", "400")
    out = Tty()
    progress = RunProgress(out, clock=Clock(), env={"FORCE_COLOR": "1"}, live=False)
    st = progress.st
    plan = _plan()
    plan.endpoints = (Endpoint("GET", "/rest/basket/:id", True), Endpoint("PUT", "/a", None),
                      Endpoint("GET", "/b", None))
    progress.begin([plan])
    progress.finding(plan)
    title, facts, agent = _rows(out)[-3:]
    assert SGR.sub("", title).endswith("  Basket of another user readable") and st(plan.title, "bold") in title
    assert SGR.sub("", facts).strip() == "high · GET /rest/basket/:id (login), PUT /a"
    plain = SGR.sub("", agent)
    assert plain.split()[3] == "agent" and plain.endswith("▶ test agent started · no identities")
    assert st("▶ test agent started", "agent", "bold") in agent
    assert facts.startswith(" " * len(SGR.sub("", title).split("Basket")[0])) and st("high", "high") in facts
    assert st("1/1 T-1", "bold") in title and st("1/1 T-1", "accent", "bold") not in out.getvalue()


    # As the report's squares (VER-013): red verified, grey not verified by the tested requests, yellow undecided.
    for verdict, label, role in (("confirmed", "● verified", "critical"),
                                 ("not-reproducible", "○ not verified: not reproduced", "muted"),
                                 ("blocked-by-control", "⊘ not verified: blocked by a control", "muted"),
                                 ("inconclusive", "? undecided", "warn")):
        progress.finished(plan, ProbeResult(verdict=verdict))
        done = next(row for row in reversed(_rows(out)) if SGR.sub("", row).split()[3:4] == ["done"])
        assert st(label, role, "bold") in done, verdict


def test_a_variant_line_names_its_own_key_and_request_so_siblings_differ():
    from dataclasses import replace

    from appsec_verifier.endpoints import Endpoint
    out = Tty()
    progress = RunProgress(out, clock=Clock(), live=False)
    finding = _plan(cls="xss", title="Sanitizer bypass")
    finding.endpoints = (Endpoint("GET", "/api/Feedbacks", None),)
    plans = [replace(finding, variant_id=f"variant-00{i}",
                     verification_context={"variants": [{"id": f"variant-00{i}", "request": {"method": m, "path": p}}]})
             for i, (m, p) in enumerate((("GET", "/api/Feedbacks"), ("POST", "/api/Feedbacks")), start=1)]
    progress.begin(plans)
    for plan in plans:
        progress.finding(plan)
    facts = [SGR.sub("", r).rstrip() for r in _rows(out) if "variant-00" in r]
    assert facts[0].endswith("variant-001 · GET /api/Feedbacks")
    assert facts[1].endswith("variant-002 · POST /api/Feedbacks")      # a sibling reads differently


@pytest.mark.parametrize("model, short", [("claude-sonnet-5-5", "Sonnet 5.5"), ("claude-opus-4-1-20250805", "Opus 4.1"),
                                          ("haiku", "Haiku"), ("claude-fable-5-1", "Fable 5.1"),
                                          ("gpt-5.1-codex", "gpt-5.1-codex")])
def test_models_are_named_in_the_short_form_of_the_analyzer(model, short):
    assert short_model(model) == short


def test_the_start_entry_names_the_agent_its_step_budget_and_what_it_may_use(monkeypatch):
    monkeypatch.setenv("COLUMNS", "400")
    monkeypatch.setattr(RunProgress, "MAX_COLUMNS", 400)
    out, clock = Tty(), Clock()
    progress = RunProgress(out, model="claude-sonnet-4-5-20250929", runtime="Claude CLI", max_steps=12,
                           roles=["alice", "bob"], source=True, clock=clock, env={}, live=False)
    progress.begin([_plan(), _plan("T-2")])
    progress.finding(_plan())
    row = SGR.sub("", _rows(out)[-1])
    assert row.split()[3] == "agent" and row.endswith("▶ test agent started · Sonnet 4.5 via Claude CLI · ≤12 steps · "
                                                      "identities alice, bob · source code")
    progress.activity(1, 12)
    assert progress._activity == "step 1/12 · Sonnet 4.5 plans"         # what the status line shows
    progress.finding(_plan("T-2"), agent=False)     # stopped by an earlier run-wide limit: no agent starts
    assert SGR.sub("", _rows(out)[-1]).strip() == "high"


def test_a_finding_an_earlier_run_wide_limit_stopped_is_shown_without_an_agent():
    class Probe:
        cls = "access-control"

        def run(self, ctx):
            return ProbeResult(verdict="inconclusive", limits_hit="requests")

    recorder = Recorder()
    scope = {"base_url": "https://app.example.com", "hosts": ["app.example.com"]}
    run_verification(assessment_path="a.yaml", scope=scope, scope_path="s.yaml", plans=[_plan("T-1"), _plan("T-2")],
                     limits=Limits(), identities=[], registry=ProbeRegistry({"access-control": Probe()}),
                     verifier_version="t", target_base=scope["base_url"], authorization={}, progress=recorder)
    assert [event[:3] for event in recorder.events] == [
                               ("begin", ["T-1", "T-2"]), ("finding", "T-1"), ("agent finished", "T-1", "inconclusive"),
                               ("finished", "T-1", "inconclusive"),
                               ("finding", "T-2", "no agent"), ("finished", "T-2", "not-attempted")]


def test_a_step_line_shows_the_agent_note_the_payload_and_the_model_time(monkeypatch):
    monkeypatch.setenv("COLUMNS", "400")
    out, clock = io.StringIO(), Clock()
    progress = RunProgress(out, model="m", clock=clock, env={})
    progress.begin([_plan()])
    progress.finding(_plan())
    progress.activity(1, 12)
    clock.now += 14
    args = {"method": "POST", "path": "/rest/user/login", "params": {"q": "x'--"}, "json": {"email": "a'--"}}
    progress.activity(1, 12, "http_request", args)
    progress.step({"step": 1, "tool": "http_request", "args": args, "note": "login bypass with a quote",
                   "result": {"status": 500, "length": 90}})
    assert _rows(out)[-1].endswith("step 1 · login bypass with a quote · POST /rest/user/login?q=x'-- "
                                   '{"email":"a\'--"} → 500 · 90 B · model 14s')
    progress.step({"step": 2, "tool": "http_request", "args": args,
                   "result": {"status": 500, "length": None, "body_withheld": True}})
    assert "→ 500 · body withheld" in _rows(out)[-1]          # no size of the notice that stands in for it



def test_each_screenshot_of_a_finding_is_named_with_its_path_under_the_done_line():
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={}, out_dir="verification")
    progress.begin([_plan()])
    progress.finding(_plan())
    evidence = [{"kind": "browser-event", "path": "evidence/T-1-xss-1.json"},
                {"kind": "screenshot", "path": "evidence/T-1-xss-1.png"},
                {"kind": "har", "path": "evidence/T-1-poc.har"},
                {"kind": "screenshot", "path": "evidence/T-1-exchange-1.png"}]
    progress.finished(_plan(), ProbeResult(verdict="confirmed", evidence=evidence, proof={"checked": True}))
    rows = _rows(out)[-3:]
    assert rows[0].split()[3] == "done"
    assert [r.split()[3] for r in rows[1:]] == ["img", "img"]          # no green "proof" under the result (VER-013)
    assert rows[1].endswith("screenshot verification/evidence/T-1-xss-1.png")
    assert rows[2].endswith("screenshot verification/evidence/T-1-exchange-1.png")


@pytest.mark.parametrize("verdict, proof", [
    ("inconclusive", {"checked": False, "missing": ["the browser did not complete an execution attempt"]}),
    ("inconclusive", None),
])
def test_a_screenshot_without_a_checked_proof_is_no_proof_line(verdict, proof):
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={}, out_dir="verification")
    progress.begin([_plan()])
    progress.finding(_plan())
    evidence = [{"kind": "screenshot", "path": "evidence/T-1-exchange-1.png"}]
    progress.finished(_plan(), ProbeResult(verdict=verdict, evidence=evidence, proof=proof))
    assert _rows(out)[-1].split()[3] == "img"


def test_refused_steps_and_limits_need_attention_and_the_done_line_names_the_limit_to_raise():
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={})
    progress.begin([_plan()])
    progress.finding(_plan())
    progress.step({"step": 1, "refused": "unknown action 'fetch_url'", "proposal": "{}"})
    progress.step({"step": 2, "tool": "http_request", "args": {"path": "/a"}, "stopped": "requests",
                   "reason": "request cap 1 exceeded"})
    result = ProbeResult(verdict="inconclusive", rationale="stopped by limit: request cap", limits_hit="requests")
    progress.agent_finished(_plan(), result)
    progress.finished(_plan(), result)
    rows = _unruled(_rows(out))[6:]
    assert rows[0].split()[3] == "↻" and rows[0].endswith("step 1 · refused: unknown action 'fetch_url'")
    assert rows[1].split()[3] == "⚠"
    assert rows[1].endswith("step 2 · GET /a · stopped by limit: request cap 1 exceeded")
    assert rows[2].endswith("■ test agent finished · 2 steps · 0s")
    assert rows[3].split()[3] == "result" and rows[3].endswith("✗ undecided: stopped by the requests limit")
    assert rows[4].endswith("? undecided · 0s · Limit reached: the run's requests to the target; raise them with "
                            "--max-requests.")


def test_a_test_agent_that_made_no_progress_is_shown_as_stopped_with_its_last_failure():
    """A stop after failed actions is no budget: the ⚠ row says stopped and names the last failure, the proof
    row says the agent made no progress (VER-036)."""
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={})
    progress.begin([_plan()])
    progress.finding(_plan())
    reason = "three actions in a row failed without a usable observation; the last: plan_test: no placeholder"
    progress.step({"step": 8, "stopped": "stagnation", "reason": reason})
    result = ProbeResult(verdict="inconclusive", rationale="stopped: " + reason, limits_hit="stagnation")
    progress.agent_finished(_plan(), result)
    progress.finished(_plan(), result)
    rows = [" ".join(row.split()) for row in _unruled(_rows(out))[6:]]
    assert rows[0].endswith("step 8 · stopped: " + reason) and "by limit" not in rows[0]
    assert rows[2].endswith("✗ undecided: the test agent made no progress and was stopped")
    assert rows[3].endswith("? undecided · 0s · Agent stuck: the Verifier refused its steps repeatedly, the last a "
                            "test plan the Verifier refused. A new run may get further.")


def test_an_inconclusive_finding_says_why_when_nothing_above_did():
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={})
    progress.begin([_plan()])
    progress.finding(_plan())
    progress.finished(_plan(), ProbeResult(verdict="inconclusive", rationale="claude call failed: no answer"))
    assert _rows(out)[-1].endswith("? undecided · 0s · Agent's assessment: claude call failed: no answer.")


@pytest.mark.parametrize("result, why, done", [
    # A claimed confirmation the proof check refused: what it missed, not the agent's claim.
    (ProbeResult(verdict="inconclusive",
                 rationale="indicative, not proven: no executed browser_check. Agent's claim: x",
                 proof={"checked": False, "contract": 3, "missing": ["no executed browser_check"]}),
     "no executed browser_check", "No proof: the agent's confirmation failed the proof check: no executed "
                                  "browser_check."),
    (ProbeResult(verdict="inconclusive", rationale="probe failed: KeyError"), "probe failed: KeyError",
     "Verifier error: the test stopped on an internal error (KeyError); failed-findings.json in the run directory "
     "has the details."),
    (ProbeResult(verdict="inconclusive"), "no verdict",
     "No proof: the test agent ended without a proof the Verifier could check."),
])
def test_without_a_checked_proof_the_proof_entry_says_why_and_the_done_line_says_it_by_kind(monkeypatch, result, why,
                                                                                            done):
    monkeypatch.setenv("COLUMNS", "400")
    out = Tty()
    progress = RunProgress(out, clock=Clock(), env={}, live=False)
    st = progress.st
    progress.begin([_plan()])
    progress.finding(_plan())
    progress.agent_finished(_plan(), result)
    proof = _rows(out)[-1]
    assert SGR.sub("", proof).split()[3] == "result" and SGR.sub("", proof).endswith(f"✗ undecided: {why}")
    assert st("✗ undecided", "warn", "bold") in proof and st(f": {why}", "warn") in proof
    assert st("result ", "warn") in proof                     # the event in the warning colour, not green
    progress.finished(_plan(), result)
    rows = [SGR.sub("", row) for row in _rows(out)]
    at = max(n for n, row in enumerate(rows) if row.split()[3:4] == ["done"])
    assert rows[at].endswith(" · 0s")
    if done:            # on a terminal under the done line, continued under its column
        assert " ".join(" ".join(rows[at + 1:]).split()) == done
    else:
        assert at == len(rows) - 1 and why not in rows[at]


@pytest.mark.parametrize("cls, shown", [("xss", "script executed in the browser"),
                                        ("path-traversal", "marker file read"),
                                        ("ssrf", "the target called the Verifier's listener")])
def test_a_checked_proof_stands_out_with_what_it_showed(monkeypatch, cls, shown):
    monkeypatch.setenv("COLUMNS", "400")
    out = Tty()
    progress = RunProgress(out, clock=Clock(), env={}, live=False)
    st = progress.st
    plan = _plan(cls=cls)
    progress.begin([plan])
    progress.finding(plan)
    result = ProbeResult(verdict="confirmed", confidence="high", rationale="why", proof={"checked": True, "steps": [4]})
    progress.agent_finished(plan, result)
    proof = _rows(out)[-1]
    assert SGR.sub("", proof).endswith(f"✓ verified: {shown} · step 4")
    assert st("✓ verified", "critical", "bold") in proof and st("result ", "critical") in proof   # VER-013
    progress.finished(plan, result)
    assert st("● verified (high)", "critical", "bold") in _rows(out)[-2] and _rows(out)[-1].strip() == "why"


def test_a_proof_the_check_sent_back_to_the_agent_says_why(monkeypatch):
    monkeypatch.setenv("COLUMNS", "400")
    monkeypatch.setattr(RunProgress, "MAX_COLUMNS", 400)
    out, spent = Tty(), [0.10]
    redact = lambda v: yaml.safe_load(yaml.safe_dump(v).replace("s3cret", "[redacted]"))  # noqa: E731
    progress = RunProgress(out, clock=Clock(), env={}, live=False, redact=redact, spent=lambda: spent[0],
                           cost_limit=10.0)
    st = progress.st
    progress.begin([_plan()])
    progress.finding(_plan())
    spent[0] = 0.13
    progress.step({"step": 3, "tool": "proof_feedback",
                   "result": {"status": "insufficient", "remaining_steps": 4,
                              "missing": [f"step 1 precedes the plan in step 2 and must be repeated s3cret{HOSTILE}"]}})
    row = _rows(out)[-1]
    assert SGR.sub("", row).split()[3] == "check"
    assert SGR.sub("", row).endswith("step 3 · ✗ verdict not accepted: step 1 precedes the plan in step 2 and must be "
                                     "repeated [redacted]]0;pwned[2J · back to the agent · run $0.13")
    assert st("✗ verdict not accepted", "warn", "bold") in row and "s3cret" not in row
    assert "\x1b" not in SGR.sub("", row) and "\x07" not in row


def test_a_result_a_proof_needs_is_highlighted_in_its_step(monkeypatch):
    monkeypatch.setenv("COLUMNS", "400")
    out = Tty()
    progress = RunProgress(out, clock=Clock(), env={}, live=False)
    st = progress.st
    progress.begin([_plan(cls="xss")])
    progress.finding(_plan(cls="xss"))
    progress.step({"step": 1, "tool": "browser_check", "args": {"path": "/#/search?q=x"}, "result": {"executed": True}})
    assert st("script executed", "critical", "bold") in _rows(out)[-2]   # on the step's first row, after what it does
    progress.step({"step": 2, "tool": "http_request", "args": {"path": "/f"},
                   "result": {"status": 200, "marker_read": True, "callback_hit": True}})
    assert (st("marker file read", "critical", "bold") in _rows(out)[-2]
            and st("callback hit", "critical", "bold") in _rows(out)[-2])
    progress.step({"step": 3, "tool": "browser_check", "args": {"path": "/#/search?q=y"},
                   "result": {"executed": False}})
    assert SGR.sub("", _rows(out)[-2]).endswith("step 3 · Opening the page in the proof browser → no script executed")
    assert st("no script executed", "critical", "bold") not in _rows(out)[-2]
    assert _rows(out)[-1].strip() == st("browser /#/search?q=y", "muted")       # the technical row, grey


_BOOLEAN_PLAN = {"kind": "boolean", "path": "/brute/", "method": "GET", "input_location": "query",
                 "input_name": "username", "baseline": "admin", "sql_template": "admin' AND {{predicate}} -- -"}
_BOOLEAN_CONTROLS = (("baseline", "admin", 4399), ("true", "admin' AND (1=1) -- -", 4463),
                     ("false", "admin' AND (1=2) -- -", 4399), ("true, second pair", "admin' AND (2<>1) -- -", 4463),
                     ("false, second pair", "admin' AND (2<>2) -- -", 4399))


def _experiment(progress, plan, controls, *, first=5, role="account-2", feedback=None):
    """The records agent/loop.py logs for an accepted plan: the plan, its controls, then the check's feedback."""
    progress.step({"step": first - 1, "tool": "plan_test", "args": plan, "result": {"accepted": True}})
    step = first
    for label, value, result in controls:
        args = {"path": plan["path"], "method": "GET", **({"role": role} if role else {}),
                "params": {"password": "x", plan["input_name"]: value}}
        if not isinstance(result, dict):
            result = {"status": 200, "length": result}
        progress.step({"step": step, "tool": "http_request", "args": args, "control": label, "result": result})
        step += 1
    if feedback is not None:
        progress.step({"step": step, "tool": "experiment", "args": {}, "result": feedback})


def _shown(out) -> str:
    """The grid without colour, a wrapped entry read as one text."""
    return " ".join(SGR.sub("", "\n".join(_rows(out))).split())


def _started(monkeypatch, cls="injection", **kwargs):
    monkeypatch.setenv("COLUMNS", "400")
    out = Tty()
    progress = RunProgress(out, clock=Clock(), env={}, live=False, **kwargs)
    progress.begin([_plan(cls=cls)])
    progress.finding(_plan(cls=cls))
    return out, progress


def test_an_experiments_controls_stand_as_a_block_that_says_what_is_tested(monkeypatch):
    """As in a DVWA run: ten controls showed a cut-off URL each and ended in `experiment → done`. The block says
    what the experiment tests and asks, each control what it is and the value it sends, a second round with the
    first round's answers is one entry, and the check's outcome closes the block."""
    out, progress = _started(monkeypatch)
    controls = [(f"{name} #{n}", value, length) for n in (1, 2) for name, value, length in _BOOLEAN_CONTROLS]
    _experiment(progress, _BOOLEAN_PLAN, controls, feedback={"proof": "holds", "steps": list(range(5, 15))})
    shown = _shown(out)
    assert "boolean test of username (query) as account-2, each control twice:" in shown
    assert "do the true and false conditions answer differently" in shown
    assert "step 5 · normal · admin → 200 · 4399 B" in shown
    assert "step 6 · true · admin' AND (1=1) -- - → 200 · 4463 B" in shown
    assert "step 9 · false · admin' AND (2<>2) -- - → 200 · 4399 B" in shown
    assert "steps 10–14 · round 2: same answers as round 1" in shown
    assert "step 15 · ✓ the controls confirm the weakness" in shown
    assert "step 10 ·" not in shown and "#1" not in shown and "/brute/?" not in shown
    assert "experiment" not in shown


def test_a_second_round_with_other_answers_shows_each_of_its_controls(monkeypatch):
    out, progress = _started(monkeypatch)
    controls = [(f"{name} #1", value, length) for name, value, length in _BOOLEAN_CONTROLS]
    controls += [("baseline #2", "admin", 4399), ("true #2", "admin' AND (1=1) -- -", 4399)]
    _experiment(progress, _BOOLEAN_PLAN, controls, feedback={"proof": "missing",
                                                             "reason": "the selected observation is unstable"})
    shown = _shown(out)
    assert "round 2" not in shown
    assert "step 10 · normal · admin → 200 · 4399 B" in shown
    assert "step 11 · true · admin' AND (1=1) -- - → 200 · 4399 B" in shown
    assert "step 12 · ✗ the controls do not confirm it: the selected observation is unstable" in shown


def test_a_block_cut_short_by_a_limit_shows_its_held_controls_before_the_stop(monkeypatch):
    out, progress = _started(monkeypatch)
    controls = [(f"{name} #1", value, length) for name, value, length in _BOOLEAN_CONTROLS] + [
        ("baseline #2", "admin", 4399)]
    _experiment(progress, _BOOLEAN_PLAN, controls)
    progress.step({"step": 11, "stopped": "time", "reason": "run time limit reached"})
    shown = _shown(out)
    assert 0 <= shown.index("step 10 · round 2: same answers as round 1") < shown.index("run time limit reached")


def test_the_comparison_names_who_reads_which_path(monkeypatch):
    """VER-057: the account's GET, the same GET without credentials and a random path; the identity belongs to a
    control, not to the block, and nothing is folded into a round."""
    out, progress = _started(monkeypatch, cls="access-control")
    plan = {"kind": "access-control", "path": "/api/v1/user/", "method": "GET", "signed_in": "account-1"}
    progress.step({"step": 1, "tool": "plan_test", "args": plan, "result": {"accepted": True}})
    for step, label, path, role, status in ((2, "as the account", "/api/v1/user/", "account-1", 200),
                                            (3, "without credentials", "/api/v1/user/", None, 200),
                                            (4, "random path", "/api/v1/vrf39/", None, 404)):
        progress.step({"step": step, "tool": "http_request", "control": label, "result": {"status": status},
                       "args": {"method": "GET", "comparison": True, "path": path, **({"role": role} if role else {})}})
    progress.step({"step": 5, "tool": "experiment", "args": {}, "result": {
        "proof": "missing", "reason": "access observed, but no independent access restriction is established"}})
    shown = _shown(out)
    assert "comparison of /api/v1/user/ signed in and without credentials:" in shown
    assert "does the request without credentials get the account's answer, unlike a random path?" in shown
    assert "step 2 · signed in as account-1 · /api/v1/user/ → 200" in shown
    assert "step 3 · without credentials · /api/v1/user/ → 200" in shown
    assert "step 4 · random path · /api/v1/vrf39/ → 404" in shown
    assert "✗ the controls do not confirm it: access observed" in shown


def test_the_engine_error_sweep_names_breaks_and_their_balanced_counterparts(monkeypatch):
    """VER-053: a break and a balance per metacharacter; the labels carry the metacharacter, the value shows it."""
    out, progress = _started(monkeypatch)
    plan = {**_BOOLEAN_PLAN, "error_probe": True}
    plan.pop("sql_template")
    controls = [("break ' #1", "admin'", {"status": 500, "body_withheld": True}),
                ("balance ' #1", "admin''", 4399)]
    _experiment(progress, plan, controls, feedback={"proof": "negative-only"})
    shown = _shown(out)
    assert "engine-error test of username (query) as account-2, each control twice:" in shown
    assert "does a syntax-breaking character raise an engine error that its balanced counterpart does not?" in shown
    assert "step 5 · break · admin' → 500 · body withheld" in shown
    assert "step 6 · balanced · admin'' → 200 · 4399 B" in shown
    assert "step 7 · the controls can support a negative verdict only: the agent chose their values" in shown


def test_a_control_shows_no_credential_value(monkeypatch):
    """VER-016: the value a control sends and the plan's fields pass the run's redaction like any other step."""
    secret = "Zq8-cred-71x"
    out, progress = _started(monkeypatch, redact=lambda value: _redact_all(value, secret))
    plan = {**_BOOLEAN_PLAN, "baseline": secret}
    _experiment(progress, plan, [("baseline #1", secret, 4399), ("true #1", secret + "' AND (1=1) -- -", 4463)],
                feedback={"proof": "missing", "reason": f"the baseline {secret} answered differently"})
    shown = _shown(out)
    assert secret not in shown
    assert "step 5 · normal · [account-1 password] → 200" in shown
    assert "step 6 · true · [account-1 password]' AND (1=1) -- -" in shown


def _redact_all(value, secret):
    if isinstance(value, str):
        return value.replace(secret, "[account-1 password]")
    if isinstance(value, dict):
        return {_redact_all(k, secret): _redact_all(v, secret) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_all(v, secret) for v in value]
    return value


def test_a_step_says_in_plain_words_what_it_does_and_never_names_the_action(monkeypatch):
    """A step the Verifier logs itself, or one without the agent's note, says what it does in plain words, a failed
    one says so before its error on the grey row; the action's internal name is never shown."""
    out, progress = _started(monkeypatch)
    progress.step({"step": 2, "tool": "presentation_request",
                   "result": {"status": "verdict recorded; compose its presentation"}})
    progress.step({"step": 3, "tool": "derive_request", "args": {"from_step": 1}, "result": {"error": "no such step"}})
    text = _shown(out)
    assert "step 2 · Asking the test agent to present its evidence" in text and "presentation_request" not in text
    assert "step 3 · Deriving a request from an earlier step → failed error: no such step" in text
    assert "derive_request" not in text


def test_a_request_of_the_agent_after_a_block_shows_its_url_again(monkeypatch):
    out, progress = _started(monkeypatch)
    _experiment(progress, _BOOLEAN_PLAN, [("baseline #1", "admin", 4399)])
    progress.step({"step": 6, "tool": "http_request", "result": {"status": 200, "length": 4399},
                   "args": {"path": "/brute/", "params": {"username": "admin"}, "role": "account-2"}})
    assert "step 6 · Sending a request to the target GET /brute/?username=admin as account-2 → 200 · 4399 B" in (
        _shown(out))


def test_the_evidence_reviewer_has_agent_entries_for_its_start_and_end():
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={})
    progress.begin([_plan()])
    progress.finding(_plan())
    progress.evidence_review("T-1", "review", 0, "Checking evidence text, layout and 1 screenshot.")
    progress.evidence_review("T-1", "revise", 1, "Original test agent: unclear quote")
    progress.evidence_review("T-1", "review", 1, "Checking evidence text, layout and 1 screenshot.")
    progress.evidence_review("T-1", "quality", 1, "clear: Evidence text and layout checks passed.")
    progress.evidence_review("T-1", "quality", 0, "not-reviewed: Review not started: interrupted.")
    rows = _rows(out)[-5:]
    assert [row.split()[3] for row in rows] == ["agent", "revise", "review", "agent", "quality"]
    assert rows[0].endswith("▶ evidence reviewer started · Checking evidence text, layout and 1 screenshot.")
    assert rows[1].endswith("correction 1/2 · Original test agent: unclear quote")
    # The reviewer's own row carries its time, which the finding's done line then leaves out.
    assert rows[3].endswith("■ evidence reviewer finished · clear: Evidence text and layout checks passed. · 0s")
    assert rows[4].endswith("correction 0/2 · not-reviewed: Review not started: interrupted.")


def test_reviewer_corrections_issues_and_the_rationale_show_their_first_sentence():
    """The report keeps the reviewer's issues by variant; the console gives each one's first sentence only."""
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={})
    progress.begin([_plan()])
    progress.finding(_plan())
    progress.evidence_review("T-1", "review", 0, "Checking evidence text and layout metadata.")
    progress.evidence_review("T-1", "revise", 1, "Original test agent: Step 5 returned a 500. The rationale skips it.")
    progress.evidence_review("T-1", "quality", 1, "needs-attention: Two correction rounds reached; unresolved issues "
                                                  "remain.")
    progress.evidence_review("T-1", "issue", 1, "T-1-930a49d43872218b: The comparison line lists only steps 8-17. "
                                                "It never says which responses are empty.")
    progress.finished(_plan(), ProbeResult(verdict="confirmed", rationale="q at routes/search.ts:23 is concatenated "
                                                                          "into the SQL query. Steps 9 and 11 flip."))
    revise, _, issue, done = _rows(out)[-4:]
    assert revise.endswith("correction 1/2 · Original test agent: Step 5 returned a 500.")
    assert issue.split()[3] == "issue"
    assert issue.endswith("  The comparison line lists only steps 8-17.")     # no variant key, no round
    assert done.endswith(" · q at routes/search.ts:23 is concatenated into the SQL query.")


def test_on_a_wide_terminal_rows_wrap_at_the_analyzers_line_width(monkeypatch):
    """A terminal wider than AppSec Analyzer's 140 columns still wraps there; the status line is cut there."""
    monkeypatch.setenv("COLUMNS", "400")
    out, clock = Tty(), Clock()
    progress = RunProgress(out, clock=clock, env={})
    progress.begin([_plan()])
    progress.finding(_plan())
    progress.step({"step": 1, "tool": "http_request", "args": {"path": "/a"}, "note": "word " * 60,
                   "result": {"status": 200}})
    rows = [SGR.sub("", row) for row in _rows(out)]
    note = [row for row in rows if "word" in row]
    assert len(note) > 1 and all(len(row) <= RunProgress.MAX_COLUMNS - 1 for row in rows)
    progress.activity(2, 12, "http_request", {"path": "/" + "x" * 300})
    progress.tick()
    frame = SGR.sub("", out.getvalue().rsplit("\n", 1)[1])
    status = re.sub(r"\x1b\[[?0-9;]*[a-zA-Z]|\r", "", frame)
    assert status.endswith("…") and len(status) == RunProgress.MAX_COLUMNS - 1
    progress.close()


def test_with_colour_forced_and_no_terminal_to_ask_rows_wrap_at_120_columns(monkeypatch):
    """`docker run` without `-t` and with FORCE_COLOR: no terminal tells its width, so rows wrap at the 120
    columns AppSec Analyzer assumes, under their column, so that a CI log does not break them again."""
    def no_terminal(fd):
        raise OSError(25, "not a terminal")

    monkeypatch.delenv("COLUMNS", raising=False)
    monkeypatch.setattr(os, "get_terminal_size", no_terminal)
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={"FORCE_COLOR": "1"})
    progress.begin([_plan()])
    progress.finding(_plan())
    progress.finished(_plan(), ProbeResult(verdict="inconclusive", rationale="word " * 60))
    rows = [SGR.sub("", row) for row in _rows(out)]
    why = [row for row in rows if "word" in row]
    assert len(why) > 1 and all(len(row) <= 119 for row in rows)
    assert max(len(row) for row in why) > 100
    assert len({len(row) - len(row.lstrip()) for row in why}) == 1      # under one column


def test_where_the_detail_column_is_too_narrow_an_entry_continues_under_the_time(monkeypatch):
    """On a narrow terminal an entry's rows start under the time, as in AppSec Analyzer, instead of running
    unwrapped past the edge, where the terminal breaks them in its first column."""
    monkeypatch.setenv("COLUMNS", "80")
    out = Tty()
    progress = RunProgress(out, clock=Clock(), env={}, live=False)
    progress.begin([_plan()])
    progress.finding(_plan())
    progress.step({"step": 1, "tool": "http_request", "args": {"path": "/a"}, "note": "word " * 40,
                   "result": {"status": 200}})
    rows = [SGR.sub("", row) for row in _unruled(_rows(out))]
    assert all(len(row) <= 79 for row in rows)
    step = next(n for n, row in enumerate(rows) if row.split()[3:4] == ["·"])
    assert "word" not in rows[step]         # the grid columns on a row of their own
    assert rows[step + 1].startswith(" " * 10 + "step 1 · word")
    assert all(row.startswith(" " * 19) for row in rows[step + 2:-1])      # further rows under the text
    assert rows[-1] == " " * 10 + "GET /a → 200"        # the request under the FINDING column
    words = " ".join(row.strip() for row in rows[step + 1:]).split()
    assert set(words) <= {"step", "1", "·", "word", "word…", "GET", "/a", "→", "200"}     # split at spaces only


def test_reasoning_and_a_refusal_stand_under_the_finding_column_at_the_width_of_a_ci_log(monkeypatch):
    """The DETAIL column leaves some 40 characters at 120 columns; the long texts of a step use the whole row."""
    def no_terminal(fd):
        raise OSError(25, "not a terminal")

    monkeypatch.delenv("COLUMNS", raising=False)
    monkeypatch.setattr(os, "get_terminal_size", no_terminal)
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={"FORCE_COLOR": "1"})
    progress.reasoning = True
    progress.begin([_plan()])
    progress.finding(_plan())
    reasoning = "word " * 40 + "end"
    progress.step({"step": 1, "tool": "http_request", "args": {"path": "/a"}, "note": "Post a review",
                   "result": {"error": "no matching route", "error_kind": "refused"}, "reasoning": reasoning})
    progress.step({"step": 2, "refused": "not allowed", "proposal": "GET /b", "reasoning": reasoning})
    rows = [SGR.sub("", row) for row in _rows(out)]
    first, second = (next(i for i, row in enumerate(rows) if f"step {n} · " in row) for n in (1, 2))
    assert rows[first].endswith("step 1 · Post a review → failed")
    assert rows[first + 1] == " " * 10 + "GET /a → error: no matching route"
    assert rows[second + 1] == " " * 10 + "attempted: GET /b"
    for start, end in ((first + 2, second), (second + 2, len(rows))):
        why = rows[start:end]
        assert why[0].startswith(" " * 10 + "why: word") and why[-1].endswith("end") and len(why) == 2
        assert all(row.startswith(" " * 10) and row[10] != " " and len(row) <= 119 for row in why)


def test_a_changed_rating_follows_the_verdict_and_an_unchanged_one_is_not_shown(monkeypatch):
    monkeypatch.setenv("COLUMNS", "400")
    out = Tty()
    progress = RunProgress(out, clock=Clock(), env={}, live=False)
    st = progress.st
    progress.begin([_plan()])
    progress.finding(_plan())
    rating = {"analyzer": {"likelihood": "Low", "impact": "High", "severity": "Medium"},
              "after_verification": {"likelihood": "High", "impact": "High", "severity": "High"}, "changed": True,
              "reason": "confirmed with a checked proof: likelihood Low → High, severity Medium → High"}
    progress.finished(_plan(), ProbeResult(verdict="confirmed"), rating=rating)
    row = _rows(out)[-1]
    assert SGR.sub("", row).split()[3] == "rating"
    assert SGR.sub("", row).endswith("severity Medium → High · likelihood Low → High · confirmed with a checked proof")
    assert st("severity Medium → High", "bold") in row
    unchanged = {"analyzer": {}, "after_verification": {}, "changed": False, "reason": "no checked proof"}
    progress.finished(_plan(), ProbeResult(verdict="inconclusive"), rating=unchanged)
    assert SGR.sub("", _rows(out)[-2]).split()[3] == "done" and "rating" not in SGR.sub("", _rows(out)[-1])


@pytest.mark.parametrize("api_prices, spend", [(False, "run $1.62 of $10.00"),
                                               (True, "run $1.62 of $10.00 at API prices")])
def test_with_costs_shown_the_done_line_gives_the_run_spend_and_not_the_finding_cost(api_prices, spend):
    out, spent = io.StringIO(), [1.20]
    progress = RunProgress(out, clock=Clock(), env={}, spent=lambda: spent[0], cost_limit=10.0,
                           api_prices=api_prices)
    progress.begin([_plan()])
    progress.finding(_plan())
    spent[0] = 1.62
    progress.finished(_plan(), ProbeResult(verdict="inconclusive", rationale="no answer"))
    assert _rows(out)[-1].endswith(f"undecided · 0s · {spend} · Agent's assessment: no answer.")
    assert "$0.42" not in _rows(out)[-1]


def test_the_evidence_review_shows_its_own_time_and_the_run_spend_off_the_variants_done_line():
    """WP4: the review of a finding runs before its last variant's done line; its time goes on the
    reviewer's own row, which also gives the run's spend so far."""
    out, spent, clock = io.StringIO(), [1.00], Clock()
    progress = RunProgress(out, clock=clock, env={}, spent=lambda: spent[0], cost_limit=10.0)
    progress.begin([_plan()])
    progress.finding(_plan(), agent=False)                    # a variant retired by a confirmed sibling
    progress.evidence_review("T-1", "review", 0, "Checking evidence text and layout metadata.")
    spent[0], clock.now = 1.63, clock.now + 126
    progress.evidence_review("T-1", "quality", 0, "clear: Evidence text and layout checks passed.")
    finished = _rows(out)[-1]
    assert finished.endswith("■ evidence reviewer finished · clear: Evidence text and layout checks passed. · "
                             "2m06s · run $1.63")
    progress.finished(_plan(), ProbeResult(verdict="not-attempted", rationale="another variant confirmed it"))
    assert _rows(out)[-1].endswith(" · 0s · run $1.63 of $10.00 · Not needed: another variant confirmed it.")


def test_a_step_a_fallback_model_chose_names_that_model(monkeypatch):
    """VER-017: when the fallback model answered after the chosen one refused, the step names it, not `model`."""
    monkeypatch.setenv("COLUMNS", "200")
    out, clock = io.StringIO(), Clock()
    progress = RunProgress(out, model="claude-sonnet-5-5", clock=clock, env={})
    progress.begin([_plan()])
    progress.finding(_plan())
    progress.activity(1, 12)
    progress.activity(1, 12, "http_request", {"path": "/a"})
    progress.step({"step": 1, "tool": "http_request", "args": {"path": "/a"}, "result": {"status": 200},
                   "answered_by": "claude-sonnet-5"})
    assert _rows(out)[-1].endswith("GET /a → 200 · Sonnet 5 0s")
    progress.step({"step": 2, "tool": "read_source", "args": {"path": "a.ts"}, "result": {},
                   "answered_by": "claude-sonnet-5"})
    assert "answered by Sonnet 5" in _rows(out)[-1]
    progress.step({"step": 3, "tool": "read_source", "args": {"path": "b.ts"}, "result": {}})
    assert "Sonnet 5" not in _rows(out)[-1]


def test_the_first_step_a_fallback_model_answered_says_once_that_the_chosen_model_refused(monkeypatch):
    """VER-070: a step naming another model in place of `model` means a refusal only to someone who knows it;
    the first such step of the run says so, later ones do not repeat it."""
    monkeypatch.setenv("COLUMNS", "200")
    out, clock = io.StringIO(), Clock()
    progress = RunProgress(out, model="claude-sonnet-5-5", clock=clock, env={})
    progress.begin([_plan()])
    progress.finding(_plan())
    progress.step({"step": 1, "tool": "read_source", "args": {"path": "a.ts"}, "result": {}})
    assert "refused" not in out.getvalue()
    progress.step({"step": 2, "tool": "read_source", "args": {"path": "b.ts"}, "result": {},
                   "answered_by": "claude-sonnet-5", "refusal_category": "cyber"})
    notice = [row for row in _rows(out) if "refused" in row]
    assert len(notice) == 1
    assert notice[0].endswith("Sonnet 5.5 refused (cyber): Sonnet 5 answers instead · "
                              "here and in every step that names Sonnet 5")
    assert "answered by Sonnet 5" in _rows(out)[-1]            # the step itself follows the notice
    progress.step({"step": 3, "tool": "read_source", "args": {"path": "c.ts"}, "result": {},
                   "answered_by": "claude-sonnet-5", "refusal_category": "cyber"})
    assert len([row for row in _rows(out) if "refused" in row]) == 1


def test_with_costs_shown_entries_give_the_running_total_and_the_status_line_the_run_spend(monkeypatch):
    """The cost runs along with the run, not only at a finding's end; each amount is the run's total so far,
    not what one step cost."""
    monkeypatch.setenv("COLUMNS", "200")
    out, clock, spent = io.StringIO(), Clock(), [1.20]
    progress = RunProgress(out, model="m", clock=clock, env={}, spent=lambda: spent[0], cost_limit=10.0)
    progress.begin([_plan()])
    progress.finding(_plan())
    progress.activity(1, 12)
    spent[0] = 1.25
    progress.activity(1, 12, "http_request", {"path": "/a"})
    progress.step({"step": 1, "tool": "http_request", "args": {"path": "/a"}, "result": {"status": 200}})
    assert _rows(out)[-1].endswith("step 1 · Sending a request to the target · GET /a → 200 · model 0s · run $1.25")
    spent[0] = 1.27
    progress.step({"step": 2, "refused": "unknown action 'x'"})
    assert _rows(out)[-1].endswith("step 2 · refused: unknown action 'x' · run $1.27")
    progress.step({"step": 3, "tool": "read_source", "args": {"path": "a.ts"}, "result": {}})
    assert _rows(out)[-1].endswith("step 3 · Reading the source code · source a.ts")     # nothing spent, no amount
    progress.activity(4, 12)
    clock.now += 120
    progress.tick()
    assert _rows(out)[-1].endswith("$1.27 of $10.00 · step 4/12 · m plans · 2m00s")

    live = Tty()
    progress = RunProgress(live, model="m", clock=clock, env={}, spent=lambda: spent[0], cost_limit=10.0,
                           api_prices=True)
    progress.begin([_plan()])
    progress.finding(_plan())
    progress.activity(1, 12)
    progress.tick()
    frame = live.getvalue().rsplit("\n", 1)[1]
    assert progress.st("$1.27", "accent") + " of $10.00 · step 1/12 · m plans" in frame
    spent[0] = 1.62
    progress.finished(_plan(), ProbeResult(verdict="inconclusive"))
    done = _rows(live)[-2]
    assert progress.st("$1.62", "accent") in done
    assert SGR.sub("", done).endswith("undecided · 0s · run $1.62 of $10.00 at API prices")
    said = "No proof: the test agent ended without a proof the Verifier could check."
    assert SGR.sub("", _rows(live)[-1]).strip() == said
    progress.close()


def test_on_a_terminal_findings_are_set_apart_and_the_tested_request_stands_under_the_finding(monkeypatch):
    """A step's note comes first; the request it tested wraps on grey rows under the FINDING
    column, where it has more room than under the note, the run's spend highlighted."""
    monkeypatch.setenv("COLUMNS", "120")
    out, spent = Tty(), [0.0]
    progress = RunProgress(out, clock=Clock(), env={}, spent=lambda: spent[0], cost_limit=10.0)
    st = progress.st
    progress.begin([_plan(), _plan("T-2")])
    progress.finding(_plan())
    long = "/rest/products/search?q=" + "x')) OR 1=1-- " * 8
    spent[0] = 0.04
    progress.step({"step": 1, "tool": "http_request", "args": {"path": long}, "note": "boolean injection",
                   "result": {"status": 500, "length": 942}})
    progress.finished(_plan(), ProbeResult(verdict="confirmed", confidence="high", rationale="the rows flipped"))
    progress.finding(_plan("T-2"))
    progress.close()
    rows = [SGR.sub("", row) for row in _rows(out)]
    column = next(row for row in rows if " start " in row).index("Basket")     # where the detail column starts
    note = next(i for i, row in enumerate(rows) if row.endswith("step 1 · boolean injection"))
    hang = rows[note].index("1/2 T-1")
    done = next(i for i, row in enumerate(rows) if " done " in row)
    tested = rows[note + 1:done]
    assert len(tested) == 2                                                 # the long request wraps
    assert all(row.startswith(" " * hang) and not row[hang].isspace() for row in tested)
    assert tested[0][hang:].startswith("GET /rest/products/search?q=x'))")
    assert all(len(row) <= 119 for row in rows)
    assert " ".join(row.strip() for row in tested).endswith("→ 500 · 942 B run $0.04")    # no · at the break
    grey = [st(piece, "muted") for piece in tested[0].strip().split(" → ")]                # request and status
    assert _rows(out)[note + 1].strip().startswith(grey[0]) and tested[1].strip() == "run $0.04"
    assert st("$0.04", "accent") in out.getvalue()
    blank = rows.index("", done)                                            # a blank line before the next finding
    assert " 2/2 T-2  start " in rows[blank + 1]
    entry = [row[column:] for row in rows[done:blank]]
    assert all(row[:column].isspace() for row in rows[done + 1:blank]) and entry[-1] == "the rows flipped"
    assert " ".join(entry[:-1]) == "● verified (high) · 0s · run $0.04 of $10.00"
    assert entry[-2].endswith("run $0.04 of $10.00")                        # the spend stays whole


def test_off_a_terminal_a_blank_line_sets_each_finding_apart():
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={})
    progress.begin([_plan(), _plan("T-2")])
    progress.finding(_plan())
    progress.step({"step": 1, "tool": "http_request", "args": {"path": "/a"}, "note": "n", "result": {"status": 200}})
    progress.finished(_plan(), ProbeResult(verdict="confirmed", rationale="why"))
    progress.finding(_plan("T-2"))
    rows = _unruled(_rows(out))[4:]
    assert [row.split()[3] if row else "" for row in rows] == ["start", "agent", "·", "done", "", "start", "agent"]
    assert rows[2].endswith("step 1 · n · GET /a → 200") and rows[3].endswith(" · why")


def test_text_from_the_assessment_model_and_target_carries_no_escape_sequence_or_secret(monkeypatch):
    monkeypatch.setenv("COLUMNS", "400")
    out = Tty()
    redact = lambda v: yaml.safe_load(yaml.safe_dump(v).replace("s3cret", "[redacted]"))  # noqa: E731
    progress = RunProgress(out, model=f"m{HOSTILE}", runtime=f"Claude CLI {HOSTILE}", roles=[f"alice s3cret{HOSTILE}"],
                           redact=redact, clock=Clock(), env={"FORCE_COLOR": "1"}, live=False)
    progress.begin([_plan()])
    progress.finding(_plan(id=f"T-1{HOSTILE}", title=f"title {HOSTILE}"))
    assert "test agent started · m" in SGR.sub("", out.getvalue()) and "identities alice [redacted]" in out.getvalue()
    progress.activity(1, 12, "http_request", {"path": f"/x?t=s3cret{HOSTILE}", "role": f"a{HOSTILE}"})
    progress.step({"step": 1, "tool": "http_request", "args": {"path": f"/x?t=s3cret{HOSTILE}"},
                   "result": {"error": f"refused s3cret {HOSTILE}"}})
    result = ProbeResult(verdict="inconclusive", confidence=HOSTILE, rationale=f"s3cret{HOSTILE}")
    progress.agent_finished(_plan(), result)
    assert SGR.sub("", _rows(out)[-1]).endswith("✗ undecided: [redacted]]0;pwned[2J")
    progress.finished(_plan(), result)
    text = out.getvalue()
    assert "s3cret" not in text and "[redacted]" in text
    assert "\x1b" not in SGR.sub("", text) and "\x07" not in text       # only the Verifier's own colour codes
    assert "s3cret" not in progress._activity and "\x1b" not in progress._activity


def test_on_a_terminal_the_status_line_shows_the_running_step_and_is_cleared_before_each_line(monkeypatch):
    monkeypatch.setenv("COLUMNS", "160")
    out, clock = Tty(), Clock()
    progress = RunProgress(out, model="m", timing=lambda: (7, 600), clock=clock, env={})
    assert progress.live
    progress.begin([_plan()])
    progress.finding(_plan())
    progress.activity(3, 12)
    clock.now += 7
    progress.tick()
    frame = out.getvalue().rsplit("\n", 1)[1]
    assert frame.startswith("\x1b[?2026h\x1b[?25l\r") and frame.endswith("\r\x1b[?25h\x1b[?2026l")
    assert "step 3/12 · m plans · 7s" in frame and "─" * RunProgress.BAR_WIDTH in frame
    before = out.getvalue()
    progress.step({"step": 3, "tool": "read_source", "args": {"path": "a.ts", "around_line": 4}, "result": {}})
    added = out.getvalue()[len(before):]
    shown = SGR.sub("", added).split("\n")
    assert added.startswith("\r\x1b[K") and shown[0].endswith("step 3 · Reading the source code")  # cleared
    assert shown[1].strip() == "source a.ts:4"
    progress.tick()
    progress.close()
    assert out.getvalue().endswith("\r\x1b[K")                              # no status line left behind


def test_lines_printed_by_others_clear_the_status_line_first(capsys):
    out = Tty()
    progress = RunProgress(out, clock=Clock(), env={})
    progress.begin([_plan()])
    progress.finding(_plan())
    assert isinstance(sys.stderr, _StatusGuard)
    progress.tick()
    print("a warning", file=sys.stderr)
    assert out.getvalue().endswith("\r\x1b[K")
    progress.close()
    assert not isinstance(sys.stderr, _StatusGuard)
    assert "a warning" in capsys.readouterr().err


def test_off_a_terminal_a_quiet_stretch_gets_a_heartbeat_line():
    out, clock = io.StringIO(), Clock()
    progress = RunProgress(out, model="m", clock=clock, env={})
    assert not progress.live
    progress.begin([_plan()])
    progress.finding(_plan())
    progress.activity(2, 12)
    clock.now += 119
    progress.tick()
    assert len(_unruled(_rows(out))) == 6
    clock.now += 1
    progress.tick()
    assert _rows(out)[-1].endswith("step 2/12 · m plans · 2m00s")
    assert "\x1b" not in out.getvalue()
    progress.close()


def test_no_finding_with_a_probe_shows_no_grid():
    out = io.StringIO()
    progress = RunProgress(out, env={})
    progress.begin([])
    progress.close()
    assert out.getvalue() == ""


class Recorder:
    def __init__(self):
        self.events = []

    def begin(self, plans):
        self.events.append(("begin", [plan.id for plan in plans]))

    def finding(self, plan, agent=True):
        self.events.append(("finding", plan.id) if agent else ("finding", plan.id, "no agent"))

    def activity(self, step, of, tool=None, args=None):
        self.events.append(("activity", step, of, tool))

    def step(self, record):
        self.events.append(("step", record.get("step"), record.get("tool") or record.get("verdict")))

    def agent_finished(self, plan, result):
        self.events.append(("agent finished", plan.id, result.verdict))

    def finished(self, plan, result, rating=None):
        self.events.append(("finished", plan.id, result.verdict, *([rating] if rating else [])))


def test_the_runner_shows_only_findings_with_a_probe():
    class Probe:
        cls = "access-control"

        def run(self, ctx):
            return ProbeResult(verdict="not-reproducible")

    recorder = Recorder()
    plans = [_plan("T-1"), _plan("T-2", status="static-only"), _plan("T-3", cls="xss")]
    scope = {"base_url": "https://app.example.com", "hosts": ["app.example.com"]}
    run_verification(assessment_path="a.yaml", scope=scope, scope_path="s.yaml", plans=plans, limits=Limits(),
                     identities=[], registry=ProbeRegistry({"access-control": Probe()}), verifier_version="t",
                     target_base=scope["base_url"], authorization={}, progress=recorder)
    assert recorder.events[:3] == [("begin", ["T-1"]), ("finding", "T-1"),
                                   ("agent finished", "T-1", "not-reproducible")]
    assert recorder.events[3][:3] == ("finished", "T-1", "not-reproducible") and len(recorder.events) == 4


def test_the_runner_gives_the_rating_after_the_last_variant_of_a_finding_from_all_its_variants():
    """One confirmed variant raises the rating (VER-039); it is shown once, after the finding's last variant.
    Because v1 confirms, its remaining variant v2 is deferred behind T-2 (VER-026), so the order the console
    shows is v1, T-2, v2, and the rating lands on v2 last."""
    from dataclasses import replace

    class Probe:
        cls = "access-control"

        def run(self, ctx):
            if ctx.plan.variant_id == "v1":
                return ProbeResult(verdict="confirmed", proof={"checked": True, "variant": "v1", "steps": [1, 2]})
            return ProbeResult(verdict="inconclusive", rationale="no second identity")

    rating = {"likelihood": "Low", "impact": "High", "effective_severity": "Medium", "risk": None,
              "verification_context": {"variants": [{"id": "v1"}, {"id": "v2"}]}}
    plan = replace(_plan("T-1"), rating=rating)
    plans = [replace(plan, variant_id=v, variant_digest=v * 8) for v in ("v1", "v2")] + [_plan("T-2")]
    recorder = Recorder()
    scope = {"base_url": "https://app.example.com", "hosts": ["app.example.com"]}
    run_verification(assessment_path="a.yaml", scope=scope, scope_path="s.yaml", plans=plans, limits=Limits(),
                     identities=[], registry=ProbeRegistry({"access-control": Probe()}), verifier_version="t",
                     target_base=scope["base_url"], authorization={}, progress=recorder)
    finished = [event for event in recorder.events if event[0] == "finished"]
    assert [(event[1], len(event)) for event in finished] == [("T-1", 3), ("T-2", 4), ("T-1", 4)]
    unrated, changed = finished[1][3], finished[2][3]               # T-2 first, then v2 with the finding's rating
    assert changed["changed"] and changed["after_verification"] == {"likelihood": "High", "impact": "High",
                                                                    "severity": "High"}
    assert not unrated["changed"]                                    # T-2 names no rating


def test_the_agent_loop_announces_each_call_before_it_runs_and_reports_each_step():
    steps = iter([{"tool": "read_source", "args": {"path": "a.ts"}},
                  {"verdict": {"verdict": "not-reproducible", "rationale": "checked"}}])

    class Planner:
        def next_step(self, ctx, history):
            return next(steps)

    recorder = Recorder()
    scope = {"base_url": "https://app.example.com", "hosts": ["app.example.com"]}
    ctx = ProbeContext(plan=_plan(), scope=scope, guard=ScopeGuard(scope), budget=RunBudget(Limits()), http=None,
                       identities=[], callback={}, progress=recorder)
    AgentProbe("access-control", Planner, max_steps=5).run(ctx)
    assert recorder.events == [("activity", 1, 5, None), ("activity", 1, 5, "read_source"),
                               ("step", 1, "read_source"), ("activity", 2, 5, None),
                               ("step", 2, "not-attempted")]


def test_the_agent_loop_logs_and_shows_the_planner_note_and_ignores_it_for_a_verdict():
    out, clock = io.StringIO(), Clock()
    steps = iter([{"tool": "read_source", "args": {"path": "a.ts"}, "note": f"find the route{HOSTILE}"},
                  {"verdict": {"verdict": "not-reproducible", "rationale": "checked"}}])

    class Planner:
        def next_step(self, ctx, history):
            clock.now += 9
            return next(steps)

    log = []
    progress = RunProgress(out, clock=clock, env={})
    progress.begin([_plan()])
    progress.finding(_plan())
    scope = {"base_url": "https://app.example.com", "hosts": ["app.example.com"]}
    ctx = ProbeContext(plan=_plan(), scope=scope, guard=ScopeGuard(scope), budget=RunBudget(Limits()), http=None,
                       identities=[], callback={}, progress=progress, log=log.append)
    AgentProbe("access-control", Planner, max_steps=5).run(ctx)
    progress.close()
    assert log[0]["note"] == f"find the route{HOSTILE}"      # JSON-encoded when written, see test_actionlog
    assert "note" not in log[1]
    assert " · find the route]0;pwned[2J → failed · source a.ts → error: " in out.getvalue()
    assert "model 9s" in out.getvalue() and "\x1b" not in out.getvalue()


def _verify_run(tmp_path, monkeypatch, capsys, info, *extra, usd=0.0):
    """One `verify` run over a fake planner whose every step costs `usd`; returns (stderr rows, stdout)."""
    from test_poc import RenderBrowser

    browser = RenderBrowser()
    browser.close = lambda: None
    monkeypatch.setattr(cli, "_proof_browser", lambda *args: (browser, "fake proof browser", None))
    scope = {"schema_version": 1, "base_url": "https://app.example.com", "owner": {"name": "tester"},
             "window": {"from": "2026-01-01T00:00:00Z", "until": "2099-12-31T23:59:59Z"}}
    (tmp_path / "scope.yaml").write_text(yaml.safe_dump(scope))
    (tmp_path / "assessment.yaml").write_text(yaml.safe_dump({"threats": [
        {"id": "T-1", "cwe": "CWE-639", "severity": "high", "title": "idor", "scenario": "GET /rest/basket/2",
         "evidence": {"file": "routes/basket.ts", "line": 1}}]}))

    class Planner:
        def next_step(self, ctx, history):
            ctx.budget.note_cost(usd)
            if not history:
                return {"tool": "http_request", "args": {"path": "/rest/basket/2"}}
            return {"verdict": {"verdict": "inconclusive", "rationale": "rejection alone is insufficient"}}

    def transport(method, url, headers, **k):
        return SimpleNamespace(status_code=200 if url.endswith(".com") else 403, headers={}, text="no",
                               content=b"no", url=url)

    from appsec_verifier.tools import httpx_transport

    monkeypatch.setattr(cli, "_build_planner_factory", lambda args: (Planner, info))
    monkeypatch.setattr(httpx_transport, "transport_from_scope", lambda scope: transport)
    assert cli.main(["verify", "--assessment", str(tmp_path / "assessment.yaml"), "--scope",
                     str(tmp_path / "scope.yaml"), "--output", str(tmp_path / "out"), "--yes", "--test-all",
                     *extra]) == 0
    captured = capsys.readouterr()
    return captured.err.splitlines(), captured.out


def test_run_summary_and_grid_include_the_same_preflight_time(tmp_path, monkeypatch, capsys):
    clock = Clock()
    budget = RunBudget(Limits(max_duration_s=1800), clock=clock)
    monkeypatch.setattr(cli, "RunBudget", lambda limits: budget)
    monkeypatch.setattr(cli, "time", SimpleNamespace(monotonic=clock))
    clock.now += 7
    info = {"profile": "anthropic-api", "model": "m", "runtime": "Fake API", "auth": "none"}
    rows, out = _verify_run(tmp_path, monkeypatch, capsys, info, "--verbose")
    assert next(row for row in rows if " start " in row).split()[5:7] == ["7s", "29m53s"]
    assert "Run        : 7s" in out


def test_verify_shows_the_grid_on_stderr_and_the_run_usage_in_the_summary(tmp_path, monkeypatch, capsys):
    info = {"profile": "anthropic-api", "model": "m", "runtime": "Fake API 1.0", "runtime_name": "Fake API",
            "auth": "none", "api_billing": True}
    rows, out = _verify_run(tmp_path, monkeypatch, capsys, info, "--verbose", usd=0.25)
    assert any(row.startswith("TIME") and "FINDING" in row for row in rows)
    assert any(row.endswith("▶ test agent started · m via Fake API · ≤12 steps · no identities") for row in rows)
    assert any(row.endswith("✗ undecided: rejection alone is insufficient") for row in rows)
    assert any("step 1 · Sending a request to the target · GET /rest/basket/2 → 403" in row for row in rows)
    done = next(row for row in rows if row.split()[3:4] == ["done"])
    assert done.split()[3:5] == ["done", "100%"] and "undecided" in done
    assert done.endswith(" · run $0.50 of $10.00 · Agent's assessment: rejection alone is insufficient.")
    assert "$0.50 · run" not in done                                      # the running total only
    # The verdict cites no step: the image of its requests follows, named img, not proof (VER-035).
    assert rows[-2].split()[3] == "img" and "screenshot" in rows[-2]
    assert rows[-1].endswith(": 0 of 1 verified · 1 undecided · 0s")     # the category's closing line (VER-026)
    assert "Run        : " in out and "2 requests · $0.50 of $10.00" in out


@pytest.mark.parametrize("profile, show, done, run", [
    ("claude", False, None, "2 requests\n"),
    ("claude", True, "s · run $0.50 of $10.00 at API prices", "2 requests · $0.50 of $10.00 at API prices"),
    ("codex-cli", False, None, "2 requests\n"),
    ("codex-cli", True, None, "2 requests · cost not reported (subscription)"),
])
def test_a_subscription_run_shows_costs_only_with_show_costs(tmp_path, monkeypatch, capsys, profile, show, done, run):
    """As in AppSec Analyzer: without API billing the console names no amount unless --show-costs asks for it;
    a profile that reports no cost says so. The cost limit still applies (VER-015)."""
    info = {"profile": profile, "model": "m", "runtime": "fake", "auth": "login", "api_billing": False}
    rows, out = _verify_run(tmp_path, monkeypatch, capsys, info, *(["--show-costs"] if show else []),
                            usd=0.25 if profile == "claude" else 0.0)
    if done:
        assert done + " · " in next(row for row in rows if row.split()[3:4] == ["done"])
    else:
        assert "$" not in "\n".join(rows)
    assert run in out


def test_the_grid_counts_each_attempted_finding_once():
    """The grid shows the findings this run verifies: a skipped variant never increases coverage."""
    from dataclasses import replace

    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={})
    first = replace(_plan("T-1"), variant_id="v1")
    second = replace(_plan("T-1"), variant_id="v2")
    other = _plan("T-2")
    progress.begin([first, second, other])
    assert (progress.total, progress.runs) == (2, 3)
    progress.finding(first)
    progress.finished(first, ProbeResult(verdict="inconclusive", rationale="no proof"))
    progress.finding(second, agent=False)
    progress.finished(second, ProbeResult(verdict="not-attempted", rationale="same request"))
    progress.finding(other)
    rows = [row for row in _rows(out) if " start " in row]
    assert [row.split()[1] for row in rows] == ["1/2", "1/2", "2/2"]
    assert [row.split()[4] for row in rows] == ["0%", "50%", "50%"]
    assert progress.runs_done == 2


def _category_plan(id, cls, cwe="CWE-79", variant=None):
    from dataclasses import replace

    plan = replace(_plan(id, cls=cls), cwe=cwe, technique="sqli" if cwe == "CWE-89" else None)
    return replace(plan, variant_id=variant) if variant else plan


def test_each_category_stands_between_a_heading_and_a_line_with_its_results():
    """VER-026: before a category's findings a heading with its name and number of findings, after them how many it
    confirmed, the other results and its time; a blank line before the next category's heading. Injection is named
    by its technique."""
    out, clock = io.StringIO(), Clock()
    progress = RunProgress(out, clock=clock, env={})
    xss_1, xss_2 = _category_plan("T-1", "xss"), _category_plan("T-2", "xss")
    sqli = _category_plan("T-3", "injection", cwe="CWE-89")
    progress.begin([xss_1, xss_2, sqli])
    for plan, verdict, took in ((xss_1, "confirmed", 30), (xss_2, "inconclusive", 90), (sqli, "not-reproducible", 5)):
        progress.finding(plan)
        clock.now += took
        progress.finished(plan, ProbeResult(verdict=verdict, rationale="r"))
    progress.close()
    rows = _unruled(_rows(out))
    first = rows.index("Cross-Site Scripting (XSS): testing 2 findings")
    closing = rows.index("Cross-Site Scripting (XSS): 1 of 2 verified · 1 undecided · 2m00s")
    assert rows[first - 1] == "" and " 1/3 T-1  start " in rows[first + 1] and first < closing
    assert rows[closing + 1:closing + 3] == ["", "SQL injection: testing 1 finding"]
    assert rows[-1] == "SQL injection: 0 of 1 verified · 1 not verified: not reproduced · 5s"


def test_the_headings_and_closing_lines_are_bold_and_coloured_by_result_on_a_terminal():
    """The heading's name is bold and its underline in the accent colour; in the closing line each result has its
    colour, as in the finding's done line, so the category's outcome is found without colouring its heading."""
    out = Tty()
    progress = RunProgress(out, clock=Clock(), env={}, live=False)
    st = progress.st
    plan = _category_plan("T-1", "xss")
    progress.begin([plan])
    progress.finding(plan)
    progress.finished(plan, ProbeResult(verdict="confirmed", rationale="r"))
    progress.close()
    text = out.getvalue()
    heading = "Cross-Site Scripting (XSS): testing 1 finding"
    assert (st("Cross-Site Scripting (XSS)", "bold") + ": testing 1 finding\n" + st("─" * len(heading), "accent")
            in text)
    assert st("1 of 1 verified", "critical") in text and "Cross-Site Scripting (XSS): " in text


def test_under_a_category_heading_the_start_entry_leaves_out_what_the_heading_says():
    """VER-026: the heading is underlined as long as it is, also without a terminal; under it the start entry gives
    no class, and no title that only repeats the category's name."""
    from dataclasses import replace

    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={})
    generic = replace(_category_plan("T-1", "injection", cwe="CWE-89"), title="SQL Injection")
    specific = replace(_category_plan("T-2", "injection", cwe="CWE-89"), title="Blind SQL injection via cookie id")
    progress.begin([generic, specific])
    for plan in (generic, specific):
        progress.finding(plan, agent=False)
    progress.close()
    rows = _rows(out)
    heading = rows.index("SQL injection: testing 2 findings")
    assert rows[heading + 1] == "─" * len(rows[heading])
    first, second = (row for row in rows if " start " in row)
    assert first.endswith("  high") and "injection" not in first.lower()
    assert second.endswith("  Blind SQL injection via cookie id · high")


def test_a_findings_further_variants_follow_under_a_heading_of_their_own():
    """VER-026: a finding's further variants come after every other finding; they come back under
    `Second round: N further variants` with no closing line, the class after the severity since
    no category heading names it, and the category they left closes before them."""
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={})
    first, later = _category_plan("T-1", "xss", variant="v1"), _category_plan("T-1", "xss", variant="v2")
    other = _category_plan("T-2", "xss")
    progress.begin([first, later, other])
    for plan, verdict in ((first, "confirmed"), (other, "inconclusive"), (later, "inconclusive")):
        progress.finding(plan)
        progress.finished(plan, ProbeResult(verdict=verdict, rationale="r"))
    progress.close()
    rows = _unruled(_rows(out))
    closing = rows.index("Cross-Site Scripting (XSS): 1 of 2 verified · 1 undecided · 0s")
    assert rows[closing + 1:closing + 3] == ["", "Second round: 1 further variant"]
    start = rows[closing + 3]
    assert " 1/2 T-1  start " in start and "Basket of another user readable · high · xss" in start
    assert [row for row in rows if row.startswith("Second round")] == [rows[closing + 2]]


def test_a_prerequisite_of_another_category_gets_a_heading_of_its_own():
    """A prerequisite hoisted ahead of its dependant (VER-026) splits that category; each part is headed with the
    findings it holds."""
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={})
    a, prerequisite, b = (_category_plan("T-1", "xss"), _category_plan("T-2", "access-control"),
                          _category_plan("T-3", "xss"))
    progress.begin([a, prerequisite, b])
    for plan in (a, prerequisite, b):
        progress.finding(plan)
        progress.finished(plan, ProbeResult(verdict="inconclusive", rationale="r"))
    progress.close()
    headings = [row for row in _unruled(_rows(out)) if row.endswith(" finding")]
    assert headings == ["Cross-Site Scripting (XSS): testing 1 finding", "Access control: testing 1 finding",
                        "Cross-Site Scripting (XSS): testing 1 finding"]


def test_the_status_line_names_the_category_and_the_findings_place_in_it(monkeypatch):
    monkeypatch.setenv("COLUMNS", "160")
    out = Tty()
    progress = RunProgress(out, model="m", clock=Clock(), env={})
    one, two = _category_plan("T-1", "xss"), _category_plan("T-2", "xss")
    progress.begin([one, two])
    progress.finding(one)
    progress.finished(one, ProbeResult(verdict="inconclusive", rationale="r"))
    progress.finding(two)
    progress.activity(1, 12)
    progress.tick()
    assert "Cross-Site Scripting (XSS) 2 of 2 · step 1/12 · m plans" in SGR.sub("", out.getvalue().rsplit("\n", 1)[1])
    progress.close()


def _variant_run(plans, verdicts, recorder=None):
    """Runs `plans` with a probe that answers each variant (or finding) from `verdicts`; returns what the probe
    ran and the run's results."""
    ran = []

    class Probe:
        cls = "access-control"

        def run(self, ctx):
            ran.append((ctx.plan.id, ctx.plan.variant_id))
            verdict = verdicts.get(ctx.plan.variant_id or ctx.plan.id, "inconclusive")
            proof = {"checked": True, "variant": ctx.plan.variant_id, "steps": [1]} if verdict == "confirmed" else {}
            return ProbeResult(verdict=verdict, proof=proof, rationale="r")

    scope = {"base_url": "https://app.example.com", "hosts": ["app.example.com"]}
    doc = run_verification(assessment_path="a.yaml", scope=scope, scope_path="s.yaml", plans=plans, limits=Limits(),
                           identities=[], registry=ProbeRegistry({"access-control": Probe()}), verifier_version="t",
                           target_base=scope["base_url"], authorization={}, progress=recorder)
    return ran, doc["results"]


def test_a_confirmed_findings_other_variants_are_not_tested(tmp_path):
    """VER-026: once a variant confirms, the finding's remaining variants are not tested. They wait until every
    other selected finding has been tested and are recorded as not tested, naming the variant that confirmed it;
    no agent runs for them. Here T-1/v1 confirms, so T-1/v2 comes after T-2 and T-3 without a test."""
    from dataclasses import replace

    t1 = [replace(_plan("T-1"), variant_id=v, variant_digest=v * 8) for v in ("v1", "v2")]
    recorder = Recorder()
    ran, results = _variant_run([t1[0], t1[1], _plan("T-2"), _plan("T-3")], {"v1": "confirmed"}, recorder)
    order = [event[1] for event in recorder.events if event[0] == "finished"]
    assert order == ["T-1", "T-2", "T-3", "T-1"]      # v2 held back to the end, after the other findings
    assert ("T-1", "v2") not in ran                    # no agent for it
    assert ("finding", "T-1", "no agent") in recorder.events
    v2 = next(r for r in results if r["finding_ref"].get("variant") == "v2")
    assert v2["verdict"] == "not-attempted"
    assert v2["rationale"] == "not tested: the finding was already confirmed through v1"


def test_an_unconfirmed_findings_variants_are_all_tested(tmp_path):
    """Refused case: without a confirmed variant every variant of the finding is still tested (VER-026)."""
    from dataclasses import replace

    t1 = [replace(_plan("T-1"), variant_id=v, variant_digest=v * 8) for v in ("v1", "v2")]
    ran, results = _variant_run(t1, {"v1": "inconclusive", "v2": "confirmed"})
    assert ran == [("T-1", "v1"), ("T-1", "v2")]
    assert [r["verdict"] for r in results] == ["inconclusive", "confirmed"]


def test_a_finding_that_depends_on_a_confirmed_one_is_still_tested(tmp_path):
    """VER-026: the held-back, untested variants of a confirmed prerequisite do not block the finding that
    depends on it."""
    from dataclasses import replace

    t1 = [replace(_plan("T-1"), variant_id=v, variant_digest=v * 8) for v in ("v1", "v2")]
    dependant = replace(_plan("T-2"), context={"dependencies": ["T-1"]})
    ran, _ = _variant_run([t1[0], t1[1], dependant], {"v1": "confirmed"})
    assert ran == [("T-1", "v1"), ("T-2", None)]


def test_compact_is_default_and_quiet_keeps_setup_and_summary(tmp_path, monkeypatch, capsys):
    info = {"profile": "anthropic-api", "model": "m", "runtime": "Fake API", "auth": "none"}
    rows, out = _verify_run(tmp_path, monkeypatch, capsys, info)
    assert not any("step 1 ·" in row or "agent started" in row for row in rows)
    assert sum(" done " in row for row in rows) == 1
    assert "1/1 scheduled findings started" in out and "Readiness" in out
    assert "1/1 scheduled findings started" in (tmp_path / "out" / "verification.md").read_text()
    rows, out = _verify_run(tmp_path, monkeypatch, capsys, info, "--quiet", "--overwrite")
    assert not any("done" in row or "TIME" in row for row in rows)
    assert "Verdicts" in out and "Test plan" in out and "Preflight" in out and "Readiness" in out
    assert "\nResults\n" not in out
    with pytest.raises(SystemExit) as exc:
        cli.build_parser().parse_args(["verify", "--assessment", "a", "--url", "http://localhost",
                                      "--verbose", "--quiet"])
    assert exc.value.code == 2


def test_a_limit_never_fills_the_grid_with_untested_findings():
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={})
    plans = [_plan("T-1"), _plan("T-2")]
    progress.begin(plans)
    for i, plan in enumerate(plans):
        progress.finding(plan, agent=i == 0)
        progress.finished(plan, ProbeResult(verdict="not-attempted" if i else "inconclusive",
                                           rationale="time", limits_hit="time"))
    progress.close()
    assert "100%" not in out.getvalue()
    assert [row.split()[4] for row in _rows(out) if " done " in row] == ["50%", "50%"]
    assert progress.effort.started == {"T-1"}


def test_compact_groups_variants_includes_review_time_and_shows_only_final_objections(monkeypatch):
    from dataclasses import replace

    from appsec_verifier.verify import evidence_review

    out, clock = io.StringIO(), Clock()
    progress = RunProgress(out, clock=clock, env={}, detail="compact")
    plans = [replace(_plan(), variant_id=v, variant_digest=v * 8) for v in ("v1", "v2")]

    class Probe:
        def run(self, ctx):
            clock.now += 12
            if ctx.plan.variant_id == "v1":
                ctx.progress.step({"tool": "technical_review", "result": {"status": "needs-attention",
                                   "issues": [{"detail": "Temporary objection"}]}})
                return ProbeResult("inconclusive", confidence="low", technical_review={"status": "needs-attention"})
            return ProbeResult("confirmed", confidence="medium", proof={"checked": True, "variant": "v2"})

    def review(group, *, stop):
        assert len(group) == 2 and not stop
        progress.evidence_review("T-1", "review", 0, "Review started")
        clock.now += 9
        progress.evidence_review("T-1", "quality", 1, "needs-attention")
        progress.evidence_review("T-1", "issue", 1, "v2: " + HOSTILE + "Long review text")
        for _, result in group:
            result.evidence_review = {"status": "needs-attention", "issues": [{"detail": "Long review text"}]}

    monkeypatch.setattr(evidence_review, "review_finding", review)
    scope = {"base_url": "https://app.example.com", "hosts": ["app.example.com"]}
    run_verification(assessment_path="a.yaml", scope=scope, scope_path="s.yaml", plans=plans, limits=Limits(),
                     identities=[], registry=ProbeRegistry({"access-control": Probe()}), verifier_version="t",
                     target_base=scope["base_url"], authorization={}, progress=progress)
    progress.close()
    done = [row for row in _rows(out) if " done " in row]
    assert len(done) == 1 and "● verified · high · confidence medium · 33s" in done[0]
    assert "Technical QA needs attention · 1 open evidence issue" in done[0]
    assert "2/2 variants tested" in done[0]
    assert not any(t in out.getvalue() for t in (HOSTILE, "Long review text", "Temporary objection"))


@pytest.mark.parametrize("depth, red, teal", [("", "38;5;231;48;5;124", "38;5;231;48;5;30"),
                                               ("truecolor", "48;2;182;35;36", "48;2;27;124;131")])
def test_compact_sets_verified_and_confirmed_in_code_on_a_background(depth, red, teal):
    """VER-073: the verdict leads and carries the colour, not the severity beside it."""
    from dataclasses import replace

    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={"FORCE_COLOR": "1", "COLORTERM": depth}, detail="compact")
    plans = [_plan("T-1"), replace(_plan("T-2"), confirmed_in_code=True), _plan("T-3")]
    verdicts = ["confirmed", "inconclusive", "inconclusive"]
    progress.begin(plans)
    for plan, verdict in zip(plans, verdicts, strict=True):
        progress.finding(plan)
        progress.finished(plan, ProbeResult(verdict))
        progress.finding_result(plan, [{"verdict": verdict, "confirmed_in_code": plan.confirmed_in_code}], {})
    progress.close()
    verified, in_code, undecided = [row for row in _rows(out) if re.match(r"\d\d:\d\d:\d\d", SGR.sub("", row))]
    assert f"{red};1m ● verified \x1b[0m" in verified and teal not in verified
    assert f"{teal};1m ◆ confirmed in code \x1b[0m" in in_code and red not in in_code
    assert ";48;" not in undecided and "? undecided" in undecided
    assert all("mhigh\x1b[0m" in row for row in (verified, in_code, undecided))        # grey, not in its own colour
    # the marks stand in one column, with and without a background
    assert {re.search("[●◆?]", SGR.sub("", row)).start() for row in (verified, in_code, undecided)} == {10}


def _coloured(monkeypatch, *, width=120, parallel=False, live=False, remaining=1500):
    """Two findings in compact progress with colour: its rows without colour codes, and the progress."""
    monkeypatch.setenv("COLUMNS", str(width))
    clock, out = Clock(), Tty() if live else io.StringIO()
    start, plans = clock(), [_plan("T-1"), _plan("T-2")]
    progress = inner = RunProgress(out, clock=clock, env={"FORCE_COLOR": "1"}, detail="compact", live=live,
                                   spent=lambda: 0.42, cost_limit=10,
                                   timing=lambda: (clock() - start, remaining - (clock() - start)))
    if parallel:
        progress = ParallelProgress(inner, 2)
    progress.begin(plans)
    for plan in plans:
        if parallel:
            progress.start_unit()
        progress.finding(plan)
        clock.now += 65
        if live and plan is plans[1]:
            progress.activity(3, 12)
            inner.tick()
        progress.finished(plan, ProbeResult("inconclusive"))
        progress.finding_result(plan, [{"verdict": "inconclusive", "confidence": "low"}], {})
        if parallel:
            progress.end_unit()
    progress.close()
    return [SGR.sub("", row) for row in _rows(out)]


def test_colour_shows_sections_instead_of_the_grid(monkeypatch):
    rows = _coloured(monkeypatch)
    text = "\n".join(rows)
    assert not any(word in text for word in ("PROGRESS", "DETAIL", " done ", "%"))
    assert rows[2].startswith("   high · Access control") and rows[2].endswith("  0s · budget 25m")
    assert re.fullmatch(r"\d\d:\d\d:\d\d  \? undecided  high · confidence low +1m05s    \$0\.42", rows[3])
    assert rows[4].startswith(" " * 12) and rows[4].strip()
    second = next(n for n, row in enumerate(rows) if "2/2 T-2" in row)
    assert rows[second - 1] == "" and rows[second + 1].endswith("  1m05s · ~1m left · budget 23m")
    assert {len(rows[n]) for n in (2, 3, second + 1, second + 2)} == {119}      # one right edge


def test_findings_tested_together_show_no_run_times_in_their_headings(monkeypatch):
    rows = _coloured(monkeypatch, parallel=True)
    assert sum("2 findings are tested at the same time" in row for row in rows) == 1
    assert not any("budget" in row for row in rows) and sum("? undecided" in row for row in rows) == 2


def test_the_sections_fit_a_narrow_window(monkeypatch):
    rows = _coloured(monkeypatch, width=50)
    assert all(len(row) < 50 for row in rows) and "budget 25m" in " ".join(rows)


def test_the_sections_say_when_the_time_will_not_suffice(monkeypatch):
    text = "\n".join(_coloured(monkeypatch, remaining=100))
    assert "exceeds the remaining time budget" in text and "short by 30s" in text


def test_the_status_line_names_its_times_without_column_titles(monkeypatch):
    text = "\n".join(_coloured(monkeypatch, live=True))
    assert re.search(r"2/2 T-2  ━+─+ 50% · 2m10s · <1m left · budget 22m · Access control 2 of 2 · \$0\.42 of", text)


def test_compact_deferred_sibling_keeps_the_confirmation_and_skips_do_not_count_as_attempts():
    from dataclasses import replace

    plans = [replace(_plan(), variant_id=v, variant_digest=v * 8) for v in ("v1", "v2")] + [_plan("T-2")]
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={}, detail="compact")
    _variant_run(plans, {"v1": "confirmed"}, progress)
    progress.close()
    done = [row for row in _rows(out) if " done " in row]
    assert len(done) == 2
    assert sum("T-1" in row and "● verified" in row and "1/2 variants tested" in row for row in done) == 1
    assert "2/2 findings · 2/3 variants attempted" in out.getvalue()


def test_compact_heads_each_test_with_what_is_tested():
    """VER-073: the finding's title and location, then severity, category and request, before its first result."""
    from dataclasses import replace

    context = {"variants": [{"request": {"method": "GET", "path": "/search",
                                         "inputs": [{"name": "q", "location": "query"}]}}]}
    grouped = [replace(_plan("T-2", cls="xss", title="Output not escaped"), instance=spot, location=spot)
               for spot in ("src/a.php:4", "src/b.php:9")]
    plans = [replace(_plan(title="Basket readable — a.ts:1"), verification_context=context), *grouped]
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={}, detail="compact")
    progress.begin(plans)
    for plan in [plans[0], grouped[0]]:
        progress.finding(plan)
    progress.finding(plans[0], agent=False)         # only recorded as not tested: no heading
    progress.finding(grouped[1])
    progress.close()
    rows = _rows(out)
    at = [n for n, row in enumerate(rows) if row.startswith("── ")]
    assert [rows[n].strip("─ ") for n in at] == [
        "1/2 T-1 · Basket readable — a.ts:1", "2/2 T-2 · Output not escaped — a.php:4",
        "2/2 T-2 · Output not escaped — b.php:9"]
    assert [rows[n + 1].strip() for n in at] == [
        "high · Access control · GET /search · q (query)",
        "high · Cross-Site Scripting (XSS) · location 1 of 2 · src/a.php:4 · no request in the assessment",
        "high · Cross-Site Scripting (XSS) · second round · location 2 of 2 · src/b.php:9"
        " · no request in the assessment"]
    assert all(rows[n - 1] == "" for n in at)


def test_the_compact_heading_wraps_and_shows_no_escape_or_secret(monkeypatch):
    monkeypatch.setenv("COLUMNS", "60")
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={"FORCE_COLOR": "1"}, detail="compact",
                           redact=lambda v: v.replace("s3cret", "***") if isinstance(v, str) else v)
    plan = _plan(title=f"A long title {HOSTILE} with s3cret that does not fit into one row")
    progress.begin([plan])
    progress.finding(plan)
    progress.close()
    text = SGR.sub("", out.getvalue())
    assert "\x1b" not in text and "s3cret" not in text and "***" in text
    heading = text[text.index("── "):].splitlines()
    assert len(heading) == 3 and all(len(row) < 60 for row in heading)


@pytest.mark.parametrize("detail", ["verbose", "quiet"])
def test_only_compact_progress_has_the_heading(detail):
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={}, detail=detail)
    progress.begin([_plan()])
    progress.finding(_plan())
    progress.close()
    assert "── " not in out.getvalue()


def test_compact_forecast_waits_for_three_attempts_and_updates_after_budget_recovers():
    clock, out = Clock(), io.StringIO()
    start = clock()
    remaining = 20
    progress = RunProgress(out, clock=clock, detail="compact", env={}, timing=lambda: (clock() - start, remaining))
    plans = [_plan(f"T-{n}") for n in range(10)]
    progress.begin(plans)
    for i, plan in enumerate(plans[:4]):
        progress.finding(plan)
        clock.now += 10
        if i == 3:
            remaining = 90
        progress.finished(plan, ProbeResult("inconclusive"))
        progress.finding_result(plan, [{"verdict": "inconclusive"}], {})
        if i == 1:
            assert "projected coverage" not in out.getvalue()
    progress.close()
    assert out.getvalue().count("exceeds the remaining time budget") == 1
    assert "projected coverage ~5/10 findings · short by 50s" in out.getvalue()
    assert _rows(out)[-1].endswith("projected coverage ~10/10 findings")


def test_verbose_review_uses_the_declared_variant_instead_of_the_digest():
    from dataclasses import replace

    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={})
    plan = replace(_plan(), variant_id="v2", variant_digest="a" * 64)
    progress.begin([plan])
    progress.finding(plan)
    progress.evidence_review("T-1", "issue", 0, f"T-1-{'a' * 16}: Missing evidence.")
    progress.close()
    assert "v2 · Missing evidence." in out.getvalue()


@pytest.mark.parametrize("parallel", [1, 2])
def test_compact_includes_a_blocked_last_sibling_in_the_report_verdict(parallel):
    from dataclasses import replace

    from appsec_verifier.planning import evidence_id

    plans = [replace(_plan(), variant_id=v, variant_digest=v * 8) for v in ("v1", "v2")] + [_plan("T-2")]
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={}, detail="compact")

    class Probe:
        def run(self, ctx):
            assert ctx.plan.variant_id != "v2"
            return ProbeResult("not-reproducible", confidence="medium", proof={"checked": True})

    scope = {"base_url": "https://app.example.com", "hosts": ["app.example.com"]}
    run_verification(assessment_path="a.yaml", scope=scope, scope_path="s.yaml", plans=plans, limits=Limits(),
                     identities=[], registry=ProbeRegistry({"access-control": Probe()}), verifier_version="t",
                     target_base=scope["base_url"], authorization={}, progress=progress, parallel=parallel,
                     skipped={evidence_id(plans[1]): "no test identity"})
    progress.close()
    done = [row for row in _rows(out) if " done " in row]
    assert len(done) == 2 and "T-1" in done[0] and "T-2" in done[1]
    assert "undecided · high · confidence unavailable" in done[0] and "1/2 variants tested" in done[0]
    assert "not reproduced · high · confidence medium" in done[1]
