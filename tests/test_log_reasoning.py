"""VER-079: what the test agent attempted and why. A refused step names the attempted action; with --log-reasoning
the agent states its reasoning with each step, which goes to the action log and the console and nowhere else; the
offline analysis lists the refused steps per finding."""
from __future__ import annotations

import io
import json
import re
from types import SimpleNamespace

import pytest
from test_agent_tools import Resp, _ctx
from test_analysis import _row, _save, _stamp
from test_hosts import _ctx as _prompt_ctx
from test_progress import Clock, _plan, _rows

from appsec_verifier import cli
from appsec_verifier.agent import AgentProbe
from appsec_verifier.agent.hosts import HostPlanner
from appsec_verifier.agent.steps import (
    REASONING_CAP,
    STEP_SCHEMA,
    check_action,
    parse_step,
    step_schema,
    system_prompt,
)
from appsec_verifier.guided import _FLAGS
from appsec_verifier.progress import RunProgress
from appsec_verifier.verify import analysis
from appsec_verifier.verify.actionlog import ActionLog

WHY = "The basket route takes an id, so I read my own basket first to learn its shape."


def _wire(action, reasoning=None, **args):
    return {"action": action, "args_json": json.dumps(args), "note": "read the own basket",
            **({} if reasoning is None else {"reasoning": reasoning})}


# ── the step contract ─────────────────────────────────────────────────────────

def test_the_reasoning_is_asked_for_only_with_the_option():
    plain, asked = _prompt_ctx(), _prompt_ctx()
    asked.log_reasoning = True
    assert "reasoning" not in step_schema(plain)["properties"] and "reasoning" not in STEP_SCHEMA["properties"]
    assert '"reasoning"' not in system_prompt(plain)
    schema = step_schema(asked)
    assert schema["properties"]["reasoning"] == {"type": "string"} and "reasoning" in schema["required"]
    assert schema["additionalProperties"] is False
    grown = len(system_prompt(asked)) - len(system_prompt(plain))
    assert 0 < grown < 250 and "it is logged for the operator and decides nothing" in system_prompt(asked)


def test_a_step_keeps_its_reasoning_trimmed_and_capped():
    step = parse_step(_wire("http_request", "  first line\nsecond   line ", path="/a"))
    assert step == {"tool": "http_request", "args": {"path": "/a"}, "note": "read the own basket",
                    "reasoning": "first line second line"}
    assert len(parse_step(_wire("http_request", "x" * 5000, path="/a"))["reasoning"]) == REASONING_CAP
    assert "reasoning" not in parse_step(_wire("http_request", path="/a"))            # a host may drop it
    assert check_action(step) == step
    refused = parse_step(_wire("http_request", WHY, nonsense=1))
    assert refused["refused"] == "http_request" and refused["reasoning"] == WHY
    assert check_action(refused)["reasoning"] == WHY


@pytest.mark.parametrize("step", [
    _wire("http_request", 7, path="/a"),
    _wire("http_request", ["because"], path="/a"),
    {**_wire("http_request", WHY, path="/a"), "thoughts": "more"},                    # no further field
])
def test_a_reasoning_that_is_no_text_or_another_field_is_no_step(step):
    assert parse_step(step)["verdict"]["verdict"] == "inconclusive"


def test_a_verdict_keeps_only_its_rationale():
    verdict = {"verdict": "inconclusive", "rationale": "nothing shown"}
    assert parse_step(_wire("submit_verdict", WHY, **verdict)) == {"verdict": verdict}


# ── through the loop ──────────────────────────────────────────────────────────

class Host:
    """A host that answers with scripted wire steps and records the prompts it was sent."""

    def __init__(self, steps):
        self.steps, self.prompts, self.schemas = list(steps), [], []

    def __call__(self, ctx, system, prompt, *, schema=None, phase=None):
        self.prompts.append(system + prompt)
        self.schemas.append(schema)
        return self.steps.pop(0)


def _run(tmp_path, *, option, steps=None):
    host = Host(steps or [
        _wire("http_request", WHY, path="/api/basket/1", role="customer-a"),
        _wire("http_request", "Maybe another host serves it.", path="https://elsewhere.example.org/x"),
        _wire("http_request", "The arguments were wrong.", nonsense=1),
        _wire("submit_verdict", "Nothing more to try.", verdict="inconclusive", rationale="no proof found"),
    ])
    planner = HostPlanner(host)
    planner._request = host
    records, shown = [], []
    ctx = _ctx(tmp_path, lambda *a, **k: Resp(200, '{"id": 1}'))
    ctx.log_reasoning = option
    ctx.log = records.append
    ctx.progress = SimpleNamespace(step=shown.append, activity=lambda *a, **k: None)
    result = AgentProbe("access-control", lambda: planner).run(ctx)
    return result, records, shown, host


def test_with_the_option_each_step_and_each_refusal_carries_the_reasoning_in_the_log_and_on_the_console(tmp_path):
    result, records, shown, host = _run(tmp_path, option=True)
    steps = [r for r in records if r.get("tool") == "http_request"]
    assert [r.get("reasoning") for r in steps] == [WHY, "Maybe another host serves it.",
                                                   "The arguments were wrong."]
    assert steps[1]["result"]["error_kind"] == "refused" and steps[2]["result"]["error_kind"] == "schema"
    assert steps[1]["args"] == {"path": "https://elsewhere.example.org/x"}       # what was attempted
    assert [r.get("reasoning") for r in shown if r.get("tool") == "http_request"] == [r["reasoning"] for r in steps]
    assert all("reasoning" in s["required"] for s in host.schemas)
    # Diagnostic only: no later prompt holds it, and the result is the one a run without the option gets.
    assert not any(WHY in p or "Maybe another host" in p for p in host.prompts)
    plain, plain_records, _, plain_host = _run(tmp_path, option=False)
    assert (result.verdict, result.rationale, result.proof) == (plain.verdict, plain.rationale, plain.proof)
    assert not any("reasoning" in r for r in plain_records)                      # sent unasked, it is not kept
    assert all("reasoning" not in s["properties"] for s in plain_host.schemas)
    assert "reasoning" not in json.dumps(result.poc, default=str)


def test_the_reasoning_is_redacted_like_every_log_record(tmp_path):
    log = ActionLog(tmp_path / "agent-log.jsonl", redact=lambda r: json.loads(json.dumps(r).replace("s3cr3t", "[x]")))
    log({"finding": "T-1", "step": 1, "tool": "http_request", "reasoning": "the token s3cr3t opens it"})
    log.close()
    text = (tmp_path / "agent-log.jsonl").read_text()
    assert "s3cr3t" not in text and "the token [x] opens it" in text


# ── the console ───────────────────────────────────────────────────────────────

REASON = "no matching route: " + "the finding names no request for this path " * 6
FAILED = {"step": 2, "tool": "http_request", "args": {"path": "/admin", "role": "customer-a"},
          "note": "try the admin page", "reasoning": WHY,
          "result": {"error": REASON, "error_kind": "refused"}}
READ = {"step": 1, "tool": "http_request", "args": {"path": "/a"}, "note": "read the page", "reasoning": WHY,
        "result": {"status": 200, "length": 2}}
CONTRACT = {"step": 3, "refused": "unknown action 'fetch_url'",
            "proposal": '{"tool": "fetch_url", "args": {"url": "/x"}}'}


def _console(*records, **options):
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={}, **options)
    progress.begin([_plan()])
    progress.finding(_plan())
    before = len(_rows(out))
    for record in records:
        progress.step(record)
    return _rows(out)[before:]


def test_a_refused_proposal_names_what_was_attempted():
    row, = _console(CONTRACT)
    assert "refused: unknown action 'fetch_url'" in row and 'attempted: {"tool": "fetch_url"' in row


def test_the_console_shows_the_reasoning_and_the_full_reason_only_with_the_option():
    plain = "\n".join(_console(READ, FAILED))
    assert "why:" not in plain and WHY not in plain and REASON[:150] in plain and REASON not in plain
    assert "GET /admin" in plain and "try the admin page" in plain            # the attempt, as before
    asked = _console(READ, FAILED, reasoning=True)
    assert len(asked) == 2 and all("why: " + WHY in row for row in asked)
    assert REASON.strip() in asked[1] and asked[1].split()[3] == "↻" and asked[0].split()[3] == "·"


def test_without_verbose_the_option_shows_the_refused_steps_and_no_others():
    assert _console(READ, FAILED, CONTRACT, detail="compact") == []
    rows = _console(READ, FAILED, CONTRACT, detail="compact", reasoning=True)
    assert len(rows) == 2 and "GET /admin" in rows[0] and "Idea: " + WHY in rows[0] and "fetch_url" in rows[1]
    assert _console(READ, FAILED, CONTRACT, detail="quiet", reasoning=True) == []


def test_a_refused_step_is_a_block_without_the_run_columns(monkeypatch):
    monkeypatch.setenv("COLUMNS", "90")
    out = io.StringIO()
    progress = RunProgress(out, clock=Clock(), env={"FORCE_COLOR": "1"}, detail="compact", reasoning=True)
    progress.begin([_plan()])
    progress.finding(_plan())
    before = len(_rows(out))
    for record in (FAILED, CONTRACT, {"step": 4, "stopped": "stagnation", "reason": "x"}):
        progress.step(record)
    rows = [re.sub(r"\x1b\[[0-9;]*m", "", row) for row in _rows(out)[before:]]
    assert all(len(row) < 90 for row in rows) and not any("T-1" in row or "%" in row for row in rows)
    text = re.sub(r"\s+", " ", " ".join(rows))
    failed, contract, stop = re.split(r" (?=\d\d:\d\d:\d\d [✗⚠])", text.strip())
    assert "✗ try the admin page step 2" in failed
    assert (failed.index("Idea " + WHY) < failed.index("Request GET /admin as customer-a")
            < failed.index("Refused " + REASON.strip()))
    assert "✗ Proposing a step step 3" in contract and "Proposal {" in contract
    assert "Refused unknown action 'fetch_url'" in contract
    assert stop.endswith("⚠ Stopped after repeated failed actions step 4")
    assert sum(row == "" for row in rows) == 3


# ── the offline analysis ──────────────────────────────────────────────────────

def _saved(tmp_path):
    _save(tmp_path, [_row(1, "T-1", "inconclusive", 0), _row(2, "T-2", "confirmed", 10),
                     _row(3, "odd\x1b[31m id", "inconclusive", 20)])
    rule = {"tool": "http_request", "result": {"error": "PRIVATE no matching route", "error_kind": "refused"}}
    schema = {"tool": "plan_test", "result": {"error": "PRIVATE\x1b[31m invalid", "error_kind": "schema"}}
    records = [dict(rule, finding="T-1", time=_stamp(1), args={"path": "/a"}),
               dict(rule, finding="T-1", time=_stamp(2), args={"path": "/b"}),
               dict(schema, finding="T-1", time=_stamp(3), args={}),
               {"finding": "T-2", "time": _stamp(11), "refused": "PRIVATE unknown action"},
               {"finding": "odd\x1b[31m id", "time": _stamp(21), "tool": "Bad Tool\x1b", "args": {},
                "result": {"error": "x", "error_kind": "refused"}},
               {"finding": "T-2", "time": _stamp(12), "tool": "http_request", "args": {},
                "result": {"status": 200}}]
    (tmp_path / "agent-log.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records))


def test_the_analysis_lists_the_refused_steps_per_finding_without_log_text(tmp_path):
    _saved(tmp_path)
    out = analysis.analyze(tmp_path)
    listed = out[out.index("Refused steps by finding"):].splitlines()[1:5]
    assert listed == ["  T-1  http_request · refused by a rule · 2",
                      "  T-1  plan_test · invalid arguments · 1",
                      "  T-2  step · refused proposal · 1",
                      "  Finding 3  step · refused by a rule · 1"]
    assert "PRIVATE" not in out and "\x1b" not in out and "Bad Tool" not in out


def test_the_reasons_follow_only_on_request_and_without_control_characters(tmp_path, capsys):
    _saved(tmp_path)
    assert cli.main(["analyze-run", str(tmp_path), "--reasons"]) == 0
    out = capsys.readouterr().out
    assert "    2× PRIVATE no matching route" in out and "    1× PRIVATE [31m invalid" in out
    assert "    1× PRIVATE unknown action" in out and "\x1b" not in out
    assert cli.main(["analyze-run", str(tmp_path)]) == 0
    assert "PRIVATE" not in capsys.readouterr().out


def test_a_run_without_refusals_lists_none(tmp_path):
    _save(tmp_path, [_row(1, "T-1", "confirmed", 0)])
    (tmp_path / "agent-log.jsonl").write_text(json.dumps(
        {"finding": "T-1", "time": _stamp(1), "tool": "http_request", "args": {}, "result": {"status": 200}}) + "\n")
    out = analysis.analyze(tmp_path)
    assert "Agent events  0 repeated failed actions" in out and "Refused steps" not in out


# ── the option ────────────────────────────────────────────────────────────────

def test_the_option_is_off_by_default_and_known_to_the_guided_run():
    base = ["verify", "--assessment", "a.yaml", "--target", "https://app.example.com"]
    assert cli.build_parser().parse_args(base).log_reasoning is False
    assert cli.build_parser().parse_args([*base, "--log-reasoning"]).log_reasoning is True
    assert ("log_reasoning", "--log-reasoning") in _FLAGS
