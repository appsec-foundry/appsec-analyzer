"""The model's plan of the run before the first test (VER-084): what it reads, how it is checked, what uses it."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
import yaml

from appsec_verifier import cli, run_plan
from appsec_verifier.agent.hosts import HostCallError, HostPlanner, HostReply
from appsec_verifier.agent.prompts import _seed
from appsec_verifier.limits import LimitExceeded, Limits, RunBudget
from appsec_verifier.loader import plans_from
from appsec_verifier.planning import expand_variants
from appsec_verifier.scope import ScopeGuard

SCOPE = {"schema_version": 1, "base_url": "https://app.example.com", "owner": {"name": "tester"},
         "window": {"from": "2026-01-01T00:00:00Z", "until": "2099-12-31T23:59:59Z"}}


def _threat(n: int, **extra) -> dict:
    return {"id": f"T-{n:03d}", "cwe": "CWE-89", "severity": "high", "title": f"SQL injection {n}",
            "scenario": f"GET /rest/search{n}?q=' breaks the query.",
            "evidence": {"file": f"routes/search{n}.ts", "line": 3, "excerpt": "db.query(SOURCE_LINE)"}, **extra}


def _doc(*threats, cases=()) -> dict:
    return {"threats": list(threats), "abuse_case_analysis": {"cases": list(cases)}}


def _row(fid, approach="Send a quote in q and compare the answers.", needs=(), builds_on=()):
    return {"id": fid, "approach": approach, "needs": list(needs), "builds_on": list(builds_on)}


def _answer(*rows, shared=(), summary="Search first."):
    return {"summary": summary, "shared_preparations": list(shared), "findings": list(rows)}


class Model:
    """A planner whose structured call gives `answer` or raises it, and keeps what it was sent."""

    def __init__(self, answer):
        self.answer, self.sent, self.steps = answer, [], []

    def structured(self, ctx, system, payload, schema, *, images=(), phase=None):
        self.sent.append(json.loads(payload))
        assert phase == "Run planning" and schema is run_plan.SCHEMA
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    def next_step(self, ctx, history):
        self.steps.append((ctx.plan.id, _seed(ctx)))
        return {"verdict": {"verdict": "inconclusive", "rationale": "stop"}}


def _make(model, doc, plans=None, **limits):
    plans = plans_from(doc) if plans is None else plans
    return run_plan.make(model, plans, doc, run={"identities": []}, guard=ScopeGuard(SCOPE),
                         budget=RunBudget(Limits(**limits)))


# ── what the model reads ─────────────────────────────────────────────────────


def test_the_call_names_findings_requests_abuse_cases_and_no_source_or_credential():
    path = {"access": {"reason": "no login needed"}, "effect": {"reason": "reads all users"}}
    case = {"id": "AC-1", "title": "Take over an account", "chain_verdict": "viable",
            "matched_finding_ids": ["F-001", "F-900"],
            "steps": [{"finding_id": "F-1", "outcome": "read the hash"},
                      {"finding_id": "F-900", "outcome": "crack it"}]}
    doc = _doc(_threat(1, exploit_path=path, scenario="GET /rest/search1?q=x with password=hunter2secret"),
               cases=[case, {"title": "elsewhere", "matched_finding_ids": ["F-900"]}, "junk"])
    model = Model(_answer(_row("T-001")))
    assert _make(model, doc).status == "used"
    sent = model.sent[0]
    row = sent["findings"][0]
    assert row["id"] == "T-001" and row["requests"] == ["GET /rest/search1"]
    assert row["exploit_path"] == {"access": "no login needed", "effect": "reads all users"}
    assert sent["abuse_cases"] == [{"title": "Take over an account", "verdict": "viable", "findings": ["T-001"],
                                    "steps": [{"finding": "T-001", "does": "read the hash"}, {"does": "crack it"}]}]
    text = json.dumps(sent)
    assert "SOURCE_LINE" not in text and "hunter2secret" not in text


@pytest.mark.parametrize("analysis", [None, "x", {"cases": "x"}, {"cases": [{"steps": 3, "matched_finding_ids": 4}]}])
def test_a_malformed_abuse_case_analysis_gives_no_cases(analysis):
    assert run_plan.abuse_cases({"abuse_case_analysis": analysis}, ["T-001"]) == []


def test_the_descriptions_of_many_findings_share_a_fixed_room():
    doc = _doc(*(_threat(n, scenario=f"GET /x{n} " + "word " * 300) for n in range(1, 301)))
    rows = run_plan.payload(plans_from(doc), doc, {})["findings"]
    assert len(rows) == 300 and sum(len(r["description"]) for r in rows) <= run_plan._TEXT_TOTAL


# ── the check of the answer ──────────────────────────────────────────────────


def test_the_plan_cannot_add_remove_or_repeat_a_finding():
    plan = run_plan.check(_answer(_row("T-3"), _row("T-99"), _row("T-1", builds_on=["T-3", "T-99", "T-1"]),
                                  _row("T-3", "again"),
                                  shared=[{"preparation": "an order", "findings": ["T-1", "T-99"]},
                                          {"preparation": "a cart", "findings": ["T-1", "T-3"]}]),
                          ["T-1", "T-2", "T-3"])
    assert list(plan.findings) == ["T-3", "T-1", "T-2"]          # T-2, left out, stays behind T-1
    assert plan.unplanned == ["T-2"] and plan.findings["T-2"] == {}
    assert plan.findings["T-3"]["approach"].startswith("Send a quote")
    assert plan.findings["T-1"]["builds_on"] == ["T-3"]
    assert plan.shared == [{"preparation": "a cart", "findings": ["T-1", "T-3"]}]


def test_texts_are_cut_to_fixed_lengths():
    plan = run_plan.check(_answer(_row("T-1", "word " * 900, needs=["need " * 200] * 9), summary="s " * 900), ["T-1"])
    part = plan.findings["T-1"]
    assert len(part["approach"]) <= 400 and len(part["needs"]) == 4 and len(part["needs"][0]) <= 160
    assert len(plan.summary) <= 500


@pytest.mark.parametrize("answer", [
    "no json", '{"findings": [], "findings": []}', [], {}, {"findings": "x"}, None,
    _answer(), _answer(_row("T-900")), _answer(_row("T-001")),        # one of three findings
    _answer({**_row("T-001"), "scope": "https://elsewhere.example"}, _row("T-002"), _row("T-003")),
])
def test_an_unusable_answer_leaves_the_run_without_a_plan(answer):
    doc = _doc(*(_threat(n) for n in (1, 2, 3)))
    plan = _make(Model(answer), doc)
    assert plan.status == "none" and plan.reason.startswith("the model's plan was not usable")
    plans = plans_from(doc)
    assert run_plan.apply(plan, plans, plans) == plans


@pytest.mark.parametrize("error, reason", [
    (HostCallError("Claude CLI call failed: timeout"), "Claude CLI call failed: timeout"),
    (LimitExceeded("cost", "cost ceiling reached"), "the run's cost limit was reached"),
])
def test_a_failed_call_or_a_limit_leaves_the_run_without_a_plan(error, reason):
    plan = _make(Model(error), _doc(_threat(1)))
    assert (plan.status, plan.reason) == ("none", reason)


def test_the_call_counts_against_the_runs_limits_and_a_reached_one_stops_it():
    class Host:
        label, profile, model, broken, calls = "Fake", "fake", "m", None, 0

        def call(self, system, prompt, timeout, budget, *, schema=None, images=()):
            self.calls += 1
            return HostReply(step=_answer(_row("T-001")), usd=0.2)

    host, doc = Host(), _doc(_threat(1))
    budget = RunBudget(Limits(max_calls=1))
    ask = lambda: run_plan.make(HostPlanner(host), plans_from(doc), doc, run={}, guard=ScopeGuard(SCOPE),  # noqa: E731
                                budget=budget)
    assert ask().status == "used" and budget.calls == 1 and budget.cost == 0.2
    assert ask().reason == "the run's calls limit was reached" and host.calls == 1


def test_a_password_that_is_a_plain_word_never_reaches_the_model_and_leaves_the_shown_plan_readable():
    """VER-016: `user` and `admin` are passwords here, and also part of a route and of ordinary text."""
    from appsec_verifier.auth.sessions import SessionManager

    identities = [{"role": f"account-{n}", "method": "form", "auth": {"username_env": f"U{n}", "password_env": f"P{n}"}}
                  for n in (1, 2)]
    sessions = SessionManager(identities, None, env={"U1": "anna", "P1": "user", "U2": "bert", "P2": "admin"})

    class Host:
        label, profile, model, broken = "Fake", "fake", "m", None

        def call(self, system, prompt, timeout, budget, *, schema=None, images=()):
            self.prompt = prompt
            request = json.loads(prompt)["findings"][0]["requests"][0].split()[1]
            approach = f"As unauthenticated user, GET {request}; look for user table data. Sign in with password=admin"
            return HostReply(step=_answer(_row("T-001", approach)), usd=0.0)

    host, doc = Host(), _doc(_threat(1, scenario="GET /user/about/admin?q=x shows the users."))
    plan = run_plan.make(HostPlanner(host), plans_from(doc), doc, run={}, guard=ScopeGuard(SCOPE),
                         budget=RunBudget(Limits()), sessions=sessions)
    assert "user" not in host.prompt and "admin" not in host.prompt and "[redacted]" not in host.prompt
    approach = plan.findings["T-001"]["approach"]
    assert approach.startswith("As unauthenticated user, GET /user/about/admin; look for user table data.")
    assert "password=admin" not in approach and "[word-" not in approach


# ── order and hand-over ──────────────────────────────────────────────────────


def test_apply_orders_whole_findings_and_keeps_the_assessments_prerequisites_first():
    doc = _doc(_threat(1), _threat(2, verification_dependencies=["T-003"]), _threat(3), _threat(4))
    plans = expand_variants(plans_from(doc))
    tested = [p for p in plans if p.id != "T-004"]
    plan = run_plan.check(_answer(_row("T-002", builds_on=["T-001"]), _row("T-001", builds_on=["T-002"]),
                                  _row("T-003")), ["T-001", "T-002", "T-003"])
    out = run_plan.apply(plan, plans, tested)
    ids = [p.id for p in out]
    assert sorted(ids) == sorted(p.id for p in plans) and ids[-1] == "T-004"
    assert ids.index("T-003") < ids.index("T-002")
    links = {p.id: p.context["run_plan"]["builds_on"] for p in out[:-1]}
    assert links["T-002"] == ["T-001"] and links["T-001"] == []       # the cycle is cut
    assert "run_plan" not in out[-1].context
    assert [p.context["run_plan"]["position"] for p in out[:-1]] == [1, 2, 3]
    assert "run_plan" not in plans[0].context                         # the caller's plans stay as they were


# ── the whole run ────────────────────────────────────────────────────────────


def _verify(tmp_path, monkeypatch, model, doc, *extra):
    from appsec_verifier.tools import httpx_transport

    (tmp_path / "a.yaml").write_text(yaml.safe_dump(doc))
    (tmp_path / "s.yaml").write_text(yaml.safe_dump(SCOPE))
    info = {"profile": "anthropic-api", "model": "claude-sonnet-5", "runtime": "fake", "auth": "none"}
    monkeypatch.setattr(cli, "_build_planner_factory", lambda args: (lambda: model, info))
    monkeypatch.setattr(cli, "_model_test", lambda *a, **k: cli.Check("Model test", "ok", "ok"))
    monkeypatch.setattr(httpx_transport, "transport_from_scope", lambda scope: lambda method, url, headers, **kw:
                        SimpleNamespace(status_code=200, headers={}, text="ok", content=b"ok", url=url))
    rc = cli.main(["verify", "--assessment", str(tmp_path / "a.yaml"), "--scope", str(tmp_path / "s.yaml"),
                   "--output", str(tmp_path / "out"), "--yes", "--rate", "0", "--screenshots", "none",
                   "--parallel", "1", *extra])
    return rc, yaml.safe_load((tmp_path / "out" / "verification.yaml").read_text())


def test_a_run_follows_the_plan_and_shows_it_on_the_console_and_in_the_report(tmp_path, monkeypatch, capsys):
    shared = [{"preparation": "a product to search for", "findings": ["T-001", "T-003"]}]
    first = _row("T-003", "Compare a true and a false \x1b[31mcondition | in q.", needs=["a stored product"])
    model = Model(_answer(first,
                          _row("T-001", builds_on=["T-003"]), _row("T-002"), shared=shared))
    rc, report = _verify(tmp_path, monkeypatch, model, _doc(*(_threat(n) for n in (1, 2, 3))))
    out = capsys.readouterr()
    assert rc == 0 and list(dict.fromkeys(fid for fid, _ in model.steps)) == ["T-003", "T-001", "T-002"]
    assert out.out.index("Run plan      Sonnet 5 plans 3 findings") > out.out.index("Preflight")
    for shown in ("Search first.", "Shared preparation", "a product to search for (T-001, T-003)",
                  "Order and approach", "needs a stored product", "after T-003"):
        assert shown in out.out
    assert "\x1b" not in out.out + out.err and "Plan  Compare a true and a false" in out.err
    seeds = dict(model.steps)
    assert "a starting point you may deviate from, neither evidence nor permission" in seeds["T-001"]
    assert '"builds_on":["T-003"]' in seeds["T-001"] and '"a product to search for"' in seeds["T-001"]
    assert report["meta"]["run_plan"]["status"] == "used"
    assert [r["run_plan"]["position"] for r in report["results"]] == [1, 2, 3]
    markdown = (tmp_path / "out" / "verification.md").read_text()
    assert "## Appendix: run plan" in markdown and "a stored product" in markdown
    assert 'id="run-plan"' in (tmp_path / "out" / "verification.html").read_text()
    from appsec_verifier.verify.report import read_report

    assert read_report(tmp_path / "out" / "verification.yaml")[1] == []


def test_without_a_usable_plan_the_run_says_so_and_keeps_its_order(tmp_path, monkeypatch, capsys):
    model = Model(HostCallError("Claude API call failed: overloaded"))
    rc, report = _verify(tmp_path, monkeypatch, model, _doc(*(_threat(n) for n in (1, 2))))
    out = capsys.readouterr().out
    assert rc == 0 and list(dict.fromkeys(fid for fid, _ in model.steps)) == ["T-001", "T-002"]
    assert "no plan: Claude API call failed: overloaded" in out and "continues in the order of the test plan" in out
    assert report["meta"]["run_plan"] == {"status": "none", "reason": "Claude API call failed: overloaded"}
    assert "The run's plan for this finding" not in model.steps[0][1]
    assert "**Run plan:** none, Claude API call failed: overloaded" in (tmp_path / "out/verification.md").read_text()


def test_no_plan_makes_no_planning_call(tmp_path, monkeypatch, capsys):
    model = Model(AssertionError("no planning call"))
    _, report = _verify(tmp_path, monkeypatch, model, _doc(_threat(1)), "--no-plan")
    assert model.sent == [] and report["meta"]["run_plan"] == {"status": "off"}
    assert "not made (--no-plan)" in capsys.readouterr().out


def test_quiet_shows_the_summary_without_the_findings(tmp_path, monkeypatch, capsys):
    _verify(tmp_path, monkeypatch, Model(_answer(_row("T-001"))), _doc(_threat(1)), "--quiet")
    out = capsys.readouterr().out
    assert "Search first." in out and "Order and approach" not in out


@pytest.mark.parametrize("width", [80, 120])
def test_with_colour_no_line_of_the_plan_runs_past_the_console(monkeypatch, width):
    import re

    from appsec_verifier.term_style import Style

    monkeypatch.setenv("COLUMNS", str(width))
    plans = plans_from(_doc(*(_threat(n, title="A long title " * 9) for n in (1, 2))))
    plan = run_plan.check(_answer(_row("T-001", "Compare answers " * 15, needs=["a record of its own " * 6] * 3),
                                  _row("T-002", builds_on=["T-001"]), summary="First the search. " * 20),
                          ["T-001", "T-002"])
    lines = cli._run_plan(Style(True), plan, plans)
    assert max(len(re.sub(r"\x1b\[[0-9;]*m", "", line)) for line in lines) < width
