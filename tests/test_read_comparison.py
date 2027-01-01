"""VER-078: the Verifier sends the read comparisons of an access-control finding itself, as each identity of the
run, and decides in code which comparison of VER-010, VER-057 or VER-067 the answers meet. The agent names the
request and, for a record read, the records; the comparison it named and the steps it cites decide nothing."""
from __future__ import annotations

import copy
import json
from dataclasses import replace
from urllib.parse import urlsplit

import pytest
from test_agent_tools import Resp, _ctx
from test_existing_record import CARD_PLAN, TOKENS, card_context, cards, context, target
from test_experiments import STRATEGY
from test_own_access import ENV, IDENTITIES

from appsec_verifier.agent.loop import AgentProbe
from appsec_verifier.agent.prompts import _tool_defs
from appsec_verifier.agent.steps import _ARG_VALIDATORS, _offered_schema
from appsec_verifier.agent.tools import AgentTools, ToolError
from appsec_verifier.endpoints import Endpoint

MARKER = ("vrf1a2b3c4d", "5e6f7a8b")
REPORT = '{"orders": 41, "revenue": "12.300,00"}'
ADMIN, ONE, TWO = ("Bearer " + ENV[k] for k in ("C", "A", "B"))


def feedback_of(history):
    """What the Verifier reported after it sent the reads of the plan."""
    return next(h["result"] for h in history if h["tool"] == "experiment")


def function(kind, path):
    """A fake reporting function at `path`: `kind` decides who gets the report."""
    def transport(method, url, headers, **kw):
        assert method == "GET", "the comparison only reads"
        who = headers.get("Authorization")
        if kind == "catch-all":
            return Resp(200, "<html><app-root></app-root></html>")
        if urlsplit(url).path != path:
            return Resp(404, "<h1>Not found</h1>")
        if kind == "public":
            return Resp(200, REPORT)
        if who is None:
            return Resp(401, '{"error":"login required"}')
        if kind == "protected" and who != ADMIN:
            return Resp(403, '{"error":"admins only"}')
        if kind == "personal":
            return Resp(200, json.dumps({"report": REPORT, "viewer": who}))
        return Resp(200, REPORT)                                             # "signed-in": any account
    return transport


def run_function(tmp_path, kind, named, *, verdict="confirmed", cited=(2,), path="/rest/admin/report",
                 identities=IDENTITIES):
    """One plan naming `named` as its comparison, then a verdict citing `cited`; returns the result, the requests
    the target got and the history the agent saw last."""
    sent, seen = [], []

    def recording(method, url, headers, **kw):
        sent.append((urlsplit(url).path, headers.get("Authorization")))
        return function(kind, path)(method, url, headers, **kw)

    class Planner:
        def next_step(self, ctx, history):
            seen.append(json.loads(json.dumps(history, default=str)))
            if not history:
                return {"tool": "plan_test", "args": {"kind": "access-control", "path": path, **named,
                                                      "hypothesis": "A normal account reads the admin report",
                                                      "strategy": copy.deepcopy(STRATEGY)}}
            return {"verdict": {"verdict": verdict, "rationale": "the report is served", "proof_steps": list(cited)}}

    ctx = _ctx(tmp_path, recording, env=ENV, idents=copy.deepcopy(identities))
    ctx.plan = replace(ctx.plan, cwe="CWE-862", endpoints=(Endpoint("GET", path, None),))
    ctx.marker, ctx.assume_restrictions = MARKER, True
    return AgentProbe("access-control", Planner).run(ctx), sent, seen[-1]


# ── a function's read ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("named", [{"reference": "admin-1"}, {"signed_in": "account-1"}])
@pytest.mark.parametrize("kind, form", [("public", "signed_in"), ("signed-in", "reference")])
def test_the_answers_decide_the_comparison_whichever_one_the_plan_named(tmp_path, kind, form, named):
    """The flips of the reference runs: a privileged plan for a function anyone reads, and a plan without
    credentials for one only a signed-in account reads, both confirm; one wrong citation changes nothing."""
    result, sent, history = run_function(tmp_path, kind, named)
    assert result.verdict == "confirmed", result.rationale
    assert sent[:4] == [("/rest/admin/report", who) for who in (ADMIN, ONE, TWO, None)]
    assert sent[4][1] is None and sent[4][0].startswith("/rest/admin/" + MARKER[0]) and len(sent) == 5
    feedback = feedback_of(history)
    assert feedback["proof"] == "holds" and feedback["resolved"] == {
        form: "account-1" if form == "signed_in" else "admin-1"}
    assert ("answer without credentials, is shown" in feedback["next"]) is (form == "signed_in")
    assert result.proof["form"] == {"signed_in": "comparison-without-credentials",
                                    "reference": "privileged-comparison"}[form]
    assert result.proof["steps"] == [2, 3, 4, 5, 6] and result.proof["access_restriction"]["assumed"] is True
    assert "compare" in history[0]["result"]["experiment"] and form not in history[0]["result"]["experiment"]


def test_the_same_holds_for_another_function_and_other_accounts(tmp_path):
    """The variant: other names, another path, one normal account."""
    identities = [{"role": "clerk", "method": "bearer", "auth": {"token_env": "A"}},
                  {"role": "root", "method": "bearer", "auth": {"token_env": "C"}, "privileged": True}]
    result, sent, history = run_function(tmp_path, "signed-in", {"signed_in": "clerk"}, identities=identities,
                                         path="/internal/exports/ledger", cited=(3, 4))
    assert result.verdict == "confirmed", result.rationale
    assert [who for _, who in sent] == [ADMIN, ONE, None, None]
    assert feedback_of(history)["resolved"] == {"reference": "root"}


@pytest.mark.parametrize("kind, verdict, expected, why", [
    ("protected", "confirmed", "inconclusive", "no independent normal account"),
    ("protected", "blocked-by-control", "blocked-by-control", ""),
    ("protected", "not-reproducible", "inconclusive", "does not show that the function is protected"),
    ("personal", "confirmed", "inconclusive", "no independent normal account"),     # names the signed-in user
    ("catch-all", "confirmed", "inconclusive", "answers every path alike"),
    ("signed-in", "blocked-by-control", "inconclusive", "received the privileged answer"),
    ("signed-in", "not-reproducible", "inconclusive", "does not show that the function is protected"),
    ("public", "blocked-by-control", "inconclusive", "only confirms"),
])
@pytest.mark.parametrize("cited", [(2, 3, 4, 5, 6), (2,), (5, 6)])
def test_a_read_that_meets_no_comparison_confirms_nothing(tmp_path, kind, verdict, expected, why, cited):
    """Refused cases: each comparison keeps the proof it requires; the code only chooses between them, and the
    citation changes neither the verdict nor its reason."""
    result, _, history = run_function(tmp_path, kind, {"signed_in": "account-1"}, verdict=verdict, cited=cited)
    assert result.verdict == expected and why in result.rationale, result.rationale
    assert (feedback_of(history)["proof"] == "holds") is (kind in ("signed-in", "public"))


def test_a_run_limited_to_declared_access_still_needs_the_operators_restriction(tmp_path):
    """VER-010 is unchanged: the comparison holds, the restriction is missing."""
    sent = []

    class Planner:
        def next_step(self, ctx, history):
            if not history:
                return {"tool": "plan_test", "args": {"kind": "access-control", "path": "/rest/admin/report",
                                                      "reference": "admin-1", "hypothesis": "admin report"}}
            sent.append(history[-1]["result"])
            return {"verdict": {"verdict": "confirmed", "rationale": "served", "proof_steps": [2, 3, 4, 5, 6]}}

    ctx = _ctx(tmp_path, function("signed-in", "/rest/admin/report"), env=ENV, idents=copy.deepcopy(IDENTITIES))
    ctx.plan = replace(ctx.plan, cwe="CWE-862", endpoints=(Endpoint("GET", "/rest/admin/report", None),))
    ctx.marker, ctx.assume_restrictions = MARKER, False
    result = AgentProbe("access-control", Planner).run(ctx)
    assert result.verdict == "inconclusive", result.rationale
    assert sent[0]["proof"] != "holds" and sent[0]["resolved"] == {"reference": "admin-1"}


def _tools(tmp_path, *, cwe="CWE-862", path="/rest/admin/report", identities=IDENTITIES):
    ctx = _ctx(tmp_path, lambda *a, **k: Resp(), env=ENV, idents=copy.deepcopy(identities))
    ctx.plan = replace(ctx.plan, cwe=cwe, endpoints=(Endpoint("GET", path, None),))
    ctx.marker = MARKER
    return AgentTools(ctx)


def _plan(**extra):
    return {"kind": "access-control", "path": "/rest/admin/report", "hypothesis": "admin report", **extra}


def test_only_the_accepted_plan_sends_the_comparison_and_only_as_its_identities(tmp_path):
    third = [*IDENTITIES, {"role": "account-3", "method": "bearer", "auth": {"token_env": "B"}}]
    tools = _tools(tmp_path, identities=third)
    plan = tools.plan_test(**_plan(reference="admin-1"))["experiment"]
    requests = tools.experiment_requests()
    assert [(r["path"], r.get("role")) for r in requests] == [
        *(("/rest/admin/report", role) for role in ("admin-1", "account-1", "account-2", None)),
        (plan["control_path"], None)]
    assert all(r["comparison"] is True and r["method"] == "GET" for r in requests)
    assert tools.control_labels() == ["as admin-1", "as account-1", "as account-2", "without credentials",
                                      "random path"]
    for path, role in (("/rest/admin/report", "account-3"),           # an account the comparison does not use
                       (plan["control_path"], "account-1"),           # the random path, signed in
                       ("/rest/admin/other", "admin-1")):
        with pytest.raises(ToolError, match="one the accepted comparison sends"):
            tools.http_request(path=path, role=role, comparison=True)
    with pytest.raises(ToolError, match="already ran"):
        tools.experiment_requests(write=True)
    assert not _ARG_VALIDATORS["http_request"].is_valid({"path": "/rest/admin/report", "comparison": True})
    assert not _ARG_VALIDATORS["plan_test"].is_valid({**_plan(reference="admin-1"), "compare": ["reference"]})


@pytest.mark.parametrize("cwe, identities, plan", [
    ("CWE-862", IDENTITIES[:1], {"signed_in": "account-1"}),                  # no privileged account: one form
    ("CWE-306", IDENTITIES, {"signed_in": "account-1"}),
    ("CWE-862", IDENTITIES, {"reference": "admin-1", "path": "/rest/admin/:name"}),   # no concrete path
])
def test_a_plan_with_one_open_comparison_or_no_concrete_path_runs_as_it_is(tmp_path, cwe, identities, plan):
    path = plan.get("path", "/rest/admin/report")
    experiment = _tools(tmp_path, cwe=cwe, identities=identities, path=path).plan_test(**_plan(**plan))["experiment"]
    assert "compare" not in experiment and {"signed_in", "reference"} & set(experiment)


# ── a record's read ───────────────────────────────────────────────────────────

RECORDS = {"account-1": "/api/cards/5", "account-2": "/api/cards/6"}


def run_records(ctx, verdict, plan, cited=(2,)):
    seen = []

    class Planner:
        def next_step(self, ctx, history):
            seen.append(json.loads(json.dumps(history, default=str)))
            if not history:
                return {"tool": "plan_test", "args": copy.deepcopy(plan)}
            return {"verdict": {"verdict": verdict, "rationale": "the card is read", "proof_steps": list(cited)}}

    return AgentProbe("access-control", Planner, max_steps=10).run(ctx), seen[-1]


def recorded(tmp_path, kind):
    sent, inner = [], cards(kind)

    def recording(method, url, headers, **kw):
        sent.append((urlsplit(url).path, headers.get("Authorization")))
        return inner(method, url, headers, **kw)

    return context(tmp_path, recording, identities=TOKENS, path="/api/cards/:id"), sent


def test_with_the_records_named_the_verifier_sends_every_read_and_one_citation_is_enough(tmp_path):
    """T-054 of the reference runs: the agent knew both records and left out one read of the comparison."""
    result, history = run_records(card_context(tmp_path, "vulnerable"), "confirmed", {**CARD_PLAN, "records": RECORDS})
    assert (result.verdict, result.proof["form"]) == ("confirmed", "listed-record"), result.rationale
    sent = [(h["args"]["path"], h["args"].get("role")) for h in history if h["tool"] == "http_request"]
    # VER-087: the list without a login tells a record the application keeps to its owner from a public one.
    assert sent == [("/api/cards", "account-1"), ("/api/cards", "account-2"), ("/api/cards", None),
                    ("/api/cards/5", "account-1"), ("/api/cards/5", None), ("/api/cards/5", "account-2"),
                    ("/api/cards/6", "account-2"), ("/api/cards/6", None), ("/api/cards/6", "account-1")]
    assert feedback_of(history)["proof"] == "holds" and feedback_of(history)["resolved"] == {"existing": "account-1"}
    assert not any(h["args"].get("comparison") for h in history)                 # ordinary, recorded reads


def test_the_record_of_the_other_account_proves_it_where_the_named_owners_cannot(tmp_path):
    """The record the agent named as the owner's is refused to others; the other account's record is not."""
    owners = {"8": "Bearer token-1", "9": "Bearer token-2"}

    def transport(method, url, headers, **kw):
        me, path = headers.get("Authorization"), urlsplit(url).path
        if me is None:
            return Resp(401, '{"error":"login required"}')
        if path == "/api/notes":
            return Resp(200, json.dumps({"data": [{"id": int(i)} for i, owner in owners.items() if owner == me]}))
        note = path.rsplit("/", 1)[1]
        if note == "8" and owners[note] != me:
            return Resp(403, '{"error":"not your note"}')
        return Resp(200, json.dumps({"data": {"id": int(note), "text": "note " + note}}))

    plan = {**CARD_PLAN, "path": "/api/notes/:id", "records": {"account-1": "/api/notes/8",
                                                              "account-2": "/api/notes/9"}}
    ctx = context(tmp_path, transport, identities=TOKENS, path="/api/notes/:id")
    result, history = run_records(ctx, "confirmed", plan)
    assert result.verdict == "confirmed", result.rationale
    assert feedback_of(history)["resolved"] == {"existing": "account-2"}


@pytest.mark.parametrize("kind, verdict, expected", [
    ("protected", "blocked-by-control", "blocked-by-control"),
    ("protected", "confirmed", "inconclusive"),
    ("unscoped", "confirmed", "inconclusive"),                       # a list every account gets alike
    ("public", "confirmed", "inconclusive"),                         # readable without a login
    ("static", "confirmed", "inconclusive"),                         # every identifier answers alike
    ("vulnerable", "blocked-by-control", "inconclusive"),
])
def test_a_record_comparison_keeps_the_proof_it_requires(tmp_path, kind, verdict, expected):
    result, _ = run_records(card_context(tmp_path, kind), verdict, {**CARD_PLAN, "records": RECORDS},
                            cited=range(2, 10))
    assert result.verdict == expected, result.rationale


def test_a_named_record_confirms_as_it_does_when_the_agent_sends_the_reads(tmp_path):
    plan = {**CARD_PLAN, "path": "/api/users/:id", "records": {"account-1": "/api/users/1",
                                                              "account-2": "/api/users/2"}}
    def users(kind):                      # the user API of the existing-record tests, with no list of its users
        return lambda method, url, headers, **kw: (
            Resp(404, "<h1>Not found</h1>") if url.endswith("/api/users") else target(kind)(method, url, headers))

    result, _ = run_records(context(tmp_path, users("vulnerable")), "confirmed", plan)
    assert (result.verdict, result.proof["form"]) == ("confirmed", "named-record"), result.rationale
    refused, _ = run_records(context(tmp_path, users("list")), "confirmed", plan)
    assert refused.verdict == "inconclusive"


@pytest.mark.parametrize("records, why", [
    ({"account-1": "/api/cards/5", "admin-1": "/api/cards/6"}, "each other normal account"),
    ({"account-2": "/api/cards/5", "account-3": "/api/cards/6"}, "each other normal account"),
    ({"account-1": "/api/cards/5", "account-2": "/api/cards/5"}, "a different one per account"),
    ({"account-1": "/api/cards/5", "account-2": "/api/cards/:id"}, "one concrete path"),
    ({"account-1": "/api/cards/5", "account-2": "/api/users/2"}, "one concrete path"),
    ({"account-1": "/api/cards/5", "account-2": "/api/cards/6?all=1"}, "one concrete path"),
    ({"account-1": "/api/cards/5", "account-2": "https://elsewhere.example.org/api/cards/6"}, "one concrete path"),
])
def test_plan_test_refuses_records_the_comparison_cannot_use(tmp_path, records, why):
    tools = _tools(tmp_path, cwe="CWE-639", path="/api/cards/:id")
    with pytest.raises(ToolError, match=why):
        tools.plan_test(**{**CARD_PLAN, "records": records})


def test_records_need_the_existing_record_plan_and_no_request_was_sent_for_a_refused_one(tmp_path):
    ctx, sent = recorded(tmp_path, "vulnerable")
    result, history = run_records(ctx, "confirmed", {**{k: v for k, v in CARD_PLAN.items() if k != "existing"},
                                                     "owner": "account-1", "records": RECORDS})
    assert result.verdict != "confirmed" and sent == []
    assert "error" in json.dumps(history[0]["result"])


def test_an_idor_on_a_concrete_path_gets_no_function_comparison(tmp_path):
    """A record of one account has no second record to contrast; the privileged comparison stays closed to it."""
    tools = _tools(tmp_path, cwe="CWE-639", path="/api/cards/:id")
    experiment = tools.plan_test(**{**CARD_PLAN, "path": "/api/cards/5"})["experiment"]
    assert "compare" not in experiment and experiment["existing"] == "account-1"
    with pytest.raises(ToolError):
        tools.plan_test(**{**CARD_PLAN, "path": "/api/cards/5", "reference": "admin-1", "existing": None})


def test_records_are_offered_only_where_the_run_has_two_normal_accounts(tmp_path):
    plan_test = next(t for t in _tool_defs("access-control") if t["name"] == "plan_test")
    two, one = _tools(tmp_path, cwe="CWE-639").ctx, _tools(tmp_path, cwe="CWE-639", identities=IDENTITIES[::2]).ctx
    assert "records" in _offered_schema(plan_test, two)["properties"]
    assert "records" not in _offered_schema(plan_test, one)["properties"]
    injection = _tools(tmp_path).ctx
    injection.plan = replace(injection.plan, cls="injection", cwe="CWE-89")
    assert "records" not in _offered_schema(plan_test, injection)["properties"]
