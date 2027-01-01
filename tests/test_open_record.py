"""VER-087: an account's record a request without a login gets, and a public record that is none."""
from __future__ import annotations

import copy
import json
import re
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import pytest
from test_agent_tools import Resp
from test_existing_record import PLAN, TOKENS, context
from test_read_comparison import run_records

from appsec_verifier.agent.experiments import _shows_record
from appsec_verifier.agent.tools import AgentTools, ToolError
from appsec_verifier.endpoints import Endpoint
from appsec_verifier.verify.poc import step_roles

OWNER = {"5": "Bearer token-1", "6": "Bearer token-2"}
TEXT = {"5": "buy milk and bread", "6": "call the plumber"}
QUERY = "query($id: ID) {note(id: $id) {body kind}}"


def redirect(location):
    response = Resp(302, "")
    response.headers = {"Location": location}
    return response


def target(kind="open", key="id", mine="/api/my/notes"):
    """Notes anyone can read by identifier. `mine` lists the caller's own notes; `kind` changes one answer. The
    feed is a second list, which names no identifier."""
    def transport(method, url, headers, **kw):
        assert method == "GET"
        me, parts = headers.get("Authorization"), urlsplit(url)
        if parts.path == mine:
            if me is None and kind != "open-list":
                return redirect("/login") if kind == "login-page" else Resp(401, "{}")
            return Resp(200, json.dumps([{key: int(i), "body": TEXT[i]} for i, owner in OWNER.items()
                                         if kind == "shared-list" or owner == (me or OWNER["5"])]))
        if parts.path == "/api/feed":
            return Resp(200, json.dumps({"items": [{"body": t, "kind": "note"} for t in TEXT.values()]}))
        if parts.path == "/graphql":
            request = {k: v[0] for k, v in parse_qs(parts.query).items()} or kw["params"]
            note = json.loads(request["variables"])["id"]
            return Resp(200, json.dumps({"data": {"note": {"body": TEXT[str(note)], "kind": "note"}}}))
        note = parts.path.rsplit("/", 1)[1]
        if note not in TEXT or kind == "closed" and me is None:
            return Resp(401, "{}")
        if kind == "static":
            return Resp(200, '{"body": "always the same text"}')
        return Resp(200, json.dumps({key: int(note), "body": TEXT[note], "kind": "note"}))
    return transport


RECORDS = {"account-1": "/api/notes/5", "account-2": "/api/notes/6"}
NOTE_PLAN = {**PLAN, "path": "/api/notes/:id", "records": RECORDS, "list_path": "/api/my/notes"}
WITHOUT_LIST = {k: v for k, v in NOTE_PLAN.items() if k != "list_path"}


def run(tmp_path, kind="open", plan=NOTE_PLAN, *, rule=None, assume=True, **how):
    ctx = context(tmp_path, target(kind, **how), identities=TOKENS, path="/api/notes/:id")
    ctx.assume_restrictions = assume
    if rule:
        ctx.scope = {**ctx.scope, "access_rules": [{"request": "GET /api/notes/:id", "may": rule}]}
    return *run_records(ctx, "confirmed", plan), ctx


@pytest.mark.parametrize("kind, key", [("open", "id"), ("open", "_id"), ("login-page", "id")])
def test_a_record_only_its_owners_list_shows_confirms_without_a_login(tmp_path, kind, key):
    result, history, ctx = run(tmp_path, kind, key=key)
    assert (result.verdict, result.confidence) == ("confirmed", "medium"), result.rationale
    assert result.proof["form"] == "open-record"
    restriction = result.proof["access_restriction"]
    assert restriction["assumed"] is True and "GET /api/my/notes" in restriction["source"]
    assert restriction["denied_roles"] == ["anonymous"]
    steps = [(n, {}) for n, h in enumerate(history, 1) if h["tool"] == "http_request"]
    assert ("attack", "the owner's record without login") in step_roles(ctx, history, steps).values()


def test_the_list_of_the_records_own_path_serves_as_well(tmp_path):
    result, *_ = run(tmp_path, plan=WITHOUT_LIST, mine="/api/notes")
    assert (result.verdict, result.proof["form"]) == ("confirmed", "open-record"), result.rationale


@pytest.mark.parametrize("kind, plan, why", [
    ("open", WITHOUT_LIST, "give list_path"),                     # readable without a login, nothing else known
    ("open-list", NOTE_PLAN, "another account or without a login"),
    ("shared-list", NOTE_PLAN, "another account or without a login"),
    ("static", NOTE_PLAN, "does not depend on the record"),
])
def test_a_record_the_application_does_not_keep_private_confirms_nothing(tmp_path, kind, plan, why):
    result, *_ = run(tmp_path, kind, plan)
    assert result.verdict == "inconclusive"
    assert why in result.rationale


@pytest.mark.parametrize("role", [None, "account-2"])
def test_another_list_that_shows_the_record_makes_it_public(tmp_path, role):
    """An own list beside a public one: the feed shows the same note without its identifier."""
    ctx = context(tmp_path, target(), identities=TOKENS, path="/api/notes/:id")
    steps = [{"tool": "http_request", "args": {"path": "/api/feed", **({"role": role} if role else {})}},
             {"tool": "plan_test", "args": NOTE_PLAN}]

    class Planner:
        def next_step(self, ctx, history):
            if len(history) < 2:
                return copy.deepcopy(steps[len(history)])
            return {"verdict": {"verdict": "confirmed", "rationale": "the note is read", "proof_steps": [3]}}

    from appsec_verifier.agent.loop import AgentProbe

    result = AgentProbe("access-control", Planner, max_steps=10).run(ctx)
    assert result.verdict == "inconclusive"
    assert "a list shows such a record to another account or without a login" in result.rationale


def test_a_list_an_earlier_finding_of_the_run_read_counts_too(tmp_path):
    first = context(tmp_path, target(), identities=TOKENS, path="/api/notes/:id")
    AgentTools(first).http_request(path="/api/feed")
    ctx = context(tmp_path, target(), identities=TOKENS, path="/api/notes/:id")
    ctx.lists_read = first.lists_read                      # the run hands every finding the same lists
    result, _ = run_records(ctx, "confirmed", NOTE_PLAN)
    assert result.verdict == "inconclusive" and "public unless" in result.rationale


@pytest.mark.parametrize("rule, verdict", [("owner", "confirmed"), ("signed-in", "confirmed"),
                                           ("anyone", "inconclusive")])
def test_the_operators_rule_decides_before_any_list(tmp_path, rule, verdict):
    for n, (kind, plan) in enumerate((("open", WITHOUT_LIST), ("shared-list", NOTE_PLAN), ("open", NOTE_PLAN))):
        (tmp_path / str(n)).mkdir()
        result, *_ = run(tmp_path / str(n), kind, plan, rule=rule)
        assert result.verdict == verdict, result.rationale
        assert (result.proof["access_restriction"].get("assumed") is None if verdict == "confirmed"
                else "allows it" in result.rationale)


def test_a_run_limited_to_declared_access_takes_no_list_as_a_restriction(tmp_path):
    assert run(tmp_path, assume=False)[0].verdict == "inconclusive"


def test_a_record_refused_without_a_login_stays_the_comparison_of_two_accounts(tmp_path):
    result, *_ = run(tmp_path, "closed", WITHOUT_LIST, mine="/api/notes")
    assert (result.verdict, result.proof["form"]) == ("confirmed", "listed-record"), result.rationale


@pytest.mark.parametrize("listed, verdict", [({"list_path": "/api/my/notes"}, "confirmed"), ({}, "inconclusive")])
def test_a_record_named_by_a_graphql_argument_is_judged_alike(tmp_path, listed, verdict):
    ctx = context(tmp_path, target(), identities=TOKENS, path="/graphql")
    ctx.plan = replace(ctx.plan, endpoints=(Endpoint("GET", "/graphql", None),))
    plan = {**PLAN, "path": "/graphql", "records": {"account-1": "5", "account-2": "6"}, "input_location": "params",
            "input_name": "variables.id", "fixed": {"params": {"query": QUERY}}, **listed}
    result, _ = run_records(ctx, "confirmed", plan)
    assert result.verdict == verdict, result.rationale


@pytest.mark.parametrize("path", ["api/my/notes", "https://elsewhere.example.org/notes", "/api/my/:id",
                                  "/api/my/notes#x", "/api/notes/5"])
def test_plan_test_refuses_a_list_that_is_no_concrete_list(tmp_path, path):
    ctx = context(tmp_path, target(), identities=TOKENS, path="/api/notes/:id")
    with pytest.raises(ToolError, match=re.escape("list_path is one concrete GET path")):
        AgentTools(ctx).plan_test(**{**NOTE_PLAN, "list_path": path})


@pytest.mark.parametrize("item, shown", [
    ({"id": 5, "body": "x"}, True),
    ({"id": 5, "total": 3}, True),                       # nothing to compare: in doubt the same record
    ({"id": 5, "body": "other"}, False),                 # the same number in another collection
    ({"id": 7, "body": "x", "kind": "note"}, False),
    ({"body": "x", "kind": "note"}, True),
    ({"body": "other", "kind": "note"}, False),
    ({"kind": "note"}, False),
])
def test_when_a_list_shows_the_record(item, shown):
    record = json.dumps({"data": {"id": 5, "body": "x", "kind": "note"}})
    assert _shows_record(json.dumps({"items": [item]}), record, "5") is shown
