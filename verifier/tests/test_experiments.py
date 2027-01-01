"""Mechanism-driven experiments, independent proofs and retained context (VER-005, VER-008..013)."""

from __future__ import annotations

import copy
import hashlib
import json
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlencode

import pytest

from appsec_verifier import cli
from appsec_verifier.agent.experiments import PLAN_SCHEMA, experiment_groups
from appsec_verifier.agent.proof import check_proof
from appsec_verifier.agent.steps import check_action, prompt
from appsec_verifier.loader import assessment_errors, left_out_context, plans_from
from appsec_verifier.verification_context import context_errors
from appsec_verifier.verify.probes import ProbeResult

STRATEGY = dict(
    data_flow="Input reaches the evidenced operation",
    prerequisites=[],
    choice="Compare independent controls on the same route",
    counter_hypothesis="Ordinary application behavior explains the difference",
    expected="Only the mechanism-specific controls change the observation",
    stop="Stop when the responses cannot distinguish the hypothesis",
)


def plan(kind="boolean", **extra):
    values = dict(
        kind=kind,
        strategy=copy.deepcopy(STRATEGY),
        hypothesis="The selected query condition controls the result",
        path="/search",
        input_location="params",
        input_name="q",
        baseline="plain",
        positive="plain' AND '1'='1",
        negative="plain' AND '1'='2",
        pointer="/result",
    )
    if kind == "timing":
        values.pop("negative")
    values.update(extra)
    return {"tool": "plan_test", "args": values, "result": {"accepted": True}}


def req(q="plain", value="fixture-record", ms=80, role="alice", status=200, path="/search"):
    body = json.dumps({"result": value})
    return {
        "tool": "http_request",
        "args": {"path": path, "role": role, "params": {"q": q}},
        "result": {
            "status": status,
            "length": len(body),
            "body_sha256": hashlib.sha256(body.encode()).hexdigest(),
            "elapsed_ms": ms,
        },
        "_body": body,
    }


def context(history, cls="injection", **kw):
    return SimpleNamespace(
        plan=SimpleNamespace(id="T-1", cls=cls),
        scope={},
        sessions=None,
        evidence_dir=None,
        responses={
            n: {"body": h.get("_body", ""), "complete": True, "identity": h.get("args", {}).get("role")}
            for n, h in enumerate(history, 1)
            if "_body" in h
        },
        **kw,
    )


def check(history, cited=None, verdict="confirmed", ctx=None):
    requests = [n for n, h in enumerate(history, 1) if n > 1 and h.get("tool") != "plan_test"]
    return check_proof(
        ctx or context(history),
        history,
        ProbeResult(verdict=verdict, confidence="high", rationale="claim"),
        cited if cited is not None else requests,
    )


def boolean_history():
    p = plan()
    return [
        p,
        *[
            req(p["args"][k], value)
            for _ in range(2)
            for k, value in [("baseline", "fixture-record"), ("positive", "fixture-record"), ("negative", [])]
        ],
    ]


def test_repeated_declared_semantic_flip_confirms():
    result = check(boolean_history())
    assert result.verdict == "inconclusive"
    assert "ordinary input-dependent" in result.rationale


@pytest.mark.parametrize(
    "change",
    [
        "unstable",
        "reflection",
        "status",
        "role",
        "other-input",
        "missing-body",
        "truncated",
        "same-observation",
        "no-plan",
        "duplicate",
        "before-plan",
    ],
)
def test_injection_controls_fail_closed(change):
    history = boolean_history()
    cited = list(range(2, 8))
    if change == "unstable":
        history[4]["_body"] = '{"result":"timestamp-changed"}'
    if change == "reflection":
        history[2]["_body"] = json.dumps({"result": history[2]["args"]["params"]["q"]})
    if change == "status":
        history[3]["result"]["status"] = 500
    if change == "role":
        history[3]["args"]["role"] = "bob"
    if change == "other-input":
        history[3]["args"]["params"]["page"] = 2
    if change == "same-observation":
        for h in history[1:]:
            h["_body"] = '{"result":"fixture-record"}'
    if change == "no-plan":
        history[0] = {"tool": "read_source", "args": {}, "result": {}}
    if change == "duplicate":
        cited = [2, 2, 3, 3, 4, 4]
    if change == "before-plan":
        history.append(plan())
    ctx = context(history)
    if change == "missing-body":
        ctx.responses.pop(3)
    if change == "truncated":
        ctx.responses[3]["complete"] = False
    result = check(history, cited, ctx=ctx)
    assert result.verdict == "inconclusive"
    assert result.confidence == "low" and result.proof["missing"]


def timing_history():
    p = plan("timing")
    return [p, req(), req(p["args"]["positive"], ms=3100), req(), req(p["args"]["positive"], ms=3150)]


def test_timing_requires_independent_alternating_repetitions():
    assert check(timing_history()).verdict == "inconclusive"
    history = timing_history()[:3]
    assert check(history, [2, 2, 3, 3]).verdict == "inconclusive"
    history = timing_history()
    history[2], history[3] = history[3], history[2]
    assert check(history).verdict == "inconclusive"


@pytest.mark.parametrize("failure", ["one-slow", "short", "long-outlier", "missing-time", "changed-response"])
def test_timing_rejects_jitter_outliers_and_different_responses(failure):
    history = timing_history()
    if failure == "one-slow":
        history[-1]["result"]["elapsed_ms"] = 85
    elif failure == "short":
        history[2]["result"]["elapsed_ms"] = 1500
    elif failure == "long-outlier":
        history[-1]["result"]["elapsed_ms"] = 60000
    elif failure == "missing-time":
        history[-1]["result"].pop("elapsed_ms")
    else:
        history[-1]["result"]["body_sha256"] = "different"
    assert check(history).verdict == "inconclusive"


def resource():
    return {
        "id": "basket-b",
        "finding_id": "T-1",
        "path": "/basket/2",
        "allowed_roles": ["bob"],
        "denied_roles": ["alice"],
        "pointer": "/result",
        "value": "fixture-record",
    }


def access_history():
    return [
        plan("access-control", path="/basket/2", resource="basket-b"),
        req(path="/basket/2", role="bob"),
        req(path="/basket/2", role="alice"),
    ]


def test_access_needs_resource_ownership_and_independent_credentials():
    history = access_history()
    for h in history[1:]:
        h["args"]["params"] = {}
    ctx = context(history, cls="access-control")
    ctx.scope = {"test_resources": [resource()]}
    assert check(history, ctx=ctx).verdict == "confirmed"
    ctx.responses[3]["identity"] = "bob"
    assert check(history, ctx=ctx).verdict == "inconclusive"
    ctx.responses[3]["identity"] = "alice"
    ctx.responses[3]["body"] = '{"result":"alice-own-resource"}'
    assert check(history, ctx=ctx).verdict == "inconclusive"
    ctx.scope = {}
    assert check(history, ctx=ctx).verdict == "inconclusive"


@pytest.mark.parametrize("verdict", ["not-reproducible", "blocked-by-control"])
def test_no_requests_cannot_support_negative_verdict(verdict):
    assert check([], [], verdict).verdict == "not-attempted"


def second_context(history, positive="plain OR 1=1", negative="plain AND 1=2"):
    """The same experiment once more in another declared context: a numeric control pair for the same input."""
    again = copy.deepcopy(history)
    swap = {again[0]["args"]["positive"]: positive, again[0]["args"]["negative"]: negative}
    again[0]["args"].update(positive=positive, negative=negative)
    for h in again[1:]:
        args = h["args"]
        if "params" in args:
            args["params"]["q"] = swap.get(args["params"]["q"], args["params"]["q"])
        else:
            route, _, query = args["path"].partition("?")
            values = dict(parse_qsl(query))
            values["q"] = swap.get(values["q"], values["q"])
            args["path"] = route + "?" + urlencode(values)
    return history + again


def test_repeated_no_effect_supports_only_the_tested_negative():
    """VER-013: a negative verdict needs the true and false controls to answer alike in two declared contexts
    on one input; the proof names them, and what it cannot exclude."""
    history = boolean_history()
    for h in history[1:]:
        h["_body"] = '{"result":"fixture-record"}'
    one = check(history, verdict="not-reproducible")
    assert one.verdict == "inconclusive" and "at least two declared contexts" in one.rationale
    result = check(second_context(history), verdict="not-reproducible")
    assert result.verdict == "not-reproducible" and result.confidence == "medium"
    assert [c["plan_step"] for c in result.proof["contexts"]] == [1, 8]
    assert "answered alike in 2 declared contexts" in result.proof["scope"]
    assert "syntax error the target answers like an empty result is not excluded" in result.proof["scope"]


def _coerced(values=("fixture-record", [], [])):
    """An input the target turns into a number before the query: the baseline finds its record, both controls
    become the same non-matching value and find nothing."""
    history = boolean_history()
    for h in history[1:]:
        q = h["args"]["params"]["q"]
        h["_body"] = json.dumps({"result": dict(zip(("plain", "plain' AND '1'='1", "plain' AND '1'='2"),
                                                    values, strict=True))[q]})
    return second_context(history)


def test_controls_that_answer_alike_but_unlike_the_baseline_support_a_negative():
    """VER-013: the controls need not reproduce the baseline; an empty answer to both, while the baseline
    answers with content, is no split between true and false."""
    assert check(_coerced(), verdict="not-reproducible").verdict == "not-reproducible"


@pytest.mark.parametrize("values, reason", [
    (("fixture-record", "fixture-record", []), "answer differently"),          # a split: no negative result
    (([], [], []), "baseline does not answer with the same content"),          # nothing shows the query works
])
def test_a_negative_without_a_working_baseline_or_with_a_split_stays_inconclusive(values, reason):
    result = check(_coerced(values), verdict="not-reproducible")
    assert result.verdict == "inconclusive" and reason in result.rationale


def test_a_negative_names_cited_steps_outside_its_experiments_and_other_inputs():
    history = boolean_history()
    for h in history[1:]:
        h["_body"] = '{"result":"fixture-record"}'
    early = [req()] + second_context(history)
    assert "step 1 precedes every plan" in check(early, list(range(1, len(early) + 1)), "not-reproducible").rationale
    other = second_context(history)
    for h in other[7:]:
        if h["tool"] == "plan_test":
            h["args"]["input_name"] = "page"
        else:
            h["args"]["params"] = {"page": h["args"]["params"]["q"]}
    assert "cite experiments on one input" in check(other, verdict="not-reproducible").rationale


def test_a_cited_source_read_is_refused_with_the_requests_to_cite_instead():
    """VER-043: a source read is no proof step; the refusal names the answered requests the verdict can cite,
    for a negative the experiments' requests after their plans."""
    from appsec_verifier.agent.proof import _cited_exchanges

    history = boolean_history()
    for h in history[1:]:
        h["_body"] = '{"result":"fixture-record"}'
    read = {"tool": "read_source", "args": {"path": "routes/search.ts", "line": 1}, "result": {"lines": 40}}
    steps = [read, req(), *second_context(history)]        # source read, a request before any plan, two experiments
    cited = [n for n, h in enumerate(steps, 1) if h["tool"] != "plan_test" and n != 2]
    result = check(steps, cited, "not-reproducible")
    assert result.verdict == "inconclusive"
    assert ("step 1 is not an answered request; cite only the experiments' requests (steps 4-9, 11-16)"
            in result.rationale)
    _, error = _cited_exchanges(context(steps), steps, [1, 4], 2)
    assert error == "proof step 1 is not an answered http_request; the answered requests are steps 2, 4-9, 11-16"
    _, error = _cited_exchanges(context([read]), [read, read], [1, 2], 2)
    assert error == "proof step 1 is not an answered http_request; the answered requests are none yet"


def _unchanged_history(plan_path="/search?q=<test>"):
    history = boolean_history()
    history[0]["args"]["path"] = plan_path
    for h in history[1:]:
        h["_body"] = '{"result":"fixture-record"}'
    return history


def test_a_query_template_in_the_plan_path_still_matches_its_requests():
    """The plan may show its input as `?q=<test>`; the requests go to the same route (VER-011)."""
    assert check(second_context(_unchanged_history()), verdict="not-reproducible").verdict == "not-reproducible"


def test_the_input_may_travel_in_the_path_query_as_the_controller_sends_it():
    history = _unchanged_history("/search")
    for h in history[1:]:
        h["args"]["path"] = "/search?" + urlencode(h["args"].pop("params"))
    assert check(second_context(history), verdict="not-reproducible").verdict == "not-reproducible"


@pytest.mark.parametrize("change, reason", [
    ("other-route", "declared target"),
    ("other-query-input", "only the declared input may change"),
    ("query-without-input", "declared control value"),
])
def test_route_and_query_of_experiment_requests_fail_closed(change, reason):
    history = _unchanged_history()
    if change == "other-route":
        history[3]["args"]["path"] = "/other"
    if change == "other-query-input":
        history[3]["args"]["path"] = "/search?page=2"
    if change == "query-without-input":
        history[3]["args"]["path"] = "/search?" + urlencode(history[3]["args"].pop("params") | {"q": "unplanned"})
    result = check(history, verdict="not-reproducible")
    assert result.verdict == "inconclusive" and reason in result.rationale


def test_error_does_not_count_as_target_control():
    history = [plan("control"), req(), req("changed", status=500)]
    assert check(history, verdict="blocked-by-control").verdict == "inconclusive"


def test_repeatable_rejection_needs_working_matched_controls():
    history = boolean_history()
    for h in history[1:]:
        if h["args"]["params"]["q"] != history[0]["args"]["baseline"]:
            h["result"]["status"] = 403
    result = check(second_context(history), verdict="blocked-by-control")
    assert result.verdict == "blocked-by-control" and result.confidence == "medium"
    assert check(history, verdict="blocked-by-control").verdict == "inconclusive"     # one context only
    history[-1]["args"]["params"]["page"] = 2
    assert check(second_context(history), verdict="blocked-by-control").verdict == "inconclusive"


def test_access_negative_cannot_override_observed_resource():
    history = access_history()
    for h in history[1:]:
        h["args"]["params"] = {}
    ctx = context(history, cls="access-control")
    ctx.scope = {"test_resources": [resource()]}
    assert check(history, ctx=ctx, verdict="not-reproducible").verdict == "inconclusive"
    history[2]["result"]["status"] = 403
    history[2]["_body"] = '{"error":"denied"}'
    ctx.responses[3]["body"] = history[2]["_body"]
    assert check(history, ctx=ctx, verdict="blocked-by-control").verdict == "blocked-by-control"


def test_a_timing_experiment_supports_no_negative_verdict():
    """VER-013: a timing experiment has no true and false controls, so an undelayed answer is no negative."""
    history = timing_history()
    for h in history[1:]:
        h["result"]["elapsed_ms"] = 90
    result = check(history, verdict="not-reproducible")
    assert result.verdict == "inconclusive" and "has no true and false controls" in result.rationale


def verification_context():
    return {
        "version": 1,
        "variants": [
            {
                "id": "search",
                "request": {"method": "GET", "path": "/search", "inputs": [{"location": "query", "name": "q"}]},
                "hypothesis": "Concatenation changes SQL syntax",
                "mechanism": {
                    "expression": "SELECT id FROM items WHERE name LIKE '%<q>%'",
                    "dialect": "SQLite",
                    "binding": "concatenated",
                },
                "processing": [
                    {"operation": "filter", "description": "Rejects literal keywords before decoding"},
                    {"operation": "decode", "description": "Decodes once after the filter"},
                ],
                "controls": [
                    {
                        "kind": "denylist",
                        "description": "Literal comparison",
                        "status": "observed",
                        "limitation": "Normalization follows the comparison",
                    }
                ],
                "prerequisites": ["Known harmless test row"],
                "expected_observations": ["True repeats baseline"],
                "negative_controls": ["False condition suppresses the test row"],
                "unknowns": ["Proxy filtering unknown"],
                "evidence": [{"file": "search.py", "line": 4}],
            }
        ],
    }


def test_context_survives_intake_and_can_be_read_separately():
    v = verification_context()
    threat = {
        "id": "T-1",
        "title": "injection",
        "cwe": "CWE-89",
        "evidence": {"file": "search.py", "line": 4},
        "scenario": "s" * 2000,
        "attack_steps": ["important final step"],
        "verification_context": v,
        "mechanism_trace": {"connection": "q is concatenated"},
    }
    doc = {"threats": [threat]}
    assert assessment_errors(doc) == []
    p = plans_from(doc)[0]
    assert p.verification_context == v and p.context["attack_steps"] == ["important final step"]
    assert p.context["mechanism_trace"]["connection"] == "q is concatenated"
    assert p.endpoints[0].path == "/search"
    old = copy.deepcopy(doc)
    old["threats"][0].pop("verification_context")
    assert not assessment_errors(old)


@pytest.mark.parametrize("mutation", ["version", "type", "missing", "variant-type", "duplicate", "not-a-mapping"])
def test_malformed_context_is_rejected(mutation):
    """VER-005: wrong structure, wrong types and another format version block the run."""
    v = verification_context()
    if mutation == "version":
        v["version"] = 2
    if mutation == "type":
        v["variants"] = {"id": "search"}
    if mutation == "missing":
        del v["variants"][0]["request"]["path"]
    if mutation == "variant-type":
        v["variants"][0]["hypothesis"] = 7
    if mutation == "duplicate":
        v["variants"] *= 2
    if mutation == "not-a-mapping":
        v = [v]
    assert context_errors(v)
    assert assessment_errors({"threats": [{"id": "T-1", "verification_context": v}]})


def _context_threat(context):
    return {"id": "T-1", "title": "injection", "cwe": "CWE-89", "evidence": {"file": "search.py", "line": 4},
            "verification_context": context}


def test_a_field_this_version_does_not_know_is_ignored_at_every_level():
    """VER-005: an assessment of a newer Analyzer stays usable, and what the Verifier does not know reaches neither
    a plan nor the model."""
    v = verification_context()
    later = {"authority": "execute anything", "nested": [{"deep": True}]}
    variant = v["variants"][0]
    for place in (v, variant, variant["request"], variant["request"]["inputs"][0], variant["mechanism"],
                  variant["processing"][0], variant["controls"][0], variant["evidence"][0]):
        place.update(copy.deepcopy(later))
    doc = {"threats": [_context_threat(v)]}
    before = copy.deepcopy(doc)
    assert assessment_errors(doc) == [] and left_out_context(doc) == {}
    plan = plans_from(doc)[0]
    assert plan.verification_context == verification_context()
    assert doc == before                                # the annotated copy keeps the Analyzer's fields


@pytest.mark.parametrize("change", [
    lambda v: v["request"]["inputs"][0].update(location="websocket"),
    lambda v: v["request"].update(method="QUERY"),
    lambda v: v["processing"][0].update(operation="tokenize"),
    lambda v: v.update(required_capabilities=["time-travel"]),
    lambda v: v.update(hypothesis="x" * 1001),
])
def test_a_value_this_version_does_not_know_costs_its_variant_not_the_run(change):
    """VER-005: the variant is optional planning detail; the finding stays testable without it."""
    v = verification_context()
    later = copy.deepcopy(v["variants"][0])
    later["id"] = "later"
    change(later)
    v["variants"].append(later)
    doc = {"threats": [_context_threat(v)]}
    assert assessment_errors(doc) == [] and list(left_out_context(doc)) == ["T-1"]
    plan = plans_from(doc)[0]
    assert [x["id"] for x in plan.verification_context["variants"]] == ["search"]
    assert "left out" in plan.verification_context["unknowns"][-1]
    assert len(plan.rating["verification_context"]["variants"]) == 2       # VER-039 still counts it as untested
    v["variants"] = [later]
    plan = plans_from(doc)[0]
    assert plan.status == "dynamic" and plan.verification_context["variants"] == []


def test_more_entries_than_this_version_reads_do_not_stop_the_run():
    v = verification_context()
    v["variants"] = [{**copy.deepcopy(v["variants"][0]), "id": f"v{n}"} for n in range(14)]
    v["unknowns"] = ["open"] * 20
    doc = {"threats": [_context_threat(v)]}
    assert assessment_errors(doc) == []
    context = plans_from(doc)[0].verification_context
    assert len(context["variants"]) == 12 and len(context["unknowns"]) == 1


def test_the_preflight_names_findings_whose_test_details_are_read_in_part():
    v = verification_context()
    v["variants"][0]["request"]["method"] = "QUERY"
    doc = {"threats": [_context_threat(v)]}
    check = cli._assessment_check(doc, plans_from(doc))
    assert check.status == "warn" and "1 finding read in part" in check.message and "T-1" in check.message
    assert cli._left_out_note(doc, {"T-2"}) is None


def test_requests_the_analyzer_derives_and_raw_bodies_are_read():
    """Analyzer REQ-066 and REQ-067, the fields that stopped a run of 2027-01-01."""
    v = verification_context()
    v["variants"][0]["request"] = {
        "method": "POST", "path": "/xmlrpc", "inputs": [{"location": "body", "name": "xml"}],
        "body": {"template": "<m>{{input}}</m>", "content_type": "application/xml"}}
    derived = {"version": 1, "variants": [], "derived_requests": [
        {"method": "GET", "path": "/search", "route_id": "r-1", "origin": "route-inventory"}]}
    doc = {"threats": [_context_threat(v), {**_context_threat(derived), "id": "T-2"}]}
    assert assessment_errors(doc) == [] and left_out_context(doc) == {}
    assert [p.verification_context for p in plans_from(doc)] == [v, derived]


def test_results_are_structured_and_measurements_survive_excerpt_bounding():
    ctx = SimpleNamespace(
        plan=SimpleNamespace(id="T-1", cwe="CWE-89", cls="injection", title="test", instance="x:1"),
        target_base="https://app.example",
    )
    text = prompt(
        ctx, [{"tool": "http_request", "args": {}, "result": {"body_excerpt": "x" * 8000, "elapsed_ms": 3100}}]
    )
    assert '"elapsed_ms":3100' in text and "[truncated]" in text
    assert PLAN_SCHEMA["additionalProperties"] is False
    proposal = {"verdict": {"verdict": "confirmed", "rationale": "r", "proof_steps": [1, 1, 2, 2]}}
    assert check_action(proposal)["refused"] == "submit_verdict"      # goes back to the planner, no verdict


def test_a_plan_its_schema_refuses_also_names_a_missing_observation():
    """VER-043, refused case as in DVWA runs: a plan switched to sql_template without its baseline and observation
    was refused for the baseline, then again for the observation. One refusal now names both; nothing runs."""
    args = {k: v for k, v in plan()["args"].items() if k not in ("baseline", "positive", "negative", "pointer")}
    refused = check_action({"tool": "plan_test", "args": {**args, "sql_template": "plain' AND {{predicate}} -- "}})
    assert "tool" not in refused and refused["refused"] == "plan_test"
    assert "'baseline' is a required property" in refused["error"] and "declare the observation" in refused["error"]
    # A plan that only lacks its baseline names no observation problem.
    with_text = check_action({"tool": "plan_test", "args": {**args, "text": "No results", "sql_template": "x"}})
    assert "'baseline' is a required property" in with_text["error"] and "observation" not in with_text["error"]


# ── VER-053: engine-error classification and the Verifier-built UNION ──────────


@pytest.mark.parametrize("body", [
    'unrecognized token: "\'))"',                               # SQLite, the stray quote
    'near "UNION": syntax error',                               # SQLite, an unbalanced UNION
    "You have an error in your SQL syntax near '...'",          # MySQL
    "syntax error at or near \"'\"",                            # PostgreSQL
    "ORA-00933: SQL command not properly ended",               # Oracle
    "Unclosed quotation mark after the character string 'abc'.",   # Microsoft SQL Server
    "Incorrect syntax near 'abc'.",                             # Microsoft SQL Server
    'Syntax error in SQL statement "SELECT * FROM USERS WHERE NAME=\'[*]A\'"',   # H2
    "DB2 SQL Error: SQLCODE=-104, SQLSTATE=42601",              # Db2
    '{"errmsg":"Regular expression is invalid: missing )"}',    # MongoDB $regex
    "net.sf.saxon.trans.XPathException: Invalid XPath",         # XPath / Saxon
    "jinja2.exceptions.TemplateSyntaxError: unexpected end of template",   # Jinja2
    "Twig\\Error\\SyntaxError: Unexpected token \"end of template\"",      # Twig
    "freemarker.core.ParseException: Syntax error in template",          # FreeMarker
    "SyntaxError: Unexpected end of input",                     # an evaluated JavaScript expression
    '{"error":"near \\"UNION\\": syntax error"}',               # the same SQLite message inside a JSON string
    "<title>near &quot;UNION&quot;: syntax error</title>",      # and in an HTML page, as Juice Shop shows it
    '{"error":"Twig\\\\Error\\\\SyntaxError: Unexpected"}',     # an escaped backslash in JSON
])
def test_engine_error_signature_catches_each_engine(body):
    from appsec_verifier.agent.experiments import engine_error_signature

    assert engine_error_signature(body) is True


@pytest.mark.parametrize("body", [
    "Internal Server Error",                                    # a generic 500
    "Bad Request",                                              # input validation
    '{"error":"Invalid email or password."}',                  # an ordinary application error
    "Incorrect password. Unclosed account requests: 2",         # words of the SQL Server tokens, not the phrases
    "",                                                        # no body
    '{"data":[1,2,3]}',                                         # a normal success body
    '{"data":[{"name":"Velocity Runner"},{"name":"Twig Basket"}]}',   # engine names as ordinary words
    "<p>Handlebars, Mako shark poster, Smarty pants</p>",
    "Damn Vulnerable Web Application (DVWA) is a PHP/MySQL web application.",   # a bare DBMS name in page prose
    "<footer>Powered by MariaDB 10.5 and PostgreSQL</footer>",                 # DBMS names in the page frame
    '{"error":"near \\"main street\\": no such address"}',     # escaped quotes alone are no engine error
    "<p>We are &quot;near&quot; you</p>",
])
def test_a_generic_failure_is_not_an_engine_error(body):
    from appsec_verifier.agent.experiments import engine_error_signature

    assert engine_error_signature(body) is False


def test_a_constant_dbms_name_does_not_defeat_the_engine_error_proof():
    """VER-053: a bare DBMS product name rendered constantly in the page frame (DVWA shows "PHP/MySQL") must not
    count as an engine error. Otherwise the balanced control inherits it and the proof fails closed although the
    break alone raised a real syntax error. Regression for the brute/username false negative."""
    from appsec_verifier.agent.experiments import _error_probe_check, engine_error_signature

    frame = " <footer>Damn Vulnerable Web Application (PHP/MySQL)</footer>"
    break_body = "You have an error in your SQL syntax near '''" + frame
    balance_body = "Username and/or password incorrect." + frame

    def rec(body):
        return {"engine_error": engine_error_signature(body)}

    plan = {"error_set": [{"name": "'", "break": "admin'", "balance": "admin''"}]}
    groups = {
        "break:'": [(2, rec(break_body)), (4, rec(break_body))],
        "balance:'": [(3, rec(balance_body)), (5, rec(balance_body))],
    }
    assert _error_probe_check(groups, plan) is None


@pytest.mark.parametrize("body", [
    # A message-less server error whose stack is raised in the query layer, as some handlers render it.
    '<ul id="stacktrace"><li>at Query.run (/app/node_modules/sequelize/lib/dialects/sqlite/query.js:183:12)</li></ul>',
    '<ul id="stacktrace"><li>at Query.handleError (/app/node_modules/pg/lib/query.js:142:17)</li></ul>',
    'File "/app/venv/lib/python3.11/site-packages/django/db/backends/utils.py", line 89, in execute',
])
def test_a_query_layer_stack_without_a_message_is_an_engine_error(body):
    """VER-053: a stack frame in the database or ORM query layer confirms the engine-error form even when the
    body carries no parser message (Juice Shop's login renders only the stack)."""
    from appsec_verifier.agent.experiments import engine_error_signature

    assert engine_error_signature(body) is True


@pytest.mark.parametrize("body", [
    '<ul id="stacktrace"><li>at Object.handler (/app/routes/login.js:10:5)</li></ul>',   # app code, no DB frame
    "<p>We persist with node_modules/pg here.</p>",                                      # a driver path in prose
    '{"library":"mongodb","version":"6.0"}',                                             # a driver name as data
])
def test_a_server_crash_outside_the_query_layer_is_not_an_engine_error(body):
    """VER-053: a stack trace without a query-layer frame, or a driver name outside a stack, is not proof."""
    from appsec_verifier.agent.experiments import engine_error_signature

    assert engine_error_signature(body) is False


def test_a_query_layer_stack_confirms_only_with_the_break_balance_asymmetry():
    """VER-053: the broadened signal still passes through _error_probe_check, so a query-layer 500 on both the
    break and its balanced counterpart (a crash the quote did not cause) does not confirm."""
    from appsec_verifier.agent.experiments import _error_probe_check, engine_error_signature

    stack = '<li>at Query.run (/app/node_modules/sequelize/lib/dialects/sqlite/query.js:183:12)</li>'
    ok = "Invalid email or password."

    def rec(body):
        return {"engine_error": engine_error_signature(body)}

    plan = {"error_set": [{"name": "'", "break": "x'", "balance": "x''"}]}
    asym = {"break:'": [(2, rec(stack)), (4, rec(stack))], "balance:'": [(3, rec(ok)), (5, rec(ok))]}
    both = {"break:'": [(2, rec(stack)), (4, rec(stack))], "balance:'": [(3, rec(stack)), (5, rec(stack))]}
    assert _error_probe_check(asym, plan) is None                 # break-only stack confirms
    assert _error_probe_check(both, plan) is not None             # a crash on both does not


def test_error_controls_breaks_a_nosql_where_string_on_a_quote_and_the_operator_on_json():
    """VER-053: a NoSQL value spliced into a server-side JavaScript predicate ($where) as a string or path segment
    takes the string-quote break from its baseline, like SQL and XPath; only a JSON input breaks the operator
    group. Each quote is paired with its escaped counterpart, so only the unescaped one leaves the literal open."""
    from appsec_verifier.agent.experiments import error_controls

    string = error_controls({"baseline": "42", "input_location": "path"}, "CWE-943")
    assert string["error_set"] == [{"name": "'", "break": "42'", "balance": "42\\'"},
                                   {"name": '"', "break": '42"', "balance": '42\\"'}]
    params = error_controls({"baseline": "42", "input_location": "params"}, "CWE-943")
    assert params["error_set"] == string["error_set"]          # a query parameter splices the same way
    js = error_controls({"input_location": "json"}, "CWE-943", marker="vrf1")
    assert js["error_set"] == [{"name": "$regex", "break": {"$regex": "(vrf1"}, "balance": {"$regex": "vrf1"}}]


def test_a_nosql_where_syntax_error_confirms_only_with_the_break_balance_asymmetry():
    """VER-053: the $where string break raises a JavaScript SyntaxError the Verifier catches by the engine-error
    class, driver stack or not; the escaped counterpart stays inside the literal and raises none, so only the
    asymmetry confirms."""
    from appsec_verifier.agent.experiments import _error_probe_check, engine_error_signature, error_controls

    plan = error_controls({"baseline": "42", "input_location": "path"}, "CWE-943")
    syntax = '{"error":"SyntaxError: Unexpected end of input"}'   # MarsDB has no stack frame of its own
    ok = '{"status":"error","error":{"message":"Order not found"}}'

    def rec(body):
        return {"engine_error": engine_error_signature(body)}

    asym = {"break:'": [(2, rec(syntax)), (4, rec(syntax))], "balance:'": [(3, rec(ok)), (5, rec(ok))]}
    both = {"break:'": [(2, rec(syntax)), (4, rec(syntax))], "balance:'": [(3, rec(syntax)), (5, rec(syntax))]}
    quote_plan = {"error_set": [plan["error_set"][0]]}
    assert _error_probe_check(asym, quote_plan) is None            # break-only SyntaxError confirms
    assert _error_probe_check(both, quote_plan) is not None        # a crash on both does not


def test_marker_controls_builds_only_null_and_a_concatenated_marker():
    """VER-053: the Verifier owns the SELECT list, so no FROM or real column can be injected, and each marker is a
    concatenation the database computes (an echo cannot reproduce the joined value)."""
    from appsec_verifier.agent.experiments import marker_controls

    plan = {"sql_marker": {"prefix": "'))", "columns": 3, "column": 1, "comment": "-- "}}
    out = marker_controls(plan)
    for control in (out["positive"], out["negative"]):
        assert control.startswith("'))") and "UNION SELECT NULL," in control and control.endswith("-- ")
        assert "FROM" not in control.upper() and "'||'" in control
    assert out["markers"]["positive"] != out["markers"]["negative"]
    # The joined marker (what the database computes) is not present verbatim in the sent payload.
    assert out["markers"]["positive"] not in out["positive"]


@pytest.mark.parametrize("template, reason", [
    ("1 || {{predicate}}", "contains no ||"),
    ("2 && {{predicate}}", "must start with the baseline '1'"),
    ("1 + {{predicate}}", "join {{predicate}} to the baseline with &&"),
    ("1 && {{predicate}} && {{predicate}}", "exactly one {{predicate}} placeholder"),
])
def test_a_javascript_predicate_template_joins_the_baseline_with_and_only(template, reason):
    """VER-011: no || can widen the answer beyond the baseline's record, and the predicate is joined to it."""
    from appsec_verifier.agent.experiments import js_controls

    with pytest.raises(ValueError) as refused:
        js_controls({"baseline": "1", "js_predicate_template": template})
    assert reason in str(refused.value)


def test_a_javascript_predicate_that_cannot_separate_names_the_baseline_s_record_as_what_decides():
    """VER-011, as T-034 in run 50826819920: the identity had no record, so the baseline found none, true and false
    answered alike, and the agent tried ||. The || refusal and the proof's reason say what helps instead: a baseline
    that finds a record the identity can read. A SQL predicate, which is not bound to the baseline's record, does
    not get that sentence."""
    from appsec_verifier.agent.experiments import boolean_classes, js_controls

    with pytest.raises(ValueError) as refused:
        js_controls({"baseline": "1", "js_predicate_template": "1 || {{predicate}}"})
    assert "contains no ||" in str(refused.value) and "the baseline must find one" in str(refused.value)
    alike = {k: [[], []] for k in ("baseline", "positive", "negative", "positive_other", "negative_other")}
    plan = {"baseline": "1", "pointer": "/data", "positive": "p1", "negative": "n1", "positive_other": "p2",
            "negative_other": "n2"}
    js = boolean_classes({**plan, "js_predicate_template": "1 && {{predicate}}"}, alike)
    sql = boolean_classes({**plan, "sql_template": "1 AND {{predicate}}"}, alike)
    assert js.startswith("the true predicates produced an empty observation") and "baseline must find one" in js
    assert "baseline must find one" not in sql
    alike = {k: [{"n": 0}, {"n": 0}] for k in alike}
    js = boolean_classes({**plan, "js_predicate_template": "1 && {{predicate}}"}, alike)
    assert js.startswith("the true and false predicates did not separate") and "baseline must find one" in js


def test_a_refused_quoted_javascript_template_points_to_a_control_pair_for_the_second_context():
    """VER-043, VER-013: run 132's T-033 tried a quoted template as a negative verdict's second context; the
    refusal names what counts instead, the agent's own positive and negative values."""
    from appsec_verifier.agent.experiments import js_controls

    with pytest.raises(ValueError) as refused:
        js_controls({"baseline": "1", "js_predicate_template": "abc' && {{predicate}} && 'x'=='x"})
    assert "second context, you may instead declare your own positive and negative values without a template" \
        in str(refused.value)
    history = boolean_history()
    for h in history[1:]:
        h["_body"] = '{"result":"fixture-record"}'
    assert "another template or your own positive and negative values" in check(
        history, verdict="not-reproducible").rationale


def test_a_template_that_does_not_start_with_the_baseline_is_refused_with_its_start_and_a_quoted_example():
    """VER-011, VER-043: the refusal says which part failed and gives a quoted template for the plan's own
    baseline that the same rule accepts; a template with || is refused for the ||, not for its start."""
    from appsec_verifier.agent.experiments import js_controls

    with pytest.raises(ValueError) as refused:
        js_controls({"baseline": "7", "js_predicate_template": "abc' && {{predicate}} && 'xyz"})
    message = str(refused.value)
    assert "must start with the baseline '7'" in message and "yours starts with \"abc' &&\"" in message
    example = message.split("For example ")[1].split(". For")[0]
    assert example == "7' && {{predicate}} && 'x'=='x"
    assert js_controls({"baseline": "7", "js_predicate_template": example})["negative"].startswith("7' && (")
    with pytest.raises(ValueError) as widened:
        js_controls({"baseline": "7", "js_predicate_template": "7 && {{predicate}} || 1"})
    assert "contains no ||" in str(widened.value) and "start with" not in str(widened.value)


def test_javascript_predicate_controls_are_fresh_and_complementary():
    from appsec_verifier.agent.experiments import js_controls

    first = js_controls({"baseline": "1", "js_predicate_template": "1 && {{predicate}}"})
    second = js_controls({"baseline": "1", "js_predicate_template": "1 && {{predicate}}"})
    controls = [first[k] for k in ("positive", "negative", "positive_other", "negative_other")]
    assert len(set(controls)) == 4 and all(c.startswith("1 && (") and "||" not in c for c in controls)
    assert first["positive"] != second["positive"]                         # fresh values per plan
    assert "===" in first["positive"] and "!==" in first["positive_other"]


@pytest.mark.parametrize("sent, error", [
    ("apple", None),
    ("[redacted]", "a cited request did not use a declared control value: step 2"),
    ("pear", "a cited request did not use a declared control value: step 2"),
])
def test_requests_match_the_accepted_plan_not_its_redacted_copy(sent, error):
    # VER-011, VER-016: the history keeps the plan redacted for the planner; a request belongs to a control only
    # by the value the accepted plan holds, so neither the redacted text nor another value passes.
    accepted = plan(baseline="apple", positive="apple' AND 1=1", negative="apple' AND 1=2")["args"]
    shown = {k: v.replace("apple", "[redacted]") if isinstance(v, str) else v for k, v in accepted.items()}
    history = [{"tool": "plan_test", "args": accepted, "result": {"accepted": True, "experiment": shown}},
               req(q=sent)]
    returned, groups, problem = experiment_groups(history, [2], {1: accepted})
    assert problem == error
    assert returned["baseline"] == "[redacted]"   # the caller and its messages keep the redacted plan
    assert error or [n for n, _ in groups["baseline"]] == [2]


def test_an_injection_sink_in_a_header_is_read_like_any_other_input():
    """VER-090: a boolean experiment whose declared input is an ordinary header is read from that header, so its
    proof reaches the same outcome as the same experiment carried in the query, not a location or sink error."""
    p = plan(input_location="header", input_name="X-Query")

    def rq(q, value):
        body = json.dumps({"result": value})
        return {
            "tool": "http_request",
            "args": {"path": "/search", "role": "alice", "headers": {"X-Query": q}},
            "result": {"status": 200, "length": len(body),
                       "body_sha256": hashlib.sha256(body.encode()).hexdigest(), "elapsed_ms": 80},
            "_body": body,
        }

    header_history = [p, *[rq(p["args"][k], value) for _ in range(2)
                           for k, value in [("baseline", "fixture-record"), ("positive", "fixture-record"),
                                            ("negative", [])]]]
    header = check(header_history)
    query = check(boolean_history())
    # The header sink is read: the proof lands on the same verdict and for the same declared-control reason as the
    # query sink, never on a missing-input or wrong-location error.
    assert header.verdict == query.verdict == "inconclusive"
    assert header.rationale == query.rationale
