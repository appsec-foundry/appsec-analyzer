"""VER-086: a GraphQL argument as the input of an injection experiment and as the name of a record, an answer of
errors alone as no access, and a mutation as a write whatever its method. Offline, against small fake GraphQL
servers of two shapes: one with SQL behind a filter, one with notes by identifier."""
from __future__ import annotations

import copy
import json
import re
import sqlite3
from dataclasses import replace
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from test_agent_tools import Resp, _ctx
from test_existing_record import ENV, NAMED, requester
from test_experiments import STRATEGY

from appsec_verifier import graphql
from appsec_verifier.agent.loop import AgentProbe
from appsec_verifier.agent.prompts import _system, _tool_defs
from appsec_verifier.agent.steps import _offered_schema
from appsec_verifier.agent.tools import AgentTools, ToolError
from appsec_verifier.endpoints import Endpoint
from appsec_verifier.tools.browser import Abort, answer

MARKER = ("vrf1a2b3c4d", "5e6f7a8b")
QUERY = "query($f: String) {pastes(filter: $f) {id}}"
NOTE = "query($id: ID!) {note(id: $id) {owner text}}"


@pytest.mark.parametrize("document, kinds", [
    ("{users{name}}", ["query"]),
    ("query Q($a: In = {b: 1}) @x(y: \"}\") {a}  # mutation {b}\n", ["query"]),
    ("query mutation {a}", ["query"]),
    ('{a(b: "} mutation {c}")}', ["query"]),
    ('{a(b: """x " } mutation {c}""")}', ["query"]),
    ("query A {a} mutation B {b}", ["query", "mutation"]),
    ("fragment F on U {a} ,\n#x\nmutation{b}", ["fragment", "mutation"]),
    ("\ufeffmutation($a: ID){b(a: $a)}", ["mutation"]),
    ("red shoes", []), ('{"a": {"b": 1}}', []), ("mutation of genes", []), (None, []), ("", []),
])
def test_a_document_is_read_by_its_definitions_not_by_its_words(document, kinds):
    assert graphql.operations(document) == kinds


def test_arguments_travel_in_one_variables_object_and_only_in_a_graphql_request():
    body = {"query": QUERY, "variables.f": "x", "variables.in.size": 2, "operationName": "Q"}
    variables = {"f": "x", "in": {"size": 2}}
    assert graphql.wire("/g", None, body)[1] == {"query": QUERY, "variables": variables, "operationName": "Q"}
    params, _ = graphql.wire("/g?query=%7Ba%7D", {"variables.f": "x", "variables.in.size": 2}, None)
    assert json.loads(params["variables"]) == variables and len(params) == 1
    plain = {"query": "red shoes", "variables.f": "x"}
    assert graphql.wire("/s", plain, plain) == (plain, plain)
    sent = {"json": {"query": QUERY, "variables": variables}}
    assert graphql.canonical("http_request", sent)["json"] == {"query": QUERY, "variables.f": "x",
                                                               "variables.in.size": 2}


@pytest.mark.parametrize("text, refused", [
    ('{"errors":[{"message":"no"}]}', True), ('{"errors":[{"message":"no"}],"data":null}', True),
    ('{"errors":[{"message":"no"}],"data":{"a":null,"b":null}}', True),
    ('{"errors":[{"message":"no"}],"data":{"a":null,"b":{"c":1}}}', False),
    ('{"data":{"a":null}}', False), ('{"errors":[],"data":null}', False), ("[1]", False), ("<html>", False),
])
def test_only_errors_without_any_data_refuse(text, refused):
    assert graphql.refuses(text) is refused


# ── injection through an argument ────────────────────────────────────────────

def pastes(method, url, headers, **kw):
    """pastes(filter: String): the argument is concatenated into SQL; the document itself is not injectable."""
    request = kw.get("json") if method == "POST" else kw.get("params")
    assert "variables.f" not in request, "the target gets the variables object, not the plan's input name"
    variables = request["variables"] if method == "POST" else json.loads(request["variables"])
    assert re.sub(r"#.*\n", "", request["query"]) == QUERY, "the operation stays unchanged"
    db = sqlite3.connect(":memory:")
    db.executescript("create table p(id int, title text); insert into p values (7, 'pear')")
    try:
        rows = db.execute(f"select id from p where title='{variables['f']}'").fetchall()
    except sqlite3.Error as exc:
        return Resp(200, json.dumps({"errors": [{"message": f"(sqlite3.OperationalError) {exc}"}],
                                     "data": {"pastes": None}}))
    return Resp(200, json.dumps({"data": {"pastes": [{"id": r[0]} for r in rows]}}))


def injection_context(tmp_path, transport, method, *, safe):
    ctx = _ctx(tmp_path, transport, safe=safe, read_only=safe)
    ctx.scope, ctx.marker = {**ctx.scope, "allow_state_change": True}, MARKER
    location = "json" if method == "POST" else "query"
    ctx.plan = replace(ctx.plan, cls="injection", cwe="CWE-89", verification_context={
        "version": 1, "unknowns": [], "variants": [{"id": "v", "request": {
            "method": method, "path": "/graphql", "inputs": [{"location": location, "name": "variables.f"}]}}]})
    return ctx


def injection_plan(method, **changes):
    location = "json" if method == "POST" else "params"
    return {"kind": "boolean", "strategy": copy.deepcopy(STRATEGY), "hypothesis": "the filter is spliced into SQL",
            "path": "/graphql", "method": method, "input_location": location, "input_name": "variables.f",
            "pointer": "/data/pastes", "baseline": "pear", "fixed": {location: {"query": QUERY}}, **changes}


TEMPLATE = {"sql_template": "pear' AND {{predicate}} -- "}


@pytest.mark.parametrize("method, name", [("GET", "variables.f"), ("POST", "variables.f"), ("POST", "f")])
def test_an_injected_argument_confirms_by_get_and_by_post(tmp_path, method, name):
    """The argument may be named alone. The POST needs intrusive mode and carries the marker in a comment."""
    bodies = []

    def recording(m, url, headers, **kw):
        bodies.append(kw.get("json"))
        return pastes(m, url, headers, **kw)

    ctx = injection_context(tmp_path, recording, method, safe=method == "GET")
    send = [{"tool": "send_controls", "args": {}}] if method == "POST" else []
    actions = [{"tool": "plan_test", "args": injection_plan(method, input_name=name, error_probe=True)},
               *copy.deepcopy(send),
               {"tool": "plan_test", "args": injection_plan(method, input_name=name, **TEMPLATE)}, *send]

    class Planner:
        def next_step(self, ctx, history):
            if actions:
                return actions.pop(0)
            return {"verdict": {"verdict": "confirmed", "rationale": "the controls flip the list", "proof_steps": [
                n for n, h in enumerate(history, 1) if h["tool"] == "http_request"]}}

    result = AgentProbe("injection", Planner).run(ctx)
    assert result.verdict == "confirmed", result.rationale
    if method == "POST":
        assert bodies and all(MARKER[0] in b["query"] for b in bodies)


@pytest.mark.parametrize("changes, why", [
    ({"fixed": {"json": {"other": "x"}}}, "give the operation in fixed.json.query"),
    ({"fixed": {"json": {"query": "{pastes {id}}"}}}, "does not use $f"),
    ({"input_name": "variables.other", "fixed": {"json": {"query": "query($other: ID) {a(b: $other)}"}}},
     "does not match the finding variant"),
])
def test_a_plan_whose_argument_cannot_take_effect_is_refused(tmp_path, changes, why):
    ctx = injection_context(tmp_path, pastes, "POST", safe=False)
    with pytest.raises(ToolError, match=re.escape(why)):
        AgentTools(ctx).plan_test(**injection_plan("POST", error_probe=True, **changes))


# ── a mutation is a write ────────────────────────────────────────────────────

MUTATION = "mutation {deleteUser(id: 1) {id}}"


@pytest.mark.parametrize("request_", [
    {"path": "/graphql", "params": {"query": MUTATION}},
    {"path": "/graphql?query=mutation%20%7BdeleteUser(id:1)%7Bid%7D%7D"},
    {"path": "/graphql?query=%7Ba%7D&query=mutation%7Bb%7D"},
])
def test_safe_mode_never_sends_a_mutation_by_get(tmp_path, request_):
    sent = []
    ctx = _ctx(tmp_path, lambda *a, **k: sent.append(a) or Resp(200, "{}"))
    with pytest.raises(ToolError, match="GET mutation is disabled in safe/read-only mode"):
        AgentTools(ctx).http_request(**request_)
    assert sent == []


def test_in_intrusive_mode_a_mutation_by_get_meets_the_write_rules(tmp_path):
    """No privileged account, no send without the marker, one send only, and never as a prerequisite read."""
    from appsec_verifier.agent.controller import Controller

    ctx = _ctx(tmp_path, lambda *a, **k: Resp(200, "{}"), safe=False, read_only=False, env=ENV,
               idents=copy.deepcopy(NAMED))
    ctx.marker = MARKER
    ctx.plan = replace(ctx.plan, cls="xss", cwe="CWE-79", endpoints=(Endpoint("GET", "/graphql", None),))
    request = {"path": "/graphql", "params": {"query": MUTATION}}
    with pytest.raises(ToolError, match="privileged account and only reads"):
        AgentTools(ctx).http_request(role="admin-1", **request)
    controller = Controller(ctx)
    with pytest.raises(ToolError, match="must carry vrf1a2b3c4d"):
        controller.before("http_request", copy.deepcopy(request))
    marked = {"path": "/graphql", "params": {"query": MUTATION.replace("mutation", "mutation " + MARKER[0])}}
    controller.before("http_request", copy.deepcopy(marked))
    with pytest.raises(Exception, match="repetition allowance"):
        controller.before("http_request", copy.deepcopy(marked))
    with pytest.raises(ToolError, match="no prerequisite read"):
        controller.before("http_request", {**copy.deepcopy(marked), "path": "/other/graphql"})


def test_a_plan_does_not_send_a_mutation_by_get(tmp_path):
    ctx = injection_context(tmp_path, pastes, "GET", safe=True)
    with pytest.raises(ToolError, match="a mutation is a write, also when sent as GET"):
        AgentTools(ctx).plan_test(**injection_plan("GET", error_probe=True, fixed={
            "params": {"query": "mutation($f: String) {add(title: $f) {id}}"}}))


@pytest.mark.parametrize("safe, url, sent", [
    (True, "http://t/graphql?query=mutation%7Ba%7D", False), (False, "http://t/graphql?query=mutation%7Ba%7D", True),
    (True, "http://t/graphql?query=%7Ba%7D", True), (True, "http://t/search?query=mutation+of+genes", True)])
def test_a_page_in_the_proof_browser_sends_no_mutation_in_safe_mode(safe, url, sent):
    http = SimpleNamespace(request=lambda *a, **k: Resp(200, "{}"))
    got = answer("GET", url, {}, None, http=http, identity_headers={}, target_base="http://t", safe=safe)
    assert isinstance(got, Abort) is not sent


# ── a record named by an argument ────────────────────────────────────────────

NOTES = {"n1": "1", "n2": "2"}


def notes(kind):
    """note(id): each note names its owner; `kind` decides what a stranger gets."""
    from test_existing_record import USERS

    def transport(method, url, headers, **kw):
        if urlsplit(url).path != "/graphql":
            return Resp(404, "not found")
        if method == "POST":
            request, variables = kw["json"], kw["json"].get("variables", {})
        else:
            request = kw.get("params") or {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
            variables = json.loads(request.get("variables", "{}"))
        assert graphql.reads_only(request["query"])
        me, owner = requester(headers), NOTES.get(variables.get("id"), "1")
        errors = Resp(200, json.dumps({"errors": [{"message": "not allowed"}], "data": {"note": None}}))
        if kind == "errors-for-all" or me is None and kind != "public":
            return errors
        if kind == "protected" and me != owner:
            return errors
        return Resp(200, json.dumps({"data": {"note": {"owner": USERS[owner], "text": "of " + owner}}}))
    return transport


def access_context(tmp_path, kind, method, cwe="CWE-639", *, safe=None, identities=NAMED):
    sent = []

    def recording(m, url, headers, **kw):
        sent.append((m, requester(headers), kw.get("json") or kw.get("params")))
        return notes(kind)(m, url, headers, **kw)

    safe = method == "GET" if safe is None else safe
    ctx = _ctx(tmp_path, recording, env=ENV, idents=copy.deepcopy(identities), safe=safe, read_only=safe)
    ctx.marker, ctx.assume_restrictions = MARKER, True
    ctx.plan = replace(ctx.plan, cls="access-control", cwe=cwe, endpoints=(Endpoint(method, "/graphql", None),))
    return ctx, sent


def access_plan(method, **named):
    location = "json" if method == "POST" else "params"
    return {"kind": "access-control", "hypothesis": "any account reads any note", "path": "/graphql",
            "method": method, "fixed": {location: {"query": NOTE}}, **named}


def by_argument(method, records=("n1", "n2")):
    return {"existing": "account-1", "records": dict(zip(("account-1", "account-2"), records, strict=True)),
            "input_location": "json" if method == "POST" else "params", "input_name": "variables.id"}


def run_access(ctx, plan, verdict):
    class Planner:
        def next_step(self, ctx, history):
            if not history:
                return {"tool": "plan_test", "args": copy.deepcopy(plan)}
            return {"verdict": {"verdict": verdict, "rationale": "as compared", "proof_steps": [2]}}

    return AgentProbe("access-control", Planner).run(ctx)


@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("kind, verdict, expected", [
    ("open", "confirmed", "confirmed"),
    ("protected", "blocked-by-control", "blocked-by-control"),
    ("protected", "confirmed", "inconclusive"),
    ("public", "confirmed", "inconclusive"),
    ("errors-for-all", "confirmed", "inconclusive"),
    ("errors-for-all", "blocked-by-control", "inconclusive"),    # errors for the owner too show no control
])
def test_a_record_named_by_an_argument_is_compared_like_one_named_by_a_path(tmp_path, method, kind, verdict,
                                                                            expected):
    ctx, sent = access_context(tmp_path, kind, method)
    result = run_access(ctx, access_plan(method, **by_argument(method)), verdict)
    assert result.verdict == expected, result.rationale
    assert len(sent) == 6 and {m for m, *_ in sent} == {method}
    assert [who for _, who, _ in sent] == ["1", None, "2", "2", None, "1"]


@pytest.mark.parametrize("changes, why", [
    ({"fixed": {"json": {"query": "mutation($id: ID!) {note(id: $id) {owner}}"}}}, "read with GET, or a GraphQL"),
    ({"records": {"account-1": "n1", "account-2": "n1"}}, "a different value"),
    ({"input_location": "params"}, "give the operation in fixed.params.query"),
    ({"path": "/graphql?x=1"}, "without query"),
    ({"input_name": "id_x"}, "one concrete path"),
])
def test_plan_test_refuses_records_the_argument_cannot_name(tmp_path, changes, why):
    ctx, sent = access_context(tmp_path, "open", "POST")
    with pytest.raises(ToolError, match=re.escape(why)):
        AgentTools(ctx).plan_test(**{**access_plan("POST", **by_argument("POST")), **changes})
    assert sent == []


def test_a_query_sent_as_post_stays_a_write_in_safe_mode(tmp_path):
    ctx, sent = access_context(tmp_path, "open", "POST", safe=True)
    for named in (by_argument("POST"), {"signed_in": "account-1"}):
        with pytest.raises(ToolError, match="counts as a write and needs --allow-intrusive"):
            AgentTools(ctx).plan_test(**access_plan("POST", **named))
    assert sent == []


@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("kind, expected", [("public", "confirmed"), ("open", "inconclusive"),
                                            ("errors-for-all", "inconclusive")])
def test_without_credentials_an_answer_of_errors_alone_is_no_access(tmp_path, method, kind, expected):
    """`errors-for-all` answers every request alike with status 200, which looked like the account's answer."""
    ctx, sent = access_context(tmp_path, kind, method, "CWE-306", identities=NAMED[:2])
    location = "json" if method == "POST" else "params"
    plan = access_plan(method, signed_in="account-1", fixed={location: {"query": NOTE, "variables.id": "n1"}})
    result = run_access(ctx, plan, "confirmed")
    assert result.verdict == expected, result.rationale
    assert len(sent) == 3


def test_a_privileged_function_refused_with_errors_alone_counts_as_refused(tmp_path):
    ctx, _ = access_context(tmp_path, "open", "GET", "CWE-862")
    plan = access_plan("GET", signed_in="account-1", fixed={"params": {"query": NOTE, "variables.id": "n1"}})
    result = run_access(ctx, plan, "confirmed")
    assert result.verdict == "confirmed", result.rationale
    assert result.proof["form"] == "privileged-comparison"


def test_only_a_graphql_finding_is_told_how_to_name_an_argument(tmp_path):
    ctx, _ = access_context(tmp_path, "open", "POST")
    schema = next(t for t in _tool_defs("access-control") if t["name"] == "plan_test")
    assert "variables.id" in _system(ctx) and "input_name" in _offered_schema(schema, ctx)["properties"]
    ctx.plan = replace(ctx.plan, endpoints=(Endpoint("GET", "/api/notes/:id", None),))
    assert "GraphQL" not in _system(ctx) and "input_name" not in _offered_schema(schema, ctx)["properties"]


def test_the_owner_creates_its_own_record_with_a_mutation(tmp_path):
    """VER-086: under an ownership plan the owner's creating mutation shares the read's endpoint but carries
    its own arguments, not the read operation's declared input (variables.id). The read-variant gate still
    holds for another account, and only the owner may send a mutation to the endpoint."""
    from appsec_verifier.agent.controller import Controller

    ctx, _ = access_context(tmp_path, "open", "POST", safe=False)
    variant = {"id": "read", "request": {"method": "POST", "path": "/graphql",
                                          "inputs": [{"location": "json", "name": "variables.id"}]}}
    ctx.plan = replace(ctx.plan, verification_context={"version": 1, "variants": [variant]}, variant_id="read")
    controller = Controller(ctx)
    controller.plan = {"kind": "access-control", "path": "/graphql", "method": "POST", "owner": "account-2",
                       "fixed": {"json": {"query": NOTE}}}
    mutation = "mutation($name: String, $body: String) {createNote(name: $name, body: $body) {id}}"
    create = {"role": "account-2", "method": "POST", "path": "/graphql",
              "json": {"query": mutation, "variables": {"name": "note", "body": MARKER[0]}}}
    # The owner's create passes, though it does not carry the read's variables.id.
    controller.before("http_request", copy.deepcopy(create))
    # Another account may send that mutation to no one's endpoint: the create is the owner's.
    with pytest.raises(ToolError, match="the mutation that creates the record is account-2's"):
        controller.before("http_request", {**copy.deepcopy(create), "role": "account-1"})
    # Another account's read still must carry the declared variables.id.
    read = {"role": "account-1", "method": "POST", "path": "/graphql", "json": {"query": NOTE}}
    with pytest.raises(ToolError, match="declared variant inputs: json:variables.id"):
        controller.before("http_request", copy.deepcopy(read))


def test_the_test_plan_takes_a_graphql_post_as_a_read_only_in_intrusive_mode():
    from test_endpoints import _blocker
    from test_existing_record import document

    from appsec_verifier.loader import plans_from

    def blocked(path, **kw):
        plan = replace(plans_from(document())[0], endpoints=(Endpoint("POST", path, None),))
        return _blocker(plan, identities=NAMED[:2], source=False, **kw)

    assert blocked("/graphql", safe=False) is None
    assert blocked("/graphql", safe=True) is not None
    assert blocked("/api/items/7", safe=False)[0] == "access"


def test_a_recorded_request_names_each_argument_unless_the_operator_declared_it(tmp_path):
    from appsec_verifier.agent.controller import Controller

    ctx, _ = access_context(tmp_path, "open", "POST")
    body = {"query": NOTE, "variables": {"id": "n1"}}
    args = {"method": "POST", "path": "/graphql", "role": "account-1", "json": copy.deepcopy(body)}
    Controller(ctx).before("http_request", args)
    assert args["json"] == {"query": f"# {MARKER[0]}\n{NOTE}", "variables.id": "n1"}
    ctx.scope = {**ctx.scope, "test_resources": [{"id": "r", "finding_id": ctx.plan.id, "method": "POST",
                                                  "path": "/graphql", "json": copy.deepcopy(body)}]}
    declared = {"method": "POST", "path": "/graphql", "role": "account-1", "json": copy.deepcopy(body)}
    Controller(ctx).before("http_request", declared)
    assert declared["json"] == body


# ── a record the owner creates and an operation reads ────────────────────────

ADD = "mutation($t: String!) {add(text: $t) {id}}"


def notebook(kind):
    """add(text) stores a note of the caller, note(id) returns it; `kind` decides what a stranger gets."""
    stored = {}

    def transport(method, url, headers, **kw):
        request = kw["json"] if method == "POST" else {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        request = request or kw.get("params") or {}
        variables = request.get("variables") or {}
        variables = json.loads(variables) if isinstance(variables, str) else variables
        me = requester(headers)
        if "mutation" in graphql.operations(request["query"]):
            stored[str(len(stored) + 7)] = (me, variables["t"])
            return Resp(200, json.dumps({"data": {"add": {"id": str(len(stored) + 6)}}}))
        owner, text = stored.get(variables.get("id"), (None, None))
        allowed = text and (kind == "public" or me and (kind == "open" or me == owner))
        return Resp(200, json.dumps({"data": {"note": {"text": text}}} if allowed else
                                    {"errors": [{"message": "not allowed"}], "data": {"note": None}}))
    return transport


def own_record_steps(method, *, creates=ADD):
    """What an agent sends: the plan, the owner's create, and the same read as each identity."""
    location = "json" if method == "POST" else "params"
    read = {"method": method, "path": "/graphql", location: {"query": NOTE, "variables.id": "7"}}
    return [
        ("plan_test", access_plan(method, owner="account-1", input_location=location, input_name="variables.id")),
        ("http_request", {"method": "POST", "path": "/graphql", "role": "account-1",
                          "json": {"query": creates, "variables.t": "note " + "".join(MARKER)}}),
        ("http_request", {**read, "role": "account-1"}), ("http_request", read),
        ("http_request", {**read, "role": "account-2"})]


def run_steps(tmp_path, kind, method, steps, verdict, cited):
    sent = []
    server = notebook(kind)

    def recording(m, url, headers, **kw):
        sent.append((m, requester(headers)))
        return server(m, url, headers, **kw)

    ctx, _ = access_context(tmp_path, kind, method, safe=False)
    ctx = _ctx(tmp_path, recording, env=ENV, idents=copy.deepcopy(NAMED), safe=False, read_only=False)
    ctx.marker, ctx.assume_restrictions = MARKER, True
    ctx.scope = {**ctx.scope, "allow_state_change": True}
    ctx.plan = replace(ctx.plan, cls="access-control", cwe="CWE-639",
                       endpoints=(Endpoint("POST", "/graphql", None), Endpoint("GET", "/graphql", None)))

    class Planner:
        def next_step(self, ctx, history):
            self.history = history
            if len(history) < len(steps):
                name, args = steps[len(history)]
                return {"tool": name, "args": copy.deepcopy(args)}
            return {"verdict": {"verdict": verdict, "rationale": "as compared", "proof_steps": cited}}

    planner = Planner()
    result = AgentProbe("access-control", lambda: planner).run(ctx)
    return result, sent, planner.history


@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("kind, verdict, expected", [
    ("open", "confirmed", "confirmed"),
    ("protected", "blocked-by-control", "blocked-by-control"),
    ("protected", "confirmed", "inconclusive"),
    ("public", "confirmed", "inconclusive"),
])
def test_a_record_its_owner_created_is_read_by_an_operation_as_each_identity(tmp_path, method, kind, verdict, expected):
    result, sent, history = run_steps(tmp_path, kind, method, own_record_steps(method), verdict, [2, 3, 4, 5])
    assert [h["result"].get("error") for h in history[:5]] == [None] * 5
    assert sent == [("POST", "1"), (method, "1"), (method, None), (method, "2")]
    assert result.verdict == expected, result.rationale


def test_only_the_owner_sends_a_mutation_under_its_plan(tmp_path):
    steps = own_record_steps("POST")[:2]
    steps += [("http_request", {**steps[1][1], "role": role}) for role in ("account-2", None)]
    _, sent, history = run_steps(tmp_path, "open", "POST", steps, "inconclusive", [])
    assert [("account-1's" in (h["result"].get("error") or "")) for h in history[:4]] == [False, False, True, True]
    assert sent == [("POST", "1")]


@pytest.mark.parametrize("changes, why", [
    ({"fixed": None}, "give the operation in fixed.json.query"),
    ({"fixed": {"json": {"query": ADD.replace("$t", "$id")}}}, "read with GET, or a GraphQL"),
    ({"change": {"method": "PUT", "path": "/graphql"}}, "without change"),
    ({"owner": None, "existing": "account-1"}, "declare existing together with records"),
])
def test_a_refused_plan_for_an_operation_names_one_form_that_is_accepted(tmp_path, changes, why):
    ctx, sent = access_context(tmp_path, "open", "POST")
    plan = {**own_record_steps("POST")[0][1], **changes}
    with pytest.raises(ToolError, match=re.escape(why)):
        AgentTools(ctx).plan_test(**{k: v for k, v in plan.items() if v is not None})
    assert sent == []


def test_an_owner_plan_reads_by_post_only_in_intrusive_mode(tmp_path):
    ctx, sent = access_context(tmp_path, "open", "POST", safe=True)
    with pytest.raises(ToolError, match="counts as a write and needs --allow-intrusive"):
        AgentTools(ctx).plan_test(**own_record_steps("POST")[0][1])
    assert sent == []
