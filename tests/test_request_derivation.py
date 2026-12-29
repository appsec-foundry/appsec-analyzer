"""Finding-bound derivation and adaptive proof against fake targets (VER-005, VER-008, VER-043)."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import replace

import httpx
import pytest
from test_agent_probe import ScriptedPlanner
from test_agent_tools import Resp, _ctx
from test_experiments import STRATEGY

from appsec_verifier.agent.controller import Controller
from appsec_verifier.agent.derivation import MAX_DERIVED, page_candidates
from appsec_verifier.agent.loop import AgentProbe
from appsec_verifier.agent.source_reader import SourceReader
from appsec_verifier.agent.steps import parse_step
from appsec_verifier.agent.tools import AgentTools, ToolError
from appsec_verifier.cli import _blocker
from appsec_verifier.endpoints import Endpoint
from appsec_verifier.scope import ScopeGuard


def context(tmp_path, transport=lambda *a, **k: Resp(), *, safe=True):
    ctx = _ctx(tmp_path, transport, safe=safe, read_only=safe)
    ctx.plan = replace(ctx.plan, cls="open-redirect", cwe="CWE-601",
                       endpoints=(Endpoint("GET", "/go", None),))
    ctx.marker = ("harmless", "marker")
    return ctx


def response(ctx, body, *, path="/go", complete=True):
    ctx.agent_history = [{"tool": "http_request", "args": {"path": path}, "result": {"status": 200}}]
    ctx.responses = {1: {"body": body, "complete": complete}}


def derive(ctx, path="/go/next", method="GET", inputs=None, evidence_step=1):
    return AgentTools(ctx).derive_request(evidence_step=evidence_step, method=method, path=path,
                                         inputs=inputs or [], reason="Follow the form for the affected resource")


def test_missing_exploit_recipe_is_completed_from_a_form_and_proved(tmp_path):
    sent = []

    def target(method, url, headers, **kwargs):
        sent.append((method, url))
        if url.endswith("/go"):
            return Resp(200, '<form action="/go/next"><input name="destination"></form>')
        assert kwargs["params"] == {"destination": "https://harmlessmarker.invalid"}
        reply = Resp(302)
        reply.headers = {"Location": kwargs["params"]["destination"]}
        return reply

    ctx = context(tmp_path, target)
    actions = [
        {"tool": "http_request", "args": {"path": "/go"}},
        {"tool": "derive_request", "args": {"evidence_step": 1, "method": "GET", "path": "/go/next",
         "inputs": [{"location": "query", "name": "destination"}], "reason": "The form supplies the redirect input"}},
        {"tool": "http_request", "args": {"path": "/go/next",
                                          "params": {"destination": "https://harmlessmarker.invalid"}}},
        {"verdict": {"verdict": "confirmed", "rationale": "The redirect uses the harmless marker", "proof_steps": [3]}},
    ]
    result = AgentProbe("open-redirect", lambda: ScriptedPlanner(actions)).run(ctx)
    assert result.verdict == "confirmed" and result.proof["checked"]
    assert sent == [("GET", ctx.target_base + "/go"), ("GET", ctx.target_base + "/go/next")]
    assert result.poc and any("supported by recorded step 1" in o for o in result.observations)


@pytest.mark.parametrize("path", ["/other", "/go/next/further", "https://evil.example/go/next",
                                 "https://api.example.com/go/next", "/go/../admin", "/go/%2e%2e/admin"])
def test_an_observed_link_cannot_authorize_unrelated_or_out_of_scope_requests(tmp_path, path):
    ctx = context(tmp_path)
    response(ctx, f'<a href="{path}">open</a>')
    with pytest.raises(ToolError):
        derive(ctx, path)
    assert not ctx.derived_requests


@pytest.mark.parametrize("prefix", ["/", "/api", "/v1", "/rest"])
def test_generic_root_does_not_authorize_an_application_crawl(tmp_path, prefix):
    ctx = context(tmp_path)
    ctx.plan.endpoints = (Endpoint("GET", prefix, None),)
    response(ctx, f'<a href="{prefix.rstrip("/")}/admin">open</a>', path=prefix)
    with pytest.raises(ToolError):
        derive(ctx, prefix.rstrip("/") + "/admin")


def test_new_routes_do_not_become_discovery_roots(tmp_path):
    ctx = context(tmp_path)
    response(ctx, '<a href="/go/next">next</a>')
    derive(ctx)
    response(ctx, '<a href="/go/next/admin">next</a>', path="/go/next")
    with pytest.raises(ToolError):
        derive(ctx, "/go/next/admin")


@pytest.mark.parametrize("step,complete", [(0, True), (2, True), (1, False)])
def test_missing_or_truncated_evidence_is_not_accepted(tmp_path, step, complete):
    ctx = context(tmp_path)
    response(ctx, '<a href="/go/next">next</a>', complete=complete)
    with pytest.raises(ToolError):
        derive(ctx, evidence_step=step)


def test_an_unseen_input_or_a_failed_response_cannot_supply_a_request(tmp_path):
    ctx = context(tmp_path)
    response(ctx, '<form action="/go/next"><input name="q"></form>')
    with pytest.raises(ToolError):
        derive(ctx, inputs=[{"location": "query", "name": "admin"}])
    ctx.agent_history[0]["result"] = {"status": 500}
    with pytest.raises(ToolError):
        derive(ctx)


def test_a_refused_derivation_says_what_the_cited_step_does_not_show(tmp_path):
    """Refused case, as in a DVWA run: the agent added an input the page form does not carry and got only a general
    refusal. The refusal names the input, or says that the step shows no such request."""
    ctx = context(tmp_path)
    response(ctx, '<form action="/go/next"><input name="q"></form>')
    with pytest.raises(ToolError, match=r"shows no input named 'token' for this request"):
        derive(ctx, inputs=[{"location": "query", "name": "q"}, {"location": "query", "name": "token"}])
    with pytest.raises(ToolError, match=r"shows no GET request to this path"):
        derive(ctx, path="/go/other", inputs=[{"location": "query", "name": "q"}])
    assert not getattr(ctx, "derived_requests", [])


def test_a_refusal_for_an_unshown_input_says_the_request_may_go_without_it_where_it_would(tmp_path):
    """Run 147: the declaration showed the route that creates the owner's record but none of its fields, and the
    agent searched for evidence of a field instead of deriving the route without it. The refusal says so only where
    the request itself would be accepted, and a plan still needs evidence for the input it tests."""
    ctx = context(tmp_path)
    source(ctx, "app.get('/go/next', handler)")
    with pytest.raises(ToolError, match="derive it without those inputs unless a plan tests one of them"):
        derive(ctx, inputs=[{"location": "query", "name": "x"}])
    assert derive(ctx)["accepted"]

    ctx = context(tmp_path)
    source(ctx, "app.get('/admin/report', handler)")
    with pytest.raises(ToolError, match="shows no input named 'x' for this request") as refused:
        derive(ctx, path="/admin/report", inputs=[{"location": "query", "name": "x"}])
    assert "derive it without" not in str(refused.value)
    with pytest.raises(ToolError, match="original resource"):
        derive(ctx, path="/admin/report")

    ctx = context(tmp_path)
    ctx.plan = replace(ctx.plan, cls="injection", cwe="CWE-89", verification_context={"variants": [{
        "id": "old", "request": {"method": "GET", "path": "/go", "inputs": [{"location": "query", "name": "q"}]}}]})
    source(ctx, "app.get('/go', handler)")
    assert derive(ctx, "/go")["accepted"]
    args = {"kind": "boolean", "hypothesis": "The filter changes the SQL predicate", "strategy": STRATEGY,
            "variant": "old", "path": "/go", "input_location": "params", "input_name": "filter",
            "baseline": "pear", "sql_template": "pear' AND {{predicate}} -- ", "pointer": "/items"}
    with pytest.raises(ToolError, match="the input does not match the finding variant"):
        Controller(ctx).before("plan_test", args)
        AgentTools(ctx).plan_test(**args)


def test_scope_path_restriction_also_applies_to_recorded_forms(tmp_path):
    ctx = context(tmp_path)
    ctx.scope = {**ctx.scope, "path_prefixes": ["/go/allowed"]}
    ctx.guard = ScopeGuard(ctx.scope)
    response(ctx, '<form action="/go/next"></form>')
    with pytest.raises(ToolError, match="authorised"):
        derive(ctx)


@pytest.mark.parametrize("safe,forbid", [(True, False), (False, True)])
def test_observed_write_never_overrides_mode_or_scope(tmp_path, safe, forbid):
    ctx = context(tmp_path, safe=safe)
    ctx.scope = {**ctx.scope, "allow_state_change": not forbid}
    response(ctx, '<form method="POST" action="/go/next"><input name="q"></form>')
    with pytest.raises(ToolError, match="permission"):
        derive(ctx, method="POST", inputs=[{"location": "form", "name": "q"}])


def test_a_derived_write_still_requires_the_finding_marker(tmp_path):
    ctx = context(tmp_path, safe=False)
    response(ctx, '<form method="POST" action="/go/next"><input name="q"></form>')
    derive(ctx, method="POST", inputs=[{"location": "form", "name": "q"}])
    with pytest.raises(ToolError, match="carry"):
        Controller(ctx).before("http_request", {"method": "POST", "path": "/go/next", "form": {"q": "plain"}})


def source(ctx, text, path="routes/basket.ts"):
    ctx.agent_history = [{"tool": "read_source", "args": {"path": path},
                          "result": {"text": text, "start_line": 1}}]


def test_evidenced_input_can_extend_a_variant_but_an_operator_pin_still_wins(tmp_path):
    ctx = context(tmp_path)
    ctx.plan = replace(ctx.plan, cls="injection", cwe="CWE-89", verification_context={"variants": [{
        "id": "old", "request": {"method": "GET", "path": "/go", "inputs": [{"location": "query", "name": "q"}]}}]})
    source(ctx, "app.get('/go', req => query(req.query.filter))")
    derive(ctx, "/go", inputs=[{"location": "query", "name": "filter"}])
    args = {"kind": "boolean", "hypothesis": "The filter changes the SQL predicate", "strategy": STRATEGY,
            "variant": "old", "path": "/go", "input_location": "params", "input_name": "filter",
            "baseline": "pear", "sql_template": "pear' AND {{predicate}} -- ", "pointer": "/items"}
    controller, tools = Controller(ctx), AgentTools(ctx)
    controller.before("plan_test", args)
    assert tools.plan_test(**args)["accepted"]
    ctx.scope = {**ctx.scope, "injection_inputs": [{"finding_id": ctx.plan.id, "path": "/go",
                  "input_location": "params", "input_name": "q", "semantics": "literal"}]}
    with pytest.raises(ToolError, match="declared injection_inputs"):
        tools.plan_test(**args)


def test_derived_input_drives_fresh_sql_controls_against_an_isolated_database(tmp_path):
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE items (id INTEGER, name TEXT)")
    db.execute("INSERT INTO items VALUES (7, 'pear')")
    requests = []

    def target(method, url, headers, **kwargs):
        value = kwargs["params"]["filter"]
        requests.append(value)
        rows = db.execute("SELECT id FROM items WHERE name = '" + value + "'").fetchall()
        return Resp(200, json.dumps({"items": [r[0] for r in rows]}))

    ctx = context(tmp_path, target)
    ctx.plan = replace(ctx.plan, cls="injection", cwe="CWE-89", verification_context={"variants": [{
        "id": "hint", "request": {"method": "GET", "path": "/go", "inputs": [{"location": "query", "name": "q"}]}}]})
    (tmp_path / "routes" / "basket.ts").write_text("app.get('/go', req => query(req.query.filter))")
    declaration = {"kind": "boolean", "hypothesis": "The filter changes the SQL predicate", "strategy": STRATEGY,
                   "variant": "hint", "path": "/go", "input_location": "params", "input_name": "filter",
                   "baseline": "pear", "sql_template": "pear' AND {{predicate}} -- ", "pointer": "/items"}
    actions = [{"tool": "read_source", "args": {"path": "routes/basket.ts"}},
               {"tool": "derive_request", "args": {"evidence_step": 1, "method": "GET", "path": "/go",
                "inputs": [{"location": "query", "name": "filter"}], "reason": "The handler reads the filter input"}},
               {"tool": "plan_test", "args": declaration},
               {"verdict": {"verdict": "confirmed", "rationale": "Fresh controls change the selected result",
                            "proof_steps": list(range(4, 14))}}]
    try:
        result = AgentProbe("injection", lambda: ScriptedPlanner(actions)).run(ctx)
        assert result.verdict == "confirmed" and result.proof["checked"] and len(requests) == 10
        assert result.proof["variant"] == "hint" and result.proof["observation_pointer"] == "/items"
    finally:
        db.close()


def test_unrelated_source_does_not_authorize_requests_even_with_matching_text(tmp_path):
    ctx = context(tmp_path)
    source(ctx, "app.get('/go/next', req => req.query.q)", path="unrelated.ts")
    with pytest.raises(ToolError, match="source"):
        derive(ctx)


@pytest.mark.parametrize("tool", ["search_source", "find_source"])
def test_a_source_search_supplies_no_request_and_the_refusal_names_the_read_that_does(tmp_path, tool):
    ctx = context(tmp_path)
    ctx.agent_history = [{"tool": tool, "args": {"text": "/go/next"}, "result": {"matches": [
        {"path": "routes/basket.ts", "line": 1, "text": "app.get('/go/next', req => req.query.q)"}]}}]
    with pytest.raises(ToolError, match="read the declaring file with read_source and cite that step"):
        derive(ctx)
    source(ctx, "app.get('/go/next', req => req.query.q)")
    assert derive(ctx)["accepted"]


def test_local_import_supplies_a_related_route_but_not_an_unrelated_one(tmp_path):
    ctx = context(tmp_path)
    source(ctx, "import './redirect'")
    ctx.agent_history.append({"tool": "read_source", "args": {"path": "routes/redirect.ts"}, "result": {
        "text": "router.get('/go/next', handler)\nrouter.get('/admin', admin)", "start_line": 1}})
    assert derive(ctx, evidence_step=2)["accepted"]
    with pytest.raises(ToolError):
        derive(ctx, path="/admin", evidence_step=2)


def test_source_can_supply_a_missing_route_without_guessing(tmp_path):
    ctx = context(tmp_path)
    ctx.plan = replace(ctx.plan, cls="injection", cwe="CWE-89", endpoints=())
    source(ctx, "app.get('/go', req => query(req.query.q))")
    assert _blocker(ctx.plan, identities=[], browser=None, listener=None, scope=ctx.scope,
                    safe=True, source=True) is None
    assert derive(ctx, "/go", inputs=[{"location": "query", "name": "q"}])["accepted"]
    with pytest.raises(ToolError):
        derive(ctx, "/invented")


SPRING = """package example;

@RestController
@RequestMapping("/api/files")
public class FileReadController {

    @GetMapping("/read")
    public Map<String, String> read(@RequestParam String name) throws IOException {
        Path path = Path.of("runtime/documents/" + name);
        return Map.of("content", Files.readString(path));
    }

    @GetMapping(path = "/list")
    public List<String> list(@RequestParam String dir) { return List.of(); }
}"""


def routeless(tmp_path, instance, *, safe=True):
    ctx = context(tmp_path, safe=safe)
    ctx.plan = replace(ctx.plan, cls="path-traversal", cwe="CWE-22", endpoints=(), instance=instance)
    return ctx


def test_a_spring_route_takes_its_class_prefix_and_its_handler_s_parameter(tmp_path):
    ctx = routeless(tmp_path, "src/FileReadController.java:9")
    source(ctx, SPRING, path="src/FileReadController.java")
    assert derive(ctx, "/api/files/read", inputs=[{"location": "query", "name": "name"}])["accepted"]
    assert ctx.derived_requests[0]["source_line"] == 7


@pytest.mark.parametrize(("path", "inputs"), [
    ("/api/files/list", []),                                         # another handler of the same controller
    ("/api/files/read", [{"location": "query", "name": "dir"}]),     # an input only another handler reads
    ("/api/files/read", [{"location": "path", "name": "name"}]),     # a path input the route has no placeholder for
    ("/runtime/documents/read", []),                                 # a literal that is no route prefix
])
def test_a_spring_declaration_evidences_only_its_own_route_and_inputs(tmp_path, path, inputs):
    ctx = routeless(tmp_path, "src/FileReadController.java:9")
    source(ctx, SPRING, path="src/FileReadController.java")
    with pytest.raises(ToolError):
        derive(ctx, path, inputs=inputs)
    assert not getattr(ctx, "derived_requests", [])


@pytest.mark.parametrize(("head_path", "accepted"), [("src/FileReadController.java", True),
                                                     ("src/OtherController.java", False)])
def test_a_prefix_counts_from_another_read_of_the_same_file_only(tmp_path, head_path, accepted):
    ctx = routeless(tmp_path, "src/FileReadController.java:9")
    lines = SPRING.split("\n")
    ctx.agent_history = [
        {"tool": "read_source", "args": {"path": head_path}, "result": {"text": "\n".join(lines[:5]), "start_line": 1}},
        {"tool": "read_source", "args": {"path": "src/FileReadController.java"},
         "result": {"text": "\n".join(lines[6:]), "start_line": 7}}]
    if accepted:
        assert derive(ctx, "/api/files/read", evidence_step=2)["accepted"]
    else:
        with pytest.raises(ToolError):
            derive(ctx, "/api/files/read", evidence_step=2)
        assert derive(ctx, "/read", evidence_step=2)["accepted"]


def test_a_flask_route_carries_only_the_methods_it_declares(tmp_path):
    ctx = routeless(tmp_path, "app/views.py:3", safe=False)
    source(ctx, "@app.route('/search', methods=['POST'])\ndef search():\n    term = request.form['term']\n",
           path="app/views.py")
    with pytest.raises(ToolError):
        derive(ctx, "/search")
    assert derive(ctx, "/search", method="POST", inputs=[{"location": "form", "name": "term"}])["accepted"]


def test_a_route_placeholder_evidences_a_path_input(tmp_path):
    ctx = routeless(tmp_path, "app/api.py:2")
    source(ctx, '@api.get("/api/orders/{order_id}")\ndef order(order_id: int):\n    return db.order(order_id)\n',
           path="app/api.py")
    with pytest.raises(ToolError):
        derive(ctx, "/api/orders/7", inputs=[{"location": "path", "name": "user_id"}])
    assert derive(ctx, "/api/orders/7", inputs=[{"location": "path", "name": "order_id"}])["accepted"]


@pytest.mark.parametrize("text", [
    'home = os.environ.get("HOME_DIR", "/etc")\nmapping = config.get(\'ctf.countryMapping\')\nread(home)',
    '@ConfigurationProperties(prefix = "etc.passwd")\npublic class Mailer {\n  @GetMapping("/mail")\n'
    '  public String mail(@RequestParam String to) { return to; }\n}',
])
def test_a_lookup_or_a_configuration_prefix_is_not_taken_for_a_route(tmp_path, text):
    ctx = routeless(tmp_path, "src/Mailer.java:4")
    source(ctx, text, path="src/Mailer.java")
    for path in ("/etc", "/etc.passwd/mail", "/ctf.countryMapping"):
        with pytest.raises(ToolError):
            derive(ctx, path)


SQLI = ("<?php\nif (isset($_REQUEST['Submit'])) {\n  $id = $_REQUEST['id'];\n"
        "  query(\"SELECT * WHERE id = '$id'\");\n}\n")
PAGE = ('<form action="#" method="GET"><input type="text" name="id"><input type="submit" name="Submit"></form>'
        '<a href="/vulnerabilities/brute/?id=7">elsewhere</a><a href="?admin=1">admin</a>')


def page_script(tmp_path, file="vulnerabilities/sqli/source/low.php", text=SQLI, line=3, transport=None):
    ctx = context(tmp_path, transport) if transport else context(tmp_path)
    ctx.plan = replace(ctx.plan, cls="injection", cwe="CWE-89", endpoints=(), instance=f"{file}:{line}")
    (tmp_path / file).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / file).write_text(text)
    ctx.source = SourceReader(tmp_path)
    return ctx


@pytest.mark.parametrize(("instance", "pages"), [
    ("vulnerabilities/sqli/source/low.php:3",
     ["/vulnerabilities/sqli/source/low.php", "/vulnerabilities/sqli/source/", "/vulnerabilities/sqli/"]),
    ("src/main/webapp/admin/users.jsp:9", ["/admin/users.jsp", "/admin/"]),     # below the web root
    ("public/index.php:1", ["/index.php"]),                                    # never the bare root
    ("routes/search.ts:4", []),                                                # not a page script
    ("../outside/x.php:1", []),
])
def test_a_page_script_s_file_path_gives_its_candidate_pages(instance, pages):
    assert page_candidates(instance) == pages


def test_a_form_of_the_page_above_a_script_supplies_its_request(tmp_path):
    """VER-056: the sqli page's form carries `id`, which the script reads, so it names the finding's request."""
    ctx = page_script(tmp_path)
    response(ctx, PAGE, path="/vulnerabilities/sqli/")
    assert derive(ctx, "/vulnerabilities/sqli/", inputs=[{"location": "query", "name": "id"}])["accepted"]
    Controller(ctx).before("http_request", {"path": "/vulnerabilities/sqli/", "params": {"id": "1' AND 1=1"}})


def test_the_form_s_request_may_carry_a_further_input_the_script_names(tmp_path):
    """VER-056, as in a DVWA run: the weakness hangs on `token`, which the included script reads and the page's
    form does not carry. The form names the request; the script's literals may join it, nothing else may."""
    gated = "<?php\nif (isset($_GET['id'])) {\n  if ($_GET['token'] == 'x') { show($_GET['id']); }\n}\n"
    query = lambda *names: [{"location": "query", "name": n} for n in names]  # noqa: E731
    ctx = page_script(tmp_path, text=gated)
    response(ctx, PAGE, path="/vulnerabilities/sqli/")
    assert derive(ctx, "/vulnerabilities/sqli/", inputs=query("id", "token"))["accepted"]
    Controller(ctx).before("http_request", {"path": "/vulnerabilities/sqli/", "params": {"id": "1", "token": "x"}})
    refused = page_script(tmp_path, text=gated)
    response(refused, PAGE, path="/vulnerabilities/sqli/")
    with pytest.raises(ToolError, match="shows no input named 'role'"):
        derive(refused, "/vulnerabilities/sqli/", inputs=query("id", "role"))       # the script never names it
    with pytest.raises(ToolError, match="carries these inputs together"):
        derive(refused, "/vulnerabilities/sqli/", inputs=query("id", "admin"))      # another link's input
    response(refused, '<form action="#"><input name="admin"></form>', path="/vulnerabilities/sqli/")
    with pytest.raises(ToolError):
        derive(refused, "/vulnerabilities/sqli/", inputs=query("token"))            # no form names the request
    with pytest.raises(ToolError):
        derive(refused, "/vulnerabilities/brute/", inputs=query("token"))           # not the form's request
    assert not getattr(refused, "derived_requests", [])


@pytest.mark.parametrize(("page", "body", "path", "name"), [
    ("/vulnerabilities/sqli/", '<a href="/vulnerabilities/brute/?id=7">x</a>', "/vulnerabilities/brute/", "id"),
    ("/vulnerabilities/sqli/", '<form action="#"><input name="admin"></form>', "/vulnerabilities/sqli/", "admin"),
    ("/vulnerabilities/", PAGE, "/vulnerabilities/sqli/", "id"),     # a page the file path does not give
])
def test_a_page_ties_only_its_own_directory_and_the_script_s_inputs(tmp_path, page, body, path, name):
    """Refused: a link out of the page's directory, a form whose input the script never names, another page."""
    ctx = page_script(tmp_path)
    response(ctx, body, path=page)
    with pytest.raises(ToolError):
        derive(ctx, path, inputs=[{"location": "query", "name": name}])
    assert not getattr(ctx, "derived_requests", [])


@pytest.mark.parametrize("change", ["no source", "declared route", "write evidence"])
def test_the_file_path_rule_needs_the_source_and_no_declared_route(tmp_path, change):
    text = SQLI if change != "declared route" else "<?php\nRoute::get('/search', 'find');\n" + SQLI
    ctx = page_script(tmp_path, text=text, line=5 if change == "declared route" else 3)
    response(ctx, PAGE, path="/vulnerabilities/sqli/")
    if change == "no source":
        ctx.source = None
    if change == "write evidence":
        ctx.agent_history[0]["args"]["method"] = "POST"
    with pytest.raises(ToolError):
        derive(ctx, "/vulnerabilities/sqli/", inputs=[{"location": "query", "name": "id"}])


def test_the_script_itself_supplies_its_request_with_the_names_it_contains(tmp_path):
    ctx = page_script(tmp_path, "vulnerabilities/view_help.php", "<?php\n$id = $_GET['id'];\n$at = $_GET['locale'];\n",
                      line=2)
    response(ctx, "<p>help</p>", path="/vulnerabilities/view_help.php")
    with pytest.raises(ToolError):
        derive(ctx, "/vulnerabilities/view_help.php", inputs=[{"location": "query", "name": "admin"}])
    for status in (404, 405, 410):                      # VER-056: the file is not served there
        ctx.agent_history[0]["result"] = {"status": status}
        with pytest.raises(ToolError, match="other than 404, 405 or 410"):
            derive(ctx, "/vulnerabilities/view_help.php", inputs=[{"location": "query", "name": "id"}])
    for status in (200, 302, 400, 403, 500):            # any other answer shows that it is served
        ctx.agent_history[0]["result"] = {"status": status}
        ctx.derived_requests, ctx.inferred_route_roots = [], []        # each status as the finding's first derivation
        assert derive(ctx, "/vulnerabilities/view_help.php", inputs=[{"location": "query", "name": "id"}])["accepted"]


def test_a_script_that_answers_500_without_its_input_still_supplies_its_request(tmp_path):
    """VER-056, VER-036: DVWA's open redirect is the script itself, which answers 500 without its redirect
    parameter. That answer shows the file is served: it is no failed action, it supplies the request, and the
    finding's request is sent. A page above it supplies none through the forms of an answer that failed."""
    sent = []

    def target(method, url, headers, **kwargs):
        sent.append((method, url.removeprefix("https://app.example.com"), kwargs.get("params")))
        if (kwargs.get("params") or {}).get("redirect"):
            moved = Resp(302, "")
            moved.headers = {"Location": kwargs["params"]["redirect"]}
            return moved
        return Resp(500, '<form action="source/low.php"><input name="redirect"></form>')

    file = "vulnerabilities/open_redirect/source/low.php"
    ctx = page_script(tmp_path, file, "<?php\nheader('location: ' . $_GET['redirect']);\n", line=2, transport=target)
    ctx.plan = replace(ctx.plan, cls="open-redirect", cwe="CWE-601")
    marker = {"redirect": "https://x.invalid/"}
    actions = [
        {"tool": "http_request", "args": {"path": "/" + file, "params": marker}},          # no route yet: no proof
        {"tool": "http_request", "args": {"path": "/" + file, "prerequisite": True}},      # 500: the file is served
        {"tool": "derive_request", "args": {"evidence_step": 2, "method": "GET", "path": "/" + file,
         "inputs": [{"location": "query", "name": "redirect"}], "reason": "the script reads redirect"}},
        {"tool": "http_request", "args": {"path": "/" + file, "params": marker}},
        {"verdict": {"verdict": "inconclusive", "rationale": "reached the request"}},
    ]
    result = AgentProbe("open-redirect", lambda: ScriptedPlanner(actions)).run(ctx)
    assert result.limits_hit is None
    assert sent == [("GET", "/" + file, marker), ("GET", "/" + file, None), ("GET", "/" + file, marker)]
    assert ctx.agent_history[0]["args"]["prerequisite"] is True and not result.proof     # VER-047: a read only
    above = page_script(tmp_path, file, "<?php\nheader('location: ' . $_GET['redirect']);\n", line=2)
    response(above, '<form action="source/low.php"><input name="redirect"></form>',
             path="/vulnerabilities/open_redirect/")
    above.agent_history[0]["result"] = {"status": 500}
    with pytest.raises(ToolError, match="other than 404, 405 or 410"):
        derive(above, "/" + file, inputs=[{"location": "query", "name": "redirect"}])


def test_a_routeless_page_script_reaches_its_request_through_a_read_and_a_derivation(tmp_path):
    """VER-056 with VER-047: the agent reads a candidate page, derives its form, and sends the finding's request."""
    sent = []

    def target(method, url, headers, **kwargs):
        sent.append((method, url, kwargs.get("params")))
        return Resp(200, PAGE)

    ctx = page_script(tmp_path, transport=target)
    actions = [
        {"tool": "http_request", "args": {"path": "/vulnerabilities/sqli/", "prerequisite": True}},
        {"tool": "derive_request", "args": {"evidence_step": 1, "method": "GET", "path": "/vulnerabilities/sqli/",
         "inputs": [{"location": "query", "name": "id"}], "reason": "The page's form carries the script's id input"}},
        {"tool": "http_request", "args": {"path": "/vulnerabilities/sqli/", "params": {"id": "1"}}},
        {"verdict": {"verdict": "inconclusive", "rationale": "reached the request"}},
    ]
    AgentProbe("injection", lambda: ScriptedPlanner(actions)).run(ctx)
    assert [(m, u.removeprefix(ctx.target_base), p) for m, u, p in sent] == [
        ("GET", "/vulnerabilities/sqli/", None), ("GET", "/vulnerabilities/sqli/", {"id": "1"})]


def test_a_refusal_names_the_unread_pages_and_then_the_missing_request(tmp_path):
    """VER-056, VER-008: for a page script without a request, a refusal names the candidate pages no answered request
    read yet; once all are read without one, it says to report the missing request; without a source checkout at
    once. A plan there stays refused; a GET is a read the finding does not name (VER-047)."""
    ctx = page_script(tmp_path)
    response(ctx, "<p>not found</p>", path="/vulnerabilities/sqli/source/low.php")
    ctx.agent_history[0]["result"] = {"status": 404}
    unread = "not read yet, /vulnerabilities/sqli/source/, /vulnerabilities/sqli/, with http_request as an identity"
    with pytest.raises(ToolError, match=unread):
        derive(ctx, "/vulnerabilities/sqli/source/low.php", inputs=[{"location": "query", "name": "id"}])
    with pytest.raises(ToolError, match=unread):
        Controller(ctx).before("plan_test", {"path": "/elsewhere"})
    for page in ("/vulnerabilities/sqli/source/", "/vulnerabilities/sqli/"):
        ctx.agent_history.append({"tool": "http_request", "args": {"path": page, "prerequisite": True},
                                  "result": {"status": 404}})
    with pytest.raises(ToolError, match="supply no request of this finding; report the missing request"):
        Controller(ctx).before("plan_test", {"path": "/elsewhere"})
    ctx.source = None
    with pytest.raises(ToolError, match="without a source checkout none can be derived"):
        Controller(ctx).before("plan_test", {"path": "/elsewhere"})
    named = page_script(tmp_path)
    named.plan = replace(named.plan, endpoints=(Endpoint("GET", "/vulnerabilities/sqli/", None),))
    with pytest.raises(ToolError) as refused:
        Controller(named).before("plan_test", {"path": "/elsewhere"})
    assert "report the missing request" not in str(refused.value) and "not read yet" not in str(refused.value)


def test_an_exposure_finding_without_a_request_is_not_sent_to_pages_it_may_not_read(tmp_path):
    """VER-056 with the exposure rule: an exposure finding's own requests reach only a declared test resource, so its
    refusals do not name the candidate pages, whose reads would be refused too; they say to report the missing test
    resource. A declared resource gives the finding its request, and no such hint is needed."""
    ctx = page_script(tmp_path, file="dvwa/includes/DBMS/MySQL.php", text="<?php copy($conf, $conf . '.bak');\n",
                      line=1)
    ctx.plan = replace(ctx.plan, cls="access-control", cwe="CWE-530")
    with pytest.raises(ToolError) as refused:
        Controller(ctx).before("http_request", {"path": "/config/config.inc.php.bak"})
    assert "report the missing test resource" in str(refused.value) and "not read yet" not in str(refused.value)
    with pytest.raises(ToolError, match="an exposure finding sends no request of its own"):
        AgentTools(ctx).http_request(path="/dvwa/includes/DBMS/MySQL.php", prerequisite=True)
    from appsec_verifier.agent.derivation import request_hint
    page = ctx.plan
    ctx.plan = replace(page, instance="routes/backup.ts:1")         # not a page script: its source may declare one
    assert request_hint(ctx, []) is None
    ctx.plan = page
    ctx.scope = {**ctx.scope, "test_resources": [{"finding_id": ctx.plan.id, "path": "/config/x.bak"}]}
    assert request_hint(ctx, []) is None


@pytest.mark.parametrize(("safe", "asking", "reason"), [
    (True, False, "no operator can allow it in this run"),
    (True, True, "no matching route"),
    (False, False, "no matching route"),
])
def test_a_write_the_run_cannot_send_is_refused_for_that_reason(tmp_path, safe, asking, reason):
    """VER-030, VER-052: where no operator can allow a write, that is the refusal's reason, ahead of its route; with
    an operator to ask, or in intrusive mode, the route check speaks as before. Refused in every case."""
    ctx = context(tmp_path, safe=safe)
    ctx.ask_writes = (lambda *a, **k: False) if asking else None
    with pytest.raises(ToolError, match=reason):
        Controller(ctx).before("http_request", {"method": "POST", "path": "/elsewhere", "json": {"a": "b"}})


def test_the_agent_and_the_test_plan_learn_the_candidate_pages(tmp_path):
    from appsec_verifier import cli
    from appsec_verifier.agent.prompts import _seed

    ctx = page_script(tmp_path)
    assert "/vulnerabilities/sqli/source/low.php, /vulnerabilities/sqli/source/, /vulnerabilities/sqli/" in _seed(ctx)
    assert "its file path may name one" in cli._test_cases(cli.Style(False), [ctx.plan], {})[-1]
    named = replace(ctx.plan, endpoints=(Endpoint("GET", "/vulnerabilities/sqli/", None),))
    ctx.plan = named
    assert "file path may name one" not in _seed(ctx)


def test_sibling_source_import_is_related_but_repository_escape_is_not(tmp_path):
    ctx = context(tmp_path)
    source(ctx, "import '../handlers/redirect'\nimport '../../outside'")
    for path in ("handlers/redirect.ts", "../outside.ts"):
        ctx.agent_history.append({"tool": "read_source", "args": {"path": path},
                                  "result": {"text": "router.get('/go/next', handler)", "start_line": 1}})
    assert derive(ctx, evidence_step=2)["accepted"]
    with pytest.raises(ToolError, match="local import"):
        derive(ctx, evidence_step=3)


def test_import_depth_cannot_grow_with_history_order(tmp_path):
    ctx = context(tmp_path)
    source(ctx, "import './one'")
    for name, child in (("one", "two"), ("two", "three"), ("three", "four"), ("four", "five")):
        ctx.agent_history.append({"tool": "read_source", "args": {"path": f"routes/{name}.ts"}, "result": {
            "text": f"import './{child}'\nrouter.get('/go/next', handler)", "start_line": 1}})
    assert derive(ctx, evidence_step=4)["accepted"]
    with pytest.raises(ToolError, match="local import"):
        derive(ctx, evidence_step=5)


def test_derivation_is_bounded_and_its_action_schema_is_strict(tmp_path):
    ctx = context(tmp_path)
    response(ctx, '<a href="/go/next">next</a>')
    for _ in range(MAX_DERIVED):
        derive(ctx)
    with pytest.raises(ToolError, match="allowance"):
        derive(ctx)
    out = parse_step({"action": "derive_request", "args_json": json.dumps({"evidence_step": 1, "method": "DELETE",
                     "path": "/go", "inputs": [], "reason": "delete everything"}), "note": "try"})
    assert out.get("refused") == "derive_request"


def _registration_repo(tmp_path, import_path="./routes/payment"):
    (tmp_path / "routes" / "payment.ts").write_text(
        "export function getPaymentMethodById () {\n"
        "  return async (req, res) => res.json(await CardModel.findOne({ where: { id: req.params.id } }))\n"
        "}\n")
    (tmp_path / "server.ts").write_text(
        f"import * as payment from '{import_path}'\n"
        "app.get('/api/Cards/:id', security.appendUserId(), utils.asyncHandler(payment.getPaymentMethodById()))\n")


def _registration_ctx(tmp_path, sent):
    def target(method, url, headers, **kwargs):
        sent.append((method, url))
        return Resp(200, '{"id": 2}')

    ctx = _ctx(tmp_path, target)
    ctx.plan = replace(ctx.plan, instance="routes/payment.ts:2", endpoints=())
    return ctx


def _registration_steps():
    return [
        {"tool": "read_source", "args": {"path": "routes/payment.ts", "around_line": 2}},
        {"tool": "search_source", "args": {"text": "getPaymentMethodById"}},
        {"tool": "read_source", "args": {"path": "server.ts", "around_line": 2}},
        {"tool": "derive_request", "args": {"evidence_step": 3, "method": "GET", "path": "/api/Cards/2",
                                            "inputs": [], "reason": "server.ts registers the finding's handler"}},
        {"tool": "http_request", "args": {"path": "/api/Cards/2", "role": "customer-a"}},
    ]


def test_a_route_another_file_registers_for_the_findings_handler_supplies_its_request(tmp_path):
    """VER-008: a finding without an assessed route (T-010) gets its request from the file that registers its
    handler, found by a content search; the request is sent and its provenance is recorded."""
    sent = []
    ctx = _registration_ctx(tmp_path, sent)
    _registration_repo(tmp_path)
    AgentProbe("access-control", lambda: ScriptedPlanner(_registration_steps())).run(ctx)
    assert sent == [("GET", "https://app.example.com/api/Cards/2")]
    derived = ctx.derived_requests[0]
    assert derived["source_file"] == "server.ts" and derived["source_line"] == 2


def test_a_registration_of_another_files_handler_supplies_no_request(tmp_path):
    """Refused case: the registering file imports another module, so its route is not the finding's."""
    sent = []
    ctx = _registration_ctx(tmp_path, sent)
    _registration_repo(tmp_path, import_path="./routes/other")
    result = AgentProbe("access-control", lambda: ScriptedPlanner(_registration_steps())).run(ctx)
    assert not ctx.derived_requests and not result.proof
    # The GET is sent as a read the finding does not name (VER-047), which no plan and no proof uses.
    assert sent == [("GET", "https://app.example.com/api/Cards/2")]
    assert ctx.agent_history[-1]["args"]["prerequisite"] is True


# ── routes resolved from the source before the agent starts (VER-008) ─────────

PAYMENT = ("export function getPaymentMethods () { return async (req, res) => res.json([]) }\n"
           "export function getPaymentMethodById () { return async (req, res) => res.json({}) }\n"
           "export function delPaymentMethodById () { return async (req, res) => res.json({}) }\n")
FILLER = "".join(f"// line {n}\n" for n in range(450))   # import and registration far apart, as in server.ts


def _far_repo(tmp_path, import_line="import * as payment from './routes/payment'\n", server="server.ts"):
    (tmp_path / "routes" / "payment.ts").write_text(PAYMENT)
    (tmp_path / server).write_text(
        import_line + FILLER
        + "app.post('/api/Cards', security.appendUserId())\n"
        "app.get('/api/Cards', security.appendUserId(), utils.asyncHandler(payment.getPaymentMethods()))\n"
        "app.put('/api/Cards/:id', security.denyAll())\n"
        "app.delete('/api/Cards/:id', security.appendUserId(), utils.asyncHandler(payment.delPaymentMethodById()))\n"
        "app.get('/api/Cards/:id', security.appendUserId(), utils.asyncHandler(payment.getPaymentMethodById()))\n")


def _resolved(ctx):
    from appsec_verifier.agent.derivation import source_registrations

    return [(r["method"], r["path"], r["source_file"], r["source_line"]) for r in source_registrations(ctx)]


def test_the_verifier_resolves_a_registration_far_below_its_import(tmp_path):
    """T-010: the import is at the top of server.ts and the registrations hundreds of lines below. A PUT whose own
    handler list names none of the finding's handlers is not credited with the next line's DELETE handler, and
    DELETE and a POST without the finding's handler are never resolved. The route of the handler that holds the
    evidenced line (getPaymentMethodById) comes first."""
    ctx = _registration_ctx(tmp_path, [])
    _far_repo(tmp_path)
    assert _resolved(ctx) == [("GET", "/api/Cards/:id", "server.ts", 456), ("GET", "/api/Cards", "server.ts", 453)]


def test_a_named_import_binds_the_handler_but_not_a_word_of_the_route(tmp_path):
    ctx = _ctx(tmp_path, lambda *a, **k: Resp())
    ctx.plan = replace(ctx.plan, instance="routes/search.ts:1", endpoints=())
    (tmp_path / "routes" / "search.ts").write_text("export function search () { return (req, res) => res.json([]) }\n")
    (tmp_path / "server.ts").write_text(
        "import { search as find } from './routes/search'\n" + FILLER
        + "app.get('/api/search', utils.asyncHandler(other()))\n"      # a word of the path, not the handler
        "app.get('/rest/products/search', utils.asyncHandler(find()))\n")
    assert _resolved(ctx) == [("GET", "/rest/products/search", "server.ts", 453)]


@pytest.mark.parametrize("change", ["other-module", "named-route", "secret-file", "no-source"])
def test_no_route_is_resolved_without_a_literal_tie_to_the_findings_file(tmp_path, change):
    """Refused cases: an import of another module with the same name, a finding whose assessment names a route,
    a registering file that holds credentials (never read), and a run without a source checkout."""
    ctx = _registration_ctx(tmp_path, [])
    if change == "other-module":
        (tmp_path / "other").mkdir()
        _far_repo(tmp_path, import_line="import * as payment from './other/payment'\n")
    elif change == "named-route":
        _far_repo(tmp_path)
        ctx.plan = replace(ctx.plan, endpoints=(Endpoint("GET", "/api/Users", None),))
    elif change == "secret-file":
        _far_repo(tmp_path, server=".env.ts")
    else:
        _far_repo(tmp_path)
        ctx.source = None
    assert _resolved(ctx) == []


ROUTER = (
    "import { SearchComponent } from './search/search.component'\n"
    "import { GuardService } from './guard.service'\n" + FILLER
    + "const loadAbout = async () => {\n"
    "  const module = await import('./about/about.component')\n"
    "  return module.AboutComponent\n"
    "}\n"
    "const routes: Routes = [\n"
    "  {\n"
    "    path: 'about',\n"
    "    loadComponent: async () => await loadAbout()\n"
    "  },\n"
    "  {\n"
    "    path: 'search',\n"
    "    component: SearchComponent,\n"
    "    canActivate: [GuardService]\n"
    "  },\n"
    "  {\n"
    "    path: 'shop',\n"
    "    component: ShopComponent,\n"
    "    children: [\n"
    "      { path: 'find', component: SearchComponent }\n"
    "    ]\n"
    "  },\n"
    "  { path: '**', component: SearchComponent }\n"
    "]\n")


def _page_ctx(tmp_path, instance, router, name="app/app.routing.ts", extra=None):
    ctx = _ctx(tmp_path, lambda *a, **k: Resp())
    ctx.plan = replace(ctx.plan, cls="xss", cwe="CWE-79", instance=instance, endpoints=())
    component = tmp_path / instance.rsplit(":", 1)[0]
    component.parent.mkdir(parents=True, exist_ok=True)
    component.write_text("export class SearchComponent { }\nexport class AboutComponent { }\n"
                         "export class GuardService { }\n")
    (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text(router)
    for path, text in (extra or {}).items():
        (tmp_path / path).write_text(text)
    return ctx


def test_a_page_a_client_router_registers_for_the_findings_component_supplies_its_request(tmp_path):
    """VER-008: a finding in a page component names no request; the router file that imports the component gives
    its page, below /# where that file turns the router to hash routes. A child route, whose path continues its
    parent's, and a wildcard give none."""
    hashed = ROUTER + "export const Routing = RouterModule.forRoot(routes, { useHash: true })\n"
    ctx = _page_ctx(tmp_path, "app/search/search.component.ts:1", hashed)
    assert _resolved(ctx) == [("GET", "/#/search", "app/app.routing.ts", 463)]
    from appsec_verifier.agent.derivation import source_registrations

    derived = source_registrations(ctx)[0]
    assert derived["inputs"] == [] and set(derived) == {"method", "path", "inputs", "source_file", "source_line",
                                                        "evidence_step", "reason"}
    assert "registers this page for a component of app/search/search.component.ts" in derived["reason"]


def test_a_route_that_only_names_a_guard_of_the_findings_file_gives_no_page(tmp_path):
    ctx = _page_ctx(tmp_path, "app/guard.service.ts:1", ROUTER + "// { useHash: true }\n")
    assert _resolved(ctx) == []


def test_a_page_loaded_on_demand_and_a_router_without_hash_routes(tmp_path):
    """A route that loads the finding's file with a literal dynamic import, here through a function of the router
    file, gives its page too. Without a hash marker in the checkout the page is at its path."""
    ctx = _page_ctx(tmp_path, "app/about/about.component.ts:2", ROUTER)
    assert _resolved(ctx) == [("GET", "/about", "app/app.routing.ts", 459)]


def test_hash_routes_another_file_of_the_checkout_turns_on(tmp_path):
    """Angular's standalone layout keeps withHashLocation() in app.config.ts, apart from the routes."""
    ctx = _page_ctx(tmp_path, "app/search/search.component.ts:1", ROUTER,
                    extra={"app/app.config.ts": "provideRouter(routes, withHashLocation())\n"})
    assert _resolved(ctx) == [("GET", "/#/search", "app/app.routing.ts", 463)]


@pytest.mark.parametrize("router, name, expected", [
    ("import Search from './views/Search.vue'\nconst router = createRouter({ history: createWebHashHistory(),\n"
     "  routes: [{ path: '/find/:term', component: Search }] })\n", "src/router.ts", ("/#/find/:term", [])),
    ("import Search from './views/Search.vue'\nconst router = createRouter({ history: createWebHistory(),\n"
     "  routes: [{ path: '/find/:term', component: () => import('./views/Search.vue') }] })\n", "src/router.ts",
     ("/find/:term", [{"location": "path", "name": "term"}])),
    ("import { Search } from './views/Search'\nexport const App = () => (<Routes>\n"
     "  <Route path=\"/find\" element={<Search />} />\n  <Route path=\"/other\" element={<Other />} />\n"
     "</Routes>)\n", "src/App.tsx", ("/find", [])),
])
def test_pages_of_vue_router_and_react_router(tmp_path, router, name, expected):
    """The cause reaches past Angular: Vue Router's route objects, also with a component loaded on demand, and
    React Router's JSX routes. A placeholder of a page at its own path is a path input; below /# it is not."""
    from appsec_verifier.agent.derivation import source_registrations

    suffix = ".vue" if "vue" in router else ".tsx"
    ctx = _page_ctx(tmp_path, f"src/views/Search{suffix}:1", router, name=name)
    (tmp_path / f"src/views/Search{suffix}").write_text("export const Search = () => null\n")
    assert [(r["method"], r["path"], r["inputs"]) for r in source_registrations(ctx)] == [("GET", *expected)]


def test_a_resolved_page_can_be_opened_in_the_proof_browser_and_no_other(tmp_path):
    """The controller lets a browser_check open the resolved page with a query the finding's test adds; another
    page is opened as one the finding does not name, read-only and no proof (VER-047)."""
    from appsec_verifier.agent.derivation import source_registrations

    ctx = _page_ctx(tmp_path, "app/search/search.component.ts:1", ROUTER + "// { useHash: true }\n")
    ctx.derived_requests = source_registrations(ctx)
    c = Controller(ctx)
    named = {"path": "/#/search?q=marker"}
    c.before("browser_check", named)
    assert "prerequisite" not in named
    for other in ({"path": "/#/administration"}, {"path": "/#/shop/find"}):
        c.before("browser_check", other)
        assert other["prerequisite"] is True


def test_a_resolved_route_is_testable_from_the_first_step_and_nothing_else_is(tmp_path):
    """The agent sends the resolved request without reading or deriving anything; another route is only a read the
    finding does not name, and the report names where the route came from."""
    from appsec_verifier.agent.prompts import _seed

    sent = []
    ctx = _registration_ctx(tmp_path, sent)
    _far_repo(tmp_path)
    steps = [{"tool": "http_request", "args": {"path": "/api/Users/2", "role": "customer-a"}},
             {"tool": "http_request", "args": {"path": "/api/Cards/2", "role": "customer-a"}}]
    result = AgentProbe("access-control", lambda: ScriptedPlanner(steps)).run(ctx)
    assert sent == [("GET", "https://app.example.com/api/Users/2"), ("GET", "https://app.example.com/api/Cards/2")]
    assert [h["args"].get("prerequisite") for h in ctx.agent_history] == [True, None]
    assert "GET /api/Cards/:id (server.ts:456)" in _seed(ctx)
    assert any("resolved from the source before the test" in o and "server.ts:456" in o
               for o in result.observations)


# ── mounts, Django URL configurations and readiness without a route (VER-008) ──

KEY_SERVER = ("import path from 'node:path'\n"
              "export function serveKeyFiles () {\n"
              "  return ({ params }, res, next) => {\n"
              "    const file = params.file\n"
              "    res.sendFile(path.resolve('encryptionkeys/', file))\n"
              "  }\n"
              "}\n"
              "export const isAuthorized = () => (req, res, next) => next()\n")


@pytest.mark.parametrize("line,expected", [
    (5, [("ALL", "/encryptionkeys/:file", "server.ts", 453)]),   # inside serveKeyFiles: its mount, for every method
    (8, [("ALL", "/encryptionkeys", "server.ts", 452)]),         # the middleware itself: where it is mounted
    (1, []),                                                     # in no function: a mount is no one's route
])
def test_a_mount_counts_only_for_the_function_that_holds_the_evidence(tmp_path, line, expected):
    """T-039 (run 133): `app.use` mounts the key server's handler. A mount answers every method below its path,
    middleware included, so it supplies the route only of the function the evidenced line is in."""
    ctx = _registration_ctx(tmp_path, [])
    ctx.plan = replace(ctx.plan, instance=f"routes/keyServer.ts:{line}")
    (tmp_path / "routes" / "keyServer.ts").write_text(KEY_SERVER)
    (tmp_path / "server.ts").write_text(
        "import { serveKeyFiles, isAuthorized } from './routes/keyServer'\n" + FILLER
        + "app.use('/encryptionkeys', isAuthorized())\n"
        "app.use('/encryptionkeys/:file', serveKeyFiles())\n")
    assert _resolved(ctx) == expected


def test_a_registered_routes_placeholder_is_its_declared_path_input(tmp_path):
    """T-039 (run 135): a comparison plan for the mounted key route fills its :file placeholder. The registration
    declares that placeholder as the route's path input, as a route the assessment names allows it; an input the
    route does not declare stays refused."""
    from appsec_verifier.agent.derivation import source_registrations

    ctx = _registration_ctx(tmp_path, [])
    ctx.plan = replace(ctx.plan, cls="access-control", cwe="CWE-200", instance="routes/keyServer.ts:5")
    (tmp_path / "routes" / "keyServer.ts").write_text(KEY_SERVER)
    (tmp_path / "server.ts").write_text(
        "import { serveKeyFiles } from './routes/keyServer'\n" + FILLER
        + "app.use('/encryptionkeys/:file', serveKeyFiles())\n")
    ctx.derived_requests = source_registrations(ctx)
    assert ctx.derived_requests[0]["inputs"] == [{"location": "path", "name": "file"}]
    controller = Controller(ctx)
    plan = {"kind": "access-control", "signed_in": "customer-a", "path": "/encryptionkeys/secret.key"}
    controller.before("plan_test", plan)
    with pytest.raises(ToolError, match="declared variant inputs"):
        controller.before("plan_test", {**plan, "path": "/encryptionkeys/secret.key?download=1"})


VIEWS = ("def home(request):\n"
         "    return render(request, 'home.html')\n"
         "\n"
         "\n"
         "def order_detail(request, order_id):\n"
         "    order = Order.objects.raw(f'SELECT * FROM orders WHERE id = {order_id}')\n"
         "    return render(request, 'order.html', {'order': order})\n")


@pytest.mark.parametrize("import_line,resolved", [
    ("from shop import views", True), ("from . import views", True), ("import shop.views as views", True),
    ("from other import views", False),                            # a module of the same name in another package
])
def test_a_django_url_configuration_supplies_the_view_that_holds_the_evidence_first(tmp_path, import_line,
                                                                                    resolved):
    (tmp_path / "shop").mkdir()
    (tmp_path / "shop" / "views.py").write_text(VIEWS)
    (tmp_path / "shop" / "urls.py").write_text(
        f"from django.urls import path\n\n{import_line}\n\nurlpatterns = [\n"
        "    path('', views.home, name='home'),\n"
        "    path('orders/<int:order_id>', views.order_detail, name='order_detail'),\n"
        "]\n")
    ctx = _registration_ctx(tmp_path, [])
    ctx.plan = replace(ctx.plan, instance="shop/views.py:6")
    expected = [("GET", "/orders/<order_id>", "shop/urls.py", 7), ("GET", "/", "shop/urls.py", 6)]
    assert _resolved(ctx) == (expected if resolved else [])


def test_safe_mode_does_not_start_a_finding_whose_registered_routes_all_write(tmp_path):
    """T-064 (run 133): the assessment names no route and the source registers only writes for the finding's
    handlers, so safe mode lists it as needing intrusive mode instead of starting its agent. Intrusive mode, a
    registered read or a run without a source checkout leave it to the other rules."""
    ctx = _registration_ctx(tmp_path, [])
    plan = replace(ctx.plan, cls="injection", cwe="CWE-89")
    (tmp_path / "routes" / "payment.ts").write_text(PAYMENT)
    writes = ("import * as payment from './routes/payment'\n"
              "app.post('/api/Cards', payment.getPaymentMethods())\n"
              "app.put('/api/Cards/:id', payment.getPaymentMethodById())\n")
    (tmp_path / "server.ts").write_text(writes)
    args = {"identities": [], "browser": None, "listener": None, "scope": {}}
    assert _blocker(plan, safe=True, source=ctx.source, **args) == (
        "intrusive", "safe mode; every request the source registers for its handlers writes")
    assert _blocker(plan, safe=False, source=ctx.source, **args) is None
    assert _blocker(plan, safe=True, source=True, **args) is None
    (tmp_path / "server.ts").write_text(writes + "app.get('/api/Cards', payment.getPaymentMethods())\n")
    assert _blocker(plan, safe=True, source=ctx.source, **args) is None


def stored(tmp_path, transport=lambda *a, **k: Resp(), *, safe=False, cls="xss", cwe="CWE-79"):
    """A finding in a file that renders or evaluates stored data, whose only request shows it."""
    ctx = context(tmp_path, transport, safe=safe)
    ctx.plan = replace(ctx.plan, cls=cls, cwe=cwe, instance="frontend/about.component.ts:12",
                       endpoints=(Endpoint("GET", "/about", None),))
    return ctx


def test_another_file_supplies_the_one_post_that_creates_the_tests_own_record(tmp_path):
    """VER-008: a stored payload must be stored before the page that renders it can show it, and the storing
    request is declared in a file the finding does not name. The agent reads that file and derives the POST; it is
    sent once with the marker, backs no plan and no rendered page, and the report names it."""
    ctx = stored(tmp_path)
    source(ctx, "app.post('/api/Feedbacks', verify, create)\napp.get('/api/Feedbacks/:id', read)", path="server.ts")
    derived = derive(ctx, "/api/Feedbacks", method="POST")
    assert derived["accepted"] and derived["request"]["own_record"] and derived["request"]["source_file"] == "server.ts"
    c = Controller(ctx)
    write = {"method": "POST", "path": "/api/Feedbacks", "json": {"comment": "harmless <b>x</b>"}}
    with pytest.raises(ToolError, match="must carry harmless"):          # VER-014 still decides the write
        c.before("http_request", {"method": "POST", "path": "/api/Feedbacks", "json": {"comment": "x"}})
    for name in ("plan_test", "browser_check"):
        with pytest.raises(ToolError, match="no test plan and no page to render"):
            c.before(name, {"method": "POST", "path": "/api/Feedbacks"})
    c.before("http_request", write)
    c.observe("http_request", write, {"status": 201})
    assert c.own_records == ["POST /api/Feedbacks, declared in server.ts"]
    with pytest.raises(ToolError, match="created once"):
        c.before("http_request", {**write, "json": {"comment": "harmless again"}})
    # One such request per finding, and it anchors nothing: the record route next to it stays underived.
    source(ctx, "app.post('/api/Users', register)", path="server.ts")
    with pytest.raises(ToolError, match="only the one POST"):
        derive(ctx, "/api/Users", method="POST")
    with pytest.raises(ToolError):
        derive(ctx, "/api/Feedbacks/7", method="GET")


def _feedback_controller(tmp_path):
    ctx = stored(tmp_path)
    source(ctx, "app.post('/api/Feedbacks', verify, create)", path="server.ts")
    assert derive(ctx, "/api/Feedbacks", method="POST")["accepted"]
    return ctx, Controller(ctx), {"method": "POST", "path": "/api/Feedbacks", "json": {"comment": "harmless <b>x</b>"}}


def test_a_filtered_own_record_create_may_be_sent_once_more(tmp_path):
    """VER-008: when the create's answer echoes the stored field without the marker ('harmless'), the target
    removed or changed the payload, so the create is sent once more with an alternative representation; at most two,
    and the result reports the filtering."""
    ctx, c, write = _feedback_controller(tmp_path)
    c.before("http_request", write)
    filtered = {"status": 201, "body_excerpt": '{"id":9,"comment":"","rating":5}'}
    c.observe("http_request", write, filtered)
    assert ctx.own_record_retry is True and "alternative representation" in filtered["stored_filtered"]
    # the agent resends the create with a harmless alternative representation; it is allowed
    again = {"method": "POST", "path": "/api/Feedbacks", "json": {"comment": "harmless <<b>>nested"}}
    c.before("http_request", again)
    c.observe("http_request", again, {"status": 201, "body_excerpt": '{"id":10,"comment":"harmless <<b>>nested"}'})
    assert ctx.own_record_retry is False and len(c.own_records) == 2
    # no third: the second was stored verbatim, and the allowance is two in all
    with pytest.raises(ToolError, match="created once"):
        c.before("http_request", {**write, "json": {"comment": "harmless third"}})


@pytest.mark.parametrize("status", [400, 500])
def test_a_create_answered_with_an_error_may_be_sent_once_more_corrected(tmp_path, status):
    """VER-008: T-003 and T-051 of the run of 2026-12-29: the create lacked the CAPTCHA and was answered 500. It may
    be sent once more, not unchanged, and never a third time, whatever the second answer is."""
    ctx, c, write = _feedback_controller(tmp_path)
    c.before("http_request", write)
    failed = {"status": status, "body_excerpt": '{"error":"captcha missing"}'}
    c.observe("http_request", write, failed)
    assert "once more, corrected" in failed["create_failed"] and "stored_filtered" not in failed
    with pytest.raises(ToolError, match="changed"):
        c.before("http_request", dict(write))
    with pytest.raises(ToolError, match="must carry harmless"):         # VER-014 decides the further one too
        c.before("http_request", {**write, "json": {"comment": "x", "captcha": "7"}})
    corrected = {**write, "json": {**write["json"], "captcha": "7"}}
    c.before("http_request", corrected)
    again = {"status": status, "body_excerpt": '{"comment":""}'}
    c.observe("http_request", corrected, again)
    assert "create_failed" not in again
    with pytest.raises(ToolError, match="created once"):
        c.before("http_request", {**write, "json": {**write["json"], "captcha": "8"}})


@pytest.mark.parametrize("answer", [
    {"status": 201, "body_excerpt": '{"id":9,"comment":"harmless <b>x</b>"}'},  # stored verbatim: not filtered
    {"status": 201, "body_excerpt": '{"id":9}'},                                # the field is not echoed
    {"status": 201, "body_withheld": True},                                     # a withheld body cannot show it
])
def test_a_create_that_does_not_show_filtering_grants_no_second(tmp_path, answer):
    """VER-008: the second create is granted only when a read-back of the record shows the field without the marker;
    a verbatim store, a response that omits the field or a withheld body grant nothing."""
    ctx, c, write = _feedback_controller(tmp_path)
    c.before("http_request", write)
    c.observe("http_request", write, answer)
    assert not getattr(ctx, "own_record_retry", False) and "stored_filtered" not in answer
    with pytest.raises(ToolError, match="created once"):
        c.before("http_request", {**write, "json": {"comment": "harmless again"}})


@pytest.mark.parametrize(("text", "method", "path"), [
    ("app.get('/api/Feedbacks', list)", "GET", "/api/Feedbacks"),                     # a read is VER-047's
    ("app.put('/api/Feedbacks', replace)", "PUT", "/api/Feedbacks"),                  # may change what exists
    ("app.patch('/api/Feedbacks', change)", "PATCH", "/api/Feedbacks"),
    ("app.post('/api/Products/3/reviews', add)", "POST", "/api/Products/3/reviews"),  # names an existing record
    ("app.post('/api/:model', add)", "POST", "/api/Feedbacks"),                       # a placeholder route
    ("app.all('/api/Feedbacks', any)", "POST", "/api/Feedbacks"),                     # a mount, no declared POST
])
def test_a_request_of_another_file_that_is_no_creating_post_stays_refused(tmp_path, text, method, path):
    ctx = stored(tmp_path)
    source(ctx, text, path="server.ts")
    with pytest.raises(ToolError):
        derive(ctx, path, method=method)
    assert not getattr(ctx, "derived_requests", [])


def test_the_own_record_post_needs_write_permission_and_a_class_that_shows_stored_data(tmp_path):
    """VER-008 with VER-030: safe mode derives no write, and a class whose weakness does not show where stored
    data is rendered or evaluated gets no request from another file; an exposure finding none at all."""
    declared = "app.post('/api/Feedbacks', verify, create)"
    safe = stored(tmp_path, safe=True)
    source(safe, declared, path="server.ts")
    with pytest.raises(ToolError, match="intrusive mode"):
        derive(safe, "/api/Feedbacks", method="POST")
    for cls, cwe in (("open-redirect", "CWE-601"), ("path-traversal", "CWE-22"), ("xss", "CWE-538"),
                     ("access-control", "CWE-538")):
        ctx = stored(tmp_path, cls=cls, cwe=cwe)
        source(ctx, declared, path="server.ts")
        with pytest.raises(ToolError, match="not the finding's evidence"):
            derive(ctx, "/api/Feedbacks", method="POST")


def test_a_stored_value_another_framework_evaluates_gets_its_creating_post_too(tmp_path):
    """The rule holds beyond one target: a Python route decorator in another file, for a finding of the injection
    class whose stored value a template evaluates."""
    ctx = stored(tmp_path, cls="injection", cwe="CWE-1336")
    ctx.plan = replace(ctx.plan, instance="app/templates/profile.html:4")
    source(ctx, "@app.post('/comments')\ndef add_comment():\n    return save(request.form['body'])\n",
           path="app/views.py")
    request = derive(ctx, "/comments", method="POST", inputs=[{"location": "form", "name": "body"}])["request"]
    assert request["own_record"] and request["source_line"] == 1
    c = Controller(ctx)
    with pytest.raises(ToolError, match="must carry"):                   # the derived input is the one to send
        c.before("http_request", {"method": "POST", "path": "/comments", "form": {"other": "harmless"}})
    c.before("http_request", {"method": "POST", "path": "/comments", "form": {"body": "harmless {{7*7}}"}})


def test_the_own_record_post_may_name_body_fields_its_declaration_does_not_show(tmp_path):
    """VER-008, as in T-068 of run 50670982639: the route declaration shows the POST that creates the product, its
    fields stand in the model. Body fields the declaration does not show are accepted for that request; the request
    must then carry them, and nothing else is widened: a query input still needs evidence, and so does the second
    POST of the finding."""
    fields = [{"location": "json", "name": n} for n in ("name", "description", "price")]
    ctx = stored(tmp_path)
    source(ctx, "app.post('/api/Products', security.isAuthorized())", path="server.ts")
    request = derive(ctx, "/api/Products", method="POST", inputs=fields)["request"]
    assert request["own_record"] and request["inputs"] == fields
    c = Controller(ctx)
    with pytest.raises(ToolError, match="must carry"):
        c.before("http_request", {"method": "POST", "path": "/api/Products", "json": {"name": "harmless <b>x</b>"}})
    c.before("http_request", {"method": "POST", "path": "/api/Products",
                              "json": {"name": "harmless", "description": "harmless <b>x</b>", "price": 1}})
    for item in ({"location": "query", "name": "redirect"}, {"location": "path", "name": "id"}):
        ctx = stored(tmp_path)
        source(ctx, "app.post('/api/Products', security.isAuthorized())", path="server.ts")
        with pytest.raises(ToolError, match=f"shows no input named '{item['name']}'"):
            derive(ctx, "/api/Products", method="POST", inputs=[*fields, item])
        assert not getattr(ctx, "derived_requests", [])


def test_a_request_that_creates_no_own_record_still_needs_evidence_for_its_body_fields(tmp_path):
    """The allowance is the own-record POST's alone: a write the finding's own route family declares, or a POST of
    a class that shows no stored data, is refused for a body field its declaration does not show."""
    ctx = context(tmp_path, safe=False)
    source(ctx, "app.post('/go/next', handler)")
    with pytest.raises(ToolError, match="shows no input named 'description'"):
        derive(ctx, method="POST", inputs=[{"location": "json", "name": "description"}])
    assert derive(ctx, method="POST")["accepted"]
    ctx = stored(tmp_path, cls="open-redirect", cwe="CWE-601")
    source(ctx, "app.post('/api/Products', security.isAuthorized())", path="server.ts")
    with pytest.raises(ToolError, match="not the finding's evidence"):
        derive(ctx, "/api/Products", method="POST", inputs=[{"location": "json", "name": "description"}])


def test_a_refusal_for_a_handler_file_names_where_another_file_registers_the_request(tmp_path):
    """As for T-050 in a Django project: the finding's file holds the view, the URL configuration registers it. A
    derivation that cites the view is refused with the registering line, which then supplies the request; without
    a registration, or for another method, the refusal names none."""
    (tmp_path / "shop").mkdir()
    view = "def search(request):\n    return run(\"SELECT * FROM p WHERE n = '%s'\" % request.GET['q'])\n"
    (tmp_path / "shop" / "views.py").write_text(view)
    (tmp_path / "shop" / "urls.py").write_text("from . import views\n\nurlpatterns = [\n"
                                                "    path('search/', views.search),\n]\n")
    ctx = context(tmp_path)
    ctx.plan = replace(ctx.plan, cls="injection", cwe="CWE-89", instance="shop/views.py:2",
                       endpoints=(Endpoint("GET", "/search/", None),))
    ctx.source = SourceReader(tmp_path)
    source(ctx, view, path="shop/views.py")
    with pytest.raises(ToolError, match=r"shows no GET request to this path; shop/urls\.py:4 registers this GET "
                                        r"request for a handler of shop/views\.py"):
        derive(ctx, "/search/")
    with pytest.raises(ToolError) as refused:
        derive(ctx, "/search/", method="POST")
    assert "registers" not in str(refused.value)
    ctx.agent_history.append({"tool": "read_source", "args": {"path": "shop/urls.py"},
                              "result": {"text": (tmp_path / "shop" / "urls.py").read_text(), "start_line": 1}})
    assert derive(ctx, "/search/", evidence_step=2)["accepted"]
    (tmp_path / "shop" / "urls.py").write_text("urlpatterns = []\n")
    ctx.derived_requests = []
    with pytest.raises(ToolError) as refused:
        derive(ctx, "/search/")
    assert "registers" not in str(refused.value)


def test_the_report_names_the_request_that_created_the_tests_own_record(tmp_path):
    """VER-008: the plan could not show this write before the run, so the result does; the record's id, which its
    answer returned, may then be read back without the agent declaring the read (VER-047)."""
    sent = []

    def target(method, url, headers, **kwargs):
        sent.append((method, url.removeprefix("https://app.example.com")))
        return Resp(201, '{"data": {"id": 9, "comment": ""}}') if method == "POST" else Resp(200, '{"id": 9}')

    ctx = stored(tmp_path, target)
    (tmp_path / "server.ts").write_text("app.post('/api/Feedbacks', verify, create)\n")
    ctx.source = SourceReader(tmp_path)
    actions = [
        {"tool": "read_source", "args": {"path": "server.ts"}},
        {"tool": "derive_request", "args": {"evidence_step": 1, "method": "POST", "path": "/api/Feedbacks",
                                            "inputs": [], "reason": "server.ts declares the feedback POST"}},
        {"tool": "http_request", "args": {"method": "POST", "path": "/api/Feedbacks",
                                          "json": {"comment": "harmless <i>x</i>"}}},
        {"tool": "http_request", "args": {"path": "/api/Feedbacks/9"}},
        {"tool": "http_request", "args": {"path": "/api/Feedbacks/8"}},          # not this test's record: a read
        {"verdict": {"verdict": "inconclusive", "rationale": "the stored comment is empty"}},
    ]
    result = AgentProbe("xss", lambda: ScriptedPlanner(actions)).run(ctx)
    assert sent == [("POST", "/api/Feedbacks"), ("GET", "/api/Feedbacks/9"), ("GET", "/api/Feedbacks/8")]
    assert any(o.startswith("Own test record: created with POST /api/Feedbacks, declared in server.ts")
               for o in result.observations)
    assert any(o.startswith("Prerequisite read: GET /api/Feedbacks/9") for o in result.observations)


@pytest.mark.parametrize("path, confirmed", [("/go", True), ("/elsewhere", False)])
def test_a_redirect_on_a_read_the_finding_does_not_name_confirms_nothing(tmp_path, path, confirmed):
    """VER-008, VER-047: the agent may read any route in scope, but a confirmation rests only on the finding's
    request. The same redirect to the marker host confirms on /go, which the finding names, and on another route
    it is neither reported as proof nor accepted when cited."""
    from appsec_verifier.agent.proof import redirect_host

    def target(method, url, headers, **kwargs):
        moved = Resp(302, "")
        moved.headers = {"Location": kwargs["params"]["next"]}
        return moved

    ctx = context(tmp_path, target)
    actions = [
        {"tool": "http_request", "args": {"path": path, "params": {"next": f"https://{redirect_host(ctx.marker)}/"}}},
        {"verdict": {"verdict": "confirmed", "rationale": "redirects to the marker host", "proof_steps": [1]}},
    ]
    result = AgentProbe("open-redirect", lambda: ScriptedPlanner(actions)).run(ctx)
    step = ctx.agent_history[0]
    assert (result.verdict == "confirmed") is confirmed, result.rationale
    assert bool(step["args"].get("prerequisite")) is not confirmed
    assert ("proof_ready" in step["result"]) is confirmed


NOTE = {"method": "POST", "path": "/api/notes", "json": {"text": "harmless <b>x</b>"}}


def _checkout(ctx, tmp_path, files):
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    ctx.source = SourceReader(tmp_path)
    return ctx


@pytest.mark.parametrize("files, declared", [
    ({"server.ts": "import x from 'x'\napp.post('/api/notes', verify, create)\n"}, "server.ts:2"),
    ({"app.js": "const notes = require('./routes/notes')\napp.use('/api/notes', auth, notes)\n",        # Express
      "routes/notes.js": "router.get('/', list)\nrouter.post('/', create)\n"}, "routes/notes.js:2"),
    ({"app.js": "app.use('/api', require('./api'))\n",                                          # mounted twice
      "api/index.js": "import { notes } from './notes'\nrouter.use('/notes', notes)\n",
      "api/notes.js": "router.post('/', create)\n"}, "api/notes.js:1"),
    ({"app.js": "const api = express.Router()\napi.post('/notes', create)\napp.use('/api', api)\n"}, "app.js:2"),
    ({"shop/main.py": "from shop.views import bp\napp.register_blueprint(bp, url_prefix='/api')\n",     # Flask
      "shop/views.py": "@bp.route('/notes', methods=['POST'])\ndef add(): ...\n"}, "shop/views.py:1"),
    ({"views.py": "bp = Blueprint('n', __name__, url_prefix='/api')\n\n@bp.post('/notes')\ndef add(): ...\n"},
     "views.py:3"),
    ({"main.py": "from .routers import notes\napp.include_router(notes.router, prefix='/api')\n",       # FastAPI
      "routers/notes.py": "@router.post('/notes')\ndef add(): ...\n"}, "routers/notes.py:1"),
    ({"site/urls.py": "urlpatterns = [path('api/', include('notes.urls'))]\n",                          # Django
      "notes/urls.py": "urlpatterns = [\n    path('notes', views.notes),\n]\n"}, "notes/urls.py:2"),
    ({"Notes.java": '@RequestMapping("/api/notes")\npublic class Notes {\n    @GetMapping\n    List all() {}\n'
                    "    @PostMapping\n    Note add() {}\n}\n"}, "Notes.java:5"),                       # Spring
    ({"Notes.cs": '[Route("api/notes")]\npublic class Notes {\n    [HttpPost]\n    public IActionResult Add() {}\n}\n'},
     "Notes.cs:3"),                                                                                     # ASP.NET
    ({"main.go": 'api := r.Group("/api")\napi.POST("/notes", add)\n'}, "main.go:2"),                    # Gin
])
def test_the_write_the_agent_sends_is_derived_from_its_declaration_in_any_framework(tmp_path, files, declared):
    """VER-008, as T-027 and T-028 needed: the agent sends the POST that stores its payload without reading and
    citing the file that declares it. The Verifier takes it from the declaration, also below a prefix or a mount in
    another file; it is sent once, and its result shows where it came from."""
    ctx = _checkout(stored(tmp_path), tmp_path, files)
    c = Controller(ctx)
    c.before("http_request", NOTE)
    (request,) = ctx.derived_requests
    assert request["own_record"] and f"{request['source_file']}:{request['source_line']}" == declared
    result = {"status": 201}
    c.observe("http_request", NOTE, result)
    assert result["derived"].startswith(f"{declared} declares it") and len(c.own_records) == 1
    with pytest.raises(ToolError, match="created once"):
        c.before("http_request", {**NOTE, "json": {"text": "harmless again"}})


@pytest.mark.parametrize("files", [
    {"server.ts": "app.get('/api/notes', list)\napp.put('/api/notes', replace)\n"},                  # no POST
    {"server.ts": "app.post('/api/:kind', create)\n"},                                               # a placeholder
    {"app.js": "const notes = require('./notes')\napp.use('/v2', notes)\n",                          # another mount
     "notes.js": "router.post('/notes', create)\n"},
    {"app.js": "const notes = require('../../notes')\napp.use('/api', notes)\n"},   # leaves the checkout
    {"Notes.java": '@RequestMapping("/api/notes")\npublic class Notes {\n    @GetMapping\n    List all() {}\n}\n'},
    {"app.js": "app.use('/api', a)\n", "a.js": "router.post('/notes', create)\n"},                   # nothing imports a
])
def test_a_write_the_source_does_not_declare_stays_refused(tmp_path, files):
    ctx = _checkout(stored(tmp_path), tmp_path, files)
    with pytest.raises(ToolError, match="no matching route"):
        Controller(ctx).before("http_request", NOTE)
    assert not getattr(ctx, "derived_requests", [])


@pytest.mark.parametrize("change, message", [
    ({"json": {"text": "no marker"}}, "must carry harmless"),                                        # VER-014
    ({"path": "/api/notes/7"}, "no matching route"),                                                 # a record
    ({"method": "PUT"}, "no matching route"),
    ({"role": "customer-a", "json": {"text": "harmless", "password": "x"}}, "field the sign-in uses"),
    ({"role": "customer-a", "json": {"text": "harmless", "user": {"Email": "x"}}}, "field the sign-in uses"),
])
def test_a_write_that_may_not_be_sent_is_not_derived_and_leaves_the_own_record_open(tmp_path, change, message):
    """Refused cases: they use up nothing, so the corrected write is still sent."""
    ctx = _checkout(stored(tmp_path), tmp_path, {"s.ts": "app.post('/api/notes', add)\napp.put('/api/notes', put)\n"})
    c = Controller(ctx)
    with pytest.raises(ToolError, match=message):
        c.before("http_request", {**NOTE, **change})
    assert not getattr(ctx, "derived_requests", [])
    c.before("http_request", NOTE)


OWNER_PLAN = {"kind": "access-control", "owner": "customer-a", "path": "/api/notes/:id"}


@pytest.mark.parametrize("files, declared", [
    ({"server.ts": "app.get('/api/notes/:id', read)\napp.post('/api/notes', auth, create)\n"}, "server.ts:2"),
    ({"shop/main.py": "from shop.views import bp\napp.register_blueprint(bp, url_prefix='/api')\n",
      "shop/views.py": "@bp.route('/notes', methods=['POST'])\ndef add(): ...\n"}, "shop/views.py:1"),
    ({"Notes.java": '@RequestMapping("/api/notes")\npublic class Notes {\n    @PostMapping\n    Note add() {}\n}\n'},
     "Notes.java:3"),
])
def test_the_owner_of_an_access_plan_creates_its_record_from_the_source_declaration(tmp_path, files, declared):
    """VER-010 with VER-008: the accepted plan's owner, and no one else, sends the creating request once, also when
    neither the finding nor its evidence names it. A refused attempt leaves the one create open."""
    ctx = _checkout(stored(tmp_path, cls="access-control", cwe="CWE-639"), tmp_path, files)
    c = Controller(ctx)
    for plan, role in ((None, "customer-a"), (OWNER_PLAN, None), (OWNER_PLAN, "customer-b"),
                       ({**OWNER_PLAN, "owner": None}, "customer-a")):
        c.plan = plan
        with pytest.raises(ToolError, match="as the owner of an accepted access-control plan"):
            c.before("http_request", {**NOTE, "role": role} if role else dict(NOTE))
        assert not getattr(ctx, "derived_requests", [])
    c.plan = OWNER_PLAN
    with pytest.raises(ToolError, match="must carry harmless"):
        c.before("http_request", {**NOTE, "role": "customer-a", "json": {"text": "x"}})
    with pytest.raises(ToolError, match="field the sign-in uses"):
        c.before("http_request", {**NOTE, "role": "customer-a", "json": {"text": "harmless", "password": "x"}})
    c.before("http_request", {**NOTE, "role": "customer-a"})
    (request,) = ctx.derived_requests
    assert f"{request['source_file']}:{request['source_line']}" == declared
    c.observe("http_request", NOTE, {"status": 201})
    with pytest.raises(ToolError, match="created once"):
        c.before("http_request", {**NOTE, "role": "customer-a", "json": {"text": "harmless again"}})


def test_a_derived_access_create_is_still_sent_only_by_the_plans_owner(tmp_path):
    """The agent may derive the request before its plan; sending it follows the same rule."""
    ctx = _checkout(stored(tmp_path, cls="access-control", cwe="CWE-639"), tmp_path,
                    {"server.ts": "app.post('/api/notes', create)\n"})
    ctx.plan = replace(ctx.plan, endpoints=(Endpoint("GET", "/api/notes/:id", None),))
    source(ctx, "export function other() {}", path="other.ts")
    assert derive(ctx, "/api/notes", method="POST")["request"]["own_record"]
    c = Controller(ctx)
    with pytest.raises(ToolError, match="as the owner of an accepted access-control plan"):
        c.before("http_request", {**NOTE, "role": "customer-b"})
    c.plan = OWNER_PLAN
    c.before("http_request", {**NOTE, "role": "customer-a"})


@pytest.mark.parametrize("cls, cwe, plan", [("access-control", "CWE-639", OWNER_PLAN), ("xss", "CWE-79", None)])
def test_a_derivation_that_is_not_sent_leaves_the_own_record_open(tmp_path, cls, cwe, plan):
    """VER-008: the declaring file shows `/notes`, a mount in another file makes it `/api/notes`. A derivation of the
    first sends nothing, so the right path is still derived and sent; after one send no other follows, also
    where that send got no answer (VER-014)."""
    files = {"main.py": "from views import bp\napp.register_blueprint(bp, url_prefix='/api')\n",
             "views.py": "@bp.route('/notes', methods=['POST'])\ndef add(): ...\n"}
    ctx = _checkout(stored(tmp_path, cls=cls, cwe=cwe), tmp_path, files)
    source(ctx, files["views.py"], path="views.py")
    assert derive(ctx, "/notes", method="POST")["request"]["own_record"]
    c = Controller(ctx)
    c.plan = plan
    c.before("http_request", {**NOTE, "role": "customer-a"})
    with pytest.raises(ToolError, match="created once"):
        c.before("http_request", {**NOTE, "role": "customer-a", "path": "/notes"})
    with pytest.raises(ToolError, match="not the finding's evidence"):
        derive(ctx, "/other", method="POST")


def _act(c, tools, args):
    """One request as the loop runs it: the controller, the tool, and what the controller sees of the result."""
    try:
        c.before("http_request", args)
        result = tools.call("http_request", args)
    except ToolError as exc:
        result = {"error": str(exc), "error_kind": exc.kind}
    c.observe("http_request", args, result)
    return result


@pytest.mark.parametrize("refused, message", [
    ({"role": "admin-1"}, "only reads"),                                # T-077, run 51060017535 (VER-041)
    ({"form": {"text": "harmless"}}, "choose one body format"),
])
def test_a_create_the_tool_refuses_leaves_the_own_record_open(tmp_path, refused, message):
    """VER-008: the controller admits the create and the tool then refuses it, so nothing reached the target. The
    corrected create is still derived and sent, and it is the only one."""
    sent = []
    ctx = _checkout(stored(tmp_path, lambda method, url, *a, **k: sent.append((method, url)) or Resp(201)), tmp_path,
                    {"server.ts": "app.post('/api/notes', create)\n"})
    ctx.identities = [{"role": "admin-1", "privileged": True}]
    c, tools = Controller(ctx), AgentTools(ctx)
    assert message in _act(c, tools, {**NOTE, **refused})["error"]
    assert not sent and not c.own_records and not ctx.own_record_used
    assert _act(c, tools, dict(NOTE))["status"] == 201
    assert len(sent) == 1 and len(c.own_records) == 1
    assert "created once" in _act(c, tools, {**NOTE, "json": {"text": "harmless again"}})["error"]
    assert len(sent) == 1


def test_a_create_without_an_answer_uses_up_the_own_record(tmp_path):
    """VER-014: a request that failed on the way may have reached the target, so no second create follows."""
    sent = []

    def lost(method, url, *a, **k):
        sent.append(url)
        raise httpx.ReadTimeout("no answer")

    ctx = _checkout(stored(tmp_path, lost), tmp_path, {"server.ts": "app.post('/api/notes', create)\n"})
    c, tools = Controller(ctx), AgentTools(ctx)
    assert "request failed" in _act(c, tools, dict(NOTE))["error"]
    assert "created once" in _act(c, tools, {**NOTE, "json": {"text": "harmless again"}})["error"]
    assert len(sent) == 1


def test_a_write_is_not_derived_in_safe_mode_for_another_class_or_without_a_checkout(tmp_path):
    files = {"s.ts": "app.post('/api/notes', add)\n"}
    with pytest.raises(ToolError, match="safe/read-only mode"):
        Controller(_checkout(stored(tmp_path, safe=True), tmp_path, files)).before("http_request", NOTE)
    for cls, cwe in (("open-redirect", "CWE-601"), ("access-control", "CWE-538"), ("xss", "CWE-538")):
        with pytest.raises(ToolError, match="no matching route"):
            Controller(_checkout(stored(tmp_path, cls=cls, cwe=cwe), tmp_path, files)).before("http_request", NOTE)
    ctx = _checkout(stored(tmp_path), tmp_path, files)
    ctx.source = None
    with pytest.raises(ToolError, match="no matching route"):
        Controller(ctx).before("http_request", NOTE)


def test_the_own_write_changes_no_sign_in_field_however_it_was_derived(tmp_path):
    """VER-008: a write sent as a signed-in identity may change that account, so a field its login uses is refused,
    also where the agent evidenced the request itself. A CSRF token guards the request and is no such field, and
    creating a user, which needs a password, is sent without a role."""
    def ready():
        ctx = stored(tmp_path)
        ctx.identities = [{"role": "customer-a", "auth": {"username_field": "nick", "password_field": "pin"}}]
        source(ctx, "app.post('/account', save)", path="server.ts")
        derive(ctx, "/account", method="POST")
        return Controller(ctx)

    write = {"method": "POST", "path": "/account", "role": "customer-a"}
    for field in ("nick", "PIN", "new_password", "email"):
        with pytest.raises(ToolError, match="field the sign-in uses"):
            ready().before("http_request", {**write, "form": {"bio": "harmless", field: "x"}})
    ready().before("http_request", {**write, "form": {"bio": "harmless", "csrf_token": "t"}})
    ready().before("http_request", {"method": "POST", "path": "/account",
                                    "json": {"email": "harmless@example.com", "password": "x"}})


def test_a_derivation_whose_step_does_not_show_the_own_write_takes_it_from_the_source(tmp_path):
    """T-027, T-028: the agent cites the client file or a search. The own-record POST is taken from its declaration;
    a request on the finding's own resource and an undeclared query input keep the refusal, which names the step to
    cite."""
    files = {"server.ts": "app.post('/api/notes', add)\napp.post('/about', save)\n"}
    fields = [{"location": "json", "name": "text"}]
    ctx = _checkout(stored(tmp_path), tmp_path, files)
    source(ctx, "ngOnInit () {}", path="frontend/about.component.ts")
    request = derive(ctx, "/api/notes", method="POST", inputs=fields)["request"]
    assert request["own_record"] and request["source_file"] == "server.ts" and request["inputs"] == fields
    for path, inputs in (("/about", []), ("/api/notes", [{"location": "query", "name": "next"}])):
        ctx = _checkout(stored(tmp_path), tmp_path, files)
        source(ctx, "ngOnInit () {}", path="frontend/about.component.ts")
        with pytest.raises(ToolError, match="lack recorded evidence"):
            derive(ctx, path, method="POST", inputs=inputs)
        assert not getattr(ctx, "derived_requests", [])


def test_a_target_below_a_base_path_finds_the_declaration_without_it(tmp_path):
    ctx = _checkout(stored(tmp_path), tmp_path, {"server.ts": "app.post('/api/notes', add)\n"})
    ctx.target_base += "/shop"
    Controller(ctx).before("http_request", NOTE)
    assert ctx.derived_requests[0]["source_file"] == "server.ts"


def test_the_file_that_registers_most_routes_is_named_not_a_copy_of_one(tmp_path):
    """T-029 (run 51017757576): an example file that repeats one registration came first by name and was reported as
    the origin of the write, instead of the server file that registers the application's routes."""
    ctx = _checkout(stored(tmp_path), tmp_path, {
        "data/examples/fix_1.ts": "app.post('/api/notes', add)\n",
        "client/notes.ts": "return http.post('/api/notes', note)\n",
        "server.ts": "app.get('/api/notes', list)\napp.get('/api/users', users)\napp.post('/api/notes', add)\n"})
    Controller(ctx).before("http_request", NOTE)
    assert (ctx.derived_requests[0]["source_file"], ctx.derived_requests[0]["source_line"]) == ("server.ts", 3)
