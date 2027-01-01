"""Loop-level scenarios of the second cost round: write controls on request (VER-011), template candidates
(VER-011), the auth-artifact form (VER-049), proof steps chosen by code and proof feedback (VER-043), each with
the refused case. Offline: SQLite stands in for the target's query, a fake planner for the model."""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import replace

import pytest
from test_agent_tools import Resp, _ctx

from appsec_verifier.agent.loop import AgentProbe
from appsec_verifier.endpoints import Endpoint

MARK = "vrfaa"   # the finding's marker part; a write must carry it (VER-014)
EMAIL = f"{MARK}@nobody.test"


class Script:
    """A planner that replays steps; a callable step is given the history so far."""

    def __init__(self, steps):
        self.steps, self.calls, self.history = list(steps), 0, []

    def next_step(self, ctx, history):
        self.calls += 1
        self.history = history
        step = self.steps.pop(0) if self.steps else {"verdict": {"verdict": "inconclusive",
                                                                  "rationale": "script ended"}}
        return step(history) if callable(step) else step


def scripted_steps(script):
    """The decisions the scripted agent made, the closing verdict the script supplies at its end left out."""
    return script.calls - 1


def _holding_steps(history):
    feedback = [h["result"] for h in history if h.get("tool") == "experiment" and h["result"].get("proof") == "holds"]
    return feedback[-1]["steps"] if feedback else []


def _confirm(history):
    return {"verdict": {"verdict": "confirmed", "rationale": "the controls decide the result",
                        "proof_steps": _holding_steps(history)}}


def _login_target(sent):
    """A login whose email is concatenated into SQL: a true predicate signs in, anything else is 401."""
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE users(email TEXT, password TEXT)")
    db.execute("INSERT INTO users VALUES ('admin@shop.test', 'secret')")

    def target(m, u, h, **kw):
        if u.endswith("/protected"):
            sent.append((m, None))
            allowed = h.get("Authorization") == "Bearer eyJ.secret.token"
            return Resp(200 if allowed else 401, json.dumps({"marker": "owned-test-marker" if allowed else ""}))
        body = kw.get("json") or {}
        sent.append((m, body.get("email")))
        try:
            rows = db.execute("SELECT email FROM users WHERE email = '" + str(body.get("email")) + "' AND password = '"
                              + str(body.get("password", "")) + "'").fetchall()
        except sqlite3.Error as exc:
            return Resp(500, json.dumps({"error": str(exc)}))
        if rows:
            return Resp(200, json.dumps({"authentication": {"token": "eyJ.secret.token", "umail": rows[0][0]}}))
        return Resp(401, "Invalid email or password.")

    return target


def _login_ctx(tmp_path, sent, *, safe=False, read_only=False, target=None):
    ctx = _ctx(tmp_path, target or _login_target(sent), safe=safe, read_only=read_only)
    ctx.plan = replace(ctx.plan, cls="injection", cwe="CWE-89", instance="routes/login.ts:34",
                       endpoints=(Endpoint("POST", "/rest/user/login", None),))
    ctx.marker = (MARK, "bb")
    ctx.scope = {**ctx.scope, "auth_checks": [{"finding_id": ctx.plan.id, "login_path": "/rest/user/login",
                  "path": "/protected", "pointer": "/marker", "value": "owned-test-marker"}]}
    return ctx


def _login_plan(template=None, **extra):
    return {"tool": "plan_test", "args": {
        "kind": "boolean", "hypothesis": "The email is concatenated into the login query",
        "path": "/rest/user/login", "method": "POST", "input_location": "json", "input_name": "email",
        "baseline": EMAIL, "pointer": "/authentication/token", "auth_artifact": True,
        "sql_template": template or f"{EMAIL}' OR {{{{predicate}}}} -- ", **extra}}


def test_login_bypass_confirms_with_send_controls_in_few_model_calls(tmp_path):
    """T-011: the auth-artifact plan on a write, its controls sent in one action on request, confirmed."""
    sent = []
    ctx = _login_ctx(tmp_path, sent)
    script = Script([_login_plan(), {"tool": "send_controls", "args": {}}, _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict == "confirmed" and result.proof["checked"] is True
    assert script.calls == 4                                   # plan, send_controls, verdict, presentation
    assert len(sent) == 10                                     # five controls, each with a protected read
    statuses = [h["result"]["status"] for h in script.history if h.get("experiment")]
    assert sorted(statuses) == [200, 200, 401, 401, 401]
    access = [h["result"]["auth_access"]["matched"] for h in script.history if h.get("experiment")]
    assert sorted(access) == [False, False, False, True, True]  # actual access, not token presence (VER-049)


def test_a_write_plan_sends_nothing_on_acceptance(tmp_path):
    """Refused case: accepting a write plan never sends a control by itself."""
    sent = []
    ctx = _login_ctx(tmp_path, sent)
    script = Script([_login_plan()])
    AgentProbe("injection", lambda: script).run(ctx)
    assert sent == []


@pytest.mark.parametrize("safe, read_only", [(True, True), (False, True)])
def test_send_controls_is_refused_without_intrusive_mode_or_state_change(tmp_path, safe, read_only):
    """Refused case: safe mode, or a scope with allow_state_change false, sends no write control."""
    sent = []
    ctx = _login_ctx(tmp_path, sent, safe=safe, read_only=read_only)
    script = Script([_login_plan(), {"tool": "send_controls", "args": {}}])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert sent == [] and result.verdict != "confirmed"


def test_send_controls_needs_an_accepted_plan_and_runs_once_per_plan(tmp_path):
    """Refused case: no plan, nothing sent; a second call for the same plan sends nothing more."""
    sent = []
    ctx = _login_ctx(tmp_path, sent)
    script = Script([{"tool": "send_controls", "args": {}}])
    AgentProbe("injection", lambda: script).run(ctx)
    assert sent == []
    errors = [h["result"]["error"] for h in script.history if h.get("tool") == "send_controls"]
    assert errors and "not a challenge" in errors[0]

    sent2 = []
    ctx2 = _login_ctx(tmp_path, sent2)
    script2 = Script([_login_plan(), {"tool": "send_controls", "args": {}}, {"tool": "send_controls", "args": {}}])
    AgentProbe("injection", lambda: script2).run(ctx2)
    assert len(sent2) == 10
    errors = [h["result"]["error"] for h in script2.history if h.get("tool") == "send_controls"]
    assert errors and "already sent" in errors[-1]


# ── VER-054: a login answers its unmodified input with 401, so the probe comes first ───────


def _without_auth_checks(ctx):
    """A run without a scope file declares no protected resource for a login bypass (VER-049)."""
    ctx.scope = {k: v for k, v in ctx.scope.items() if k != "auth_checks"}
    return ctx


def _login_field_plan(**extra):
    return {"tool": "plan_test", "args": {
        "kind": "boolean", "hypothesis": "The email is concatenated into the login query",
        "path": "/rest/user/login", "method": "POST", "input_location": "json", "input_name": "email",
        "baseline": EMAIL, **extra}}


def _stops(history):
    return [h["result"] for h in history if (h.get("result") or {}).get("proof") == "missing"]


def test_an_engine_error_confirms_a_login_without_a_declared_protected_resource(tmp_path):
    """VER-053: the break raises an engine error and its balanced counterpart gets the login's 401, which does not
    stop the probe, so a login is confirmed without a scope file."""
    sent = []
    ctx = _without_auth_checks(_login_ctx(tmp_path, sent))
    script = Script([_login_field_plan(error_probe=True), {"tool": "send_controls", "args": {}}, _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict == "confirmed" and result.proof["checked"] is True
    answers = {h["control"]: h["result"]["status"] for h in script.history if h.get("control")}
    assert answers["break ' #1"] == answers["break ' #2"] == 500
    assert answers["balance ' #1"] == answers["balance ' #2"] == 401


@pytest.mark.parametrize("role", ["customer-a", None])
def test_write_controls_carry_the_identity_of_the_accepted_plan(tmp_path, role):
    """T-025: send_controls without a role sends the generated controls as the identity the accepted plan names, as
    a read plan's controls are sent, not without credentials (VER-011). A plan that names none gets none."""
    sent, seen = [], []
    login = _login_target(sent)

    def target(m, u, h, **kw):
        seen.append(h.get("Authorization"))
        return login(m, u, h, **kw)

    ctx = _without_auth_checks(_login_ctx(tmp_path, sent, target=target))
    script = Script([_login_field_plan(error_probe=True, **({"role": role} if role else {})),
                     {"tool": "send_controls", "args": {}}])
    AgentProbe("injection", lambda: script).run(ctx)
    assert len(seen) == 12 and set(seen) == {"Bearer A" if role else None}


def test_the_verifier_runs_the_probe_before_a_response_field_plan_on_a_login(tmp_path, probe_gate):
    """T-011, VER-054: a response-field plan on a login the probe has not covered is not refused. In the same step the
    Verifier runs the probe on that input itself, the write's controls included, then accepts the declared plan, whose
    controls wait for send_controls as declared. The probe's stray quote breaks the login's SQL, so its engine-error
    proof holds."""
    sent = []
    ctx = _without_auth_checks(_login_ctx(tmp_path, sent))
    plan = _login_field_plan(pointer="/authentication/token", sql_template=f"{MARK}' OR {{{{predicate}}}} -- ")
    script = Script([plan])
    AgentProbe("injection", lambda: script).run(ctx)
    plans = [h for h in script.history if h.get("tool") == "plan_test"]
    assert [p["args"].get("error_probe") for p in plans] == [True, None]
    assert plans[0]["result"]["run_by"] == "verifier" and plans[1]["result"]["accepted"] is True
    probe = next(h["result"] for h in script.history if h.get("tool") == "experiment")
    assert probe["proof"] == "holds"
    assert sent and all(email.startswith(EMAIL) for _, email in sent)      # only the probe's controls so far
    assert scripted_steps(script) == 1                                      # one decision of the agent


def test_another_form_is_accepted_once_the_probe_ran_on_that_input(tmp_path, probe_gate):
    """After the probe on the same input, a further plan is accepted without a word about the probe, and its
    refused baseline gets the session and by-design advice."""
    sent = []
    ctx = _without_auth_checks(_login_ctx(tmp_path, sent))
    script = Script([_login_field_plan(error_probe=True), {"tool": "send_controls", "args": {}},
                     _login_field_plan(pointer="/authentication/token",
                                       sql_template=f"{MARK}' OR {{{{predicate}}}} -- "),
                     {"tool": "send_controls", "args": {}}])
    AgentProbe("injection", lambda: script).run(ctx)
    accepted = [h["result"] for h in script.history if h.get("tool") == "plan_test"]
    assert len(accepted) == 2 and accepted[1]["accepted"] is True
    assert "control-character probe" not in accepted[1].get("note", "")
    stop = _stops(script.history)[-1]
    assert "error_probe" not in stop["next"] and stop["next"].startswith("if the request needs a session")


def test_a_login_bypass_plan_runs_the_probe_and_is_then_refused_for_its_resource(tmp_path, probe_gate):
    """VER-054 with VER-049: before the login-bypass plan the Verifier runs the probe on the login input; the plan is
    then refused for its missing protected resource, without naming the probe that already ran."""
    sent = []
    ctx = _without_auth_checks(_login_ctx(tmp_path, sent))
    script = Script([_login_plan()])
    AgentProbe("injection", lambda: script).run(ctx)
    errors = [h["result"]["error"] for h in script.history if h.get("tool") == "plan_test" and h["result"].get("error")]
    assert sent and "auth_checks" in errors[0] and "control-character probe" not in errors[0]


def _stack_trace_login_target(sent):
    """A login that renders a message-less server error on a broken quote (a stack trace into the SQLite query
    layer, as Juice Shop's login does) and the ordinary 401 otherwise."""
    stack = ('<html><head><title>Error</title></head><body><ul id="stacktrace">'
             '<li>    at Query.run (/app/node_modules/sequelize/lib/dialects/sqlite/query.js:183:12)</li>'
             '<li>    at process.processTicksAndRejections (node:internal/process/task_queues:95:5)</li>'
             '</ul></body></html>')

    def target(m, u, h, **kw):
        email = str((kw.get("json") or {}).get("email", ""))
        sent.append(email)
        if email.count("'") % 2 == 1:                 # an unbalanced quote breaks the SQL
            return Resp(500, stack)
        return Resp(401, "Invalid email or password.")

    return target


def test_a_login_engine_error_confirms_from_a_message_less_stack_without_a_scope_file(tmp_path):
    """T-011, VER-053: Juice Shop's login returns only a stack trace into the query layer, no parser message. The
    control-character probe confirms it without an operator-declared auth_checks resource."""
    sent = []
    ctx = _without_auth_checks(_ctx(tmp_path, _stack_trace_login_target(sent), safe=False, read_only=False))
    ctx.plan = replace(ctx.plan, cls="injection", cwe="CWE-89", instance="routes/login.ts:34",
                       endpoints=(Endpoint("POST", "/rest/user/login", None),))
    ctx.marker = (MARK, "bb")
    script = Script([_login_field_plan(error_probe=True), {"tool": "send_controls", "args": {}}, _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict == "confirmed" and result.proof["checked"] is True
    answers = {h["control"]: h["result"]["status"] for h in script.history if h.get("control")}
    assert answers["break ' #1"] == answers["break ' #2"] == 500      # the broken quote
    assert answers["balance ' #1"] == answers["balance ' #2"] == 401   # its balanced counterpart


def _search_target(sent):
    """A product search whose term sits inside two parentheses: only a template that closes both works."""
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE products(id INTEGER, name TEXT)")
    db.executemany("INSERT INTO products VALUES (?, ?)", [(1, "apple"), (2, "pear")])

    def target(m, u, h, **kw):
        q = (kw.get("params") or {}).get("q", "")
        sent.append(q)
        try:
            rows = db.execute("SELECT id FROM products WHERE ((name LIKE '%" + q + "%'))").fetchall()
        except sqlite3.Error as exc:
            return Resp(500, json.dumps({"error": str(exc)}))
        return Resp(200, json.dumps({"data": [r[0] for r in rows]}))

    return target


def _search_ctx(tmp_path, sent):
    ctx = _ctx(tmp_path, _search_target(sent))
    ctx.plan = replace(ctx.plan, cls="injection", cwe="CWE-89", instance="routes/search.ts:23",
                       endpoints=(Endpoint("GET", "/rest/products/search", None),))
    return ctx


def _search_plan(templates):
    return {"tool": "plan_test", "args": {
        "kind": "boolean", "hypothesis": "The search term is concatenated into the query",
        "path": "/rest/products/search", "input_location": "params", "input_name": "q",
        "baseline": "zzz", "pointer": "/data", "sql_template": templates}}


def test_template_candidates_find_the_working_one_in_one_plan(tmp_path):
    """T-004: two candidates fail with a server error, the third confirms, all in one model decision."""
    sent = []
    ctx = _search_ctx(tmp_path, sent)
    templates = ["zzz' OR {{predicate}} -- ", "zzz%' OR ({{predicate}} -- ", "zzz%' OR {{predicate}})) -- "]
    script = Script([_search_plan(templates), _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict == "confirmed" and result.proof["checked"] is True
    assert script.calls == 3                                   # plan, verdict, presentation: no revision call
    plans = [h for h in script.history if h.get("tool") == "plan_test"]
    assert len(plans) == 3 and plans[-1]["args"]["sql_template"] == templates[2]


def test_a_failed_control_is_named_in_the_experiment_feedback(tmp_path):
    """WP2, T-004: the feedback gives the failed control's step, status and an excerpt of its error, and as its
    reason the control the experiment stopped at, not how many controls were recorded."""
    sent = []
    ctx = _search_ctx(tmp_path, sent)
    script = Script([_search_plan("zzz' OR {{predicate}} -- ")])
    AgentProbe("injection", lambda: script).run(ctx)
    feedback = next(h["result"] for h in script.history if h.get("tool") == "experiment")
    assert feedback["proof"] == "missing"
    failed = feedback["failed_control"]
    assert failed["status"] == 500 and failed["template"] is True and "error" in failed["excerpt"]
    assert feedback["reason"] == (f"the controls stopped at step {failed['step']}, where control "
                                  f"'{script.history[failed['step'] - 1]['control']}' got HTTP 500: the template does "
                                  "not form a valid statement there")
    assert "so far" not in feedback["reason"] and "correct the template" in feedback["next"]


def _page_target(sent, *, error="SQLITE_ERROR: {exc}", redirect=False, frame="", empty=200, failed=200):
    """The search of `_search_target` as a PHP-style page: an engine error is shown in a 200 answer, `frame` stands
    on every page, with `redirect` a request without credentials is sent to the login page, and `empty` is the
    status of an answer without a match, 404 for a lookup that finds no record; `failed` is the status of an
    error page."""
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE products(id INTEGER, name TEXT)")
    db.executemany("INSERT INTO products VALUES (?, ?)", [(1, "apple"), (2, "pear")])

    def target(m, u, h, **kw):
        q = (kw.get("params") or {}).get("q", "")
        sent.append(q)
        if redirect and not h.get("Authorization"):
            resp = Resp(302, "")
            resp.headers = {"Location": "/login.php"}
            return resp
        try:
            rows = db.execute("SELECT name FROM products WHERE ((name LIKE '%" + q + "%'))").fetchall()
        except sqlite3.Error as exc:
            return Resp(failed, f"<html>{frame}<pre>{error.format(exc=exc)}</pre></html>")
        return Resp(200 if rows else empty,
                    "<html>" + frame + "<ul>" + "".join(f"<li>{r[0]}</li>" for r in rows) + "</ul></html>")

    return target


def _page_ctx(tmp_path, sent, **target):
    ctx = _ctx(tmp_path, _page_target(sent, **target))
    ctx.plan = replace(ctx.plan, cls="injection", cwe="CWE-89", instance="routes/search.ts:23",
                       endpoints=(Endpoint("GET", "/rest/products/search", None),))
    return ctx


def _page_plan(**form):
    return {"tool": "plan_test", "args": {
        "kind": "boolean", "hypothesis": "The search term is concatenated into the query",
        "path": "/rest/products/search", "input_location": "params", "input_name": "q", **form}}


_BAD, _GOOD = "zzz' OR {{predicate}} -- ", "zzz%')) OR {{predicate}} -- "


def _experiments(history):
    return [h["result"] for h in history if h.get("tool") == "experiment"]


def test_a_marker_plan_tries_its_next_column_count_after_a_server_error(tmp_path):
    """T-004: a returned-marker plan of the wrong width stops at its first control; the next declared column count
    runs in the same plan and gives the proof, without another model decision (VER-011, VER-053)."""
    sent = []
    ctx = _search_ctx(tmp_path, sent)
    script = Script([_page_plan(sql_marker={"prefix": "'))", "columns": [2, 1], "column": 0}), _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    first, second = _experiments(script.history)
    assert first["failed_control"]["status"] == 500 and "HTTP 500" in first["reason"]
    assert second["proof"] == "holds" and len(sent) == 5           # one stopped control, then four
    assert result.verdict == "confirmed" and result.proof["checked"] is True


def test_a_marker_plan_failing_for_another_reason_tries_no_other_count_and_keeps_its_experiments(tmp_path):
    """Run 138, T-004: the three column counts of a marker plan all failed with the same syntax error, which no
    count can fix, and used up the finding's three experiments before the agent could correct the declaration. An
    engine error that is not a column-count error ends the candidates; the corrected plan still runs and confirms."""
    sent = []
    ctx = _search_ctx(tmp_path, sent)
    wrong = _page_plan(sql_marker={"prefix": "'", "columns": [1, 2], "column": 0})
    right = _page_plan(sql_marker={"prefix": "'))", "columns": 1, "column": 0})
    script = Script([wrong, right, _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    first, second = _experiments(script.history)
    assert "not a column-count error" in first["reason"] and "were not tried" in first["reason"]
    assert first["failed_control"]["candidates"] is False
    assert len([h for h in script.history if h.get("tool") == "plan_test"]) == 2     # the agent's two, no candidate
    assert second["proof"] == "holds" and result.verdict == "confirmed"


def test_a_generic_error_page_leaves_the_cause_open_and_tries_the_next_count(tmp_path):
    """A stack that answers a failed statement with a generic 500 page and no engine text (a production Spring or
    Django default): the cause is unknown, so the next column count is still tried."""
    sent = []
    plan = _page_plan(sql_marker={"prefix": "'))", "columns": [2, 1], "column": 0})
    script = Script([plan, _confirm])
    ctx = _page_ctx(tmp_path, sent, error="Internal Server Error", failed=500)
    result = AgentProbe("injection", lambda: script).run(ctx)
    first, second = _experiments(script.history)
    assert first["failed_control"]["status"] == 500 and first["failed_control"]["candidates"] is True
    assert second["proof"] == "holds" and result.verdict == "confirmed"


@pytest.mark.parametrize("error", [
    "SQLITE_ERROR: {exc}",                                                   # an engine error the proof class knows
    "The used SELECT statements have a different number of columns",         # MySQL's word for a wrong width
    "ERROR: each UNION query must have the same number of columns",          # PostgreSQL's
])
def test_an_engine_error_in_a_200_page_names_the_control_and_tries_the_next_candidate(tmp_path, error):
    """A stack that shows its engine errors in a 200 page (PHP): the template's failure is named, and the next
    candidate runs as after a server error (VER-011)."""
    sent = []
    plan = _page_plan(sql_marker={"prefix": "'))", "columns": [2, 1], "column": 0})
    script = Script([plan, _confirm])
    result = AgentProbe("injection", lambda: script).run(_page_ctx(tmp_path, sent, error=error))
    first, second = _experiments(script.history)
    assert "shows an engine error" in first["reason"] and first["failed_control"]["template"] is True
    assert second["proof"] == "holds"
    assert result.verdict == "confirmed"

    sent = []
    script = Script([_page_plan(baseline="zzz", text="apple", sql_template=[_BAD, _GOOD]), _confirm])
    result = AgentProbe("injection", lambda: script).run(_page_ctx(tmp_path, sent, error=error))
    assert [e["proof"] for e in _experiments(script.history)] == ["missing", "holds"]
    assert result.verdict == "confirmed"


def test_error_text_on_every_page_is_no_sign_of_a_failed_template(tmp_path):
    """Refused case: a page frame that always carries engine-error words, the baseline's included, names no
    failed control and runs no further candidate; the form's own reason stands."""
    sent = []
    script = Script([_page_plan(baseline="zzz", text="apple", sql_template=[_BAD, _GOOD])])
    AgentProbe("injection", lambda: script).run(_page_ctx(tmp_path, sent, frame="<script>// SyntaxError</script>"))
    (feedback,) = _experiments(script.history)
    assert "failed_control" not in feedback and "engine error" not in feedback["reason"]
    assert len([h for h in script.history if h.get("tool") == "plan_test"]) == 1


def test_a_redirected_control_is_named_and_runs_no_further_candidate(tmp_path):
    """DVWA: a control sent to the login page stops the experiment; the feedback says so and which role it needs,
    and no further template is tried, since the template is not what failed."""
    sent = []
    script = Script([_page_plan(baseline="zzz", text="apple", sql_template=[_GOOD, _BAD])])
    AgentProbe("injection", lambda: script).run(_page_ctx(tmp_path, sent, redirect=True))
    (feedback,) = _experiments(script.history)
    assert "was redirected (HTTP 302) and did not reach the handler" in feedback["reason"]
    assert "so far" not in feedback["reason"] and "role whose session" in feedback["next"]
    failed = feedback["failed_control"]
    assert failed["template"] is False and failed["location"] == "/login.php" and len(sent) == 1


def test_a_refused_negative_verdict_is_reported_by_the_experiment_s_reason_not_as_a_confirmation(tmp_path):
    """Run 138, T-034: the controls do not separate, the agent's not-reproducible verdict cites a step that is no
    request and is refused, then it concludes inconclusive. The result keeps the refused verdict, and the reason
    the report gives is the experiment's, not a refused confirmation."""
    from appsec_verifier.verify.report import why_not_confirmed

    sent = []
    plan = _page_plan(baseline="zzz", text="zzz", sql_template="zzz%')) AND {{predicate}} -- ")
    negative = {"verdict": {"verdict": "not-reproducible", "rationale": "the controls answer alike",
                            "proof_steps": [1, 2, 3]}}
    script = Script([plan, negative, {"verdict": {"verdict": "inconclusive", "rationale": "no record to anchor"}}])
    result = AgentProbe("injection", lambda: script).run(_page_ctx(tmp_path, sent))
    assert any(h.get("tool") == "proof_feedback" for h in script.history)
    assert result.verdict == "inconclusive" and result.proof["claimed"] == "not-reproducible"
    said = why_not_confirmed({"verdict": result.verdict, "class": "injection", "rationale": result.rationale,
                              "observations": result.observations, "proof": result.proof})
    assert said.startswith("No proof: the test ran, but ") and "confirmation" not in said


def test_a_false_condition_answered_with_404_is_not_said_to_miss_the_handler(tmp_path):
    """A lookup that finds no record for the false condition answers 404: the injection may work, so the feedback
    says that the proof needs successful answers for both conditions, not that the path is wrong; a baseline with
    no record is the path or baseline that does not reach the handler."""
    sent = []
    script = Script([_page_plan(baseline="apple", text="apple", sql_template="apple%')) AND {{predicate}} -- ")])
    AgentProbe("injection", lambda: script).run(_page_ctx(tmp_path, sent, empty=404))
    (feedback,) = _experiments(script.history)
    assert "where control 'false #1' got HTTP 404: the proof compares successful answers" in feedback["reason"]
    assert "does not reach the handler" not in feedback["reason"]
    assert feedback["failed_control"]["template"] is False

    sent = []
    script = Script([_page_plan(baseline="zzz", text="apple", sql_template=_GOOD)])
    AgentProbe("injection", lambda: script).run(_page_ctx(tmp_path, sent, empty=404))
    (feedback,) = _experiments(script.history)
    assert "where control 'baseline #1' got HTTP 404: the path or the baseline" in feedback["reason"]


def test_proof_steps_are_chosen_by_code_after_a_holding_experiment(tmp_path):
    """A confirmed verdict that cites nothing stands on the experiment's own steps, re-checked in code."""
    sent = []
    ctx = _search_ctx(tmp_path, sent)
    script = Script([_search_plan("zzz%' OR {{predicate}})) -- "),
                     {"verdict": {"verdict": "confirmed", "rationale": "the result set follows the predicate",
                                  "proof_steps": []}}])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict == "confirmed" and result.proof["checked"] is True
    assert result.proof["steps"] == _holding_steps(script.history)


def test_code_chosen_steps_never_confirm_an_experiment_that_did_not_hold(tmp_path):
    """Refused case: without a holding experiment, a verdict citing nothing stays unconfirmed."""
    sent = []
    ctx = _search_ctx(tmp_path, sent)
    script = Script([_search_plan("zzz' OR {{predicate}} -- "),
                     {"verdict": {"verdict": "confirmed", "rationale": "claim", "proof_steps": []}},
                     {"verdict": {"verdict": "confirmed", "rationale": "claim", "proof_steps": []}},
                     {"verdict": {"verdict": "confirmed", "rationale": "claim", "proof_steps": []}}])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict == "inconclusive"


def test_a_login_status_flip_without_the_auth_form_points_to_it(tmp_path):
    """WP2: a response-field plan whose controls flip 401 to 200 is told to use auth_artifact."""
    from appsec_verifier.agent.experiments import injection_check

    plan = {"kind": "boolean", "path": "/rest/user/login", "method": "POST", "input_location": "json",
            "input_name": "email", "baseline": "b", "positive": "p", "negative": "n", "positive_other": "po",
            "negative_other": "no", "pointer": "/authentication/token", "sql_template": "x {{predicate}}"}
    history = [{"tool": "plan_test", "args": plan, "result": {"accepted": True, "experiment": plan}}]
    for value, status in (("b", 401), ("p", 200), ("n", 401), ("po", 200), ("no", 401)) * 2:
        history.append({"tool": "http_request", "args": {"method": "POST", "path": "/rest/user/login",
                                                          "json": {"email": value}},
                        "result": {"status": status}})
    reason = injection_check(None, history, list(range(2, len(history) + 1)))
    assert "auth_artifact" in reason


# ── values for the request's other inputs (VER-011) ───────────────────────────

LOGIN_VARIANT = {"id": "variant-001", "hypothesis": "The email is concatenated into the login query",
                 "request": {"method": "POST", "path": "/rest/user/login",
                             "inputs": [{"location": "json", "name": "email"},
                                        {"location": "json", "name": "password"}]}}


def _pin(ctx, variant):
    ctx.plan = replace(ctx.plan, verification_context={"version": 1, "variants": [variant]}, variant_id=variant["id"])
    return ctx


def test_a_login_variant_with_two_inputs_confirms_with_a_fixed_password(tmp_path):
    """The run's T-011: the variant declares email and password, so the generated controls carry a fixed password
    and only the email differs."""
    sent = []
    ctx = _pin(_login_ctx(tmp_path, sent), LOGIN_VARIANT)
    plan = _login_plan(variant="variant-001", fixed={"json": {"password": "not-a-secret"}})
    script = Script([plan, {"tool": "send_controls", "args": {}}, _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict == "confirmed" and script.calls == 4, result.rationale   # with the presentation
    controls = [h["args"]["json"] for h in script.history if h.get("experiment")]
    assert len(controls) == 5 and {c["password"] for c in controls} == {"not-a-secret"}
    assert len({c["email"] for c in controls}) == 5


def test_a_login_variant_without_the_password_is_refused_before_any_request(tmp_path):
    """Refused case: the controls would lack a declared input, so the plan names it and nothing is sent."""
    sent = []
    ctx = _pin(_login_ctx(tmp_path, sent), LOGIN_VARIANT)
    script = Script([_login_plan(variant="variant-001"), {"tool": "send_controls", "args": {}}])
    AgentProbe("injection", lambda: script).run(ctx)
    assert sent == []
    error = script.history[0]["result"]["error"]
    assert "json:password" in error and '"json": {"password"' in error


@pytest.mark.parametrize("extra, reason", [
    ({"fixed": {"json": {"email": "x"}}}, "must not set the injected input"),
    ({"fixed": {"headers": {"X-A": "1"}}}, "invalid experiment declaration"),
    ({"fixed": {"json": {}}}, "invalid experiment declaration"),
    ({"fixed": {"json": {"password": {"$ne": 1}}}}, "invalid experiment declaration"),   # values are scalars
    ({"fixed": {"json": {"password": "x"}}, "sql_template": None, "positive": "a", "negative": "b"},
     "Declare a boolean plan with error_probe or sql_template and fixed instead"),
])
def test_fixed_values_are_refused_where_they_do_not_fit(tmp_path, extra, reason):
    from appsec_verifier.agent.tools import AgentTools, ToolError

    ctx = _login_ctx(tmp_path, [])
    args = {k: v for k, v in {**_login_plan()["args"], "auth_artifact": None, **extra}.items() if v is not None}
    with pytest.raises(ToolError, match=reason):
        AgentTools(ctx).plan_test(**args)


@pytest.mark.parametrize("cwe, location, named", [
    ("CWE-89", "params", "Declare a boolean plan with error_probe or sql_template and fixed instead"),
    ("CWE-943", "json", "Declare a boolean plan with error_probe or operator_challenge and fixed instead"),
    ("CWE-90", "params", "no generated controls through this input; omit fixed"),
])
def test_fixed_on_controls_the_agent_chose_names_the_forms_that_take_it(tmp_path, cwe, location, named):
    """Refused case, as in a DVWA run: own controls plus fixed for a login's other inputs were refused three times
    with no hint, and the agent was stopped. The refusal names the declarations whose controls carry fixed."""
    from appsec_verifier.agent.tools import AgentTools, ToolError

    sent = []
    ctx = _search_ctx(tmp_path, sent)
    ctx.plan = replace(ctx.plan, cwe=cwe)
    args = {"kind": "boolean", "hypothesis": "The search term is concatenated into the query",
            "path": "/rest/products/search", "input_location": location, "input_name": "q", "baseline": "zzz",
            "positive": "zzz' OR '1'='1' -- ", "negative": "zzz' OR '1'='2' -- ", "pointer": "/data",
            "fixed": {"params": {"sort": "name"}}}
    with pytest.raises(ToolError, match=re.escape(named)):
        AgentTools(ctx).plan_test(**args)
    assert sent == []


def test_one_refusal_names_the_missing_observation_and_what_the_forms_that_take_fixed_keep(tmp_path):
    """VER-043, refused case as in DVWA runs: a plan with own controls, fixed and no observation was refused for
    one problem at a time, and the next plan dropped its baseline. One refusal now names both problems and says
    that the named forms keep the baseline and the observation."""
    from appsec_verifier.agent.tools import AgentTools, ToolError

    sent = []
    ctx = _search_ctx(tmp_path, sent)
    ctx.plan = replace(ctx.plan, cwe="CWE-89")
    args = {"kind": "boolean", "hypothesis": "The search term is concatenated into the query",
            "path": "/rest/products/search", "input_location": "params", "input_name": "q", "baseline": "zzz",
            "positive": "zzz' OR '1'='1' -- ", "negative": "zzz' OR '1'='2' -- ",
            "fixed": {"params": {"sort": "name"}}}
    with pytest.raises(ToolError) as exc:
        AgentTools(ctx).plan_test(**args)
    message = str(exc.value)
    assert "declare the observation" in message
    assert "Declare a boolean plan with error_probe or sql_template and fixed instead of your own controls" in message
    assert "keep the baseline and the observation (error_probe needs no observation)" in message
    assert sent == []


@pytest.mark.parametrize("form", [{"error_probe": True}, {"sql_template": "zzz' AND {{predicate}} -- "}])
def test_each_form_the_refusal_names_takes_fixed_and_its_controls_carry_it(tmp_path, form):
    """The forms named above are accepted with fixed, and every generated control carries the fixed values."""
    from appsec_verifier.agent.experiments import fixed_forms
    from appsec_verifier.agent.tools import AgentTools

    assert set(form) <= set(fixed_forms("CWE-89", "params"))
    tools = AgentTools(_search_ctx(tmp_path, []))
    args = {"kind": "boolean", "hypothesis": "The search term is concatenated into the query",
            "path": "/rest/products/search", "input_location": "params", "input_name": "q", "baseline": "zzz",
            **({} if "error_probe" in form else {"pointer": "/data"}), "fixed": {"params": {"sort": "name"}}, **form}
    assert tools.plan_test(**args)["accepted"] is True
    requests = tools.experiment_requests()
    assert requests and all(r["params"]["sort"] == "name" for r in requests)
    # Each control has a label for the console and the action log, in the order it is sent.
    labels = tools.control_labels()
    assert len(labels) == len(requests) == len(set(labels))
    if "sql_template" in form:
        assert labels[:5] == ["baseline #1", "true #1", "false #1", "true, second pair #1", "false, second pair #1"]
        assert labels[5] == "baseline #2"


def test_command_injection_probes_carry_no_fixed_values(tmp_path):
    """Refused case: command probes send only the harmless arithmetic controls, so no other value rides along."""
    from appsec_verifier.agent.tools import AgentTools, ToolError

    ctx = _search_ctx(tmp_path, [])
    ctx.plan = replace(ctx.plan, cwe="CWE-78")
    baseline = "plain"
    args = {k: v for k, v in _search_plan(["x' AND {{predicate}} -- "])["args"].items() if k != "sql_template"}
    with pytest.raises(ToolError, match="fixed is not available"):
        AgentTools(ctx).plan_test(**{**args, "baseline": baseline, "fixed": {"params": {"sort": "name"}},
                                     "expression_template": baseline + "; echo $(({{expression}}))"})


def test_a_query_key_in_fixed_means_params(tmp_path):
    from appsec_verifier.agent.tools import AgentTools

    ctx = _search_ctx(tmp_path, [])
    tools = AgentTools(ctx)
    result = tools.plan_test(**{**_search_plan(["x' AND {{predicate}} -- "])["args"],
                                "fixed": {"query": {"sort": "name"}}})
    assert result["accepted"] is True
    assert all(r["params"]["sort"] == "name" for r in tools.experiment_requests())


def test_an_empty_fixed_is_accepted_and_adds_no_value(tmp_path):
    """The run's T-004 sent `fixed: {}`; it is a plan with no fixed values, not a declaration error."""
    import json

    from appsec_verifier.agent.steps import parse_step
    from appsec_verifier.agent.tools import AgentTools

    args = {**_search_plan(["x' AND {{predicate}} -- "])["args"], "fixed": {}}
    assert parse_step({"action": "plan_test", "args_json": json.dumps(args)})["tool"] == "plan_test"
    tools = AgentTools(_search_ctx(tmp_path, []))
    assert tools.plan_test(**args)["accepted"] is True
    without = AgentTools(_search_ctx(tmp_path, []))
    without.plan_test(**{k: v for k, v in args.items() if k != "fixed"})
    keys = [sorted(r["params"]) for r in tools.experiment_requests()]
    assert keys and keys == [sorted(r["params"]) for r in without.experiment_requests()]


def test_controls_refused_before_sending_leave_the_plan_unsent(tmp_path):
    """A write control the controller refuses never reaches the target, so a second send_controls repeats the
    refusal instead of claiming the controls ran."""
    sent = []
    ctx = _login_ctx(tmp_path, sent)

    def remarked(history):
        # After the plan was accepted the finding's marker is another, so every write is refused (VER-014); the plan
        # check at acceptance refuses such a plan before, so the marker changes only here.
        ctx.marker = ("vrfzz", "bb")
        return {"tool": "send_controls", "args": {}}

    script = Script([_login_plan(), remarked, {"tool": "send_controls", "args": {}}])
    AgentProbe("injection", lambda: script).run(ctx)
    assert sent == []
    errors = [h["result"].get("error", "") for h in script.history if h.get("experiment")]
    assert len(errors) == 2 and all("must carry vrfzz" in e for e in errors)
    assert not any("already sent" in h["result"].get("error", "") for h in script.history)


def _contract_case(name):
    """A two-input variant per form whose controls the Verifier generates, with the plan that fixes the other."""
    q = {"location": "query", "name": "q"}
    cases = {
        "sql-read": ("CWE-89", "GET", "/search", [q, {"location": "query", "name": "sort"}],
                     {"input_location": "params", "input_name": "q", "baseline": "plain", "pointer": "/result",
                      "sql_template": "plain' AND {{predicate}} -- "}, {"params": {"sort": "name"}}),
        "sql-login": ("CWE-89", "POST", "/rest/user/login", LOGIN_VARIANT["request"]["inputs"],
                      {"input_location": "json", "input_name": "email", "baseline": EMAIL,
                       "pointer": "/authentication/token", "auth_artifact": True,
                       "sql_template": f"{EMAIL}' OR {{{{predicate}}}} -- "}, {"json": {"password": "x"}}),
        "nosql-operator": ("CWE-943", "GET", "/search", [{"location": "json", "name": "q"},
                                                         {"location": "json", "name": "limit"}],
                           {"input_location": "json", "input_name": "q", "baseline": "apple", "pointer": "/result",
                            "operator_challenge": "nosql"}, {"json": {"limit": 5}}),
        "expression": ("CWE-1336", "GET", "/search", [q, {"location": "query", "name": "lang"}],
                       {"input_location": "params", "input_name": "q", "baseline": "plain", "pointer": "/result",
                        "expression_template": "{{ {{expression}} }}"}, {"params": {"lang": "en"}}),
    }
    return cases[name]


@pytest.mark.parametrize("name", ["sql-read", "sql-login", "nosql-operator", "expression"])
def test_every_generated_control_passes_the_verifiers_own_checks(tmp_path, name):
    """Contract: what the Verifier generates itself must satisfy what its controller demands of any request. Without
    the other input in fixed the plan is refused, so no control is generated that the controller would refuse."""
    from appsec_verifier.agent.controller import Controller
    from appsec_verifier.agent.tools import AgentTools, ToolError

    cwe, method, path, inputs, declaration, fixed = _contract_case(name)
    ctx = _pin(_ctx(tmp_path, lambda *a, **k: Resp(), safe=False, read_only=False),
               {"id": "v", "hypothesis": "The input reaches the query",
                "request": {"method": method, "path": path, "inputs": inputs}})
    ctx.plan = replace(ctx.plan, cls="injection", cwe=cwe)
    ctx.marker = (MARK, "bb")
    ctx.scope = {**ctx.scope, "auth_checks": [{"finding_id": ctx.plan.id, "login_path": path,
                  "path": "/protected", "pointer": "/marker", "value": "owned-test-marker"}]}
    plan = {"kind": "boolean", "hypothesis": "The input reaches the query unescaped", "variant": "v",
            "path": path, "method": method, **declaration}
    with pytest.raises(ToolError, match="a value in fixed"):
        AgentTools(ctx).plan_test(**plan)
    tools = AgentTools(ctx)
    accepted = tools.plan_test(**plan, fixed=fixed)
    controller = Controller(ctx)
    controller.plan = accepted.get("experiment") or plan
    requests = tools.experiment_requests(write=method != "GET")
    assert requests
    for request in requests:
        controller.before("http_request", request, experiment=True)


# ── a read plan's own controls (VER-011) ──────────────────────────────────────

def _reviews_target(sent, *, vulnerable):
    """GET /rest/products/:id/reviews: product 1 has a review. Converted with Number(), an injected id matches
    nothing; evaluated as JavaScript, a true predicate matches every review and a false one none."""
    from urllib.parse import unquote, urlsplit

    def target(m, u, h, **kw):
        value = unquote(urlsplit(u).path.split("/")[3])
        sent.append((m, value))
        predicate = re.fullmatch(r"1 && \((\d+)(===|!==)(\d+)\)", value)
        if value.isdigit():
            hit = value == "1"
        elif vulnerable and predicate:          # this.product == 1 && (a === b), evaluated as JavaScript
            a, op, b = predicate.groups()
            hit = (a == b) == (op == "===")
        elif vulnerable:
            hit = "|| true" in value
        else:
            hit = False
        return Resp(200, json.dumps({"status": "success", "data": [{"product": 1, "message": "ok"}] if hit else []}))

    return target


def _reviews_ctx(tmp_path, sent, *, vulnerable=False, method="GET"):
    ctx = _ctx(tmp_path, _reviews_target(sent, vulnerable=vulnerable), safe=method == "GET",
               read_only=method == "GET")
    ctx.plan = replace(ctx.plan, cls="injection", cwe="CWE-943", instance="routes/showProductReviews.ts:36",
                       endpoints=(Endpoint(method, "/rest/products/:id/reviews", None),))
    ctx.marker = (MARK, "bb")
    return ctx


def _reviews_plan(**extra):
    return {"tool": "plan_test", "args": {
        "kind": "boolean", "hypothesis": "The id is concatenated into a $where predicate",
        "path": "/rest/products/:id/reviews", "method": "GET", "input_location": "path", "input_name": "id",
        "baseline": "1", "positive": "1 || true", "negative": "1 && false", "pointer": "/data", **extra}}


def _feedback(history):
    return [h["result"] for h in history if h.get("tool") == "experiment"]


def test_own_read_controls_run_at_once_and_say_they_support_only_a_negative_verdict(tmp_path):
    """The run's T-033: the agent's own controls are sent on acceptance, each twice, without a model call per
    request, and the feedback names the JavaScript predicate form that could confirm it through a path input."""
    sent = []
    script = Script([_reviews_plan(), {"verdict": {"verdict": "inconclusive", "rationale": "Number() conversion"}}])
    result = AgentProbe("injection", lambda: script).run(_reviews_ctx(tmp_path, sent))
    assert result.verdict == "inconclusive" and script.calls == 2
    assert sorted(v for _, v in sent) == ["1", "1", "1 && false", "1 && false", "1 || true", "1 || true"]
    feedback = _feedback(script.history)
    assert feedback and feedback[0]["proof"] == "negative-only"
    assert "declare a plan with js_predicate_template" in feedback[0]["next"] and len(feedback[0]["steps"]) == 6


def _negative_across(history):
    steps = [n for feedback in _feedback(history) for n in feedback["steps"]]
    return {"verdict": {"verdict": "not-reproducible", "rationale": "Number() conversion", "proof_steps": steps}}


def _quoted():
    return _reviews_plan(positive="1' || '1'=='1", negative="1' && '1'=='2")


def test_the_runs_t033_is_not_reproducible_with_a_second_context(tmp_path):
    """VER-013: the run's T-033 once more, with a quoted context beside the numeric one. Both control pairs
    answer alike while the baseline finds its review, so the finding is not reproducible on this target; one
    context is not enough, and a target that evaluates the id keeps the split that refutes the negative."""
    one = Script([_reviews_plan(), _negative_across])
    result = AgentProbe("injection", lambda: one).run(_reviews_ctx(tmp_path, []))
    assert result.verdict == "inconclusive" and "at least two declared contexts" in result.rationale
    two = Script([_reviews_plan(), _quoted(), _negative_across])
    result = AgentProbe("injection", lambda: two).run(_reviews_ctx(tmp_path, []))
    assert result.verdict == "not-reproducible" and result.confidence == "medium"
    assert [c["context"] for c in result.proof["contexts"]] == ["1 || true / 1 && false",
                                                                "1' || '1'=='1 / 1' && '1'=='2"]
    evaluated = Script([_reviews_plan(), _quoted(), _negative_across])
    result = AgentProbe("injection", lambda: evaluated).run(_reviews_ctx(tmp_path, [], vulnerable=True))
    assert result.verdict == "inconclusive" and "answer differently" in result.rationale


def _js_plan():
    plan = _reviews_plan(js_predicate_template="1 && {{predicate}}")
    for key in ("positive", "negative"):
        plan["args"].pop(key)
    return plan


def test_a_javascript_predicate_confirms_the_where_injection_without_more_than_the_baseline(tmp_path):
    """VER-011: the Verifier's fresh JavaScript predicates, joined with && to the id that finds the review, repeat
    the baseline when true and suppress it when false on a target that evaluates the id; where the target turns
    the id into a number, they find nothing and nothing is confirmed."""
    sent = []
    script = Script([_js_plan(), _confirm])
    result = AgentProbe("injection", lambda: script).run(_reviews_ctx(tmp_path, sent, vulnerable=True))
    assert result.verdict == "confirmed" and result.proof["checked"] and result.confidence == "medium"
    assert all(v == "1" or (v.startswith("1 && (") and "||" not in v) for _, v in sent)
    coerced = Script([_js_plan(), _confirm])
    result = AgentProbe("injection", lambda: coerced).run(_reviews_ctx(tmp_path, []))
    assert result.verdict == "inconclusive"
    assert "true predicates produced an empty observation" in _feedback(coerced.history)[0]["reason"]


def _no_record_plan(pointer="/data"):
    plan = _reviews_plan(baseline="7", js_predicate_template="7 && {{predicate}}", pointer=pointer)
    for key in ("positive", "negative"):
        plan["args"].pop(key)
    return plan


def test_a_baseline_that_matches_no_stored_record_is_named_to_the_agent_and_in_the_result(tmp_path):
    """VER-008 with VER-011, as T-034 in runs 50864768635 and 50864788542: the baseline names a record that does
    not exist, so true and false controls answer like the baseline and no condition can show or hide anything.
    The feedback and the undecided result name the missing record. The second target answers such a request
    with the sent id itself, as a lookup with a fallback does; the answers differ only in that echo."""
    from appsec_verifier.agent.experiments import NO_RECORD

    script = Script([_no_record_plan(), _confirm])
    result = AgentProbe("injection", lambda: script).run(_reviews_ctx(tmp_path, [], vulnerable=True))
    reason = _feedback(script.history)[0]["reason"]
    assert result.verdict == "inconclusive"
    assert NO_RECORD in reason and "create the test's own record first" in reason
    assert any(NO_RECORD in o for o in result.observations)

    def echoing(m, u, h, **kw):
        from urllib.parse import unquote, urlsplit
        sent_id = unquote(urlsplit(u).path.split("/")[3])
        return Resp(200, json.dumps({"status": "success", "data": [{"orderId": sent_id}]}))

    ctx = _ctx(tmp_path, echoing)
    ctx.plan = replace(ctx.plan, cls="injection", cwe="CWE-943", instance="routes/trackOrder.ts:18",
                       endpoints=(Endpoint("GET", "/rest/products/:id/reviews", None),))
    ctx.marker = (MARK, "bb")
    echoed = Script([_no_record_plan("/data/0/orderId"), _confirm])
    result = AgentProbe("injection", lambda: echoed).run(ctx)
    reason = _feedback(echoed.history)[0]["reason"]
    assert result.verdict == "inconclusive"
    assert "reflects the test input" in reason and NO_RECORD in reason


def test_a_baseline_that_finds_its_record_is_not_called_missing(tmp_path):
    """The differing case: the baseline finds its review and the target does not evaluate the id, so the controls
    find nothing while the baseline does. That is an input treated as data, not a missing record."""
    from appsec_verifier.agent.experiments import NO_RECORD

    script = Script([_js_plan(), _confirm])
    result = AgentProbe("injection", lambda: script).run(_reviews_ctx(tmp_path, []))
    assert result.verdict == "inconclusive"
    assert NO_RECORD not in _feedback(script.history)[0]["reason"]
    assert not any(NO_RECORD in o for o in result.observations)


def test_a_field_only_the_true_answers_contain_is_an_observation_too(tmp_path):
    """T-034 (run 133): the false predicates empty the result, so a field of its first record is missing there. That
    absence is the false class's observation (VER-011), as an absent text is (VER-055). A field no answer has, or
    one the predicates never bring back (a target that converts the id), confirms nothing."""
    def plan_at(pointer):
        plan = _js_plan()
        plan["args"]["pointer"] = pointer
        return plan

    script = Script([plan_at("/data/0/message"), _confirm])
    result = AgentProbe("injection", lambda: script).run(_reviews_ctx(tmp_path, [], vulnerable=True))
    assert result.verdict == "confirmed" and result.proof["checked"], result.rationale
    for pointer, vulnerable, reason in (
        ("/data/0/nope", True, "selected JSON field is absent or null"),
        ("/data/0/message", False, "true predicates produced an empty observation"),
    ):
        refused = Script([plan_at(pointer), _confirm])
        result = AgentProbe("injection", lambda s=refused: s).run(_reviews_ctx(tmp_path, [], vulnerable=vulnerable))
        assert result.verdict == "inconclusive"
        assert reason in _feedback(refused.history)[0]["reason"]


def test_own_read_controls_name_the_form_that_could_confirm(tmp_path):
    sent = []
    ctx = _reviews_ctx(tmp_path, sent)
    ctx.plan = replace(ctx.plan, cwe="CWE-89")
    script = Script([_reviews_plan()])
    AgentProbe("injection", lambda: script).run(ctx)
    assert "declare a plan with sql_template" in _feedback(script.history)[0]["next"]


def test_own_controls_never_confirm_even_when_they_flip(tmp_path):
    """Refused case: values the agent chose that flip the answer are still no proof (VER-011)."""
    sent = []
    script = Script([_reviews_plan(), lambda history: {"verdict": {
        "verdict": "confirmed", "rationale": "the predicate flips the result",
        "proof_steps": _feedback(history)[0]["steps"]}}])
    result = AgentProbe("injection", lambda: script).run(_reviews_ctx(tmp_path, sent, vulnerable=True))
    assert len(sent) == 6 and result.verdict != "confirmed"


def test_own_controls_on_a_write_are_never_sent_by_the_verifier(tmp_path):
    """Refused case: a write plan with the agent's own controls sends nothing on acceptance, and send_controls
    refuses it; only generated controls are sent on request."""
    sent = []
    ctx = _reviews_ctx(tmp_path, sent, method="PATCH")
    script = Script([_reviews_plan(method="PATCH", input_location="json", path="/rest/products/:id/reviews",
                                   baseline=f"{MARK}1", positive=f"{MARK}1 || true", negative=f"{MARK}1 && false"),
                     {"tool": "send_controls", "args": {}}])
    AgentProbe("injection", lambda: script).run(ctx)
    assert script.history[0]["result"].get("accepted") is True
    assert sent == []
    errors = [h["result"].get("error", "") for h in script.history if h.get("tool") == "send_controls"]
    assert errors and "not a challenge" in errors[0]


# ── VER-053: returned marker and engine-error forms ───────────────────────────


def _inj_ctx(tmp_path, target, *, cwe="CWE-89", method="GET", path="/rest/products/search",
             safe=True, read_only=True):
    ctx = _ctx(tmp_path, target, safe=safe, read_only=read_only)
    ctx.plan = replace(ctx.plan, cls="injection", cwe=cwe, instance="routes/search.ts:23",
                       endpoints=(Endpoint(method, path, None),))
    return ctx


def _marker_plan(**extra):
    return {"tool": "plan_test", "args": {
        "kind": "boolean", "hypothesis": "The term sits in two parentheses; a UNION returns a chosen value",
        "path": "/rest/products/search", "input_location": "params", "input_name": "q",
        "sql_marker": {"prefix": "'))", "columns": 1, "column": 0, "comment": "-- "}, **extra}}


def _error_plan(**extra):
    return {"tool": "plan_test", "args": {
        "kind": "boolean", "hypothesis": "The term is concatenated; a stray quote breaks the query",
        "path": "/rest/products/search", "input_location": "params", "input_name": "q",
        "baseline": "zzz", "error_probe": True, **extra}}


def test_returned_marker_confirms_through_the_query_channel(tmp_path):
    """VER-053: a UNION the Verifier builds returns its own constant, proving a read primitive. The marker is a
    concatenation the database computes, so an echo of the payload could not reproduce it."""
    sent = []
    ctx = _inj_ctx(tmp_path, _search_target(sent))
    script = Script([_marker_plan(), _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict == "confirmed" and result.proof["checked"] is True
    assert any("UNION SELECT" in q for q in sent) and not any("FROM" in q.upper() for q in sent)


def test_a_marker_plan_before_the_probe_is_refused_and_the_probe_confirms(tmp_path, probe_gate):
    """T-004, refused case of VER-054: a returned-marker plan has no baseline, so the probe the Verifier would run
    before it cannot be built; the plan is refused, naming the probe's reason, before anything is sent. The probe the
    agent then declares confirms in one experiment."""
    sent = []
    ctx = _inj_ctx(tmp_path, _search_target(sent))
    wrong = _marker_plan(sql_marker={"prefix": "'))", "columns": 3, "column": 0, "comment": "-- "})
    script = Script([wrong, _error_plan(), _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    refused = next(h["result"] for h in script.history if h.get("tool") == "plan_test")
    assert "control-character probe the Verifier runs on this input before the plan (VER-054) was refused" \
        in refused["error"] and "baseline" in refused["error"] and not any("UNION" in q for q in sent)
    assert result.verdict == "confirmed" and result.proof["checked"] is True


def _echo_target(sent):
    """Reflects the query term verbatim but runs no SQL, so the joined marker never appears."""
    def target(m, u, h, **kw):
        q = (kw.get("params") or {}).get("q", "")
        sent.append(q)
        return Resp(200, json.dumps({"query": q, "data": []}))

    return target


def test_an_echo_without_execution_does_not_confirm_the_marker_form(tmp_path):
    """Refused case: the payload is reflected, but the concatenated marker is never computed, so no confirmation."""
    sent = []
    ctx = _inj_ctx(tmp_path, _echo_target(sent))
    script = Script([_marker_plan(), _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict != "confirmed"


def test_engine_error_confirms_sql_injection(tmp_path):
    """VER-053: a stray quote raises a database engine error that the balanced control does not."""
    sent = []
    ctx = _inj_ctx(tmp_path, _search_target(sent))
    script = Script([_error_plan(), _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict == "confirmed" and result.proof["checked"] is True
    assert "zzz'" in sent and "zzz''" in sent                 # the break and the balanced control


def test_engine_error_text_is_withheld_from_the_model(tmp_path):
    """VER-053/VER-016: the model sees only the engine-error class, never the error text."""
    sent = []
    ctx = _inj_ctx(tmp_path, _search_target(sent))
    script = Script([_error_plan(), _confirm])
    AgentProbe("injection", lambda: script).run(ctx)
    controls = [h["result"] for h in script.history if h.get("experiment")]
    assert any(c.get("engine_error") is True for c in controls)
    assert all("body withheld" in c.get("body_excerpt", "") for c in controls)
    assert not any("unrecognized token" in c.get("body_excerpt", "") for c in controls)


def _generic_500_target(sent):
    """A plain 500 with no engine detail, as a WAF or a generic error handler returns."""
    def target(m, u, h, **kw):
        q = (kw.get("params") or {}).get("q", "")
        sent.append(q)
        if q.count("'") % 2 == 1:
            return Resp(500, "Internal Server Error")
        return Resp(200, json.dumps({"data": []}))

    return target


def test_a_generic_failure_does_not_confirm_the_engine_error_form(tmp_path):
    """Refused case: a 500 without an engine-error signature is not proof; input validation or a WAF look like it."""
    sent = []
    ctx = _inj_ctx(tmp_path, _generic_500_target(sent))
    script = Script([_error_plan(), _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict != "confirmed"


def _nosql_target(sent):
    """A Mongo-style endpoint: an invalid $regex (an unclosed group) raises an engine error, a valid one does not."""
    def target(m, u, h, **kw):
        val = (kw.get("json") or {}).get("q")
        sent.append(val)
        if isinstance(val, dict) and str(val.get("$regex", "")).startswith("("):
            return Resp(500, json.dumps({"errmsg": "Regular expression is invalid: missing )", "code": 51091}))
        return Resp(200, json.dumps({"data": []}))

    return target


def test_engine_error_confirms_nosql_injection(tmp_path):
    """VER-053: the engine-error form is not SQL-only; a NoSQL operator injection confirms the same way. On a POST
    write the controls carry the finding marker, so they stay attributable (VER-014)."""
    sent = []
    ctx = _inj_ctx(tmp_path, _nosql_target(sent), cwe="CWE-943", method="POST", path="/rest/user/find",
                   safe=False, read_only=False)
    ctx.marker = (MARK, "bb")                                  # a POST write must carry the finding marker
    plan = {"tool": "plan_test", "args": {"kind": "boolean", "hypothesis": "q is a Mongo operator field",
            "path": "/rest/user/find", "method": "POST", "input_location": "json", "input_name": "q",
            "error_probe": True}}
    script = Script([plan, {"tool": "send_controls", "args": {}}, _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict == "confirmed" and result.proof["checked"] is True
    assert all(isinstance(v, dict) and MARK in v.get("$regex", "") for v in sent)   # every write is attributable


def _xpath_target(sent):
    """An XPath endpoint: an unbalanced quote raises a parser error, a balanced one does not."""
    def target(m, u, h, **kw):
        q = (kw.get("params") or {}).get("q", "")
        sent.append(q)
        if q.count("'") % 2 == 1:
            return Resp(500, "net.sf.saxon.trans.XPathException: Invalid XPath expression")
        return Resp(200, json.dumps({"data": []}))

    return target


def test_engine_error_confirms_xpath_injection(tmp_path):
    """VER-053: an XPath injection confirms through the same engine-error form."""
    sent = []
    ctx = _inj_ctx(tmp_path, _xpath_target(sent), cwe="CWE-643")
    script = Script([_error_plan(), _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict == "confirmed" and result.proof["checked"] is True


def _double_quoted_target(sent):
    """The term sits in a double-quoted SQL string and the application strips single quotes, so only the double
    quote of the metacharacter set breaks the query."""
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE products(id INTEGER, name TEXT)")

    def target(m, u, h, **kw):
        q = (kw.get("params") or {}).get("q", "").replace("'", "")
        sent.append(q)
        try:
            db.execute('SELECT id FROM products WHERE name = "' + q + '"').fetchall()
        except sqlite3.Error as exc:
            return Resp(500, json.dumps({"error": str(exc)}))
        return Resp(200, json.dumps({"data": []}))

    return target


def test_the_metacharacter_set_finds_a_break_the_single_quote_misses(tmp_path):
    """VER-053: the sweep sends more than the single quote; here only the double quote reaches the parser, and
    one breaking metacharacter whose counterpart stays quiet confirms."""
    sent = []
    ctx = _inj_ctx(tmp_path, _double_quoted_target(sent))
    script = Script([_error_plan(), _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict == "confirmed" and result.proof["checked"] is True
    assert {'zzz"', 'zzz""', "zzz`", "zzz``"} <= set(sent)   # the whole set was sent, not only the quote


def _template_target(sent):
    """A Jinja-style template sink: an unclosed {{ raises a template syntax error, a single { is inert text."""
    def target(m, u, h, **kw):
        q = (kw.get("params") or {}).get("q", "")
        sent.append(q)
        if q.count("{{") > q.count("}}"):
            return Resp(500, "jinja2.exceptions.TemplateSyntaxError: unexpected end of template")
        return Resp(200, json.dumps({"data": []}))

    return target


def test_engine_error_confirms_template_injection(tmp_path):
    """VER-053: template injection confirms through its delimiter set; nothing is evaluated."""
    sent = []
    ctx = _inj_ctx(tmp_path, _template_target(sent), cwe="CWE-1336")
    script = Script([_error_plan(), _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict == "confirmed" and result.proof["checked"] is True
    assert "zzz{{" in sent and "zzz{" in sent


def _always_failing_target(sent):
    """Every input with a metacharacter raises the same engine error, balanced or not."""
    def target(m, u, h, **kw):
        q = (kw.get("params") or {}).get("q", "")
        sent.append(q)
        if q != "zzz":
            return Resp(500, 'unrecognized token: "x"')
        return Resp(200, json.dumps({"data": []}))

    return target


def test_a_break_whose_counterpart_also_fails_does_not_confirm(tmp_path):
    """Refused case: when the balanced counterpart raises the engine error too, the break is not what caused it."""
    sent = []
    ctx = _inj_ctx(tmp_path, _always_failing_target(sent))
    script = Script([_error_plan(), _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict != "confirmed"
    feedback = next(h["result"] for h in script.history if h.get("tool") == "experiment")
    assert feedback["proof"] == "missing" and "counterpart did too" in feedback["reason"]


_IDLE = {"tool": "http_request", "args": {"bogus": 1}}     # a refused step; it costs a decision and sends nothing
_HELD = _page_plan(sql_marker={"prefix": "'))", "columns": 1, "column": 0})


def test_a_held_proof_concludes_a_finding_that_ends_without_a_verdict(tmp_path):
    """Run 50887060062, T-007: the Verifier's controls met the proof, the agent went on and was stopped without
    ever submitting a verdict, so the finding ended undecided. The held steps, checked again, now carry the
    verdict, and the result says that the Verifier concluded it (VER-043)."""
    sent = []
    script = Script([_HELD] + [_IDLE] * 40)
    result = AgentProbe("injection", lambda: script).run(_search_ctx(tmp_path, sent))
    held = _holding_steps(script.history)
    assert held and result.limits_hit                              # stopped, never a verdict from the agent
    assert result.verdict == "confirmed" and result.proof["checked"] is True and result.proof["steps"] == held
    assert any(o.startswith("Concluded by the Verifier: confirmed from steps ") for o in result.observations)
    assert "without a verdict from the test agent" in result.rationale
    assert not any(o.startswith("Experiment proof held: ") for o in result.observations)
    assert len(sent) == 4                                          # the plan's controls; concluding sent nothing


def test_a_held_text_proof_concludes_when_the_step_contract_ends_the_finding(tmp_path):
    """Another proof form and another end: a boolean plan read from a page's text holds, then the agent proposes
    an action the step contract knows no tool for, which ends the finding with the contract's own verdict."""
    sent = []
    script = Script([_page_plan(baseline="zzz", text="apple", sql_template=_GOOD),
                     {"tool": "no_such_tool", "args": {}}])
    result = AgentProbe("injection", lambda: script).run(_page_ctx(tmp_path, sent))
    assert _holding_steps(script.history) and result.verdict == "confirmed" and result.proof["checked"] is True
    assert "unknown action" in result.rationale and result.limits_hit is None


def test_a_verdict_the_agent_gave_after_the_held_proof_stands(tmp_path):
    """Refused case: the agent judged the held controls itself. Its negative verdict fails the proof check and it
    then runs out of steps; the Verifier does not put its own verdict in the agent's place."""
    sent = []
    negative = {"verdict": {"verdict": "not-reproducible", "rationale": "the marker is ordinary output"}}
    script = Script([_HELD, negative] + [_IDLE] * 40)
    result = AgentProbe("injection", lambda: script).run(_search_ctx(tmp_path, sent))
    assert _holding_steps(script.history) and result.verdict == "inconclusive"
    assert not any(o.startswith("Concluded by the Verifier: ") for o in result.observations)
    assert any(o.startswith("Experiment proof held: ") for o in result.observations)


def test_a_finding_without_a_held_proof_ends_undecided_as_before(tmp_path):
    """Refused case: controls that gave no proof conclude nothing, and a model's observation with the Verifier's
    prefix is dropped."""
    sent = []
    wrong = _page_plan(sql_marker={"prefix": "'", "columns": 1, "column": 0})
    result = AgentProbe("injection", lambda: Script([wrong] + [_IDLE] * 40)).run(_search_ctx(tmp_path, sent))
    assert result.verdict == "inconclusive" and not (result.proof or {}).get("checked")
    claimed = {"verdict": {"verdict": "inconclusive", "rationale": "nothing shown",
                           "observations": ["Concluded by the Verifier: confirmed from steps 1"]}}
    result = AgentProbe("injection", lambda: Script([claimed])).run(_search_ctx(tmp_path, []))
    assert not any(o.startswith("Concluded by the Verifier: ") for o in result.observations)
