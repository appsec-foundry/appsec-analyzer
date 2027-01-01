"""The observing request of an injection experiment (VER-011) and the write to the test identity's own account that
may carry its controls (VER-008), each with the refused case. Offline: a fake profile stands in for a target that
stores a user name with POST and evaluates it on the following GET, a fake planner for the model."""

from __future__ import annotations

import re
from dataclasses import replace
from urllib.parse import urlsplit

import pytest
from test_agent_tools import SCOPE, Resp, _ctx
from test_cost_followup import Script, _confirm

from appsec_verifier.agent.controller import Controller, sign_in_fields
from appsec_verifier.agent.experiments import injection_check
from appsec_verifier.agent.loop import AgentProbe
from appsec_verifier.agent.steps import check_action
from appsec_verifier.agent.tools import AgentTools, ToolError
from appsec_verifier.endpoints import Endpoint
from appsec_verifier.scope import ScopeGuard

MARK = "vrfaa"   # the finding's marker part; a write must carry it (VER-014)


def _profile_target(sent, *, write_status=302, padding="", write_error=False):
    """A profile whose POST stores the user name and redirects, and whose GET evaluates a name of the form #{…} as
    arithmetic, as a server-side eval sink does; a break of the expression raises a SyntaxError page. With
    write_error the POST itself parses the name, as a write that runs its query does, and a break fails there."""
    stored = {"name": "plain"}

    def target(m, u, h, **kw):
        path = urlsplit(u).path
        sent.append((m, path, h.get("Authorization")))
        if path != "/profile":
            return Resp(404, "not found")
        if m == "POST":
            name = str((kw.get("data") or {}).get("username", ""))
            if write_error and any(d in name for d in ("${", "{{", "<%", "#{")):
                return Resp(500, "SyntaxError: Unexpected token")
            if write_status < 400:
                stored["name"] = str((kw.get("data") or {}).get("username", ""))
            reply = Resp(write_status, "")
            reply.headers = {"location": "/profile"}
            return reply
        expressions = re.findall(r"#\{([^}]*)\}", stored["name"])
        rest = re.sub(r"#\{[^}]*\}", "", stored["name"])
        if any(d in rest for d in ("${", "{{", "<%", "#{")) or not all(re.fullmatch(r"[\d+* ]+", e)
                                                                        for e in expressions):
            return Resp(500, "SyntaxError: Unexpected token")
        values = [str(eval(e)) for e in expressions]   # noqa: S307 (digits, + and * only)
        # With padding, a value that changes on every answer stands above the result, as a nonce or a time does.
        head = f'<meta name="request" content="{len(sent)}">\n{padding}' if padding else ""
        return Resp(200, f"{head}<p>Hello {' '.join(values) or stored['name']}</p>")

    return target


def _eval_ctx(tmp_path, sent, *, endpoints=(("POST", "/profile"), ("GET", "/profile")), **target):
    ctx = _ctx(tmp_path, _profile_target(sent, **target), safe=False, read_only=False)
    ctx.plan = replace(ctx.plan, cls="injection", cwe="CWE-95", instance="routes/userProfile.ts:65",
                       endpoints=tuple(Endpoint(m, p, None) for m, p in endpoints))
    ctx.marker = (MARK, "bb")
    return ctx


def _eval_plan(**extra):
    return {"tool": "plan_test", "args": {
        "kind": "boolean", "hypothesis": "The stored user name is evaluated when the profile is shown",
        "path": "/profile", "method": "POST", "input_location": "form", "input_name": "username",
        "baseline": f"{MARK}_plain", "expression_template": "#{ {{expression}} }", "role": "customer-a",
        "fixed": {"form": {"note": MARK}}, **extra}}


def test_an_observing_get_after_each_control_confirms_a_stored_evaluation(tmp_path):
    """T-008: the value is set with POST, which answers with a redirect, and evaluated on GET. Each control is sent
    with the POST and read with the GET right after it, as the same identity, and the proof reads the GET's
    answers."""
    sent = []
    ctx = _eval_ctx(tmp_path, sent)
    script = Script([_eval_plan(observe_path="/profile"), {"tool": "send_controls", "args": {}}, _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict == "confirmed" and result.proof["checked"] is True
    assert [m for m, _, _ in sent] == ["POST", "GET"] * 10
    assert {a for _, _, a in sent} == {"Bearer A"}
    labels = [h["control"] for h in script.history if h.get("experiment")]
    assert labels[:4] == ["baseline #1", "baseline #1, read", "true #1", "true #1, read"]


def test_without_an_observing_get_the_redirect_of_the_write_stops_the_controls(tmp_path):
    """Refused case: the same plan without observe_path reads the POST's redirect and stops at the first control,
    as in the measuring run, so nothing is confirmed."""
    sent = []
    ctx = _eval_ctx(tmp_path, sent)
    script = Script([_eval_plan(), {"tool": "send_controls", "args": {}}, _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict != "confirmed"
    assert sent == [("POST", "/profile", "Bearer A")]


def test_a_write_that_refuses_the_value_stops_the_controls_before_its_read(tmp_path):
    """Refused case: when the request that carries a control is refused (4xx), the value was not stored, so the GET
    would show an earlier one; the controls stop there and nothing is confirmed."""
    sent = []
    ctx = _eval_ctx(tmp_path, sent, write_status=400)
    script = Script([_eval_plan(observe_path="/profile"), {"tool": "send_controls", "args": {}}, _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict != "confirmed"
    assert sent == [("POST", "/profile", "Bearer A")]
    feedback = [h["result"] for h in script.history if h.get("tool") == "experiment"]
    assert feedback and feedback[-1]["failed_control"]["status"] == 400


def test_the_engine_error_probe_reads_the_error_on_the_observing_get(tmp_path):
    """VER-053 with VER-011: the break of the stored expression raises the evaluator's error only when the profile
    is shown, so the probe confirms through the GET after each control."""
    sent = []
    ctx = _eval_ctx(tmp_path, sent)
    plan = _eval_plan(observe_path="/profile", error_probe=True)
    del plan["args"]["expression_template"]
    script = Script([plan, {"tool": "send_controls", "args": {}}, _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict == "confirmed" and result.proof["checked"] is True
    reads = [h["result"].get("engine_error") for h in script.history if h.get("experiment")
             and h["args"].get("observing", "").startswith("break #{")]
    assert reads == [True, True]


def test_an_observed_probe_reads_the_engine_error_its_write_raises(tmp_path):
    """VER-011 with VER-053 and VER-054, as T-062 in runs 50826819920, 50864768635 and 50864788542: the write runs
    the interpreter itself, so the break fails at the write. That answer is the observation: the probe goes on,
    sends no GET for a control whose write stored nothing, and confirms with the write's steps."""
    sent = []
    ctx = _eval_ctx(tmp_path, sent, write_error=True)
    plan = _eval_plan(observe_path="/profile", error_probe=True)
    del plan["args"]["expression_template"]
    script = Script([plan, {"tool": "send_controls", "args": {}}, _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict == "confirmed" and result.proof["checked"] is True
    steps = [h for h in script.history if h.get("experiment")]
    breaks = [h for h in steps if str(h.get("control", "")).startswith("break #{")]
    assert [h["args"].get("method") for h in breaks] == ["POST", "POST"]          # no GET after a failed write
    assert all(h["result"]["status"] == 500 and h["result"]["engine_error"] is True for h in breaks)
    balances = [h for h in steps if str(h.get("control", "")).startswith("balance #{")]
    assert [h["args"].get("method") for h in balances] == ["POST", "GET"] * 2     # a stored value is still read
    assert "SyntaxError" not in str([h["result"] for h in script.history if h.get("tool") == "experiment"])


def test_an_observed_probe_whose_writes_fail_alike_confirms_nothing(tmp_path):
    """Refused case: a write that fails for the break and for its balanced counterpart alike, without an engine
    error, shows a broken request and no injection; the probe runs to its end and nothing is confirmed."""
    sent = []
    ctx = _eval_ctx(tmp_path, sent, write_status=500)
    plan = _eval_plan(observe_path="/profile", error_probe=True)
    del plan["args"]["expression_template"]
    script = Script([plan, {"tool": "send_controls", "args": {}}, _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict != "confirmed"
    assert sent and {m for m, _, _ in sent} == {"POST"}
    feedback = [h["result"] for h in script.history if h.get("tool") == "experiment"]
    assert feedback[-1]["proof"] == "missing" and "no syntax-breaking metacharacter" in feedback[-1]["reason"]


def test_a_boolean_plan_still_stops_at_a_write_that_fails(tmp_path):
    """Refused case, the differing form: for a plan with a template a failed write stored nothing, so the controls
    stop there as before and the feedback names the template."""
    from appsec_verifier.agent.experiments import _stopped_feedback, carrier_stops

    assert carrier_stops({"expression_template": "#{ {{expression}} }", "observe_path": "/p"}, {"status": 500})
    assert not carrier_stops({"error_probe": True, "observe_path": "/p"}, {"status": 500})
    assert carrier_stops({"error_probe": True, "observe_path": "/p"}, {"error": "no answer"})
    history = [{"tool": "http_request", "args": {}, "control": "true #1"}]
    stop = {"step": 1, "kind": "server-error", "result": {"status": 500, "engine_error": False}}
    fact, _, failed = _stopped_feedback(None, {"sql_template": "1 AND {{predicate}}"}, stop, history)
    assert "does not form a valid statement" in fact and failed["template"] is True


def _echo_target(sent):
    """A profile whose POST evaluates the name and shows the result in its own answer, while the page read
    afterwards shows nothing of it: the place the agent named for the observation is the wrong one."""
    def target(m, u, h, **kw):
        sent.append((m, urlsplit(u).path, h.get("Authorization")))
        if m != "POST":
            return Resp(200, "<p>Profile</p>")
        name = str((kw.get("data") or {}).get("username", ""))
        values = [str(eval(e)) for e in re.findall(r"#\{([\d+* ]+)\}", name)]   # noqa: S307 (digits, + and * only)
        return Resp(200, f"<p>Saved {' '.join(values) or 'it'}</p>")
    return target


def test_the_observation_of_a_completed_experiment_moves_to_the_writes_answers_without_requests(tmp_path):
    """VER-011 with VER-055: the agent named a GET, but the computed result stands in the write's own answer.
    Moving the observation there rechecks the recorded controls, sends nothing, and confirms."""
    sent = []
    ctx = _ctx(tmp_path, _echo_target(sent), safe=False, read_only=False)
    ctx.plan = replace(ctx.plan, cls="injection", cwe="CWE-95", instance="routes/userProfile.ts:65",
                       endpoints=(Endpoint("POST", "/profile", None), Endpoint("GET", "/profile", None)))
    ctx.marker = (MARK, "bb")
    script = Script([_eval_plan(observe_path="/profile"), {"tool": "send_controls", "args": {}},
                     {"tool": "revise_observation", "args": {"plan_step": 1, "text": "Saved", "answers": "write"}},
                     _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    feedback = [h["result"] for h in script.history if h.get("tool") == "experiment"]
    assert feedback[0]["proof"] == "missing" and "answers write" in feedback[0]["next"]
    assert feedback[-1]["proof"] == "holds"
    assert len(sent) == 20                                        # the correction sent nothing
    assert result.verdict == "confirmed" and result.proof["checked"] is True


def test_the_writes_answers_are_read_only_for_an_experiment_with_an_observing_get(tmp_path):
    """Refused case: a plan without observe_path already reads its own answers, so answers write is refused, and
    nothing but write is accepted there."""
    sent = []
    ctx = _eval_ctx(tmp_path, sent)
    tools = AgentTools(ctx)
    ctx.accepted_plans = {1: {"kind": "boolean", "text": "x", "path": "/profile", "method": "POST"}}
    with pytest.raises(ToolError, match="applies to an experiment with observe_path"):
        tools.revise_observation(plan_step=1, text="Saved", answers="write")
    with pytest.raises(ToolError, match="exactly one of text or pointer"):
        tools.revise_observation(plan_step=1, text="Saved", answers="read")
    assert sent == []


@pytest.mark.parametrize("extra, message", [
    ({"method": "GET", "input_location": "params"}, "on a write"),            # a read shows its own answer
    ({"observe_path": "/users/:id"}, "one concrete GET path"),
    ({"observe_path": "/profile?tab=1"}, "one concrete GET path"),
    ({"observe_path": "/profile", "auth_artifact": True, "pointer": "/token"}, "without auth_artifact"),
])
def test_an_observing_get_is_refused_where_it_does_not_apply(tmp_path, extra, message):
    """Refused cases: observe_path belongs to a boolean injection experiment on a write whose controls the
    Verifier generates, and names one concrete GET path."""
    ctx = _eval_ctx(tmp_path, [])
    plan = {**_eval_plan(observe_path="/profile")["args"], **extra}
    with pytest.raises(ToolError, match=message):
        AgentTools(ctx).plan_test(**plan)


def test_an_observing_get_outside_the_scope_is_refused(tmp_path):
    ctx = _eval_ctx(tmp_path, [])
    ctx.guard = ScopeGuard({**SCOPE, "path_prefixes": ["/profile"]})
    with pytest.raises(ToolError, match="out of scope"):
        AgentTools(ctx).plan_test(**_eval_plan(observe_path="/admin")["args"])


def test_only_the_verifier_sends_an_observing_get(tmp_path):
    """Refused case: the agent's step schema has no observing argument, and the tool and the controller admit one
    only for the accepted plan's observe_path."""
    action = check_action({"tool": "http_request", "args": {"path": "/profile", "observing": "true #1"}})
    assert "refused" in action
    ctx = _eval_ctx(tmp_path, [])
    with pytest.raises(ToolError, match="observe_path"):
        AgentTools(ctx).http_request(path="/profile", observing="true #1")
    controller = Controller(ctx)
    with pytest.raises(ToolError, match="observe_path"):
        controller.before("http_request", {"method": "GET", "path": "/profile", "observing": "true #1"})


def test_the_proof_reads_an_observing_get_only_right_after_its_control(tmp_path):
    """Refused case: an observing GET's answer counts for the control it directly follows; cited alone, the GETs
    belong to no control."""
    sent = []
    ctx = _eval_ctx(tmp_path, sent)
    script = Script([_eval_plan(observe_path="/profile"), {"tool": "send_controls", "args": {}}, _confirm])
    AgentProbe("injection", lambda: script).run(ctx)
    history = script.history
    controls = [n for n, h in enumerate(history, 1) if h.get("experiment")]
    reads = [n for n in controls if history[n - 1]["args"].get("observing")]
    assert injection_check(ctx, history, controls) is None
    assert "right after its control" in injection_check(ctx, history, reads)


# ── VER-008: a write to the test identity's own account carries the controls ──────────────────────────────────


SERVER = "import { updateUserProfile } from './routes/updateUserProfile'\napp.post('/profile', updateUserProfile())\n"


def _stored_ctx(tmp_path, sent, **target):
    """T-035, T-050: the finding names only the GET that evaluates the stored name; another file declares the POST
    that stores it."""
    ctx = _eval_ctx(tmp_path, sent, endpoints=(("GET", "/profile"),), **target)
    (tmp_path / "server.ts").write_text(SERVER)
    return ctx


_DERIVE = [{"tool": "read_source", "args": {"path": "server.ts"}},
           {"tool": "derive_request", "args": {"evidence_step": 1, "method": "POST", "path": "/profile",
                                               "inputs": [{"location": "form", "name": "username"}],
                                               "reason": "The POST stores the user name the profile evaluates"}}]


def test_the_write_to_the_own_account_carries_the_controls_its_get_shows(tmp_path):
    """VER-008 with VER-011: the derived POST another file declares stores the value in the test identity's own
    profile; with observe_path it carries the controls, each followed by the finding's GET, and is no longer
    limited to one send."""
    sent = []
    ctx = _stored_ctx(tmp_path, sent)
    script = Script([*_DERIVE, _eval_plan(observe_path="/profile"), {"tool": "send_controls", "args": {}}, _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict == "confirmed" and result.proof["checked"] is True
    assert [m for m, _, _ in sent] == ["POST", "GET"] * 10


def test_without_an_observing_get_the_own_account_write_backs_no_plan(tmp_path):
    """Refused case: without observe_path the derived POST stays preparation, sent once and backing no plan."""
    sent = []
    ctx = _stored_ctx(tmp_path, sent)
    script = Script([*_DERIVE, _eval_plan(), {"tool": "send_controls", "args": {}}])
    AgentProbe("injection", lambda: script).run(ctx)
    errors = [h["result"].get("error", "") for h in script.history if h.get("tool") == "plan_test"]
    assert errors and "only with observe_path" in errors[0]
    assert sent == []


@pytest.mark.parametrize("name", ["email", "password", "newPassword", "login"])
def test_the_own_account_write_never_changes_a_sign_in_field(tmp_path, name):
    """Refused case: a field the sign-in uses, by its name or as the run's form login named it, is not changed, so
    the test identity keeps its session."""
    ctx = _stored_ctx(tmp_path, [])
    ctx.identities[0]["auth"] = {**ctx.identities[0].get("auth", {}), "username_field": "login"}
    tools, controller = AgentTools(ctx), Controller(ctx)
    ctx.agent_history = [{"tool": "read_source", "args": {"path": "server.ts"},
                          "result": {"text": SERVER, "start_line": 1}}]
    tools.derive_request(evidence_step=1, method="POST", path="/profile",
                         inputs=[{"location": "form", "name": name}], reason="The POST stores the account's fields")
    plan = {**_eval_plan(observe_path="/profile", input_name=name)["args"]}
    with pytest.raises(ToolError, match="sign-in uses"):
        controller.before("plan_test", plan)
    with pytest.raises(ToolError, match="sign-in uses"):
        controller.before("plan_test", {**_eval_plan(observe_path="/profile")["args"],
                                        "fixed": {"form": {"note": MARK, name: "x"}}})


def test_sign_in_fields_are_the_form_logins_fields():
    idents = [{"role": "a", "method": "form", "auth": {"username_field": "Email", "password_field": "pw"}},
              {"role": "b", "method": "bearer", "auth": {"token_env": "T"}}]
    assert sign_in_fields(idents) == {"email", "pw"}


def test_another_class_gets_no_own_account_carrier(tmp_path):
    """Refused case: only an injection plan carries its controls in the derived write; for XSS it stays the one
    preparation request that creates the test's own record."""
    ctx = _stored_ctx(tmp_path, [])
    ctx.plan = replace(ctx.plan, cls="xss", cwe="CWE-79")
    ctx.agent_history = [{"tool": "read_source", "args": {"path": "server.ts"},
                          "result": {"text": SERVER, "start_line": 1}}]
    AgentTools(ctx).derive_request(evidence_step=1, method="POST", path="/profile",
                                   inputs=[{"location": "form", "name": "username"}], reason="It stores the name")
    with pytest.raises(ToolError, match="no test plan"):
        Controller(ctx).before("plan_test", {**_eval_plan(observe_path="/profile")["args"]})


FILLER = "".join(f"// line {n}\n" for n in range(300))   # imports far above the registrations, as in server.ts


def test_a_handler_file_names_the_file_that_registers_its_post(tmp_path):
    """T-050 (run 50746235456): after the finding's file the agent read the handler that stores the user name, which
    declares no route, and cited it for POST /profile. The refusal names the line of the file that registers that
    handler; cited in turn, that file supplies the write to the own account, and the plan confirms through the
    observing GET."""
    sent = []
    ctx = _eval_ctx(tmp_path, sent, endpoints=(("GET", "/profile"),))
    (tmp_path / "routes").mkdir(exist_ok=True)
    finding = "export function getUserProfile () {\n  return (req, res) => res.send(eval(req.user.username))\n}\n"
    handler = ("export function updateUserProfile () {\n"
               "  return (req, res) => user.update({ username: req.body.username })\n}\n")
    (tmp_path / "routes" / "userProfile.ts").write_text(finding)
    (tmp_path / "routes" / "updateUserProfile.ts").write_text(handler)
    (tmp_path / "server.ts").write_text(
        "import { getUserProfile } from './routes/userProfile'\n"
        "import { updateUserProfile } from './routes/updateUserProfile'\n" + FILLER
        + "app.get('/profile', getUserProfile())\napp.post('/profile', updateUserProfile())\n")
    derive = {"tool": "derive_request", "args": {"method": "POST", "path": "/profile",
                                                 "inputs": [{"location": "form", "name": "username"}],
                                                 "reason": "The POST stores the user name the profile evaluates"}}
    script = Script([{"tool": "read_source", "args": {"path": "routes/userProfile.ts"}},
                     {"tool": "read_source", "args": {"path": "routes/updateUserProfile.ts"}},
                     {**derive, "args": {**derive["args"], "evidence_step": 2}},
                     {"tool": "read_source", "args": {"path": "server.ts", "around_line": 304}},
                     {**derive, "args": {**derive["args"], "evidence_step": 4}},
                     _eval_plan(observe_path="/profile"), {"tool": "send_controls", "args": {}}, _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    refusal = script.history[2]["result"]["error"]
    assert "shows no POST request to this path; server.ts:304 registers this POST request for a handler of " \
           "routes/updateUserProfile.ts: read it with read_source around_line" in refusal
    assert script.history[4]["result"]["request"]["own_record"]
    assert result.verdict == "confirmed" and result.proof["checked"] is True
    assert [m for m, _, _ in sent] == ["POST", "GET"] * 10


def test_a_file_that_also_registers_the_findings_handler_still_supplies_the_own_account_write(tmp_path):
    """VER-008: the write is declared outside the finding's file. Where the window the agent read shows that file
    also registering the finding's GET, the write keeps the fields the own-account write may name, as it does when
    the window shows only the POST; without those fields it is derived as a request of the finding's own route."""
    ctx = _stored_ctx(tmp_path, [])
    server = ("import { getUserProfile } from './routes/userProfile'\n" + SERVER
              + "app.get('/profile', getUserProfile())\n")
    finding = "export function getUserProfile () { return (req, res) => res.send(eval(req.user.username)) }\n"
    ctx.agent_history = [{"tool": "read_source", "args": {"path": "routes/userProfile.ts"},
                          "result": {"text": finding, "start_line": 1}},
                         {"tool": "read_source", "args": {"path": "server.ts"},
                          "result": {"text": server, "start_line": 1}}]
    tools = AgentTools(ctx)
    plain = tools.derive_request(evidence_step=2, method="POST", path="/profile", inputs=[],
                                 reason="The POST stores the account's fields")["request"]
    assert not plain.get("own_record")
    own = tools.derive_request(evidence_step=2, method="POST", path="/profile",
                               inputs=[{"location": "form", "name": "username"}],
                               reason="The POST stores the user name the profile evaluates")["request"]
    assert own["own_record"] and own["source_file"] == "server.ts"
    Controller(ctx).before("plan_test", {**_eval_plan(observe_path="/profile")["args"]})


def test_a_write_plan_whose_controls_carry_no_marker_is_refused_before_it_is_accepted(tmp_path):
    """T-050 (run 50750327209): the expression plan on the profile write was accepted, but its true and false controls
    carried no finding marker, so each was refused when sent and the finding ran out of steps. The plan is refused at
    once and says where the marker can go; with it in a fixed field or in the template outside the placeholder it is
    accepted."""
    ctx = _eval_ctx(tmp_path, [])
    unmarked = {**_eval_plan(observe_path="/profile")["args"], "fixed": {}}
    with pytest.raises(ToolError, match=r"every control must carry the finding marker vrfaa \(VER-014\), and the "
                                        r"generated controls positive, negative.* would not: put it in a fixed field"):
        AgentTools(ctx).plan_test(**unmarked)
    for marked in ({**unmarked, "fixed": {"form": {"note": f"{MARK} test"}}},
                   {**unmarked, "expression_template": MARK + "#{ {{expression}} }"}):
        assert AgentTools(_eval_ctx(tmp_path, [])).plan_test(**marked)["accepted"]


def test_the_marker_rule_of_a_plan_holds_for_every_control_form():
    from appsec_verifier.agent.tools import unmarked_controls

    sql = {"kind": "boolean", "method": "POST", "path": "/api/search", "input_location": "json", "input_name": "q",
           "baseline": "vrfaa", "sql_template": "x' OR {{predicate}} -- ",
           "positive": "x' OR 1=1 -- ", "negative": "x' OR 1=2 -- "}      # as generated from the template
    assert unmarked_controls(sql, "vrfaa") == ["positive", "negative"]
    own = {k: v for k, v in sql.items() if k != "sql_template"}
    assert unmarked_controls(own, "vrfaa") == []      # the agent's own values are never sent on a write (VER-011)
    assert unmarked_controls({**sql, "fixed": {"json": {"meta": {"tag": "vrfaa"}}}}, "vrfaa") == []
    assert unmarked_controls({**sql, "path": "/api/search/vrfaa"}, "vrfaa") == []
    assert unmarked_controls({**sql, "method": "GET"}, "vrfaa") == []       # a read carries no marker
    assert unmarked_controls(sql, "vrfaa", [{"method": "POST", "path": "/api/search"}]) == []   # a test resource


def test_the_verifier_runs_the_probe_before_the_first_plan_on_a_write_input(tmp_path, probe_gate):
    """VER-054, as T-050 needed in run 50752458559: the expression plan on the profile write is not refused for the
    probe. In the same decision the Verifier runs the probe on that input, each control followed by the observing GET,
    then accepts the declared plan; its controls follow on send_controls and confirm."""
    sent = []
    ctx = _eval_ctx(tmp_path, sent)
    script = Script([_eval_plan(observe_path="/profile"), {"tool": "send_controls", "args": {}}, _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    plans = [h for h in script.history if h.get("tool") == "plan_test"]
    assert [p["args"].get("error_probe") for p in plans] == [True, None] and plans[1]["result"]["accepted"]
    assert plans[0]["args"]["observe_path"] == "/profile" and plans[0]["args"]["fixed"] == {"form": {"note": MARK}}
    assert result.verdict == "confirmed"
    first, second = (script.history.index(p) for p in plans)        # no step of the agent between them
    assert all(h.get("tool") in ("http_request", "experiment") for h in script.history[first + 1:second])
    probe_requests = len(sent) - 20                     # the declared plan's ten controls, each with its GET
    assert probe_requests > 0 and [m for m, _, _ in sent[:probe_requests]] == ["POST", "GET"] * (probe_requests // 2)


def test_a_probe_the_mode_does_not_allow_refuses_the_plan_and_sends_nothing(tmp_path, probe_gate):
    """Refused case: in safe mode the probe on a write cannot run, so the declared plan is refused with the probe's
    reason and nothing reaches the target; the same holds where the probe's controls would carry no marker and its
    baseline is no text the Verifier could put the marker before."""
    sent = []
    ctx = _eval_ctx(tmp_path, sent)
    ctx.safe = ctx.read_only = True
    script = Script([_eval_plan(observe_path="/profile")])
    AgentProbe("injection", lambda: script).run(ctx)
    refused = next(h["result"] for h in script.history if h.get("tool") == "plan_test")
    assert "probe the Verifier runs on this input before the plan (VER-054) was refused" in refused["error"]
    assert sent == []
    ctx = _eval_ctx(tmp_path, sent)
    unmarked = {**_eval_plan(observe_path="/profile")["args"], "fixed": {}, "baseline": 7}
    script = Script([{"tool": "plan_test", "args": unmarked}])
    AgentProbe("injection", lambda: script).run(ctx)
    refused = next(h["result"] for h in script.history if h.get("tool") == "plan_test")
    assert "was refused" in refused["error"] and "finding marker" in refused["error"] and sent == []


def test_the_own_account_write_needs_the_identity_whose_account_it_changes(tmp_path):
    """Refused case, as T-035 in run 50758954267: the plan on the derived own-account POST named no role, so the
    probe's writes went out without a session and the target refused them. Without an identity there is no own
    account, so the plan is refused and names the run's normal identities; with one it is accepted."""
    ctx = _stored_ctx(tmp_path, [])
    ctx.agent_history = [{"tool": "read_source", "args": {"path": "server.ts"},
                          "result": {"text": SERVER, "start_line": 1}}]
    AgentTools(ctx).derive_request(evidence_step=1, method="POST", path="/profile",
                                   inputs=[{"location": "form", "name": "username"}], reason="It stores the name")
    plan = _eval_plan(observe_path="/profile")["args"]
    controller = Controller(ctx)
    with pytest.raises(ToolError, match=r"needs that identity: set role to one of customer-a"):
        controller.before("plan_test", {k: v for k, v in plan.items() if k != "role"})
    controller.before("plan_test", plan)


def _registered_ctx(tmp_path, sent, **target):
    """T-035 (run 50764095912): the finding names only the GET that evaluates the stored name; a handler file stores
    it, and server.ts, far below its imports, registers that handler for POST /profile. Nothing is derived yet."""
    ctx = _eval_ctx(tmp_path, sent, endpoints=(("GET", "/profile"),), **target)
    (tmp_path / "routes").mkdir(exist_ok=True)
    (tmp_path / "routes" / "updateUserProfile.ts").write_text(
        "export function updateUserProfile () {\n"
        "  return (req, res) => user.update({ username: req.body.username })\n}\n")
    (tmp_path / "frontend.ts").write_text("this.http.get('/profile')\n")      # a read of the path, no POST
    (tmp_path / "server.ts").write_text(
        "import { updateUserProfile } from './routes/updateUserProfile'\n" + FILLER
        + "app.post('/profile', updateUserProfile())\n")
    return ctx


def test_the_verifier_derives_the_own_account_write_a_plan_names(tmp_path, probe_gate):
    """VER-008, as T-035 needed in run 50764095912: the agent's first step is the plan on POST /profile, which the
    finding has not derived. The Verifier derives it from the line of server.ts that declares it, runs the probe and
    accepts the plan, which names where the write came from; the controls confirm through the observing GET."""
    sent = []
    ctx = _registered_ctx(tmp_path, sent)
    script = Script([_eval_plan(observe_path="/profile"), {"tool": "send_controls", "args": {}}, _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict == "confirmed" and result.proof["checked"] is True
    derived = [r for r in ctx.derived_requests if r.get("for_plan")]
    assert len(derived) == 1 and derived[0]["source_file"] == "server.ts" and derived[0]["source_line"] == 302
    assert derived[0]["own_record"] and derived[0]["evidence_step"] is None
    probe = next(h for h in script.history if h.get("tool") == "plan_test")
    assert "POST /profile derived by the Verifier: server.ts:302 declares it" in probe["result"]["note"]
    assert any("Derived request: POST /profile, resolved from the source for the plan that names it" in o
               for o in result.observations)


def test_another_framework_declares_the_own_account_write_a_plan_names(tmp_path):
    """The same for a Flask view whose route the decorator declares with its methods: no route or file name of one
    target is assumed."""
    ctx = _eval_ctx(tmp_path, [], endpoints=(("GET", "/account/settings"),))
    ctx.plan = replace(ctx.plan, instance="app/views.py:12")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "views.py").write_text(
        "@bp.route('/account/settings', methods=['GET', 'POST'])\ndef settings():\n"
        "    current_user.nickname = request.form['nickname']\n")
    plan = {**_eval_plan(observe_path="/account/settings")["args"], "path": "/account/settings",
            "input_name": "nickname"}
    controller = Controller(ctx)
    controller.before("plan_test", plan)
    (derived,) = [r for r in ctx.derived_requests if r.get("for_plan")]
    assert (derived["source_file"], derived["source_line"]) == ("app/views.py", 1)
    assert AgentTools(ctx).plan_test(**plan)["accepted"]


@pytest.mark.parametrize("change, message", [
    (lambda ctx, plan: setattr(ctx, "source", None), "can be evidenced: read_source"),       # no source checkout
    (lambda ctx, plan: plan.pop("observe_path"), "no matching route"),                       # not the carrier
    (lambda ctx, plan: plan.update(input_location="query"), "no matching route"),           # steers, not stored
    (lambda ctx, plan: plan.update(path="/profile/7", observe_path="/profile/7"), "no matching route"),   # a record
    (lambda ctx, plan: plan.update(path="/settings", observe_path="/profile"), "can be evidenced"),  # undeclared
    (lambda ctx, plan: plan.pop("role"), "needs that identity"),
    (lambda ctx, plan: plan.update(input_name="password"), "sign-in uses"),
])
def test_a_plan_whose_write_the_verifier_may_not_derive_is_refused_as_before(tmp_path, change, message):
    """Refused cases: without a source checkout, without the observing GET, for an input that is no body field, a
    POST to a record, a path no file declares, a plan without an identity or on a sign-in field, nothing is
    derived and the plan is refused."""
    ctx = _registered_ctx(tmp_path, [])
    plan = {**_eval_plan(observe_path="/profile")["args"]}
    change(ctx, plan)
    with pytest.raises(ToolError, match=message):
        Controller(ctx).before("plan_test", plan)
    assert not getattr(ctx, "derived_requests", [])


def test_the_derivation_for_a_plan_keeps_the_class_mode_and_allowance_rules(tmp_path):
    """Refused cases: another class derives no carrier for a plan; in read-only mode the write is refused for the
    mode; once the finding's own record is derived, no second one is derived for a plan."""
    ctx = _registered_ctx(tmp_path, [])
    ctx.plan = replace(ctx.plan, cls="xss", cwe="CWE-79")
    with pytest.raises(ToolError, match="no matching route"):
        Controller(ctx).before("plan_test", {**_eval_plan(observe_path="/profile")["args"]})
    ctx = _registered_ctx(tmp_path, [])
    ctx.safe = ctx.read_only = True
    with pytest.raises(ToolError, match="safe/read-only mode"):
        Controller(ctx).before("plan_test", {**_eval_plan(observe_path="/profile")["args"]})
    ctx = _registered_ctx(tmp_path, [])
    ctx.derived_requests = [{"method": "POST", "path": "/notes", "inputs": [], "own_record": True}]
    with pytest.raises(ToolError, match="no matching route"):
        Controller(ctx).before("plan_test", {**_eval_plan(observe_path="/profile")["args"]})
    assert len(ctx.derived_requests) == 1


STYLES = "<style>\n" + "".join(f".field-{n} {{ margin: {n}px; }}\n" for n in range(200)) + "</style>\n"


def test_the_proof_image_of_an_observed_experiment_shows_the_computed_result_on_its_get(tmp_path):
    """T-008, T-050, T-035 (run 50784482111): the computed result stood far down the profile page, and every shown
    answer began at the page's first character, so neither the report, the image nor the excerpts the test agent
    could quote reached it; the write that carried the control was said to lack the result, which only the GET can
    show. Each observing GET is now shown, as the control it reads back, from where the proof found its result, and
    the record the agent presents from holds that result."""
    from types import SimpleNamespace

    from appsec_verifier.verify import presentation as pres
    from appsec_verifier.verify.poc import _proof_observation, step_roles

    ctx = _eval_ctx(tmp_path, [], padding=STYLES)
    assert len(STYLES) > 3000
    script = Script([_eval_plan(observe_path="/profile"), {"tool": "send_controls", "args": {}}, _confirm])
    result = AgentProbe("injection", lambda: script).run(ctx)
    assert result.verdict == "confirmed"
    history = script.history
    plan = ctx.accepted_plans[max(ctx.accepted_plans)]
    expected = plan["expected_values"]
    shown = {s["step"]: s for s in result.poc["shown"]}
    gets = [n for n in shown if (history[n - 1].get("args") or {}).get("observing") is not None]
    posts = [n for n in shown if (history[n - 1].get("args") or {}).get("method") == "POST"]
    assert gets and posts
    def result_of(n):          # the computed result of the control the GET reads back; none for the baseline
        sent = (history[n - 2]["args"].get("form") or {}).get("username")
        return next((expected[g] for g in expected if plan.get(g) == sent), None)

    assert any(result_of(n) is not None for n in gets)
    assert all(f"Hello {result_of(n)}" in shown[n]["response"] for n in gets if result_of(n) is not None)
    assert all(shown[n]["role_label"].endswith(", read with /profile") for n in gets)
    for n in posts:
        assert "computed result" not in " ".join(shown[n].get("facts", []))
    sent = ctx.represent.args[2]          # the recorded steps the loop kept for the presentation (agent/loop.py)
    recorded = {s["step"]: s["entries"][-1] for s in sent}
    assert all(_proof_observation(ctx, history, n, recorded[n])[:2] == ("result_returned", True) for n in gets
               if result_of(n) is not None)
    assert all(_proof_observation(ctx, history, n, recorded[n]) is None for n in posts)
    roles = step_roles(ctx, history, [(n, recorded[n]) for n in gets + posts])
    assert all(roles[n][1].endswith(", read with /profile") for n in gets)
    assert not any(roles[n][1].endswith("/profile") for n in posts)
    record = pres.repair_context(ctx, history, sent, SimpleNamespace(verdict="confirmed", proof=result.proof), [])
    excerpts = {i["step"]: i.get("body_excerpt", "") for i in record["recorded_evidence"]}
    assert all(f"Hello {result_of(n)}" in excerpts[n] for n in gets if result_of(n) is not None)


def test_a_marker_directly_before_the_computed_result_does_not_hide_it(tmp_path):
    """VER-055 with VER-014, as T-008 in run 50877623864: the marker ended in a digit and stood directly before the
    evaluator's syntax, so the page showed it joined to the computed result. The Verifier's own marker is no part
    of that number, so the plan confirms wherever the agent put the marker."""
    from appsec_verifier.agent.experiments import shows_number

    digits = "vrf3f56e271"
    for template in (digits + "#{ {{expression}} }", digits + "_#{ {{expression}} }"):
        sent = []
        ctx = _eval_ctx(tmp_path, sent)
        ctx.marker = (digits, "bb")
        plan = _eval_plan(observe_path="/profile", baseline=f"{digits}_plain", fixed={},
                          expression_template=template)
        script = Script([plan, {"tool": "send_controls", "args": {}}, _confirm])
        result = AgentProbe("injection", lambda s=script: s).run(ctx)
        assert result.verdict == "confirmed" and result.proof["checked"] is True, template
    page = f"<p>Hello {digits}45707739</p>"
    assert shows_number(page, 45707739, (digits + "bb", digits))


def test_only_the_verifiers_own_marker_bounds_a_computed_result():
    """Refused case: a result inside a longer number is still none, whatever stands before it: other digits, a
    marker of another finding, or the marker with further digits after it; and a result followed by a digit."""
    from appsec_verifier.agent.experiments import shows_number

    own = ("vrf3f56e271bb", "vrf3f56e271")
    for page in ("total 945707739", "id vrf9999999945707739", "vrf3f56e271 945707739", "vrf3f56e271457077391",
                 "vrf3f56e271945707739"):
        assert not shows_number(page, 45707739, own), page
    assert not shows_number("vrf3f56e27145707739", 45707739)          # without the marker, as before


def test_a_plan_s_template_marker_and_fixed_mistakes_are_named_in_one_refusal(tmp_path):
    """T-050 (run 50784482111) lost three decisions to three refusals of one plan, each named only after the one
    before was fixed: fixed set the injected input, the template had no {{expression}} placeholder, and no control
    carried the marker. All three are named at once; the marker alone is still named after the controls are
    generated, with the controls that lack it."""
    ctx = _eval_ctx(tmp_path, [])
    wrong = {**_eval_plan(observe_path="/profile")["args"], "expression_template": "#{ 2*3 }",
             "fixed": {"form": {"username": "x"}}}
    with pytest.raises(ToolError) as refused:
        AgentTools(ctx).plan_test(**wrong)
    text = str(refused.value)
    assert "fixed must not set the injected input" in text
    assert "exactly one {{expression}} placeholder" in text
    assert "must carry the finding marker vrfaa (VER-014): put it in a fixed field" in text
    with pytest.raises(ToolError) as refused:        # the template alone, with the marker given: only the template
        AgentTools(_eval_ctx(tmp_path, [])).plan_test(**{**wrong, "fixed": {"form": {"note": MARK}}})
    assert "placeholder" in str(refused.value) and "marker" not in str(refused.value)
    with pytest.raises(ToolError, match=r"and the generated controls positive, negative.* would not"):
        AgentTools(_eval_ctx(tmp_path, [])).plan_test(**{**wrong, "expression_template": "#{ {{expression}} }",
                                                        "fixed": {}})


def test_a_refused_probe_also_names_what_the_declared_plan_would_be_refused_for(tmp_path, probe_gate):
    """VER-054: the probe the Verifier runs first takes the plan's fixed values, so a fixed injected input refused
    the probe before the plan itself was checked. The refusal now also names the declared plan's template and marker
    mistakes, and nothing is sent."""
    sent = []
    ctx = _eval_ctx(tmp_path, sent)
    wrong = {**_eval_plan(observe_path="/profile")["args"], "expression_template": "#{ 2*3 }",
             "fixed": {"form": {"username": "x"}}}
    script = Script([{"tool": "plan_test", "args": wrong}])
    AgentProbe("injection", lambda: script).run(ctx)
    refused = next(h["result"]["error"] for h in script.history if h.get("tool") == "plan_test")
    assert "probe the Verifier runs on this input before the plan (VER-054) was refused" in refused
    assert "fixed must not set the injected input" in refused
    assert "the declared plan also: expression proof needs exactly one {{expression}} placeholder" in refused
    assert refused.count("finding marker") == 1 and sent == []


def test_the_verifier_puts_the_marker_before_the_baseline_of_a_probe_on_a_write(tmp_path, probe_gate):
    """VER-054 with VER-014, as T-035 in runs 50882236470 and 50887060062: the declared plan carried the marker in
    its template, but the probe the Verifier runs first has no template, so its controls carried none; the probe
    was refused until the agent moved the marker, and no wording of that refusal worked. The Verifier now puts the
    marker before the probe's text baseline itself, so the probe runs and the declared plan after it. A request
    that already carries the marker is left as declared. Refused as before: a baseline that is no text; a NoSQL
    JSON input's breaks are operator objects, so only a fixed field is named there, while a $where string or path
    input appends to a baseline; a plan with a template keeps its own advice."""
    from appsec_verifier.agent.tools import _marker_place

    def probe_of(script):
        return next(h for h in script.history if h.get("tool") == "plan_test" and h["args"].get("error_probe"))

    sent = []
    plan = {**_eval_plan(observe_path="/profile")["args"], "baseline": "plain", "fixed": {},
            "expression_template": MARK + "_#{ {{expression}} }"}
    script = Script([{"tool": "plan_test", "args": plan}, {"tool": "send_controls", "args": {}}, _confirm])
    result = AgentProbe("injection", lambda: script).run(_eval_ctx(tmp_path, sent))
    probe = probe_of(script)
    assert probe["result"].get("run_by") == "verifier" and probe["result"]["experiment"]["baseline"] == MARK + "plain"
    writes = [h["args"] for h in script.history if h.get("experiment") and h["args"].get("method") == "POST"]
    assert writes and all(MARK in str(w) for w in writes)           # VER-014: no write without the marker
    assert not any("error" in h["result"] for h in script.history if h.get("tool") == "plan_test")
    assert result.verdict == "confirmed"

    declared = Script([_eval_plan(observe_path="/profile", baseline="plain")])     # the marker is in a fixed field
    AgentProbe("injection", lambda: declared).run(_eval_ctx(tmp_path, []))
    assert probe_of(declared)["result"]["experiment"]["baseline"] == "plain"

    sent = []
    number = Script([{"tool": "plan_test", "args": {**plan, "baseline": 7}}])
    AgentProbe("injection", lambda: number).run(_eval_ctx(tmp_path, sent))
    refused = next(h["result"]["error"] for h in number.history if h.get("tool") == "plan_test")
    assert "was refused: on a write every control must carry the finding marker" in refused
    assert "put it in a fixed field of the request, or in the baseline" in refused
    assert "template" not in refused and sent == []
    assert _marker_place({"error_probe": True, "input_location": "json"}, "CWE-943") == "fixed field of the request"
    assert (_marker_place({"error_probe": True, "input_location": "path"}, "CWE-943")
            == "fixed field of the request, or in the baseline")   # a $where string break appends to the baseline
    assert "template outside the placeholder" in _marker_place({"expression_template": "x"}, "CWE-95")
