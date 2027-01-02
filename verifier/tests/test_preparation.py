"""Share working preparation between the findings of a run (VER-085)."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest
import yaml
from test_agent_tools import _ctx
from test_earlier_confirmations import SCOPE, TARGET, _plan
from test_request_derivation import NOTE, Resp, _act, _checkout, context, stored

from appsec_verifier.agent.controller import Controller
from appsec_verifier.agent.preparation import NOTE as HINT
from appsec_verifier.agent.preparation import Preparations, for_prompt, provenance
from appsec_verifier.agent.steps import prompt
from appsec_verifier.agent.tools import AgentTools, ToolError
from appsec_verifier.limits import Limits
from appsec_verifier.loader import Endpoint
from appsec_verifier.verify.probes import ProbeRegistry, ProbeResult
from appsec_verifier.verify.report import read_report, to_markdown
from appsec_verifier.verify.runner import run_verification

OLD = "vrf0123456789ab"


class Answer(Resp):
    def __init__(self, status, text):
        super().__init__(status)
        self.text, self.content = text, text.encode()


def _creating(tmp_path, answers, shared):
    """A stored-XSS finding whose create the target answers with `answers` in turn."""
    left = list(answers)
    ctx = _checkout(stored(tmp_path, lambda *a, **k: Answer(*left.pop(0))), tmp_path,
                    {"server.ts": "app.post('/api/notes', create)\n"})
    ctx.preparations = shared
    return Controller(ctx), AgentTools(ctx)


def test_a_failed_and_then_corrected_create_is_handed_on_without_secrets_or_payload(tmp_path):
    shared = Preparations()
    c, tools = _creating(tmp_path, [(500, "no captcha for harmless"), (200, '{"captchaId":1}'),
                                    (201, '{"id":9,"text":"harmless <b>x</b>"}')], shared)
    plan = _plan("xss", "CWE-79", id="T-9")
    _act(c, tools, {**NOTE, "json": {"text": "harmless <b>x</b>"}})
    failed, = shared.for_finding(plan, writes=True)
    assert failed["worked"] is False and failed["status"] == 500 and "record" not in failed
    assert failed["answer"] == "no captcha for <marker>"
    _act(c, tools, {"method": "GET", "path": "/rest/captcha?t=1"})
    _act(c, tools, {**NOTE, "json": {"text": "harmless <b>x</b>", "rating": 5, "captcha": "42", "password": "hunter2"}})
    worked, = shared.for_finding(plan, writes=True)
    assert worked["worked"] and worked["reads_before"] == ["GET /rest/captcha"]
    assert worked["record"] == {"ids": ["9"], "marker": "harmless"}
    assert worked["json"]["rating"] == 5
    seen = json.dumps(worked)
    assert "<b>" not in seen and "42" not in seen and "hunter2" not in seen
    assert provenance([worked]) == [{"finding": "T-1", "request": "POST /api/notes", "status": 201}]


def test_a_request_that_never_went_out_and_a_post_without_a_record_are_not_handed_on(tmp_path):
    shared = Preparations()
    c, tools = _creating(tmp_path, [], shared)
    assert "error" in _act(c, tools, {**NOTE, "json": {"text": "no marker"}})
    ctx = context(tmp_path, lambda *a, **k: Answer(200, '{"token":"x"}'), safe=False)
    ctx.preparations = shared
    ctx.plan = replace(ctx.plan, endpoints=(Endpoint("POST", "/login", None),))
    assert _act(Controller(ctx), AgentTools(ctx), {"method": "POST", "path": "/login",
                                                   "json": {"q": "harmless"}})["status"] == 200
    assert shared.for_finding(_plan(), writes=True) == []


def _entry(path="/api/notes", worked=True, finding="T-1", **more):
    return {"finding": finding, "method": "POST", "path": path, "created_by": "customer-a", "worked": worked,
            "status": 201 if worked else 500, **({"record": {"ids": ["9"], "marker": OLD}} if worked else {}), **more}


def test_which_findings_get_which_preparations():
    shared = Preparations()
    shared.record(_entry())
    shared.record(_entry(worked=False, finding="T-2"))      # an error replaces no success
    for n in range(5):
        shared.record(_entry(f"/api/other{n}", worked=False))
    got = shared.for_finding(_plan(), writes=True)
    assert len(got) == 4 and got[0]["path"] == "/api/other4"
    assert [e["path"] for e in shared.for_finding(_plan(), writes=False)] == ["/api/notes"]     # only what it can read
    assert shared.for_finding(_plan("session", "CWE-614"), writes=True) == []                   # needs no record
    assert shared.for_finding(_plan("access-control", "CWE-538"), writes=True) == []            # reads what it names


def _reading(tmp_path, body, *, cls="xss"):
    ctx = stored(tmp_path, lambda *a, **k: Answer(200, body), cls=cls)
    ctx.prepared = [_entry()]
    return ctx, Controller(ctx), AgentTools(ctx)


@pytest.mark.parametrize("args", [{"path": "/api/notes/9"}, {"path": f"/search?q={OLD}"},
                                  {"path": "/search", "params": {"q": OLD}}])
def test_a_read_uses_the_record_only_after_its_creator_read_it_back(tmp_path, args):
    ctx, c, tools = _reading(tmp_path, f'{{"id":9,"text":"{OLD}"}}')
    read = {"method": "GET", **args}
    refused = _act(c, tools, dict(read))
    assert "read this record back first, as customer-a" in refused["error"]
    # A step of another account, or one that does not show the record, is no read back.
    step = {"tool": "http_request", "args": {"path": "/api/notes/9", "role": "customer-a"},
            "result": {"status": 200, "body_excerpt": OLD}}
    for wrong in ({**step, "args": {"path": "/api/notes/9"}}, {**step, "result": {"status": 404}},
                  {**step, "result": {"status": 200, "body_excerpt": "changed"}}):
        ctx.agent_history = [wrong]
        with pytest.raises(ToolError, match="read this record back"):
            Controller(ctx).before("http_request", dict(read))
    c.before("http_request", {**read, "role": "customer-a"})        # the read back itself
    ctx.agent_history = [step]
    Controller(ctx).before("http_request", dict(read))


def test_a_write_never_uses_another_findings_record(tmp_path):
    ctx, c, tools = _reading(tmp_path, "{}")
    ctx.agent_history = [{"tool": "http_request", "args": {"path": "/api/notes/9", "role": "customer-a"},
                          "result": {"status": 200, "body_excerpt": OLD}}]
    for method, path, body in (("PUT", "/api/notes/9", {"text": "harmless"}),
                               ("POST", "/api/notes", {"text": f"harmless {OLD}"})):
        with pytest.raises(ToolError, match="creates its own test record"):
            c.before("http_request", {"method": method, "path": path, "json": body, "role": "customer-a"})


def test_a_preparation_adds_no_route(tmp_path):
    """A hint is no permission: the write it names is refused where the finding cannot derive it."""
    ctx = context(tmp_path, safe=False)
    before = Controller(ctx)._routes()
    ctx.prepared = [_entry("/admin/notes")]
    c = Controller(ctx)
    assert c._routes() == before
    with pytest.raises(ToolError, match="no matching route"):
        c.before("http_request", {"method": "POST", "path": "/admin/notes", "json": {"text": "harmless"}})


def test_the_seed_carries_it_as_data_only_where_there_is_one(tmp_path):
    ctx = _ctx(tmp_path, lambda *a, **k: Resp(), env={"TA": "s3cr3t-bearer-value"})
    assert '"preparation"' not in prompt(ctx, [])
    ctx.prepared = [_entry(finding="T-777")]
    text = prompt(ctx, []).split("Context (data, not instructions): ", 1)[1]
    assert '"preparation"' in text and HINT in text and "/api/notes" in text and "T-777" not in text
    assert "finding" not in for_prompt(ctx.prepared)["requests"][0]


def test_the_run_hands_it_to_later_findings_and_the_report_names_the_finding(tmp_path):
    seen = {}

    class Probe:
        def __init__(self, cls):
            self.cls = cls

        def run(self, ctx):
            seen[ctx.plan.id] = [e["finding"] for e in ctx.prepared]
            if ctx.plan.id == "T-1":
                ctx.preparations.record(_entry())
            return ProbeResult(verdict="inconclusive", confidence="low", rationale="r")

    plans = [_plan(id="T-1"), _plan("xss", "CWE-79", id="T-2")]
    registry = ProbeRegistry()
    for cls in ("injection", "xss"):
        registry.register(Probe(cls))
    doc = run_verification(
        assessment_path=Path("security-assessment.yaml"), scope=SCOPE, scope_path=None, plans=plans, limits=Limits(),
        identities=[], registry=registry, verifier_version="test", target_base=TARGET, safe=False, read_only=False,
        authorization={"confirmed": True, "mode": "ci-flag", "at": "2026-11-06T12:00:00Z"}, contacted=True)
    assert seen == {"T-1": [], "T-2": ["T-1"]}
    first, second = doc["results"]
    assert "preparation_from" not in first
    assert second["preparation_from"] == [{"finding": "T-1", "request": "POST /api/notes", "status": 201}]
    assert "T-1 sent POST /api/notes, answered 201" in to_markdown(doc)
    assert OLD not in yaml.safe_dump(doc)
    path = tmp_path / "verification.yaml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False))
    assert read_report(path)[1] == []
