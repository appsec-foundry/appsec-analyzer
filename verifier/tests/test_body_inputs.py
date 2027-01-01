"""A raw request body (XML, SOAP, XML-RPC) as an injection input, with controls and marker placed by the
Verifier (VER-088)."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest
from test_agent_tools import Resp, _ctx
from test_experiments import plan

from appsec_verifier.agent import AgentTools, ToolError
from appsec_verifier.agent.loop import AgentProbe
from appsec_verifier.endpoints import Endpoint

MARKER = ("vrfbody0123", "4567cafe")
TEMPLATE = "<?xml version='1.0'?><call><q>{{input}}</q><!--{{marker}}--></call>"
SQL = "plain' AND {{predicate}} -- "


def _body_tools(tmp_path, transport, *, safe=False):
    ctx = _ctx(tmp_path, transport, safe=safe, read_only=safe)
    ctx.marker = MARKER
    ctx.plan = replace(ctx.plan, cls="injection", cwe="CWE-89", endpoints=(Endpoint("POST", "/xmlrpc", None),))
    return AgentTools(ctx)


def _body_plan(**extra):
    args = {k: v for k, v in plan(path="/xmlrpc", input_location="body", input_name="q", method="POST")["args"].items()
            if k not in ("pointer", "positive", "negative")}
    return {**args, "body": {"template": TEMPLATE, "content_type": "application/xml"},
            "pointer": "/result", "baseline": "plain", "sql_template": SQL, **extra}


def test_a_raw_body_control_is_sent_with_the_spliced_control_and_marker(tmp_path):
    sent = []
    tools = _body_tools(tmp_path, lambda m, u, h, **k: sent.append((k.get("content"), h.get("content-type"))) or Resp())
    tools.plan_test(**_body_plan())
    request = tools.experiment_requests(write=True)[0]       # a POST body is a write: controls run on send_controls
    assert set(request["body_inputs"]) == {"q"}              # the control travels in body_inputs, like a path input
    tools.http_request(**request)
    body, content_type = sent[0]
    body = body.decode() if isinstance(body, bytes) else body
    assert content_type == "application/xml"
    assert body.startswith("<?xml version='1.0'?><call><q>") and body.endswith("--></call>")  # rest unchanged
    assert "vrfbody01234567cafe" in body                     # the finding marker is in the body (VER-014)
    assert "<q>plain</q>" in body                            # the baseline control spliced at {{input}}


@pytest.mark.parametrize("change, reason", [
    ({"body": {"template": "<x>no placeholder</x>", "content_type": "application/xml"}}, "{{input}} placeholder"),
    ({"body": {"template": "<x>{{input}}</x>", "content_type": "application/xml"}}, "marker"),  # write, no {{marker}}
    ({"fixed": {"params": {"a": "b"}}}, "fixed is not available"),
])
def test_plan_test_refuses_a_malformed_body_experiment(tmp_path, change, reason):
    tools = _body_tools(tmp_path, lambda *a, **k: Resp())
    with pytest.raises(ToolError, match=reason):
        tools.plan_test(**_body_plan(**change))


def test_a_body_experiment_is_a_write_refused_in_safe_mode(tmp_path):
    tools = _body_tools(tmp_path, lambda *a, **k: Resp(), safe=True)
    with pytest.raises(ToolError):
        tools.plan_test(**_body_plan())


def test_body_inputs_is_offered_only_to_an_intrusive_injection_finding(tmp_path):
    from appsec_verifier.agent.prompts import _tool_defs
    from appsec_verifier.agent.steps import _offered_schema

    http = next(t for t in _tool_defs("injection") if t["name"] == "http_request")
    intrusive = _body_tools(tmp_path, lambda *a, **k: Resp()).ctx     # injection, not safe/read-only
    assert "body_inputs" in _offered_schema(http, intrusive)["properties"]
    safe = _body_tools(tmp_path, lambda *a, **k: Resp(), safe=True).ctx
    assert "body_inputs" not in _offered_schema(http, safe)["properties"]


def test_an_upload_finding_is_offered_files_not_a_raw_body(tmp_path):
    """VER-089: a file-upload finding sends a multipart part (`files`), so the raw-body input (`body_inputs`) is
    not offered; a raw-body injection finding is offered `body_inputs` and not the upload part."""
    from dataclasses import replace

    from appsec_verifier.agent.prompts import _tool_defs
    from appsec_verifier.agent.steps import _offered_schema

    http = next(t for t in _tool_defs("injection") if t["name"] == "http_request")
    body = _body_tools(tmp_path, lambda *a, **k: Resp()).ctx           # injection, CWE-89, no multipart variant
    props = _offered_schema(http, body)["properties"]
    assert "body_inputs" in props and "files" not in props

    # An unrestricted-upload weakness (CWE-434), keyed on the weakness, not a route or field name.
    by_cwe = _body_tools(tmp_path, lambda *a, **k: Resp()).ctx
    by_cwe.plan = replace(by_cwe.plan, cwe="CWE-434")
    props = _offered_schema(http, by_cwe)["properties"]
    assert "files" in props and "body_inputs" not in props

    # A finding whose declared request sends a multipart body, without CWE-434.
    by_content = _body_tools(tmp_path, lambda *a, **k: Resp()).ctx
    variant = {"id": "v1", "request": {"method": "POST", "path": "/u", "content_type": "multipart/form-data",
                                       "inputs": [{"location": "form", "name": "avatar"}]}}
    by_content.plan = replace(by_content.plan, verification_context={"variants": [variant]})
    props = _offered_schema(http, by_content)["properties"]
    assert "files" in props and "body_inputs" not in props


def test_a_body_injection_confirms_from_the_response(tmp_path):
    """A target that evaluates the SQL predicate inside the XML body: a true predicate returns the record, a false
    one does not, so the complementary controls partition the answers and the proof holds."""
    import re

    def target(m, u, h, **k):
        body = (k.get("content") or b"").decode()
        inner = body.partition("<q>")[2].partition("</q>")[0]   # the value spliced at {{input}}
        # The generated predicates are (A=B) or (A<>B); evaluate them. The plain baseline also returns the record.
        pred = re.search(r"\((\d+)(=|<>)(\d+)\)", inner)
        hit = (inner == "plain") if pred is None else (pred[1] == pred[3] if pred[2] == "=" else pred[1] != pred[3])
        return Resp(200, json.dumps({"result": "fixture-record" if hit else ""}))

    tools = _body_tools(tmp_path, target)
    ctx = tools.ctx
    actions = [{"tool": "plan_test", "args": _body_plan()},
               {"tool": "send_controls", "args": {}},
               {"verdict": {"verdict": "confirmed", "rationale": "complementary body controls",
                            "proof_steps": list(range(2, 12))}}]

    class Planner:
        def next_step(self, context, history):
            return actions.pop(0) if actions else {"verdict": {"verdict": "inconclusive", "rationale": "no proof"}}

    result = AgentProbe("injection", Planner).run(ctx)
    assert result.verdict == "confirmed", result.rationale
