"""The agent loop runs a real two-identity IDOR contrast through the confined
tools and a scripted planner, and ends inconclusive (never refuted) when the
planner never submits (VER-008, VER-010, VER-024)."""

from __future__ import annotations

import json
import stat

import pytest
from test_experiments import STRATEGY

from appsec_verifier.agent import AgentProbe, SourceReader
from appsec_verifier.auth import SessionManager
from appsec_verifier.endpoints import Endpoint
from appsec_verifier.limits import Limits, RunBudget
from appsec_verifier.loader import FindingPlan
from appsec_verifier.scope import ScopeGuard
from appsec_verifier.tools import GuardedHttpClient
from appsec_verifier.verify.probes import ProbeContext

SCOPE = {"base_url": "https://shop.example.com", "hosts": ["shop.example.com"], "ports": [443],
         "schemes": ["https"], "path_prefixes": ["/"]}


class Resp:
    def __init__(self, status=200, text='{"id":2,"UserId":2}'):
        self.status_code = status
        self.text = text
        self.headers = {}


class ScriptedPlanner:
    def __init__(self, steps):
        self.steps = list(steps)
        self.i = 0

    def next_step(self, ctx, history):
        if self.i < len(self.steps):
            s = self.steps[self.i]
            self.i += 1
            return s
        return {"verdict": {"verdict": "inconclusive", "rationale": "script ended"}}


def _ctx(tmp_path, transport):
    (tmp_path / "routes").mkdir(exist_ok=True)
    (tmp_path / "routes" / "basket.ts").write_text("get('/rest/basket/:id', (req)=>db.basket(req.params.id))\n")
    http = GuardedHttpClient(ScopeGuard(SCOPE), RunBudget(Limits()), transport)
    idents = [{"role": "customer-a", "method": "bearer", "auth": {"token_env": "TA"}},
              {"role": "customer-b", "method": "bearer", "auth": {"token_env": "TB"}}]
    sessions = SessionManager(idents, http, env={"TA": "AAA", "TB": "BBB"})
    plan = FindingPlan(id="T-001", cwe="CWE-639", severity="High", title="Missing ownership check",
                       match_key="routes/basket.ts|CWE-639", instance="routes/basket.ts:1",
                       status="dynamic", cls="access-control", reason="p",
                       endpoints=(Endpoint("GET", "/rest/basket/:id", None),))
    return ProbeContext(plan=plan, scope=SCOPE, guard=ScopeGuard(SCOPE), budget=RunBudget(Limits()),
                        http=http, identities=idents, callback={}, safe=True, read_only=True,
                        sessions=sessions, source=SourceReader(tmp_path), target_base=SCOPE["base_url"])


def test_idor_two_identity_contrast_confirms():
    calls = []

    def transport(m, u, h, **k):
        calls.append((u, h.get("Authorization")))
        return Resp()

    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as d:
        ctx = _ctx(Path(d), transport)
        ctx.scope = {
            **ctx.scope,
            "test_resources": [
                {
                    "id": "basket",
                    "finding_id": "T-001",
                    "path": "/rest/basket/2",
                    "allowed_roles": ["customer-b"],
                    "denied_roles": ["customer-a"],
                    "pointer": "/UserId",
                    "value": 2,
                }
            ],
        }
        planner = ScriptedPlanner(
            [
                {
                    "tool": "plan_test",
                    "args": {
                        "kind": "access-control",
                        "strategy": STRATEGY,
                        "hypothesis": "A can read B's basket",
                        "path": "/rest/basket/2",
                        "resource": "basket",
                    },
                },
                {"tool": "read_source", "args": {"path": "routes/basket.ts", "around_line": 1}},
                {"tool": "http_request", "args": {"role": "customer-a", "method": "GET", "path": "/rest/basket/2"}},
                {"tool": "http_request", "args": {"role": "customer-b", "method": "GET", "path": "/rest/basket/2"}},
                {
                    "verdict": {
                        "verdict": "confirmed",
                        "confidence": "high",
                        "rationale": "customer-a read customer-b's basket",
                        "identities_used": ["customer-a", "customer-b"],
                        "proof": {
                            "identity_a": "customer-a",
                            "identity_b": "customer-b",
                            "observed_difference": "a received b's basket (UserId 2)",
                        },
                        "proof_steps": [3, 4],
                    }
                },
            ]
        )
        ctx.evidence_dir = Path(d) / "evidence"
        res = AgentProbe("access-control", lambda: planner, max_steps=10).run(ctx)
        record = json.loads((Path(d) / "evidence" / "T-001-exchanges.json").read_text())
        mode = stat.S_IMODE((Path(d) / "evidence" / "T-001-exchanges.json").stat().st_mode)

    assert res.verdict == "confirmed" and res.confidence == "high"
    assert res.identities_used == ["customer-a", "customer-b"]
    # the two requests carried the two identities' distinct sessions
    assert [a for _, a in calls] == ["Bearer AAA", "Bearer BBB"]
    # the code's record of the cited exchanges is the evidence, not the model's word
    assert res.evidence[0]["kind"] == "exchange" and res.evidence[0]["path"] == "evidence/T-001-exchanges.json"
    assert [(e["step"], e["role"], e["status"]) for e in record["exchanges"]] == [
        (3, "customer-a", 200),
        (4, "customer-b", 200),
    ]
    assert "UserId" not in json.dumps(record) and mode == 0o600  # no response body in the evidence


def test_planner_never_submits_is_inconclusive_not_refuted():
    import tempfile
    from pathlib import Path

    class LoopPlanner:
        def next_step(self, ctx, history):
            return {"tool": "read_source", "args": {"path": "routes/basket.ts", "around_line": 1}}

    with tempfile.TemporaryDirectory() as d:
        ctx = _ctx(Path(d), lambda m, u, h, **k: Resp())
        res = AgentProbe("access-control", LoopPlanner, max_steps=3).run(ctx)
    assert res.verdict == "inconclusive"
    assert res.limits_hit == "stagnation"


@pytest.mark.parametrize(
    "action",
    [
        {"tool": "http_request", "args": {"path": "/", "bogus_arg": {"X-Forwarded-For": "127.0.0.1"}}},  # extra arg
        {"tool": "http_request", "args": {"path": 5}},  # wrong type
        {"tool": "http_request", "args": {"path": "/", "params": {"q": {"nested": 1}}}},  # nested param
        {"tool": "http_request", "args": "path=/"},  # not an object
        {"tool": "shell", "args": {"cmd": "id"}},  # unknown tool
        {"tool": "submit_verdict", "args": {"verdict": "confirmed", "rationale": "x"}},  # verdict as tool
        {"tool": "http_request", "args": {"path": "/"}, "extra": True},  # extra key
        {"verdict": {"verdict": "confirmed", "rationale": "x", "identities_used": "customer-a"}},  # bad verdict
        "GET /",  # not a dict
    ],
)
def test_every_action_is_schema_checked_whichever_planner_sent_it(tmp_path, action):
    sent = []
    ctx = _ctx(tmp_path, lambda m, u, h, **k: sent.append(u) or Resp())
    res = AgentProbe("access-control", lambda: ScriptedPlanner([action]), max_steps=3).run(ctx)
    assert res.verdict == "inconclusive"
    assert sent == []   # nothing ran


def test_planner_and_report_never_see_a_credential_value(tmp_path):
    """The target echoes the bearer token; the planner's history and the written
    results carry "[redacted]" instead, even where the model repeats it (VER-016)."""
    import json
    from pathlib import Path as P

    from appsec_verifier.agent import agent_registry
    from appsec_verifier.verify import run_verification

    seen = []

    class EchoPlanner:
        def next_step(self, ctx, history):
            seen.append(json.dumps(history))
            if not history:
                return {"tool": "http_request", "args": {"role": "customer-a", "path": "/whoami"}}
            if len(history) == 1:
                return {"tool": "http_request", "args": {"role": "customer-a", "path": "/AAA-not-a-secret"}}
            return {"verdict": {"verdict": "inconclusive", "rationale": "saw token AAA-SECRET-TOKEN echoed",
                                "observations": ["Bearer AAA-SECRET-TOKEN"]}}

    ctx = _ctx(tmp_path, lambda m, u, h, **k: Resp(200, f'{{"auth":"{h.get("Authorization")}"}}'))
    ctx.plan.endpoints = (Endpoint("GET", "/whoami", None), Endpoint("GET", "/AAA-not-a-secret", None))
    ctx.sessions._env = {"TA": "AAA-SECRET-TOKEN", "TB": "BBB-SECRET-TOKEN"}
    doc = run_verification(
        assessment_path=P("a.yaml"), scope=SCOPE, scope_path=P("s.yaml"), plans=[ctx.plan], limits=Limits(),
        identities=ctx.identities, registry=agent_registry(EchoPlanner), verifier_version="t",
        target_base=SCOPE["base_url"], authorization={"confirmed": True}, http=ctx.http, sessions=ctx.sessions,
        source=ctx.source)
    assert seen and all("SECRET-TOKEN" not in h for h in seen)
    assert "[customer-a session]" in seen[1]
    assert "SECRET-TOKEN" not in json.dumps(doc)
    assert doc["results"][0]["rationale"] == "saw token [customer-a token] echoed"


def test_every_step_is_logged_with_its_outcome_and_refusals(tmp_path):
    """VER-017: tool calls with their outcome, guard refusals, a proposal the step
    contract refused, and the verdict all reach the log; bodies and source text do not."""
    records, sent = [], []

    def transport(m, u, h, **k):
        sent.append(u)
        return Resp(200, '{"basket":"private"}')

    ctx = _ctx(tmp_path, transport)
    ctx.log = records.append
    planner = ScriptedPlanner([
        {"tool": "read_source", "args": {"path": "routes/basket.ts", "around_line": 1}},
        {"tool": "http_request", "args": {"role": "customer-a", "path": "/rest/basket/2"}},
        {"tool": "http_request", "args": {"path": "/rest/%2e%2e/admin"}},
        {"tool": "http_request", "args": {"path": "/", "bogus_arg": {"X-Forwarded-For": "127.0.0.1"}}},
        {"verdict": {"verdict": "owned", "rationale": "x"}},
    ])
    res = AgentProbe("access-control", lambda: planner, max_steps=10).run(ctx)
    assert res.verdict == "inconclusive"
    read, ok, refused_by_guard, refused_args, refused_verdict, verdict = records
    assert read["result"] == {"path": "routes/basket.ts", "start_line": 1}
    assert ok["args"]["role"] == "customer-a" and ok["result"] == {"status": 200, "length": 20}
    assert "out of scope" in refused_by_guard["result"]["error"]
    assert "invalid http_request" in refused_args["result"]["error"] and "bogus_arg" in str(refused_args["args"])
    assert len(sent) == 1  # neither the guard's refusal nor the invalid arguments reached the target
    # an invalid verdict is no verdict: it goes back as an error like any refused call, and the next one counts
    assert refused_verdict["tool"] == "submit_verdict" and refused_verdict["args"]["verdict"] == "owned"
    assert "invalid submit_verdict" in refused_verdict["result"]["error"]
    assert verdict["verdict"] == "inconclusive" and verdict["step"] == 6
    assert all(r["finding"] == "T-001" for r in records)
    assert "private" not in str(records) and "db.basket" not in str(records)


def test_invalid_arguments_go_back_to_the_planner_which_can_correct_them(tmp_path):
    sent, seen = [], []

    class Planner(ScriptedPlanner):
        def next_step(self, ctx, history):
            seen.append([h.get("result") for h in history])
            return super().next_step(ctx, history)

    ctx = _ctx(tmp_path, lambda m, u, h, **k: sent.append(m) or Resp())
    planner = Planner([
        {"tool": "http_request", "args": {"role": "customer-a", "method": "DELETE", "path": "/rest/basket/2",
                                          "body": "x"}},
        {"tool": "http_request", "args": {"role": "customer-a", "path": "/rest/basket/2"}},
    ])
    AgentProbe("access-control", lambda: planner, max_steps=5).run(ctx)
    assert "invalid http_request arguments" in seen[1][0]["error"]
    assert sent == ["GET"]  # the refused call never ran, the corrected one did


def test_arguments_that_are_not_one_json_object_go_back_to_the_planner(tmp_path):
    sent, seen = [], []

    class Planner(ScriptedPlanner):
        def next_step(self, ctx, history):
            seen.append([(h.get("args"), h.get("result")) for h in history])
            return super().next_step(ctx, history)

    ctx = _ctx(tmp_path, lambda m, u, h, **k: sent.append(m) or Resp())
    planner = Planner([
        {"tool": "http_request", "args": '{"role": "customer-a", "path": "/rest/basket/2",'},
        {"tool": "http_request", "args": {"role": "customer-a", "path": "/rest/basket/2"}},
    ])
    AgentProbe("access-control", lambda: planner, max_steps=5).run(ctx)
    args, result = seen[1][0]
    assert args == {} and "must be one JSON object" in result["error"]
    assert sent == ["GET"]  # nothing ran for the broken step, the corrected one did


def test_three_refused_calls_stop_the_finding_before_another_model_call(tmp_path):
    calls = []

    class Planner:
        def next_step(self, ctx, history):
            calls.append(1)
            return {"tool": "plan_test", "args": {"kind": "access-control", "path": "/rest/basket/:id"}}

    res = AgentProbe("access-control", Planner, max_steps=10).run(_ctx(tmp_path, lambda m, u, h, **k: Resp()))
    assert res.verdict == "inconclusive" and res.limits_hit == "stagnation" and len(calls) == 3


def test_a_stopping_limit_is_logged(tmp_path):
    records = []
    ctx = _ctx(tmp_path, lambda m, u, h, **k: Resp())
    ctx.log = records.append
    from itertools import chain, repeat

    ctx.budget = RunBudget(Limits(max_duration_s=1), clock=chain([0], repeat(5)).__next__)
    res = AgentProbe("access-control", lambda: ScriptedPlanner([]), max_steps=3).run(ctx)
    assert res.limits_hit == "time"
    assert records == [{"finding": "T-001", "step": 1, "stopped": "time", "reason": "run time budget 1s exceeded"}]


def test_closed_window_stops_the_finding_before_any_model_call(tmp_path):
    from datetime import datetime, timezone

    sent, asked = [], []

    class Planner:
        def next_step(self, ctx, history):
            asked.append(1)
            return {"tool": "http_request", "args": {"path": "/"}}

    ctx = _ctx(tmp_path, lambda m, u, h, **k: sent.append(u) or Resp())
    scope = dict(SCOPE, window={"until": "2026-01-01T00:00:00Z"})
    ctx.guard = ScopeGuard(scope, clock=lambda: datetime(2026, 1, 1, 0, 0, 1, tzinfo=timezone.utc))
    res = AgentProbe("access-control", Planner, max_steps=3).run(ctx)
    assert res.verdict == "inconclusive" and res.limits_hit == "window"
    assert asked == [] and sent == []


_IDOR_STEPS = [
    {"tool": "plan_test", "args": {"kind": "access-control", "strategy": STRATEGY, "path": "/rest/basket/2",
                                   "hypothesis": "A can read B's basket", "resource": "basket"}},
    {"tool": "http_request", "args": {"role": "customer-a", "method": "GET", "path": "/rest/basket/2"}},
    {"tool": "http_request", "args": {"role": "customer-b", "method": "GET", "path": "/rest/basket/2"}},
]
_IDOR_VERDICT = {"verdict": "confirmed", "confidence": "high", "rationale": "customer-a read customer-b's basket",
                 "identities_used": ["customer-a", "customer-b"], "proof_steps": [2, 3],
                 "proof": {"identity_a": "customer-a", "identity_b": "customer-b", "observed_difference": "UserId 2"}}
# The slip of a real run: a field of the presentation beside it, which the verdict's schema does not know.
_SLIPPED = {**_IDOR_VERDICT, "marks": [{"step": 2, "part": "response", "text": "UserId", "label": "the owner"}]}


def _idor_run(tmp_path, verdicts, max_steps=10):
    ctx = _ctx(tmp_path, lambda m, u, h, **k: Resp())
    ctx.scope = {**ctx.scope, "test_resources": [{
        "id": "basket", "finding_id": "T-001", "path": "/rest/basket/2", "allowed_roles": ["customer-b"],
        "denied_roles": ["customer-a"], "pointer": "/UserId", "value": 2}]}
    ctx.evidence_dir = tmp_path / "evidence"
    records = []
    ctx.log = records.append
    planner = ScriptedPlanner([*_IDOR_STEPS, *({"verdict": v} for v in verdicts)])
    return AgentProbe("access-control", lambda: planner, max_steps=max_steps).run(ctx), records


def test_a_verdict_that_breaks_its_schema_goes_back_and_the_corrected_one_counts(tmp_path):
    res, records = _idor_run(tmp_path, [_SLIPPED, _IDOR_VERDICT])
    assert res.verdict == "confirmed" and res.proof["checked"] is True
    refused = next(r for r in records if r.get("tool") == "submit_verdict")
    assert "'marks' was unexpected" in refused["result"]["error"] and refused["result"]["error_kind"] == "schema"


def test_a_verdict_that_stays_invalid_never_confirms(tmp_path):
    res, records = _idor_run(tmp_path, [_SLIPPED] * 12)
    assert res.verdict == "inconclusive" and res.limits_hit in ("stagnation", "attempts")
    assert not (res.proof or {}).get("checked")
    assert sum(r.get("tool") == "submit_verdict" for r in records) < 12     # stopped, not asked without end


def test_an_invalid_answer_to_the_presentation_request_keeps_the_checked_verdict(tmp_path):
    res, records = _idor_run(tmp_path, [_IDOR_VERDICT, _SLIPPED])
    assert res.verdict == "confirmed" and res.proof["checked"] is True
    assert any(r.get("tool") == "presentation_request" for r in records)
    assert any("'marks' was unexpected" in str(r.get("refused")) for r in records)
