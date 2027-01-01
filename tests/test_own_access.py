"""Access-control proof without an operator test resource (VER-010, VER-041): a resource a normal account creates
with the finding's marker, or a privileged function compared with a privileged account. Both count at medium
confidence, only the code's check confirms them, and an operator's test resource takes precedence."""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import replace
from types import SimpleNamespace

import pytest
from test_access_policy import policy
from test_agent_tools import SCOPE, Resp, _ctx
from test_endpoints import _blocker, _plan
from test_experiments import STRATEGY

from appsec_verifier.agent.controller import Controller
from appsec_verifier.agent.prompts import _system
from appsec_verifier.agent.proof import check_proof
from appsec_verifier.agent.tools import AgentTools, ToolError, _created_ids
from appsec_verifier.endpoints import Endpoint
from appsec_verifier.verification_context import record_segment
from appsec_verifier.verify.probes import ProbeResult
from appsec_verifier.verify.report import to_markdown

# VER-059: after its verdict the agent answers the Verifier's presentation request; this answer has none.
NO_PRESENTATION = {"verdict": {"verdict": "inconclusive", "rationale": "no presentation"}}

MARKER = ("vrf1a2b3c4d", "5e6f7a8b")
M = "".join(MARKER)
ROLES = [{"role": "account-1"}, {"role": "account-2"}, {"role": "admin-1", "privileged": True}]
RESOURCE = {"id": "basket", "finding_id": "T-1", "path": "/rest/basket/2", "allowed_roles": ["account-2"],
            "denied_roles": ["account-1"], "pointer": "", "value": "owner-marker"}
FN = "/rest/admin/application-configuration"
CONFIG = '{"config":{"name":"shop"}}'


def _plan_step(**extra):
    args = {"kind": "access-control", "hypothesis": "Another account reads what belongs to the owner",
            "path": "/api/Feedbacks/:id", "strategy": copy.deepcopy(STRATEGY), **extra}
    return {"tool": "plan_test", "args": args, "result": {"accepted": True}}


def _req(role, body="", status=200, method="GET", path="/api/Feedbacks/7", json=None, params=None, session=None,
         complete=True):
    args = {"path": path, "method": method, **({"role": role} if role else {}), **({"json": json} if json else {}),
            **({"params": params} if params else {})}
    sha = hashlib.sha256(body.encode()).hexdigest()
    return {"tool": "http_request", "args": args,
            "result": {"role": role, "status": status, "length": len(body), "body_sha256": sha},
            "_response": {"body": body, "complete": complete, "identity": session or role or "anonymous",
                          "digest": sha}}


def _check(history, verdict="confirmed", cited=None, scope=None, cwe="CWE-639", owned=(), assume=False):
    history = copy.deepcopy(history)
    responses = {n: h.pop("_response") for n, h in enumerate(history, 1) if "_response" in h}
    declared = {"access_policies": [
        policy("/api/Feedbacks/7", allowed=("account-2",), denied=("account-1",)),
        policy("/api/Feedbacks/7", method="PUT", allowed=("account-1",), denied=("account-2",)),
        policy(FN, allowed=("admin-1",), denied=("account-1",)),
    ]}
    ctx = SimpleNamespace(plan=SimpleNamespace(id="T-1", cls="access-control", cwe=cwe),
                          scope=declared if scope is None else scope,
                          identities=ROLES, marker=MARKER, responses=responses, sessions=None, evidence_dir=None,
                          owned=set(owned), assume_restrictions=assume)
    if cited is None:
        cited = [n for n, h in enumerate(history, 1) if h["tool"] == "http_request"]
    return check_proof(ctx, history, ProbeResult(verdict=verdict, confidence="high", rationale="claim"), cited)


def owned(other=f'{{"comment":"{M}"}}', other_status=200):
    return [_plan_step(owner="account-2"),
            _req("account-2", '{"id":7}', 201, "POST", "/api/Feedbacks", json={"comment": M}),
            _req("account-2", f'{{"comment":"{M}"}}'),
            _req(None, '{"error":"login required"}', 401),
            _req("account-1", other, other_status)]


def privileged(normal=CONFIG, normal_status=200, anonymous_status=401):
    return [_plan_step(reference="admin-1", path=FN),
            _req("admin-1", CONFIG, path=FN),
            _req(None, '{"error":"login required"}', anonymous_status, path=FN),
            _req("account-1", normal, normal_status, path=FN)]


# ── a resource the owner creates ──────────────────────────────────────────────

def test_the_other_account_reading_the_owners_marker_confirms_at_medium():
    result = _check(owned())
    assert result.verdict == "confirmed" and result.confidence == "medium"
    assert result.proof["marker"] == M and "account-2 created" in result.proof["scope"]
    assert "stays on the target" in result.proof["scope"]
    assert "account-2 created" in to_markdown({"meta": {}, "results": [{"result_id": "VF-001", "verdict": "confirmed",
                                                                         "proof": result.proof}]})


def _change(history, step, **changes):
    history = copy.deepcopy(history)
    for key, value in changes.items():
        if key in ("body", "complete", "identity"):
            history[step]["_response"][key] = value
        elif key == "status":
            history[step]["result"]["status"] = value
        else:
            history[step]["args"][key] = value
    return history


@pytest.mark.parametrize("history, reason", [
    (_change(owned(), 3, body=f'{{"comment":"{M}"}}', status=200), "visible without a login"),   # public resource
    (_change(owned(), 4, params={"q": M}), "other than the owner sent the marker"),            # the read sends it
    (_change(owned(), 1, role="account-1"), "other than the owner sent the marker"),           # another writer
    (_change(owned(), 4, identity="account-2"), "independent other normal account"),            # same session
    (_change(owned(), 4, role="admin-1"), "independent other normal account"),                  # a privileged read
    (_change(owned(), 1, json={"comment": "hello"}), "no cited write of the owner carries the marker"),
    (_change(owned(), 2, body="{}"), "owner's read does not show the marker"),
    (_change(owned(), 3, complete=False), "absence is not established"),
    (_change(owned(), 4, path="/api/Feedbacks/8"), "same resource with the same inputs"),
    (owned()[:3] + owned()[4:], "cite a read without a role"),
])
def test_an_own_resource_without_the_full_contrast_stays_inconclusive(history, reason):
    result = _check(history)
    assert result.verdict == "inconclusive" and reason in result.rationale


def test_steps_before_the_latest_plan_count_for_a_confirmation_but_not_for_a_negative_verdict():
    """VER-043: the plan guides; a revised plan does not discard the contrast already recorded. A negative
    verdict still needs attempts after its plan (VER-013)."""
    assert _check([*owned()[1:], owned()[0]]).verdict == "confirmed"      # all sent before the (revised) plan
    assert _check([owned()[1], owned()[0], *owned()[2:]]).verdict == "confirmed"
    forbidden = owned('{"error":"forbidden"}', 403)
    assert _check(forbidden, "blocked-by-control").verdict == "blocked-by-control"
    result = _check([*forbidden[1:], forbidden[0]], "blocked-by-control")
    assert result.verdict == "inconclusive" and "fresh test attempt" in result.rationale


def test_an_assumption_still_listed_as_missing_does_not_block_the_proof():
    history = owned()
    history[0]["args"]["strategy"]["prerequisites"] = [{"condition": "no ownership predicate", "status": "missing"}]
    assert _check(history).verdict == "confirmed"


def test_an_operator_resource_takes_precedence_over_an_own_resource():
    result = _check(owned(), scope={"test_resources": [RESOURCE]})
    assert result.verdict == "inconclusive" and "takes precedence" in result.rationale


def test_own_resource_negative_verdicts():
    assert _check(owned('{"error":"forbidden"}', 403), "blocked-by-control").verdict == "blocked-by-control"
    result = _check(owned('{"comment":"mine"}'), "not-reproducible")
    assert result.verdict == "not-reproducible" and result.confidence == "medium"
    result = _check(owned(), "not-reproducible")
    assert result.verdict == "inconclusive" and "present for the other account" in result.rationale


# ── a privileged function ─────────────────────────────────────────────────────

def test_the_identical_answer_for_a_normal_account_confirms_at_medium():
    result = _check(privileged())
    assert result.verdict == "confirmed" and result.confidence == "medium"
    assert result.proof["access_restriction"]["allowed_roles"] == ["admin-1"] and "marker" not in result.proof


@pytest.mark.parametrize("history, reason", [
    (privileged(anonymous_status=200), "proven by the comparison without credentials (signed_in)"),
    (privileged(anonymous_status=500), "refused with 401 or 403"),
    (privileged(normal='{"config":{"name":"other"}}'), "identical answer"),
    (_change(privileged(), 3, identity="admin-1"), "identical answer"),                          # same session
    ([_plan_step(reference="admin-1", path=FN), _req("admin-1", path=FN), _req(None, "", 401, path=FN),
      _req("account-1", path=FN)], "not answered with content"),                                  # both empty
    (privileged()[:2] + privileged()[3:], "refused with 401 or 403"),
    (privileged() + [_req("account-1", "{}", 200, "POST", FN, json={"x": "y"})], "only reads"),
])
def test_a_privileged_comparison_without_the_full_contrast_stays_inconclusive(history, reason):
    result = _check(history)
    assert result.verdict == "inconclusive" and reason in result.rationale


def _unavailable(history):
    from appsec_verifier.agent.experiments import reference_unavailable

    history = copy.deepcopy(history)
    for h in history:
        h.pop("_response", None)
    ctx = SimpleNamespace(plan=SimpleNamespace(id="T-1", cls="access-control", cwe="CWE-862"))
    return reference_unavailable(ctx, history)


def test_an_anonymous_answer_with_content_tells_the_agent_the_privileged_plan_cannot_confirm():
    """VER-010: as soon as the request without a role gets the content, the accepted privileged-function plan can
    no longer confirm; the agent hears why at once, and the proof check gives the same reason."""
    signal = _unavailable(privileged(anonymous_status=200)[:3])
    assert "proven by the comparison without credentials (signed_in)" in signal["reason"]
    assert "plan_test with signed_in" in signal["next"]
    assert _unavailable(privileged()[:3]) is None                                    # refused: the plan holds
    assert _unavailable(privileged(anonymous_status=200)[:2]) is None                # the reference request
    probe = privileged(anonymous_status=200)[:3]
    probe[2]["args"]["prerequisite"] = True
    assert _unavailable(probe) is None                                               # not the plan's request
    other = privileged(anonymous_status=200)[:3]
    other[2]["args"]["path"] = "/rest/other"
    assert _unavailable(other) is None                                               # another path
    assert _unavailable([_plan_step(owner="account-2"), *owned()[1:4]]) is None      # an own-resource plan


def test_answers_alike_only_after_redaction_are_not_identical():
    history = privileged()
    for h, name in ((history[1], "admin@shop"), (history[3], "jim@shop")):    # each names its own, redacted, user
        h["_response"]["digest"] = hashlib.sha256(name.encode()).hexdigest()
    result = _check(history)
    assert result.verdict == "inconclusive" and "identical answer" in result.rationale
    history[1]["_response"].pop("digest")
    history[3]["_response"].pop("digest")
    assert "not answered with content" in _check(history).rationale  # without digests nothing counts as identical


def test_privileged_negative_verdicts():
    assert _check(privileged('{"error":"forbidden"}', 403), "blocked-by-control").verdict == "blocked-by-control"
    result = _check(privileged(), "blocked-by-control")
    assert result.verdict == "inconclusive" and "received the privileged answer" in result.rationale
    result = _check(privileged(normal='{"other":1}'), "not-reproducible")
    assert result.verdict == "inconclusive" and "does not show that the function is protected" in result.rationale


# ── a write on the owner's resource (VER-010) ─────────────────────────────────

SECOND = MARKER[0] + "c0ffee00"
CHANGE = {"method": "PUT", "path": "/api/Feedbacks/:id"}


def changed(after=f'{{"comment":"{SECOND}"}}', change_status=200, change_path="/api/Feedbacks/7"):
    return [_plan_step(owner="account-1", change=CHANGE, second_marker=SECOND),
            _req("account-1", '{"data":{"id":7}}', 201, "POST", "/api/Feedbacks", json={"comment": M}),
            _req("account-1", f'{{"comment":"{M}"}}'),
            _req("account-2", '{"status":"ok"}', change_status, "PUT", change_path, json={"comment": SECOND}),
            _req("account-1", after)]


def test_another_account_changing_the_owners_record_confirms_at_medium():
    result = _check(changed(), owned={"7"})
    assert result.verdict == "confirmed" and result.confidence == "medium"
    assert result.proof["marker"] == M and result.proof["second_marker"] == SECOND
    assert "another account wrote to" in result.proof["scope"]


@pytest.mark.parametrize("history, created, reason", [
    (changed(after=f'{{"comment":"{M}"}}'), {"7"}, "does not show the second marker"),
    (changed(change_path="/api/Feedbacks/8"), {"7"}, "must name the record the owner's write created"),
    (changed(), set(), "must name the record the owner's write created"),
    (_change(changed(), 3, role="account-1"), {"7"}, "the owner sent the second marker itself"),
    (_change(changed(), 3, role="admin-1"), {"7"}, "neither the owner's creation nor the change by another normal"),
    (changed()[:4] + [_change(changed(), 3, role=None)[3]] + changed()[4:], {"7"}, "two identities sent the second"),
    (_change(changed(change_path="/api/Feedbacks/8"), 3, role=None), {"7"}, "must name the record the owner's write"),
    (_change(changed(), 3, role=None, identity="account-1"), {"7"}, "the owner's own session"),
    (_change(changed(), 3, identity="account-1"), {"7"}, "the owner's own session"),
    (changed()[:2] + changed()[3:], {"7"}, "does not show the marker before the change"),
    (changed()[:4], {"7"}, "cite the owner's read after the change"),
    (_change(changed(), 4, params={"q": SECOND}), {"7"}, "the owner sent the second marker itself"),
    (_change(changed(), 1, role="account-2"), {"7"}, "an identity other than the owner sent the marker"),
])
def test_a_write_proof_without_the_full_sequence_stays_inconclusive(history, created, reason):
    result = _check(history, owned=created)
    assert result.verdict == "inconclusive" and reason in result.rationale


def test_write_proof_negative_verdicts():
    refused = changed(after=f'{{"comment":"{M}"}}', change_status=403)
    assert _check(refused, "blocked-by-control", owned={"7"}).verdict == "blocked-by-control"
    result = _check(changed(change_status=403), "blocked-by-control", owned={"7"})
    assert result.verdict == "inconclusive" and "the change went through" in result.rationale
    result = _check(changed(after=f'{{"comment":"{M}"}}'), "not-reproducible", owned={"7"})
    assert result.verdict == "inconclusive" and "only a 403 or 404" in result.rationale


def anonymous_change(**kwargs):
    return _change(changed(**kwargs), 3, role=None, identity="anonymous")


def test_a_change_without_credentials_confirms_and_breaks_the_rule_that_a_login_is_required():
    """VER-010: the record the test created decides what may be changed, not who sends the change."""
    result = _check(anonymous_change(), owned={"7"}, scope={}, assume=True)
    assert result.verdict == "confirmed" and result.confidence == "medium"
    assert "a request without a login wrote to" in result.proof["scope"]
    assert result.proof["form"] == "record-change-without-login"
    restriction = result.proof["access_restriction"]
    assert restriction["assumed"] and restriction["restriction"] == "The request requires a signed-in account."
    assert restriction["allowed_roles"] == ["account-1"] and restriction["denied_roles"] == ["anonymous"]
    # Without the assumption, and with a policy that denies only the other account, the access stays unrated.
    assert _check(anonymous_change(), owned={"7"}, scope={}).verdict == "inconclusive"
    assert _check(anonymous_change(), owned={"7"}).verdict == "inconclusive"


@pytest.mark.parametrize("may, verdict", [("owner", "confirmed"), ("signed-in", "confirmed"), ("admin", "confirmed"),
                                          ("anyone", "inconclusive")])
def test_the_operators_rule_decides_a_change_without_credentials(may, verdict):
    scope = {"access_rules": [{"request": "PUT /api/Feedbacks/:id", "may": may}]}
    assert _check(anonymous_change(), owned={"7"}, scope=scope, assume=True).verdict == verdict


def test_a_refused_change_without_credentials_is_blocked_also_with_401():
    kept = f'{{"comment":"{M}"}}'
    for status in (401, 403, 404):
        refused = anonymous_change(after=kept, change_status=status)
        assert _check(refused, "blocked-by-control", owned={"7"}).verdict == "blocked-by-control"
    # 401 to a signed-in account means its session failed, not that a control refused it.
    assert _check(changed(after=kept, change_status=401), "blocked-by-control", owned={"7"}).verdict == "inconclusive"


def test_each_sender_of_a_change_needs_a_plan_of_its_own(tmp_path):
    plan = {"kind": "access-control", "path": "/api/Feedbacks/:id", "owner": "account-1", "change": CHANGE,
            "second_marker": SECOND}
    c = _change_controller(tmp_path, plan, owned={"7"})
    send = {"path": "/api/Feedbacks/7", "method": "PUT", "json": {"comment": SECOND}}
    c.ctx.agent_history = [{"tool": "http_request", "args": {**send, "role": "account-2"}, "result": {"status": 403}}]
    with pytest.raises(ToolError, match="account-2 already sent this plan's change"):
        c.before("http_request", dict(send))
    second = MARKER[0] + "0badcafe"
    c.plan = {**plan, "second_marker": second}
    c.before("http_request", {**send, "json": {"comment": second}})


def _change_controller(tmp_path, plan=None, owned=(), created=None):
    ctx = _ctx(tmp_path, lambda *a, **k: Resp(), safe=False, read_only=False, env=ENV, idents=IDENTITIES)
    ctx.plan = replace(ctx.plan, endpoints=(Endpoint("POST", "/api/Feedbacks", None),
                                            Endpoint("PUT", "/api/Feedbacks/:id", None)))
    ctx.marker, ctx.owned = MARKER, set(owned)
    ctx.created = set(owned) if created is None else set(created)
    c = Controller(ctx)
    c.plan = plan
    return c


def test_a_change_plan_reads_the_changed_path_although_the_finding_names_no_get(tmp_path):
    args = _plan_args(owner="account-1", change=CHANGE)
    args["path"] = "/api/Feedbacks/:id"
    _change_controller(tmp_path).before("plan_test", args)
    with pytest.raises(ToolError, match="no matching route"):
        _change_controller(tmp_path).before("plan_test", {k: v for k, v in args.items() if k != "change"})
    with pytest.raises(ToolError, match="change must be a write request this finding names"):
        _change_controller(tmp_path).before("plan_test", {**args, "change": {"method": "PATCH",
                                                                             "path": "/api/Feedbacks/:id"}})


def test_only_another_normal_account_or_no_credentials_change_and_only_the_record_the_owner_created(tmp_path):
    plan = {"kind": "access-control", "path": "/api/Feedbacks/:id", "owner": "account-1", "change": CHANGE,
            "second_marker": SECOND}
    c = _change_controller(tmp_path, plan, owned={"7"})
    c.before("http_request", {"path": "/api/Feedbacks/7", "method": "PUT", "role": "account-2",
                              "json": {"comment": SECOND}})
    c.before("http_request", {"path": "/api/Feedbacks/7", "method": "PUT", "json": {"comment": SECOND}})
    for role, path in (("account-2", "/api/Feedbacks/8"), ("account-1", "/api/Feedbacks/7"),
                       (None, "/api/Feedbacks/8"), ("admin-1", "/api/Feedbacks/7")):
        with pytest.raises(ToolError, match="must not name an existing record|accepted test plan"):
            c.before("http_request", {"path": path, "method": "PUT", "role": role, "json": {"comment": SECOND}})
    with pytest.raises(ToolError, match="must carry"):
        c.before("http_request", {"path": "/api/Feedbacks/7", "method": "PUT", "role": "account-2",
                                  "json": {"comment": "x"}})
    for role in ("account-1", None, "account-2"):
        c.before("http_request", {"path": "/api/Feedbacks/7", "role": role})          # the derived read
    other = {"path": "/api/Feedbacks/8", "role": "account-2"}
    c.before("http_request", other)        # not the owner's record: a read the finding does not name, no proof
    assert other["prerequisite"] is True
    plain = _change_controller(tmp_path, {**{k: v for k, v in plan.items() if k != "change"}}, owned={"7"})
    unplanned = {"path": "/api/Feedbacks/7", "role": "account-1"}
    plain.before("http_request", unplanned)                                              # no change, no GET
    assert unplanned["prerequisite"] is True
    # The creating answer named 7, but the owner's read has not shown the marker there yet: read, never change.
    unread = _change_controller(tmp_path, plan, owned=(), created={"7"})
    unread.before("http_request", {"path": "/api/Feedbacks/7", "role": "account-1"})
    with pytest.raises(ToolError, match="read this record back as account-1 first"):
        unread.before("http_request", {"path": "/api/Feedbacks/7", "method": "PUT", "role": "account-2",
                                       "json": {"comment": SECOND}})


def test_a_change_plan_gets_a_second_marker_of_the_verifier(tmp_path):
    result = _tools(tmp_path).plan_test(**_plan_args(owner="account-2", change=CHANGE))
    assert result["marker"] == M and result["second_marker"].startswith(MARKER[0])
    assert result["second_marker"] != M and result["experiment"]["second_marker"] == result["second_marker"]
    with pytest.raises(ToolError, match="invalid experiment declaration"):
        _tools(tmp_path).plan_test(**_plan_args(reference="admin-1", change=CHANGE))      # change only with owner
    with pytest.raises(ToolError, match="changes a record by its identifier"):
        _tools(tmp_path).plan_test(**_plan_args(owner="account-2", change={"method": "POST", "path": "/api/Feedbacks"}))
    with pytest.raises(ToolError, match="invalid experiment declaration"):
        _tools(tmp_path).plan_test(**_plan_args(owner="account-2", second_marker="mine"))  # never the model's


def test_a_change_may_name_what_the_owner_created_and_then_read_with_its_marker(tmp_path):
    reads = {"7": f'{{"comment":"{M}"}}', "8": '{"comment":"someone else"}'}

    def transport(m, u, h, **k):
        if m == "POST":
            return Resp(201, '{"status":"success","data":{"id":7,"UserId":2,"owner":{"id":1}},"flag":true}')
        return Resp(200, reads.get(u.rsplit("/", 1)[1], "{}"))

    tools = _tools(tmp_path, transport=transport)
    args = _plan_args(owner="account-1", change=CHANGE)
    tools.plan_test(**{**args, "path": "/api/Feedbacks/:id"})
    tools.http_request(role="account-2", method="POST", path="/api/Feedbacks", json={"comment": M})
    assert tools.ctx.created == set()                                  # only the owner's write creates
    tools.http_request(role="account-1", method="POST", path="/api/Feedbacks", json={"comment": M})
    assert tools.ctx.created == {"7"} and tools.ctx.owned == set()     # not its owner's id 1, not yet read
    tools.http_request(role="account-2", path="/api/Feedbacks/7")
    assert tools.ctx.owned == set()                                    # only the owner's read confirms
    tools.http_request(role="account-1", path="/api/Feedbacks/8")
    assert tools.ctx.owned == set()                                    # never created
    tools.http_request(role="account-1", path="/api/Feedbacks/7")
    assert tools.ctx.owned == {"7"}


@pytest.mark.parametrize("sender", ["account-2", None])
def test_a_change_before_the_owners_read_is_refused_and_names_that_read(tmp_path, sender):
    """The plan is accepted and the record created; what is missing is the owner's read, not a plan (VER-010)."""
    plan = {"kind": "access-control", "owner": "account-1", "path": "/api/Feedbacks/:id", "change": CHANGE,
            "second_marker": SECOND}
    change = {"method": "PUT", "path": "/api/Feedbacks/7", "json": {"comment": SECOND},
              **({"role": sender} if sender else {})}
    with pytest.raises(ToolError, match="read this record back as account-1 first"):
        _change_controller(tmp_path, plan, created={"7"}).before("http_request", change)
    with pytest.raises(ToolError, match="must not name an existing record"):
        _change_controller(tmp_path, plan, created={"8"}).before("http_request", change)
    _change_controller(tmp_path, plan, owned={"7"}, created={"7"}).before("http_request", change)


EDIT_VARIANT = {"id": "edit", "hypothesis": "Any account changes any feedback",
                "request": {"method": "PUT", "path": "/api/Feedbacks/:id",
                            "inputs": [{"location": "path", "name": "id"}]}}


@pytest.mark.parametrize("variant", [None, EDIT_VARIANT], ids=["no-variant", "variant-names-the-write"])
def test_a_write_proof_runs_through_the_loop_and_changes_only_the_created_record(tmp_path, variant):
    """The owner creates, another account changes the record by the identifier the creation returned, and the
    owner's next read shows the second marker; the change of any other record never reaches the target. A pinned
    variant that names only the write is met by the plan's change (VER-010, VER-043)."""
    from urllib.parse import urlsplit

    from appsec_verifier.agent import AgentProbe

    store, writes = {"1": "someone else's"}, []

    def transport(m, u, h, **k):
        path = urlsplit(u).path
        if m == "POST" and path == "/api/Feedbacks":
            store["7"] = k["json"]["comment"]
            writes.append((m, path))
            return Resp(201, '{"status":"success","data":{"id":7}}')
        if m == "PUT":
            writes.append((m, path))
            store[path.rsplit("/", 1)[1]] = k["json"]["comment"]
            return Resp(200, '{"status":"success"}')
        if "token-" not in str(h):
            return Resp(401, '{"error":"login"}')
        return Resp(200, json.dumps({"comment": store.get(path.rsplit("/", 1)[1], "")}))

    class Planner:
        def __init__(self):
            self.second = None

        def next_step(self, ctx, history):
            n = len(history)
            if n == 1:
                self.second = history[0]["result"]["second_marker"]
            steps = [
                {"tool": "plan_test", "args": {**_plan_args(owner="account-1", change=CHANGE),
                                               "path": "/api/Feedbacks/:id",
                                               **({"variant": variant["id"]} if variant else {})}},
                {"tool": "http_request", "args": {"role": "account-1", "method": "POST", "path": "/api/Feedbacks",
                                                  "json": {"comment": M}}},
                {"tool": "http_request", "args": {"role": "account-1", "path": "/api/Feedbacks/7"}},
                {"tool": "http_request", "args": {"role": "account-2", "method": "PUT", "path": "/api/Feedbacks/1",
                                                  "json": {"comment": self.second}}},
                {"tool": "http_request", "args": {"role": "account-2", "method": "PUT", "path": "/api/Feedbacks/7",
                                                  "json": {"comment": self.second}}},
                {"tool": "http_request", "args": {"role": "account-1", "path": "/api/Feedbacks/7"}},
                {"verdict": {"verdict": "confirmed", "rationale": "changed", "proof_steps": [2, 3, 5, 6]}},
            ]
            return steps[n] if n < len(steps) else NO_PRESENTATION

    ctx = _ctx(tmp_path, transport, safe=False, read_only=False, env=ENV, idents=IDENTITIES)
    ctx.plan = replace(ctx.plan, endpoints=(Endpoint("POST", "/api/Feedbacks", None),
                                            Endpoint("PUT", "/api/Feedbacks/:id", None)))
    if variant:
        ctx.plan = replace(ctx.plan, verification_context={"version": 1, "variants": [variant]},
                           variant_id=variant["id"])
    ctx.marker = MARKER
    ctx.scope = {**ctx.scope, "access_policies": [
        policy("/api/Feedbacks/7", method="PUT", allowed=("account-1",), denied=("account-2",))]}
    result = AgentProbe("access-control", Planner).run(ctx)
    assert result.verdict == "confirmed" and result.confidence == "medium", result.rationale
    assert writes == [("POST", "/api/Feedbacks"), ("PUT", "/api/Feedbacks/7")]   # /api/Feedbacks/1 was refused
    assert store["1"] == "someone else's" and store["7"].startswith(MARKER[0]) and store["7"] != M


@pytest.mark.parametrize("body, location, expected", [
    ('{"id": 7, "UserId": 2}', None, {"7"}),
    ('{"data": {"id": "x9"}}', "/api/Feedbacks/12", {"x9", "12"}),
    ('{"id": 7, "owner": {"id": 1}, "items": [{"id": 2}]}', None, {"7"}),   # a nested record is not the created one
    ('{"data": {"user": {"id": 1}}}', None, set()),
    ('{"id": true}', None, set()),
    ('{"id": "a/b"}', None, set()),
    ("not json", "https://shop.example.com/api/Items/3f2504e0-4f89-11d3-9a0c-0305e82c3301",
     {"3f2504e0-4f89-11d3-9a0c-0305e82c3301"}),
])
def test_the_identifiers_a_creating_answer_returns(body, location, expected):
    assert _created_ids(body, location) == expected


# ── what plan_test accepts ────────────────────────────────────────────────────

IDENTITIES = [{"role": "account-1", "method": "bearer", "auth": {"token_env": "A"}},
              {"role": "account-2", "method": "bearer", "auth": {"token_env": "B"}},
              {"role": "admin-1", "method": "bearer", "auth": {"token_env": "C"}, "privileged": True}]
ENV = {"A": "token-account-1", "B": "token-account-2", "C": "token-admin-1"}


def _tools(tmp_path, *, intrusive=True, identities=IDENTITIES, scope=None, transport=None, cwe=None):
    ctx = _ctx(tmp_path, transport or (lambda *a, **k: Resp()), safe=not intrusive, read_only=not intrusive,
               env=ENV, idents=identities)
    ctx.marker = MARKER
    if scope:
        ctx.scope = scope
    if cwe:
        ctx.plan = replace(ctx.plan, cwe=cwe)
    return AgentTools(ctx)


def _plan_args(**extra):
    return {k: v for k, v in _plan_step(path="/rest/basket/:id", **extra)["args"].items()}


def test_an_owner_plan_returns_the_marker_in_intrusive_mode(tmp_path):
    result = _tools(tmp_path).plan_test(**_plan_args(owner="account-2"))
    assert result["accepted"] is True and result["marker"] == M


@pytest.mark.parametrize("kwargs, plan, reason", [
    ({"intrusive": False}, {"owner": "account-2"}, "--allow-intrusive"),
    ({}, {"owner": "admin-1"}, "owner must be a normal account"),
    ({"identities": IDENTITIES[1:]}, {"owner": "account-2"}, "two normal accounts"),
    ({"scope": {**SCOPE, "test_resources": [RESOURCE]}}, {"owner": "account-2"}, "takes precedence"),
    ({}, {"owner": "account-2", "method": "POST"}, "read with GET"),
    ({"cwe": "CWE-862"}, {"reference": "account-1"}, "must be a privileged account"),
    ({"identities": IDENTITIES[:2], "cwe": "CWE-862"}, {"reference": "account-1"}, "privileged and a normal account"),
    # VER-010: an IDOR is another account's record, which the privileged account's answer cannot show
    ({}, {"reference": "admin-1"}, "IDOR concerns another account's record"),
    ({"intrusive": False}, {"reference": "admin-1"}, "IDOR concerns another account's record"),
    ({}, {"owner": "account-2", "reference": "admin-1"}, "invalid experiment declaration"),
])
def test_plan_test_refuses_an_access_plan_the_run_cannot_prove(tmp_path, kwargs, plan, reason):
    with pytest.raises(ToolError, match=reason):
        _tools(tmp_path, **kwargs).plan_test(**_plan_args(**plan))


def _pinned(tools, variant=EDIT_VARIANT):
    tools.ctx.plan = replace(tools.ctx.plan, verification_context={"version": 1, "variants": [variant]},
                             variant_id=variant["id"])
    return tools


def test_a_variant_that_names_the_write_is_met_by_the_change(tmp_path):
    args = {**_plan_args(owner="account-1", change=CHANGE, variant="edit"), "path": "/api/Feedbacks/:id"}
    result = _pinned(_tools(tmp_path)).plan_test(**args)
    assert result["accepted"] is True and result["experiment"]["variant"] == "edit"


@pytest.mark.parametrize("kwargs, plan, reason", [
    # Without the variant's write as change, the GET read alone does not test this variant.
    ({}, {"owner": "account-1"}, "name this request as change"),
    # Another write than the variant's.
    ({}, {"owner": "account-1", "change": {"method": "PATCH", "path": "/api/Feedbacks/:id"}}, "does not match"),
    ({}, {"owner": "account-1", "change": {"method": "PUT", "path": "/api/Reviews/:id"}}, "does not match"),
    # The change is for a write proof only, which needs an owner and intrusive mode.
    ({}, {"reference": "admin-1", "change": CHANGE}, "invalid experiment declaration"),
    ({"intrusive": False}, {"owner": "account-1", "change": CHANGE}, "state-change|--allow-intrusive"),
    # Another variant cannot be planned.
    ({}, {"owner": "account-1", "change": CHANGE, "variant": "other"}, "unknown finding variant"),
])
def test_a_change_meets_only_the_variants_own_write(tmp_path, kwargs, plan, reason):
    with pytest.raises(ToolError, match=reason):
        _pinned(_tools(tmp_path, **kwargs)).plan_test(**_plan_args(**{"variant": "edit", **plan}))


def test_an_injection_plan_stays_on_the_variants_request(tmp_path):
    """Only an access-control write proof meets a variant through its change; an injection plan does not."""
    tools = _pinned(_tools(tmp_path))
    tools.ctx.plan = replace(tools.ctx.plan, cls="injection", cwe="CWE-89")
    with pytest.raises(ToolError, match="does not match the finding variant"):
        tools.plan_test(kind="boolean", hypothesis="The id selects rows by SQL", variant="edit",
                        path="/api/Feedbacks/:id", method="GET",
                        input_location="path", input_name="id", baseline="7", positive="7 OR 1=1",
                        negative="7 AND 1=2", pointer="/data")


READ_VARIANT = {"id": "read", "hypothesis": "Any account reads any basket",
                "request": {"method": "GET", "path": "/rest/basket/{id}",
                            "inputs": [{"location": "path", "name": "id"}]}}


@pytest.mark.parametrize("path, allowed", [
    ("/rest/basket/2", True),                                    # the id at the placeholder supplies path:id
    ("https://app.example.com/rest/basket/2", True),
    ("/rest/basket/:id", False),                                 # a placeholder supplies no value
    ("/rest/basket/{id}", False),
])
def test_a_path_input_is_supplied_by_the_segment_at_its_placeholder(tmp_path, path, allowed):
    controller = _change_controller(tmp_path)
    controller.ctx.plan = replace(controller.ctx.plan, endpoints=(),
                                  verification_context={"version": 1, "variants": [READ_VARIANT]}, variant_id="read")
    if allowed:
        controller.before("http_request", {"role": "account-1", "path": path})
    else:
        with pytest.raises(ToolError, match="declared variant inputs|no matching route"):
            controller.before("http_request", {"role": "account-1", "path": path})
    for other in ("/rest/basket/2/items", "/rest/basket"):       # another route: a read the finding does not name
        args = {"role": "account-1", "path": other}
        controller.before("http_request", args)
        assert args["prerequisite"] is True


@pytest.mark.parametrize("template, path, values", [
    ("/rest/basket/{id}/coupon/{coupon}", "/rest/basket/2/coupon/X1", {"id": "2", "coupon": "X1"}),
    ("/api/Users/:id", "/api/Users/7?x=1", {"id": "7"}),
    ("/api/Users/<id>", "/api/Users/:id", {}),
    ("/api/Users/:id", "/api/Cards/7", {}),
])
def test_path_values_reads_only_concrete_segments_of_the_same_route(template, path, values):
    from appsec_verifier.verification_context import path_values

    assert path_values(template, path) == values


@pytest.mark.parametrize("identities, inputs, missing", [
    # A non-header input is unaffected by whether the run has test accounts.
    (True, [{"location": "query", "name": "q"}], []),
    # An ordinary header the finding names as its input: the model fills its value, with or without a test
    # account (VER-090).
    (True, [{"location": "header", "name": "X-Forwarded-For"}], []),
    (False, [{"location": "header", "name": "X-Forwarded-For"}], []),
    # An authentication header reaches the target only as a test identity's session supplies it (VER-028).
    (True, [{"location": "header", "name": "Authorization"}], []),
    (True, [{"location": "header", "name": "Cookie: token"}], []),
    (False, [{"location": "header", "name": "Authorization"}], ["header"]),
    # The Verifier never sets the host or proxy headers from a request input (VER-017), whatever accounts it has.
    (True, [{"location": "header", "name": "Host"}], ["header"]),
    (False, [{"location": "header", "name": "Proxy-Authorization"}], ["header"]),
])
def test_the_header_capability_covers_ordinary_and_identity_headers(identities, inputs, missing):
    from appsec_verifier.verification_context import missing_capabilities

    variant = {"request": {"method": "GET", "path": "/rest/basket/{id}", "inputs": inputs}}
    assert missing_capabilities(variant, safe=True, browser=False, identities=identities) == missing


def test_a_raw_body_input_is_sendable():
    """VER-088/REQ-066: a variant whose declared input is a raw request body (XML, SOAP, XML-RPC) is sendable;
    the agent fills the body from the accepted experiment's template."""
    from appsec_verifier.verification_context import missing_capabilities, unsendable_input

    variant = {"request": {"method": "POST", "path": "/xmlrpc", "content_type": "text/xml",
                           "inputs": [{"location": "body", "name": "methodCall"}]}}
    assert not unsendable_input(variant)
    assert missing_capabilities(variant, safe=False, browser=False, identities=False) == []


def test_a_read_variant_that_needs_the_header_is_planned_with_test_accounts(tmp_path):
    read = {"id": "read", "hypothesis": "Any account reads any basket", "required_capabilities": ["header"],
            "request": {"method": "GET", "path": "/rest/basket/:id", "inputs": [{"location": "path", "name": "id"}]}}
    result = _pinned(_tools(tmp_path, cwe="CWE-862"), read).plan_test(**_plan_args(reference="admin-1",
                                                                                     variant="read"))
    assert result["accepted"] is True
    tools = _pinned(_tools(tmp_path, cwe="CWE-862"), read)
    tools.ctx.identities = []
    with pytest.raises(ToolError, match="unavailable capabilities: header"):
        tools.plan_test(**_plan_args(reference="admin-1", variant="read"))


def test_an_ordinary_header_input_reaches_the_target_and_is_recorded(tmp_path):
    """VER-090: a header the finding names as its input is sent with the model's value and the declared name,
    beside the session's own headers, which it never overrides."""
    seen = []
    tools = _tools(tmp_path, transport=lambda m, u, h, **k: seen.append(dict(h)) or Resp(200, "{}"))
    tools.http_request(role="account-1", path="/rest/basket/2", headers={"X-Forwarded-For": "9.9.9.9"})
    assert seen and seen[0].get("X-Forwarded-For") == "9.9.9.9"
    assert any(key.lower() == "authorization" for key in seen[0])  # the identity's own header is still sent
    recorded = {h["name"]: h["value"] for h in tools._exchanges[-1]["request"]["headers"]}
    assert recorded.get("X-Forwarded-For") == "9.9.9.9"      # the model's header value is recorded
    assert "account-1" in recorded.get("Authorization", "") and "token" not in recorded["Authorization"]


@pytest.mark.parametrize("name", ["Host", "Authorization", "Cookie", "Proxy-Authorization"])
def test_the_verifier_never_sends_an_identity_host_or_proxy_header_from_an_input(tmp_path, name):
    """VER-017/VER-090: the identity, host and proxy headers are the Verifier's to set, never a model-chosen
    value from a request input."""
    seen = []
    tools = _tools(tmp_path, transport=lambda m, u, h, **k: seen.append(h) or Resp())
    with pytest.raises(ToolError, match="never set from a request input"):
        tools.http_request(role="account-1", path="/rest/basket/2", headers={name: "x"})
    assert seen == []


def test_a_privileged_comparison_needs_no_writes(tmp_path):
    result = _tools(tmp_path, intrusive=False, cwe="CWE-862").plan_test(**_plan_args(reference="admin-1"))
    assert result["accepted"] is True and "marker" not in result


def test_exposure_findings_keep_needing_an_operator_resource(tmp_path):
    tools = _tools(tmp_path)
    tools.ctx.plan = replace(tools.ctx.plan, cwe="CWE-306")
    with pytest.raises(ToolError, match="two normal accounts"):
        tools.plan_test(**_plan_args(owner="account-2"))


def test_the_digest_is_of_the_answer_and_keeps_no_credential(tmp_path):
    """Each account's answer names its own credential, which redaction replaces by that account's placeholder; the
    digest is of the answer itself. A list naming both is the same for both. Neither the value nor a plain hash of
    it is kept (VER-016)."""
    def own(m, u, h, **k):
        return Resp(200, '{"user":"token-admin-1"}' if "token-admin-1" in str(h) else '{"user":"token-account-1"}')

    def answers(transport):
        tools = _tools(tmp_path, transport=transport)
        out = []
        for role in ("account-1", "admin-1"):
            tools.http_request(role=role, path="/rest/basket/2")
            out.append(tools.take_response())
        return out

    mine, theirs = answers(own)
    assert mine["body"] == '{"user":"[account-1 token]"}' and theirs["body"] == '{"user":"[admin-1 token]"}'
    assert mine["digest"] != theirs["digest"]
    assert "token-account-1" not in str(mine) and hashlib.sha256(b'{"user":"token-account-1"}').hexdigest() \
        not in str(mine)
    listing = answers(lambda *a, **k: Resp(200, '{"users":["token-account-1","token-admin-1"]}'))
    assert listing[0]["digest"] == listing[1]["digest"]


# ── who may write under the plan ──────────────────────────────────────────────

def _controller(tmp_path, plan):
    ctx = _ctx(tmp_path, lambda *a, **k: Resp(), safe=False, read_only=False, env=ENV, idents=IDENTITIES)
    ctx.plan = replace(ctx.plan, endpoints=(Endpoint("POST", "/api/Feedbacks", None),
                                            Endpoint("GET", "/api/Feedbacks/:id", None)))
    ctx.marker = MARKER
    c = Controller(ctx)
    c.plan = {"kind": "access-control", "path": "/api/Feedbacks/:id", **plan}
    return c


def test_only_the_owner_writes_under_an_own_resource_plan(tmp_path):
    c = _controller(tmp_path, {"owner": "account-2"})
    c.before("http_request", {"path": "/api/Feedbacks", "method": "POST", "role": "account-2", "json": {"c": M}})
    for role in ("account-1", None):
        with pytest.raises(ToolError, match="accepted test plan"):
            c.before("http_request", {"path": "/api/Feedbacks", "method": "POST", "role": role, "json": {"c": M}})
    with pytest.raises(ToolError, match="no matching route"):
        c.before("http_request", {"path": "/api/Users", "method": "POST", "role": "account-2", "json": {"c": M}})
    for role in ("account-2", None, "account-1"):
        c.before("http_request", {"path": "/api/Feedbacks/7", "role": role})


def test_a_privileged_comparison_plan_allows_no_write(tmp_path):
    c = _controller(tmp_path, {"reference": "admin-1"})
    with pytest.raises(ToolError, match="accepted test plan"):
        c.before("http_request", {"path": "/api/Feedbacks", "method": "POST", "role": "account-1", "json": {"x": M}})


def test_a_write_carries_the_marker_and_names_no_existing_record(tmp_path):
    """VER-014: what a write changes can be found by the finding's marker, and no write changes a record named by
    its identifier in the path, since that record may belong to someone else."""
    ctx = _ctx(tmp_path, lambda *a, **k: Resp(), safe=False, read_only=False, env=ENV, idents=IDENTITIES)
    ctx.plan = replace(ctx.plan, endpoints=tuple(Endpoint(m, p, None) for m, p in (
        ("POST", "/api/Feedbacks"), ("PUT", "/api/Feedbacks/:id"), ("PATCH", "/api/Items/7"),
        ("POST", "/rest/basket/:bid/checkout"), ("GET", "/api/Feedbacks/:id"))))
    ctx.marker = MARKER
    c = Controller(ctx)
    with pytest.raises(ToolError, match=f"must carry {MARKER[0]}"):
        c.before("http_request", {"path": "/api/Feedbacks", "method": "POST", "role": "account-1",
                                  "json": {"comment": "hello"}})
    for path, method in (("/api/Feedbacks/1", "PUT"), ("/api/Items/7", "PATCH"), ("/rest/basket/1/checkout", "POST"),
                         (f"/api/Feedbacks/{M}", "PUT")):           # a placeholder names a record, whatever fills it
        with pytest.raises(ToolError, match="must not name an existing record"):
            c.before("http_request", {"path": path, "method": method, "role": "account-1", "json": {"comment": M}})
    c.before("http_request", {"path": "/api/Feedbacks", "method": "POST", "role": "account-1", "json": {"comment": M}})
    c.before("http_request", {"path": "/api/Feedbacks/1", "role": "account-1"})        # reads stay as they are
    ctx.marker = ("", "")
    with pytest.raises(ToolError, match="no marker"):
        c.before("http_request", {"path": "/api/Feedbacks", "method": "POST", "role": "account-2",
                                  "json": {"comment": M}})


def test_an_operator_test_resource_is_written_as_declared(tmp_path):
    ctx = _ctx(tmp_path, lambda *a, **k: Resp(), safe=False, read_only=False, env=ENV, idents=IDENTITIES)
    ctx.scope = {**ctx.scope, "test_resources": [{**RESOURCE, "finding_id": ctx.plan.id, "path": "/api/Feedbacks/2",
                                                  "method": "PUT"}]}
    Controller(ctx).before("http_request", {"path": "/api/Feedbacks/2", "method": "PUT", "role": "account-2",
                                            "json": {"c": "declared"}})


@pytest.mark.parametrize("template, path, expected", [
    ("/api/Feedbacks", None, None),
    ("/profile/image/url", "/profile/image/url", None),
    ("/rest/basket/:id/coupon/:coupon", None, ":id"),
    ("/api/Users/{uid}/role", "/api/Users/me/role", "me"),
    ("/api/Items/<item>", "/api/Items/3f2504e0-4f89-11d3-9a0c-0305e82c3301", "3f2504e0-4f89-11d3-9a0c-0305e82c3301"),
    ("/api/Items/7", "/api/Items/7", "7"),
])
def test_the_record_a_path_names(template, path, expected):
    assert record_segment(template, path) == expected


# ── whether the run tests the finding, and what the model is told ─────────────

def test_proof_feedback_names_every_request_of_each_access_proof():
    """VER-043: each self-made access proof cites several requests; the feedback names all of them, for every form."""
    from appsec_verifier.agent.experiments import access_proof_reads

    base = {"kind": "access-control", "path": "/api/Items/:id"}
    owner = access_proof_reads({**base, "owner": "account-1"})
    assert all(p in owner for p in ("account-1's write that creates the record with the marker", "its read of the "
                                    "record", "the same read without a role", "another normal account's read of it"))
    change = access_proof_reads({**base, "owner": "account-1", "change": {"method": "PUT", "path": "/api/Items/:id"}})
    assert "change of that record with second_marker" in change and "the owner's next read" in change
    existing = access_proof_reads({**base, "existing": "account-1"})
    assert "account-1's and the other account's GET of /api/Items" in existing
    assert "GET of" not in access_proof_reads({**base, "path": "/api/profile", "existing": "account-1"})
    reference = access_proof_reads({**base, "reference": "admin-1"})
    assert reference.startswith("admin-1's read, the same read without a role")
    for plan in ({**base, "signed_in": "account-1"}, {**base, "exposure": "x"}, {"kind": "boolean", "path": "/x"}):
        assert access_proof_reads(plan) is None


def test_the_steps_a_first_plan_keeps_are_the_requests_its_proof_cites_plus_three():
    """VER-015: the verdict, one correction and one spare step beside the requests each access proof cites; three for
    a plan whose proof the Verifier sends itself."""
    from appsec_verifier.agent.experiments import proof_steps

    base = {"kind": "access-control", "path": "/api/Items/:id"}
    assert proof_steps({**base, "existing": "account-1"}) == 9
    assert proof_steps({**base, "path": "/api/profile", "existing": "account-1"}) == 7
    assert proof_steps({**base, "owner": "account-1"}) == 7
    assert proof_steps({**base, "owner": "account-1", "change": {"method": "PUT", "path": "/api/Items/:id"}}) == 7
    assert proof_steps({**base, "reference": "admin-1"}) == 6
    assert proof_steps({**base, "resource": "basket"}) == 5            # an allowed and a denied identity's read
    assert [proof_steps(p) for p in ({**base, "signed_in": "account-1"}, {"kind": "boolean", "path": "/x"})] == [3, 3]


def test_the_test_plan_follows_the_accounts_and_the_mode():
    normal, admin = [{"role": "account-1"}, {"role": "account-2"}], [{"role": "admin-1", "privileged": True}]
    plan = _plan("access-control")
    # VER-057: any account allows the comparison without credentials, also in safe mode
    assert _blocker(plan, identities=normal) is None
    assert _blocker(plan, identities=normal, safe=False) is None
    assert _blocker(plan, identities=normal[:1] + admin) is None
    assert _blocker(plan, identities=normal[:1]) is None
    assert _blocker(plan, identities=admin) is None
    for cwe in ("CWE-306", "CWE-200", "CWE-548", "CWE-552"):
        assert _blocker(replace(plan, cwe=cwe), identities=normal[:1]) is None
        assert _blocker(replace(plan, cwe=cwe), identities=[])[0] == "identity"
    assert _blocker(plan, identities=normal, scope={"test_resources": [RESOURCE]}) is None
    assert _blocker(plan, identities=normal[1:], scope={"test_resources": [RESOURCE]})[0] == "resource"
    # VER-008, VER-010: an IDOR is another account's record; a privileged account cannot prove it, so it is not
    # tested unless an account can create the record, the operator declares one, or, without writes, a user name or
    # the list of the record's collection shows whose record it is (VER-067)
    idor = replace(plan, cwe="CWE-639")
    assert _blocker(idor, identities=normal + admin) is None              # names no GET: the source may give one
    assert _blocker(replace(idor, endpoints=(Endpoint("GET", "/api/Items/:id", True),)), identities=normal) is None
    profile = replace(idor, endpoints=(Endpoint("GET", "/api/profile", True),))
    assert _blocker(profile, identities=normal + admin)[0] == "intrusive"
    need, reason = _blocker(idor, identities=normal[:1] + admin)
    assert need == "resource" and "privileged account does not prove another account's record" in reason
    assert _blocker(idor, identities=normal + admin, safe=False) is None
    assert _blocker(idor, identities=normal + admin, scope={"test_resources": [RESOURCE]}) is None


def test_an_access_finding_without_a_request_its_proof_can_use_is_not_tested():
    """Without source, missing preparation blocks testing. Source permits diagnosis, not DELETE (VER-014)."""
    put, delete, get = (Endpoint(m, "/api/Items/:id", True) for m in ("PUT", "DELETE", "GET"))
    two, admin = ROLES[:2], ROLES[2:]
    only = _plan("access-control", delete)      # VER-008: nothing the Verifier could send, with or without the source
    for source in (False, True):
        for safe in (False, True):
            assert _blocker(only, identities=two + admin, safe=safe, source=source)[0] == "delete"
    assert _blocker(only, identities=two, safe=False, source=False, scope={"test_resources": [RESOURCE]}) is None
    for endpoints in ((put,), (put, delete)):
        plan = _plan("access-control", *endpoints)
        assert _blocker(plan, identities=two + admin, safe=False, source=False)[0] == "access"
        assert _blocker(plan, identities=two + admin, safe=False, source=True) is None
        assert _blocker(plan, identities=two, safe=False, source=False, scope={"test_resources": [RESOURCE]}) is None
    post = Endpoint("POST", "/api/Items", True)
    assert _blocker(_plan("access-control", post, get), identities=two, safe=False, source=False) is None
    # a write that names an existing record never creates one (VER-014); a comparison still can read, the one
    # without credentials with any account (VER-057)
    assert _blocker(_plan("access-control", put, get), identities=two, safe=False, source=False) is None
    assert _blocker(_plan("access-control", put, get), identities=two + admin, safe=False, source=False) is None
    assert _blocker(_plan("access-control", get), identities=two, safe=False, source=False) is None
    assert _blocker(_plan("access-control", put), identities=two, safe=False, source=False)[0] == "access"
    # an IDOR without a creating write: the list of the record's collection can still show whose record it is
    # (VER-067), a GET without a collection cannot
    idor = replace(_plan("access-control", put, get), cwe="CWE-639")
    assert _blocker(idor, identities=two, safe=False, source=False) is None
    profile = replace(_plan("access-control", put, Endpoint("GET", "/api/profile", True)), cwe="CWE-639")
    assert _blocker(profile, identities=two, safe=False, source=False)[0] == "access"
    # a write proof creates, changes by identifier and reads the changed path (VER-010)
    assert _blocker(_plan("access-control", post, put), identities=two, safe=False, source=False) is None
    assert _blocker(_plan("access-control", post), identities=two, safe=False, source=False)[1].startswith("no GET")
    assert _blocker(_plan("access-control", get), identities=two[:1] + admin, safe=False, source=False) is None
    assert _blocker(_plan("access-control"), identities=two + admin, safe=False) is None  # the route rule decides


@pytest.mark.parametrize("identities, safe, scope, cwe, expected", [
    (ROLES[:2], False, {}, "CWE-639", "Own-resource proof"),
    (ROLES, True, {}, "CWE-862", "Function-read proof (VER-078)"),            # the code decides the comparison
    (ROLES, False, {"test_resources": [RESOURCE]}, "CWE-639", "use the configured test_resource"),
    (ROLES[:2], True, {}, "CWE-639", "Existing-record proof (VER-067)"),    # two accounts, without writes
    (ROLES[:1] + ROLES[2:], True, {}, "CWE-639", "cannot be confirmed in this run"),   # no privileged comparison
])
def test_the_prompt_names_only_the_proofs_the_run_allows(identities, safe, scope, cwe, expected):
    ctx = SimpleNamespace(plan=SimpleNamespace(id="T-1", cls="access-control", cwe=cwe), identities=identities,
                          safe=safe, read_only=safe, scope=scope, marker=MARKER)
    prompt = _system(ctx)
    assert expected in prompt and M not in prompt
    assert ("Own-resource proof" in prompt) == (expected == "Own-resource proof")
    assert ("Function-read proof" in prompt) == (expected == "Function-read proof (VER-078)")
    assert "Privileged-function proof" not in prompt


@pytest.mark.parametrize("extra, named", [
    ({"reference": "admin-1", "change": CHANGE}, "'owner' is a required property for this plan (kind access-control)"),
    ({"owner": "account-2", "reference": "admin-1"},
     "an access-control plan names exactly one of resource, owner, reference, signed_in, existing; this one names "
     "owner, reference"),
    ({"owner": "account-2", "second_marker": "mine"}, "Additional properties are not allowed ('second_marker'"),
])
def test_an_invalid_declaration_names_what_to_change(tmp_path, extra, named):
    """VER-043: a declaration the experiment schema refuses says why, so one revision can fix it, instead of the
    bare refusal the agent could only guess at."""
    with pytest.raises(ToolError, match="invalid experiment declaration: ") as refused:
        _tools(tmp_path).plan_test(**_plan_args(**extra))
    assert named in str(refused.value)


def test_a_plan_without_any_access_form_names_the_forms(tmp_path):
    args = {k: v for k, v in _plan_args(owner="account-2").items() if k != "owner"}
    with pytest.raises(ToolError, match="names exactly one of resource, owner, reference, signed_in, existing; this "
                                        "one names none"):
        _tools(tmp_path).plan_test(**args)


# ── A change that names its record in a body field (VER-010) ──────────────────────────────────────

BODY_CHANGE = {"method": "PATCH", "path": "/rest/products/reviews", "id_field": "id"}


def _body_controller(tmp_path, *, owned=(), created=None):
    ctx = _ctx(tmp_path, lambda *a, **k: Resp(), safe=False, read_only=False, env=ENV, idents=IDENTITIES)
    ctx.plan = replace(ctx.plan, endpoints=(Endpoint("POST", "/rest/products/reviews", None),
                                            Endpoint("PATCH", "/rest/products/reviews", None),
                                            Endpoint("GET", "/rest/products/reviews", None)))
    ctx.marker, ctx.owned = MARKER, set(owned)
    ctx.created = set(owned) if created is None else set(created)
    c = Controller(ctx)
    c.plan = {"kind": "access-control", "path": "/rest/products/reviews", "owner": "account-1",
              "change": BODY_CHANGE, "second_marker": SECOND}
    return c


def test_a_change_plan_takes_the_record_identifier_in_a_body_field(tmp_path):
    """Run 50674876591, T-053: the finding's PATCH names the review in its body, the write proof knew identifiers
    in the path only, and the agent looped through eleven refused plans. The plan now takes change.id_field.
    Refused: id_field beside a path that names the record, and a change that names no record at all, whose refusal
    says what a write proof covers."""
    args = {**_plan_args(owner="account-1", change=BODY_CHANGE), "path": "/rest/products/reviews"}
    assert _tools(tmp_path).plan_test(**args)["accepted"] is True
    with pytest.raises(ToolError, match="names the record in its path"):
        _tools(tmp_path).plan_test(**{**_plan_args(owner="account-1", change={
            "method": "PUT", "path": "/api/Feedbacks/:id", "id_field": "id"}), "path": "/api/Feedbacks/:id"})
    with pytest.raises(ToolError, match="in a body field given as change.id_field; no write proof covers"):
        _tools(tmp_path).plan_test(**{**args, "change": {"method": "PATCH", "path": "/rest/products/reviews"}})


def test_a_body_identified_change_touches_only_the_record_the_owner_created(tmp_path):
    """Refused cases (VER-010, VER-014): another record's identifier, an identifier the creating answer returned
    but no read of the owner showed with the marker, no identifier, and a change without the marker."""
    def change(c, **body):
        c.before("http_request", {"path": "/rest/products/reviews", "method": "PATCH", "role": "account-2",
                                  "json": body})

    change(_body_controller(tmp_path, owned={"7"}), id="7", message=SECOND)
    change(_body_controller(tmp_path, owned={"7"}), id=7, message=SECOND)          # a number names it as well
    for body in ({"id": "8", "message": SECOND}, {"message": SECOND}, {"id": {"$ne": "x"}, "message": SECOND}):
        with pytest.raises(ToolError, match="only the record the owner created"):
            change(_body_controller(tmp_path, owned={"7"}), **body)
    with pytest.raises(ToolError, match="only the record the owner created"):
        change(_body_controller(tmp_path, created={"7"}), id="7", message=SECOND)
    with pytest.raises(ToolError, match="must carry"):
        change(_body_controller(tmp_path, owned={"7"}), id="7", message="x")


def _body_history(after=f'{{"id":7,"message":"{SECOND}"}}', change_id=7):
    """The owner creates a review (id 7) and reads the collection, the other account PATCHes the collection naming
    the id in the body with the second marker, the owner reads the collection again."""
    return [_plan_step(owner="account-1", change=BODY_CHANGE, second_marker=SECOND, path="/rest/products/reviews"),
            _req("account-1", '{"id":7}', 201, "POST", "/rest/products/reviews", json={"message": M}),
            _req("account-1", f'[{{"id":7,"message":"{M}"}}]', path="/rest/products/reviews"),
            _req("account-2", '{"status":"ok"}', 200, "PATCH", "/rest/products/reviews",
                 json={"id": change_id, "message": SECOND}),
            _req("account-1", f"[{after}]", path="/rest/products/reviews")]


def test_a_body_identified_change_confirms_and_another_identifier_does_not(tmp_path):
    ok = _check(_body_history(), owned={"7"}, assume=True)
    assert ok.verdict == "confirmed" and ok.proof["second_marker"] == SECOND
    other = _check(_body_history(change_id=8), owned={"7"}, assume=True)
    assert other.verdict == "inconclusive" and "created in its id field" in other.rationale


def test_only_a_record_that_shows_the_marker_ties_a_created_identifier_to_the_owner():
    """The owner's read of a collection: the created identifier counts where its record holds the marker, by `id`
    or the declared field, also in a wrapper. Refused: the identifier in a record without the marker, an
    identifier the creation did not return, and an answer that is no JSON."""
    from appsec_verifier.agent.experiments import shown_ids

    listing = json.dumps({"data": [{"_id": "a7", "message": M}, {"_id": "b8", "message": "other"},
                                   {"id": 9, "message": M}]})
    assert shown_ids(listing, {"a7", "b8"}, M, "_id") == {"a7"}
    assert shown_ids(listing, {"9"}, M, "_id") == {"9"}
    assert shown_ids(listing, {"zz"}, M, "_id") == set()
    assert shown_ids(f"a7 {M}", {"a7"}, M, "_id") == set()


def test_a_refused_delete_says_at_once_that_no_proof_sends_one(tmp_path):
    """Run 50674876591, T-051: a finding whose only request deletes tried five plans before it gave up. DELETE is
    still refused in a plan, a change and a request, and nothing is sent; the refusal now says that none ever is."""
    from appsec_verifier.agent.steps import check_action

    plan = _plan_args(owner="account-1")
    for args in ({**plan, "method": "DELETE"}, {**plan, "change": {"method": "DELETE", "path": "/api/F/:id"}}):
        refused = check_action({"tool": "plan_test", "args": args})
        assert refused["refused"] == "plan_test" and "tool" not in refused
        assert "never sends a DELETE (VER-014)" in refused["error"]
    other = check_action({"tool": "plan_test", "args": {**plan, "method": "TRACE"}})
    assert "refused" in other and "DELETE (VER-014)" not in other["error"]
    sent = []
    tools = _tools(tmp_path, transport=lambda *a, **k: sent.append(a) or Resp())
    with pytest.raises(ToolError, match="DELETE is never sent.*no proof covers a DELETE"):
        tools.http_request(path="/api/Feedbacks/7", method="DELETE", role="account-1")
    assert sent == []
