"""A confirmed verdict stands only with the proof its class requires, checked in
code against the cited steps (VER-009 to VER-013, VER-022)."""

from __future__ import annotations

import copy
import json
from types import SimpleNamespace

import pytest

from appsec_verifier.agent.proof import check_proof, proof_ready
from appsec_verifier.verify.probes import ProbeResult


def test_proof_ready_reports_code_checked_signals_only():
    xss_exec = {"tool": "browser_check", "args": {"path": "/#/x"},
                "result": {"executed": True, "context_verified": True}}
    xss_reflect = {"tool": "browser_check", "args": {"path": "/#/x"},
                   "result": {"executed": False, "context_verified": True}}
    assert proof_ready(_ctx("xss"), [xss_reflect, xss_exec]) == [2]
    assert proof_ready(_ctx("xss"), [xss_reflect]) is None
    hit = {"tool": "http_request", "args": {"path": "/x"}, "result": {"status": 200, "callback_hit": True}}
    assert proof_ready(_ctx("ssrf"), [hit]) == [1]
    read = {"tool": "http_request", "args": {"path": "/x"}, "result": {"status": 200, "marker_read": True}}
    assert proof_ready(_ctx("path-traversal", scope={}), [read]) == [1]
    # Injection readiness is reported by the experiment feedback, not here.
    assert proof_ready(_ctx("injection"), [hit]) is None


def test_proof_ready_for_xss_keeps_the_route_and_echo_rules_of_the_proof_check():
    """WP3: proof_ready never points at a step _xss would then reject: another variant's route, or a request
    that already carried the joined marker."""
    ctx = _ctx("xss", marker=("m1", "m2"))
    ctx.plan.verification_context = {"variants": [{"id": "v-search", "request": {"method": "GET",
                                                                                 "path": "/#/search"}}]}
    executed = {"executed": True, "context_verified": True}
    on_route = {"tool": "browser_check", "args": {"path": "/#/search?q=<svg>"}, "result": executed}
    other_route = {"tool": "browser_check", "args": {"path": "/#/profile?name=<svg>"}, "result": executed}
    echoed = {"tool": "browser_check", "args": {"path": "/#/search?q=m1m2"}, "result": executed}
    assert proof_ready(ctx, [other_route]) is None
    assert proof_ready(ctx, [echoed]) is None
    assert proof_ready(ctx, [other_route, on_route]) == [2]


def test_proof_ready_for_open_redirect_and_never_for_access_control():
    ctx = _ctx("open-redirect", marker=("m1", "m2"), target_base="https://app.example.com")
    to_marker = {"tool": "http_request", "args": {"path": "/redirect"},
                 "result": {"status": 302, "location": "https://m1m2.invalid/"}}
    elsewhere = {"tool": "http_request", "args": {"path": "/redirect"},
                 "result": {"status": 302, "location": "https://example.org/"}}
    assert proof_ready(ctx, [elsewhere]) is None
    assert proof_ready(ctx, [elsewhere, to_marker]) == [2]
    contrast = {"tool": "http_request", "args": {"path": "/rest/basket/2", "role": "b"},
                "result": {"status": 200, "length": 20}}
    assert proof_ready(_ctx("access-control"), [contrast, contrast]) is None


def _ctx(cls, **kw):
    return SimpleNamespace(**{"plan": SimpleNamespace(id="T-1", cls=cls), "sessions": None, "evidence_dir": None,
                              **kw})


def _req(role="alice", path="/rest/basket/2", status=200, length=40, sha="h1", method=None, params=None, body=None):
    args = {"path": path}
    for key, value in (("role", role), ("method", method), ("params", params), ("json", body)):
        if value is not None:
            args[key] = value
    return {"tool": "http_request", "args": args,
            "result": {"role": role, "status": status, "length": length, "body_sha256": sha}}


def _check(cls, history, cited, verdict="confirmed", **ctx):
    result = ProbeResult(verdict=verdict, confidence="high", rationale="the model says so")
    if cls == "access-control":
        history, cited, extra = _access_fixture(history, cited)
        ctx = {**extra, **ctx}
    return check_proof(_ctx(cls, **ctx), history, result, cited)


def _access_fixture(history, cited):
    history = copy.deepcopy(history)
    first = next((h["args"] for h in history if h.get("tool") == "http_request"), {})
    plan = {"tool": "plan_test", "args": {"kind": "access-control", "hypothesis": "Other account reads owner data",
            "path": "/rest/basket/2", "resource": "basket"}, "result": {"accepted": True}}
    resource = {"id": "basket", "finding_id": "T-1", "path": "/rest/basket/2", "allowed_roles": ["alice"],
                "denied_roles": ["bob", "anonymous"], "pointer": "/marker", "value": "owner-test-marker",
                "params": first.get("params") or {}, "json": first.get("json") or {}}
    history.insert(0, plan)
    responses = {n: {"body": '{"marker":"owner-test-marker"}', "complete": True,
                     "identity": h.get("args", {}).get("role", "anonymous")}
                 for n, h in enumerate(history, 1) if h.get("tool") == "http_request"}
    cited = [n + 1 if type(n) is int and n > 0 else n for n in cited] if isinstance(cited, list) else cited
    return history, cited, {"scope": {"test_resources": [resource]}, "responses": responses}


READ = {"tool": "read_source", "args": {"path": "r.ts"}, "result": {"path": "r.ts", "start_line": 1}}


# ── access-control (VER-010) ──────────────────────────────────────────────────

@pytest.mark.parametrize("history, cited", [
    ([_req("alice"), _req("bob")], [1, 2]),
    ([READ, _req("alice"), _req(None)], [2, 3]),                                   # anonymous vs identity
    ([_req("alice", method="get"), _req("bob", method="GET", params={})], [1, 2]),  # defaults compare equal
    ([_req("alice", status=403), _req("alice"), _req("bob")], [1, 2, 3]),          # one qualifying pair suffices
])
def test_access_control_contrast_confirms(history, cited):
    assert _check("access-control", history, cited).verdict == "confirmed"


@pytest.mark.parametrize("history, cited, reason", [
    ([_req("alice"), _req("bob")], None, "at least two steps"),
    ([_req("alice"), _req("bob")], [1], "at least two steps"),
    ([_req("alice"), _req("bob")], [1, 9], "does not exist"),
    ([_req("alice"), _req("bob")], [0, 1], "does not exist"),
    ([_req("alice"), _req("bob")], [1, True], "distinct integer"),
    ([READ, _req("bob")], [1, 2], "not an answered http_request"),
    ([_req("alice"), {"tool": "http_request", "args": {"path": "/x"}, "result": {"error": "refused"}}], [1, 2],
     "not an answered http_request"),
    ([_req("alice"), _req("alice")], [1, 2], "independent denied identity"),          # no contrast
    ([_req("alice"), _req("bob", status=403)], [1, 2], "independent denied identity"),  # the control held
    ([_req("alice"), _req("bob", length=0)], [1, 2], "independent denied identity"),   # nothing was read
    ([_req("alice"), _req("bob", path="/rest/basket/3")], [1, 2], "declared resource with the same inputs"),
    ([_req("alice", params={"id": 2}), _req("bob", params={"id": 3})], [1, 2],
     "declared resource with the same inputs"),
    ([_req("alice"), _req("bob", method="POST")], [1, 2], "declared resource with the same inputs"),
])
def test_access_control_without_the_contrast_is_downgraded(history, cited, reason):
    res = _check("access-control", history, cited)
    assert res.verdict == "inconclusive" and reason in res.rationale
    assert res.rationale.startswith("indicative, not proven") and "the model says so" in res.rationale


# ── injection (VER-011) ───────────────────────────────────────────────────────

@pytest.mark.parametrize("history", [
    [_req(params={"q": "1' AND '1'='1"}, sha="h1"), _req(params={"q": "1' AND '1'='2"}, sha="h2")],
    [_req(params={"q": "x"}, status=200), _req(params={"q": "x'"}, status=500, sha="h1")],
    [_req(method="POST", body={"q": "a"}, sha="h1"), _req(method="POST", body={"q": "a'--"}, sha="h3")],
])
def test_a_bare_status_or_body_flip_no_longer_confirms(history):
    res = _check("injection", history, [1, 2])
    assert res.verdict == "inconclusive" and "declare a plan_test" in res.rationale


@pytest.mark.parametrize("history", [
    [_req(params={"q": "a"}, sha="h1"), _req(params={"q": "a"}, sha="h2")],          # same input
    [_req(params={"q": "a"}), _req(params={"q": "b"})],                              # same answer
    [_req("alice", params={"q": "a"}), _req("bob", params={"q": "b"}, sha="h2")],    # different identity
    [_req(path="/a", params={"q": "a"}), _req(path="/b", params={"q": "b"}, sha="h2")],
])
def test_injection_without_a_flip_is_downgraded(history):
    res = _check("injection", history, [1, 2])
    assert res.verdict == "inconclusive" and "declare a plan_test" in res.rationale


def _timed(q, ms, path="/rest/search", role="alice"):
    step = _req(role, path=path, params={"q": q}, sha="same")                 # same status and body throughout
    step["result"]["elapsed_ms"] = ms
    return step


@pytest.mark.parametrize("history", [
    [_timed("a", 80), _timed("a' AND SLEEP(3)--", 3100), _timed("b", 95), _timed("b' AND SLEEP(3)--", 3050)],
    [_timed("a", 80), _timed("a", 120), _timed("x' OR SLEEP(3)--", 3200), _timed("x' OR SLEEP(3)--", 3150)],
])
def test_undeclared_timing_samples_are_insufficient(history, tmp_path):
    res = check_proof(_ctx("injection", evidence_dir=tmp_path / "evidence"), history,
                      ProbeResult(verdict="confirmed"), list(range(1, len(history) + 1)))
    assert res.verdict == "inconclusive" and "declare a plan_test" in res.rationale


@pytest.mark.parametrize("history", [
    [_timed("a", 80), _timed("a' SLEEP", 3100)],                                    # one of each
    [_timed("a", 80), _timed("b", 90), _timed("a' SLEEP", 3100)],                   # one delayed
    [_timed("a", 80), _timed("b", 90), _timed("c", 1500), _timed("d", 2000)],       # under 2 s apart
    [_timed("a", 80), _timed("b", 1500), _timed("c", 3100), _timed("d", 3200)],     # a slow undelayed one
    [_timed("a", 80), _timed("b", 90), _timed("a", 3100), _timed("b", 3200)],       # same input, slow once
    [_timed("a", 80), _timed("b", 90), _timed("c", 3100, role="bob"), _timed("d", 3200, role="bob")],
    [_timed("a", 80), _timed("b", 90), _timed("c", 3100, path="/x"), _timed("d", 3200, path="/x")],
    [_req(params={"q": "a"}, sha="s"), _req(params={"q": "b"}, sha="s"),            # no timing at all
     _req(params={"q": "c"}, sha="s"), _req(params={"q": "d"}, sha="s")],
])
def test_injection_without_a_clear_delay_is_downgraded(history):
    res = _check("injection", history, list(range(1, len(history) + 1)))
    assert res.verdict == "inconclusive" and "declare a plan_test" in res.rationale


# ── xss (VER-009) ─────────────────────────────────────────────────────────────

def _xss_history(checked_path):
    plan = {"tool": "plan_test", "args": {"kind": "execution", "hypothesis": "q reaches innerHTML",
                                          "path": "/#/search?q=<test>"}, "result": {"accepted": True}}
    check = {"tool": "browser_check", "args": {"path": checked_path},
             "result": {"executed": True, "context_verified": True, "evidence": []}}
    return [plan, check]


@pytest.mark.parametrize("checked_path, verdict", [
    ("/#/search?q=<svg/onload=alert('m1'.concat('m2'))>", "confirmed"),
    ("/#/score-board?q=<svg/onload=alert('m1'.concat('m2'))>", "inconclusive"),  # another route of the app
    ("/search?q=<svg/onload=alert('m1'.concat('m2'))>", "inconclusive"),         # not the planned # route
])
def test_xss_execution_counts_only_on_the_planned_route(checked_path, verdict):
    res = _check("xss", _xss_history(checked_path), [2], marker=("m1", "m2"))
    assert res.verdict == verdict
    if verdict == "inconclusive":
        assert "no browser_check saw the marker execute on the finding's route /#/search?q=<test>" in res.rationale


@pytest.mark.parametrize("checked_path, broke, label", [
    ("/#/search?q=<svg/onload=x>", True, "indicative: breaks HTML context"),
    ("/#/search?q=<svg/onload=x>", False, "indicative, not executed"),
    ("/#/score-board?q=<svg/onload=x>", True, "indicative, not executed"),   # a break on another route
])
def test_a_markup_break_without_execution_stays_indicative(checked_path, broke, label):
    """VER-009: a marker that broke out of its HTML context but did not execute is a stronger indicative signal,
    never a confirmation; only a break on the finding's route counts."""
    plan, check = _xss_history(checked_path)
    check["result"] = {"executed": False, "context_verified": False, "markup_break": broke, "evidence": []}
    res = _check("xss", [plan, check], [2], marker=("m1", "m2"))
    assert res.verdict == "inconclusive" and res.rationale.startswith(label + ":")


def test_an_execution_before_the_latest_plan_counts_and_a_missing_assumption_blocks_nothing():
    """VER-043: a plan revised after the browser saw the marker execute does not discard the execution."""
    plan, check = _xss_history("/#/search?q=<svg/onload=alert('m1'.concat('m2'))>")
    plan["args"]["strategy"] = {"prerequisites": [{"condition": "q reaches the sink", "status": "missing"}]}
    assert _check("xss", [check, plan], [1], marker=("m1", "m2")).verdict == "confirmed"


def test_an_operator_resource_contrast_sent_before_the_plan_counts():
    history, cited, extra = _access_fixture([_req("alice"), _req("bob")], [1, 2])
    history = [*history[1:], history[0]]                    # the plan follows the requests it describes
    responses = {n - 1: r for n, r in extra["responses"].items()}
    res = check_proof(_ctx("access-control", scope=extra["scope"], responses=responses), history,
                      ProbeResult(verdict="confirmed", confidence="high", rationale="claim"), [1, 2])
    assert res.verdict == "confirmed"


# ── open redirect (VER-012) ───────────────────────────────────────────────────

MARKER = ("vrf0a1b2c3d", "4e5f6a7b")
HOST = "vrf0a1b2c3d4e5f6a7b.invalid"
NO_REDIRECT = "answered with a redirect"


def _redirect(location, status=302, path="/redirect"):
    step = _req(None, path=path, status=status, params={"to": f"https://{HOST}/"})
    if location is not None:
        step["result"]["location"] = location
    return step


@pytest.mark.parametrize("step", [
    _redirect(f"https://{HOST}/"),
    _redirect(f"https://{HOST.upper()}:8443/x?https://github.com/allowed"),          # wrapped past an allow-list
    _redirect(f"//{HOST}/x", status=301),                                            # scheme-relative
    _redirect(f"http://{HOST}./", status=308),                                       # trailing dot
])
def test_open_redirect_to_the_marker_host_confirms(step):
    res = _check("open-redirect", [READ, step], [2], marker=MARKER, target_base="https://app.example.com")
    assert res.verdict == "confirmed"


@pytest.mark.parametrize("history, cited, reason", [
    ([_redirect(f"https://{HOST}/")], None, "at least one step"),
    ([_redirect(f"https://{HOST}/")], [], "at least one step"),
    ([READ, _redirect(f"https://{HOST}/")], [1], "not an answered http_request"),
    ([_redirect(f"https://{HOST}/", status=200)], [1], NO_REDIRECT),                    # not a redirect
    ([_redirect(f"https://{HOST}/", status=304)], [1], NO_REDIRECT),
    ([_redirect(None)], [1], NO_REDIRECT),                                               # no location
    ([_redirect(f"https://app.example.com/login?next=https://{HOST}/")], [1], NO_REDIRECT),  # marker only in query
    ([_redirect(f"/{HOST}/x")], [1], NO_REDIRECT),                                     # relative: stays on target
    ([_redirect(f"https://{HOST}.evil.example/")], [1], NO_REDIRECT),                  # marker as a subdomain
    ([_redirect("https://vrf00000000ffffffff.invalid/")], [1], NO_REDIRECT),           # another finding's host
    ([_redirect("https://[::1/")], [1], NO_REDIRECT),                                  # unparseable location
])
def test_open_redirect_without_the_marker_redirect_is_downgraded(history, cited, reason):
    res = _check("open-redirect", history, cited, marker=MARKER, target_base="https://app.example.com")
    assert res.verdict == "inconclusive" and reason in res.rationale


def test_open_redirect_without_a_marker_is_never_confirmed():
    res = _check("open-redirect", [_redirect("https://.invalid/")], [1], marker=("", ""), target_base="")
    assert res.verdict == "inconclusive" and "no redirect marker" in res.rationale


def test_open_redirect_evidence_names_the_host_not_the_location(tmp_path):
    step = _redirect(f"https://{HOST}/?session=abc123")
    res = check_proof(_ctx("open-redirect", marker=MARKER, target_base="https://app.example.com",
                           evidence_dir=tmp_path / "evidence"), [step], ProbeResult(verdict="confirmed"), [1])
    record = json.loads((tmp_path / "evidence" / "T-1-exchanges.json").read_text())
    assert res.verdict == "confirmed" and record["exchanges"][0]["location_host"] == HOST
    assert "abc123" not in json.dumps(record)


# ── path traversal (VER-012) ──────────────────────────────────────────────────

CONTENT = "vrfMarkerContent0123456789"
TRAVERSAL_SCOPE = {"marker_file": {"path": "/srv/verifier-marker.txt", "content": CONTENT}}
NO_READ = "content of the scope's marker file"


def _read(marker_read, params=None):
    step = _req(None, path="/download", params=params or {"file": "../../srv/verifier-marker.txt"})
    step["result"]["marker_read"] = marker_read
    return step


def test_traversal_that_read_the_marker_file_confirms(tmp_path):
    res = check_proof(_ctx("path-traversal", scope=TRAVERSAL_SCOPE, evidence_dir=tmp_path / "evidence"),
                      [READ, _read(False), _read(True)], ProbeResult(verdict="confirmed"), [3])
    record = json.loads((tmp_path / "evidence" / "T-1-exchanges.json").read_text())
    assert res.verdict == "confirmed" and record["exchanges"][0]["marker_read"] is True
    assert CONTENT not in json.dumps(record)


@pytest.mark.parametrize("history, cited, scope, reason", [
    ([_read(True)], [1], {}, "names no marker file"),
    ([_read(True)], None, TRAVERSAL_SCOPE, "at least one step"),
    ([_read(False)], [1], TRAVERSAL_SCOPE, NO_READ),
    ([_req(None)], [1], TRAVERSAL_SCOPE, NO_READ),                               # no marker_read at all
    ([_read(True, params={"q": CONTENT})], [1], TRAVERSAL_SCOPE, NO_READ),       # an echo, not a read
    ([_read("yes")], [1], TRAVERSAL_SCOPE, NO_READ),                              # only True counts
])
def test_traversal_without_a_read_marker_is_downgraded(history, cited, scope, reason):
    res = _check("path-traversal", history, cited, scope=scope)
    assert res.verdict == "inconclusive" and reason in res.rationale


# ── SSRF (VER-012) ────────────────────────────────────────────────────────────

class FakeListener:
    def __init__(self, hits):
        self._hits = hits

    def hits(self, marker):
        return list(self._hits.get(marker, []))


def test_ssrf_confirms_on_a_listener_hit_and_records_it(tmp_path):
    hit = {"at": "2026-11-07T10:00:00Z", "method": "GET", "source": "127.0.0.1"}
    listener = FakeListener({"vrf0a1b2c3d4e5f6a7b": [hit]})
    ctx = _ctx("ssrf", listener=listener, marker=MARKER, evidence_dir=tmp_path / "evidence")
    ctx.scope = {"callback": {"expect_rejected": True}}
    ctx.callback_records = {"fresh-attempt": [hit]}
    history = [{"tool": "http_request", "result": {"callback_hit": True, "callback_attempt": "fresh-attempt"}}]
    res = check_proof(ctx, history, ProbeResult(verdict="confirmed"), None)
    path = tmp_path / "evidence" / "T-1-callback-hits.json"
    assert res.verdict == "confirmed" and res.evidence[0]["kind"] == "callback"
    assert json.loads(path.read_text())["callback_hits"] == [hit] and (path.stat().st_mode & 0o777) == 0o600


@pytest.mark.parametrize("listener, marker, reason", [
    (None, MARKER, "no callback listener"),
    (FakeListener({}), ("", ""), "no callback listener"),
    (FakeListener({}), MARKER, "observation window"),
    (FakeListener({"vrf00000000ffffffff": [{"at": "t"}]}), MARKER, "observation window"),  # other finding
])
def test_ssrf_without_a_hit_is_downgraded(listener, marker, reason):
    res = _check("ssrf", [_req(None)], [1], listener=listener, marker=marker)
    assert res.verdict == "inconclusive" and reason in res.rationale


# ── out-of-band injection (VER-048) ───────────────────────────────────────────

_OOB_URL = "http://127.0.0.1:9/vrf0a1b2c3d4e5f6a7b"
_OOB_POS = "#{http.get('" + _OOB_URL + "')}"


def _oob_plan():
    return {"tool": "plan_test",
            "args": {"kind": "boolean", "hypothesis": "username reaches a template evaluation sink",
                     "path": "/profile", "method": "POST", "input_location": "json", "input_name": "username",
                     "oob_template": "#{http.get('{{callback}}')}", "positive": _OOB_POS, "negative": _OOB_URL},
            "result": {"accepted": True}}


def _oob_req(value, hit):
    return {"tool": "http_request",
            "args": {"path": "/profile", "method": "POST", "json": {"username": value}},
            "result": {"status": 200, "callback_hit": hit, "callback_attempt": "a", "role": None}}


def test_oob_injection_confirms_on_a_positive_hit_and_a_quiet_inert_control(tmp_path):
    history = [_oob_plan(), _oob_req(_OOB_POS, True), _oob_req(_OOB_POS, True), _oob_req(_OOB_URL, False)]
    res = check_proof(_ctx("injection", evidence_dir=tmp_path / "evidence"),
                      history, ProbeResult(verdict="confirmed"), [2, 3, 4])
    assert res.verdict == "confirmed" and res.confidence == "medium"


@pytest.mark.parametrize("history, cited, reason", [
    ([_oob_plan(), _oob_req(_OOB_POS, True), _oob_req(_OOB_POS, True), _oob_req(_OOB_URL, True)], [2, 3, 4],
     "inert-URL control reached the listener"),
    ([_oob_plan(), _oob_req(_OOB_POS, True), _oob_req(_OOB_POS, False), _oob_req(_OOB_URL, False)], [2, 3, 4],
     "correlated callback hit"),
    ([_oob_plan(), _oob_req(_OOB_POS, True), _oob_req(_OOB_URL, False)], [2, 3],
     "at least twice"),
    ([_oob_plan(), _oob_req(_OOB_POS, True), _oob_req(_OOB_POS, True)], [2, 3],
     "inert-URL control, whose missing callback"),
])
def test_oob_injection_downgrades(history, cited, reason):
    res = _check("injection", history, cited)
    assert res.verdict == "inconclusive" and reason in res.rationale


# ── auth-artifact injection (VER-049) ─────────────────────────────────────────

def _auth_plan():
    return {"tool": "plan_test",
            "args": {"kind": "boolean", "hypothesis": "email is spliced into the login SQL query",
                     "path": "/rest/user/login", "method": "POST", "input_location": "json", "input_name": "email",
                     "pointer": "/authentication/token", "auth_artifact": True, "baseline": "nobody@x",
                     "sql_template": "x' OR {{predicate}} -- ", "positive": "x' OR (1=1) -- ",
                     "negative": "x' OR (1=2) -- ", "positive_other": "x' OR (2<>1) -- ",
                     "negative_other": "x' OR (2<>2) -- "},
            "result": {"accepted": True}}


def _auth_req(value, authenticated):
    return {"tool": "http_request",
            "args": {"path": "/rest/user/login", "method": "POST", "json": {"email": value, "password": "p"}},
            "result": {"status": 200 if authenticated else 401, "auth_artifact": authenticated, "role": None,
                       "auth_access": {"path": "/protected", "status": 200 if authenticated else 401,
                                       "matched": authenticated, "artifact_supplied": authenticated,
                                       "pointer": "/marker", "value": "owned-test-marker"}}}


_AUTH_HISTORY = [
    _auth_plan(),
    _auth_req("x' OR (1=1) -- ", True), _auth_req("x' OR (2<>1) -- ", True),      # true predicates authenticate
    _auth_req("nobody@x", False), _auth_req("x' OR (1=2) -- ", False), _auth_req("x' OR (2<>2) -- ", False),
]


def test_auth_artifact_injection_confirms_on_the_true_false_auth_flip(tmp_path):
    res = check_proof(_ctx("injection", evidence_dir=tmp_path / "evidence", scope={"auth_checks": [
        {"finding_id": "T-1", "login_path": "/rest/user/login", "path": "/protected",
         "pointer": "/marker", "value": "owned-test-marker"}]}),
                      _AUTH_HISTORY, ProbeResult(verdict="confirmed"), [2, 3, 4, 5, 6])
    assert res.verdict == "confirmed" and res.confidence == "medium"


@pytest.mark.parametrize("flip, reason", [
    ({4: True}, "also authenticated"),              # the baseline authenticates too
    ({5: True}, "also authenticated"),              # a false predicate authenticates
    ({2: False}, "every true-predicate control"),   # a true predicate does not authenticate
])
def test_auth_artifact_injection_downgrades(flip, reason):
    history = copy.deepcopy(_AUTH_HISTORY)
    for step, value in flip.items():
        history[step - 1]["result"]["auth_artifact"] = value
    res = _check("injection", history, [2, 3, 4, 5, 6])
    assert res.verdict == "inconclusive" and reason in res.rationale


def _sql_plan():
    return {"tool": "plan_test",
            "args": {"kind": "boolean", "hypothesis": "q is spliced into the product search SQL",
                     "path": "/rest/products/search", "method": "GET", "input_location": "params",
                     "input_name": "q", "pointer": "/data", "baseline": "x",
                     "sql_template": "x%' AND {{predicate}})) -- ",
                     "positive": "x%' AND (397515=397515))) -- ", "negative": "x%' AND (397515=402298))) -- ",
                     "positive_other": "x%' AND (402298<>397515))) -- ",
                     "negative_other": "x%' AND (402298<>402298))) -- "},
            "result": {"accepted": True}}


_TRUE_SET = '{"status":"success","data":[{"id":1,"name":"Apple Juice"}]}'
_EMPTY_SET = '{"status":"success","data":[]}'
# The uninjected baseline matches on name and description, so it is a larger set than the true injection.
_BASELINE_SET = '{"status":"success","data":[{"id":1,"name":"A"},{"id":2,"name":"B"},{"id":3,"name":"C"}]}'


def _sql_fixture(positive_other=_TRUE_SET):
    plan = _sql_plan()
    args = plan["args"]
    order = [("baseline", _BASELINE_SET), ("positive", _TRUE_SET), ("negative", _EMPTY_SET),
             ("positive_other", positive_other), ("negative_other", _EMPTY_SET)] * 2
    history, responses = [plan], {}
    for key, body in order:
        history.append(_req(path="/rest/products/search", method="GET", params={"q": args[key]}))
        responses[len(history)] = {"body": body, "complete": True}
    return history, list(range(2, len(history) + 1)), responses


def test_a_collection_emptiness_flip_confirms_without_matching_the_baseline(tmp_path):
    history, cited, responses = _sql_fixture()
    res = check_proof(_ctx("injection", evidence_dir=tmp_path / "evidence", responses=responses),
                      history, ProbeResult(verdict="confirmed"), cited)
    assert res.verdict == "confirmed" and res.confidence == "medium"


def _later_plan():
    return {"tool": "plan_test", "result": {"accepted": True},
            "args": {"kind": "timing", "hypothesis": "a delay follows the input", "path": "/rest/products/search",
                     "method": "GET", "input_location": "params", "input_name": "q", "baseline": "x",
                     "positive": "x' AND sleep(2) -- "}}


def test_an_experiment_stays_checkable_against_its_own_plan_after_a_later_plan(tmp_path):
    """VER-011, VER-043: a later plan, for example one a technical QA question led to, does not void an earlier
    experiment; its cited steps are checked against the plan that governed them."""
    history, cited, responses = _sql_fixture()
    history.append(_later_plan())
    res = check_proof(_ctx("injection", evidence_dir=tmp_path / "evidence", responses=responses),
                      history, ProbeResult(verdict="confirmed"), cited)
    assert res.verdict == "confirmed" and res.proof["kind"] == "boolean"
    assert res.proof["hypothesis"] == "q is spliced into the product search SQL"


def test_a_negative_verdict_checks_each_cited_experiment_against_its_own_plan(tmp_path):
    """VER-013: a negative verdict may cite several experiments; each is checked against its own plan, so a
    confirming flip in the first one is named, not hidden behind the later plan."""
    history, cited, responses = _sql_fixture()
    history.append(_later_plan())
    history += [_req(path="/rest/products/search", method="GET", params={"q": "x"}),
                _req(path="/rest/products/search", method="GET", params={"q": "x' AND sleep(2) -- "})]
    res = check_proof(_ctx("injection", evidence_dir=tmp_path / "evidence", responses=responses),
                      history, ProbeResult(verdict="not-reproducible"), [*cited, 13, 14])
    assert res.verdict == "inconclusive"
    assert "the true and false controls answer differently, so this is no negative result (experiment of step 1)" \
        in res.rationale


def test_input_variation_not_decided_by_truth_value_is_downgraded(tmp_path):
    # A true predicate's complement observes a different result, so the signal tracks the literal
    # text rather than the predicate's truth value; that is ordinary input dependence, not injection.
    history, cited, responses = _sql_fixture(positive_other='{"status":"success","data":[{"id":9,"name":"Other"}]}')
    res = check_proof(_ctx("injection", evidence_dir=tmp_path / "evidence", responses=responses),
                      history, ProbeResult(verdict="confirmed"), cited)
    assert res.verdict == "inconclusive" and "complementary true predicates" in res.rationale


# ── unknown classes ───────────────────────────────────────────────────────────


def test_an_unknown_class_is_never_confirmed():
    assert _check("crypto", [_req("alice"), _req("bob")], [1, 2]).verdict == "inconclusive"


@pytest.mark.parametrize("verdict", ["not-reproducible", "blocked-by-control", "inconclusive"])
def test_other_verdicts_pass_unchanged(verdict):
    res = _check("ssrf", [], None, verdict=verdict)
    if verdict == "inconclusive":
        assert res.verdict == verdict and res.rationale == "the model says so"
    else:
        assert res.verdict == "not-attempted" and "no answered target request" in res.rationale


# ── evidence record (VER-022) ─────────────────────────────────────────────────

def test_the_evidence_record_is_the_codes_redacted_and_owner_only(tmp_path):
    secret = {"token": "Bearer s3cret-value"}
    history = [_req("alice", params=secret), _req("bob", params=secret)]
    sessions = SimpleNamespace(redact=lambda v: json.loads(json.dumps(v).replace("s3cret-value", "[redacted]")))
    result = ProbeResult(verdict="confirmed", rationale="r", evidence=[{"kind": "note", "path": "model-made.txt"}])
    history, cited, extra = _access_fixture(history, [1, 2])
    res = check_proof(_ctx("access-control", sessions=sessions, evidence_dir=tmp_path / "evidence", **extra),
                      history, result, cited)
    path = tmp_path / "evidence" / "T-1-exchanges.json"
    assert [e["path"] for e in res.evidence] == ["evidence/T-1-exchanges.json"]   # the model's evidence is replaced
    assert "s3cret-value" not in path.read_text() and (path.stat().st_mode & 0o777) == 0o600
    assert json.loads(path.read_text())["exchanges"][1]["role"] == "bob"


def test_every_proof_form_the_check_records_is_described_and_every_description_is_reachable():
    """The console and report describe a confirmation by the form the check accepted (verify/probes.py); a form
    without a description would fall back to its class's sentence, which for the comparison without credentials
    says the opposite of what it showed (T-058, run 133)."""
    from appsec_verifier.agent.proof import proof_form
    from appsec_verifier.verify.probes import DEFAULT_FORMS, PROOF_FORMS

    plans = {"injection": [{"oob_template": "x"}, {"auth_artifact": True}, {"error_set": [{"name": "'"}]},
                           {"markers": {"positive": "a"}}, {"expression_template": "x"},
                           {"name_set": [{"name": "undefined"}]}],
             "access-control": [{"signed_in": "a"}, {"change": {"method": "PUT"}, "owner": "a"}, {"owner": "a"},
                                {"existing": "a"}, {"reference": "b"}]}
    forms = {proof_form(cls, plan) for cls, listed in plans.items() for plan in listed}
    forms |= {proof_form(cls, {}) for cls in DEFAULT_FORMS}
    forms |= {"archive-marker", "selected-access", "declared-exposure", "auth-artifact",   # checked or legacy forms
              "listed-record",                       # an existing record shown by the lists (VER-067)
              "open-record",                         # an account's record read without a login (VER-087)
              "record-change-without-login"}         # a change sent without credentials (VER-010)
    assert forms == set(PROOF_FORMS)
    assert proof_form("access-control", {"change": {"method": "PUT"}, "owner": "a"}) == "record-change"


# ── a negative verdict the recorded experiments already meet (VER-043, VER-013) ───────────────────────────────────

_ITEMS = '{"items":[{"id":7,"name":"seven"}]}'
_NO_ITEMS = '{"items":[]}'


def _negative_fixture(quoted_true=_NO_ITEMS, *, timing=True):
    """Two boolean experiments on one path input, a numeric and a quoted context, whose true and false controls
    answer alike with an empty list while the baseline lists one record; then a timing plan the agent added.
    Generic data, the shape of the run of 2026-12-09 (inconclusive-causes-juice-2026-12-09.md)."""
    history, responses, accepted = [], {}, {}

    def plan(kind, **extra):
        args = {"kind": kind, "hypothesis": "id reaches an evaluated predicate", "path": "/api/items/:id",
                "method": "GET", "input_location": "path", "input_name": "id", "role": "alice", "baseline": "7",
                "pointer": "/items", **extra}
        history.append({"tool": "plan_test", "args": args, "result": {"accepted": True, "experiment": args}})
        accepted[len(history)] = args
        return args

    def controls(args, groups, bodies):
        steps = []
        for _ in range(2):
            for group in groups:
                history.append({"tool": "http_request", "experiment": True,
                                "args": {"path": "/api/items/:id", "method": "GET", "role": "alice",
                                         "path_inputs": {"id": args[group]}},
                                "result": {"role": "alice", "status": 200, "length": 10}})
                responses[len(history)] = {"body": bodies.get(group, _NO_ITEMS), "complete": True}
                steps.append(len(history))
        history.append({"tool": "experiment", "args": {}, "result": {"proof": "missing", "steps": steps}})
        return steps

    groups = ("baseline", "positive", "negative", "positive_other", "negative_other")
    numeric = plan("boolean", js_predicate_template="7 && {{predicate}}", positive="7 && (1===1)",
                   negative="7 && (1===2)", positive_other="7 && (2!==1)", negative_other="7 && (2!==2)")
    first = controls(numeric, groups, {"baseline": _ITEMS})
    quoted = plan("boolean", js_predicate_template="7' && {{predicate}} && 'a'=='a",
                  positive="7' && (3===3) && 'a'=='a", negative="7' && (3===4) && 'a'=='a",
                  positive_other="7' && (4!==3) && 'a'=='a", negative_other="7' && (4!==4) && 'a'=='a")
    second = controls(quoted, groups, {"baseline": _ITEMS, "positive": quoted_true, "positive_other": quoted_true})
    third = []
    if timing:
        delay = plan("timing", positive="7 && sleep(2000)")
        third = controls(delay, ("baseline", "positive"), {"baseline": _ITEMS})
    return history, responses, accepted, first, second, third


def _neg_ctx(tmp_path, responses, accepted):
    return _ctx("injection", evidence_dir=tmp_path / "evidence", responses=responses, accepted_plans=accepted)


def test_the_steps_that_already_meet_a_negative_verdict_are_named_without_a_plan_that_cannot_carry_it(tmp_path):
    """VER-043: as for a confirmation, the agent is told which recorded steps meet a negative verdict. The timing
    plan cannot carry one and is left out; the named steps pass the check the verdict then meets, and citing the
    timing plan with them is still refused, so the rule itself is unchanged."""
    from appsec_verifier.agent.proof import negative_ready

    history, responses, accepted, first, second, third = _negative_fixture()
    ctx = _neg_ctx(tmp_path, responses, accepted)
    ready = negative_ready(ctx, history)
    assert ready["verdict"] == "not-reproducible" and ready["steps"] == [*first, *second]
    assert "cite exactly them" in ready["next"]
    res = check_proof(ctx, history, ProbeResult(verdict="not-reproducible"), ready["steps"])
    assert res.verdict == "not-reproducible" and "2 declared contexts" in res.proof["scope"]
    refused = check_proof(_neg_ctx(tmp_path, responses, accepted), history,
                          ProbeResult(verdict="not-reproducible"), [*first, *second, *third])
    assert refused.verdict == "inconclusive" and "has no true and false controls" in refused.proof["missing"][0]


def test_no_negative_is_named_for_one_context_or_for_controls_that_answer_differently(tmp_path):
    from appsec_verifier.agent.proof import negative_ready

    history, responses, accepted, first, *_ = _negative_fixture(timing=False)
    one = history[:first[-1] + 1]          # the numeric experiment and its record only
    assert negative_ready(_neg_ctx(tmp_path, responses, accepted), one) is None
    # In the quoted context the true controls list the record: a split, so no negative result for that context,
    # and the numeric one alone is not enough.
    history, responses, accepted, *_ = _negative_fixture(quoted_true=_ITEMS, timing=False)
    assert negative_ready(_neg_ctx(tmp_path, responses, accepted), history) is None


def test_the_experiment_feedback_names_a_negative_the_recorded_experiments_meet(tmp_path):
    """The feedback after the second context's controls (agent/loop.py report_experiment) carries the steps, while
    the experiment itself still reports no confirming proof."""
    from appsec_verifier.agent.experiments import injection_ready

    history, responses, accepted, first, second, _ = _negative_fixture(timing=False)
    history = history[:-1]                 # the feedback for the quoted experiment is being built
    ctx = _neg_ctx(tmp_path, responses, accepted)
    ctx.plan.cwe = "CWE-943"
    feedback = injection_ready(ctx, history, second)
    assert feedback["proof"] == "missing"
    assert feedback["negative_ready"]["steps"] == [*first, *second]
    history, responses, accepted, first, *_ = _negative_fixture(timing=False)
    ctx = _neg_ctx(tmp_path, responses, accepted)
    ctx.plan.cwe = "CWE-943"
    assert "negative_ready" not in injection_ready(ctx, history[:first[-1]], first)
