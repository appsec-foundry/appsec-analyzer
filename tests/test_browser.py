"""XSS proof browser, offline (VER-009, VER-018, VER-022): browser requests are
answered only through the guarded client, identity headers stay on the target
origin, safe mode and limits hold, redirects go back to the browser, only the
evaluated marker counts, a confirmed XSS needs an executed marker, and
screenshots stay out of the Analyzer export. Chrome itself is not started here;
see test_browser_live.py."""

from __future__ import annotations

import argparse
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from appsec_verifier.agent import AgentProbe, AgentTools, ToolError
from appsec_verifier.agent.prompts import _marker_task, _system
from appsec_verifier.cli import _proof_browser, screenshot_option
from appsec_verifier.endpoints import Endpoint
from appsec_verifier.limits import LimitExceeded, Limits, RunBudget
from appsec_verifier.loader import FindingPlan
from appsec_verifier.scope import ScopeGuard
from appsec_verifier.tools import GuardedHttpClient
from appsec_verifier.tools.browser import (
    SCREENSHOT_CLASSES,
    SCREENSHOT_NOTE,
    Abort,
    BrowserError,
    BrowserUnavailable,
    Fulfil,
    ProofBrowser,
    _init_script,
    _isolation_problem,
    _wrapper_script,
    answer,
    marker_expression,
    new_marker,
    xss_frame,
)
from appsec_verifier.verify.probes import ProbeContext
from appsec_verifier.verify.report import build_annotations, to_markdown

SCOPE = {"base_url": "https://shop.example.com", "hosts": ["shop.example.com", "cdn.example.com"], "ports": [443],
         "schemes": ["https"], "path_prefixes": ["/"]}
BASE = SCOPE["base_url"]


class Transport:
    def __init__(self, responses=None):
        self.calls, self.responses = [], list(responses or [])

    def __call__(self, method, url, headers, **kw):
        self.calls.append({"method": method, "url": url, "headers": dict(headers), **kw})
        if self.responses:
            return self.responses.pop(0)
        return SimpleNamespace(status_code=200, headers={"content-type": "text/html"}, content=b"<p>ok</p>")


def _http(transport):
    return GuardedHttpClient(ScopeGuard(SCOPE), RunBudget(Limits()), transport)


def _answer(transport, method="GET", url=BASE + "/p", headers=None, body=None, identity=None, safe=True):
    return answer(method, url, headers or {}, body, http=_http(transport),
                  identity_headers=identity or {}, target_base=BASE, safe=safe)


# ── every browser request goes through the guarded client ─────────────────────


def test_in_scope_request_is_answered_with_identity_headers_on_the_target_origin():
    t = Transport()
    out = _answer(t, headers={"accept": "text/html", "host": "x", "cookie": "app=1"},
                  identity={"Authorization": "Bearer AAA", "Cookie": "sid=2"})
    assert isinstance(out, Fulfil) and out.status == 200 and out.body == b"<p>ok</p>"
    sent = t.calls[0]["headers"]
    assert sent["Authorization"] == "Bearer AAA" and sent["Cookie"] == "app=1; sid=2" and "host" not in sent


def test_identity_headers_never_go_to_another_origin():
    t = Transport()
    _answer(t, url="https://cdn.example.com/app.js", identity={"Authorization": "Bearer AAA"})
    assert "Authorization" not in t.calls[0]["headers"]


def test_out_of_scope_request_is_aborted_without_contact():
    t = Transport()
    out = _answer(t, url="https://evil.example.net/steal")
    assert isinstance(out, Abort) and "out of scope" in out.reason and t.calls == []


def test_safe_mode_blocks_state_changing_requests_from_page_scripts():
    t = Transport()
    assert isinstance(_answer(t, method="POST", body=b"x=1"), Abort) and t.calls == []
    assert isinstance(_answer(t, method="POST", body=b"x=1", safe=False), Fulfil)
    assert t.calls[0]["content"] == b"x=1"


def test_redirects_go_back_to_the_browser_for_a_fresh_check():
    t = Transport([SimpleNamespace(status_code=302, headers={"Location": "https://evil.example.net/"}, content=b"")])
    out = _answer(t)
    assert out.status == 302 and out.headers["location"] == "https://evil.example.net/" and len(t.calls) == 1


def test_response_headers_are_cleaned_for_fulfilment():
    headers = httpx.Headers([("Content-Encoding", "gzip"), ("Content-Length", "9"), ("Set-Cookie", "a=1"),
                             ("Set-Cookie", "b=2"), ("Content-Type", "text/html")])
    out = _answer(Transport([SimpleNamespace(status_code=200, headers=headers, content=b"<p>x</p>")]))
    assert out.headers == {"set-cookie": "a=1\nb=2", "content-type": "text/html"}


def test_oversized_response_is_aborted():
    big = SimpleNamespace(status_code=200, headers={}, content=b"x" * (5 * 1024 * 1024 + 1))
    assert isinstance(_answer(Transport([big])), Abort)


def test_request_budget_stops_the_browser():
    budget = RunBudget(Limits(max_requests=1))
    budget.note_request()                                              # the cap is already used up
    http = GuardedHttpClient(ScopeGuard(SCOPE), budget, Transport())
    with pytest.raises(LimitExceeded):
        answer("GET", BASE + "/p", {}, None, http=http, identity_headers={}, target_base=BASE, safe=True)


def test_guarded_client_can_hand_redirects_back():
    t = Transport([SimpleNamespace(status_code=302, headers={"Location": "/next"}, content=b"")])
    resp = _http(t).request("GET", BASE + "/a", {}, follow_redirects=False)
    assert resp.status_code == 302 and len(t.calls) == 1


# ── marker: only the evaluated join counts ────────────────────────────────────


def test_marker_parts_are_random_and_the_page_hook_reports_dialogs_without_knowing_the_marker():
    a, b = new_marker()
    assert a.startswith("vrf") and (a, b) != new_marker()
    script = _init_script()
    assert a not in script and b not in script and marker_expression((a, b)) == f"'{a}'.concat('{b}')"
    assert "+" not in marker_expression((a, b))  # a query string may carry + as a space
    assert "__appsecVerifierReport(name, text)" in script


def test_the_task_gives_the_marker_only_for_xss_and_open_redirect():
    plan = SimpleNamespace(cls="xss")
    ctx = SimpleNamespace(plan=plan, identities=[], safe=True, marker=("vrfaa", "bb"))
    assert "alert('vrfaa'.concat('bb'))" in _marker_task(ctx) and "'vrfaa'+'bb'" not in _marker_task(ctx)
    ctx.plan = SimpleNamespace(cls="open-redirect")
    assert "https://vrfaabb.invalid/" in _marker_task(ctx) and "alert(" not in _marker_task(ctx)
    ctx.plan = SimpleNamespace(cls="access-control")
    assert "vrfaa" not in _marker_task(ctx) + _system(ctx)


def test_the_system_prompt_is_the_same_for_every_marker_and_the_task_names_the_marker_a_write_carries():
    listener = SimpleNamespace(url_for=lambda m: f"http://localhost:4444/{m}")
    for cls in ("xss", "open-redirect", "ssrf", "injection", "access-control", "path-traversal"):
        for mode in ({"safe": False}, {"safe": True, "ask_writes": lambda *a: False}, {"safe": True}):
            one, other = (SimpleNamespace(plan=SimpleNamespace(cls=cls, id="T-1", cwe="CWE-1"), identities=[],
                                          marker=marker, listener=listener, scope={}, **mode)
                          for marker in (("vrfaa", "bb"), ("vrfcc", "dd")))
            assert _system(one) == _system(other) and "vrf" not in _system(one)
            told = "The finding's marker, which every write must carry: vrfaa" in _marker_task(one)
            assert told == (mode != {"safe": True})     # safe mode without a question speaks of no write to send


def test_prompts_name_the_traversal_and_ssrf_markers_but_never_the_file_content():
    content = "vrfMarkerContent0123456789"
    listener = SimpleNamespace(url_for=lambda m: f"http://localhost:4444/{m}")
    ctx = SimpleNamespace(plan=SimpleNamespace(cls="path-traversal"), identities=[], safe=True,
                          marker=("vrfaa", "bb"), listener=listener,
                          scope={"marker_file": {"path": "/srv/verifier-marker.txt", "content": content}})
    assert "/srv/verifier-marker.txt" in _system(ctx) and content not in _system(ctx) + _marker_task(ctx)
    ctx.plan = SimpleNamespace(cls="ssrf")
    assert "http://localhost:4444/vrfaabb" in _marker_task(ctx) and content not in _system(ctx) + _marker_task(ctx)
    ctx.scope, ctx.listener = {}, None
    assert "no callback listener" in _system(ctx) and _marker_task(ctx) == ""
    ctx.plan = SimpleNamespace(cls="path-traversal")
    assert "names no marker file" in _system(ctx)


# ── agent tool ────────────────────────────────────────────────────────────────


class FakeBrowser:
    def __init__(self, result=None, error=None):
        self.calls, self.result, self.error = [], result or {"executed": False}, error

    def check(self, url, **kw):
        self.calls.append({"url": url, **kw})
        if self.error:
            raise self.error
        return self.result


def _ctx(cls="xss", browser=None, sessions=None, safe=True):
    plan = FindingPlan(id="T-9", cwe="CWE-79", severity="High", title="xss", match_key="s.ts|CWE-79",
                       instance="s.ts:1", status="dynamic", cls=cls, reason="r",
                       endpoints=(Endpoint("GET", "/s", None), Endpoint("GET", "/notify", None),
                                  Endpoint("POST", "/msg", None)))
    return ProbeContext(plan=plan, scope=SCOPE, guard=ScopeGuard(SCOPE), budget=RunBudget(Limits()), http=None,
                        identities=[], callback={}, safe=safe, read_only=safe, sessions=sessions,
                        target_base=BASE, browser=browser, marker=("vrfaa", "bb"))


def test_browser_check_passes_identity_marker_and_mode():
    browser = FakeBrowser()
    sessions = SimpleNamespace(headers_for=lambda role: {"Authorization": f"Bearer {role}"},
                               origin_for=lambda role: None)
    AgentTools(_ctx(browser=browser, sessions=sessions)).call("browser_check", {"path": "/s?q=x", "role": "a"})
    call = browser.calls[0]
    assert call["url"] == BASE + "/s?q=x" and call["identity_headers"] == {"Authorization": "Bearer a"}
    assert call["marker"] == ("vrfaa", "bb") and call["safe"] is True and call["finding_id"] == "T-9"
    assert call["target_base"] == BASE   # identity headers only for the identity's origin


def test_browser_check_attaches_identity_only_to_its_declared_origin():
    browser = FakeBrowser()
    sessions = SimpleNamespace(headers_for=lambda role: {"Authorization": "Bearer a"},
                               origin_for=lambda role: "https://cdn.example.com")
    AgentTools(_ctx(browser=browser, sessions=sessions)).call("browser_check", {"path": "/s", "role": "a"})
    assert browser.calls[0]["target_base"] == "https://cdn.example.com"


@pytest.mark.parametrize(
    "ctx",
    [
        _ctx(cls="access-control", browser=FakeBrowser()),
        _ctx(browser=None),
        _ctx(browser=FakeBrowser(error=BrowserError("could not start"))),
    ],
)
def test_browser_check_refusals_become_tool_errors(ctx):
    with pytest.raises(ToolError):
        AgentTools(ctx).call("browser_check", {"path": "/"})


# ── VER-009: render a recorded response for XSS that only surfaces in a write's answer ─

def _recorded_ctx():
    ctx = _ctx(browser=FakeBrowser(result={"executed": True, "context_verified": True}))
    ctx.agent_history = [{"tool": "http_request", "args": {"path": "/msg"}, "result": {"status": 200}}]
    ctx.responses = {1: {"body": "<p>stored</p>", "complete": True,
                         "render": {"status": 200, "content_type": "text/html",
                                    "headers": {"content-security-policy": "default-src 'self'"}}}}
    return ctx


def test_browser_check_renders_a_recorded_response_at_its_own_route():
    ctx = _recorded_ctx()
    AgentTools(ctx).call("browser_check", {"path": "/msg", "response_step": 1})
    call = ctx.browser.calls[0]
    assert call["url"] == BASE + "/msg"
    assert call["document"] == {"status": 200, "content_type": "text/html", "body": "<p>stored</p>",
                                "headers": {"content-security-policy": "default-src 'self'"}}


def test_browser_check_without_a_response_step_sends_no_document():
    ctx = _ctx(browser=FakeBrowser(result={"executed": True}))
    AgentTools(ctx).call("browser_check", {"path": "/s?q=x"})
    assert ctx.browser.calls[0]["document"] is None


# ── VER-009: a stored payload lets the browser keep observing a late-rendering sink ─


def test_browser_check_marks_a_stored_payload_for_the_adaptive_wait():
    """VER-009: once the finding's own write stored a payload, browser_check tells the browser the payload is
    stored, so it keeps observing a sink that renders late even when the marker is not yet in the page."""
    ctx = _ctx(browser=FakeBrowser(result={"executed": False}))
    ctx.written = {"/api/Feedbacks/9"}        # a prior own-record write succeeded
    AgentTools(ctx).call("browser_check", {"path": "/about"})
    assert ctx.browser.calls[0]["stored"] is True


def test_browser_check_without_a_stored_write_does_not_extend():
    """A reflected XSS has no stored write; the short wait stands (the marker is in the page at once anyway)."""
    ctx = _ctx(browser=FakeBrowser(result={"executed": True}))
    AgentTools(ctx).call("browser_check", {"path": "/s?q=x"})
    assert ctx.browser.calls[0]["stored"] is False


def test_browser_check_treats_a_rendered_response_as_stored():
    ctx = _recorded_ctx()
    AgentTools(ctx).call("browser_check", {"path": "/msg", "response_step": 1})
    assert ctx.browser.calls[0]["stored"] is True


@pytest.mark.parametrize("script_result, expected", [(True, True), (False, False)])
def test_marker_in_page_reports_presence(script_result, expected):
    page = SimpleNamespace(evaluate=lambda script, parts: script_result)
    assert ProofBrowser._marker_in_page(page, ("vrfaa", "bb")) is expected


def test_marker_in_page_fails_closed_on_a_page_error():
    from playwright.sync_api import Error as PlaywrightError

    def boom(script, parts):
        raise PlaywrightError("page gone")

    assert ProofBrowser._marker_in_page(SimpleNamespace(evaluate=boom), ("vrfaa", "bb")) is False


@pytest.mark.parametrize("responses, path, msg", [
    ({}, "/msg", "recorded http_request step"),
    ({1: {"body": "x", "complete": True}}, "/msg", "renderable page"),
    ({1: {"body": "x", "complete": False, "render": {"headers": {}}}}, "/msg", "truncated"),
    ({1: {"body": "x", "complete": True, "render": {"headers": {}}}}, "/other", "its own route"),
])
def test_browser_check_refuses_an_unrenderable_recorded_step(responses, path, msg):
    ctx = _ctx(browser=FakeBrowser())
    ctx.agent_history = [{"tool": "http_request", "args": {"path": "/msg"}, "result": {"status": 200}}]
    ctx.responses = responses
    with pytest.raises(ToolError, match=msg):
        AgentTools(ctx).call("browser_check", {"path": path, "response_step": 1})
    assert ctx.browser.calls == []    # nothing is rendered when the recorded step cannot be trusted


@pytest.mark.parametrize("check, confirmed, opened", [
    ({"path": "/msg", "response_step": 1}, True, 1),     # the recorded answer of the write to this route
    ({"path": "/msg"}, False, 1),                        # a GET navigation the finding does not name: no proof
    ({"path": "/msg", "response_step": 2}, False, 0),    # a step that is not the write to this route
])
def test_the_answer_to_a_write_is_rendered_through_the_agent_loop(check, confirmed, opened):
    """VER-009: a finding that names only POST /msg renders the recorded answer of its write. The controller checks
    that render as the write it shows, which it allowed when it was sent; a navigation to the route, or a render of
    another step, is checked as a GET the finding does not name: the page may be opened read-only, and an
    execution there confirms nothing (VER-047)."""
    browser = FakeBrowser({"executed": True, "context_verified": True, "evidence": []})
    page = SimpleNamespace(status_code=200, text="<p>vrfaa note</p>", headers={"content-type": "text/html"})
    planner = Scripted([
        {"tool": "http_request", "args": {"method": "POST", "path": "/msg", "form": {"text": "vrfaa note"}}},
        {"tool": "http_request", "args": {"path": "/s"}},
        {"tool": "browser_check", "args": check},
        CONFIRM,
    ])
    ctx = _ctx(browser=browser, safe=False)
    ctx.http = SimpleNamespace(request=lambda *a, **k: page)
    result = AgentProbe("xss", lambda: planner).run(ctx)
    assert (result.verdict == "confirmed") is confirmed, result.rationale
    assert len(browser.calls) == opened
    if opened and not confirmed:
        assert browser.calls[0]["safe"] is True       # its scripts send no write, although the run is intrusive


# ── VER-009: confirmed XSS needs an executed marker ───────────────────────────


class Scripted:
    def __init__(self, actions):
        self.actions = list(actions)

    def next_step(self, ctx, history):
        if self.actions:
            return self.actions.pop(0)
        return {"verdict": {"verdict": "inconclusive", "rationale": "no further proof"}}


CONFIRM = {"verdict": {"verdict": "confirmed", "rationale": "payload reflected",
                       "evidence": [{"kind": "screenshot", "path": "evidence/fake.png"}]}}


def test_confirmed_xss_without_executed_marker_is_downgraded():
    res = AgentProbe("xss", lambda: Scripted([CONFIRM])).run(_ctx(browser=FakeBrowser()))
    assert res.verdict == "inconclusive" and res.rationale.startswith("indicative, not executed")
    assert res.evidence == []


def test_confirmed_xss_with_executed_marker_keeps_browser_evidence_only():
    proof = [
        {"kind": "browser-event", "path": "evidence/T-9-xss-1.json"},
        {"kind": "screenshot", "path": "evidence/T-9-xss-1.png", "note": SCREENSHOT_NOTE},
    ]
    browser = FakeBrowser({"executed": True, "context_verified": True, "evidence": proof})
    planner = Scripted([{"tool": "browser_check", "args": {"path": "/s?q=p"}}, CONFIRM])
    res = AgentProbe("xss", lambda: planner).run(_ctx(browser=browser))
    assert res.verdict == "confirmed" and res.evidence == proof


@pytest.mark.parametrize(
    "path",
    [
        "/notify?msg=vrfaabb",  # pre-joined in the proof step's own URL
        "/notify?msg=vrfaa%2562b",  # and encoded
    ],
)
def test_an_executed_marker_whose_proof_url_already_carried_it_does_not_confirm(path):
    """The browser_check's own URL cannot carry the joined marker: the dialog may read it back (VER-009)."""
    browser = FakeBrowser(
        {"executed": True, "context_verified": True, "evidence": [{"kind": "screenshot", "path": "evidence/x.png"}]}
    )
    planner = Scripted([{"tool": "browser_check", "args": {"path": path}}, CONFIRM])
    res = AgentProbe("xss", lambda: planner).run(_ctx(browser=browser))
    assert res.verdict == "inconclusive" and "already joined marker" in res.rationale


def test_a_prior_unrelated_step_with_the_joined_marker_does_not_poison_later_proof():
    """The echo guard looks at the proof step's own URL, not at unrelated earlier history (VER-009)."""
    browser = FakeBrowser({"executed": True, "context_verified": True, "evidence": []})
    http = SimpleNamespace(request=lambda *a, **k: SimpleNamespace(status_code=200, text="", headers={}))
    planner = Scripted([
        {"tool": "http_request", "args": {"method": "POST", "path": "/msg", "json": {"text": "vrfaabb"}}},
        {"tool": "browser_check", "args": {"path": "/s?q=<script>alert('vrfaa'+'bb')</script>"}},
        CONFIRM,
    ])
    ctx = _ctx(browser=browser, safe=False)
    ctx.http = http
    assert AgentProbe("xss", lambda: planner).run(ctx).verdict == "confirmed"


@pytest.mark.parametrize("order", [(0, 1), (1, 0)])
@pytest.mark.parametrize("stored", [False, True])
def test_a_check_that_carried_the_joined_marker_does_not_void_a_clean_one(order, stored):
    """The invalid step is left out with its evidence; the other counts unless its page answer held the joined
    marker, which the invalid step could have stored (VER-009)."""
    from appsec_verifier.agent.proof import proof_ready

    def step(path, note, **extra):
        return ({"tool": "browser_check", "args": {"path": path}},
                {"executed": True, "context_verified": True,
                 "evidence": [{"kind": "screenshot", "path": note}], **extra})

    steps = [step("/notify?msg=vrfaabb", "echo.png"),
             step("/s?q=<script>alert('vrfaa'.concat('bb'))</script>", "clean.png",
                  **({"joined_in_answer": True} if stored else {}))]
    results = iter([steps[i][1] for i in order])
    browser = SimpleNamespace(check=lambda *a, **k: dict(next(results)))
    ctx = _ctx(browser=browser)
    planner = Scripted([steps[i][0] for i in order] + [CONFIRM])
    res = AgentProbe("xss", lambda: planner).run(ctx)
    history = [{**steps[i][0], "result": steps[i][1]} for i in order]
    if stored:
        assert res.verdict == "inconclusive" and "already joined marker" in res.rationale
        assert proof_ready(ctx, history) is None
    else:
        assert res.verdict == "confirmed" and [e["path"] for e in res.evidence] == ["clean.png"]
        assert proof_ready(ctx, history) == [order.index(1) + 1]


@pytest.mark.parametrize("path", [
    "/s?u=http://169.254.169.254/latest/", "/s?u=http%253A%252F%252F10.0.0.1%252F", "/s?u=//10.0.0.1/",
    "/s?a=1&a=https://evil.example/", "/s#u=http://10.0.0.1/", "/s?q=<img src='https://evil.example/x'>",
])
def test_browser_check_carries_no_url_outside_the_scope(path):
    browser = FakeBrowser()
    with pytest.raises(ToolError, match="VER-012"):
        AgentTools(_ctx(browser=browser)).call("browser_check", {"path": path})
    assert browser.calls == []


@pytest.mark.parametrize("path", [
    "/s?u=https://example.invalid/", f"/s?u={BASE}/x", "/s?u=javascript://%250aalert(1)", "/#/search?q=<b>x</b>",
    "/s?q=<svg xmlns='http://www.w3.org/2000/svg' onload=alert(1)>", f"{BASE}/s?q=x",
])
def test_browser_check_still_opens_payloads_and_scope_urls(path):
    browser = FakeBrowser()
    AgentTools(_ctx(browser=browser)).call("browser_check", {"path": path})
    assert len(browser.calls) == 1


@pytest.mark.parametrize(("base", "origin"), [
    ("https://Shop.Example.com:443/app", "https://shop.example.com"), ("http://LOCALHOST:80", "http://localhost"),
    ("http://localhost:3000", "http://localhost:3000"), ("https://h.example:80", "https://h.example:80"),
    ("http://[0:0:0:0:0:0:0:1]:8080/", "http://[::1]:8080"), ("https://b\u00fccher.example", "https://xn--bcher-kva.example"),
])
def test_the_storage_origin_is_spelled_as_the_browser_spells_it(base, origin):
    from appsec_verifier.tools.browser import _storage_script
    assert f'!== "{origin}")' in _storage_script(base, [])


def test_an_executed_marker_joined_at_runtime_confirms():
    browser = FakeBrowser({"executed": True, "context_verified": True, "evidence": []})
    planner = Scripted(
        [{"tool": "browser_check", "args": {"path": "/s?q=<script>alert('vrfaa'+'bb')</script>"}}, CONFIRM]
    )
    assert AgentProbe("xss", lambda: planner).run(_ctx(browser=browser)).verdict == "confirmed"


def test_other_classes_need_their_own_proof_not_the_browser():
    res = AgentProbe("access-control", lambda: Scripted([CONFIRM])).run(_ctx(cls="access-control"))
    assert res.verdict == "inconclusive" and "proof_steps" in res.rationale and "browser" not in res.rationale


# ── report and export ─────────────────────────────────────────────────────────


def _doc():
    ev = [{"kind": "screenshot", "path": "evidence/T-9-xss-1.png", "note": SCREENSHOT_NOTE},
          {"kind": "browser-event", "path": "evidence/T-9-xss-1.json"}]
    result = {"result_id": "VF-001", "verdict": "confirmed", "class": "xss", "evidence": ev,
              "finding_ref": {"id": "T-9", "cwe": "CWE-79", "match_key": "s.ts|CWE-79", "title": "xss"}}
    meta = {"generated": "2026-11-06T00:00:00Z", "summary": {"confirmed": 1, "not_reproducible": 0, "blocked": 0,
            "inconclusive": 0, "not_attempted": 0, "total": 1}, "target": {"base_url": BASE},
            "source_assessment": "a.yaml", "verifier_version": "t"}
    return {"meta": meta, "results": [result]}


def test_screenshot_is_marked_in_the_report_and_kept_out_of_the_export():
    assert SCREENSHOT_NOTE in to_markdown(_doc())
    ann = build_annotations(_doc(), verification_report="v.yaml")["annotations"][0]
    assert ann["evidence_ref"] == "evidence/T-9-xss-1.json"


# ── wiring ────────────────────────────────────────────────────────────────────


def _sel(cls):
    return [SimpleNamespace(status="dynamic", cls=cls)]


def test_browser_is_prepared_only_for_xss_and_reports_when_unavailable(monkeypatch, tmp_path):
    args = SimpleNamespace(output=str(tmp_path), headful=False, screenshots="xss")
    assert _proof_browser(args, None, _sel("access-control")) == (None, None, None)
    assert _proof_browser(args, None, _sel("injection")) == (None, None, None)

    def missing():
        raise BrowserUnavailable("install appsec-verifier[browser] (Playwright) and Google Chrome")

    monkeypatch.setattr(ProofBrowser, "check_available", staticmethod(missing))
    browser, note, _ = _proof_browser(args, None, _sel("xss"))
    assert browser is None and note.endswith("; XSS findings cannot be confirmed and no finding gets screenshots or "
                                             "HTTP images")
    monkeypatch.setattr(ProofBrowser, "check_available", staticmethod(lambda: None))
    browser, note, _ = _proof_browser(args, None, _sel("xss"))
    assert isinstance(browser, ProofBrowser) and note == "Google Chrome, screenshots of xss"
    assert browser.screenshots == {"xss"}


def test_screenshots_need_the_browser_only_for_the_classes_they_are_on_for(monkeypatch, tmp_path):
    def missing():
        raise BrowserUnavailable("no chrome")

    monkeypatch.setattr(ProofBrowser, "check_available", staticmethod(missing))
    on = SimpleNamespace(output=str(tmp_path), headful=False, screenshots=None)     # the default: every class
    browser, note, _ = _proof_browser(on, None, _sel("injection"))
    assert browser is None and note == "unavailable (no chrome); no finding gets screenshots or HTTP images"
    monkeypatch.setattr(ProofBrowser, "check_available", staticmethod(lambda: None))
    for cls in ("access-control", "injection", "open-redirect", "path-traversal", "ssrf"):
        browser, note, _ = _proof_browser(on, None, _sel(cls))
        assert browser.screenshots == set(SCREENSHOT_CLASSES) and note.endswith("screenshots of all classes")
    some = SimpleNamespace(output=str(tmp_path), headful=False, screenshots="xss,ssrf")
    assert _proof_browser(some, None, _sel("injection")) == (None, None, None)
    browser, note, _ = _proof_browser(some, None, _sel("ssrf"))
    assert browser.screenshots == {"xss", "ssrf"} and note.endswith("screenshots of xss, ssrf")
    off = SimpleNamespace(output=str(tmp_path), headful=False, screenshots="none")
    assert _proof_browser(off, None, _sel("access-control")) == (None, None, None)
    browser, note, _ = _proof_browser(off, None, _sel("xss"))      # XSS still needs the browser for its proof
    assert browser.screenshots == frozenset() and note.endswith("no screenshots")


@pytest.mark.parametrize(
    "value, parsed",
    [
        ("xss", "xss"),
        ("access-control, XSS", "xss,access-control"),
        ("ssrf,open-redirect", "open-redirect,ssrf"),
        ("none", "none"),
    ],
)
def test_screenshot_option_accepts_known_classes(value, parsed):
    assert screenshot_option(value) == parsed


@pytest.mark.parametrize("value", ["", "sqli", "xss,none", "xss,csrf"])
def test_screenshot_option_refuses_anything_else(value):
    with pytest.raises(argparse.ArgumentTypeError):
        screenshot_option(value)


def test_answer_hands_back_the_exchange_for_the_proof_of_concept():
    t = Transport([SimpleNamespace(status_code=200, headers={"content-type": "text/html"}, content=b"<p>x</p>")])
    out = _answer(t, headers={"accept": "text/html"}, identity={"Authorization": "Bearer AAA"})
    assert out.exchange["method"] == "GET" and out.exchange["status"] == 200
    assert out.exchange["content"] == b"<p>x</p>"
    assert ("Authorization", "Bearer AAA") in out.exchange["headers"]   # raw; redacted when AgentTools records it
    assert "AAA" not in repr(out)                                           # never in a printed Fulfil


def test_answer_bounds_the_request_with_the_time_the_check_gives_it():
    t = Transport()
    answer("GET", BASE + "/p", {}, None, http=_http(t), identity_headers={}, target_base=BASE, safe=True,
           timeout=2.5)
    assert t.calls[0]["timeout"] == 2.5


def test_launch_failure_leaves_xss_unproven(tmp_path):
    def launcher(headless):
        raise OSError("no chrome")

    browser = ProofBrowser(None, Path(tmp_path), launcher=launcher)
    with pytest.raises(BrowserError):
        browser._ensure()
    browser.close()


# ── Chrome gets no network of its own (VER-018) ──────────────────────────────


def test_chrome_is_started_inside_a_network_namespace():
    script = _wrapper_script("/usr/bin/unshare", "/opt/google chrome/chrome")
    assert script.startswith("#!/bin/sh\nexec /usr/bin/unshare --user --net --map-current-user ")
    assert "'/opt/google chrome/chrome' \"$@\"" in script            # quoted, arguments passed through


def _which(present):
    return lambda name: f"/usr/bin/{name}" if name in present else None


@pytest.mark.parametrize(
    "platform, present, rc, reason",
    [
        ("darwin", {"unshare", "google-chrome"}, 0, "needs Linux"),
        ("linux", {"google-chrome"}, 0, "unshare"),
        ("linux", {"unshare"}, 0, "Google Chrome"),
        ("linux", {"unshare", "google-chrome"}, 1, "network namespace"),
    ],
)
def test_without_network_isolation_the_browser_is_unavailable(monkeypatch, platform, present, rc, reason):
    import appsec_verifier.tools.browser as browser_mod

    monkeypatch.setattr(browser_mod.sys, "platform", platform)
    monkeypatch.setattr(browser_mod.shutil, "which", _which(present))
    problem = _isolation_problem(run=lambda argv, **kw: SimpleNamespace(returncode=rc))
    assert problem and reason in problem


def test_isolation_probe_runs_unshare_with_the_namespace_flags(monkeypatch):
    import appsec_verifier.tools.browser as browser_mod

    calls = []
    monkeypatch.setattr(browser_mod.sys, "platform", "linux")
    monkeypatch.setattr(browser_mod.shutil, "which", _which({"unshare", "google-chrome"}))
    assert _isolation_problem(run=lambda argv, **kw: calls.append(argv) or SimpleNamespace(returncode=0)) is None
    assert calls == [["/usr/bin/unshare", "--user", "--net", "--map-current-user", "true"]]


def test_check_available_refuses_when_chrome_cannot_be_isolated(monkeypatch):
    import sys as _sys

    import appsec_verifier.tools.browser as browser_mod

    monkeypatch.setitem(_sys.modules, "playwright", SimpleNamespace())
    monkeypatch.setitem(_sys.modules, "playwright.sync_api", SimpleNamespace())
    monkeypatch.setattr(browser_mod, "_isolation_problem", lambda: "cannot create a network namespace")
    with pytest.raises(BrowserUnavailable, match="network namespace"):
        ProofBrowser.check_available()


@pytest.mark.parametrize(
    "chrome, expected",
    [
        ("/usr/bin/google-chrome", "Playwright is not installed; run `"),
        (None, "Playwright and Google Chrome are not installed; run `"),
    ],
)
def test_check_available_names_what_is_missing_and_how_to_add_it(monkeypatch, chrome, expected):
    import sys as _sys

    import appsec_verifier.tools.browser as browser_mod

    monkeypatch.setitem(_sys.modules, "playwright.sync_api", None)          # import fails
    monkeypatch.setattr(browser_mod, "_chrome_binary", lambda: chrome)
    monkeypatch.delenv(browser_mod.CONTAINER_MARKER, raising=False)
    with pytest.raises(BrowserUnavailable) as caught:
        ProofBrowser.check_available()
    assert str(caught.value).startswith(expected)
    assert str(caught.value).endswith("and install Google Chrome") == (chrome is None)


def test_in_the_container_image_the_hint_points_outside_it(monkeypatch):
    """Installing Playwright or Chrome into the image cannot help: Chrome needs a namespace of its own there."""
    import sys as _sys

    import appsec_verifier.tools.browser as browser_mod

    monkeypatch.setitem(_sys.modules, "playwright.sync_api", None)          # import fails
    monkeypatch.setattr(browser_mod, "_chrome_binary", lambda: None)
    monkeypatch.setenv(browser_mod.CONTAINER_MARKER, "1")
    with pytest.raises(BrowserUnavailable) as caught:
        ProofBrowser.check_available()
    assert str(caught.value) == ("the container image has no proof browser; run the Verifier from an installation "
                                 "outside a container (docs/container.md)")


def test_the_install_command_fits_the_installation(tmp_path):
    import shlex
    import sys as _sys

    from appsec_verifier.tools.browser import _playwright_install_command

    python = shlex.quote(_sys.executable)
    prefix, checkout = tmp_path / "venv", tmp_path / "checkout"
    prefix.mkdir()
    checkout.mkdir()
    assert _playwright_install_command(str(prefix), checkout).startswith(f"{python} -m pip install playwright==")
    (checkout / "requirements.lock").write_text("")
    assert _playwright_install_command(str(prefix), checkout) == (
        f"{python} -m pip install --require-hashes -r {checkout / 'requirements.lock'}")
    (prefix / "pipx_metadata.json").write_text("{}")
    assert _playwright_install_command(str(prefix), checkout).startswith("pipx inject appsec-verifier playwright==")


@pytest.mark.parametrize('clip, accepted', [
    ({'x': 0, 'y': 20, 'width': 1200, 'height': 180}, True),
    ({'x': 0, 'y': 0, 'width': 999999999, 'height': 180}, False),
    ({'x': 0, 'y': -1, 'width': 1200, 'height': 180}, False),
    ({'x': 0, 'y': 0, 'width': 1200, 'height': float('inf')}, False),
    ({'x': 0, 'y': 0, 'width': '1200', 'height': 180}, False),
])
def test_screenshot_crop_is_bounded_even_if_the_page_alters_the_result(clip, accepted, tmp_path):
    import json

    class Page:
        def wait_for_function(self, *args, **kwargs):
            return SimpleNamespace(json_value=lambda: json.dumps({'marks': 1, 'hidden': [], 'clip': clip}))

    result = ProofBrowser(None, tmp_path)._mark(Page(), ['caption'])
    assert result['clip'] == (clip if accepted else None)


@pytest.mark.parametrize('crop, accepted', [
    ({'top': 418, 'height': 470}, True),
    ({'top': 0, 'height': 900}, False),           # over the compact panel bound
    ({'top': 600, 'height': 400}, False),         # below the viewport
    ({'top': -1, 'height': 300}, False),
    ({'top': 0, 'height': 300.5}, False),
    ({'top': 0, 'height': 300, 'x': 0}, False),
])
def test_xss_crop_and_carrier_are_bounded_even_if_the_page_alters_the_result(crop, accepted, tmp_path):
    import json

    class Page:
        def wait_for_function(self, *args, **kwargs):
            return SimpleNamespace(json_value=lambda: json.dumps(
                {'marks': 1, 'hidden': [], 'clip': None, 'crop': crop, 'carrier': '<img onerror=x>' * 100}))

    result = ProofBrowser(None, tmp_path)._mark(Page(), None, part='m1')
    assert result['crop'] == (crop if accepted else None)
    assert len(result['carrier']) == 300


def test_xss_frame_draws_the_recorded_dialog_and_escapes_every_text():
    """VER-035: address bar, the dialog the payload opened, the page section and a caption below it. URL,
    message and caption come from the target or the payload and stay text."""
    payload = "<img src=x onerror=alert('m1'.concat('m2'))>"
    page = xss_frame(url="https://shop.example.com/#/search?q=" + payload, image=b"\x89PNG-bytes",
                     crop={'top': 418, 'height': 470}, dialog=("alert", "shop.example.com", "m1m2</div><b>"),
                     lines=["AppSec Verifier · T-1 · XSS", "XSS payload element in the page source: " + payload])
    assert "<img src=x" not in page and "<b>" not in page
    assert page.count("&lt;img src=x onerror=alert(&#x27;m1&#x27;.concat(&#x27;m2&#x27;))&gt;") == 2
    assert "shop.example.com says" in page and "m1m2&lt;/div&gt;&lt;b&gt;" in page
    assert "Drawn by AppSec Verifier from the recorded alert() call" in page and "Cancel" not in page
    assert 'height:470px' in page and 'margin-top:-418px' in page and "data:image/png;base64," in page
    assert "default-src 'none'; img-src data:" in page and "<script" not in page


@pytest.mark.parametrize('kind, cancel, field', [("confirm", True, False), ("prompt", True, True)])
def test_xss_frame_draws_the_kind_of_dialog_that_ran(kind, cancel, field):
    page = xss_frame(url="https://shop.example.com/", image=b"x", crop=None, dialog=(kind, "shop.example.com", "m"),
                     lines=["c"])
    assert ("Cancel" in page) is cancel and ("class=field" in page) is field
    assert f"recorded {kind}() call" in page and "height:900px" in page


def test_xss_frame_without_a_dialog_draws_none():
    page = xss_frame(url="https://shop.example.com/", image=b"x", crop=None, dialog=None, lines=["c"])
    assert "class=dialog" not in page and "Drawn by" not in page and "XSS executed" not in page


def test_xss_frame_highlights_the_marker_parts_and_says_the_framed_dialog_proves_execution():
    """VER-035: the marker parts in the address bar are highlighted, and the note beside the framed dialog says its
    text joins them; where the URL does not carry them (stored XSS), the note says what the text is instead."""
    url = "https://shop.example.com/?q=<script>alert('vrf1a'.concat('2b3c'))</script>"
    page = xss_frame(url=url, image=b"x", crop=None, dialog=("alert", "shop.example.com", "vrf1a2b3c"), lines=["c"],
                     marker=("vrf1a", "2b3c"))
    assert "&lt;script&gt;alert(&#x27;<mark>vrf1a</mark>&#x27;.concat(&#x27;<mark>2b3c</mark>&#x27;))" in page
    assert "<div class=msg>vrf1a2b3c</div>" in page and "<script" not in page
    assert ("<div class=note>◀ XSS executed: the injected script opened this dialog. Its text is the two marked "
            "parts of the address bar joined together") in page
    stored = xss_frame(url="https://shop.example.com/reviews", image=b"x", crop=None,
                       dialog=("alert", "shop.example.com", "vrf1a2b3c"), lines=["c"], marker=("vrf1a", "2b3c"))
    assert "<mark>" not in stored and "Its text is the finding&#x27;s random marker" in stored


@pytest.mark.parametrize("title, digest, name", [
    ("Product update route has no authorization guard — server.ts:369", None,
     "T-042-product-update-route-has-no-authorization-guard"),
    ("Basket item update lacks ownership check - routes/basketItems.ts:68", None,
     "T-042-basket-item-update-lacks-ownership-check"),
    ("XSS — reflected in search", None, "T-042-xss-reflected-in-search"),               # no location: kept whole
    ("Prüfung fehlt", "c48351929e145b242813", "T-042-c48351929e145b24-prufung-fehlt"),  # variant, accents
    ("../../etc/passwd\x00.png", None, "T-042-etc-passwd-png"),                        # never a path
    ("", None, "T-042"),
    (None, None, "T-042"),
    ("沒有標題", None, "T-042"),
    ("a" * 70, None, "T-042-" + "a" * 60),
    ("word " * 20, None, "T-042-" + "-".join(["word"] * 12)),
])
def test_evidence_files_are_named_after_the_finding_and_its_title(title, digest, name):
    from appsec_verifier.planning import evidence_name

    assert evidence_name(SimpleNamespace(id="T-042", title=title, variant_digest=digest)) == name


def test_the_application_screenshot_takes_the_name_and_other_images_say_what_they_show(tmp_path):
    b = ProofBrowser(None, tmp_path)
    name = "T-042-product-update-route-has-no-authorization-guard"
    assert [b._stem(name, kind) for kind in ("application", "http", "http", "xss", "explanation", "access-control")] \
        == [name, f"{name}-http-1", f"{name}-http-2", f"{name}-2", f"{name}-explanation-1", f"{name}-3"]
    assert b._stem("T-1/../x", "http") == "T-1_.._x-http-1"         # never a path


def test_browser_check_names_its_files_after_the_finding_variant_and_title():
    from appsec_verifier.planning import evidence_name

    browser = FakeBrowser()
    ctx = _ctx(browser=browser)
    AgentTools(ctx).call("browser_check", {"path": "/s?q=x"})
    assert browser.calls[0]["name"] == evidence_name(ctx.plan) != browser.calls[0]["finding_id"]


def _read(url, text, status=200, method="GET"):
    return {"method": method, "url": url, "status": status, "content": text.encode()}


@pytest.mark.parametrize("exchanges, values, url, shown", [
    ([_read(BASE + "/api/Products/51", '{"d":"plain"}')], ["plain", "other"], BASE + "/ui",
     ["plain", "other"]),                                                         # the cited resource: as before
    ([_read(BASE + "/rest/search", '{"d":"vrfaa01"}')], ["vrfaa01", "plain"], BASE + "/ui",
     ["vrfaa01"]),                                                                # another request: marked only
    ([_read(BASE + "/rest/search", '{"d":"plain"}')], ["plain"], BASE + "/ui", []),  # no marker in the value
    ([_read(BASE + "/rest/search", '{"d":"vrfaa01"}')], ["vrfaa01"], BASE + "/ui#/s?q=vrfaa01", []),   # in the URL
    ([_read(BASE + "/rest/search", '{"d":"vrfaa01"}')], ["vrfaa01"], BASE + "/ui?q=%76rfaa01", []),    # encoded
    ([_read(BASE + "/rest/search", '{"d":"vrfaa01"}', status=403)], ["vrfaa01"], BASE + "/ui", []),   # refused
    ([_read(BASE + "/rest/search", '{"d":"vrfaa01"}', method="POST")], ["vrfaa01"], BASE + "/ui", []),
    ([], ["vrfaa01"], BASE + "/ui", []),                                           # nothing read
])
def test_a_page_observation_marks_only_values_it_read(exchanges, values, url, shown):
    from appsec_verifier.tools.browser import observed_values

    observation = {"resource_url": BASE + "/api/Products/51", "step": 6, "values": values}
    assert observed_values(exchanges, observation, "vrfaa", url) == shown
    assert observed_values(exchanges, observation, "", url) == (shown if "plain" in shown else [])   # no marker


# ── VER-083: seed a single-page application's session into the proof browser's web storage ──

def test_browser_check_seeds_declared_web_storage_with_the_identity_token():
    browser = FakeBrowser()
    sessions = SimpleNamespace(headers_for=lambda role: {"Authorization": "Bearer JWT"}, origin_for=lambda role: None)
    ctx = _ctx(browser=browser, sessions=sessions)
    ctx.scope = {**SCOPE, "web_storage": [{"area": "localStorage", "name": "token", "value": "{token}", "role": "a"}]}
    AgentTools(ctx).call("browser_check", {"path": "/s", "role": "a"})
    assert browser.calls[0]["web_storage"] == [{"area": "localStorage", "name": "token", "value": "JWT"}]


def test_web_storage_entry_applies_only_to_its_role():
    browser = FakeBrowser()
    sessions = SimpleNamespace(headers_for=lambda role: {"Authorization": "Bearer JWT"}, origin_for=lambda role: None)
    ctx = _ctx(browser=browser, sessions=sessions)
    ctx.scope = {**SCOPE, "web_storage": [{"name": "token", "value": "{token}", "role": "admin"}]}
    AgentTools(ctx).call("browser_check", {"path": "/s", "role": "a"})
    assert browser.calls[0]["web_storage"] == []


def test_web_storage_token_template_is_skipped_without_an_identity_but_a_literal_is_kept():
    browser = FakeBrowser()
    ctx = _ctx(browser=browser, sessions=None)
    ctx.scope = {**SCOPE, "web_storage": [{"name": "k", "value": "{token}"}, {"name": "flag", "value": "on"}]}
    AgentTools(ctx).call("browser_check", {"path": "/s"})   # no role, so no token to fill {token}
    assert browser.calls[0]["web_storage"] == [{"area": "localStorage", "name": "flag", "value": "on"}]


def test_browser_check_seeds_storage_a_browser_sign_in_left():
    browser = FakeBrowser()
    sessions = SimpleNamespace(headers_for=lambda r: {"Authorization": "Bearer J"}, origin_for=lambda r: None,
                               web_storage_for=lambda r, o: [("localStorage", "token", "J")])
    AgentTools(_ctx(browser=browser, sessions=sessions)).call("browser_check", {"path": "/s", "role": "a"})
    assert browser.calls[0]["web_storage"] == [{"area": "localStorage", "name": "token", "value": "J"}]


def test_storage_script_is_guarded_by_the_target_origin():
    from appsec_verifier.tools.browser import _storage_script
    js = _storage_script("https://shop.example.com/app",
                         [{"area": "localStorage", "name": "token", "value": "J"},
                          {"area": "sessionStorage", "name": "s", "value": "v"}])
    assert '"https://shop.example.com"' in js and "location.origin !==" in js
    assert "setItem" in js and "sessionStorage" in js and '"token"' in js and '"J"' in js


def test_scope_schema_accepts_web_storage():
    from appsec_verifier.cli import _validate_scope
    scope = {"schema_version": 1, "base_url": "https://shop.example.com", "owner": {"name": "x"},
             "window": {"from": "2020-01-01T00:00:00Z", "until": "2030-01-01T00:00:00Z"},
             "web_storage": [{"name": "token", "value": "{token}", "role": "a"}]}
    assert _validate_scope(scope) == []
