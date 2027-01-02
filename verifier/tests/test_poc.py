"""Proof of concept per tested finding (VER-034, VER-035, VER-016, VER-022):
every exchange is recorded by the code, redacted of credentials, written
owner-only as HAR for every verdict, shown in the report as raw HTTP, and kept
away from the model. Access-control screenshots render a recorded HTML page
without a new request and mark only values found in it."""

from __future__ import annotations

import copy
import html
import json
import pathlib
import re
import stat
from types import SimpleNamespace
from urllib.parse import urlencode

import httpx
import pytest
from test_experiments import STRATEGY

from appsec_verifier.agent import AgentProbe, AgentTools
from appsec_verifier.auth import SessionManager
from appsec_verifier.endpoints import Endpoint
from appsec_verifier.limits import Limits, RunBudget
from appsec_verifier.loader import FindingPlan
from appsec_verifier.scope import ScopeGuard
from appsec_verifier.tools import GuardedHttpClient
from appsec_verifier.tools.browser import SCREENSHOT_CLASSES
from appsec_verifier.verify import poc
from appsec_verifier.verify.probes import ProbeContext
from appsec_verifier.verify.report import build_annotations, to_markdown

SCOPE = {"base_url": "https://shop.example.com", "hosts": ["shop.example.com"], "ports": [443],
         "schemes": ["https"], "path_prefixes": ["/"]}
TA, TB = "tok-alice-123456", "tok-bob-654321"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIyIn0.c2lnbmF0dXJl"


class Resp:
    def __init__(self, status=200, text='{"id":2,"UserId":2,"email":"bob@shop.test"}', headers=None):
        self.status_code, self.text = status, text
        self.headers = headers if headers is not None else {"content-type": "application/json"}


class Planner:
    def __init__(self, steps):
        self.steps, self.seen = list(steps), []

    def next_step(self, ctx, history):
        self.seen.append(json.dumps(history, default=str))
        return self.steps.pop(0) if self.steps else {"verdict": {"verdict": "inconclusive", "rationale": "end"}}


def _ctx(tmp_path, transport, cls="access-control", browser=None, scope=None):
    scope = scope or SCOPE
    http = GuardedHttpClient(ScopeGuard(scope), RunBudget(Limits()), transport)
    idents = [{"role": "customer-a", "method": "bearer", "auth": {"token_env": "TA"}},
              {"role": "customer-b", "method": "bearer", "auth": {"token_env": "TB"}}]
    sessions = SessionManager(idents, http, env={"TA": TA, "TB": TB})
    plan = FindingPlan(id="T-001", cwe="CWE-639", severity="High", title="Missing ownership check",
                       match_key="routes/basket.ts|CWE-639", instance="routes/basket.ts:1",
                       status="dynamic", cls=cls, reason="p",
                       endpoints=tuple(Endpoint("GET", path, None) for path in
                                       ("/rest/basket/:id", "/download", "/go", "/search",
                                        "/fetch", "/s", "/#/search")))
    return ProbeContext(plan=plan, scope=scope, guard=ScopeGuard(scope), budget=RunBudget(Limits()), http=http,
                        identities=idents, callback={}, safe=True, read_only=True, sessions=sessions,
                        target_base=scope["base_url"], evidence_dir=tmp_path / "evidence", browser=browser,
                        marker=("vrfaa11", "bb22"))


def _run(ctx, steps, max_steps=12):
    steps = copy.deepcopy(steps)
    if ctx.plan.cls == "access-control":
        ctx.scope = {
            **ctx.scope,
            "test_resources": [
                {
                    "id": "basket",
                    "finding_id": "T-001",
                    "path": "/rest/basket/2",
                    "allowed_roles": ["customer-b"],
                    "denied_roles": ["customer-a"],
                    "pointer": "",
                    "value": "bob@shop.test",
                }
            ],
        }
        for step in steps:
            if "verdict" in step and "proof_steps" in step["verdict"]:
                step["verdict"]["proof_steps"] = [n + 1 for n in step["verdict"]["proof_steps"]]
        steps.insert(
            0,
            {
                "tool": "plan_test",
                "args": {
                    "kind": "access-control",
                    "strategy": STRATEGY,
                    "hypothesis": "A reads B's basket",
                    "path": "/rest/basket/2",
                    "resource": "basket",
                },
            },
        )
    planner = Planner(steps)
    return AgentProbe(ctx.plan.cls, lambda: planner, max_steps=max_steps).run(ctx), planner


def _get(role, path="/rest/basket/2", **params):
    return {"tool": "http_request", "args": {**({"role": role} if role else {}), "method": "GET", "path": path,
                                             **({"params": params} if params else {})}}


def _har(tmp_path, finding="T-001"):
    path = tmp_path / "evidence" / f"{finding}-poc.har"
    return path, json.loads(path.read_text())


# ── redaction of a recorded exchange (VER-016) ───────────────────────────────


def _raw(**over):
    raw = {"method": "GET", "url": "https://shop.example.com/a?id=2&access_token=abc123&q=x",
           "headers": [("Authorization", f"Bearer {TA}"), ("Cookie", f"sid={TA}; theme=dark"),
                       ("X-Api-Key", "k-999999"), ("Accept", "application/json")],
           "body": None, "status": 302,
           "response_headers": [("Content-Type", "text/html"), ("Set-Cookie", "sid=newsession99; Path=/; HttpOnly"),
                                ("Location", f"https://shop.example.com/next?t={TA}"),
                                ("WWW-Authenticate", 'Bearer realm="api"')],
           "content": f"<p>{TA} and {JWT} for bob@shop.test</p>".encode(), "elapsed_ms": 12, "time": "T"}
    raw.update(over)
    return raw


def test_entry_redacts_credentials_and_keeps_what_the_proof_needs():
    sessions = SimpleNamespace(redact=lambda v: v.replace(TA, "[customer-a token]") if isinstance(v, str) else v)
    e = poc.entry(_raw(), redact=sessions.redact, identity={"Authorization": f"Bearer {TA}"}, role="customer-a")
    headers = {h["name"]: h["value"] for h in e["request"]["headers"]}
    assert headers["Authorization"] == "[identity customer-a]"
    assert headers["Cookie"] == "sid=[customer-a token]; theme=dark"     # names and a setting stay, a session goes
    assert headers["X-Api-Key"] == "[credential]" and headers["Accept"] == "application/json"
    assert "access_token=%5Btoken%5D" in e["request"]["url"] and "id=2" in e["request"]["url"]
    res = {h["name"]: h["value"] for h in e["response"]["headers"]}
    assert res["Set-Cookie"] == "sid=[session cookie]; Path=/; HttpOnly"   # a session the target issued
    assert res["WWW-Authenticate"] == 'Bearer realm="api"'          # a challenge, no credential
    assert TA not in res["Location"] and TA not in e["response"]["redirectURL"]
    text = e["response"]["content"]["text"]
    assert TA not in text and JWT not in text and "bob@shop.test" in text  # target data stays: it is the proof
    assert TA not in json.dumps(e) and "newsession99" not in json.dumps(e) and "k-999999" not in json.dumps(e)


def test_a_setting_cookie_and_the_agents_own_password_value_stay_readable():
    """VER-016: only real credentials are masked. `security=low` is a setting; `password=x` is the agent's own value,
    since the agent never knows a password (a known one is masked by its placeholder); an Authorization header the
    identity did not add keeps its scheme."""
    raw = _raw(url="https://shop.example.com/brute/?username=admin&password=x&Login=Login",
               headers=[("Cookie", "PHPSESSID=k3j4h5g6f7d8s9a0q1w2; security=low"),
                        ("Authorization", "Basic YWRtaW46eA==")])
    e = poc.entry(raw, redact=lambda v: v, identity=None, role=None)
    headers = {h["name"]: h["value"] for h in e["request"]["headers"]}
    assert headers["Cookie"] == "PHPSESSID=[session cookie]; security=low"
    assert headers["Authorization"] == "Basic [credential]"
    assert e["request"]["url"].endswith("?username=admin&password=x&Login=Login")


def test_entry_cuts_long_bodies_after_redaction_and_omits_binary_ones():
    long = poc.entry(_raw(content=("x" * (poc.MAX_BODY_CHARS + 10)).encode(),
                          response_headers=[("Content-Type", "text/plain")]))
    assert len(long["response"]["content"]["text"]) == poc.MAX_BODY_CHARS
    assert long["response"]["content"]["_truncated"] is True
    png = poc.entry(_raw(content=b"\x89PNG\r\n\x1a\n\x00\xff", response_headers=[("Content-Type", "image/png")]))
    assert "text" not in png["response"]["content"] and png["response"]["content"]["_omitted"] == "binary body"
    script = poc.entry(_raw(response_headers=[("Content-Type", "text/javascript")]), omit_body="not kept")
    assert "text" not in script["response"]["content"] and script["response"]["content"]["_omitted"] == "not kept"
    cut = poc.entry(_raw(content=b"abc", content_size=9_000_000, response_headers=[("Content-Type", "text/html")]))
    assert cut["response"]["content"]["size"] == 9_000_000 and cut["response"]["content"]["_truncated"] is True


def test_a_finding_keeps_bodies_only_up_to_its_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(poc, "MAX_FINDING_BODY_CHARS", 50)
    ctx = _ctx(tmp_path, lambda m, u, h, **k: Resp(200, "z" * 40, {"content-type": "text/plain"}))
    tools = AgentTools(ctx)
    for _ in range(3):
        tools.call("http_request", {"role": "customer-a", "path": "/rest/basket/2"})
    contents = [e["response"]["content"] for e in tools.take_exchanges()]
    assert [c.get("text") for c in contents[:2]] == ["z" * 40, "z" * 40]
    assert "text" not in contents[2] and "size limit" in contents[2]["_omitted"]


def test_capture_takes_the_request_as_httpx_sent_it():
    client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"ok": 1})))
    resp = client.post("https://shop.example.com/api", json={"a": 1}, headers={"X-Trace": "1"})
    raw = poc.capture(resp, method="POST", url="ignored", headers={}, body=None)
    assert raw["url"] == "https://shop.example.com/api" and json.loads(raw["body"]) == {"a": 1}
    assert ("x-trace", "1") in raw["headers"] and ("content-type", "application/json") in raw["headers"]
    assert raw["status"] == 200 and json.loads(raw["content"]) == {"ok": 1}


# ── every verdict gets its proof of concept (VER-034) ────────────────────────


def test_confirmed_idor_writes_the_cited_exchanges_owner_only_and_hides_them_from_the_model(tmp_path):
    ctx = _ctx(tmp_path, lambda m, u, h, **k: Resp())
    result, planner = _run(ctx, [
        _get("customer-a"), _get("customer-b"),
        {"verdict": {"verdict": "confirmed", "rationale": "a read b's basket", "proof_steps": [1, 2],
                     "evidence": [{"kind": "screenshot", "path": "evidence/made-up.png"}]}}])
    assert result.verdict == "confirmed"
    path, har = _har(tmp_path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert [e["_step"] for e in har["log"]["entries"]] == [2, 3]
    assert all(e["_decisive"] for e in har["log"]["entries"])
    first = har["log"]["entries"][0]
    assert {"name": "Authorization", "value": "[identity customer-a]"} in first["request"]["headers"]
    assert TA not in path.read_text() and TB not in path.read_text()
    assert "bob@shop.test" in first["response"]["content"]["text"]
    kinds = [e["kind"] for e in result.evidence]
    assert "har" in kinds and "exchange" in kinds
    assert all(e["path"] != "evidence/made-up.png" for e in result.evidence)   # the model's account is not taken
    # The allowed identity's read, the normal request, before the denied identity's, the attack (VER-035).
    assert [(s["step"], s["role"]) for s in result.poc["shown"]] == [(3, "normal"), (2, "attack")]
    assert result.poc["shown"][1]["role_label"] == "denied identity"
    assert result.poc["shown"][1]["facts"] == ["Compared with the normal request in step 3: same status 200, "
                                               "the identical answer, compared in code over the whole body."]
    assert result.poc["shown"][0]["request"].startswith("GET /rest/basket/2 HTTP/1.1\nHost: shop.example.com\n")
    assert "HTTP/1.1 200 OK" in result.poc["shown"][0]["response"]
    assert all('"_step"' not in seen and '"headers"' not in seen for seen in planner.seen)  # no raw exchange


def test_a_refuted_finding_still_gets_its_proof_of_concept(tmp_path):
    answers = iter([Resp(403, '{"error":"forbidden"}'), Resp(200)])
    ctx = _ctx(tmp_path, lambda m, u, h, **k: next(answers))
    result, _ = _run(ctx, [_get("customer-a"), _get("customer-b"),
                           {"verdict": {"verdict": "blocked-by-control", "rationale": "403 for a",
                                        "proof_steps": [1, 99]}}])
    assert result.verdict == "inconclusive"
    _, har = _har(tmp_path)
    assert [e["_decisive"] for e in har["log"]["entries"]] == [True, False]
    assert [s["step"] for s in result.poc["shown"]] == [2]
    assert "HTTP/1.1 403 Forbidden" in result.poc["shown"][0]["response"]
    assert [s["decisive"] for s in result.poc["steps"]] == [True, False]
    assert "customer-b" in result.poc["steps"][1]["line"]


def test_a_finding_stopped_by_a_limit_keeps_what_it_sent(tmp_path):
    """The plan at step 1 keeps the steps of its proof, an allowed and a denied read plus three, up to step 6
    (VER-015); an agent still reading then is stopped by the limit, and the proof of concept keeps what it sent: four
    reads, without the read without a role the declared resource refuses."""
    ctx = _ctx(tmp_path, lambda m, u, h, **k: Resp())
    result, _ = _run(ctx, [_get("customer-a"), _get("customer-b"), _get(None)] * 2, max_steps=2)
    assert result.limits_hit == "attempts"
    _, har = _har(tmp_path)
    assert len(har["log"]["entries"]) == 4 and result.poc["shown"] == []


def test_a_finding_that_sent_nothing_has_no_proof_of_concept(tmp_path):
    ctx = _ctx(tmp_path, lambda m, u, h, **k: Resp())
    result, _ = _run(ctx, [{"verdict": {"verdict": "inconclusive", "rationale": "nothing to do"}}])
    assert result.poc is None and not (tmp_path / "evidence" / "T-001-poc.har").exists()


def test_the_marker_file_is_in_the_proof_but_never_reaches_the_model(tmp_path):
    content = "verifier-marker-7f3a9c"
    scope = {**SCOPE, "marker_file": {"path": "/srv/verifier-marker.txt", "content": content}}
    body = "x" * 3000 + content + "y" * 3000
    ctx = _ctx(tmp_path, lambda m, u, h, **k: Resp(200, body, {"content-type": "text/plain"}),
               cls="path-traversal", scope=scope)
    result, planner = _run(ctx, [_get(None, "/download", file="../../srv/verifier-marker.txt"),
                                 {"verdict": {"verdict": "confirmed", "rationale": "read", "proof_steps": [1]}}])
    assert result.verdict == "confirmed"
    assert content in result.poc["shown"][0]["response"]          # the excerpt is centred on the marker's content
    assert "characters" in result.poc["shown"][0]["response"] and "T-001-poc.har" in result.poc["shown"][0]["response"]
    assert all(content not in seen for seen in planner.seen)


def test_browser_exchanges_are_redacted_and_kept_out_of_the_tool_result(tmp_path):
    raw = poc.capture(Resp(200, "<p>hi</p>", {"content-type": "text/html"}), method="GET",
                      url="https://shop.example.com/s", headers={"Authorization": f"Bearer {TA}"})
    browser = SimpleNamespace(check=lambda url, **kw: {"executed": False, "_exchanges": [{**raw, "navigation": True}]})
    tools = AgentTools(_ctx(tmp_path, None, cls="xss", browser=browser))
    result = tools.call("browser_check", {"path": "/s", "role": "customer-a"})
    assert "_exchanges" not in result
    [e] = tools.take_exchanges()
    assert e["_navigation"] is True and TA not in json.dumps(e)
    assert {"name": "Authorization", "value": "[identity customer-a]"} in e["request"]["headers"]
    assert tools.take_exchanges() == []


# ── access-control screenshots (VER-035) ─────────────────────────────────────


class RenderBrowser:
    def __init__(self, screenshots=SCREENSHOT_CLASSES):
        self.screenshots, self.calls, self.exchanges = frozenset(screenshots), [], []

    def render(self, **kw):
        self.calls.append(kw)
        return [{"kind": "screenshot", "path": f"evidence/T-001-access-control-{len(self.calls)}.png"}]

    def render_exchanges(self, **kw):
        self.exchanges.append(kw)
        return [{"kind": "screenshot", "path": "evidence/T-001-exchange-1.png", "marked": kw["marked"]}]


def _html(m, u, h, **k):
    return Resp(200, "<html><body><h1>Basket of bob@shop.test</h1></body></html>",
                {"content-type": "text/html; charset=utf-8"})


@pytest.mark.parametrize(
    "transport, screenshots, verdict, pages, exchanges",
    [
        (_html, SCREENSHOT_CLASSES, "confirmed", 2, 1),  # the pages, and the exchanges beside them
        (lambda m, u, h, **k: Resp(), SCREENSHOT_CLASSES, "confirmed", 0, 1),  # JSON: the exchanges instead
        (_html, ("xss",), "confirmed", 0, 0),  # turned off for the class
        (_html, SCREENSHOT_CLASSES, "not-reproducible", 0, 1),  # no page proof: the exchanges
    ],
)
def test_access_control_screenshots(tmp_path, transport, screenshots, verdict, pages, exchanges):
    browser = RenderBrowser(screenshots)
    sent = []
    ctx = _ctx(tmp_path, lambda m, u, h, **k: sent.append(u) or transport(m, u, h, **k), browser=browser)
    result, _ = _run(ctx, [_get("customer-a"), _get("customer-b"),
                           {"verdict": {"verdict": verdict, "rationale": "r", "proof_steps": [1, 2],
                                        "highlight": ["bob@shop.test", "not on the page"]}}])
    assert (len(browser.calls), len(browser.exchanges)) == (pages, exchanges)
    assert len(sent) == 2                                          # rendering sends nothing to the target
    if pages:
        call = browser.calls[0]
        assert call["highlight"] == ["bob@shop.test"]              # only values found in the response
        assert "<h1>Basket of bob@shop.test</h1>" in call["html"]
        assert "customer-a" in call["caption"][1] and "no new request" in call["caption"][2]
        assert sum(e["kind"] == "screenshot" for e in result.evidence) == 3
    if exchanges:
        page = browser.exchanges[0]["html"]
        assert ">customer-a<small>" in page and ">customer-b<small>" in page     # one table row per identity
        if verdict == "confirmed":
            assert "<mark>bob@shop.test</mark>" in page and "not on the page" not in page
            assert "<mark>bob@shop.test</mark><span class=note>◀ named in the verdict</span>" in page
        else:
            assert result.verdict == "inconclusive" and "protected resource is present" in result.rationale


# ── the exchange image (VER-035) ─────────────────────────────────────────────


def _shot(tmp_path, cls, transport, steps, scope=None, listener=None):
    browser = RenderBrowser()
    ctx = _ctx(tmp_path, transport, cls=cls, browser=browser, scope=scope)
    ctx.listener = listener
    result, _ = _run(ctx, steps)
    return result, (browser.exchanges[0] if browser.exchanges else None)


def test_exchange_image_marks_the_redirect(tmp_path):
    host = "vrfaa11bb22.invalid"
    result, shot = _shot(tmp_path, "open-redirect",
                         lambda m, u, h, **k: Resp(302, "", {"location": f"https://{host}/"}),
                         [_get(None, "/go", to=f"https://{host}/"),
                          {"verdict": {"verdict": "confirmed", "rationale": "r", "proof_steps": [1]}}])
    assert result.verdict == "confirmed"
    assert f"<mark>location: https://{host}/</mark>" in shot["html"] and f"<mark>{host}</mark>" in shot["html"]
    assert shot["marked"] >= 2 and shot["name"] == "T-001-missing-ownership-check"


def test_exchange_image_marks_the_marker_file(tmp_path):
    content = "verifier-marker-7f3a9c"
    scope = {**SCOPE, "marker_file": {"path": "/srv/verifier-marker.txt", "content": content}}
    _, shot = _shot(tmp_path, "path-traversal", lambda m, u, h, **k: Resp(200, f"a {content} b",
                                                                        {"content-type": "text/plain"}),
                    [_get(None, "/download", file="../../srv/verifier-marker.txt"),
                     {"verdict": {"verdict": "confirmed", "rationale": "r", "proof_steps": [1]}}], scope=scope)
    assert f"<mark>{content}</mark>" in shot["html"] and "<mark>verifier-marker.txt</mark>" in shot["html"]
    assert "<b>marker file read: yes</b>" in shot["html"]


def test_exchange_image_marks_the_input_and_answer_that_differ(tmp_path):
    def transport(m, u, h, **k):
        return Resp(200, '{"items":[1,2,3]}' if "1=1" in str(k.get("params")) else '{"items":[]}')

    _, shot = _shot(tmp_path, "injection", transport,
                    [_get(None, "/search", q="x' OR 1=1--"), _get(None, "/search", q="x' OR 1=2--"),
                     {"verdict": {"verdict": "confirmed", "rationale": "r", "proof_steps": [1, 2]}}])
    page = shot["html"]
    assert "<mark>x%27+OR+1%3D1--</mark>" in page and "<mark>x%27+OR+1%3D2--</mark>" in page   # as httpx sends it
    assert "<mark>1</mark><span class=note>◀ answer differs</span></span>,2,3]}" in page   # where the answers part
    assert "<mark>]}</mark>" in page
    assert page.count("<mark>") == 4 and "HTTP/<mark>" not in page             # once, not wherever "1" recurs
    assert page.count("<span class=tag>input ▸</span><mark>x%27+OR+1%3D") == 2       # each mark says what it is
    assert page.count("<span class=note>◀ answer differs</span>") == 2       # a red note beside the answer's mark
    assert "<span class=dec>decoded: x&#x27; OR 1=1--</span>" in page                # below the request it decodes
    assert "answered in" not in page                                           # no time: not a timing proof


def test_each_steps_input_is_marked_and_decoded_once_whatever_its_partners(tmp_path):
    """WP4: a step compared with several others names its input once, not once per comparison partner."""
    def transport(m, u, h, **k):
        return Resp(200, '{"items":[1,2,3]}' if "=1" in str(k.get("params")) else '{"items":[]}')

    queries = ["x' OR 1=1--", "x' OR 1=2--", "x' OR 2=1--", "x' OR 2=2--"]
    _, shot = _shot(tmp_path, "injection", transport,
                    [*(_get(None, "/search", q=q) for q in queries),
                     {"verdict": {"verdict": "confirmed", "rationale": "r", "proof_steps": [1, 2, 3, 4]}}])
    lines = re.findall(r"<span class=dec>decoded: [^<]*</span>", shot["html"])
    assert lines and len(lines) == len(set(lines))          # each shown step's input once, none repeated


def test_exchange_image_marks_the_times_of_a_timing_proof(tmp_path):
    from datetime import timedelta

    def transport(m, u, h, **k):
        slow = "SLEEP" in str(k.get("params"))
        resp = Resp(200, '{"items":[]}')
        resp.elapsed = timedelta(milliseconds=2600 if slow else 40)
        return resp

    _, shot = _shot(tmp_path, "injection", transport,
                    [_get(None, "/search", q="x"), _get(None, "/search", q="x' AND SLEEP(2)--"),
                     {"verdict": {"verdict": "not-reproducible", "rationale": "r", "proof_steps": [1, 2]}}])
    assert "<b>answered in 40 ms</b>" in shot["html"] and "<b>answered in 2600 ms</b>" in shot["html"]


def test_exchange_image_marks_the_callback_marker(tmp_path):
    listener = SimpleNamespace(
        base_url="http://127.0.0.1:4444",
        wait_for=lambda marker, timeout: True,
        hits=lambda marker: [{"time": "t", "method": "GET", "source": "127.0.0.1"}],
    )
    _, shot = _shot(
        tmp_path,
        "ssrf",
        lambda m, u, h, **k: Resp(200, "{}"),
        [
            _get(None, "/fetch", url="http://127.0.0.1:4444/vrfaa11bb22"),
            {"verdict": {"verdict": "confirmed", "rationale": "r"}},
        ],
        listener=listener,
        scope={**SCOPE, "callback": {"expect_rejected": True}},
    )
    assert "callback" in shot["html"] and "<mark>vrf" in shot["html"]
    assert "<b>callback listener received the marker: yes</b>" in shot["html"]


def test_exchange_image_escapes_everything_the_target_sent(tmp_path):
    _, shot = _shot(tmp_path, "access-control",
                    lambda m, u, h, **k: Resp(403, "<script>alert(1)</script><img src=x>",
                                              {"content-type": "application/json", "x-evil": "<b>"}),
                    [_get("customer-a"), {"verdict": {"verdict": "blocked-by-control", "rationale": "r",
                                                      "proof_steps": [1]}}])
    page = shot["html"]
    steps = page.split("</header>", 1)[1].split("<div class=why>", 1)[0]
    assert "<script" not in page and "<img" not in page and "<b>" not in steps
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page


def test_a_verdict_that_cites_no_step_gets_an_image_that_says_it_proves_nothing(tmp_path):
    """VER-035: e.g. a finding a limit stopped; the report still shows no step as one the verdict rests on."""
    result, shot = _shot(tmp_path, "injection", lambda m, u, h, **k: Resp(),
                         [_get(None, "/search"), {"verdict": {"verdict": "not-reproducible", "rationale": "r"}}])
    assert "Step 1 · GET as anonymous" in shot["html"]
    assert "The last answered requests, which the verdict does not cite: step 1." in shot["html"]
    assert "what the verdict rests on" not in shot["html"]
    assert result.poc["shown"] == [] and not any(s["decisive"] for s in result.poc["steps"])


def test_a_finding_a_limit_stopped_gets_the_image_of_its_requests(tmp_path):
    browser = RenderBrowser()
    ctx = _ctx(tmp_path, lambda m, u, h, **k: Resp(500, "{}"), cls="injection", browser=browser)
    result, _ = _run(ctx, [_get(None, "/search", q=str(n)) for n in range(5)], max_steps=3)
    assert result.limits_hit == "attempts" and len(browser.exchanges) == 1        # one image, two steps side by side
    page = browser.exchanges[0]["html"]
    assert "which the verdict does not cite: step 1; step 2." in page and page.count("<section>") == 2
    assert "Also recorded, not shown here: step 3 (in the report and the HAR file)." in page


def test_the_uncited_image_shows_only_answered_requests_after_the_last_plan():
    history = [{"tool": "http_request", "result": {"status": 200}},
               {"tool": "plan_test", "result": {"accepted": True}},
               {"tool": "http_request", "result": {"error": "request refused"}},
               {"tool": "http_request", "result": {"status": 401}},
               {"tool": "plan_test", "result": {"error": "rejected"}},
               {"tool": "browser_check", "result": {"status": 200}}]
    steps = [{"step": n, "entries": [{"n": n}]} for n in (1, 3, 4, 6)]
    assert [n for n, _ in poc._tried(history, steps)] == [4, 6]
    assert [n for n, _ in poc._tried(history[2:], [{"step": 2, "entries": [{}]}])] == [2]   # no plan: all


def test_an_executed_xss_gets_the_exchange_image_beside_the_page_with_the_opened_page_marked(tmp_path):
    raw = poc.capture(
        Resp(200, "<html><app-root></app-root></html>", {"content-type": "text/html"}),
        method="GET",
        url="https://shop.example.com/",
    )  # the fragment never reaches the server
    page = {
        "executed": True,
        "context_verified": True,
        "evidence": [{"kind": "screenshot", "path": "evidence/T-001-xss-1.png"}],
        "_exchanges": [{**raw, "navigation": True}],
    }
    browser = RenderBrowser()
    browser.check = lambda url, **kw: {**page, "_exchanges": list(page["_exchanges"])}
    ctx = _ctx(tmp_path, None, cls="xss", browser=browser)
    result, _ = _run(
        ctx,
        [
            {
                "tool": "browser_check",
                "args": {"path": "/#/search?q=%3Ciframe%20src%3D%22javascript:alert('vrfaa11'%2B'bb22')%22%3E"},
            },
            {"verdict": {"verdict": "confirmed", "rationale": "r"}},
        ],
    )
    assert result.verdict == "confirmed" and len(browser.exchanges) == 1
    assert [e["kind"] for e in result.evidence].count("screenshot") == 2
    html = browser.exchanges[0]["html"]
    assert (
        "<b>opened in the browser: /#/search?q=&lt;iframe src=&quot;javascript:alert(&#x27;vrfaa11&#x27;+"
        "&#x27;bb22&#x27;)&quot;&gt;</b>"
    ) in html
    assert "<b>XSS payload ran in the browser: yes</b>" in html
    assert "HTML omitted: the XSS payload does not appear unchanged in this answer." in html   # never sent


def test_a_reflected_xss_image_shows_the_decoded_payload_and_where_the_answer_reflects_it(tmp_path):
    """VER-034, VER-035: the request URL-decoded with the whole XSS payload marked, and the answer's HTML source
    around the reflected payload, framed, instead of the rest of the page."""
    from urllib.parse import quote

    payload = "<script>alert('vrfaa11'.concat('bb22'))</script>"
    body = ("<html><body>\n" + "<p>filler</p>\n" * 200 + "\t<form>\n\t\t<pre>Hello " + payload + "</pre>\n"
            + "\t</form>\n\n" + "<p>more</p>\n" * 50 + "</body></html>")
    raw = poc.capture(Resp(200, body, {"content-type": "text/html"}), method="GET",
                      url="https://shop.example.com/rest/basket/1?name=" + quote(payload, safe=""))
    page = {"executed": True, "context_verified": True,
            "evidence": [{"kind": "screenshot", "path": "evidence/T-001-xss-1.png"}],
            "_exchanges": [{**raw, "navigation": True}]}
    browser = RenderBrowser()
    browser.check = lambda url, **kw: {**page, "_exchanges": list(page["_exchanges"])}
    ctx = _ctx(tmp_path, None, cls="xss", browser=browser)
    path = "/rest/basket/1?name=" + quote(payload, safe="")
    result, _ = _run(ctx, [{"tool": "browser_check", "args": {"path": path}},
                           {"verdict": {"verdict": "confirmed", "rationale": "r"}}])
    assert result.verdict == "confirmed", (result.rationale, result.observations)
    html_page = browser.exchanges[0]["html"]
    shown = html.escape(payload)
    assert ('GET /rest/basket/1?name=<span class="hit sent"><span class=tag>XSS payload ▸</span>'
            f"<mark>{shown}</mark></span>") in html_page
    assert ("HTML source around the XSS payload, indentation removed:\n[…]\n&lt;form&gt;\n&lt;pre&gt;Hello "
            f"<span class=hit><mark>{shown}</mark><span class=note>◀ XSS payload in the answer</span></span>"
            "&lt;/pre&gt;\n&lt;/form&gt;\n[…] excerpt; full record in HAR") in html_page
    assert "filler" not in html_page and "more</p>" not in html_page and "carries the XSS payload" in html_page
    assert "nothing sent again. Requests shown URL-decoded, excerpts shortened (…);" in html_page


def test_the_xss_source_excerpt_stays_short_in_minified_html():
    payload = "<img src=x onerror=alert('vrfaa11'.concat('bb22'))>"
    span = poc._SOURCE_SPAN
    text = "<div>" + "x" * 5000 + payload + "y" * 5000 + "</div>"
    shown = poc._xss_source(text, [("XSS payload in the answer", payload)])
    assert shown == ("HTML source around the XSS payload, indentation removed:\n"
                     "…" + "x" * span + payload + "y" * span + "…")
    assert poc._xss_source("<p>encoded &lt;img&gt;</p>", [("XSS payload in the answer", payload)]) is None


def _session_image(cwe, history):
    raw = {"method": "GET", "url": SCOPE["base_url"] + "/account", "body": None, "status": 200,
           "headers": [("Accept", "*/*"), ("Authorization", f"Bearer {TA}")],
           "response_headers": [("Content-Type", "text/html"), ("Set-Cookie", "sid=s3cr3tvalue; Path=/; Secure"),
                                ("Set-Cookie", "lang=de; Path=/")],
           "content": b"<h1>Account</h1>", "time": "2026-11-08T10:12:03.123456Z"}
    e = poc.entry(raw, identity={"Authorization": f"Bearer {TA}"}, role="customer-a")
    check = {"finding_id": "T-051", "id": "account", "path": "/account", "role": "customer-a", "cookie_name": "sid"}
    ctx = SimpleNamespace(plan=SimpleNamespace(id="T-051", cls="session", cwe=cwe), marker=("vrfaa", "bb"),
                          scope={**SCOPE, "session_checks": [check]})
    return poc.exchange_document(ctx, history, [(2, e), (3, e)], "confirmed", "evidence/T-051-poc.har")


@pytest.mark.parametrize(
    "cwe, seen, label",
    [
        ("CWE-1004", {"httponly": False}, "HttpOnly missing"),
        ("CWE-614", {"secure": True}, "Secure set"),
        ("CWE-1275", {"samesite": ""}, "SameSite missing"),
        ("CWE-1275", {"samesite": "none"}, "SameSite=None"),
    ],
)
def test_exchange_image_marks_the_set_cookie_line_of_the_observed_session_cookie(cwe, seen, label):
    cookie = {"name": "sid", "secure": True, "httponly": False, "samesite": "lax", "active": True, **seen}
    observed = {"tool": "http_request", "args": {"path": "/account", "role": "customer-a"},
                "result": {"status": 200, "session_cookies": [cookie]}}
    plan = {"tool": "plan_test", "args": {"kind": "session", "resource": "account"}, "result": {"accepted": True}}
    page, marked = _session_image(cwe, [plan, observed, observed])
    assert page.count("<span class=hit><mark>Set-Cookie: sid=") == 2
    assert page.count(f"</mark><span class=note>◀ {label}</span>") == 2
    assert marked == 2 and "<mark>Set-Cookie: lang=" not in page and "s3cr3tvalue" not in page
    assert "[identity customer-a]" in page and "<mark>[identity customer-a]</mark>" not in page  # not decisive here
    assert "at 2026-11-08 10:12:03 UTC; nothing sent again." in page


def test_exchange_image_marks_no_cookie_without_a_declared_session_plan():
    page, marked = _session_image("CWE-1004", [{}, {}, {}])
    assert marked == 0 and "<mark>" not in page and "Set-Cookie: sid=" in page


def _exchange(path, body="{}", role=None, method="GET", status=200):
    raw = {"method": method, "url": SCOPE["base_url"] + path, "headers": [], "body": None, "status": status,
           "response_headers": [("Content-Type", "application/json")], "content": body.encode(),
           "time": "2026-11-10T20:30:23Z"}
    return poc.entry(raw, role=role)


def _sent(path, role=None, method="GET", **params):
    return {"tool": "http_request", "result": {"status": 200},
            "args": {"path": path, "method": method, **({"role": role} if role else {}),
                     **({"params": params} if params else {})}}


def _accepted(**plan):
    return {"tool": "plan_test", "args": plan, "result": {"accepted": True, "experiment": plan}}


def _role_ctx(cls, **scope):
    idents = [{"role": "customer-a"}, {"role": "customer-b"}, {"role": "admin", "privileged": True}]
    return SimpleNamespace(plan=SimpleNamespace(id="T-001", cls=cls, title="t", cwe="CWE-89"),
                           marker=("vrfaa11", "bb22"), scope={**SCOPE, **scope}, identities=idents)


_EXPERIMENT = {"kind": "boolean", "path": "/search", "method": "GET", "input_location": "params", "input_name": "q",
               "pointer": "/items", "baseline": "x", "positive": "x' OR 1=1--", "negative": "x' OR 1=2--"}


def _injection():
    """A boolean experiment: baseline, true and false condition, baseline again; a target value with markup."""
    queries = {2: "x", 3: "x' OR 1=1--", 4: "x' OR 1=2--", 5: "x"}
    bodies = {2: '{"items":[{"id":1,"name":"a"}]}',
              3: '{"items":[{"id":1,"name":"a"},{"id":2,"name":"<b>z</b>"},{"id":3,"name":"c"}]}',
              4: '{"items":[]}', 5: '{"items":[{"id":1,"name":"a"}]}'}
    history = [_accepted(**_EXPERIMENT), *(_sent("/search", q=q) for q in queries.values())]
    shown = [(n, _exchange("/search?" + urlencode({"q": q}), bodies[n])) for n, q in queries.items()]
    return _role_ctx("injection"), history, shown


_SPLIT = {**_EXPERIMENT, "sql_template": "x' AND {{predicate}}--", "positive": "x' AND 7=7--",
          "negative": "x' AND 7=8--", "positive_other": "x' AND 8<>7--", "negative_other": "x' AND 8<>8--"}
_ROWS = '{"items":[{"id":1,"name":"a"},{"id":2,"name":"<b>z</b>"},{"id":3,"name":"c"}]}'


def _conditions(answers, plan=_SPLIT):
    """A boolean experiment with complementary forms: the baseline (step 2), the true and false condition (3, 4)
    and their second forms (5, 6), each answered with `answers(q)`."""
    queries = {2: plan["baseline"], 3: plan["positive"], 4: plan["negative"], 5: plan["positive_other"],
               6: plan["negative_other"]}
    history = [_accepted(**plan), *(_sent("/search", q=q) for q in queries.values())]
    shown = [(n, _exchange("/search?" + urlencode({"q": q}), answers(q))) for n, q in queries.items()]
    return _role_ctx("injection"), history, shown


def _split(q):
    """A target the injection reaches: the true condition finds every row, the false one none."""
    return {"x": '{"items":[{"id":1,"name":"a"}]}'}.get(q, _ROWS if "7=7" in q or "8<>7" in q else '{"items":[]}')


def test_a_boolean_image_shows_the_true_condition_beside_the_false_one_and_frames_the_split_it_proves():
    """VER-035, VER-011: the proof compares the true with the false condition, so the image shows the true
    condition first and the false one beside it, each answer's observed field framed in red with how it differs;
    the baseline beside the true condition is context, never framed."""
    ctx, history, shown = _conditions(_split)
    roles = poc.step_roles(ctx, history, shown)
    assert roles == {2: ("normal", "baseline input"), 3: ("attack", "true condition"),
                     4: ("attack", "false condition"), 5: ("attack", "true condition, second form"),
                     6: ("attack", "false condition, second form")}
    first, second, third = poc.panels(shown, roles, opposite=poc.opposites(history))
    assert [[n for n, _ in p] for p in (first, second, third)] == [[4, 3], [6, 5], [2, 3]]
    page, _ = poc.exchange_document(ctx, history, first, "confirmed", "evidence/T-001-poc.har", comparison=shown)
    assert page.index("<span class=role>true condition</span>Step 3") < page.index(
        "<span class=role>false condition</span>Step 4") and "<div class=pair>" in page
    assert "The proof as recorded: step 3, true condition; step 4, false condition." in page
    assert "Compared with" not in page                      # both answers stand side by side
    assert ('<span class="hit block"><span class=note>▼ 3 entries instead of 0</span><mark>&quot;items&quot;: [\n'
            '  {&quot;id&quot;: 1, &quot;name&quot;: &quot;a&quot;},') in page
    assert "<mark>&quot;items&quot;: []</mark><span class=note>◀ 0 entries instead of 3</span>" in page
    assert "{&quot;id&quot;: 2, &quot;name&quot;: &quot;&lt;b&gt;z&lt;/b&gt;&quot;}" in page and "<b>z</b>" not in page
    assert "<span class=tag>input ▸</span>" in page
    assert ("<b>What the steps showed</b> baseline input: 1 entry · true condition: 3 entries · false condition: "
            "0 entries.") in page
    # The baseline gives context; a difference from it is no proof, so nothing is framed.
    page, _ = poc.exchange_document(ctx, history, third, "confirmed", "evidence/T-001-poc.har", comparison=shown)
    assert page.index("Step 3 ·") < page.index("Step 2 ·") and "Compared with" not in page
    assert "◀" not in page and "▼" not in page
    # Without a confirmed verdict nothing is framed as proof.
    page, _ = poc.exchange_document(ctx, history, first, "inconclusive", None, comparison=shown)
    assert "◀" not in page and "▼" not in page


def test_a_boolean_image_frames_each_conditions_field_with_how_it_differs():
    """VER-035: each condition's observed field is one red frame, its note how it differs from the other's."""
    ctx, history, shown = _conditions(
        lambda q: _ROWS if "7=7" in q or "8<>7" in q else '{"items":[{"id":1,"name":"a"}]}')
    first = poc.panels(shown, poc.step_roles(ctx, history, shown), opposite=poc.opposites(history))[0]
    page, _ = poc.exchange_document(ctx, history, first, "confirmed", None, comparison=shown)
    assert "<span class=note>▼ 3 entries instead of 1</span>" in page
    assert "<span class=note>▼ 1 entry instead of 3</span>" in page


def test_a_boolean_image_frames_no_effect_where_true_and_false_answer_alike():
    """VER-035: an input the target coerces finds nothing for either condition (a NoSQL $where behind Number()):
    the image says the true condition answers like the false one and frames nothing, also against the baseline."""
    ctx, history, shown = _conditions(lambda q: '{"items":[{"id":1},{"id":2}]}' if q == "x" else '{"items":[]}')
    roles = poc.step_roles(ctx, history, shown)
    for panel in poc.panels(shown, roles, opposite=poc.opposites(history)):
        for verdict in ("inconclusive", "confirmed"):
            page, _ = poc.exchange_document(ctx, history, panel, verdict, None, comparison=shown)
            assert "◀" not in page and "▼" not in page and "instead of" not in page
    first = poc.panels(shown, roles, opposite=poc.opposites(history))[0]
    page, _ = poc.exchange_document(ctx, history, first, "inconclusive", None, comparison=shown)
    assert "Compared with the false condition in step 4: same status 200, the same /items (0 entries)." in page
    facts = {n: poc._report_excerpts(ctx, history, n, e, shown, None, None, roles)["facts"] for n, e in shown}
    assert facts[3][-1] == "Compared with the false condition in step 4: same status 200, the same /items (0 entries)."
    assert facts[4][-1] == ("Compared with the normal request in step 2: same status 200; /items has 2 entries there "
                            "and 0 entries here.")


def test_a_boolean_image_does_not_frame_a_difference_the_proof_does_not_count():
    """VER-035, VER-011: an answer that echoes the filtered input differs for every control, the two true forms
    too, so the proof finds no split; the image spells out the difference and why it does not count, unframed."""
    plan = {**_SPLIT, "pointer": "/items/0/orderId"}
    ctx, history, shown = _conditions(
        lambda q: json.dumps({"items": [{"orderId": re.sub(r"[^\w-]+", "", q)}]}), plan)
    first = poc.panels(shown, poc.step_roles(ctx, history, shown), opposite=poc.opposites(history))[0]
    page, _ = poc.exchange_document(ctx, history, first, "confirmed", None, comparison=shown)
    assert ('Compared with the false condition in step 4: same status 200; /items/0/orderId has &quot;xAND78--&quot; '
            'there and &quot;xAND77--&quot; here; the proof does not count this difference: the complementary true '
            'predicates did not produce the same observation.') in page
    assert "◀" not in page


def test_an_injection_image_marks_only_differences_between_its_own_steps():
    """VER-035: a login bypass, 401 for the baseline and the false condition, 200 for the true one. The image of
    the baseline and the false condition shows two identical answers, so it marks no difference, although both
    differ from the true condition in another image."""
    plan = {**_EXPERIMENT, "path": "/login", "pointer": "/token"}
    queries = {2: "x", 3: "x' OR 1=1--", 4: "x' OR 1=2--"}
    history = [_accepted(**plan), *(_sent("/login", q=q) for q in queries.values())]

    def exchange(q, status, body, mime):
        return poc.entry({"method": "GET", "url": SCOPE["base_url"] + "/login?" + urlencode({"q": q}), "headers": [],
                          "body": None, "status": status, "response_headers": [("Content-Type", mime)],
                          "content": body.encode(), "time": "2026-11-10T20:30:23Z"})

    refused = "<p>Invalid email or password.</p>"
    shown = [(2, exchange(queries[2], 401, refused, "text/html")),
             (3, exchange(queries[3], 200, '{"token":"t"}', "application/json")),
             (4, exchange(queries[4], 401, refused, "text/html"))]
    ctx = _role_ctx("injection")
    first, second = poc.panels(shown, poc.step_roles(ctx, history, shown))
    assert [n for n, _ in first] == [2, 3] and [n for n, _ in second] == [2, 4]
    page, _ = poc.exchange_document(ctx, history, first, "confirmed", None, comparison=shown)
    assert page.count("◀ status differs") == 2
    page, _ = poc.exchange_document(ctx, history, second, "confirmed", None, comparison=shown)
    assert page.index("Step 4 ·") < page.index("Step 2 ·")                  # the attack, then its normal request
    assert "differs</span>" not in page                     # neither "status differs" nor "answer differs"
    assert "<span class=tag>input ▸</span><mark>x%27+OR+1%3D2--</mark>" in page      # what the attack sent


_ERROR_PAGE = ("<html><head><style>" + "body{color:#000}" * 60 + "</style></head><body><h1>Error: SQLITE_ERROR: "
               "near \"'%'\": syntax error</h1><p>OWASP Juice Shop 500 Error: SQLITE_ERROR: near \"'%'\": syntax "
               "error</p></body></html>")


def _probe_exchange(q, status, body, mime):
    return poc.entry({"method": "GET", "url": SCOPE["base_url"] + "/search?" + urlencode({"q": q}), "headers": [],
                      "body": None, "status": status, "response_headers": [("Content-Type", mime)],
                      "content": body.encode(), "time": "2026-11-10T20:30:23Z"})


def _error_probe(balance_error=False):
    """VER-053: the engine-error sweep, one break and its balanced counterpart, each as the code recorded it."""
    plan = {**_EXPERIMENT, "pointer": "/data", "baseline": "apple", "error_probe": True,
            "error_set": [{"name": "'", "break": "apple'", "balance": "apple''"}]}
    history = [_accepted(**plan),
               {**_sent("/search", q="apple'"), "result": {"status": 500, "engine_error": True}},
               {**_sent("/search", q="apple''"), "result": {"status": 200, "engine_error": balance_error}}]
    shown = [(2, _probe_exchange("apple'", 500, _ERROR_PAGE, "text/html")),
             (3, _probe_exchange("apple''", 200, '{"data":[]}', "application/json"))]
    return _role_ctx("injection"), history, shown


def test_an_engine_error_image_frames_the_error_its_proof_reads_not_the_status():
    """VER-053, VER-035: the break's answer frames the engine error once, where the image and the report show
    it; the status and answer differences are not marked, since the proof does not rest on them."""
    ctx, history, shown = _error_probe()
    page, _ = poc.exchange_document(ctx, history, shown, "confirmed", None)
    error = html.escape("SQLITE_ERROR: near \"'%'\": syntax error")
    assert f"<mark>{error}</mark><span class=note>◀ engine error</span>" in page
    assert page.count("<mark>SQLITE_ERROR") == 1                         # once, although the page repeats it
    assert "differs</span>" not in page                                  # neither status nor answer difference
    assert "<b>engine error: yes</b>" in page and "<b>engine error: no</b>" in page
    assert html.escape("balanced \"'\": no engine error · syntax break \"'\": engine error.") in page
    assert page.index("<span class=role>syntax break") < page.index("<span class=role>balanced")
    assert "true condition" not in page
    roles = poc.step_roles(ctx, history, shown)
    report = poc._report_excerpts(ctx, history, 2, shown[0][1], shown, None, None, roles)
    assert report["response_excerpt"].count("⟦SQLITE_ERROR: near \"'%'\": syntax error⟧") == 1


class _PanelBrowser:
    screenshots = SCREENSHOT_CLASSES

    def __init__(self):
        self.pages = []

    def render_exchanges(self, html, name, marked):
        self.pages.append(html)
        return []


@pytest.mark.parametrize("key", ["engine_error", "auth_artifact"])
def test_no_model_reads_a_withheld_answer_through_the_panel_text_or_the_excerpts(key):
    """VER-053, VER-049, VER-016: the operator's image keeps the engine error, but the panel text and the
    recorded excerpts the evidence reviewer and the test agent's revision read show a notice instead, so the
    error text and an authenticated artifact never reach a model."""
    from appsec_verifier.verify.evidence_review import _variant

    ctx, history, shown = _error_probe()
    if key == "auth_artifact":
        for h in history[1:]:
            h["result"]["auth_artifact"] = h["result"].pop("engine_error")
    assert poc.withheld_steps(history) == {2, 3}
    ctx.browser, ctx.evidence_panels = _PanelBrowser(), []
    poc._exchange_screenshot(ctx, history, shown, "confirmed", None, None)
    assert "SQLITE_ERROR" in ctx.browser.pages[0]                       # the operator's image keeps it
    panel_text = json.dumps(ctx.evidence_panels)
    assert "SQLITE_ERROR" not in panel_text and "syntax error" not in panel_text
    assert "withheld from the model" in panel_text
    response = poc._raw_response(shown[0][1], 0, None)
    result = SimpleNamespace(poc={"shown": [{"step": 2, "request": "GET /search?q=apple%27 HTTP/1.1",
                                             "response": response, "withheld": True}]},
                             verdict="confirmed", proof={}, evidence=[], observations=[], rationale="")
    ctx.sessions, ctx.evidence_panels = None, []
    excerpt = _variant(ctx, result, None)["recorded_excerpts"][0]["response"]
    assert "SQLITE_ERROR" in response and "SQLITE_ERROR" not in excerpt
    assert excerpt.startswith("HTTP/1.1 500") and "withheld from the model" in excerpt


def test_the_review_payload_carries_every_shown_step_a_presentation_must_list():
    """VER-042, VER-059: a revision has to list each step the proof relied on and quote only what it receives, so
    the review payload carries all shown steps, here the ten of a repeated boolean experiment."""
    from appsec_verifier.verify.evidence_review import _variant

    shown = [{"step": n, "request": f"GET /search?q={n} HTTP/1.1", "response": f"HTTP/1.1 200 OK\n\nanswer {n}"}
             for n in range(18, 28)]
    result = SimpleNamespace(poc={"shown": shown}, verdict="confirmed", proof={}, evidence=[], observations=[],
                             rationale="")
    ctx = SimpleNamespace(plan=_role_ctx("injection").plan, scope=SCOPE, sessions=None, evidence_panels=[],
                          evidence_dir=None)
    ctx.plan.title, ctx.plan.variant_id, ctx.plan.variant_digest = "SQL injection", None, None
    assert [s["step"] for s in _variant(ctx, result, None)["recorded_excerpts"]] == list(range(18, 28))


def test_the_poc_marks_a_withheld_answer_and_the_images_follow_the_checked_plan(tmp_path):
    """The report's excerpt of an engine-error step carries the withheld flag the review payload reads, and a
    plan accepted after the checked steps does not change what their image describes (plan_view)."""
    ctx, history, shown = _error_probe()
    later = _accepted(**{**_EXPERIMENT, "kind": "timing", "pointer": None, "positive": "x' AND sleep(2)--"})
    steps = [{"step": n, "tool": "http_request", "entries": [e]} for n, e in shown]
    ctx.evidence_dir, ctx.sessions, ctx.browser, ctx.evidence_panels = tmp_path / "evidence", None, None, []
    ctx.budget = RunBudget(Limits())
    ctx.guard = SimpleNamespace(remaining_time=lambda: None)
    result = SimpleNamespace(verdict="confirmed", proof={"steps": [2, 3]}, evidence=[], observations=[],
                             planning=[], poc=None, limits_hit=None)
    out = poc.attach(ctx, [*history, later], steps, result, [2, 3])
    assert [s.get("withheld") for s in out.poc["shown"]] == [True, True]
    assert [p["step"] for p in out.planning] == [1, 4]                  # the report still lists both plans
    page, _ = poc.exchange_document(ctx, poc_view(history, later), shown, "confirmed", None)
    assert "step 2, syntax break" in page and "delay condition" not in page


@pytest.mark.parametrize("verdict, limit, images", [
    ("confirmed", "time", 1), ("inconclusive", "time", 0),        # only a confirmed finding gets the allowance
    ("confirmed", "window", 0), ("confirmed", "cancelled", 0),    # the authorisation and the operator end it at once
])
def test_a_confirmed_finding_gets_its_images_after_the_time_limit(tmp_path, verdict, limit, images):
    """VER-035: the images come from the record within a fixed allowance; the exchanges stay either way."""
    ctx, history, shown = _error_probe()
    steps = [{"step": n, "tool": "http_request", "entries": [e]} for n, e in shown]
    ctx.evidence_dir, ctx.sessions, ctx.browser, ctx.evidence_panels = tmp_path / "evidence", None, RenderBrowser(), []
    now = [0.0]
    ctx.budget = RunBudget(Limits(max_duration_s=10), clock=lambda: now[0])
    now[0] = 11.0
    if limit == "cancelled":
        ctx.budget.cancel()
    ctx.guard = SimpleNamespace(remaining_time=lambda: 0.0 if limit == "window" else None)
    result = SimpleNamespace(verdict=verdict, proof={"steps": [2, 3]}, evidence=[], observations=[],
                             planning=[], poc=None, limits_hit=None)
    out = poc.attach(ctx, history, steps, result, [2, 3])
    assert len(ctx.browser.exchanges) == images
    assert sum(e["kind"] == "screenshot" for e in out.evidence) == images
    assert sum(e["kind"] == "har" for e in out.evidence) == 1
    assert any("rendering stopped" in o for o in out.observations) is not bool(images)


def poc_view(history, later):
    from appsec_verifier.agent.experiments import plan_view

    return plan_view([*history, later], [2, 3])


def test_an_engine_error_is_framed_only_where_the_code_recorded_one():
    """A balanced counterpart the code recorded as raising one is framed too; a break the code did not classify
    as an engine error gets no frame, whatever its answer says."""
    ctx, history, shown = _error_probe(balance_error=True)
    shown[1] = (3, _probe_exchange("apple''", 500, _ERROR_PAGE, "text/html"))
    page, _ = poc.exchange_document(ctx, history, shown, "inconclusive", None)
    assert page.count("◀ engine error") == 2 and "no engine error" not in page
    history[1]["result"]["engine_error"] = False
    page, _ = poc.exchange_document(ctx, history, shown[:1], "inconclusive", None)
    assert "<mark>SQLITE" not in page and "<b>engine error: no</b>" in page


def test_a_login_bypass_image_states_the_artifact_its_proof_reads_not_the_status_flip():
    """VER-049: the code's auth-artifact observation, not the 401-to-200 flip, is what the image states."""
    plan = {**_EXPERIMENT, "path": "/login", "pointer": "/token", "auth_artifact": True}
    queries = {2: "x", 3: "x' OR 1=1--"}
    history = [_accepted(**plan), *({**_sent("/login", q=q), "result": {"status": s, "auth_artifact": s == 200}}
                                    for q, s in ((queries[2], 401), (queries[3], 200)))]
    shown = [(2, _probe_exchange(queries[2], 401, "<p>Invalid email or password.</p>", "text/html")),
             (3, _probe_exchange(queries[3], 200, '{"token":"t"}', "application/json"))]
    page, _ = poc.exchange_document(_role_ctx("injection"), history, shown, "confirmed", None)
    assert "status differs" not in page
    assert "<b>authenticated artifact in the answer: no</b>" in page
    assert "<b>authenticated artifact in the answer: yes</b>" in page
    assert "baseline input: no authenticated artifact · true condition: authenticated artifact." in page


def test_login_bypass_image_distinguishes_usable_from_unusable_artifact():
    plan = {**_EXPERIMENT, "path": "/login", "pointer": "/token", "auth_artifact": True}
    for matched in (True, False):
        history = [_accepted(**plan), {**_sent("/login", q="x"), "result": {
            "status": 200, "auth_artifact": True, "auth_access": {"matched": matched}}}]
        shown = [(2, _probe_exchange("x", 200, "body withheld", "text/plain"))]
        page, _ = poc.exchange_document(_role_ctx("injection"), history, shown, "inconclusive", None)
        assert f"<b>declared protected resource accessed: {'yes' if matched else 'no'}</b>" in page
        assert "authenticated artifact in the answer" not in page


def test_a_returned_marker_image_frames_each_steps_own_marker():
    """VER-053: the returned-marker form reads each control's own generated marker from its answer; another
    control's marker is not its proof."""
    plan = {**_EXPERIMENT, "pointer": "/items", "sql_marker": {"prefix": "'", "columns": 2, "column": 1},
            "positive": "x' UNION SELECT NULL,'ab'||'cd' -- ", "negative": "x' UNION SELECT NULL,'ef'||'gh' -- ",
            "markers": {"positive": "abcd", "negative": "efgh"}}
    history = [_accepted(**plan), _sent("/search", q=plan["positive"]), _sent("/search", q=plan["negative"])]
    shown = [(2, _probe_exchange(plan["positive"], 200, '{"items":[{"id":null,"name":"abcd"}]}', "application/json")),
             (3, _probe_exchange(plan["negative"], 200, '{"items":[{"id":null,"name":"abcd"}]}', "application/json"))]
    page, _ = poc.exchange_document(_role_ctx("injection"), history, shown, "inconclusive", None)
    assert page.count("◀ its generated marker returned") == 1 and "<mark>abcd</mark>" in page
    assert "<b>its generated marker returned: yes</b>" in page and "<b>its generated marker returned: no</b>" in page
    assert "true condition: its marker returned · false condition: its marker absent." in page


def test_a_text_observation_image_frames_the_selected_text_its_proof_reads():
    """VER-055: a page answer is shown by whether it holds the selected text, not by how the pages differ."""
    plan = {**{k: v for k, v in _EXPERIMENT.items() if k != "pointer"}, "text": "Item number 2"}
    history = [_accepted(**plan), _sent("/search", q=plan["positive"]), _sent("/search", q=plan["negative"])]
    shown = [(2, _probe_exchange(plan["positive"], 200, "<ul><li>Item number 2</li></ul>", "text/html")),
             (3, _probe_exchange(plan["negative"], 200, "<ul></ul>", "text/html"))]
    page, _ = poc.exchange_document(_role_ctx("injection"), history, shown, "confirmed", None)
    assert page.count("◀ the selected text in the answer") == 1 and "<mark>Item number 2</mark>" in page
    assert "<b>the selected text in the answer: yes</b>" in page
    assert "<b>the selected text in the answer: no</b>" in page
    assert "true condition: text present · false condition: text absent." in page


@pytest.mark.parametrize("answer", ["<pre>Welcome to the result</pre>", "Welcome &amp; result"])
def test_an_html_image_keeps_a_mark_lost_when_extracting_visible_text(answer):
    """A located HTML difference/text must stay visible and escaped, even after a long navigation block."""
    navigation = "<nav>" + "common navigation " * 90 + "</nav>"
    plan = {**{k: v for k, v in _EXPERIMENT.items() if k != "pointer"}, "text": answer}
    history = [_accepted(**plan), _sent("/search", q=plan["positive"]), _sent("/search", q=plan["negative"])]
    shown = [(2, _probe_exchange(plan["positive"], 200, navigation + answer, "text/html")),
             (3, _probe_exchange(plan["negative"], 200, navigation + "No result", "text/html"))]
    page, _ = poc.exchange_document(_role_ctx("injection"), history, shown, "inconclusive", None)
    assert f"<mark>{html.escape(answer)}</mark>" in page
    assert "<nav>" not in page and "<pre>Welcome" not in page
    assert "[…]" in page


def test_an_html_difference_is_marked_in_the_excerpt_actually_shown():
    navigation = "<nav>" + "common navigation " * 90 + "</nav>"
    plan = {**_EXPERIMENT, "pointer": "/html"}  # invalid observation, as in the saved DVWA run
    history = [_accepted(**plan), _sent("/search", q=plan["positive"]), _sent("/search", q=plan["negative"])]
    shown = [(2, _probe_exchange(plan["positive"], 200, navigation + "<pre><br>Welcome</pre>", "text/html")),
             (3, _probe_exchange(plan["negative"], 200, navigation + "<pre>Incorrect</pre>", "text/html"))]
    page, _ = poc.exchange_document(_role_ctx("injection"), history, shown, "inconclusive", None)
    assert page.count("◀ answer differs") == 2
    assert "<mark>&lt;" in page
    assert "This does not complete the required proof." in page


_HELP_HEAD = ('<!DOCTYPE html>\n<html>\n<head>\n\t<meta http-equiv="Content-Type" content="text/html" />\n'
              "\t<title>Help</title>\n</head>\n<body class=\"light\">\n")
_HELP_PAGE = (_HELP_HEAD + '\t<div id="container">\n\t<h1>Help - Cross Site Scripting (Reflected)</h1>\n'
              + "\t<p>help text</p>\n" * 30 + "\t</div>\n</body>\n</html>")
_WARNING = ("<b>Warning</b>:  file_get_contents(../vulnerabilities/../../dvwa/includes/help/help.php): Failed to "
            "open stream: No such file or directory in <b>/var/www/html/view_help.php</b> on line <b>20</b><br />")
_WARNING_PAGE = _HELP_HEAD + '<div class="body_padded">\n\t<br />\n' + _WARNING + "\n</div>\n</body>\n</html>"


def test_two_html_answers_are_marked_where_their_text_differs_not_where_their_markup_parts():
    """VER-035: without an accepted plan, two answers of different pages are marked at the first line whose text
    the other lacks, the help page's title and the warning that names the sent path, not at the first tag or
    indentation where the two pages part; image and report agree."""
    history = [_sent("/search", q="xss_r"), _sent("/search", q="../../dvwa/includes")]
    shown = [(1, _probe_exchange("xss_r", 200, _HELP_PAGE, "text/html")),
             (2, _probe_exchange("../../dvwa/includes", 200, _WARNING_PAGE, "text/html"))]
    ctx = _role_ctx("injection")
    page, _ = poc.exchange_document(ctx, history, shown, "inconclusive", None)
    title = html.escape("<h1>Help - Cross Site Scripting (Reflected)</h1>")
    assert f"<mark>{title}</mark><span class=note>◀ answer differs</span>" in page
    assert f"<mark>{html.escape(_WARNING)}</mark><span class=note>◀ answer differs</span>" in page
    assert page.count("◀ answer differs") == 2
    assert "<mark>\t&lt;div</mark>" not in page and "<mark>\t&lt;br</mark>" not in page
    roles = poc.step_roles(ctx, history, shown)
    help_excerpt = poc._report_excerpts(ctx, history, 1, shown[0][1], shown, None, None, roles)["response_excerpt"]
    assert "⟦<h1>Help - Cross Site Scripting (Reflected)</h1>⟧" in help_excerpt
    warning_excerpt = poc._report_excerpts(ctx, history, 2, shown[1][1], shown, None, None, roles)["response_excerpt"]
    assert f"⟦{_WARNING}⟧" in warning_excerpt


def test_an_answer_difference_is_shown_where_it_stands_not_where_its_word_first_occurs():
    """VER-035: the excerpt is cut around the marked difference, not around an earlier, unchanged use of the
    same word, such as Content-Type in the page head."""
    text = '<meta http-equiv="Content-Type" />\n' + "filler line\n" * 40 + "<h1>Help - Content</h1>\n" + "end\n" * 40
    excerpt = poc._image_excerpt(text, [("answer differs", ("body", "<h1>Help - ", "Content"))])
    assert "<h1>Help - Content</h1>" in excerpt and "Content-Type" not in excerpt


def test_answer_difference_reads_text_lines_values_and_markup():
    one = poc._answer_difference
    # a value in a line the other answer has in changed form: the value, as before
    assert one('{"items":[1,2,3]}', '{"items":[]}') == ("body", '{"items":[', "1")
    # a line the other answer lacks, beyond the framed length: its start, to the end of a word
    long_line = "<b>Fatal error</b>: " + "word " * 100
    region, _, token = one("<p>a</p>\n" + long_line, "<p>a</p>\n<p>b</p>")
    assert token.startswith("<b>Fatal error</b>: word") and len(token) <= 300 and token.endswith("word")
    # an answer that only lacks the other's lines marks nothing; identical answers neither
    assert one("<ul>\n</ul>", "<ul>\n<li>row</li>\n</ul>") is None and one(_HELP_PAGE, _HELP_PAGE) is None
    # answers that differ in markup alone: the token at the first difference
    assert one('<input value="b">', '<input value="a">') == ("body", '<input value="', "b")
    # an answer full of unclosed "<" is read in linear time
    assert one("<" * 200_000 + "x", "y") is not None


def test_an_arithmetic_image_frames_each_controls_own_result_not_a_longer_number():
    """VER-055: each control's own computed result is framed where it stands as a whole number."""
    plan = {**{k: v for k, v in _EXPERIMENT.items() if k != "pointer"}, "expression_template": "{{ {{expression}} }}",
            "positive": "{{ 1234*5678 }}", "negative": "{{ 1234+5678 }}",
            "expected_values": {"positive": 7006652, "negative": 6912}}
    history = [_accepted(**plan), _sent("/search", q=plan["positive"]), _sent("/search", q=plan["negative"])]
    shown = [(2, _probe_exchange(plan["positive"], 200, "<p>Id 17006652</p> <p>Hello 7006652</p>", "text/html")),
             (3, _probe_exchange(plan["negative"], 200, "<p>Hello 1234+5678</p>", "text/html"))]
    page, _ = poc.exchange_document(_role_ctx("injection"), history, shown, "confirmed", None)
    assert "<mark>7006652</mark>" in page and "1<mark>" not in page
    assert "<b>its computed result in the answer: yes</b>" in page
    assert "<b>its computed result in the answer: no</b>" in page


def test_steps_outside_the_declared_comparison_get_no_role():
    """Nothing is guessed: another resource, an unknown control value or no accepted plan leaves a step unnamed."""
    ctx, history, shown = _injection()
    history[2] = _sent("/search", q="x' OR 3=3--")
    assert 3 not in poc.step_roles(ctx, history, shown)
    assert poc.step_roles(ctx, [{"tool": "plan_test", "args": _EXPERIMENT, "result": {"error": "no"}},
                                *history[1:]], shown) == {}
    page, _ = poc.exchange_document(ctx, [{}, *history[1:]], shown[:2], "inconclusive", None)
    assert "The steps as recorded: step 2; step 3." in page and "class=role" not in page


def test_an_access_image_puts_the_owners_read_above_the_other_accounts():
    ctx = _role_ctx("access-control")
    history = [_accepted(kind="access-control", owner="customer-a", path="/rest/basket/{id}"),
               _sent("/rest/basket", "customer-a", "POST"), _sent("/rest/basket/7", "customer-a"),
               _sent("/rest/basket/7"), _sent("/rest/basket/7", "customer-b"), _sent("/rest/basket/8", "customer-b")]
    shown = [(n, _exchange(h["args"]["path"], '{"id":7,"UserId":1}', h["args"].get("role"), h["args"]["method"]))
             for n, h in enumerate(history[1:], 2)]
    roles = poc.step_roles(ctx, history, shown)
    assert roles == {2: ("normal", "owner creates the record"), 3: ("normal", "owner reads its record"),
                     4: ("control", "without login"), 5: ("attack", "another account reads the owner's record")}
    assert [[n for n, _ in p] for p in poc.panels(shown, roles)] == [[3, 5], [2, 4], [6]]   # nothing left out
    page, _ = poc.exchange_document(ctx, history, [shown[1], shown[3]], "confirmed", None, comparison=shown)
    # The owner's UserId in the other account's answer is framed; the owner's own answer is not.
    assert page.count("<mark>/UserId: 1</mark><span class=note>◀ customer-b gets the same UserId as customer-a"
                      "</span>") == 1
    assert page.index("same UserId") > page.index("<span class=role>another account reads")
    assert poc.difference(ctx, history, shown[3][1], shown[1]) == (
        "Compared with the normal request in step 3: same status 200, the identical answer.")


def test_a_comparison_claims_no_identical_answer_it_did_not_record():
    ctx, history = _role_ctx("access-control"), []
    a, b = _exchange("/x", "same"), _exchange("/x", "same")
    a["response"]["content"]["_truncated"] = True
    assert poc.difference(ctx, history, a, (1, b)).endswith("same status 200, the identical answer as far as recorded.")
    for e in (a, b):
        e["response"]["content"] = {"size": 9, "mimeType": "application/json", "_omitted": "finding body limit"}
    assert poc.difference(ctx, history, a, (1, b)).endswith("the answers are not recorded to compare.")
    a["response"]["content"]["_sha256"] = b["response"]["content"]["_sha256"] = "ab" * 32
    assert poc.difference(ctx, history, a, (1, b)).endswith(
        "the identical answer, compared in code over the whole body, which is not kept.")
    assert poc.difference(ctx, history, _exchange("/x", status=403), (1, b)).startswith(
        "Compared with the normal request in step 1: status 403 instead of 200")


def test_a_change_is_the_attack_and_the_owners_next_read_its_effect():
    ctx = _role_ctx("access-control")
    history = [_accepted(kind="access-control", owner="customer-a", path="/rest/basket/{id}",
                         change={"method": "PUT", "path": "/rest/basket/{id}"}),
               _sent("/rest/basket", "customer-a", "POST"), _sent("/rest/basket/7", "customer-a"),
               _sent("/rest/basket/7", "customer-b", "PUT"), _sent("/rest/basket/7", "customer-a")]
    shown = [(n, _exchange(h["args"]["path"], role=h["args"].get("role"), method=h["args"]["method"]))
             for n, h in enumerate(history[1:], 2)]
    roles = poc.step_roles(ctx, history, shown)
    assert [roles[n][0] for n in (2, 3, 4, 5)] == ["normal", "normal", "attack", "effect"]
    assert [[n for n, _ in p] for p in poc.panels(shown, roles)] == [[3, 4], [3, 5], [2]]


def test_a_request_with_the_payload_is_the_attack_and_one_without_it_the_normal_request():
    ctx = _role_ctx("open-redirect")
    history = [_sent("/go", to="https://vrfaa11bb22.invalid/"), _sent("/go", to="/home")]
    shown = [(1, _exchange("/go")), (2, _exchange("/go"))]
    roles = poc.step_roles(ctx, history, shown)
    assert roles == {1: ("attack", "carries the payload"), 2: ("normal", "without the payload")}
    assert [n for n, _ in poc.by_role(shown, roles)] == [2, 1]


def test_report_excerpts_keep_marks_but_not_the_images_notes():
    assert poc._code_excerpt("a b c", [("why it counts", "b")]) == "a ⟦b⟧ c"
    assert poc._code_excerpt("x\ny\nz\nw", lines=[("new", "y"), ("new", "z")]) == "x\n⟦y\nz⟧\nw"   # no line joined


def test_screenshots_show_local_times_to_the_second(time_zone):
    time_zone("CET-1CEST,M3.5.0,M10.5.0/3")
    assert poc.shown_time("2026-11-08T13:24:45.623716Z") == "2026-11-08 14:24:45 CET"
    assert poc.shown_time("2026-11-08T13:24:45.5+01:00") == "2026-11-08 13:24:45 CET"
    assert poc.shown_time("no time") == "no time"


# ── report and export ────────────────────────────────────────────────────────


def _doc(tmp_path):
    ctx = _ctx(tmp_path, lambda m, u, h, **k: Resp(200, 'bob@shop.test see ```` here'))
    result, _ = _run(ctx, [_get("customer-a"), _get("customer-b"),
                           {"verdict": {"verdict": "confirmed", "rationale": "r", "proof_steps": [1, 2]}}])
    r = {"result_id": "VF-001", "finding_ref": {"id": "T-001", "cwe": "CWE-639", "match_key": "k"},
         "class": "access-control", "verdict": result.verdict, "evidence": result.evidence, "poc": result.poc}
    return {"meta": {"summary": {"total": 1, "confirmed": 1}}, "results": [r]}


def test_report_shows_the_proof_of_concept_as_raw_http_that_target_content_cannot_break(tmp_path):
    md = to_markdown(_doc(tmp_path))
    assert "#### Proof of concept" in md and "evidence/T-001-poc.har" in md
    assert "Authorization: ⟦[identity customer-a]⟧" in md and TA not in md
    assert "identity ▸" not in md                       # the image's labels stay out of the recorded text
    # Request and response in one fence longer than the body's four backticks.
    block = md.split("`````http\n", 1)[1].split("\n`````", 1)[0]
    assert "HTTP/1.1 200 OK" in block and block.index("HTTP/1.1") < block.index("HTTP/1.1 200 OK")
    assert "review before sharing" in md.split("## Summary")[0]
    # The normal request first, then the attack with how its answer compares (VER-035).
    assert (md.index("**Normal request · step 3** (allowed identity)")
            < md.index("**Attack · step 2** (denied identity)"))
    assert ("Compared with the normal request in step 3: same status 200, the identical answer, compared in code "
            "over the whole body." in md)


_NOTES = json.dumps({"data": [{"id": i, "role": "customer", "note": "n" * 40} for i in range(30)]})


@pytest.mark.parametrize("cls, mime, body, marks, shown, hidden", [
    # A page the XSS marker did not reach: the browser decides, its source is noise.
    ("xss", "text/html", "<html><title>Shop</title>" + "x" * 900 + "</html>", [("payload", "m1")],
     "page source omitted", "<title>"),
    # A page that holds the marker keeps the window around it.
    ("xss", "text/html", "<p>" + "a" * 900 + "m1</p>", [("payload", "m1")], "m1", "page source omitted"),
    ("access-control", "text/html", "<html><style>body{margin:0}</style><h1>No Authorization header</h1>"
     + " " * 900 + "</html>", [], "Visible text: No Authorization header", "margin:0"),
    ("access-control", "application/json", _NOTES, [], "/data/0/role", "/note"),
    ("access-control", "application/json", '{"id":50,"description":"m1 marker"}', [("marker", "m1")],
     '{"id":50,"description":"m1 marker"}', "Selected JSON fields"),           # short: whole
])
def test_the_report_shows_the_decisive_part_of_a_long_response(cls, mime, body, marks, shown, hidden):
    """VER-034: each step the verdict rests on with the decisive part of its response."""
    e = poc.entry(poc.capture(Resp(200, body, {"content-type": mime}), method="GET",
                              url="https://shop.example.com/x"))
    ctx = SimpleNamespace(plan=SimpleNamespace(cls=cls), marker=("m1", "m2"))
    text = poc._report_body(ctx, e, body, marks)
    assert shown in text and hidden not in text


def test_a_browser_step_names_the_page_it_opened(tmp_path):
    """The # part of the opened page never reaches the server: the step line names the page, not GET /."""
    raw = poc.capture(Resp(200, "<html></html>", {"content-type": "text/html"}), method="GET",
                      url="https://shop.example.com/")
    step = {"step": 1, "tool": "browser_check", "entries": [poc.entry(raw)]}
    history = [{"tool": "browser_check", "args": {"path": "/#/search?q=<img>"}, "result": {"executed": True}}]
    line = poc._line(step, history)
    assert line.startswith("browser_check GET /#/search?q=<img> as anonymous → 200") and "marker executed" in line


def test_step_lines_with_markup_stay_inside_a_fence(tmp_path):
    doc = _doc(tmp_path)
    doc["results"][0]["poc"]["steps"][0]["line"] = "browser_check GET https://shop.example.com/?q=<img src=x>"
    md = to_markdown(doc)
    fence = md.split("```text\n", 1)[1].split("\n```", 1)[0]
    assert "<img src=x>" in fence and md.count("<img src=x>") == 1


def test_export_never_points_at_recorded_responses(tmp_path):
    ann = build_annotations(_doc(tmp_path), verification_report="v.yaml")["annotations"][0]
    assert ann["evidence_ref"] == "evidence/T-001-exchanges.json"


def test_a_report_with_a_proof_of_concept_is_schema_valid(tmp_path):
    from pathlib import Path

    import yaml
    from jsonschema.validators import validator_for

    from appsec_verifier.verify import default_registry, run_verification

    plan = FindingPlan(id="T-001", cwe="CWE-639", severity="High", title="IDOR", match_key="k|CWE-639",
                       instance="k:1", status="dynamic", cls="access-control", reason="p")
    doc = run_verification(assessment_path=Path("a.yaml"), scope=SCOPE, scope_path=Path("s.yaml"), plans=[plan],
                           limits=Limits(), identities=[], registry=default_registry(), verifier_version="test",
                           target_base=SCOPE["base_url"], authorization={"confirmed": True, "mode": "ci-flag"})
    sample = _doc(tmp_path)["results"][0]
    doc["results"][0].update(verdict="confirmed", evidence=sample["evidence"], poc=sample["poc"])
    schema = yaml.safe_load((Path(__file__).resolve().parent.parent / "schemas" /
                             "verification.schema.yaml").read_text())
    assert not sorted(e.message for e in validator_for(schema)(schema).iter_errors(doc))


def test_final_screenshot_deadline_keeps_verdict_and_har(tmp_path, monkeypatch):
    import time

    ctx = _ctx(tmp_path, lambda *a, **kw: Resp(302, "", {"location": "https://vrfaa11bb22.invalid/"}),
               cls="open-redirect", browser=RenderBrowser())
    ctx.budget = RunBudget(Limits(max_duration_s=1))
    completed = []

    def stuck(*args, **kwargs):
        time.sleep(3)
        completed.append(True)
        return []

    monkeypatch.setattr(poc, "IMAGE_ALLOWANCE_S", 0.2)      # past the time limit, still bounded (VER-035)
    monkeypatch.setattr(poc, "_exchange_screenshot", stuck)
    result, _ = _run(ctx, [_get(None, "/go"),
                          {"verdict": {"verdict": "confirmed", "rationale": "redirected", "proof_steps": [1]}}])
    assert result.verdict == "confirmed" and result.limits_hit == "time"
    assert not completed and result.poc and result.poc["steps"]
    assert any(e["kind"] == "har" for e in result.evidence)
    assert any("screenshots may be missing" in note for note in result.observations)
    _, har = _har(tmp_path)
    assert len(har["log"]["entries"]) == 1


def test_expired_run_only_saves_existing_exchanges(tmp_path):
    ctx = _ctx(tmp_path, lambda *a, **kw: Resp(), browser=RenderBrowser())
    ticks = [0.0]
    ctx.budget = RunBudget(Limits(max_duration_s=1), clock=lambda: ticks[0])

    class Planner:
        def next_step(self, context, history):
            if not history:
                return _get("customer-a")
            ticks[0] = 2.0
            return {"verdict": {"verdict": "inconclusive", "rationale": "finished"}}

    result = AgentProbe("access-control", Planner).run(ctx)
    assert result.limits_hit == "time" and result.verdict == "inconclusive"
    assert result.poc and len(result.poc["steps"]) == 1
    assert not ctx.browser.calls and not ctx.browser.exchanges
    _, har = _har(tmp_path)
    assert len(har["log"]["entries"]) == 1


def test_interrupted_har_write_does_not_replace_previous_evidence(tmp_path, monkeypatch):
    from appsec_verifier.limits import LimitExceeded

    ctx = _ctx(tmp_path, lambda *a, **kw: Resp())
    ctx.evidence_dir.mkdir()
    path = ctx.evidence_dir / "T-001-poc.har"
    path.write_text("previous complete record")

    def interrupted(*args, **kwargs):
        raise LimitExceeded("time", "interrupted")

    monkeypatch.setattr(poc.os, "replace", interrupted)
    with pytest.raises(LimitExceeded):
        poc._write_har(ctx, [])
    assert path.read_text() == "previous complete record"
    assert list(ctx.evidence_dir.iterdir()) == [path]


def test_compact_images_keep_late_markers_and_escape_untrusted_text():
    marker = 'verifier-late-marker'
    text = 'x' * 5000 + marker + '<script>alert(1)</script>'
    excerpt = poc._image_excerpt(text, [('marker', marker)])
    assert marker in excerpt and len(excerpt) < 800 and '[…]' in excerpt
    rendered, count = poc._marked(excerpt, [('marker', marker)])
    assert count == 1 and '<script>' not in rendered and '&lt;script&gt;' in rendered


def test_compact_error_response_omits_css_and_preserves_original_record():
    e = poc.entry(_raw(status=401, response_headers=[('Content-Type', 'text/html')],
                       content=b'<style>body{height:99999px}</style><h1>Unauthorized</h1><script>evil()</script>'))
    before = copy.deepcopy(e)
    ctx = SimpleNamespace(plan=SimpleNamespace(cls='access-control'))
    text = poc._image_response(ctx, e, [], [])
    assert '401' in text and 'Unauthorized' in text
    assert 'height:99999px' not in text and 'evil()' not in text
    assert e == before


def test_report_excerpts_are_marked_and_a_confirmed_result_shows_its_http_images(tmp_path):
    browser = RenderBrowser()
    ctx = _ctx(tmp_path, lambda *a, **kw: Resp(), browser=browser)
    result, _ = _run(ctx, [_get("customer-a"), _get("customer-b"),
                          {"verdict": {"verdict": "confirmed", "rationale": "cross-account read",
                                       "proof_steps": [1, 2], "highlight": ["bob@shop.test"]}}])
    from dataclasses import asdict

    from appsec_verifier.verify.report import _poc_markdown

    text = "\n".join(_poc_markdown(asdict(result)))
    assert "⟦[identity customer-a]⟧" in text
    assert "⟦bob@shop.test⟧" in text
    assert "```http" in text
    assert "![Application screenshot" not in text  # API-only: no manufactured UI
    image = next(e["path"] for e in result.evidence if e["path"].endswith("-exchange-1.png"))
    assert text.index(f"![Evidence image {image}]({image})") < text.index("```http")   # VER-035: before the excerpts
    har = json.loads((tmp_path / result.poc["file"]).read_text())
    assert "⟦" not in json.dumps(har)
    assert "bob@shop.test" in result.poc["shown"][0]["response"]


# ── why a result has its verdict, and the table of an experiment (VER-034, VER-035) ──────────


def test_every_proof_form_says_why_it_is_a_proof_and_every_weakness_has_a_name():
    import yaml

    from appsec_verifier.verify.probes import BECAUSE, PROOF_FORMS, PROOF_RULES, WEAKNESS_NAMES

    assert PROOF_RULES.keys() == PROOF_FORMS.keys() == BECAUSE.keys()
    assert all(rule.endswith(".") for rule in PROOF_RULES.values())
    assert not any(text.endswith(".") or text[:1].isupper() for text in BECAUSE.values())  # the end of a sentence
    listed = yaml.safe_load((pathlib.Path(__file__).parents[1] / "data" / "verifiable-cwes.yaml").read_text())
    assert {entry["cwe"] for entry in listed["verifiable_cwes"]} <= WEAKNESS_NAMES.keys()


def test_a_confirmed_result_says_why_in_its_image_and_report_and_another_verdict_does_not(tmp_path):
    from appsec_verifier.verify.report import to_markdown

    host = "vrfaa11bb22.invalid"
    steps = [_get(None, "/go", to=f"https://{host}/")]
    result, shot = _shot(tmp_path / "a", "open-redirect",
                         lambda m, u, h, **k: Resp(302, "", {"location": f"https://{host}/"}),
                         [*steps, {"verdict": {"verdict": "confirmed", "rationale": "r", "proof_steps": [1]}}])
    why = result.poc["why"]
    lead = "Insecure direct object reference, because the target redirected to a host the request chose."
    assert why["lead"] == lead                                            # the fixture's CWE-639, its class's proof
    assert [c["name"] for c in why["checks"]] == ["Why this proves it"]   # one step: its image says the rest
    assert "a host name the Verifier generated for this finding" in why["checks"][0]["text"]
    assert why["closing"] == poc.CHECKED_IN_CODE
    page = shot["html"]
    assert f"<span class='verdict confirmed'>verified</span>{html.escape(lead)}</div>" in page
    assert "<div class=why><p><b>Why this proves it</b> The Location of the redirect" in page
    assert html.escape(poc.CHECKED_IN_CODE) in page and "What the steps showed" not in page
    text = to_markdown({"meta": {}, "results": [{
        "result_id": "VF-1", "finding_ref": {"id": "T-1", "title": "Redirect"}, "class": "open-redirect",
        "verdict": "confirmed", "confidence": "high", "proof": result.proof, "poc": result.poc}]})
    assert f"**What the test showed:** {lead}" in text
    assert "- ✓ **Why this proves it:** The Location of the redirect is a host name" in text
    assert poc.CHECKED_IN_CODE in text
    # Not confirmed: nothing claims a proof; the image says so and what the steps showed.
    result, shot = _shot(tmp_path / "b", "open-redirect", lambda m, u, h, **k: Resp(200, "ok"),
                         [*steps, {"verdict": {"verdict": "confirmed", "rationale": "r", "proof_steps": [1]}}])
    assert result.verdict != "confirmed" and "why" not in result.poc
    assert "Insecure direct object reference not confirmed. " in shot["html"]
    assert "<b>What the steps showed</b>" in shot["html"] and "Why this proves it" not in shot["html"]


def test_an_injection_image_shows_the_pair_its_proof_compares_and_names_every_step():
    """VER-035: the sentence names the weakness, the input and because what; the image shows the true and the false
    condition side by side, and the reason lists every step with what it showed."""
    ctx, history, shown = _conditions(_split)
    result = SimpleNamespace(verdict="confirmed", proof={"checked": True, "form": "predicate"})
    why = poc.why_summary(ctx, history, shown, result)
    assert why["lead"] == ("SQL injection through q, because a condition added to q changes what the database query "
                           "returns.")
    assert [c["name"] for c in why["checks"]] == ["Why this proves it", "All steps"]
    assert "A slower answer alone never counts" in why["checks"][0]["text"]
    assert why["checks"][1]["text"] == ("baseline input, step 2: 1 entry; true condition, steps 3, 5: 3 entries; "
                                        "false condition, steps 4, 6: 0 entries. The Verifier generated the values "
                                        "at random.")
    roles = poc.step_roles(ctx, history, shown)
    first = poc.panels(shown, roles, opposite=poc.opposites(history))[0]
    page, _ = poc.exchange_document(ctx, history, first, "confirmed", None, comparison=shown, why=why)
    assert page.count("<section class=attack>") == 2 and "<div class=pair>" in page and "<table" not in page
    assert "Also part of the proof, not shown here: steps 2, 5, 6 (in the report and the HAR file)." in page
    assert "<b>All steps</b> baseline input, step 2: 1 entry;" in page
    # Without a confirmation the checked proof is not claimed.
    assert poc.why_summary(ctx, history, shown, SimpleNamespace(verdict="inconclusive", proof={})) is None


def test_a_not_confirmed_image_names_the_reason_the_report_gives():
    ctx = _role_ctx("injection")
    result = SimpleNamespace(limits_hit="attempts", rationale="r", observations=[], proof={})
    assert poc.verdict_sentence(ctx, "inconclusive", result) == (
        "SQL injection not confirmed. Limit reached: the test agent's steps for this finding; raise them with "
        "--max-attempts.")
    assert poc.verdict_sentence(ctx, "not-reproducible") == (
        "SQL injection not confirmed. Not reproduced in these attempts, which does not prove absence.")
    assert poc.verdict_sentence(ctx, "confirmed") == "SQL injection. The proof check accepted it."  # no reason kept


def test_a_json_answer_is_shortened_around_the_observed_field_and_frames_only_that():
    """VER-035: the observed top-level field in full, a list one entry per line, every other value cut short and
    escaped later; a deeper pointer or no object falls back to the value view."""
    body = json.dumps({"status": "success", "meta": {"page": 1}, "note": "n" * 80,
                       "data": [{"_id": "a1", "message": "<i>hi</i>", "likes": 3}, {"_id": "b2", "message": "x"}]})
    e = _exchange("/search", body)
    text, needles = poc._json_excerpt(e, "/data", json.loads(body)["data"], [])
    assert text == ('{\n "status": "success",\n "meta": {…},\n "note": "' + "n" * 47 + '…",\n "data": [\n'
                    '  {"_id": "a1", "message": "<i>hi</i>", …},\n  {"_id": "b2", "message": "x"}\n ]\n}')
    assert needles == [("2 entries instead of 0", '"data": [\n  {"_id": "a1", "message": "<i>hi</i>", …},\n'
                                                  '  {"_id": "b2", "message": "x"}\n ]')]
    assert poc._json_excerpt(e, "/data", json.loads(body)["data"], json.loads(body)["data"])[1] == []   # alike
    assert poc._json_excerpt(e, "/data/0/_id", "a1") is None and poc._json_excerpt(_exchange("/s", "[1]"), "/0", 1) \
        is None
    page, _ = poc._marked(text, needles)
    assert "<i>" not in page and "&lt;i&gt;hi&lt;/i&gt;" in page


def test_a_framed_block_starts_its_own_line_and_the_report_keeps_the_text():
    text = '{\n "items": [\n  1\n ]\n}'
    page, marked = poc._marked(text, [("framed", '"items": [\n  1\n ]')])
    assert marked == 1 and '{<span class=nl>\n </span><span class="hit block">' in page     # no blank line above it
    assert poc._code_excerpt(text, [("framed", '"items": [\n  1\n ]')]) == '{\n ⟦"items": [\n  1\n ]⟧\n}'


def test_short_numeric_session_cookie_is_private_in_both_directions():
    raw = _raw(headers=[("Cookie", "sessionid=0123456789; theme=dark")],
               response_headers=[("Set-Cookie", "sessionid=7654321; HttpOnly")])
    rendered = json.dumps(poc.entry(raw))
    assert "0123456789" not in rendered and "7654321" not in rendered
    assert rendered.count("sessionid=[session cookie]") == 2 and "theme=dark" in rendered
