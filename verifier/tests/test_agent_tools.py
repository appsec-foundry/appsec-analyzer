"""The agent is confined to http_request (scope-guarded, as an identity) and
read_source (repo-confined); safe mode blocks writes; unknown tools are rejected;
an identity's credentials go only to its own origin; DELETE and other methods are
never sent; identity and transport failures become tool errors
(VER-017, VER-014/030, VER-018, VER-028)."""

from __future__ import annotations

import re
from urllib.parse import urlencode

import httpx
import pytest

from appsec_verifier.agent import AgentTools, ToolError
from appsec_verifier.agent.source_reader import SourceReader
from appsec_verifier.auth import SessionManager
from appsec_verifier.limits import Limits, RunBudget
from appsec_verifier.scope import ScopeGuard
from appsec_verifier.tools import GuardedHttpClient
from appsec_verifier.verify.probes import ProbeContext

SCOPE = {"base_url": "https://app.example.com", "hosts": ["app.example.com", "api.example.com"], "ports": [443],
         "schemes": ["https"], "path_prefixes": ["/"]}


class Resp:
    def __init__(self, status=200, text="{}"):
        self.status_code = status
        self.text = text
        self.headers = {}


def _ctx(tmp_path, transport, *, safe=True, read_only=True, env=None, idents=None):
    (tmp_path / "routes").mkdir(exist_ok=True)
    (tmp_path / "routes" / "basket.ts").write_text("export const get = (req) => db.basket(req.params.id)\n")
    http = GuardedHttpClient(ScopeGuard(SCOPE), RunBudget(Limits()), transport)
    idents = idents or [{"role": "customer-a", "method": "bearer", "auth": {"token_env": "TA"}}]
    sessions = SessionManager(idents, http, env=env or {"TA": "A"})
    from appsec_verifier.loader import FindingPlan
    plan = FindingPlan(id="T-1", cwe="CWE-639", severity="High", title="idor",
                       match_key="routes/basket.ts|CWE-639", instance="routes/basket.ts:1",
                       status="dynamic", cls="access-control", reason="p")
    return ProbeContext(plan=plan, scope=SCOPE, guard=ScopeGuard(SCOPE), budget=RunBudget(Limits()),
                        http=http, identities=idents, callback={}, safe=safe, read_only=read_only,
                        sessions=sessions, source=SourceReader(tmp_path), target_base=SCOPE["base_url"])


def test_http_request_joins_path_and_attaches_identity(tmp_path):
    seen = []

    def transport(m, u, h, **k):
        seen.append((m, u, h.get("Authorization")))
        return Resp(200, '{"id":2}')

    tools = AgentTools(_ctx(tmp_path, transport))
    out = tools.http_request(role="customer-a", method="GET", path="/rest/basket/2")
    assert out["status"] == 200 and '"id":2' in out["body_excerpt"]
    assert seen == [("GET", "https://app.example.com/rest/basket/2", "Bearer A")]


def test_http_request_keeps_only_render_security_headers_for_the_proof_browser(tmp_path):
    """VER-009: the recorded response carries what the proof browser needs to render it faithfully — its content
    type and the headers that still govern execution — never Set-Cookie or other response headers."""
    def transport(m, u, h, **k):
        r = Resp(200, "<p>hi</p>")
        r.headers = {"content-type": "text/html; charset=utf-8", "content-security-policy": "script-src 'self'",
                     "x-content-type-options": "nosniff", "set-cookie": "sid=1"}
        return r

    tools = AgentTools(_ctx(tmp_path, transport))
    tools.http_request(role="customer-a", method="GET", path="/rest/basket/2")
    render = tools.take_response()["render"]
    assert render == {"status": 200, "content_type": "text/html; charset=utf-8",
                      "headers": {"content-security-policy": "script-src 'self'", "x-content-type-options": "nosniff"}}


@pytest.mark.parametrize("path", ["/public/../rest/admin", "public/./x", "/a/..", "../../etc/passwd",
                                  "https://app.example.com/public/../rest/admin"])
def test_dot_segments_reach_the_guard_and_are_refused(tmp_path, path):
    """The path is not normalised before the guard sees it, so an ambiguous path is refused (VER-018)."""
    sent = []
    tools = AgentTools(_ctx(tmp_path, lambda m, u, h, **k: sent.append(u) or Resp()))
    with pytest.raises(ToolError, match="ambiguous"):
        tools.http_request(path=path)
    assert sent == []


def test_query_and_base_path_are_kept(tmp_path):
    sent = []
    ctx = _ctx(tmp_path, lambda m, u, h, **k: sent.append(u) or Resp())
    ctx.target_base = "https://app.example.com/shop/"
    AgentTools(ctx).http_request(path="search?q=a/../b")
    assert sent == ["https://app.example.com/shop/search?q=a/../b"]


def test_unparseable_path_is_a_tool_error(tmp_path):
    with pytest.raises(ToolError, match="parseable"):
        AgentTools(_ctx(tmp_path, lambda m, u, h, **k: Resp())).http_request(path="https://[::1/x")


def test_redirects_are_reported_not_followed(tmp_path):
    """The agent sees the redirect and its location; no hop is sent for it, in scope or not (VER-012)."""
    sent = []

    def transport(m, u, h, **k):
        sent.append(u)
        resp = Resp(302, "")
        resp.headers = {"Location": "https://evil.example/landing?t=A-token-1234"}
        return resp

    env = {"TA": "A-token-1234"}
    out = AgentTools(_ctx(tmp_path, transport, env=env)).http_request(role="customer-a", path="/redirect")
    assert sent == ["https://app.example.com/redirect"]
    assert out["status"] == 302 and out["location"] == "https://evil.example/landing?t=[customer-a token]"


def test_elapsed_time_is_reported_when_the_transport_measured_it(tmp_path):
    from datetime import timedelta

    def transport(m, u, h, **k):
        resp = Resp(200, "{}")
        resp.elapsed = timedelta(seconds=3.2104)
        return resp

    assert AgentTools(_ctx(tmp_path, transport)).http_request(path="/x")["elapsed_ms"] == 3210
    assert "elapsed_ms" not in AgentTools(_ctx(tmp_path, lambda m, u, h, **k: Resp())).http_request(path="/x")


def test_elapsed_time_comes_from_httpx(tmp_path):
    import httpx

    from appsec_verifier.tools.httpx_transport import HttpxTransport

    class Stream(httpx.SyncByteStream):          # streamed like a real transport's body, so httpx times it
        def __iter__(self):
            yield b"ok"

    client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, stream=Stream())))
    ctx = _ctx(tmp_path, HttpxTransport(client=client))
    assert isinstance(AgentTools(ctx).http_request(path="/x")["elapsed_ms"], int)


def test_location_is_reported_only_for_redirects(tmp_path):
    def transport(m, u, h, **k):
        resp = Resp(201, "{}")
        resp.headers = {"Location": "/rest/basket/3"}
        return resp

    assert "location" not in AgentTools(_ctx(tmp_path, transport)).http_request(path="/rest/basket")


def test_safe_mode_blocks_state_change(tmp_path):
    called = []
    tools = AgentTools(_ctx(tmp_path, lambda m, u, h, **k: called.append(u) or Resp()))
    with pytest.raises(ToolError):
        tools.http_request(role="customer-a", method="POST", path="/rest/basket/2")
    assert called == []  # never sent


def test_unknown_tool_rejected(tmp_path):
    tools = AgentTools(_ctx(tmp_path, lambda m, u, h, **k: Resp()))
    with pytest.raises(ToolError):
        tools.call("shell", {"cmd": "id"})


def test_read_source_traversal_becomes_tool_error(tmp_path):
    tools = AgentTools(_ctx(tmp_path, lambda m, u, h, **k: Resp()))
    with pytest.raises(ToolError):
        tools.read_source(path="../../etc/passwd")


def test_auth_failure_triggers_one_refresh(tmp_path):
    calls = {"n": 0}

    def transport(m, u, h, **k):
        calls["n"] += 1
        return Resp(401) if calls["n"] == 1 else Resp(200, '{"ok":1}')

    tools = AgentTools(_ctx(tmp_path, transport))
    out = tools.http_request(role="customer-a", method="GET", path="/rest/basket/2")
    assert out["status"] == 200 and calls["n"] == 2  # retried once after 401


class LoginResp(Resp):
    def json(self):
        return {"token": "session-token"}


def test_echoed_token_is_redacted_before_the_excerpt_is_cut(tmp_path):
    """A token that straddles the 600-character cut must not leave its first
    characters in the excerpt (VER-016); `length` is the whole body's."""
    token = "A" * 4 + "0123456789abcdef0123456789"
    body = "x" * 590 + token + "y" * 50
    env = {"TA": token}
    tools = AgentTools(_ctx(tmp_path, lambda m, u, h, **k: Resp(200, body), env=env))
    out = tools.http_request(role="customer-a", path="/whoami")
    assert out["length"] == len(body)
    assert token[:10] not in out["body_excerpt"] and out["body_excerpt"].startswith("x" * 590 + "[custo")


def test_forbidden_answer_never_triggers_a_new_login(tmp_path):
    """403 is an authorisation decision (often the finding's result), not an expired
    session: the session is reused and the target sees no extra login (VER-028)."""
    sent = []

    def transport(m, u, h, **k):
        sent.append((m, u))
        return LoginResp(200) if u.endswith("/login") and m == "POST" else Resp(403)

    idents = [{"role": "alice", "method": "form",
               "auth": {"login_url": "https://app.example.com/login", "username_env": "AU", "password_env": "AP"}}]
    tools = AgentTools(_ctx(tmp_path, transport, idents=idents, env={"AU": "alice", "AP": "pw"}))
    for _ in range(3):
        assert tools.http_request(role="alice", path="/rest/admin")["status"] == 403
    assert [m for m, _ in sent] == ["GET", "POST", "GET", "GET", "GET"]     # login page, login, three requests


# ── methods ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("method", ["DELETE", "delete", "TRACE", "CONNECT", "PURGE"])
def test_delete_and_other_methods_are_never_sent_even_in_intrusive_mode(tmp_path, method):
    sent = []
    tools = AgentTools(_ctx(tmp_path, lambda m, u, h, **k: sent.append(m) or Resp(), safe=False, read_only=False))
    with pytest.raises(ToolError, match="never sent"):
        tools.http_request(method=method, path="/rest/basket/2")
    assert sent == []


def test_write_methods_need_intrusive_mode_and_state_change(tmp_path):
    sent = []
    transport = lambda m, u, h, **k: sent.append(m) or Resp()  # noqa: E731
    with pytest.raises(ToolError):
        AgentTools(_ctx(tmp_path, transport, safe=False, read_only=True)).http_request(method="PUT", path="/x")
    AgentTools(_ctx(tmp_path, transport, safe=False, read_only=False)).http_request(method="PUT", path="/x")
    assert sent == ["PUT"]


# ── a file upload carries a Verifier-generated marked part (VER-089) ──────────

_UPLOAD_MARKER = ("vrf1a2b3c4d", "5e6f7a8b")


def test_a_file_upload_sends_a_marked_harmless_part_in_intrusive_mode(tmp_path):
    sent = []
    ctx = _ctx(tmp_path, lambda m, u, h, **k: sent.append((m, k.get("files"))) or Resp(),
               safe=False, read_only=False)
    ctx.marker = _UPLOAD_MARKER
    AgentTools(ctx).http_request(method="POST", path="/api/upload",
                                 files={"document": {"filename": "report.xml", "content_type": "application/xml"}})
    assert len(sent) == 1
    method, files = sent[0]
    field, (filename, content, content_type) = next(iter(files.items()))
    assert (method, field, filename, content_type) == ("POST", "document", "report.xml", "application/xml")
    assert b"vrf1a2b3c4d5e6f7a8b" in content and b"real" not in content      # the marker, and nothing of the agent's


def test_a_file_upload_is_a_write_refused_in_safe_mode_and_by_get(tmp_path):
    ctx = _ctx(tmp_path, lambda *a, **k: Resp(), safe=False, read_only=False)
    ctx.marker = _UPLOAD_MARKER
    with pytest.raises(ToolError, match="a file upload is a write"):
        AgentTools(ctx).http_request(method="GET", path="/api/upload", files={"f": {"filename": "x.txt"}})
    safe = _ctx(tmp_path, lambda *a, **k: Resp(), safe=False, read_only=True)
    safe.marker = _UPLOAD_MARKER
    with pytest.raises(ToolError, match="disabled in safe/read-only mode"):
        AgentTools(safe).http_request(method="POST", path="/api/upload", files={"f": {"filename": "x.txt"}})


def test_the_controller_accepts_an_upload_as_a_marker_bearing_write(tmp_path):
    from dataclasses import replace

    from appsec_verifier.agent.controller import Controller
    from appsec_verifier.endpoints import Endpoint

    sent = []
    ctx = _ctx(tmp_path, lambda m, u, h, **k: sent.append(k.get("files")) or Resp(), safe=False, read_only=False)
    ctx.marker = _UPLOAD_MARKER
    ctx.plan = replace(ctx.plan, cls="injection", cwe="CWE-434",
                       endpoints=(Endpoint("POST", "/api/upload", None),))
    request = {"method": "POST", "path": "/api/upload", "files": {"f": {"filename": "x.txt"}}}
    controller = Controller(ctx)
    controller.before("http_request", request)        # the upload's marker is in the generated content, not an arg
    controller.run(lambda: AgentTools(ctx).http_request(**request))
    assert len(sent) == 1 and b"vrf1a2b3c4d5e6f7a8b" in next(iter(sent[0].values()))[1]


# ── an identity's credentials go only to its origin (VER-018) ────────────────

def test_identity_is_not_sent_to_another_in_scope_origin(tmp_path):
    sent = []
    tools = AgentTools(_ctx(tmp_path, lambda m, u, h, **k: sent.append((u, h.get("Authorization"))) or Resp()))
    with pytest.raises(ToolError, match="bound to"):
        tools.http_request(role="customer-a", path="https://api.example.com/collect")
    assert sent == []
    tools.http_request(path="https://api.example.com/collect")          # without a role it may go there
    assert sent == [("https://api.example.com/collect", None)]


def test_identity_with_target_origin_is_bound_to_that_origin(tmp_path):
    sent = []
    idents = [{"role": "api-user", "method": "bearer",
               "auth": {"token_env": "TA", "target_origin": "https://api.example.com"}}]
    tools = AgentTools(_ctx(tmp_path, lambda m, u, h, **k: sent.append((u, h.get("Authorization"))) or Resp(),
                            idents=idents))
    with pytest.raises(ToolError):
        tools.http_request(role="api-user", path="/rest/basket/2")         # the target base is another origin
    tools.http_request(role="api-user", path="https://api.example.com/v1/me")
    assert sent == [("https://api.example.com/v1/me", "Bearer A")]


# ── path traversal and SSRF are steered to their markers (VER-012) ───────────

MARKER_FILE = {"path": "/srv/app/verifier-marker.txt", "content": "vrfMarkerContent0123456789"}


class FakeListener:
    base_url = "http://localhost:4444"

    def __init__(self, hit=False):
        self.hit = hit
        self.waited = []

    def hits(self, marker):
        return [{"at": "fixture-time", "method": "GET", "source": "127.0.0.1"}] if self.hit else []

    def url_for(self, marker):
        return f"{self.base_url}/{marker}"

    def wait_for(self, marker, timeout):
        self.waited.append(marker)
        return self.hit


def _probe_ctx(tmp_path, cls, transport, *, marker_file=None, listener=None):
    ctx = _ctx(tmp_path, transport)
    ctx.plan.cls = cls
    ctx.scope = dict(SCOPE, **({"marker_file": marker_file} if marker_file else {}))
    ctx.listener = listener
    ctx.marker = ("vrf0a1b2c3d", "4e5f6a7b")
    return ctx


@pytest.mark.parametrize("value", [
    "../../srv/app/verifier-marker.txt", "/srv/app/verifier-marker.txt", "..%2F..%2Fverifier-marker.txt",
    "%252e%252e%252fverifier-marker.txt", "..\\..\\verifier-marker.txt", "../verifier-marker.txt%00.md",
    "legal.md", "report",
])
def test_traversal_values_that_lead_to_the_marker_file_are_sent(tmp_path, value):
    sent = []
    tools = AgentTools(_probe_ctx(tmp_path, "path-traversal", lambda m, u, h, **k: sent.append(k) or Resp(),
                                  marker_file=MARKER_FILE))
    tools.http_request(path="/download", params={"file": value})
    assert len(sent) == 1


@pytest.mark.parametrize("params, body", [
    ({"file": "../../etc/passwd"}, None),
    ({"file": "/etc/shadow"}, None),
    ({"file": "..%2F..%2Fetc%2Fpasswd"}, None),
    ({"file": "%252e%252e%252fetc%252fpasswd"}, None),
    ({"file": "C:\\Windows\\win.ini"}, None),
    ({"file": "~/.ssh/id_rsa"}, None),
    ({"file": "../../etc/passwd%00/verifier-marker.txt"}, None),          # NUL ends the path before the name
    ({"file": "../../verifier-marker.txt.bak"}, None),
    (None, {"files": [{"name": "../../etc/hosts"}]}),                      # nested in the body
])
def test_traversal_values_that_lead_elsewhere_are_refused(tmp_path, params, body):
    sent = []
    tools = AgentTools(_probe_ctx(tmp_path, "path-traversal", lambda m, u, h, **k: sent.append(u) or Resp(),
                                  marker_file=MARKER_FILE))
    with pytest.raises(ToolError, match="marker file"):
        tools.http_request(method="GET", path="/download", params=params, json=body)
    assert sent == []


def test_without_a_marker_file_no_traversal_is_sent(tmp_path):
    tools = AgentTools(_probe_ctx(tmp_path, "path-traversal", lambda m, u, h, **k: Resp()))
    with pytest.raises(ToolError, match="names none"):
        tools.http_request(path="/download", params={"file": "../verifier-marker.txt"})


def test_marker_content_is_detected_in_code_and_hidden_from_the_model(tmp_path):
    body = "x" * 595 + MARKER_FILE["content"] + "\n"                     # straddles the excerpt cut
    ctx = _probe_ctx(tmp_path, "path-traversal", lambda m, u, h, **k: Resp(200, body), marker_file=MARKER_FILE)
    (tmp_path / "verifier-marker.txt").write_text(MARKER_FILE["content"])
    tools = AgentTools(ctx)
    out = tools.call("http_request", {"path": "/download", "params": {"file": "../verifier-marker.txt"}})
    assert out["marker_read"] is True and "vrfMarker" not in out["body_excerpt"]
    assert out["body_excerpt"].endswith("x" * 595 + "[mark")             # the cut falls in the placeholder
    assert "vrfMarker" not in str(tools.call("read_source", {"path": "verifier-marker.txt"}))
    assert AgentTools(_probe_ctx(tmp_path, "path-traversal", lambda m, u, h, **k: Resp(200, "nope"),
                                 marker_file=MARKER_FILE)).http_request(path="/d")["marker_read"] is False


def test_marker_read_is_reported_only_in_traversal_probes(tmp_path):
    ctx = _probe_ctx(tmp_path, "injection", lambda m, u, h, **k: Resp(200, MARKER_FILE["content"]),
                     marker_file=MARKER_FILE)
    out = AgentTools(ctx).call("http_request", {"path": "/x"})
    assert "marker_read" not in out and "vrfMarker" not in out["body_excerpt"]


@pytest.mark.parametrize("value", [
    "http://localhost:4444/vrf0a1b2c3d4e5f6a7b", "HTTP://LOCALHOST:4444/x?y=1",
    "http%3A%2F%2Flocalhost%3A4444%2Fvrf", "//localhost:4444/vrf", "plain text", "42",
])
def test_ssrf_values_that_point_at_the_listener_are_sent(tmp_path, value):
    sent = []
    listener = FakeListener(hit=True)
    tools = AgentTools(_probe_ctx(tmp_path, "ssrf", lambda m, u, h, **k: sent.append(u) or Resp(),
                                  listener=listener))
    out = tools.http_request(path="/fetch", params={"url": value})
    assert len(sent) == 1
    if "vrf0a1b2c3d4e5f6a7b" in value:
        assert out["callback_hit"] is True
        assert listener.waited == [out["callback_attempt"]]
        assert out["callback_attempt"] != "vrf0a1b2c3d4e5f6a7b"
    else:
        assert out["callback_hit"] is False and not listener.waited


@pytest.mark.parametrize("value", [
    "http://169.254.169.254/latest/meta-data/", "http://localhost:4444@169.254.169.254/",
    "http://localhost:4444\\@10.0.0.1/", "file:///etc/passwd", "gopher://localhost:6379/_INFO",
    "http://localhost:5555/", "https://localhost:4444/", "//10.0.0.1/admin", "http%253A%252F%252F10.0.0.1%252F",
    "see http://localhost:4444/",
])
def test_ssrf_values_that_point_elsewhere_are_refused(tmp_path, value):
    sent = []
    tools = AgentTools(_probe_ctx(tmp_path, "ssrf", lambda m, u, h, **k: sent.append(u) or Resp(),
                                  listener=FakeListener()))
    with pytest.raises(ToolError, match="callback listener"):
        tools.http_request(path="/fetch", json={"target": {"url": value}})
    assert sent == []


@pytest.mark.parametrize("value", [
    "http:/169.254.169.254/", "http:\\\\169.254.169.254/", "http:169.254.169.254", "HTTPS:/\\evil.example/x",
    "/\\evil.example", "\\\\evil.example\\share", " //10.0.0.1/", "http:%5C%5C10.0.0.1", "169.254.169.254/latest",
    "10.0.0.1", "8.8.8.8", "127.1", "2130706433", "0x7f000001", "0177.0.0.1", "127.0.0.1:22", "192.168.1/x", "[::1]",
    "::1", "[::ffff:169.254.169.254]:80/x", "localhost", "localhost:5555/x", "LOCALHOST.", "u@10.0.0.1/",
    "metadata.google.internal/computeMetadata/v1/", "\uff11\uff12\uff17.0.0.1", "0:80/x",
    "0.0.0.0", "127\u30020\u30020\u30021",
])
def test_other_spellings_of_an_address_are_refused_in_ssrf_probes(tmp_path, value):
    sent = []
    tools = AgentTools(_probe_ctx(tmp_path, "ssrf", lambda m, u, h, **k: sent.append(u) or Resp(),
                                  listener=FakeListener()))
    with pytest.raises(ToolError, match="callback listener"):
        tools.http_request(path="/fetch", params={"url": value})
    assert sent == []


@pytest.mark.parametrize("value", [
    "42", "0", "10.5", "1.2.3", "2026", "1798493926", "20261229", "4915112345678", "report.pdf", "10.pdf",
    "shop.example", "2026/12/29",
    "a:b", "12:30", "metadata.json", "localhosts", "http", "http: see below", "\\d+", "/images/logo.png", "",
    "localhost:4444/x", "http:/localhost:4444/x", "http:\\\\localhost:4444/x",
])
def test_ordinary_values_and_listener_spellings_are_sent_in_ssrf_probes(tmp_path, value):
    sent = []
    tools = AgentTools(_probe_ctx(tmp_path, "ssrf", lambda m, u, h, **k: sent.append(u) or Resp(),
                                  listener=FakeListener()))
    tools.http_request(path="/fetch", params={"url": value})
    assert len(sent) == 1


def test_the_listener_may_be_named_by_separate_host_and_port_inputs(tmp_path):
    tools = AgentTools(_probe_ctx(tmp_path, "ssrf", lambda m, u, h, **k: Resp(), listener=FakeListener()))
    assert tools.http_request(path="/fetch", params={"host": "localhost", "port": 4444})["status"] == 200
    for params in ({"host": "localhost", "port": 22}, {"host": "10.0.0.1", "port": 4444}):
        with pytest.raises(ToolError, match="callback listener"):
            tools.http_request(path="/fetch", params=params)


@pytest.mark.parametrize("cls", ["injection", "xss"])
def test_slash_spellings_are_refused_and_bare_addresses_sent_in_other_probes(tmp_path, cls):
    sent = []
    tools = AgentTools(_probe_ctx(tmp_path, cls, lambda m, u, h, **k: sent.append(u) or Resp()))
    for value in ("http:/10.0.0.1/", "http:\\\\10.0.0.1/", "/\\evil.example", "<img src='https:/evil.example/x'>"):
        with pytest.raises(ToolError, match="VER-012"):
            tools.http_request(path="/ping", params={"ip": value})
    assert sent == []
    for value in ("127.0.0.1", "localhost", "\\\\' OR 1=1", "\\d+", f"https:/{SCOPE['base_url'][8:]}/x"):
        tools.http_request(path="/ping", params={"ip": value})
    assert len(sent) == 5


def test_without_a_listener_no_ssrf_url_is_sent(tmp_path):
    tools = AgentTools(_probe_ctx(tmp_path, "ssrf", lambda m, u, h, **k: Resp()))
    with pytest.raises(ToolError, match="has none"):
        tools.http_request(path="/fetch", params={"url": "http://localhost:4444/x"})
    assert "callback_hit" not in tools.http_request(path="/fetch", params={"q": "x"})


def test_other_classes_are_not_steered_to_a_marker(tmp_path):
    sent = []
    tools = AgentTools(_probe_ctx(tmp_path, "injection", lambda m, u, h, **k: sent.append(u) or Resp()))
    tools.http_request(path="/search", params={"q": "../x", "u": "https://example.invalid/"})
    assert len(sent) == 1


# Changed with the egress hardening: a URL in a probe of any class names the target, the listener or an .invalid
# host, so no finding makes the target fetch a third-party, internal or metadata address (VER-001, VER-012).
@pytest.mark.parametrize("cls", ["injection", "xss", "access-control", "path-traversal"])
@pytest.mark.parametrize("value", [
    "http://example.org/", "http://169.254.169.254/latest/meta-data/", "//10.0.0.1/admin",
    "http%3A%2F%2F127.0.0.1%3A8080%2F", "<img src='https://evil.example/x.png'>", "file:///etc/passwd",
    "gopher://internal:25/_HELO", "http://www.w3.org/2000/svg",
    "<svg xmlns='http://www.w3.org/2000/svg' onload=\"fetch('http://10.0.0.1/')\">",
    "xmlns=http://www.w3.org/2000/svg@10.0.0.1/", "xmlns='http://www.w3.org.evil.example/2000/svg'",
    # VER-088: the SOAP envelope namespace is exempt, but another URL in the same body is still refused,
    # and a look-alike host is not the exempt namespace.
    "<soap:Envelope xmlns:soap='http://schemas.xmlsoap.org/soap/envelope/'><a href='http://10.0.0.1/'/></soap:Envelope>",
    "xmlns='http://schemas.xmlsoap.org.evil.example/soap/envelope/'",
])
def test_a_url_outside_the_scope_is_never_carried_by_a_probe(tmp_path, cls, value):
    sent = []
    tools = AgentTools(_probe_ctx(tmp_path, cls, lambda m, u, h, **k: sent.append(u) or Resp(),
                                  marker_file=MARKER_FILE))
    with pytest.raises(ToolError, match="VER-012"):
        tools.http_request(path="/search", params={"u": value})
    with pytest.raises(ToolError, match="VER-012"):
        tools.http_request(path="/search?" + urlencode({"a": "1", "u": value}))     # in the query string too
    assert sent == []


@pytest.mark.parametrize("value", [f"{SCOPE['base_url']}/profile", "https://marker.invalid/x",
                                   "javascript:alert(1)", "<script>alert(1)</script>", "plain text",
                                   "javascript://%0aalert(1)",
                                   "<svg xmlns='http://www.w3.org/2000/svg' onload=alert(1)>",
                                   '<svg xmlns:xlink="http://www.w3.org/1999/xlink">',
                                   # VER-088: a SOAP 1.1 envelope's fixed namespace is not a fetched URL
                                   "<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body/></soap:Envelope>"])
def test_target_and_invalid_urls_and_non_urls_are_sent(tmp_path, value):
    sent = []
    tools = AgentTools(_probe_ctx(tmp_path, "xss", lambda m, u, h, **k: sent.append(u) or Resp()))
    tools.http_request(path="/search", params={"u": value})
    assert len(sent) == 1


# ── out-of-band injection is steered to the listener and correlated (VER-048) ─

_OOB_PAYLOAD = "#{http.get('http://localhost:4444/vrf0a1b2c3d4e5f6a7b')}"


def _oob_tools(tmp_path, transport, *, listener, cwe="CWE-1336"):
    ctx = _probe_ctx(tmp_path, "injection", transport, listener=listener)
    ctx.plan.cwe = cwe
    tools = AgentTools(ctx)
    tools._experiment = {"oob_template": "#{http.get('{{callback}}')}", "kind": "boolean",
                         "input_location": "params", "input_name": "q", "path": "/eval",
                         "positive": _OOB_PAYLOAD, "negative": "http://localhost:4444/vrf0a1b2c3d4e5f6a7b"}
    return tools


def test_oob_injection_payload_at_the_listener_is_sent_and_correlated(tmp_path):
    sent = []
    tools = _oob_tools(tmp_path, lambda m, u, h, **k: sent.append(u) or Resp(), listener=FakeListener(hit=True))
    out = tools.http_request(path="/eval", params={"q": _OOB_PAYLOAD})
    assert len(sent) == 1 and out["callback_hit"] is True
    assert tools.ctx.listener.waited == [out["callback_attempt"]]
    assert out["callback_attempt"] != "vrf0a1b2c3d4e5f6a7b"


@pytest.mark.parametrize("value", [
    "#{http.get('http://10.0.0.1/x')}", "#{http.get('http://169.254.169.254/')}",
    "#{http.get('file:///etc/passwd')}",
])
def test_oob_injection_payload_elsewhere_is_refused(tmp_path, value):
    sent = []
    tools = _oob_tools(tmp_path, lambda m, u, h, **k: sent.append(u) or Resp(), listener=FakeListener())
    with pytest.raises(ToolError, match="callback listener"):
        tools.http_request(path="/eval", params={"q": value})
    assert sent == []


def test_oob_plan_needs_a_listener_and_an_accepted_injection_class(tmp_path):
    from test_experiments import STRATEGY

    base = {"kind": "boolean", "hypothesis": "payload reaches a template sink", "path": "/eval",
            "method": "GET", "input_location": "params", "input_name": "q", "strategy": STRATEGY,
            "oob_template": "#{http.get('{{callback}}')}"}
    ctx = _probe_ctx(tmp_path, "injection", lambda *a, **k: Resp(), listener=None)
    ctx.plan.cwe = "CWE-1336"
    with pytest.raises(ToolError, match="no callback listener"):
        AgentTools(ctx).plan_test(**base)
    ctx.listener = FakeListener()
    for refused in ("CWE-78", "CWE-89", "CWE-943", "CWE-643"):   # command, SQL, NoSQL and XPath keep other forms
        ctx.plan.cwe = refused
        with pytest.raises(ToolError, match="out-of-band proofs need"):
            AgentTools(ctx).plan_test(**base)
    ctx.plan.cwe = "CWE-1336"
    accepted = AgentTools(ctx).plan_test(**base)
    assert accepted["accepted"] is True and accepted["experiment"]["negative"].endswith("vrf0a1b2c3d4e5f6a7b")


# ── auth-artifact login-bypass proof reports presence, never the token (VER-049) ─

def _auth_tools(tmp_path, status, body):
    ctx = _ctx(tmp_path, lambda m, u, h, **k: Resp(status, body), safe=False, read_only=False)
    ctx.plan.cls, ctx.plan.cwe = "injection", "CWE-89"
    ctx.scope = {**ctx.scope, "auth_checks": [{"finding_id": "T-1", "login_path": "/rest/user/login",
                 "path": "/protected", "pointer": "/marker", "value": "owned-test-marker"}]}
    tools = AgentTools(ctx)
    tools._experiment = {"auth_artifact": True, "pointer": "/authentication/token", "kind": "boolean",
                         "input_location": "json", "input_name": "email", "path": "/rest/user/login",
                         "positive": "x' OR (1=1) -- "}
    return tools


def test_auth_artifact_presence_is_reported_without_leaking_the_token(tmp_path):
    token = "SECRET-TOKEN-should-never-leak-xyz"
    tools = _auth_tools(tmp_path, 200, '{"authentication":{"token":"' + token + '"}}')
    out = tools.http_request(path="/rest/user/login", method="POST",
                             json={"email": "x' OR (1=1) -- ", "password": "p"})
    assert out["auth_artifact"] is True
    assert token not in str(out)                               # not in the model-visible result
    assert token not in str(tools._last_response)              # not in the recorded body read_response would serve


def test_a_withheld_answer_has_no_size_or_hash_and_others_count_bytes(tmp_path):
    """VER-053, VER-049: an answer withheld from the model reports neither size nor hash, since the notice's would
    read as the answer's; any other answer reports its size in bytes, the unit of the report's step lines."""
    tools = _auth_tools(tmp_path, 200, '{"authentication":{"token":"abc"}}')
    out = tools.http_request(path="/rest/user/login", method="POST", json={"email": "x' OR (1=1) -- ", "password": "p"})
    assert out["length"] is None and out["body_sha256"] is None and out["body_withheld"] is True
    tools = AgentTools(_ctx(tmp_path, lambda m, u, h, **k: Resp(200, '{"name":"Müller"}')))
    out = tools.http_request(role="customer-a", path="/whoami")
    assert out["length"] == len('{"name":"Müller"}'.encode()) == 18 and "body_withheld" not in out


def test_auth_artifact_reports_absence_when_the_artifact_is_missing(tmp_path):
    tools = _auth_tools(tmp_path, 401, '{"error":"Invalid email or password."}')
    out = tools.http_request(path="/rest/user/login", method="POST",
                             json={"email": "x' OR (1=2) -- ", "password": "p"})
    assert out["auth_artifact"] is False


def test_auth_artifact_plan_needs_a_sql_or_nosql_challenge(tmp_path):
    from test_experiments import STRATEGY
    ctx = _ctx(tmp_path, lambda *a, **k: Resp(), safe=False, read_only=False)
    ctx.plan.cls, ctx.plan.cwe = "injection", "CWE-89"
    ctx.scope = {**ctx.scope, "auth_checks": [{"finding_id": "T-1", "login_path": "/rest/user/login",
                 "path": "/protected", "pointer": "/marker", "value": "owned-test-marker"}]}
    base = {"kind": "boolean", "hypothesis": "email is spliced into the login SQL query",
            "path": "/rest/user/login", "method": "POST", "input_location": "json", "input_name": "email",
            "baseline": "nobody@x", "pointer": "/authentication/token", "strategy": STRATEGY, "auth_artifact": True}
    with pytest.raises(ToolError, match="SQL or NoSQL challenge"):
        AgentTools(ctx).plan_test(**base)
    accepted = AgentTools(ctx).plan_test(**{**base, "sql_template": "x' OR {{predicate}} -- "})
    assert accepted["accepted"] is True and accepted["experiment"]["auth_artifact"] is True


def test_plan_test_accepts_the_query_alias_and_a_revision_note(tmp_path):
    # The variant schema says "query" for a URL query parameter and the model documents a revision; neither
    # should cost a refused step. The accepted plan normalises the input location to "params".
    from test_experiments import STRATEGY
    ctx = _ctx(tmp_path, lambda *a, **k: Resp(), safe=False, read_only=False)
    ctx.plan.cls, ctx.plan.cwe = "injection", "CWE-89"
    base = {"kind": "boolean", "hypothesis": "q is spliced into the product search SQL",
            "path": "/rest/products/search", "method": "GET", "input_location": "query", "input_name": "q",
            "baseline": "x", "pointer": "/data", "strategy": STRATEGY,
            "sql_template": "x%' AND {{predicate}})) -- ", "note": "balanced the two leading parens from the source"}
    # The bug sat in the step contract: plan_test's arguments are validated against PLAN_SCHEMA before the
    # tool runs, so the schema itself must accept the alias and the note (the tool then normalises "query").
    from jsonschema import Draft202012Validator

    from appsec_verifier.agent.experiments import PLAN_SCHEMA
    assert Draft202012Validator(PLAN_SCHEMA).is_valid(base)
    accepted = AgentTools(ctx).plan_test(**base)
    assert accepted["accepted"] is True and accepted["experiment"]["input_location"] == "params"


# ── failures become tool errors, never exceptions past the loop ──────────────

def test_unknown_role_and_missing_secret_are_tool_errors(tmp_path):
    sent = []
    tools = AgentTools(_ctx(tmp_path, lambda m, u, h, **k: sent.append(u) or Resp(), env={"OTHER": "x"}))
    with pytest.raises(ToolError, match=r"unknown identity role 'admin'.*available: customer-a") as unknown:
        tools.http_request(role="admin", path="/x")
    assert "customer-a" in str(unknown.value)
    with pytest.raises(ToolError, match="TA") as exc:
        tools.http_request(role="customer-a", path="/x")
    assert "x" not in str(exc.value).split("TA")[-1]   # names the variable, no value
    assert sent == []


@pytest.mark.parametrize("error", [httpx.ConnectError("refused"), httpx.ReadTimeout("slow"), OSError("down"),
                                   httpx.InvalidURL("bad")])
def test_transport_failure_is_a_tool_error(tmp_path, error):
    def transport(m, u, h, **k):
        raise error

    with pytest.raises(ToolError, match="request failed"):
        AgentTools(_ctx(tmp_path, transport)).http_request(path="/x")


def test_an_empty_file_name_search_says_it_matches_names_only(tmp_path):
    """VER-050: a symbol never matches a file name; the empty answer points to the content search."""
    tools = AgentTools(_ctx(tmp_path, lambda *a, **k: Resp()))
    assert "note" not in tools.find_source(query="basket")
    out = tools.find_source(query="getPaymentMethods")
    assert out["matches"] == [] and "search_source" in out["note"]


def test_a_plan_takes_at_most_three_template_candidates(tmp_path):
    """VER-011: one template or up to three candidates; a fourth is refused by the declaration's schema."""
    from jsonschema import Draft202012Validator

    from appsec_verifier.agent.experiments import PLAN_SCHEMA

    base = {"kind": "boolean", "hypothesis": "The term is concatenated", "path": "/s", "input_location": "params",
            "input_name": "q", "baseline": "zzz", "pointer": "/data"}
    validator = Draft202012Validator(PLAN_SCHEMA)
    template = "zzz' OR {{predicate}} -- "
    assert validator.is_valid({**base, "sql_template": template})
    assert validator.is_valid({**base, "sql_template": [template, template + " ", template + "  "]})
    assert not validator.is_valid({**base, "sql_template": [template + " " * n for n in range(4)]})
    assert not validator.is_valid({**base, "sql_template": []})
    # The same bound for a JavaScript predicate and for a returned marker's column counts, its only open part.
    js = "1 && {{predicate}}"
    assert validator.is_valid({**base, "js_predicate_template": [js, js + " ", js + "  "]})
    assert not validator.is_valid({**base, "js_predicate_template": [js + " " * n for n in range(4)]})
    marker = {"prefix": "'))", "column": 0}
    assert validator.is_valid({**base, "sql_marker": {**marker, "columns": [9, 8, 10]}})
    for columns in ([9, 8, 10, 11], [], [9, 9], [0], ["9"]):
        assert not validator.is_valid({**base, "sql_marker": {**marker, "columns": columns}}), columns
    assert not validator.is_valid({**base, "sql_marker": [{**marker, "columns": 9}]})   # never a list of markers


def test_a_write_plan_runs_only_its_first_candidate(tmp_path):
    """VER-011: no write is sent for a template the agent has not seen answered; the other candidates go."""
    ctx = _ctx(tmp_path, lambda *a, **k: Resp(), safe=False, read_only=False)
    ctx.plan.cls, ctx.plan.cwe = "injection", "CWE-89"
    tools = AgentTools(ctx)
    out = tools.plan_test(kind="boolean", hypothesis="the term is concatenated into the query", path="/rest/basket/1",
                          method="POST", input_location="json", input_name="q",
                          sql_marker={"prefix": "'", "columns": [3, 2], "column": 0})
    assert out["accepted"] is True and tools.next_candidate() is None
    assert "revise the plan to try another" in " ".join(out.get("notes") or [out.get("note", "")])


# ── VER-053: the returned-marker and engine-error forms are gated by CWE ───────


def test_returned_marker_and_engine_error_forms_are_gated_by_cwe(tmp_path):
    from test_experiments import STRATEGY

    def ctx_for(cwe):
        c = _ctx(tmp_path, lambda *a, **k: Resp(), safe=False, read_only=False)
        c.plan.cls, c.plan.cwe = "injection", cwe
        return c

    marker = {"kind": "boolean", "hypothesis": "q is spliced into the product search SQL",
              "path": "/rest/products/search", "method": "GET", "input_location": "params", "input_name": "q",
              "strategy": STRATEGY, "sql_marker": {"prefix": "'))", "columns": 1, "column": 0}}
    assert AgentTools(ctx_for("CWE-89")).plan_test(**marker)["accepted"] is True
    with pytest.raises(ToolError, match="returned-marker proof applies only to boolean SQL"):
        AgentTools(ctx_for("CWE-943")).plan_test(**marker)

    err = {"kind": "boolean", "hypothesis": "a stray quote breaks the query",
           "path": "/rest/products/search", "method": "GET", "input_location": "params", "input_name": "q",
           "baseline": "zzz", "strategy": STRATEGY, "error_probe": True}
    for cwe in ("CWE-89", "CWE-643"):                          # SQL and XPath share the string break
        assert AgentTools(ctx_for(cwe)).plan_test(**err)["accepted"] is True
    # VER-053: a NoSQL value spliced into a server-side JavaScript predicate ($where) arrives as a string or path
    # segment and takes the string-quote break, like SQL and XPath, with its baseline.
    string = AgentTools(ctx_for("CWE-943")).plan_test(**err)
    assert string["accepted"] is True
    assert string["experiment"]["error_set"] == [{"name": "'", "break": "zzz'", "balance": "zzz\\'"},
                                                  {"name": '"', "break": 'zzz"', "balance": 'zzz\\"'}]
    with pytest.raises(ToolError, match="needs a baseline value"):   # the string break appends to a baseline
        AgentTools(ctx_for("CWE-943")).plan_test(**{k: v for k, v in err.items() if k != "baseline"})
    nosql = {k: v for k, v in err.items() if k != "baseline"}
    nosql.update(method="POST", input_location="json", input_name="q")
    accepted = AgentTools(ctx_for("CWE-943")).plan_test(**nosql)
    assert accepted["accepted"] is True                        # a JSON input still breaks the operator structure
    assert accepted["experiment"]["error_set"] == [{"name": "$regex", "break": {"$regex": "(x"},
                                                    "balance": {"$regex": "x"}}]
    for refused in ("CWE-90", "CWE-78"):                       # LDAP and command keep their own forms
        with pytest.raises(ToolError, match="engine-error proof applies"):
            AgentTools(ctx_for(refused)).plan_test(**err)


@pytest.mark.parametrize("cwe, form, gated", [
    ("CWE-89", {"sql_template": "1' AND {{predicate}} -- "}, True),
    ("CWE-943", {"js_predicate_template": "1 && {{predicate}}"}, True),   # a $where string input has the probe too
])
def test_another_form_waits_for_the_probe_where_it_reaches_the_input(tmp_path, probe_gate, cwe, form, gated):
    """VER-054: where the engine-error form reaches the input, a plan of another form is refused and sends nothing
    until the probe was accepted there; elsewhere, and after the probe, it is accepted."""
    sent = []
    ctx = _ctx(tmp_path, lambda *a, **k: sent.append(a) or Resp())
    ctx.plan.cls, ctx.plan.cwe = "injection", cwe
    declaration = {"kind": "boolean", "hypothesis": "the id is spliced into the query", "path": "/items",
                   "input_location": "params", "input_name": "id", "baseline": "1", "pointer": "/data", **form}
    tools = AgentTools(ctx)
    if gated:
        with pytest.raises(ToolError, match="control-character probe has not run"):
            tools.plan_test(**declaration)
        assert sent == [] and getattr(tools, "_experiment", None) is None
        probe = {k: v for k, v in declaration.items() if k not in form and k != "pointer"}
        ctx.accepted_plans = {1: tools.plan_test(**probe, error_probe=True)["experiment"]}
    assert tools.plan_test(**declaration)["accepted"] is True


@pytest.mark.parametrize("cwe, extra, reason", [
    ("CWE-89", {}, "need a boolean experiment for CWE-943"),
    ("CWE-943", {"operator_challenge": "nosql", "input_location": "json"}, "no other control form in the same plan"),
    ("CWE-943", {"js_predicate_template": "1 || {{predicate}}"}, "contains no ||"),
])
def test_javascript_predicate_plans_are_refused_outside_their_form(tmp_path, cwe, extra, reason):
    """VER-011: the form is for a NoSQL finding, alone in its plan, and joined with && only; nothing is sent."""
    sent = []
    ctx = _ctx(tmp_path, lambda *a, **k: sent.append(a) or Resp())
    ctx.plan.cls, ctx.plan.cwe = "injection", cwe
    declaration = {"kind": "boolean", "hypothesis": "the id is spliced into a $where predicate", "path": "/items",
                   "input_location": "params", "input_name": "id", "baseline": "1", "pointer": "/data",
                   "js_predicate_template": "1 && {{predicate}}", **extra}
    with pytest.raises(ToolError, match=re.escape(reason)):
        AgentTools(ctx).plan_test(**declaration)
    assert sent == []
