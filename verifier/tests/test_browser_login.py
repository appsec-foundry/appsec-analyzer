"""The operator's own sign-in in a browser the Verifier opens (VER-028, VER-032, VER-069): only the target origin's
cookies and the Authorization header sent there become the session, the sign-in is never recorded and no input is
read, the browser state renews the session headless and only from memory, a renewal that ends on a sign-in page or
yields nothing makes the role unavailable, captured values are masked, and a run without a person, with another
account option, or without the browser is blocked before anything is contacted. Offline: a fake Chrome."""

from __future__ import annotations

import io
import itertools
import json
import sys
import time
from dataclasses import dataclass, field
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
import yaml

from appsec_verifier import cli, guided
from appsec_verifier.agent.hosts import HostReply
from appsec_verifier.auth import AuthError, SessionManager, browser_login
from appsec_verifier.auth.browser_login import BrowserSignIn, proxy_settings, unavailable
from appsec_verifier.auth.interactive import LoginUI
from appsec_verifier.preflight import check_accounts
from appsec_verifier.tools import httpx_transport

URL = "http://localhost:3000"
UA = "Mozilla/5.0 (X11; Linux x86_64) Chrome/148.0.0.0 Safari/537.36"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIiwiZXhwIjoyMDAwMDAwMDAwfQ.sig"     # sub 1, exp 2000000000
_ids = itertools.count(1)


class Strict:
    """Every Playwright call a sign-in does not make fails the test: recording, screenshots, script, input."""

    def __getattr__(self, name):
        raise AssertionError(f"{type(self).__name__}.{name} is not used by a sign-in")


class Req(Strict):
    def __init__(self, url, *, method="GET", kind="xhr", authorization=None, status=200, agent=UA):
        self.url, self.method, self.resource_type = url, method, kind
        self._authorization, self._status = authorization, status
        self.headers = {"user-agent": agent}
        self.asked = []

    def header_value(self, name):
        self.asked.append(name)
        return self._authorization if name.lower() == "authorization" else None

    @property
    def existing_response(self):
        return SimpleNamespace(status=self._status) if self._status else None


def cookie(name, value, domain="localhost", *, path="/", expires=-1):
    return {"name": name, "value": value, "domain": domain, "path": path, "expires": expires}


@dataclass
class Site:
    """What the browser meets at the target URL: the requests the page sends, the cookies of every site it holds,
    where the page ends up and how many password fields it shows."""
    requests: list = field(default_factory=list)
    cookies: list = field(default_factory=list)
    landed: str = URL + "/#/"
    password_fields: int = 0
    state: dict = field(default_factory=lambda: {"cookies": [], "origins": [], "id": next(_ids)})


class Page(Strict):
    def __init__(self, context):
        self.context, self.url = context, "about:blank"

    def goto(self, url, timeout=None):
        self.context.gotos.append(url)
        for request in self.context.site.requests:
            for handler in self.context.handlers:
                handler(request)
        self.url = self.context.site.landed

    def wait_for_timeout(self, ms):
        time.sleep(0.001)

    def wait_for_load_state(self, state, timeout=None):
        assert state == "networkidle"

    def is_closed(self):
        return False

    def locator(self, selector):
        assert selector == "input[type=password]:visible"
        return SimpleNamespace(count=lambda: self.context.site.password_fields)


class Context(Strict):
    def __init__(self, site, options):
        self.site, self.options = site, options
        self.handlers, self.pages, self.gotos, self.saved = [], [], [], []
        self.closed = False

    def on(self, event, handler):
        assert event == "request"            # no console, download or page event is watched
        self.handlers.append(handler)

    def new_page(self):
        self.pages.append(Page(self))
        return self.pages[-1]

    def cookies(self, urls):
        hosts = {urlsplit(u).hostname for u in urls}
        return [dict(c) for c in self.site.cookies if c["domain"].lstrip(".") in hosts]

    def storage_state(self, *, indexed_db=False, path=None):
        assert path is None and indexed_db     # kept in memory, never written
        self.saved.append(self.site.state)
        return self.site.state

    def close(self):
        self.closed = True


class Browser(Strict):
    def __init__(self, site, launcher):
        self.site, self.launcher = site, launcher

    def new_context(self, **options):
        context = Context(self.site, options)
        self.launcher.contexts.append(context)
        return context

    def close(self):
        self.launcher.closed += 1


class Launcher:
    """Starts a fake Chrome per sign-in and per renewal, for the sites given in order."""

    def __init__(self, *sites, error=None):
        self.sites, self.error = list(sites), error
        self.launches, self.contexts, self.closed = [], [], 0

    def __call__(self, headless, proxy):
        self.launches.append((headless, proxy))
        if self.error:
            raise self.error
        return SimpleNamespace(stop=lambda: None), Browser(self.sites.pop(0), self)


def signed_in(**kw):
    """The target after a sign-in: its session cookie, an identity provider's cookie, a request with a token to the
    target and one to the identity provider."""
    return Site(requests=[Req(URL + "/rest/user/whoami", authorization=f"Bearer {JWT}"),
                          Req(URL + "/main.js", kind="script")], **kw,
                cookies=[cookie("token", "c00k1e-s3ss10n"), cookie("language", "en"),
                         cookie("idp_session", "idp-s3cr3t-cookie", "login.example.net")])


def sign_in(*sites, role="account-1", enter=None, launcher=None):
    launcher = launcher or Launcher(*sites)
    browser = BrowserSignIn(URL + "/", launch=launcher)
    said, asked = [], []
    captured = browser.sign_in(role, say=said.append, enter=enter or asked.append)
    return browser, launcher, captured, said, asked


# ── what a sign-in takes ─────────────────────────────────────────────────────────

def test_only_the_target_origins_cookies_and_the_authorization_header_sent_there_become_the_session():
    site = signed_in()
    site.requests.insert(0, Req("https://login.example.net/token", authorization="Bearer idp-only"))
    browser, launcher, captured, said, asked = sign_in(site)
    assert captured.headers == {"Cookie": "token=c00k1e-s3ss10n; language=en", "Authorization": f"Bearer {JWT}"}
    assert "idp" not in json.dumps(captured.headers)
    assert site.requests[0].asked == []          # a request to another site is never read
    assert launcher.launches == [(False, None)] and launcher.contexts[0].gotos == [URL + "/"]
    assert "Sign in as account-1 in the Chrome window" in said[0] and asked == ["account-1 signed in? Press Enter: "]
    assert browser.has_state("account-1") and launcher.contexts[0].closed and launcher.closed == 1


def test_the_last_authorization_header_the_page_sent_to_the_target_is_taken():
    site = Site(requests=[Req(URL + "/api/a", authorization="Bearer old"),
                          Req(URL + "/api/b", authorization="Bearer new"), Req(URL + "/logo.png", kind="image")])
    _, _, captured, _, _ = sign_in(site)
    assert captured.headers == {"Authorization": "Bearer new"} and captured.check_url == URL + "/api/b"


def test_a_sign_in_that_yields_no_session_stops_with_its_cause():
    site = Site(requests=[Req(URL + "/")], cookies=[cookie("idp_session", "x1", "login.example.net")])
    with pytest.raises(AuthError, match="holds no cookie for the target and sent it no Authorization header"):
        sign_in(site)


def test_the_sign_in_is_never_recorded_and_nothing_the_operator_types_is_read():
    site = signed_in()
    _, launcher, _, _, _ = sign_in(site)
    options = launcher.contexts[0].options
    assert options == {"accept_downloads": False, "service_workers": "block", "no_viewport": True}
    assert not any(key.startswith("record") for key in options)
    # Strict fakes: no tracing, screenshot, console, fill, evaluate or request body was touched.
    assert all(set(r.asked) <= {"authorization"} for r in site.requests)


def test_without_enter_at_the_terminal_no_session_is_taken_and_the_browser_closes():
    def eof(prompt):
        raise EOFError

    launcher = Launcher(signed_in())
    with pytest.raises(AuthError, match="no Enter from the terminal"):
        sign_in(launcher=launcher, enter=eof)
    for _ in range(200):
        if launcher.closed:
            break
        time.sleep(0.01)
    assert launcher.closed == 1 and launcher.contexts[0].saved == []


def test_a_browser_that_cannot_start_is_a_failed_sign_in():
    with pytest.raises(AuthError, match=r"the browser failed \(RuntimeError\)"):
        sign_in(launcher=Launcher(error=RuntimeError("no chrome")))


def test_the_session_expires_with_its_earliest_session_cookie_or_token():
    soon, later = time.time() + 600, time.time() + 7200
    site = Site(requests=[Req(URL + "/api/me", authorization=f"Bearer {JWT}")],
                cookies=[cookie("sid", "s3ss10n-v4lue", expires=later), cookie("security", "low", expires=soon - 300),
                         cookie("csrf", "t0k3n-v4lue", expires=soon)])
    _, _, captured, _, _ = sign_in(site)
    assert captured.expires_at == pytest.approx(soon)        # a setting such as security=low does not count
    _, _, captured, _, _ = sign_in(Site(requests=[Req(URL + "/api/me", authorization=f"Bearer {JWT}")]))
    assert captured.expires_at == 2_000_000_000


def test_the_check_url_is_a_get_the_target_accepted_without_a_credential_in_its_query():
    site = Site(requests=[Req(URL + "/api/orders"), Req(URL + "/api/order", method="POST"),
                          Req(URL + "/callback?code=abc&state=x", kind="document"),
                          Req(URL + "/api/denied", status=401), Req(URL + "/api/pending", status=None),
                          Req(URL + "/app.css", kind="stylesheet")],
                cookies=[cookie("sid", "s3ss10n-v4lue")])
    _, _, captured, _, _ = sign_in(site)
    assert captured.check_url == URL + "/api/orders"


def test_chrome_reaches_the_target_through_the_scopes_proxy():
    scope = {"proxy": {"url": "http://proxy.corp.example:8080", "no_proxy": ["localhost"],
                       "username_env": "PU", "password_env": "PP"}}
    settings = proxy_settings(scope, {"PU": "u", "PP": "p"})
    assert settings == {"server": "http://proxy.corp.example:8080", "bypass": "localhost", "username": "u",
                        "password": "p"}
    assert proxy_settings({}, {}) is None
    launcher = Launcher(signed_in())
    BrowserSignIn(URL + "/", proxy=settings, launch=launcher).sign_in("account-1", say=print, enter=lambda p: None)
    assert launcher.launches == [(False, settings)]


# ── renewal ──────────────────────────────────────────────────────────────────────

def test_a_renewal_opens_the_target_headless_with_the_stored_state_and_user_agent():
    first, again = signed_in(), signed_in()
    again.cookies[0]["value"] = "c00k1e-r3n3w3d"
    browser, launcher, _, _, _ = sign_in(first, again)
    renewed = browser.renew("account-1")
    assert renewed.headers["Cookie"] == "token=c00k1e-r3n3w3d; language=en"
    assert launcher.launches[1] == (True, None)
    options = launcher.contexts[1].options
    assert options["storage_state"] is first.state and options["user_agent"] == UA
    assert browser.has_state("account-1")              # the renewal's state renews next time


@pytest.mark.parametrize("site, cause", [
    (Site(landed="https://login.example.net/authorize?client_id=app"), "sent the browser to another site"),
    (Site(landed=URL + "/#/login", password_fields=1, cookies=[cookie("sid", "x2")]), "shows a login form"),
    (Site(landed=URL + "/#/"), "yielded no session"),
])
def test_a_renewal_that_ends_on_a_sign_in_page_or_yields_nothing_fails_and_drops_the_state(site, cause):
    browser, _, _, _, _ = sign_in(signed_in(), site)
    with pytest.raises(AuthError, match=cause):
        browser.renew("account-1")
    assert not browser.has_state("account-1")
    with pytest.raises(AuthError, match="no sign-in to renew"):
        browser.renew("account-1")


def test_a_renewal_after_a_401_that_yields_the_rejected_session_fails():
    browser, _, captured, _, _ = sign_in(signed_in(), signed_in())
    with pytest.raises(AuthError, match="yielded the rejected session again"):
        browser.renew("account-1", stale=captured.headers)


# ── in the run's sessions ────────────────────────────────────────────────────────

class Http:
    """The run's GuardedHttpClient as the session manager uses it: scope decisions and header protection."""

    def __init__(self):
        self.protected = []

    def authorize(self, url, purpose):
        return SimpleNamespace(allowed=url.startswith(URL + "/"))

    def protect_headers(self, headers):
        self.protected.append(dict(headers))


def manager(launcher, *, ui=True, clock=time.time, roles=("account-1",)):
    identities = [{"role": role, "method": "browser", "auth": {}} for role in roles]
    return SessionManager(identities, Http(), env={}, target=URL + "/", clock=clock,
                          ui=LoginUI(say=lambda text: None, enter=lambda prompt: None) if ui else None,
                          browser=BrowserSignIn(URL + "/", launch=launcher)), identities


def test_the_session_manager_signs_in_once_masks_the_values_and_renews_at_the_expiry():
    now = [1_900_000_000.0]
    first = signed_in()
    first.cookies[0]["expires"] = now[0] + 3600
    again = signed_in()
    again.cookies[0].update(value="c00k1e-r3n3w3d", expires=now[0] + 7200)
    launcher = Launcher(first, again)
    sessions, identities = manager(launcher, clock=lambda: now[0])
    headers = sessions.headers_for("account-1")
    assert headers["Cookie"].startswith("token=c00k1e-s3ss10n") and sessions.headers_for("account-1") == headers
    assert len(launcher.launches) == 1                                   # reused, not signed in again
    assert identities[0]["auth"]["check_url"] == URL + "/rest/user/whoami"
    assert sessions.redact("t=c00k1e-s3ss10n a=" + JWT) == "t=[account-1 session] a=[account-1 session]"
    assert sessions.accounts() == {"account-1": ("", "1")}
    sessions.end_interactive()
    now[0] += 3600                                                        # past the cookie's expiry
    assert sessions.headers_for("account-1")["Cookie"].startswith("token=c00k1e-r3n3w3d")
    assert launcher.launches[1] == (True, None)                          # without a person


def test_after_a_401_the_session_is_renewed_and_a_failed_renewal_leaves_the_role_unavailable():
    launcher = Launcher(signed_in(), signed_in())
    sessions, _ = manager(launcher)
    sessions.headers_for("account-1")
    sessions.end_interactive()
    assert sessions.renew("account-1") is True
    with pytest.raises(AuthError, match="yielded the rejected session again"):
        sessions.headers_for("account-1")
    with pytest.raises(AuthError, match="not tried again in this run"):
        sessions.headers_for("account-1")
    assert len(launcher.launches) == 2


def test_a_browser_identity_is_signed_in_only_while_a_person_can_be_asked():
    sessions, _ = manager(Launcher(signed_in()), ui=False)
    with pytest.raises(AuthError, match="needs a person to sign in"):
        sessions.headers_for("account-1")


def test_browser_sign_ins_that_name_no_account_are_said_to_be_unchecked():
    sessions = SimpleNamespace(accounts=lambda: {})
    identities = [{"role": "account-1", "method": "browser"}, {"role": "account-2", "method": "browser"}]
    (check,) = check_accounts(sessions, identities)
    assert check.status == "info" and "account-1, account-2: the browser session names no account" in check.message
    assert check_accounts(sessions, identities[:1]) == []


def test_unavailable_names_what_is_missing(monkeypatch):
    from appsec_verifier.tools import browser as proof

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(proof, "_chrome_binary", lambda: "/usr/bin/google-chrome")
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    assert "no display" in unavailable()
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    assert unavailable() is None
    monkeypatch.setattr(proof, "_chrome_binary", lambda: None)
    assert "Google Chrome" in unavailable()


# ── the command line ─────────────────────────────────────────────────────────────

THREAT = {"id": "T-1", "cwe": "CWE-89", "severity": "high", "title": "sqli", "scenario": "GET /rest/products/search",
          "evidence": {"file": "routes/search.ts", "line": 1}}


class FakeHost:
    model, label = "fake-model", "fake"

    def __init__(self):
        self.prompts = []

    def call(self, system, prompt, timeout, budget):
        self.prompts.append(system + prompt)
        return HostReply(step={"action": "login_fields", "note": "fields", "args_json": json.dumps(
            {"candidates": [{"username_field": "username", "password_field": "password"}]})}, usd=0.0)


class Target:
    """Accepts a request only with the browser session's cookie, and records every request."""

    def __init__(self):
        self.calls = []

    def __call__(self, method, url, headers, **kw):
        self.calls.append((method, url, headers.get("Cookie")))
        ok = "c00k1e-s3ss10n" in (headers.get("Cookie") or "") or urlsplit(url).path == "/"
        body = {"user": {"id": 1}} if ok else {"error": "unauthorized"}
        return SimpleNamespace(status_code=200 if ok else 401, headers={"content-type": "application/json"},
                               text=json.dumps(body), json=lambda: body, content=json.dumps(body).encode())


def run_verify(tmp_path, monkeypatch, *extra, terminal=True, launcher=None):
    target, host = Target(), FakeHost()

    class Planner:
        def next_step(self, ctx, history):
            return {"verdict": {"verdict": "inconclusive", "rationale": "x"}}

    Planner.host = host
    info = {"profile": "anthropic-api", "model": "m", "runtime": "fake", "auth": "none"}
    monkeypatch.setattr(cli, "_build_planner_factory", lambda args: (Planner, info))
    monkeypatch.setattr(httpx_transport, "transport_from_scope", lambda scope: target)
    monkeypatch.setattr(cli, "_stdin_is_terminal", lambda: terminal)
    monkeypatch.setattr(browser_login, "unavailable", lambda: None)
    monkeypatch.setattr(browser_login, "_launch", launcher or Launcher(signed_in()))
    monkeypatch.setattr(sys, "stdin", io.StringIO("\n"))
    (tmp_path / "a.yaml").write_text(yaml.safe_dump({"threats": [THREAT]}))
    rc = cli.main(["verify", "--assessment", str(tmp_path / "a.yaml"), "--url", URL, "--yes", "--test-all",
                   "--output", str(tmp_path / "out"), *extra])
    return rc, target


def test_verify_signs_in_in_the_browser_after_the_confirmation_and_never_shows_the_session(
        tmp_path, monkeypatch, capsys):
    launcher = Launcher(signed_in())
    rc, target = run_verify(tmp_path, monkeypatch, "--browser-login", launcher=launcher)
    captured = capsys.readouterr()
    out = captured.out + captured.err
    assert rc == cli.EXIT_OK, out
    assert "Browser sign-in : account-1 · after the confirmation you sign in yourself in a Chrome window" in out
    assert "outside the scope, limits and safe mode" in out
    assert "account-1" in out and "browser: logged in; accepted at check_url (HTTP 200)" in out
    assert launcher.launches == [(False, None)]
    assert any(path == URL + "/rest/user/whoami" and "c00k1e-s3ss10n" in (sent or "") for _, path, sent in target.calls)
    written = "".join(p.read_text() for p in (tmp_path / "out").rglob("*") if p.is_file() and p.suffix in
                      (".md", ".yaml", ".jsonl", ".json", ".html"))
    for value in ("c00k1e-s3ss10n", JWT, "idp-s3cr3t-cookie"):
        assert value not in out and value not in written


@pytest.mark.parametrize("extra, terminal, expected", [
    (("--browser-login",), False, "The browser sign-in needs a person at this terminal"),
    (("--browser-login", "--non-interactive", "--profile", "anthropic-api"), True,
     "The browser sign-in needs a person at this terminal"),
    (("--browser-login", "--identities", "ids.yaml"), True, "cannot be combined with --identities"),
    (("--browser-login", "--account", "jim=JP"), True, "cannot be combined with --identities, --account"),
])
def test_browser_login_is_blocked_before_anything_is_contacted(tmp_path, monkeypatch, capsys, extra, terminal,
                                                               expected):
    launcher = Launcher()
    rc, target = run_verify(tmp_path, monkeypatch, *extra, terminal=terminal, launcher=launcher)
    err = capsys.readouterr().err
    assert rc == cli.EXIT_BLOCKED and expected in err and "Nothing was contacted." in err
    assert target.calls == [] and launcher.launches == []


def test_a_browser_that_cannot_open_blocks_and_points_to_an_identities_file(tmp_path, monkeypatch, capsys):
    launcher = Launcher()
    monkeypatch.setattr(browser_login, "unavailable", lambda: "no display here")
    target = Target()
    monkeypatch.setattr(httpx_transport, "transport_from_scope", lambda scope: target)
    monkeypatch.setattr(cli, "_stdin_is_terminal", lambda: True)
    monkeypatch.setattr(browser_login, "_launch", launcher)
    (tmp_path / "a.yaml").write_text(yaml.safe_dump({"threats": [THREAT]}))
    rc = cli.main(["verify", "--assessment", str(tmp_path / "a.yaml"), "--url", URL, "--yes",
                   "--output", str(tmp_path / "out"), "--browser-login"])
    err = capsys.readouterr().err
    assert rc == cli.EXIT_BLOCKED and "The sign-in browser cannot open here" in err and "no display here" in err
    assert "identities file" in err and target.calls == [] and launcher.launches == []


def test_the_guided_runs_invocation_keeps_the_browser_sign_in_at_the_terminal(tmp_path):
    args = cli.build_guided_parser().parse_args([str(tmp_path / "a.yaml"), "--url", URL, "--browser-login"])
    parts = guided.equivalent_invocation(args).split()
    assert "--browser-login" in parts and "--non-interactive" not in parts and "--yes" not in parts


# ── VER-083: the target-origin web storage a sign-in left, to seed the proof browser ──

def test_browser_sign_in_web_storage_returns_only_the_target_origins_local_storage():
    state = {"cookies": [], "id": 0, "origins": [
        {"origin": URL, "localStorage": [{"name": "token", "value": JWT}, {"name": "lang", "value": "en"}]},
        {"origin": "https://login.example.net", "localStorage": [{"name": "idp", "value": "secret"}]},
    ]}
    site = Site(requests=[Req(URL + "/rest/user/whoami", authorization=f"Bearer {JWT}")],
                cookies=[cookie("token", "c00k1e")], state=state)
    browser, *_ = sign_in(site)
    assert browser.web_storage("account-1", URL) == [("localStorage", "token", JWT), ("localStorage", "lang", "en")]
    assert browser.web_storage("account-1", URL + "/app") == [("localStorage", "token", JWT),
                                                              ("localStorage", "lang", "en")]
    assert browser.web_storage("account-1", "https://login.example.net") == [("localStorage", "idp", "secret")]
    assert browser.web_storage("unknown-role", URL) == []
