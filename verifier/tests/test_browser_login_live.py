"""The browser sign-in against real Google Chrome and real targets (VER-069).

Opt-in: needs `appsec-verifier[browser]`, Google Chrome, a display and APPSEC_VERIFIER_BROWSER_TESTS=1, plus
the targets, each started by hand and skipped when its variable is not set:

- APPSEC_VERIFIER_JUICE_SHOP, the URL of OWASP Juice Shop, e.g.
  `docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop` and http://localhost:3000. Its page keeps a
  bearer token in local storage and in a cookie.
- APPSEC_VERIFIER_KEYCLOAK, the URL of a Keycloak, with its administrator in APPSEC_VERIFIER_KEYCLOAK_ADMIN and
  APPSEC_VERIFIER_KEYCLOAK_ADMIN_PASSWORD, e.g. `docker run --rm -p 127.0.0.1:8080:8080
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=... quay.io/keycloak/keycloak start-dev`.
  The test adds a realm of its own with one user and removes it afterwards, and serves two applications on
  localhost that sign in through it: one that keeps a session cookie of its own after the sign-in, and a page
  that sends the access token as a bearer token.

Test code plays the operator inside the sign-in window and fills the login form as a person would; the
Verifier's code only opens the window and takes the session. Run outside the Bash sandbox: Chrome needs the
display and the network to the targets.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import pytest

pytest.importorskip("playwright.sync_api")
if os.environ.get("APPSEC_VERIFIER_BROWSER_TESTS") != "1":
    pytest.skip("set APPSEC_VERIFIER_BROWSER_TESTS=1 to start Google Chrome", allow_module_level=True)

from appsec_verifier.auth import browser_login  # noqa: E402
from appsec_verifier.auth.browser_login import BrowserSignIn  # noqa: E402


class _Page:
    """The sign-in window's page, where the operator acts once the Verifier waits for Enter."""

    def __init__(self, page, act, done):
        self._page, self._act, self._done = page, act, done

    def wait_for_timeout(self, ms):
        if not self._done.is_set():
            try:
                self._act(self._page)
            finally:
                self._done.set()
        return self._page.wait_for_timeout(ms)

    def __getattr__(self, name):
        return getattr(self._page, name)


class _Context:
    def __init__(self, context, act, done):
        self._context, self._act, self._done, self._page = context, act, done, None

    def new_page(self):
        self._page = _Page(self._context.new_page(), self._act, self._done)
        return self._page

    @property
    def pages(self):
        return [self._page] if self._page else []

    def __getattr__(self, name):
        return getattr(self._context, name)


class _Browser:
    def __init__(self, browser, act, done):
        self._browser, self._act, self._done = browser, act, done

    def new_context(self, **options):
        return _Context(self._browser.new_context(**options), self._act, self._done)

    def __getattr__(self, name):
        return getattr(self._browser, name)


def operated(act):
    """A launcher whose sign-in window an operator uses: `act(page)` signs in, then Enter is pressed."""
    done = threading.Event()

    def launch(headless, proxy):
        playwright, browser = browser_login._launch(headless, proxy)
        return (playwright, browser) if headless else (playwright, _Browser(browser, act, done))

    def enter(prompt):
        assert done.wait(120), "the operator did not finish signing in"

    return launch, enter


# ── Juice Shop: a bearer token the page sends, and a cookie ──────────────────────

JUICE = os.environ.get("APPSEC_VERIFIER_JUICE_SHOP", "").rstrip("/")


def _juice_sign_in(email, password):
    def act(page):
        page.goto(JUICE + "/#/login")
        for name in ("Close Welcome Banner", "dismiss cookie message"):
            try:
                page.get_by_label(name).click(timeout=3000)
            except Exception:  # noqa: BLE001 - the banner was not shown
                pass
        page.fill("#email", email)
        page.fill("#password", password)
        page.click("#loginButton")
        page.wait_for_url("**/#/search", timeout=20000)
        page.wait_for_timeout(1500)
    return act


@pytest.mark.skipif(not JUICE, reason="set APPSEC_VERIFIER_JUICE_SHOP to the URL of a Juice Shop")
def test_juice_shop_signed_in_in_the_browser_and_renewed_headless():
    # Juice Shop's own demo account of its published test data.
    launch, enter = operated(_juice_sign_in("jim@juice-sh.op", "ncc-1701"))
    browser = BrowserSignIn(JUICE + "/", launch=launch)
    captured = browser.sign_in("account-1", say=print, enter=enter)
    assert captured.headers["Authorization"].startswith("Bearer ") and "token=" in captured.headers["Cookie"]
    assert captured.check_url and captured.check_url.startswith(JUICE + "/") and captured.expires_at
    me = httpx.get(JUICE + "/rest/user/whoami", headers=captured.headers).json()
    assert me["user"]["email"] == "jim@juice-sh.op"
    renewed = browser.renew("account-1", stale={"Authorization": "Bearer rejected"})
    assert renewed.headers["Authorization"].startswith("Bearer ")
    me = httpx.get(JUICE + "/rest/user/whoami", headers=renewed.headers).json()
    assert me["user"]["email"] == "jim@juice-sh.op"


# ── Keycloak: an application with its own session cookie, and a page with a bearer token ─────────────────

KEYCLOAK = os.environ.get("APPSEC_VERIFIER_KEYCLOAK", "").rstrip("/")
ADMIN = os.environ.get("APPSEC_VERIFIER_KEYCLOAK_ADMIN", "")
ADMIN_PASSWORD = os.environ.get("APPSEC_VERIFIER_KEYCLOAK_ADMIN_PASSWORD", "")
_SPA = """<!doctype html><meta charset=utf-8><p id=who>signing in</p><script>
const oidc = OIDC, client = 'app', redirect = location.origin + '/spa/';
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g, '-').replace(/\\//g, '_')
  .replace(/=+$/, '');
async function main() {
  const q = new URLSearchParams(location.search);
  if (q.get('code')) {
    const body = new URLSearchParams({grant_type: 'authorization_code', code: q.get('code'), redirect_uri: redirect,
                                      client_id: client, code_verifier: sessionStorage.getItem('verifier')});
    const answer = await fetch(oidc + '/token', {method: 'POST', body});
    sessionStorage.setItem('token', (await answer.json()).access_token);
    history.replaceState(null, '', '/spa/');
  }
  const token = sessionStorage.getItem('token');
  if (!token) {
    const verifier = b64(crypto.getRandomValues(new Uint8Array(32)));
    sessionStorage.setItem('verifier', verifier);
    const challenge = b64(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
    location = oidc + '/auth?' + new URLSearchParams({response_type: 'code', client_id: client, scope: 'openid',
      redirect_uri: redirect, state: b64(crypto.getRandomValues(new Uint8Array(16))), code_challenge: challenge,
      code_challenge_method: 'S256'});
    return;
  }
  const me = await fetch('/spa/api/me', {headers: {Authorization: 'Bearer ' + token}});
  document.getElementById('who').textContent = me.ok ? 'signed in as ' + (await me.json()).user : 'rejected';
}
main();
</script>"""


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Apps:
    """Two applications behind the Keycloak realm: /cookie/ signs in on the server and keeps a session cookie of its
    own; /spa/ is a page that signs in itself and sends the access token as a bearer token to /spa/api/me."""

    def __init__(self):
        self.sessions: dict[str, str] = {}       # the cookie application's sessions: id -> user
        self.pending: dict[str, str] = {}        # state -> PKCE verifier
        self.base = self.oidc = ""

    def user(self, token: str) -> str | None:
        answer = httpx.get(self.oidc + "/userinfo", headers={"Authorization": f"Bearer {token}"})
        return answer.json().get("preferred_username") if answer.status_code == 200 else None

    def handler(apps):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def send(self, status, body=b"", headers=()):
                self.send_response(status)
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                parts = urlsplit(self.path)
                query = {key: values[0] for key, values in parse_qs(parts.query).items()}
                sent = (self.headers.get("Cookie") or "").split(";")
                cookies = dict(c.strip().split("=", 1) for c in sent if "=" in c)
                signed_in = apps.sessions.get(cookies.get("app_session", ""))
                if parts.path == "/cookie/" and signed_in:
                    page = f"<p>signed in as {signed_in}</p><script>fetch('/cookie/api/me')</script>"
                    return self.send(200, page.encode(), [("Content-Type", "text/html")])
                if parts.path == "/cookie/":
                    verifier, state = secrets.token_urlsafe(48), secrets.token_urlsafe(16)
                    apps.pending[state] = verifier
                    url = apps.oidc + "/auth?" + urlencode({
                        "response_type": "code", "client_id": "app", "scope": "openid", "state": state,
                        "redirect_uri": apps.base + "/cookie/callback", "code_challenge_method": "S256",
                        "code_challenge": _b64(hashlib.sha256(verifier.encode()).digest())})
                    return self.send(302, headers=[("Location", url)])
                if parts.path == "/cookie/callback":
                    answer = httpx.post(apps.oidc + "/token", data={
                        "grant_type": "authorization_code", "code": query.get("code", ""), "client_id": "app",
                        "redirect_uri": apps.base + "/cookie/callback",
                        "code_verifier": apps.pending.pop(query.get("state", ""), "")})
                    user = apps.user(answer.json().get("access_token", ""))
                    if not user:
                        return self.send(403)
                    sid = secrets.token_urlsafe(24)
                    apps.sessions[sid] = user
                    return self.send(302, headers=[("Location", "/cookie/"),
                                                   ("Set-Cookie", f"app_session={sid}; HttpOnly; Path=/cookie/")])
                if parts.path == "/cookie/api/me":
                    return self.send(200 if signed_in else 401, json.dumps({"user": signed_in}).encode(),
                                     [("Content-Type", "application/json")])
                if parts.path == "/spa/":
                    page = _SPA.replace("OIDC", json.dumps(apps.oidc))
                    return self.send(200, page.encode(), [("Content-Type", "text/html")])
                if parts.path == "/spa/api/me":
                    auth = self.headers.get("Authorization") or ""
                    user = apps.user(auth[7:]) if auth.startswith("Bearer ") else None
                    return self.send(200 if user else 401, json.dumps({"user": user}).encode(),
                                     [("Content-Type", "application/json")])
                return self.send(404)

        return Handler


@pytest.fixture(scope="module")
def sso():
    if not (KEYCLOAK and ADMIN and ADMIN_PASSWORD):
        pytest.skip("set APPSEC_VERIFIER_KEYCLOAK and its administrator to sign in through Keycloak")
    apps = Apps()
    server = ThreadingHTTPServer(("127.0.0.1", 0), apps.handler())
    threading.Thread(target=server.serve_forever, daemon=True).start()
    apps.base = f"http://localhost:{server.server_address[1]}"
    realm, password = "verifier-" + secrets.token_hex(4), secrets.token_urlsafe(18)

    def admin(method, path, **kw):
        token = httpx.post(KEYCLOAK + "/realms/master/protocol/openid-connect/token", data={
            "grant_type": "password", "client_id": "admin-cli", "username": ADMIN, "password": ADMIN_PASSWORD})
        answer = httpx.request(method, KEYCLOAK + "/admin/realms" + path, timeout=30, **kw,
                               headers={"Authorization": f"Bearer {token.json()['access_token']}"})
        answer.raise_for_status()
        return answer

    admin("POST", "", json={"realm": realm, "enabled": True})
    try:
        admin("POST", f"/{realm}/clients", json={
            "clientId": "app", "publicClient": True, "standardFlowEnabled": True, "webOrigins": ["+"],
            "redirectUris": [apps.base + "/*"], "attributes": {"pkce.code.challenge.method": "S256"}})
        admin("POST", f"/{realm}/users", json={
            "username": "alice", "enabled": True, "email": "alice@example.test", "emailVerified": True,
            "firstName": "Alice", "lastName": "Tester",
            "credentials": [{"type": "password", "value": password, "temporary": False}]})
        apps.oidc = f"{KEYCLOAK}/realms/{realm}/protocol/openid-connect"
        user_id = admin("GET", f"/{realm}/users", params={"username": "alice"}).json()[0]["id"]
        yield type("SSO", (), {"apps": apps, "base": apps.base, "password": password,
                               "log_out": lambda: admin("POST", f"/{realm}/users/{user_id}/logout")})
    finally:
        admin("DELETE", f"/{realm}")
        server.shutdown()


def _keycloak_sign_in(password):
    def act(page):
        page.wait_for_selector("#username", timeout=30000)
        page.fill("#username", "alice")
        page.fill("#password", password)
        page.click("#kc-login")
        page.wait_for_selector("text=signed in as alice", timeout=30000)
        page.wait_for_timeout(500)
    return act


def test_an_application_with_its_own_session_cookie_after_the_sso_sign_in(sso):
    launch, enter = operated(_keycloak_sign_in(sso.password))
    browser = BrowserSignIn(sso.base + "/cookie/", launch=launch)
    captured = browser.sign_in("account-1", say=print, enter=enter)
    assert set(captured.headers) == {"Cookie"} and captured.headers["Cookie"].startswith("app_session=")
    assert ";" not in captured.headers["Cookie"]          # none of Keycloak's cookies, though on the same host
    me = sso.base + "/cookie/api/me"
    assert httpx.get(me, headers=captured.headers).json() == {"user": "alice"}
    sso.apps.sessions.clear()                             # the application ends its sessions; the SSO session lasts
    assert httpx.get(me, headers=captured.headers).status_code == 401
    renewed = browser.renew("account-1", stale=captured.headers)
    assert renewed.headers["Cookie"] != captured.headers["Cookie"]
    assert httpx.get(me, headers=renewed.headers).json() == {"user": "alice"}
    sso.apps.sessions.clear()
    sso.log_out()                                         # now only a new sign-in could help
    with pytest.raises(browser_login.AuthError, match="sent the browser to another site"):
        browser.renew("account-1", stale=renewed.headers)


def test_a_page_that_sends_the_access_token_as_a_bearer_token(sso):
    launch, enter = operated(_keycloak_sign_in(sso.password))
    browser = BrowserSignIn(sso.base + "/spa/", launch=launch)
    captured = browser.sign_in("account-1", say=print, enter=enter)
    assert set(captured.headers) == {"Authorization"} and captured.check_url == sso.base + "/spa/api/me"
    me = sso.base + "/spa/api/me"
    assert httpx.get(me, headers=captured.headers).json() == {"user": "alice"}
    renewed = browser.renew("account-1", stale=captured.headers)       # session storage is gone: SSO signs in again
    assert renewed.headers["Authorization"] != captured.headers["Authorization"]
    assert httpx.get(me, headers=renewed.headers).json() == {"user": "alice"}
