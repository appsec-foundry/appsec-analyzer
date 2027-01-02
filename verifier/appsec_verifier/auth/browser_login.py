"""The operator's own sign-in in a browser the Verifier opens (VER-028, VER-069, VER-083).

For each role the Verifier starts Google Chrome at the target URL with a fresh,
non-persistent browser context, so the identity provider asks again and a
second role is really another account. The operator signs in there by hand,
with every step, identity provider and second factor the login needs, and
presses Enter in the terminal. Then the Verifier takes the session the browser
would send to the target origin: the cookies of the target-origin URLs the page
requested, and the Authorization header of the last request the page sent to
the target origin that carried one. Nothing else leaves the browser: no request
body, no form field, no input event, no other site's cookie or header, and the
sign-in is never recorded (no HAR, trace, video, screenshot or console capture).
Service workers are blocked, so every request of the page is seen.

The browser state of a sign-in (cookies and storage of every site it touched,
the identity provider's included) stays in this process, in memory, only to
renew the session: at a known expiry or after a 401, the target URL is opened
again, headless, in a new context with that state and the same user agent, and
the session is taken the same way. A renewal that ends on another site or on a
page with a password field, or that yields no session or after a 401 the same
one, fails and drops the state; the role is then unavailable for the rest of
the run (VER-028). The state is never written to disk or sent anywhere.

The browser's requests are the operator's own sign-in: they do not pass the
ScopeGuard, the run's limits or safe mode, like the login program's (VER-040,
VER-069). It is not the proof browser (tools/browser.py), which has no network:
it reaches the target and the identity provider, through the scope's proxy where
one is declared, with Chrome's sandbox on.

Each sign-in and renewal starts its own Playwright and Chrome in a thread of its
own, because Playwright objects belong to the thread that made them and the
proof browser or a finding tested at the same time may hold another. Launching
Chrome, the terminal and the clock are injected, so the flow is testable
without Chrome.
"""

from __future__ import annotations

import os
import sys
import threading
from collections import deque
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from ..tools.http import same_origin
from .interactive import _plain
from .program import _COOKIE_NAME, _COOKIE_VALUE
from .sessions import AuthError, _bearer_token, header_problem, jwt_claims, secret_cookie

START_S = 90                  # Chrome's start and the first page, and the capture after Enter
RENEW_S = 90                  # a whole renewal
LOAD_MS = 30_000              # one page load
SETTLE_MS = 10_000            # network quiet after a renewal's page load
_SEEN = 300                   # requests to the target origin kept for the capture
_HEADER_TRIES = 60            # requests whose headers are read back for an Authorization header
_CHECK_TRIES = 30             # requests looked at for the pre-flight check URL
_COOKIE_URLS = 50
_CONTEXT = {"accept_downloads": False, "service_workers": "block"}
# A query parameter by these names can carry a credential or a one-time code; such a URL is no check URL.
_CREDENTIAL_PARAMS = ("code", "state", "token", "ticket", "saml", "session", "assertion", "password", "secret",
                      "key", "auth", "nonce")


@dataclass
class Captured:
    headers: dict
    expires_at: float | None = None      # the earliest expiry of a session cookie or the bearer token, when known
    check_url: str | None = None         # a GET the page sent and the target accepted, for the pre-flight check


def unavailable() -> str | None:
    """Why the sign-in browser cannot open here, or None: Playwright, Google Chrome and a display."""
    from ..tools.browser import CONTAINER_MARKER, _chrome_binary, _playwright_install_command

    try:
        import playwright.sync_api  # noqa: F401
    except ImportError:
        if os.environ.get(CONTAINER_MARKER):     # installing it there cannot help
            return "the container image has no browser"
        return f"Playwright is not installed; run `{_playwright_install_command()}`"
    if sys.platform.startswith("linux"):
        if _chrome_binary() is None:
            return "Google Chrome (google-chrome) was not found on PATH"
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            return "there is no display for the sign-in window (neither DISPLAY nor WAYLAND_DISPLAY is set)"
    return None


def proxy_settings(scope: dict, env) -> dict | None:
    """The scope's proxy for Chrome (VER-029), with its credentials from the environment, or None."""
    proxy = (scope or {}).get("proxy") or {}
    if not proxy.get("url"):
        return None
    settings = {"server": proxy["url"]}
    if proxy.get("no_proxy"):
        settings["bypass"] = ",".join(proxy["no_proxy"])
    user, password = env.get(proxy.get("username_env") or ""), env.get(proxy.get("password_env") or "")
    if user and password:
        settings.update(username=user, password=password)
    return settings


def _launch(headless: bool, proxy: dict | None):
    from playwright.sync_api import sync_playwright

    playwright = sync_playwright().start()
    try:
        browser = playwright.chromium.launch(channel="chrome", headless=headless, chromium_sandbox=True,
                                             **({"proxy": proxy} if proxy else {}))
    except Exception:
        playwright.stop()
        raise
    return playwright, browser


class BrowserSignIn:
    """The sign-ins of one run, and the browser state that renews them, in memory only."""

    def __init__(self, target: str, *, proxy: dict | None = None, launch=None):
        self._target = target
        self._proxy = proxy
        self._launch = launch or _launch
        self._states: dict[str, tuple[dict, str | None]] = {}     # role -> (storage state, user agent)

    def has_state(self, role: str) -> bool:
        return role in self._states

    def web_storage(self, role: str, origin: str) -> list[tuple[str, str, str]]:
        """VER-083: the localStorage the operator's sign-in left for `origin`, as (area, name, value), to seed
        the proof browser so a single-page application renders as the signed-in account. Only the target origin's
        storage is returned (VER-018); session storage is not part of a stored browser state."""
        entry = self._states.get(role)
        if not entry:
            return []
        state, _ = entry
        out: list[tuple[str, str, str]] = []
        for site in state.get("origins", []) or []:
            if not same_origin(str(site.get("origin") or ""), origin):
                continue
            for item in site.get("localStorage", []) or []:
                name, value = str(item.get("name") or ""), str(item.get("value") or "")
                if name and value:
                    out.append(("localStorage", name, value))
        return out

    def sign_in(self, role: str, *, say, enter) -> Captured:
        """Open Chrome at the target URL for `role`, wait for the operator's Enter, and take the session."""
        ready, go, cancel = threading.Event(), threading.Event(), threading.Event()
        box: dict = {}

        def work():
            playwright, browser = self._launch(False, self._proxy)
            context = None
            try:
                context = browser.new_context(**_CONTEXT, no_viewport=True)
                seen = self._watch(context)
                page = context.new_page()
                try:
                    page.goto(self._target, timeout=LOAD_MS)
                except Exception:        # noqa: BLE001 - the operator can still reach the login in the window
                    pass
                ready.set()
                while not go.is_set():
                    _pump(context, go)
                if cancel.is_set():
                    return None
                try:
                    captured = _capture(context, list(seen), self._target)
                    state = context.storage_state(indexed_db=True)
                except Exception as exc:  # noqa: BLE001 - the window was closed before Enter
                    raise AuthError("browser: the sign-in window was closed before Enter was pressed") from exc
                return captured, state, _user_agent(seen)
            finally:
                _close(context, browser, playwright)

        thread = _start(work, box, ready)
        if not ready.wait(START_S) or "error" in box:
            go.set()
            cancel.set()
            raise _failure(box, "the sign-in browser did not start")
        say(f"Sign in as {_plain(role)} in the Chrome window that opened at {_plain(self._target)}. "
            "When the application shows you signed in, press Enter here.")
        try:
            enter(f"{_plain(role)} signed in? Press Enter: ")
        except BaseException as exc:
            cancel.set()
            go.set()
            if isinstance(exc, EOFError):
                raise AuthError("browser: no Enter from the terminal, so no session was taken") from None
            raise
        go.set()
        thread.join(START_S)
        if thread.is_alive() or "error" in box:
            raise _failure(box, "the session could not be taken from the browser in time")
        captured, state, agent = box["result"]
        if not captured.headers:
            raise AuthError("browser: the browser holds no cookie for the target and sent it no Authorization "
                            "header; sign in until the application shows you signed in, then press Enter")
        self._states[role] = (state, agent)
        return captured

    def renew(self, role: str, *, stale: dict | None = None) -> Captured:
        """Open the target URL headless with `role`'s browser state and take the session again. Fails, and drops the
        state, when the target asks for a sign-in again or yields no session, or after a 401 (`stale`, the
        rejected session) the same one."""
        state, agent = self._states.pop(role, (None, None))
        if state is None:
            raise AuthError("browser: there is no sign-in to renew")
        box: dict = {}

        def work():
            playwright, browser = self._launch(True, self._proxy)
            context = None
            try:
                context = browser.new_context(**_CONTEXT, storage_state=state,
                                              **({"user_agent": agent} if agent else {}))
                seen = self._watch(context)
                page = context.new_page()
                page.goto(self._target, timeout=LOAD_MS)
                try:
                    page.wait_for_load_state("networkidle", timeout=SETTLE_MS)
                except Exception:        # noqa: BLE001 - a page that keeps polling never goes quiet
                    pass
                if not same_origin(page.url, self._target):
                    return "the target sent the browser to another site to sign in"
                if page.locator("input[type=password]:visible").count():
                    return "the target shows a login form"
                return _capture(context, list(seen), self._target), context.storage_state(indexed_db=True)
            finally:
                _close(context, browser, playwright)

        thread = _start(work, box)
        thread.join(RENEW_S)
        if thread.is_alive() or "error" in box:
            raise _failure(box, "renewing the session did not finish in time", renewal=True)
        if isinstance(box["result"], str):
            raise AuthError(f"browser: renewing the session failed: {box['result']}; a new sign-in needs a person")
        captured, state = box["result"]
        if not captured.headers or captured.headers == stale:
            raise AuthError("browser: renewing the session yielded "
                            + ("the rejected session again" if captured.headers else "no session")
                            + "; a new sign-in needs a person")
        self._states[role] = (state, agent)
        return captured

    def _watch(self, context) -> deque:
        """Requests the pages send to the target origin, the latest last; only these are read back later."""
        seen: deque = deque(maxlen=_SEEN)
        context.on("request", lambda request: seen.append(request) if same_origin(request.url, self._target) else None)
        return seen


def _start(work, box: dict, ready: threading.Event | None = None) -> threading.Thread:
    def run():
        try:
            box["result"] = work()
        except BaseException as exc:  # noqa: BLE001 - reported by the caller's thread
            box["error"] = exc
        finally:
            if ready is not None:
                ready.set()

    thread = threading.Thread(target=run, name="appsec-verifier-sign-in", daemon=True)
    thread.start()
    return thread


def _failure(box: dict, timeout: str, *, renewal: bool = False) -> AuthError:
    error = box.get("error")
    if isinstance(error, AuthError):
        return error
    cause = f"the browser failed ({type(error).__name__})" if error is not None else timeout
    return AuthError(f"browser: {cause}" + ("; a new sign-in needs a person" if renewal else ""))


def _pump(context, go: threading.Event) -> None:
    """Let Playwright deliver the page's events while the operator signs in."""
    pages = [page for page in context.pages if not page.is_closed()]
    try:
        if pages:
            pages[0].wait_for_timeout(250)
            return
    except Exception:  # noqa: BLE001 - the window was closed; nothing left to watch
        pass
    go.wait(0.25)


def _close(context, browser, playwright) -> None:
    for close in (getattr(context, "close", None), browser.close, playwright.stop):
        if close is None:
            continue
        try:
            close()
        except Exception:  # noqa: BLE001 - already closed by the operator
            pass


def _capture(context, requests: list, target: str) -> Captured:
    """The session the browser sends to `target`'s origin: its cookies for the URLs the page requested there, the
    Authorization header of the last request there that carried one, their earliest expiry, and a check URL."""
    urls = list(dict.fromkeys([target, *(request.url for request in reversed(requests))]))[:_COOKIE_URLS]
    cookies, expiries = {}, []
    for cookie in sorted(context.cookies(urls), key=lambda c: -len(c.get("path") or "/")):   # most specific first
        name, value = str(cookie.get("name") or ""), str(cookie.get("value") or "")
        if name in cookies or not _COOKIE_NAME.match(name) or not _COOKIE_VALUE.match(value) or not value:
            continue
        cookies[name] = value
        expires = cookie.get("expires")
        if isinstance(expires, int | float) and expires > 0 and secret_cookie(name, value):
            expiries.append(float(expires))
    authorization = None
    for request in requests[::-1][:_HEADER_TRIES]:
        value = _header(request, "authorization")
        if value:
            authorization = value.strip()
            break
    headers = {}
    if cookies:
        headers["Cookie"] = "; ".join(f"{name}={value}" for name, value in cookies.items())
    if authorization:
        headers["Authorization"] = authorization
    for name, value in headers.items():
        if problem := header_problem(name, value):
            raise AuthError(f"browser: {problem}")
    exp = (jwt_claims(_bearer_token(headers) or "") or {}).get("exp")
    if isinstance(exp, int | float) and not isinstance(exp, bool):
        expiries.append(float(exp))
    return Captured(headers, min(expiries) if expiries else None, _check_url(requests, authorization))


def _check_url(requests: list, authorization: str | None) -> str | None:
    """The last GET of a page, script or fetch to the target origin that was answered 2xx and has no credential in
    its query, preferring one that carried the session's Authorization header; None when there is none."""
    candidates = [request for request in requests[::-1][:_CHECK_TRIES]
                  if request.method == "GET" and request.resource_type in ("document", "xhr", "fetch")
                  and not _credential_query(request.url) and _accepted(request)]
    if authorization:
        carried = [request for request in candidates
                   if (_header(request, "authorization") or "").strip() == authorization]
        candidates = carried or candidates
    return candidates[0].url if candidates else None


def _accepted(request) -> bool:
    try:
        response = request.existing_response      # never waits for an answer still on its way
    except Exception:  # noqa: BLE001
        return False
    return response is not None and 200 <= response.status < 300


def _header(request, name: str) -> str | None:
    try:
        return request.header_value(name)
    except Exception:  # noqa: BLE001 - a request the browser dropped
        return None


def _user_agent(requests) -> str | None:
    for request in reversed(requests):
        agent = (getattr(request, "headers", None) or {}).get("user-agent")
        if agent and "HeadlessChrome" not in agent:
            return agent
    return None


def _credential_query(url: str) -> bool:
    names = [name.lower() for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
    return any(word in name for name in names for word in _CREDENTIAL_PARAMS)

