"""A form login's token goes out as a browser client of the target keeps it (VER-028, VER-041): as
`Authorization: Bearer` and as a cookie named after the JSON member that held it, or as the identity's
`token_cookie`, unless that is false; the cookies set during the login come with it. The cookie carries the
session like the header: masked wherever a value is recorded (VER-016), never sent to another origin (VER-018),
and replaced with the header when the session is renewed. Offline."""

from __future__ import annotations

import httpx
import pytest

from appsec_verifier.auth import SessionManager
from appsec_verifier.auth.sessions import AuthError, token_session
from appsec_verifier.limits import Limits, RunBudget
from appsec_verifier.scope import ScopeGuard
from appsec_verifier.tools import GuardedHttpClient

URL = "http://localhost:3000"
LOGIN = URL + "/rest/user/login"
JWT = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.c2ln"     # a token as Juice Shop issues one, not a real one


def _ident(**auth):
    return {"role": "account-1", "method": "form",
            "auth": {"login_url": LOGIN, "username_field": "email", "username_env": "U", "password_env": "P", **auth}}


def _json_login(answer: dict, cookies=(), page=None):
    """A JSON login: GET of the login URL answers without a form, POST answers `answer`, setting `cookies`."""
    calls = []

    def target(method, url, headers, **kw):
        calls.append((method, url, dict(headers), kw))
        if method == "GET":
            return page or httpx.Response(404, json={"error": "not found"})
        return httpx.Response(200, json=answer, headers=[("set-cookie", c) for c in cookies])

    target.calls = calls
    return target


def _manager(target, *identities, scope=None):
    guard = ScopeGuard(scope or {"base_url": URL})
    http = GuardedHttpClient(guard, RunBudget(Limits(rate_rps=0)), target)
    return SessionManager(list(identities or [_ident()]), http, env={"U": "jim@juice-sh.op", "P": "pw-1"}), http


def test_a_juice_shop_token_is_sent_as_header_and_as_cookie_token():
    sessions, _ = _manager(_json_login({"authentication": {"token": JWT, "bid": 1}}))
    assert sessions.headers_for("account-1") == {"Authorization": f"Bearer {JWT}", "Cookie": f"token={JWT}"}


@pytest.mark.parametrize("member", ["access_token", "token", "id_token", "jwt", "auth_token", "session_token",
                                    "bearer_token", "jwt_token", "accessToken", "authToken", "Auth-Token"])
def test_the_cookie_is_named_after_the_member_that_held_the_token(member):
    sessions, _ = _manager(_json_login({member: JWT}))
    assert sessions.headers_for("account-1")["Cookie"] == f"{member}={JWT}"


def test_the_session_token_is_taken_whatever_stands_beside_it():
    others = {"status": "success", "refreshToken": "r3fr3sh", "csrf_token": "c5rf", "message": "Logged in."}
    sessions, _ = _manager(_json_login({**others, "auth_token": JWT}))
    assert sessions.headers_for("account-1") == {"Authorization": f"Bearer {JWT}", "Cookie": f"auth_token={JWT}"}
    sessions, _ = _manager(_json_login({"auth_token": "0th3r", "accessToken": JWT}))
    assert sessions.headers_for("account-1")["Authorization"] == f"Bearer {JWT}"      # the preferred name wins


@pytest.mark.parametrize("answer", [
    {"status": "fail", "message": "Password is not correct for the given username."},     # a refusal with 200
    {"auth_token": None}, {"auth_token": ""},
    {"csrf_token": JWT}, {"refresh_token": JWT}, {"resetToken": JWT}, {"device_token": JWT}])
def test_an_answer_without_a_session_token_is_no_login(answer):
    sessions, _ = _manager(_json_login(answer))
    with pytest.raises(AuthError, match="did not return a recognisable token"):
        sessions.headers_for("account-1")


def test_a_failed_login_names_the_fields_of_the_answer_but_no_value():
    sessions, _ = _manager(_json_login({"status": "s3cr3t", "data": {"ticket": "0paque"}, "refresh_token": JWT}))
    with pytest.raises(AuthError) as error:
        sessions.headers_for("account-1")
    assert "the fields of its answer are status, refresh_token, data.ticket" in str(error.value)
    assert not any(value in str(error.value) for value in ("s3cr3t", "0paque", JWT))


def test_a_bare_token_is_sent_as_the_header_only():
    sessions, _ = _manager(_json_login(JWT))
    assert sessions.headers_for("account-1") == {"Authorization": f"Bearer {JWT}"}


def test_token_field_names_the_member_that_holds_the_token():
    sessions, _ = _manager(_json_login({"token": "0th3r", "data": {"ticket": JWT}}), _ident(token_field="data.ticket"))
    assert sessions.headers_for("account-1") == {"Authorization": f"Bearer {JWT}", "Cookie": f"ticket={JWT}"}


def test_a_login_without_the_named_field_fails_even_where_another_token_or_a_cookie_came():
    form = "<form method='post'><input name='email'><input type='password' name='password'></form>"
    page = httpx.Response(200, headers=[("content-type", "text/html")], text=form)
    for served in (None, page):
        target = _json_login({"token": JWT}, cookies=["sid=s3ss10n7"], page=served)
        sessions, _ = _manager(target, _ident(token_field="data.ticket"))
        with pytest.raises(AuthError, match="a token in the field data.ticket .*fields of its answer are token$"):
            sessions.headers_for("account-1")


def test_token_field_is_checked_in_the_identities_file(tmp_path):
    assert _checked(tmp_path, {**_ident()["auth"], "token_field": "data.ticket"}) == []
    assert _checked(tmp_path, {**_ident()["auth"], "token_field": "with space"})
    assert _checked(tmp_path, {"token_env": "T", "token_field": "token"}, method="bearer") == [
        "account-1: token_field applies only to method form"]


def test_token_cookie_names_another_cookie():
    sessions, _ = _manager(_json_login({"authentication": {"token": JWT}}), _ident(token_cookie="auth"))
    assert sessions.headers_for("account-1")["Cookie"] == f"auth={JWT}"


def test_token_cookie_false_sends_the_header_only():
    sessions, _ = _manager(_json_login({"authentication": {"token": JWT}}), _ident(token_cookie=False))
    assert sessions.headers_for("account-1") == {"Authorization": f"Bearer {JWT}"}


@pytest.mark.parametrize("token", ['a "quoted" token', "a,b", "semi;colon", "back\\slash"])
def test_a_token_that_cannot_be_a_cookie_value_is_sent_as_the_header_only(token):
    session = token_session(token, "token", {}, {})
    assert session.headers == {"Authorization": f"Bearer {token}"}


def test_the_cookies_the_login_answer_sets_come_with_the_token():
    target = _json_login({"authentication": {"token": JWT}}, cookies=["lang=en; Path=/", "sid=s3ss10n7; HttpOnly"])
    sessions, _ = _manager(target)
    assert sessions.headers_for("account-1")["Cookie"] == f"lang=en; sid=s3ss10n7; token={JWT}"


def test_a_cookie_the_login_sets_under_that_name_keeps_the_targets_value():
    target = _json_login({"token": JWT}, cookies=["token=s3rv3rv4lu3; Path=/"])
    sessions, _ = _manager(target)
    assert sessions.headers_for("account-1")["Cookie"] == "token=s3rv3rv4lu3"


def test_the_login_request_itself_is_unchanged():
    target = _json_login({"authentication": {"token": JWT}}, cookies=["sid=s3ss10n7"])
    sessions, _ = _manager(target)
    sessions.headers_for("account-1")
    (_, _, _, _), (method, url, headers, kw) = target.calls
    assert (method, url, kw["json"]) == ("POST", LOGIN, {"email": "jim@juice-sh.op", "password": "pw-1"})
    assert "Cookie" not in headers and "Authorization" not in headers


def test_an_html_login_form_that_returns_a_token_keeps_its_cookies_too():
    form = ("<form method='post'><input name='username'><input type='password' name='password'>"
            "<input type='submit' name='go'></form>")

    def target(method, url, headers, **kw):
        if method == "GET":
            return httpx.Response(200, headers=[("content-type", "text/html"), ("set-cookie", "csrf=c5rf70k3n")],
                                  text=form)
        return httpx.Response(200, json={"access_token": JWT}, headers=[("set-cookie", "sid=s3ss10n7")])

    sessions, _ = _manager(target, _ident(username_field="username"))
    assert sessions.headers_for("account-1") == {"Authorization": f"Bearer {JWT}",
                                                 "Cookie": f"csrf=c5rf70k3n; sid=s3ss10n7; access_token={JWT}"}


def test_the_token_cookie_is_masked_like_the_header():
    sessions, _ = _manager(_json_login({"authentication": {"token": JWT}}))
    headers = sessions.headers_for("account-1")
    recorded = f"Cookie: {headers['Cookie']}\nAuthorization: {headers['Authorization']}\n?token={JWT}"
    for text in (sessions.redact(recorded), sessions.redact_model(recorded)):
        assert JWT not in text and "[account-1 session]" in text


def test_the_token_cookie_is_not_sent_to_another_origin_after_a_redirect():
    other = "http://127.0.0.1:3001"
    sent = []

    def target(method, url, headers, **kw):
        if url == LOGIN:
            return httpx.Response(200, json={"authentication": {"token": JWT}}) if method == "POST" else \
                httpx.Response(404)
        sent.append((url, dict(headers)))
        if url.startswith(URL):
            return httpx.Response(302, headers={"location": other + "/landing"})
        return httpx.Response(200, text="ok")

    scope = {"base_url": URL, "hosts": ["localhost", "127.0.0.1"], "ports": [3000, 3001],
             "networks": ["127.0.0.0/8"]}
    sessions, http = _manager(target, scope=scope)
    http.request("GET", URL + "/rest/user/whoami", sessions.headers_for("account-1"), purpose="target")
    (_, first), (second_url, second) = sent
    assert first["Cookie"] == f"token={JWT}" and second_url.startswith(other)
    assert "Cookie" not in second and "Authorization" not in second


def test_a_renewed_session_replaces_header_and_cookie():
    tokens = iter([JWT, JWT + "2"])

    def target(method, url, headers, **kw):
        if method == "GET":
            return httpx.Response(404)
        return httpx.Response(200, json={"authentication": {"token": next(tokens)}})

    sessions, _ = _manager(target)
    sessions.headers_for("account-1")
    sessions.invalidate("account-1")
    assert sessions.headers_for("account-1") == {"Authorization": f"Bearer {JWT}2", "Cookie": f"token={JWT}2"}


def _checked(tmp_path, auth: dict, method="form"):
    import yaml

    from appsec_verifier import cli

    path = tmp_path / "identities.yaml"
    path.write_text(yaml.safe_dump({"identities": [{"role": "account-1", "method": method, "auth": auth}]}))
    return cli._check_identities(str(path), ScopeGuard({"base_url": URL}), {"U": "u", "P": "p", "T": "t"})[1]


@pytest.mark.parametrize("value", ["auth", False])
def test_an_identities_file_may_name_the_cookie_or_turn_it_off(tmp_path, value):
    assert _checked(tmp_path, {**_ident()["auth"], "token_cookie": value}) == []


@pytest.mark.parametrize("value", [True, "bad name", ""])
def test_an_invalid_token_cookie_is_refused(tmp_path, value):
    assert _checked(tmp_path, {**_ident()["auth"], "token_cookie": value})


def test_token_cookie_on_another_method_is_refused(tmp_path):
    assert _checked(tmp_path, {"token_env": "T", "token_cookie": "token"}, method="bearer") == [
        "account-1: token_cookie applies only to method form"]


def test_the_run_settings_name_the_identities_whose_token_goes_as_cookie():
    from appsec_verifier import cli

    identities = [_ident(), dict(_ident(token_cookie=False), role="account-2"), {"role": "anon", "method": "none"}]
    assert cli._token_cookie_note(identities) == ("account-1: a token the login returns is sent as Authorization "
                                                  "header and as cookie (token_cookie: false sends the header only)")
    assert cli._token_cookie_note(identities[1:]) is None
