"""Finding the session token in a login answer (VER-028): by known names at any level, then by content; no token
for another purpose, no guess among several, and a message that names fields but never a value (VER-016). Offline."""

from __future__ import annotations

import base64
import json

import httpx
import pytest

from appsec_verifier.auth.login_token import extract_token, missing_token


def _jwt(sub="x", **claims) -> str:
    parts = ({"alg": "HS256", "typ": "JWT"}, {"sub": sub, **claims})
    return ".".join(base64.urlsafe_b64encode(json.dumps(p).encode()).decode().rstrip("=") for p in parts) + ".c2ln"


HINT = "token_field in an identities file names the one that holds the token"
JWT, OTHER = _jwt("one"), _jwt("two")


def _found(answer, status=200):
    return extract_token(httpx.Response(status, json=answer))


@pytest.mark.parametrize("answer, member", [
    ({"status": "success", "message": "Successfully logged in.", "auth_token": "0paque"}, "auth_token"),
    ({"data": {"token": "0paque"}}, "token"),
    ({"user": {"name": "a", "token": "0paque"}}, "token"),
    ({"result": {"session": {"accessToken": "0paque", "refreshToken": "r3fr3sh"}}}, "accessToken"),
    ({"tokens": {"access": {"token": "0paque"}, "refresh": {"token": "r3fr3sh"}}}, "token"),
    ({"AuthenticationResult": {"IdToken": "1d", "AccessToken": "0paque", "RefreshToken": "r"}}, "AccessToken"),
    ({"items": [{"access_token": "0paque"}]}, "access_token"),
    ({"token": "Bearer 0paque"}, "token"),
    ({"token": "0paque", "data": {"access_token": "l0wer"}}, "token"),
])
def test_a_known_name_is_found_at_any_level(answer, member):
    assert _found(answer) == ("0paque", member)


@pytest.mark.parametrize("answer, member", [
    ({"credential": JWT, "message": "ok"}, "credential"),
    ({"refresh": OTHER, "access": JWT}, "access"),
    ({"data": {"ticket": f"Bearer {JWT}"}}, "ticket"),
    ({"a": JWT, "b": {"c": JWT}}, "a"),                                  # one token held twice is one token
    ({"first": JWT, "second": _jwt("two", type="refresh")}, "first"),    # the token says what it is
    (JWT, ""),
])
def test_a_jwt_is_found_whatever_its_member_is_called(answer, member):
    assert _found(answer) == (JWT, member)


def test_a_bare_token_as_plain_text_is_found():
    assert extract_token(httpx.Response(200, text=JWT + "\n")) == (JWT, "")


@pytest.mark.parametrize("answer", [
    {"refresh": JWT}, {"data": {"xsrf": JWT}}, {"tmpToken": JWT}, {"mfa": {"token": JWT}}, {"passwordReset": JWT},
    {"token": _jwt(typ="Refresh")}, {"access": _jwt(token_type="refresh")},
    {"errors": {"token": "required"}}, {"token": "is missing"}, {"token": True}, {"token": {"id": 1}},
    {"version": "1.2.3"}, {"credential": "0paque"}, "logged in", [], None])
def test_what_is_no_session_token_is_not_taken(answer):
    assert _found(answer) is None


@pytest.mark.parametrize("answer, fields", [
    ({"one": JWT, "two": OTHER}, "one, two"),
    ({"shop": {"token": "a"}, "forum": {"token": "b"}}, "shop.token, forum.token")])
def test_several_tokens_that_fit_equally_well_are_not_guessed_among(answer, fields):
    assert _found(answer) is None
    assert missing_token(httpx.Response(200, json=answer)) == \
        f"; it holds several possible tokens ({fields}) and none is preferred; {HINT}"


def test_a_refused_login_yields_no_token():
    assert _found({"token": JWT}, 401) is None
    assert missing_token(httpx.Response(401, json={"message": "no"})) == ""


def test_the_message_names_the_fields_and_no_value():
    answer = {"status": "s3cr3t", "data": {"ticket": "t1ck3t", "list": ["v4lue"]}, "refresh_token": JWT,
              "9f8e7d6c5b4a": "x", "with space\n": "x"}      # names that could be a value are left out
    text = missing_token(httpx.Response(200, json=answer))
    assert text == f"; the fields of its answer are status, refresh_token, data.ticket; {HINT}"


def test_a_long_or_deep_answer_stays_bounded():
    text = missing_token(httpx.Response(200, json={f"field{chr(97 + i)}": 1 for i in range(20)}))
    assert text.endswith(f"fieldl and 8 more; {HINT}")
    deep = {"token": "0paque"}
    for _ in range(50):
        deep = {"x": deep}
    assert _found(deep) is None


@pytest.mark.parametrize("answer, field, expected", [
    ({"data": {"ticket": "0paque"}, "token": JWT}, "data.ticket", ("0paque", "ticket")),
    ({"one": JWT, "two": OTHER}, "two", (OTHER, "two")),
    ({"device_token": "0paque"}, "device_token", ("0paque", "device_token")),      # the operator knows better
    ({"token": JWT}, "data.ticket", None), ({"data": {"ticket": ""}}, "data.ticket", None),
    ({"ticket": "0paque"}, "data.ticket", None)])
def test_a_named_field_is_the_only_one_taken(answer, field, expected):
    assert extract_token(httpx.Response(200, json=answer), field) == expected


def test_a_named_field_does_not_make_a_refused_login_a_session():
    assert extract_token(httpx.Response(401, json={"ticket": "0paque"}), "ticket") is None
