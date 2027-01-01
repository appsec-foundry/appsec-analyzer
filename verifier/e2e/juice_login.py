#!/usr/bin/env python3
"""Login program for Juice Shop (method: command, VER-040): the token as header and as cookie.

    python3 juice_login.py USER_VARIABLE PASSWORD_VARIABLE

Signs in at Juice Shop's JSON login (POST /rest/user/login) with the user name and the password from the two
environment variables and prints the session for the Verifier:

    {"headers": {"Authorization": "Bearer TOKEN"}, "cookies": {"token": "TOKEN"}}

Juice Shop's own browser client keeps the token as cookie `token`; most routes read the header, but
GET /rest/user/whoami reads only the cookie. The Verifier's own form login sends only the header, so this program
measures what the cookie is worth (session-cookie handover, 2026-12-13, step 1). The identity must allow both
headers (`headers: [Authorization, Cookie]`) and should name USER_VARIABLE as its `username_env`: the Verifier
recognises an account's own record by that user name (VER-067), as with --account. Juice Shop's URL comes from
JUICE_URL (default http://localhost:3000). The token's expiry is left to the Verifier, which reads it from the JWT.

Juice Shop only, and only against your own instance. Standard library only. Messages go to standard error and
name no password or token; standard output holds only the session.
"""

import json
import os
import re
import sys
import urllib.error
import urllib.request

_COOKIE_VALUE = re.compile(r'^[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]+$')   # RFC 6265 cookie-octet


def login(url: str, user: str, password: str, timeout: float = 30) -> str:
    """The token of a JSON login, or RuntimeError (no password or token in its message)."""
    req = urllib.request.Request(url.rstrip("/") + "/rest/user/login", method="POST",
                                 data=json.dumps({"email": user, "password": password}).encode(),
                                 headers={"Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, b""
    except (urllib.error.URLError, OSError) as exc:
        raise RuntimeError(f"Juice Shop at {url} cannot be reached ({type(exc).__name__})") from None
    try:
        token = (json.loads(raw or b"null") or {}).get("authentication", {}).get("token")
    except (ValueError, AttributeError):
        token = None
    if status != 200 or not isinstance(token, str) or not token:
        raise RuntimeError(f"sign-in failed (HTTP {status}); check the password variable")
    if not _COOKIE_VALUE.match(token):
        raise RuntimeError("the token cannot be sent as a cookie value")
    return token


def session(token: str) -> dict:
    return {"headers": {"Authorization": f"Bearer {token}"}, "cookies": {"token": token}}


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: juice_login.py USER_VARIABLE PASSWORD_VARIABLE", file=sys.stderr)
        return 2
    missing = [v for v in argv if not os.environ.get(v)]
    if missing:
        print(f"juice_login: {', '.join(missing)} not set", file=sys.stderr)
        return 2
    user, password = (os.environ[v] for v in argv)
    try:
        token = login(os.environ.get("JUICE_URL") or "http://localhost:3000", user, password)
    except RuntimeError as exc:
        print(f"juice_login: {user}: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(session(token)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
