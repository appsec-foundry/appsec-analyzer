"""Find the session token in the answer of a form login (VER-028, VER-041).

Known member names come first, at the top of the answer, then below it. Without one, a value is taken for what
it is: a JSON Web Token, whatever its member is called. Nothing is guessed: a token that names another purpose,
such as a refresh or CSRF token, is never taken, and of several tokens that fit equally well none is. Where the
identity names the member (`token_field`), only that one counts. What an
answer without a usable token holds is described by its field names, never by a value (VER-016)."""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Iterator

# The JSON members a login answer keeps its token in, the preferred one first, compared without case, "_" and "-":
# `accessToken` is `access_token`.
_TOKEN_MEMBERS = ("accesstoken", "token", "idtoken", "jwt", "authtoken", "sessiontoken", "bearertoken", "jwttoken")
# Parts of a member name, or of the kind a JWT states about itself, that say the token below is not the session.
_OTHER_PURPOSE = ("refresh", "csrf", "xsrf", "reset", "device", "verif", "confirm", "activat", "invit", "mfa", "2fa",
                  "otp", "challenge", "tmp", "temp", "error")
_KIND_CLAIMS = ("typ", "type", "token_type", "token_use", "purpose")
_MAX_DEPTH, _MAX_VALUES, _MAX_TOKEN = 6, 2000, 16 * 1024
# A field name that may be shown: short, and without the digits an identifier or a secret used as a name has.
_SHOWN_NAME = re.compile(r"^(?!(?:.*\d){3})[A-Za-z_$][A-Za-z0-9_$-]{0,39}$")
_SHOWN_FIELDS = 12
_HINT = "token_field in an identities file names the one that holds the token"


def _segment(part: str) -> dict | None:
    try:
        value = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (ValueError, TypeError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def jwt_claims(token: str) -> dict | None:
    """The payload of a JWT, unverified, or None. Used only to read what a token the run already holds says
    about itself, such as `exp`, `iss` and `sub`; never to decide whom to trust."""
    parts = token.split(".") if isinstance(token, str) else []
    return _segment(parts[1]) if len(parts) == 3 else None


def _is_jwt(token: str) -> bool:
    """A signed (three parts) or encrypted (five parts) JWT, by its header."""
    parts = token.split(".")
    return len(parts) in (3, 5) and "alg" in (_segment(parts[0]) or {})


def _plain(name: str) -> str:
    return re.sub(r"[_-]", "", name).lower()


def _other_purpose(name: str) -> bool:
    return any(word in _plain(name) for word in _OTHER_PURPOSE)


def _bare(value) -> str | None:
    """`value` as a token without a leading `Bearer `, or None where it cannot be one."""
    if not isinstance(value, str):
        return None
    token = re.sub(r"^bearer\s+", "", value.strip(), flags=re.IGNORECASE)
    return None if not token or len(token) > _MAX_TOKEN or re.search(r"\s", token) else token


def _token(value) -> str | None:
    """`value` as a token that can be the session: `_bare`, and by its own account not for another purpose."""
    if (token := _bare(value)) is None:
        return None
    claims = jwt_claims(token) or {}
    return None if any(_other_purpose(str(claims.get(kind, ""))) for kind in _KIND_CLAIMS) else token


def _members(body) -> Iterator[tuple[tuple[str, ...], object]]:
    """Every member of a JSON answer with its path, the upper levels first. Objects in a list count as if they
    stood in its place."""
    level, seen = [((), body)], 0
    for _ in range(_MAX_DEPTH):
        below = []
        for path, value in level:
            for item in value if isinstance(value, list) else [value]:
                for key, inner in item.items() if isinstance(item, dict) else ():
                    if (seen := seen + 1) > _MAX_VALUES:
                        return
                    yield (*path, str(key)), inner
                    if isinstance(inner, dict | list):
                        below.append(((*path, str(key)), inner))
        level = below


def _body(resp):
    """The JSON of an answer, or its plain text: some logins answer the bare token."""
    try:
        return resp.json()
    except Exception:
        text = getattr(resp, "text", None)
        return text if isinstance(text, str) else None


def _candidates(resp, field: str | None = None) -> dict[str, tuple[str, ...]]:
    """The tokens that fit equally well, each with the path of its member; more than one is ambiguous. With
    `field`, a member's path such as `data.token`, only what stands there."""
    if resp.status_code >= 400:
        return {}               # a refused login; what it holds, such as a token for the second factor, is no session
    body = _body(resp)
    if field:
        return {token: path for path, value in _members(body)
                if ".".join(path) == field and (token := _bare(value))}
    if isinstance(body, str):
        token = _token(body)
        return {token: ()} if token and _is_jwt(token) else {}
    named: dict[tuple[int, int], dict[str, tuple[str, ...]]] = {}
    jwts: dict[str, tuple[str, ...]] = {}
    for path, value in _members(body):
        token = None if any(map(_other_purpose, path)) else _token(value)
        if token is None:
            continue
        if (name := _plain(path[-1])) in _TOKEN_MEMBERS:
            named.setdefault((len(path), _TOKEN_MEMBERS.index(name)), {}).setdefault(token, path)
        if _is_jwt(token):
            jwts.setdefault(token, path)
    return named[min(named)] if named else jwts


def extract_token(resp, field: str | None = None) -> tuple[str, str] | None:
    """The token of a login answer and the name of the JSON member that held it (empty for a bare token), or
    None where there is none or more than one that fits equally well. `field` names the only member to take."""
    found = _candidates(resp, field)
    if len(found) != 1:
        return None
    (token, path), = found.items()
    return token, path[-1] if path else ""


def _shown(paths) -> str:
    """Field paths for a message, without a name that could itself be a value."""
    names = list(dict.fromkeys(".".join(p) for p in paths if all(_SHOWN_NAME.match(name) for name in p)))
    more = len(names) - _SHOWN_FIELDS
    return ", ".join(names[:_SHOWN_FIELDS]) + (f" and {more} more" if more > 0 else "")


def missing_token(resp, field: str | None = None) -> str:
    """What an answer that `extract_token` refused holds instead, to end a message with; "" where nothing helps."""
    if resp.status_code >= 400:
        return ""
    if len(found := _candidates(resp, field)) > 1:
        fields = f" ({shown})" if (shown := _shown(found.values())) else ""
        return f"; it holds several possible tokens{fields} and none is preferred; {_HINT}"
    body = _body(resp)
    if not isinstance(body, dict | list):
        return "; the answer is not a JSON object"
    fields = _shown(path for path, value in _members(body) if not isinstance(value, dict | list))
    return f"; the fields of its answer are {fields}" + ("" if field else f"; {_HINT}") if fields else ""
