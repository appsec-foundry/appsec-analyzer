"""The response excerpt that shows the evidence of an HTTPS check (REQ-053).

Only the status and the headers the check evaluates are kept. Set-Cookie, Location,
credential headers, and every other header are left out. CSP nonces and hashes and URL
query values are replaced with a marker, and each value is reduced to safe characters
and bounded, so the excerpt can be printed, stored, and placed in a report.
"""

from __future__ import annotations

import re

# The headers the check evaluates, in the order the excerpt shows them.
NAMES = {
    "content-type": "Content-Type",
    "cache-control": "Cache-Control",
    "strict-transport-security": "Strict-Transport-Security",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "content-security-policy": "Content-Security-Policy",
    "content-security-policy-report-only": "Content-Security-Policy-Report-Only",
    "x-frame-options": "X-Frame-Options",
    "permissions-policy": "Permissions-Policy",
    "cross-origin-opener-policy": "Cross-Origin-Opener-Policy",
    "cross-origin-embedder-policy": "Cross-Origin-Embedder-Policy",
    "cross-origin-resource-policy": "Cross-Origin-Resource-Policy",
    "access-control-allow-origin": "Access-Control-Allow-Origin",
    "access-control-allow-credentials": "Access-Control-Allow-Credentials",
    "server": "Server",
    "x-powered-by": "X-Powered-By",
    "x-aspnet-version": "X-AspNet-Version",
    "x-aspnetmvc-version": "X-AspNetMvc-Version",
}
MAX_VALUE = 400
MAX_LINES = 24
MAX_REQUEST_LINES = 6
# Only the fixed lines the check sends; credentials have no line here. A long path is cut before the version.
REQUEST_LINE = re.compile(r"GET \S+(?: HTTP/1\.1)?|(?:Host|User-Agent|Accept|Accept-Encoding|Connection): .+")
MASK = "…"
STATUS_LINE = re.compile(r"HTTP [1-5][0-9][0-9]")
# Printable ASCII without the backtick, which would end a code span or block in a report.
VALUE = re.compile(r"[\x20-\x5f\x61-\x7e…]{0,%d}" % (MAX_VALUE + 1))

_KEY_SOURCE = re.compile(r"'(nonce|sha256|sha384|sha512)-[^']*'", re.IGNORECASE)
# A query in any URL, absolute or relative, such as a token in a CSP report address.
# Commas, apostrophes and semicolons are legal query characters. When a
# delimiter is ambiguous, hide the whole token up to whitespace or a double quote.
_QUERY = re.compile(r'\?[^\s"]+')
_UNSAFE = re.compile(r"[^\x20-\x5f\x61-\x7e…]")


def mask_secrets(value: str) -> str:
    """Redact before reducing the character set for evidence or a version summary."""
    value = _KEY_SOURCE.sub(lambda m: f"'{m[1].lower()}-{MASK}'", value)
    return _QUERY.sub("?" + MASK, value)


def masked(value: str) -> str:
    """One header value with secrets replaced, unsafe characters removed, and its length bounded."""
    value = mask_secrets(value)
    value = " ".join(_UNSAFE.sub("?", value).split())
    if len(value) > MAX_VALUE:
        value = value[: MAX_VALUE - 1] + MASK
    return value


def excerpt(
    status: int, headers: list[tuple[str, str]], *, json_response: bool = False, request: list[str] | None = None
) -> dict:
    """The sent request, the status and the evaluated headers of one response, masked and bounded."""
    lines = []
    for key, name in NAMES.items():
        if key == "cache-control" and not json_response:
            continue
        for header, value in headers:
            if header == key and len(lines) < MAX_LINES:
                lines.append({"name": name, "value": masked(value)})
    sent = {"request": [masked(line) for line in request]} if request else {}
    return {**sent, "status_line": f"HTTP {status}", "headers": lines}


def validated(evidence) -> dict | None:
    """A stored excerpt reduced to the fixed form, or None for an absent or altered one."""
    if not isinstance(evidence, dict) or not isinstance(evidence.get("status_line"), str):
        return None
    if not STATUS_LINE.fullmatch(evidence["status_line"]) or not isinstance(evidence.get("headers"), list):
        return None
    names = set(NAMES.values())
    lines = [
        {"name": line["name"], "value": line["value"]}
        for line in evidence["headers"][:MAX_LINES]
        if isinstance(line, dict)
        and isinstance(line.get("name"), str)
        and line["name"] in names
        and isinstance(line.get("value"), str)
        and len(line["value"]) <= MAX_VALUE
        and VALUE.fullmatch(line["value"])
    ]
    request = evidence.get("request")
    sent = (
        {"request": list(request)}
        if isinstance(request, list)
        and 0 < len(request) <= MAX_REQUEST_LINES
        and all(isinstance(line, str) and REQUEST_LINE.fullmatch(line) and VALUE.fullmatch(line) for line in request)
        and request[0].startswith("GET ")
        else {}
    )
    return {**sent, "status_line": evidence["status_line"], "headers": lines}


def text_lines(evidence: dict) -> list[str]:
    """The excerpt as request and response lines, as the command and the report show it."""
    request = evidence.get("request")
    return [
        *([*request, ""] if request else []),
        evidence["status_line"],
        *(f"{line['name']}: {line['value']}" for line in evidence["headers"]),
    ]
