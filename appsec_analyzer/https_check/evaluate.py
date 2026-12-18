"""Interpret the status and headers of one HTTPS response (REQ-053).

Every result is one of six states and a summary in fixed words. Raw header values never leave
this module, so CSP nonces, cookies, and redirect queries cannot reach output or stored results;
only product and version names of the version headers are shown, reduced to safe characters.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from appsec_analyzer.https_check.target import Target

OBSERVED, WEAK, MISSING, UNUSABLE, NOT_CHECKABLE, NOT_APPLICABLE = (
    "observed",
    # Present and in force, but leaving the protection open, such as a CSP that allows inline scripts.
    "weak",
    "missing",
    "unusable",
    "not checkable",
    "not applicable",
)
STATES = (OBSERVED, WEAK, MISSING, UNUSABLE, NOT_CHECKABLE, NOT_APPLICABLE)
HEADERS = {
    "hsts": "Strict-Transport-Security",
    "content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "csp": "Content-Security-Policy",
    "csp-report-only": "Content-Security-Policy-Report-Only",
    "framing": "Framing protection",
    "https-redirect": "Redirect to HTTPS",
    "cors": "Access-Control-Allow-Origin",
    "version-headers": "Server and framework versions",
}
_RECOMMENDATIONS = {
    "https-redirect": "HTTP traffic can be read or changed in transit. Redirect this path directly to its HTTPS URL.",
    "hsts": (
        "Browsers may still use HTTP. Once HTTPS works on this host, set a positive max-age over HTTPS "
        "and increase it after testing."
    ),
    "content-type-options": "To prevent type guessing, serve the correct Content-Type and set X-Content-Type-Options to nosniff.",
    "referrer-policy": "Set Referrer-Policy to strict-origin-when-cross-origin or stricter to limit which URL details other sites receive.",
    "csp": (
        "To limit injected scripts, enforce a script-src policy with per-response nonces or script hashes. "
        "Remove broad sources, unsafe-inline and unsafe-eval after testing."
    ),
    "csp-report-only": "An empty trial policy tests nothing. Supply the policy you intend to test or remove this header.",
    "framing": (
        "To prevent clickjacking, set CSP frame-ancestors to 'none' if embedding is unnecessary. "
        "Otherwise list only the origins that need to embed this page."
    ),
    "cors": (
        "Remove CORS headers if other sites need no access. For credentialed reads, allow only a specific "
        "trusted origin after checking it against an allow-list."
    ),
    "version-headers": "Versions reveal the software in use. Disable version banners at the server or reverse proxy and keep the software patched.",
}


def with_guidance(document: dict) -> dict:
    """Annotate fresh observations and validated report projections from the same fixed rules."""
    tls = document.get("tls")
    days = tls.get("days_remaining") if tls else None
    if type(days) is int and days >= 0:
        if days <= 7:
            state, summary = "warning", "Check automatic renewal now and replace the certificate before it expires."
        elif days <= 30:
            state, summary = "notice", "Confirm that renewal is scheduled before expiry."
        else:
            state, summary = "ok", "More than 30 full days remain."
        tls["renewal"] = {"state": state, "summary": summary}
    http = document.get("http")
    if http and (http["status"] == 404 or 500 <= http["status"] <= 599):
        http["notice"] = "These headers may belong to an error page. Check the URL and service before relying on them."
    for row in document["headers"]:
        if row["state"] in (WEAK, MISSING, UNUSABLE):
            row["recommendation"] = _RECOMMENDATIONS[row["id"]]
    return document


_MEDIA = re.compile(r"[a-z0-9!#$&^_.+-]{1,60}/[a-z0-9!#$&^_.+-]{1,60}")
_HOST = re.compile(r"[a-z0-9.-]{1,253}|\[[0-9a-f:.]{2,45}\]")
_DIRECTIVE = re.compile(r"[a-z0-9-]{1,60}")
_REDIRECTS = {301, 302, 303, 307, 308}
_HTML = {"text/html", "application/xhtml+xml"}
_REFERRER = {
    "no-referrer",
    "no-referrer-when-downgrade",
    "same-origin",
    "origin",
    "strict-origin",
    "origin-when-cross-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
}
_BROAD = {"*", "http:", "https:"}
_SCHEMES = {"data:", "blob:"}
# Headers that name the server or framework, in the order they are shown.
_VERSION_HEADERS = {
    "server": "Server",
    "x-powered-by": "X-Powered-By",
    "x-aspnet-version": "X-AspNet-Version",
    "x-aspnetmvc-version": "X-AspNetMvc-Version",
}
_PRODUCT_UNSAFE = re.compile(r"[^A-Za-z0-9 ._/()+:,-]")
_VERSION = re.compile(r"\d+\.\d+|/v?\d")


def _values(headers: list[tuple[str, str]], name: str) -> list[str]:
    return [value for key, value in headers if key == name]


def _row(key: str, state: str, summary: str) -> dict:
    return {"id": key, "header": HEADERS[key], "state": state, "summary": summary}


def _media_type(headers) -> str | None:
    values = _values(headers, "content-type")
    if not values:
        return None
    media = values[0].split(";", 1)[0].strip().lower()
    return media if _MEDIA.fullmatch(media) else "invalid"


def _redirect(status: int, headers, target: Target) -> dict | None:
    if status not in _REDIRECTS:
        return None
    values = _values(headers, "location")
    if not values:
        return {"scheme": None, "same_host": None, "host": None}
    try:
        parts = urlsplit(urljoin(f"{target.scheme}://{target.authority}{target.request_path}", values[0].strip()))
        host = parts.hostname or ""
    except ValueError:
        return {"scheme": None, "same_host": None, "host": None}
    shown = f"[{host}]" if ":" in host else host
    scheme = parts.scheme.lower() if parts.scheme.lower() in ("https", "http") else "other"
    if not _HOST.fullmatch(shown):
        return {"scheme": scheme, "same_host": None, "host": None}
    same = host == target.host
    # Only the host: path and query of a Location can carry sign-in codes or OAuth state.
    return {"scheme": scheme, "same_host": same, "host": None if same else shown}


def _https_redirect(status: int, redirect: dict | None) -> dict:
    """For an http:// target: whether the answer leads to HTTPS."""
    if redirect is None:
        return _row(
            "https-redirect", WEAK, f"answers with HTTP {status} without encryption instead of redirecting to HTTPS"
        )
    if redirect["scheme"] == "https":
        where = "the same host" if redirect["same_host"] else redirect["host"] or "another host"
        return _row("https-redirect", OBSERVED, f"redirects to HTTPS on {where}")
    return _row("https-redirect", WEAK, "redirects, but not to an HTTPS address")


def _hsts(headers, scheme: str = "https") -> dict:
    if scheme == "http":
        return _row("hsts", NOT_APPLICABLE, "browsers ignore it over unencrypted HTTP")
    values = _values(headers, "strict-transport-security")
    if not values:
        return _row("hsts", MISSING, "missing: browsers do not remember to use only HTTPS for this host")
    directives, valid = {}, True
    for part in values[0].split(";"):
        name, _, value = part.strip().partition("=")
        name = name.strip().lower()
        if not name:
            continue
        if name in directives:
            valid = False
        directives[name] = value.strip().strip('"')
    age = directives.get("max-age")
    if not valid or age is None or not age.isdigit() or len(age) > 12:
        return _row(
            "hsts", UNUSABLE, "present but invalid, so browsers ignore it (missing, repeated, or invalid max-age)"
        )
    seconds = int(age)
    extra = "; only the first of several headers counts" if len(values) > 1 else ""
    if seconds == 0:
        return _row("hsts", WEAK, "max-age=0 tells browsers to delete their stored HSTS rule for this host" + extra)
    summary = f"max-age={seconds} ({seconds // 86400} days)"
    summary += ", includeSubDomains" if "includesubdomains" in directives else ", without includeSubDomains"
    summary += ", preload" if "preload" in directives else ""
    return _row("hsts", OBSERVED, summary + extra)


def _content_type_options(headers, kind: str) -> dict:
    values = _values(headers, "x-content-type-options")
    if not values:
        if kind == "redirect":
            return _row("content-type-options", NOT_APPLICABLE, "not set; a redirect has no content to sniff")
        return _row("content-type-options", MISSING, "missing: browsers may guess the content type of this response")
    if values[0].split(",", 1)[0].strip().lower() == "nosniff":
        return _row("content-type-options", OBSERVED, "nosniff")
    return _row("content-type-options", UNUSABLE, "present, but the value is not nosniff, so browsers ignore it")


def _referrer_policy(headers, kind: str) -> dict:
    values = _values(headers, "referrer-policy")
    if not values:
        if kind in ("html", "redirect"):
            return _row(
                "referrer-policy", MISSING, "missing: the browser default strict-origin-when-cross-origin applies"
            )
        return _row("referrer-policy", NOT_APPLICABLE, "not set; it matters for HTML documents and redirects")
    tokens = [t.strip().lower() for value in values for t in value.split(",")]
    known = [t for t in tokens if t in _REFERRER]
    if not known:
        return _row("referrer-policy", UNUSABLE, "present, but with no policy browsers know, so the default applies")
    return _row("referrer-policy", OBSERVED, known[-1])


def _policies(values: list[str]) -> list[dict[str, list[str]]] | None:
    """Parsed policies, or None when the syntax is outside what this check evaluates."""
    out = []
    for value in values:
        if not value.isascii():
            return None
        for policy in value.split(","):
            directives: dict[str, list[str]] = {}
            for part in policy.split(";"):
                tokens = part.split()
                if not tokens:
                    continue
                name = tokens[0].lower()
                if not _DIRECTIVE.fullmatch(name):
                    return None
                # Browsers ignore a repeated directive.
                directives.setdefault(name, [t.lower() for t in tokens[1:]])
            if directives:
                out.append(directives)
    return out


def _scripts(policy: dict[str, list[str]]) -> list[str] | None:
    return policy.get("script-src", policy.get("default-src"))


def _inline_allowed(policy) -> bool:
    sources = _scripts(policy)
    if sources is None:
        return True
    # A nonce, a hash, or 'strict-dynamic' makes browsers ignore 'unsafe-inline'.
    keyed = any(
        s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or s == "'strict-dynamic'" for s in sources
    )
    return "'unsafe-inline'" in sources and not keyed


def _eval_allowed(policy) -> bool:
    sources = _scripts(policy)
    return sources is None or "'unsafe-eval'" in sources


def _broad(policy, sources_of_concern=_BROAD) -> bool:
    # 'strict-dynamic' makes browsers ignore host and scheme sources.
    sources = _scripts(policy)
    return sources is not None and "'strict-dynamic'" not in sources and bool(sources_of_concern & set(sources))


def _script_summary(policies, *, would: bool = False) -> tuple[str, bool]:
    """The script points in fixed words, and whether they leave scripts open (a weak policy)."""
    allow, block, limit = ("would allow", "would block", "would limit") if would else ("allows", "blocks", "limits")
    restricting = [p for p in policies if _scripts(p) is not None]
    count = f"{len(policies)} policies apply together; " if len(policies) > 1 else ""
    if not restricting:
        return count + "no script-src or default-src, so scripts are not restricted", True
    # A script runs only when every policy allows it.
    inline = all(_inline_allowed(p) for p in policies)
    evals = all(_eval_allowed(p) for p in policies)
    broad = all(_broad(p) for p in restricting)
    schemes = all(_broad(p, _SCHEMES) for p in restricting)
    parts = [f"{allow} inline scripts ('unsafe-inline' without nonce or hash)" if inline else f"{block} inline scripts"]
    if evals:
        parts.append(f"{allow} eval ('unsafe-eval')")
    parts.append(f"{allow} scripts from any host (*, http: or https:)" if broad else f"{limit} script sources")
    if schemes:
        parts.append(f"{allow} scripts from data: or blob: URLs")
    return count + ", ".join(parts), inline or evals or broad or schemes


def _csp(headers, kind: str) -> list[dict]:
    enforced, report = (
        _values(headers, "content-security-policy"),
        _values(headers, "content-security-policy-report-only"),
    )
    if kind != "html":
        reason = "a redirect" if kind == "redirect" else "not an HTML document"
        return [_row("csp", NOT_APPLICABLE, f"applies to HTML documents; this response is {reason}")]
    rows = []
    parsed = _policies(enforced)
    if parsed is None:
        rows.append(_row("csp", NOT_CHECKABLE, "present, but its syntax is outside what this check evaluates"))
    elif enforced and not parsed:
        rows.append(_row("csp", UNUSABLE, "present but empty, so it restricts nothing"))
    elif not enforced:
        note = "; a report-only policy is present but blocks nothing" if report else ""
        rows.append(_row("csp", MISSING, "missing: no enforced policy restricts scripts" + note))
    else:
        summary, weak = _script_summary(parsed)
        rows.append(_row("csp", WEAK if weak else OBSERVED, summary))
    if report:
        trial = _policies(report)
        if trial is None:
            rows.append(
                _row("csp-report-only", NOT_CHECKABLE, "present, but its syntax is outside what this check evaluates")
            )
        elif trial:
            rows.append(
                _row(
                    "csp-report-only",
                    OBSERVED,
                    "reports only, enforces nothing: " + _script_summary(trial, would=True)[0],
                )
            )
        else:
            rows.append(_row("csp-report-only", UNUSABLE, "present but empty"))
    return rows


def _framing(headers, kind: str) -> dict:
    if kind != "html":
        reason = "a redirect" if kind == "redirect" else "not an HTML document"
        return _row("framing", NOT_APPLICABLE, f"applies to HTML documents; this response is {reason}")
    policies = _policies(_values(headers, "content-security-policy")) or []
    ancestors = [p["frame-ancestors"] for p in policies if "frame-ancestors" in p]
    if ancestors:
        if any(s == "'none'" for a in ancestors for s in a) or any(not a for a in ancestors):
            return _row("framing", OBSERVED, "frame-ancestors 'none': no site may embed this page")
        if all(_BROAD & set(a) for a in ancestors):
            return _row("framing", WEAK, "frame-ancestors allows any site (*, http: or https:)")
        if all(a == ["'self'"] for a in ancestors):
            return _row("framing", OBSERVED, "frame-ancestors 'self': only this site may embed this page")
        return _row("framing", OBSERVED, "frame-ancestors limits embedding to listed sites")
    values = _values(headers, "x-frame-options")
    if values:
        token = values[0].split(",", 1)[0].strip().upper()
        if token in ("DENY", "SAMEORIGIN"):
            return _row("framing", OBSERVED, f"X-Frame-Options {token}")
        if token.startswith("ALLOW-FROM"):
            return _row("framing", UNUSABLE, "X-Frame-Options ALLOW-FROM is obsolete and ignored by current browsers")
        return _row("framing", UNUSABLE, "X-Frame-Options has a value browsers do not know")
    return _row("framing", MISSING, "missing: any site can embed this page in a frame")


def _cors(headers) -> dict:
    """CORS as answered to a request without an Origin header; reflection of origins stays unseen."""
    values = _values(headers, "access-control-allow-origin")
    if not values:
        return _row(
            "cors",
            NOT_CHECKABLE,
            "not set in this answer; whether the server allows other sites shows only for a request "
            "with an Origin header, which this check does not send",
        )
    credentials = any(v.strip().lower() == "true" for v in _values(headers, "access-control-allow-credentials"))
    value = values[0].strip()
    with_credentials = " with credentials" if credentials else ""
    if len(values) > 1 or "," in value:
        return _row("cors", UNUSABLE, "several values, so browsers refuse cross-origin reads of this response")
    if value == "*":
        if credentials:
            return _row(
                "cors",
                WEAK,
                "* with Access-Control-Allow-Credentials: true; browsers refuse this combination, but it shows "
                "that cross-origin reads with credentials are intended; check whether the server reflects origins",
            )
        return _row("cors", OBSERVED, "*: any site may read this response, without cookies or other credentials")
    if value.lower() == "null":
        return _row("cors", WEAK, f"null: sandboxed pages of any site may read this response{with_credentials}")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        parts, port = None, None
    host = (parts.hostname or "") if parts else ""
    shown = f"[{host}]" if ":" in host else host
    if parts and parts.scheme in ("https", "http") and _HOST.fullmatch(shown) and parts.path in ("", "/"):
        origin = f"{parts.scheme}://{shown}{f':{port}' if port else ''}"
        return _row("cors", OBSERVED, f"allows {origin}{with_credentials}")
    return _row("cors", UNUSABLE, "present, but not a valid origin, so browsers refuse cross-origin reads")


def _version_headers(headers) -> dict:
    """Product and version names the server sends; a version number helps attackers pick known exploits."""
    shown, versions = [], False
    for key, name in _VERSION_HEADERS.items():
        values = _values(headers, key)
        if not values:
            continue
        value = " ".join(_PRODUCT_UNSAFE.sub("?", values[0]).split())[:45]
        if value:
            shown.append(f"{name}: {value}")
            versions = versions or bool(_VERSION.search(values[0]))
    if not shown:
        return _row("version-headers", OBSERVED, "no server or framework names sent")
    if versions:
        return _row("version-headers", WEAK, "versions disclosed: " + "; ".join(shown))
    return _row("version-headers", OBSERVED, "product names without versions: " + "; ".join(shown))


def evaluate(
    status: int, headers: list[tuple[str, str]], target: Target, ignored_lines: int = 0
) -> tuple[dict, list[dict]]:
    """The HTTP facts and the header rows for one response."""
    media = _media_type(headers)
    redirect = _redirect(status, headers, target)
    kind = "redirect" if redirect is not None else "html" if media in _HTML else "other"
    http = {"status": status, "content_type": media, "redirect": redirect, "ignored_header_lines": ignored_lines}
    rows = [_https_redirect(status, redirect)] if target.scheme == "http" else []
    rows += [_hsts(headers, target.scheme), _content_type_options(headers, kind), _referrer_policy(headers, kind)]
    rows += _csp(headers, kind)
    rows.append(_framing(headers, kind))
    rows += [_cors(headers), _version_headers(headers)]
    return http, rows
