"""Interpret the status and headers of one HTTPS response (REQ-053).

Every result has a state and a summary in fixed words. Summaries copy no raw header values,
so CSP nonces, cookie values, and redirect queries cannot reach them; only product and version names
of the version headers and cookie names are shown, reduced to safe characters. The masked response
excerpt that serves as evidence comes from the evidence module.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urljoin, urlsplit

from appsec_analyzer.https_check.evidence import mask_secrets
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
RESTRICTED, NOTICE, NOT_SET = "restricted", "notice", "not set"
STATES = (OBSERVED, RESTRICTED, NOTICE, WEAK, MISSING, UNUSABLE, NOT_CHECKABLE, NOT_SET, NOT_APPLICABLE)
HEADERS = {
    "hsts": "Strict-Transport-Security",
    "content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "csp": "Content-Security-Policy",
    "csp-report-only": "Content-Security-Policy-Report-Only",
    "object-src": "CSP object-src",
    "base-uri": "CSP base-uri",
    "form-action": "CSP form-action",
    "connect-src": "CSP connect-src",
    "upgrade-insecure-requests": "CSP upgrade-insecure-requests",
    "permissions-policy": "Permissions-Policy",
    "coop": "Cross-Origin-Opener-Policy",
    "coep": "Cross-Origin-Embedder-Policy",
    "corp": "Cross-Origin-Resource-Policy",
    "framing": "Framing protection",
    "https-redirect": "Redirect to HTTPS",
    "cors": "Access-Control-Allow-Origin",
    "version-headers": "Server and framework versions",
    "cookies": "Set-Cookie attributes",
    "content-type": "Content-Type",
    "cache-control": "Cache-Control",
}
_RECOMMENDATIONS = {
    "https-redirect": "HTTP traffic can be read or changed in transit. Redirect this path directly to its HTTPS URL.",
    "hsts": (
        "Once HTTPS works reliably, increase the positive max-age in stages to at least 31536000 seconds "
        "so browsers remember to use HTTPS for a year."
    ),
    "content-type-options": "To prevent type guessing, serve the correct Content-Type and set X-Content-Type-Options to nosniff.",
    "referrer-policy": "Set Referrer-Policy to strict-origin-when-cross-origin or stricter to limit which URL details other sites receive.",
    "csp": (
        "To limit injected scripts, enforce a script-src policy with per-response nonces or script hashes. "
        "Remove broad sources, unsafe-inline and unsafe-eval after testing."
    ),
    "csp-report-only": "An empty trial policy tests nothing. Supply the policy you intend to test or remove this header.",
    "object-src": "Set object-src to 'none' if the page needs no embedded objects. Otherwise limit it to trusted sources.",
    "base-uri": "Use base-uri 'none' or 'self' to prevent an unexpected base URL from redirecting relative links.",
    "form-action": "Limit form-action to trusted submission destinations, or use 'none' if the page submits no forms.",
    "framing": (
        "To prevent clickjacking, set CSP frame-ancestors to 'none' if embedding is unnecessary. "
        "Otherwise list only the origins that need to embed this page."
    ),
    "cors": (
        "Remove CORS headers if other sites need no access. Otherwise return one validated, trusted origin "
        "for private data and enable credentials only when needed."
    ),
    "version-headers": "Versions reveal the software in use. Disable version banners at the server or reverse proxy and keep the software patched.",
    "cookies": (
        "Set Secure on every cookie served over HTTPS and HttpOnly on cookies that scripts do not need, "
        "such as session cookies. Use SameSite=Lax or Strict unless cross-site use is required."
    ),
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
        http["notice"] = (
            http.get("limitation")
            or "These headers may belong to an error page. Check the URL and service before relying on them."
        )
    for row in document["headers"]:
        if row["state"] in (WEAK, MISSING, UNUSABLE, NOTICE) and row["id"] in _RECOMMENDATIONS:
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
_BROAD = {"*", "http:", "https:", "http://*", "https://*"}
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
    if len(values) != 1:
        return "invalid"
    media = values[0].split(";", 1)[0].strip().lower()
    return media if _MEDIA.fullmatch(media) else "invalid"


def response_context(status: int, media: str | None, *, empty: bool, proxy: bool) -> dict:
    """Classify this representation, never the application behind the URL."""
    if status in _REDIRECTS:
        kind = "redirect"
    elif status in (204, 205, 304) or empty:
        kind = "no_content"
    elif not media or not _MEDIA.fullmatch(media):
        kind = "unknown"
    elif media in _HTML:
        kind = "html"
    elif media == "application/json" or media.endswith("+json"):
        kind = "json"
    else:
        kind = "other"

    gateway = status in (502, 504) or (proxy and status >= 500)
    if gateway:
        reason = "A gateway or proxy may have answered. Application reachability is unknown."
    elif status in (401, 403):
        reason = "Access was denied. The headers may describe a sign-in or denial page."
    elif status == 404 or status >= 500:
        reason = "These headers may belong to an error page. Check the URL, method and service."
    elif status >= 400:
        reason = "The server rejected this request. Check the URL and method."
    elif kind == "redirect":
        reason = "Only the redirect was checked. The destination was not requested."
    elif kind == "no_content":
        reason = "There is no response content to assess as a document."
    elif kind == "unknown":
        reason = "Content-Type is missing or ambiguous. Send one valid media type for the response."
    elif media == "application/problem+json":
        reason = "The response describes a problem and may differ from normal API results."
    elif kind == "other" or not 200 <= status < 300:
        reason = "This response does not establish the protections of an HTML document or JSON API."
    else:
        reason = None
    return {
        "response_kind": kind,
        "representative": reason is None,
        "reachability": "unknown" if gateway else "answered",
        "limitation": reason,
    }


def _json_headers(headers) -> list[dict]:
    content = _row("content-type", OBSERVED, "declares JSON. Check that the body matches the declared media type.")
    values = _values(headers, "cache-control")
    # Never mistake a quoted extension value for a no-store directive.
    if any('"' in value for value in values):
        cache = _row("cache-control", NOT_CHECKABLE, "quoted directives. Verify no-store for sensitive JSON.")
    elif any(token.strip().lower() == "no-store" for value in values for token in value.split(",")):
        cache = _row("cache-control", OBSERVED, "no-store asks caches not to store this response")
    else:
        cache = _row(
            "cache-control",
            OBSERVED if values else NOT_SET,
            "The response omits no-store. For sensitive JSON, use Cache-Control: no-store. Actual caching was not tested.",
        )
    return [content, cache]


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


def _hsts(headers, target: Target) -> dict:
    if target.scheme == "http":
        return _row("hsts", NOT_APPLICABLE, "browsers ignore it over unencrypted HTTP")
    try:
        ipaddress.ip_address(target.host)
    except ValueError:
        pass
    else:
        return _row("hsts", NOT_APPLICABLE, "browsers store HSTS for domain names only")
    values = _values(headers, "strict-transport-security")
    if not values:
        return _row("hsts", MISSING, "missing: this response sets no HTTPS-only lifetime")
    directives, valid = {}, True
    for part in values[0].split(";"):
        name, equals, value = part.strip().partition("=")
        name = name.strip().lower()
        if not name:
            continue
        if name in directives or (name == "includesubdomains" and equals):
            valid = False
        value = value.strip()
        directives[name] = value[1:-1] if len(value) >= 2 and value[0] == value[-1] == '"' else value
    age = directives.get("max-age")
    if not valid or age is None or not re.fullmatch(r"[0-9]{1,12}", age):
        return _row(
            "hsts", UNUSABLE, "invalid HSTS rule: check max-age, repeated directives and includeSubDomains syntax"
        )
    seconds = int(age)
    extra = "; only the first of several headers counts" if len(values) > 1 else ""
    if seconds == 0:
        return _row("hsts", WEAK, "max-age=0 tells browsers to delete their stored HSTS rule for this host" + extra)
    summary = f"max-age={seconds} ({seconds // 86400} days)"
    summary += ", includeSubDomains" if "includesubdomains" in directives else ", this rule covers only this host"
    summary += ", preload requested" if "preload" in directives else ""
    if seconds < 180 * 86400:
        return _row("hsts", WEAK, summary + ". Less than 180 days" + extra)
    if seconds < 365 * 86400:
        return _row("hsts", NOTICE, summary + ". Below the one-year target" + extra)
    return _row("hsts", OBSERVED, summary + ". Meets the one-year target" + extra)


def _content_type_options(headers, kind: str) -> dict:
    values = _values(headers, "x-content-type-options")
    if not values:
        if kind == "no_content":
            return _row("content-type-options", NOT_APPLICABLE, "no response content to sniff")
        if kind == "redirect":
            return _row("content-type-options", NOT_APPLICABLE, "not set; a redirect has no content to sniff")
        return _row("content-type-options", MISSING, "missing: browsers may guess the content type of this response")
    if values[0].split(",", 1)[0].strip().lower() == "nosniff":
        return _row("content-type-options", RESTRICTED, "nosniff")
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


_KEY_SOURCE = re.compile(r"'(?:nonce|sha256|sha384|sha512)-[a-z0-9+/_-]+={0,2}'")
_SOURCE = re.compile(
    r"(?:(?:[a-z][a-z0-9+.-]*:)?//)?(?:\*\.)?[a-z0-9.-]+(?::(?:[0-9]+|\*))?(?:/[^\s]*)?|[a-z][a-z0-9+.-]*:|\*"
)
_KEYWORDS = {
    "'self'",
    "'none'",
    "'unsafe-inline'",
    "'unsafe-eval'",
    "'wasm-unsafe-eval'",
    "'strict-dynamic'",
    "'unsafe-hashes'",
    "'report-sample'",
    "'trusted-types-eval'",
}


def _sources(policies, *fallbacks: str) -> list[set[str]]:
    """Each policy chooses its own first matching directive. An empty list blocks all."""
    lists = []
    for policy in policies:
        for name in fallbacks:
            if name in policy:
                lists.append(set(policy[name]))
                break
    return lists


def _known(lists) -> bool:
    return all(
        token in _KEYWORDS or _KEY_SOURCE.fullmatch(token) or token in _BROAD or _SOURCE.fullmatch(token)
        for sources in lists
        for token in sources
    )


def _inline_allowed(sources) -> bool:
    return (
        "'unsafe-inline'" in sources
        and "'strict-dynamic'" not in sources
        and not any(_KEY_SOURCE.fullmatch(s) for s in sources)
    )


def _script_summary(policies, *, would: bool = False) -> tuple[str, str]:
    """Evaluate the three distinct CSP script checks across all policies."""
    base = ("script-src", "default-src")
    elements = _sources(policies, "script-src-elem", *base)
    handlers = _sources(policies, "script-src-attr", *base)
    evaluation = _sources(policies, *base)
    if not _known(elements + handlers + evaluation):
        return NOT_CHECKABLE, "unsupported script source syntax"
    prefix = f"{len(policies)} policies apply together — " if len(policies) > 1 else ""
    if not (elements or handlers or evaluation):
        return WEAK, prefix + "no script directive or default-src restricts scripts"

    gaps = []
    if not elements:
        gaps.append("unrestricted script elements")
    else:
        if all(_inline_allowed(s) for s in elements):
            gaps.append("arbitrary inline scripts")
        if all("'strict-dynamic'" not in s for s in elements):
            # http: also matches HTTPS. Different data: and blob: grants do not overlap.
            if all(s & _BROAD for s in elements):
                gaps.append("scripts from any HTTPS host")
            for scheme in sorted(_SCHEMES):
                if all(scheme in s for s in elements):
                    gaps.append(f"{scheme} scripts")
    if all(_inline_allowed(s) for s in handlers):
        gaps.append("arbitrary inline event handlers")
    if all("'unsafe-eval'" in s for s in evaluation):
        gaps.append("eval")
    if gaps:
        verb = "would allow" if would else "allows"
        return WEAK, prefix + verb + " " + ", ".join(gaps)
    verb = "would restrict" if would else "restricts"
    return RESTRICTED, prefix + verb + " script sources, inline scripts, event handlers and eval"


def _destination(policies, name: str) -> dict:
    fallback = ("default-src",) if name in ("object-src", "connect-src") else ()
    lists = _sources(policies, name, *fallback)
    if not lists:
        return _row(name, NOT_SET if name == "connect-src" else MISSING, f"CSP does not limit {name} destinations")
    if not _known(lists) or any((s & _KEYWORDS) - {"'self'", "'none'"} for s in lists):
        return _row(name, NOT_CHECKABLE, "unsupported source syntax")
    via = " via default-src" if fallback and not any(name in p for p in policies) else ""
    if any(not (s - {"'none'"}) for s in lists):
        return _row(name, RESTRICTED, "blocks all destinations" + via)
    if any(s - {"'none'"} == {"'self'"} for s in lists):
        return _row(name, RESTRICTED, "limited by a same-origin rule" + via)
    if all(s & _BROAD for s in lists):
        return _row(name, OBSERVED if name == "connect-src" else WEAK, "allows any HTTPS host" + via)
    return _row(name, OBSERVED, "source lists apply" + via + ". Individual destinations were not assessed")


def _csp(headers, kind: str) -> list[dict]:
    if kind != "html":
        reason = "a redirect" if kind == "redirect" else "not an HTML document"
        return [
            _row("csp", NOT_APPLICABLE, f"applies to HTML documents; this response is {reason}"),
            _row("framing", NOT_APPLICABLE, f"applies to HTML documents; this response is {reason}"),
        ]
    enforced = _values(headers, "content-security-policy")
    report = _values(headers, "content-security-policy-report-only")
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
        rows.append(_row("csp", *_script_summary(parsed)))
        for name in ("object-src", "base-uri", "form-action", "connect-src"):
            rows.append(_destination(parsed, name))
        upgrade = "upgrade-insecure-requests"
        if any(upgrade in p for p in parsed):
            rows.append(_row(upgrade, OBSERVED, "requests upgrades of eligible insecure URLs to HTTPS"))
        else:
            rows.append(_row(upgrade, NOT_SET, "no CSP request to upgrade insecure URLs"))
    if report:
        trial = _policies(report)
        if trial is None:
            rows.append(_row("csp-report-only", NOT_CHECKABLE, "unsupported report-only syntax"))
        elif trial:
            state, summary = _script_summary(trial, would=True)
            rows.append(
                _row(
                    "csp-report-only",
                    NOT_CHECKABLE if state == NOT_CHECKABLE else OBSERVED,
                    "reports only, enforces nothing: " + summary,
                )
            )
        else:
            rows.append(_row("csp-report-only", UNUSABLE, "present but empty"))
    rows.append(_framing(headers, parsed))
    return rows


def _framing(headers, policies) -> dict:
    if policies is None:
        return _row("framing", NOT_CHECKABLE, "cannot determine whether frame-ancestors overrides X-Frame-Options")
    ancestors = _sources(policies, "frame-ancestors")
    if ancestors:
        if not _known(ancestors) or any((s & _KEYWORDS) - {"'self'", "'none'"} for s in ancestors):
            return _row("framing", NOT_CHECKABLE, "unsupported frame-ancestors syntax")
        if any(not (s - {"'none'"}) for s in ancestors):
            return _row("framing", RESTRICTED, "frame-ancestors blocks embedding")
        if all(_BROAD & a for a in ancestors):
            return _row("framing", WEAK, "frame-ancestors allows any HTTPS site")
        if any(a == {"'self'"} for a in ancestors):
            return _row("framing", RESTRICTED, "frame-ancestors limits embedding to this origin")
        return _row("framing", OBSERVED, "frame-ancestors lists sources. Individual sites were not assessed")
    values = _values(headers, "x-frame-options")
    if values:
        tokens = {t.strip().upper() for v in values for t in v.split(",")}
        if len(tokens) != 1:
            return _row("framing", NOT_CHECKABLE, "conflicting X-Frame-Options values")
        token = tokens.pop()
        if token in ("DENY", "SAMEORIGIN"):
            return _row("framing", RESTRICTED, f"X-Frame-Options {token}")
        if token.startswith("ALLOW-FROM"):
            return _row("framing", UNUSABLE, "X-Frame-Options ALLOW-FROM is obsolete and ignored by current browsers")
        return _row("framing", UNUSABLE, "X-Frame-Options has a value browsers do not know")
    return _row("framing", MISSING, "no response header restricts embedding")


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
    credential_values = _values(headers, "access-control-allow-credentials")
    if credential_values and credential_values != ["true"]:
        return _row("cors", UNUSABLE, "credential permission must be a single, case-sensitive true value")
    credentials = bool(credential_values)
    value = values[0].strip()
    with_credentials = " with credentials" if credentials else ""
    if len(values) > 1 or "," in value:
        return _row("cors", UNUSABLE, "several values, so browsers refuse cross-origin reads of this response")
    if value == "*":
        if credentials:
            return _row(
                "cors",
                UNUSABLE,
                "* with Access-Control-Allow-Credentials: true. Browsers block credentialed reads. Public reads without credentials remain possible",
            )
        return _row("cors", OBSERVED, "public access for any origin without credentials")
    if value == "null":
        return _row("cors", WEAK, f"null: sandboxed pages of any site may read this response{with_credentials}")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        parts = None
    if parts and parts.scheme in ("https", "http"):
        host = parts.hostname or ""
        shown = f"[{host}]" if ":" in host else host
        default = 443 if parts.scheme == "https" else 80
        origin = f"{parts.scheme}://{shown}" + (f":{port}" if port not in (None, default) else "")
        if value == origin and _HOST.fullmatch(shown) and len(origin) <= 265:
            return _row("cors", OBSERVED, f"names {origin}{with_credentials}")
    return _row("cors", UNUSABLE, "present, but not a valid origin for browser requests")


_CROSS_ORIGIN = {
    "coop": {
        "same-origin": "separates cross-origin windows",
        "same-origin-allow-popups": "allows some cross-origin popup relationships",
        "noopener-allow-popups": "severs opener references while allowing popups",
        "unsafe-none": "no opener isolation requested",
    },
    "coep": {
        "require-corp": "requires permission to embed cross-origin resources",
        "credentialless": "omits credentials on cross-origin no-cors requests",
        "unsafe-none": "no additional embedding restrictions requested",
    },
    "corp": {
        "same-origin": "restricts no-cors loading to the same origin",
        "same-site": "restricts no-cors loading to the same site",
        "cross-origin": "permits cross-origin no-cors loading",
    },
}


def _permissions(values: list[str]) -> dict:
    key = "permissions-policy"
    if not values:
        return _row(key, NOT_SET, "browser defaults apply per feature")
    # Interpret only simple declarations. Never print an allow-list or reporting endpoint.
    seen = {}
    for value in values:
        for declaration in value.split(","):
            match = re.fullmatch(r"([a-z][a-z0-9-]*)\s*=\s*(\*|\(\s*\)|\(\s*self\s*\))", declaration.strip())
            if not match or match[1] in seen:
                return _row(key, NOT_CHECKABLE, "complex, repeated or unrecognized permission rules")
            seen[match[1]] = re.sub(r"\s+", "", match[2])
    modes = {"()": "disabled", "(self)": "same origin", "*": "all origins"}
    details = [
        f"{feature} {modes[seen[feature]]}" for feature in ("camera", "microphone", "geolocation") if feature in seen
    ]
    return _row(key, OBSERVED, ", ".join(details) or "policy sent for other features")


def _browser_policies(headers, kind: str) -> list[dict]:
    """Describe optional settings without copying origins, feature lists or reporting endpoints."""
    if kind in ("redirect", "no_content"):
        return []
    rows = []
    if kind == "html":
        rows.append(_permissions(_values(headers, "permissions-policy")))
    for key, modes in _CROSS_ORIGIN.items():
        if key != "corp" and kind != "html":
            continue
        values = _values(headers, HEADERS[key].lower())
        if not values:
            rows.append(_row(key, NOT_SET, "no explicit policy for this response"))
            continue
        mode = values[0]
        if key != "corp":
            mode = re.sub(r';\s*report-to="[a-zA-Z0-9._-]+"$', "", mode)
        if len(values) != 1 or mode not in modes:
            rows.append(_row(key, NOT_CHECKABLE, "unrecognized or repeated policy"))
        else:
            rows.append(_row(key, OBSERVED, f"{mode} — {modes[mode]}"))
    return rows


def _version_headers(headers) -> dict:
    """Product and version names the server sends; a version number helps attackers pick known exploits."""
    shown, versions = [], False
    for key, name in _VERSION_HEADERS.items():
        values = _values(headers, key)
        if not values:
            continue
        value = " ".join(_PRODUCT_UNSAFE.sub("?", mask_secrets(values[0])).split())[:45]
        if value:
            shown.append(f"{name}: {value}")
            versions = versions or bool(_VERSION.search(values[0]))
    if not shown:
        return _row("version-headers", OBSERVED, "no server or framework names sent")
    if versions:
        return _row("version-headers", WEAK, "versions disclosed: " + "; ".join(shown))
    return _row("version-headers", OBSERVED, "product names without versions: " + "; ".join(shown))


# Cookie name characters without those the stored summary refuses (| and `).
_COOKIE_NAME = re.compile(r"[!#$%&'*+.^_~0-9A-Za-z-]{1,40}")
_MAX_COOKIES_SHOWN = 6


def _cookies(headers, target: Target) -> dict:
    """Secure, HttpOnly and SameSite of each cookie the response sets; cookie values are never read further."""
    values = _values(headers, "set-cookie")
    if not values:
        return _row("cookies", NOT_SET, "this response sets no cookies")
    https = target.scheme == "https"
    described, gaps, notes = [], False, False
    for value in values:
        pair, _, rest = value.partition(";")
        # A pair without "=" is a value with no name.
        name, equals, _ = pair.partition("=")
        name = name.strip() if equals and _COOKIE_NAME.fullmatch(name.strip()) else "unnamed"
        attributes = {}
        for part in rest.split(";"):
            key, _, val = part.strip().partition("=")
            if key:
                attributes.setdefault(key.strip().lower(), val.strip().lower())
        secure, http_only = "secure" in attributes, "httponly" in attributes
        same_site = attributes.get("samesite")
        flags = []
        if not secure:
            flags.append("no Secure")
            gaps = gaps or https
        if same_site == "none" and not secure:
            # Browsers reject SameSite=None without Secure, so the cookie may not be stored at all.
            flags.append("SameSite=None without Secure")
            gaps = True
        if not http_only:
            flags.append("no HttpOnly")
            notes = True
        if same_site in ("lax", "strict", "none"):
            flags.append(f"SameSite={same_site.capitalize()}")
        else:
            flags.append("SameSite not set" if same_site is None else "SameSite invalid")
        if secure:
            flags.insert(0, "Secure")
        if http_only:
            flags.insert(1 if secure else 0, "HttpOnly")
        described.append(f"{name} ({', '.join(dict.fromkeys(flags))})")
    head = f"{len(values)} {'cookie' if len(values) == 1 else 'cookies'}: "
    # Name as many cookies as fit, and count the rest.
    for shown in range(min(len(described), _MAX_COOKIES_SHOWN), 0, -1):
        rest = len(described) - shown
        summary = head + "; ".join(described[:shown]) + (f"; {rest} more" if rest else "")
        if len(summary) <= 300:
            break
    if gaps:
        return _row("cookies", WEAK, summary)
    if notes:
        return _row("cookies", NOTICE, summary)
    return _row("cookies", OBSERVED, summary)


def evaluate(
    status: int, headers: list[tuple[str, str]], target: Target, ignored_lines: int = 0, *, proxy: bool = False
) -> tuple[dict, list[dict]]:
    """The HTTP facts and the header rows for one response."""
    media = _media_type(headers)
    redirect = _redirect(status, headers, target)
    empty = _values(headers, "content-length") == ["0"] and not _values(headers, "transfer-encoding")
    context = response_context(status, media, empty=empty, proxy=proxy)
    kind = context["response_kind"]
    http = {
        "status": status,
        "content_type": media,
        "redirect": redirect,
        "ignored_header_lines": ignored_lines,
        **context,
    }
    rows = []
    if target.scheme == "http":
        if context["reachability"] == "unknown":
            rows.append(_row("https-redirect", NOT_CHECKABLE, "a gateway error cannot establish the target's redirect"))
        else:
            rows.append(_https_redirect(status, redirect))
    if kind == "json":
        rows += _json_headers(headers)
    rows += [_hsts(headers, target), _content_type_options(headers, kind), _referrer_policy(headers, kind)]
    rows += _csp(headers, kind)
    rows += _browser_policies(headers, kind)
    rows += [_cors(headers), _version_headers(headers), _cookies(headers, target)]
    return http, rows
