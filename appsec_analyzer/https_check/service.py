"""The HTTPS check shared by the check-https command and the assessment (REQ-053)."""

from __future__ import annotations

import textwrap
from datetime import UTC, datetime

from appsec_analyzer import ENGINE_VERSION
from appsec_analyzer.https_check.evaluate import (
    MISSING,
    NOT_APPLICABLE,
    NOT_CHECKABLE,
    NOTICE,
    STATES,
    UNUSABLE,
    WEAK,
    evaluate,
    with_guidance,
)
from appsec_analyzer.https_check.evidence import excerpt, text_lines
from appsec_analyzer.https_check.target import EXPOSURES, TargetError, parse_target
from appsec_analyzer.https_check.transport import CheckFailure, exchange, plan_route, request_lines
from appsec_analyzer.terminal import field

# Earlier private records may contain unmasked values and lack the response context.
SCHEMA_VERSION = 3
USER_AGENT = f"appsec-analyzer/{ENGINE_VERSION} (check-https)"
STAGES = {
    "dns": "name resolution",
    "address": "destination check",
    "proxy": "proxy",
    "connect": "connection",
    "tls": "TLS",
    "http": "HTTP",
}


def limits(route_kind: str, scheme: str = "https", *, failed: bool = False) -> str:
    if failed:
        return (
            "The check stopped before receiving a usable HTTP response. No response headers were rated. "
            "This failure says nothing about reachability from other networks."
        )
    if scheme == "http":
        text = (
            "One anonymous GET over unencrypted HTTP from the machine that ran Analyzer, at the time shown; "
            "redirects were not followed and the response body was not read. The check looks for an HTTPS "
            "redirect. It does not check the HTTPS address itself."
        )
    else:
        text = (
            "One anonymous GET from the machine that ran Analyzer, at the time shown; redirects were not followed "
            "and the response body was not read. TLS values describe this one connection: the negotiated version is "
            "the highest both sides support from TLS 1.2 up and does not show whether the server still accepts "
            "older versions."
        )
    text += (
        " No Origin header was sent, so a server that reflects any origin in its CORS answer is not detected. An "
        "answer, a timeout, or an error from this machine says nothing about reachability from other networks."
    )
    if route_kind == "proxy":
        text += (
            " The request went through a proxy, which sees and can change unencrypted traffic."
            if scheme == "http"
            else " The connection went through a proxy; a proxy that inspects TLS replaces the certificate and TLS "
            "values with its own."
        )
    return text


def scheme_of(document: dict) -> str:
    return "http" if str(document.get("target", "")).startswith("http://") else "https"


def check(url: str, exposure: str = "unknown", *, now: datetime | None = None) -> dict:
    """Check one HTTPS URL, or an HTTP URL for whether it leads to HTTPS. Input errors raise TargetError first."""
    if exposure not in EXPOSURES:
        raise TargetError(f"the expected exposure must be one of {', '.join(EXPOSURES)}")
    target = parse_target(url)
    started = (now or datetime.now(UTC)).replace(microsecond=0)
    route = plan_route(target)
    document = {
        "schema_version": SCHEMA_VERSION,
        "target": target.display,
        "checked_at": started.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expected_exposure": exposure,
    }
    try:
        result = exchange(target, route, user_agent=USER_AGENT, now=started)
    except CheckFailure as failure:
        return with_guidance(
            {
                **document,
                "route": route.public(),
                "outcome": "failed",
                "failure": {"stage": failure.stage, "reason": failure.reason, "detail": failure.detail},
                "tls": failure.tls,
                "http": None,
                "headers": [],
                "evidence": None,
                "limits": limits(route.kind, target.scheme, failed=True),
            }
        )
    http, rows = evaluate(result.status, result.headers, target, result.ignored_lines, proxy=route.kind == "proxy")
    return with_guidance(
        {
            **document,
            "route": route.public(),
            "outcome": "completed",
            "failure": None,
            "tls": result.tls,
            "http": http,
            "headers": rows,
            "evidence": excerpt(
                result.status,
                result.headers,
                json_response=http["response_kind"] == "json",
                request=request_lines(target, USER_AGENT, absolute=target.scheme == "http" and route.kind == "proxy"),
            ),
            "limits": limits(route.kind, target.scheme),
        }
    )


def _response(http: dict, scheme: str = "https") -> str:
    text = f"HTTP {http['status']}"
    redirect = http.get("redirect")
    if redirect is not None:
        if redirect.get("same_host"):
            text += ", a redirect to the same host"
        elif redirect.get("host"):
            text += f", a redirect to {redirect['host']}"
        else:
            text += ", a redirect"
        if redirect.get("scheme") == "http":
            text += " over unencrypted HTTP"
        elif redirect.get("scheme") == "https" and scheme == "http":
            text += " over HTTPS"
    return text


def answer(document: dict) -> str:
    """What the endpoint did, as seen from this machine."""
    if document.get("outcome") != "completed":
        failure = document.get("failure") or {}
        return f"From this machine, the check failed at the {STAGES.get(failure.get('stage'), 'check')} stage: {failure.get('detail')}."
    scheme = scheme_of(document)
    if document["http"].get("reachability") == "unknown":
        return f"This machine received HTTP {document['http']['status']}. It could not confirm that the application answered."
    return f"From this machine, the {scheme.upper()} endpoint answered with {_response(document['http'], scheme)}."


def counts(rows: list[dict], separator: str = " · ", *, named: bool = False) -> str:
    """The header results by state; with named, the headers that leave protection open are listed."""
    parts = []
    for state in STATES:
        headers = [row["header"] for row in rows if row["state"] == state]
        if headers:
            names = f" ({', '.join(headers)})" if named and state in (NOTICE, WEAK, MISSING, UNUSABLE) else ""
            parts.append(f"{len(headers)} {state}{names}")
    return separator.join(parts)


# Failure stages before the target answered, and stages after it answered.
_UNREACHED = ("dns", "proxy", "connect")
_REACHED = ("tls", "http")


def start_check(document: dict) -> tuple[str, str]:
    """Keep the HTTP response, renewal urgency and header states distinct in the short summary."""
    if document.get("outcome") != "completed":
        failure = document.get("failure") or {}
        stage = failure.get("stage")
        if stage in _UNREACHED:
            return "⚠", f"not reachable from this machine: the {STAGES[stage]} failed: {failure.get('detail')}."
        if stage in _REACHED:
            return "⚠", f"reached from this machine, but the {STAGES[stage]} check failed: {failure.get('detail')}."
        return "⚠", answer(document)
    rows, tls = document.get("headers") or [], document.get("tls") or {}
    http = document["http"]
    response = _response(http, scheme_of(document))
    if http.get("response_kind"):
        response += f" ({response_label(http)})"
    if http.get("notice"):
        response += " (possible error page)"
    reach = (
        "application reachability unknown" if http.get("reachability") == "unknown" else "reachable from this machine"
    )
    facts = [f"{reach}: {response}"]
    if tls.get("version"):
        facts.append(tls["version"])
    renewal = (tls.get("renewal") or {}).get("state")
    if tls.get("days_remaining") is not None:
        detail = f"certificate valid for {_remaining(tls['days_remaining'])}"
        if renewal in ("notice", "warning"):
            detail += f" (renewal {renewal})"
        facts.append(detail)
    # Headers that do not apply to this response say nothing at the start; the report lists them.
    applicable = [row for row in rows if row["state"] != NOT_APPLICABLE]
    text = ", ".join(facts) + f"; headers: {counts(applicable, ', ', named=True)}. Details in the report."
    open_ = any(row["state"] in (WEAK, MISSING, UNUSABLE) for row in rows)
    if open_ or http.get("notice") or renewal == "warning":
        return "⚠", text
    uncertain = any(row["state"] == NOTICE or (row["state"] == NOT_CHECKABLE and row["id"] != "cors") for row in rows)
    return ("·" if renewal == "notice" or uncertain else "✓"), text


def response_label(http: dict) -> str:
    kind = http["response_kind"]
    name = kind.upper() if kind in ("html", "json") else kind.replace("_", " ")
    return name if http["representative"] else f"{name}, limited"


def route_text(route: dict) -> str:
    if route.get("kind") == "proxy":
        return f"through the proxy {route['proxy']}" if route.get("proxy") else "through the configured proxy"
    return f"directly to {route['address']}" if route.get("address") else "directly"


def _remaining(days: int) -> str:
    if days == 0:
        return "less than one day"
    return f"{days} more {'day' if days == 1 else 'days'}"


def certificate_text(tls: dict) -> str:
    text = f"valid for {tls['host']}"
    if tls.get("issuer"):
        text += f", issued by {tls['issuer']}"
    if tls.get("not_after"):
        text += f", expires {tls['not_after']}"
        if tls.get("days_remaining") is not None:
            text += f" ({_remaining(tls['days_remaining'])})"
    return text


def _wrapped(prefix: str, text: str, width: int) -> list[str]:
    """One row whose text wraps under its own column."""
    pieces = textwrap.wrap(text, max(20, width - len(prefix)), break_on_hyphens=False) or [""]
    return [prefix + pieces[0]] + [" " * len(prefix) + piece for piece in pieces[1:]]


def render_text(document: dict, *, width: int = 88) -> str:
    width = max(60, min(width, 160))
    facts = [
        ("Checked:", f"{document['checked_at']}, {field(route_text(document['route']))}"),
        ("Exposure:", f"{document['expected_exposure']} according to the operator"),
    ]
    http = document.get("http")
    if http:
        facts.append(("Reachable:", "unknown" if http.get("reachability") == "unknown" else "yes, from this machine"))
        media = http.get("content_type") or "no content type"
        facts.append(("Response:", f"{field(_response(http, scheme_of(document)))}, {field(media)}"))
        if http.get("response_kind"):
            facts.append(("Type:", response_label(http)))
        if reason := http.get("notice") or http.get("limitation"):
            facts.append(("Notice:", reason))
        if http.get("ignored_header_lines"):
            facts.append(("", f"{http['ignored_header_lines']} malformed header lines were ignored"))
    else:
        facts.append(("Result:", field(start_check(document)[1])))
    tls = document.get("tls")
    if tls:
        facts.append(("TLS:", f"{field(tls['version'] or '')}, {field(tls['cipher'] or '')}"))
        facts.append(("Certificate:", field(certificate_text(tls))))
        if renewal := tls.get("renewal"):
            facts.append(("Renewal:", f"{renewal['state']} · {renewal['summary']}"))
    elif scheme_of(document) == "http":
        facts.append(("TLS:", "not used: this address uses unencrypted HTTP"))
    rows = document.get("headers") or []
    if rows:
        facts.append(("Headers:", counts(rows)))
    lines = _wrapped("HTTPS check of ", field(document["target"]), width)
    for label, text in facts:
        lines += _wrapped(f"{label:<13}", text, width)
    if rows:
        name = max(len(row["header"]) for row in rows)
        state = max(len(row["state"]) for row in rows)
        lines.append("")
        for row in rows:
            lines += _wrapped(f"  {row['header']:<{name}}  {row['state']:<{state}}  ", field(row["summary"]), width)
        advice = [row for row in rows if row.get("recommendation")]
        if advice:
            lines += ["", "Recommendations"]
            for row in advice:
                lines += _wrapped("  • ", f"{row['header']} — {row['recommendation']}", width)
    if evidence := document.get("evidence"):
        title = "Request and response (evaluated headers only; nonces, hashes, and query values masked)"
        lines += ["", *textwrap.wrap(title, width)]
        lines += [f"  {field(line)}" for line in text_lines(evidence)]
    lines += ["", *textwrap.wrap(document["limits"], width)]
    return "\n".join(lines)
