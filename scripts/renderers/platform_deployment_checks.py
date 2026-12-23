"""Appendix and scope lines for the checks beyond the source code (REQ-038, REQ-053).

The deployment check reads one HTTP response, the platform check reads repository settings. Both
stay observations: a gap of the deployment is a finding of its own, everything else is listed here
with the reason why it is none. Only validated values of the model are rendered.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any, Callable

from renderers import deployment_check_links as links
from renderers.compact_tables import badge_of, fixed_table, id_list, plain_text

HEADING = "## Appendix: Platform and Deployment Checks"
# Status words of the tables; the symbols are the ones of Operational Strengths.
_IN_PLACE, _UNKNOWN, _OBSERVATION, _NOTICE = "✅ In place", "❔ Not checkable", "Observation", "Notice"
_OPEN_STATES = ("weak", "missing", "unusable")
# `observed` only reports a value. For these rows the reported value is the protection.
_OBSERVED_PROTECTS = frozenset({"hsts", "https-redirect", "cookies", "object-src", "base-uri", "form-action"})
# Why an open result is no finding (REQ-053). True: the advice of the check would contradict the reason.
_NO_FINDING: dict[str, tuple[str, bool]] = {
    "https-redirect": ("No finding, because the operator declared this deployment internal.", True),
    "referrer-policy": ("No finding, because this default limits what other sites receive.", True),
    "cors": ("No finding, because browsers refuse reads with credentials.", False),
    "version-headers": ("No finding, because a version number alone is no gap.", False),
    "csp-report-only": ("No finding, because a report-only policy blocks nothing.", False),
}
# These reasons also hold for a limited response; the others depend on the deployment finding's rules.
_ALWAYS_NO_FINDING = frozenset({"referrer-policy", "version-headers", "csp-report-only"})
_PLATFORMS = {"github": "GitHub", "gitlab": "GitLab"}
_PLATFORM_SKIP_TEXT = {
    "local_repository": "not checked (local repository; supply a GitHub or GitLab URL to check its platform settings)",
    "unsupported_platform": (
        "not checked (not a github.com or gitlab.com repository URL; set GITLAB_HOST for a self-hosted GitLab)"
    ),
    "check_failed": "could not be checked; treated as unknown",
}
_PLATFORM_ID = re.compile(r"PLATSEC-\d{3}")
_PLATFORM_STATES = {"not set": "⚠️ Not set", "not checkable": _UNKNOWN, "set": "✅ Set"}


def _meta(model: dict) -> dict:
    meta = (model or {}).get("meta")
    return meta if isinstance(meta, dict) else {}


def _deployment(model: dict) -> tuple[dict, dict | None]:
    block = _meta(model).get("deployment")
    block = block if isinstance(block, dict) else {}
    check = block.get("https_check")
    return block, check if isinstance(check, dict) else None


def _repositories(model: dict) -> list[dict]:
    block = _meta(model).get("platform_security_settings")
    rows = block.get("repositories") if isinstance(block, dict) else None
    rows = rows if isinstance(rows, list) else []
    return [row for row in rows if isinstance(row, dict) and isinstance(row.get("selection"), int)]


def _checks(row: dict) -> list[dict]:
    return [c for c in row.get("checks") or [] if _PLATFORM_ID.fullmatch(str(c.get("id", "")))]


def present(model: dict) -> bool:
    """Whether anything was checked. A run that only skipped the platform says so under Scope."""
    return _deployment(model)[1] is not None or any(row.get("status") == "checked" for row in _repositories(model))


def _time(value: object) -> str:
    """`2026-12-22T21:42:21Z` as the report writes times; any other form stays as it is."""
    text = str(value or "")
    found = re.fullmatch(r"(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}):\d{2}(?:\.\d+)?Z", text)
    return f"{found.group(1)} {found.group(2)} UTC" if found else plain_text(text)


def _sentence(text: object) -> str:
    """The text as a sentence. A bare value stays a value, and a directive name keeps its spelling."""
    text = " ".join(str(text or "").split())
    first, _, rest = text.partition(" ")
    if not rest:
        return text
    if re.fullmatch(r"[a-z]+", first):
        text = text[0].upper() + text[1:]
    return text + ("" if text.endswith((".", "!", "?")) else ".")


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


# --- Deployment ---------------------------------------------------------------------------------------


def _status(row: dict, open_ids: set[str]) -> str | None:
    """The table status of one header row, or None when the row belongs to the folded details."""
    key, state = str(row.get("id") or ""), str(row.get("state") or "")
    if key in open_ids:
        return f"⚠️ {state.capitalize()}"
    if state in _OPEN_STATES:
        return _OBSERVATION
    if state == "notice":
        return _NOTICE
    if state == "not checkable":
        return _UNKNOWN
    if state == "restricted" or (state == "observed" and key in _OBSERVED_PROTECTS):
        return _IN_PLACE
    return None


def _status_rank(status: str) -> int:
    order = (_OBSERVATION, _NOTICE, _UNKNOWN, _IN_PLACE)
    return order.index(status) + 1 if status in order else 0


def _summary(row: dict) -> str:
    # The status column already says the state.
    return str(row.get("summary") or "").removeprefix(f"{row.get('state')}: ")


def _related(ctx: Any, ids: list[str], controls: list[str]) -> list[str]:
    """The findings and §6 categories on the topic of an open protection."""
    lines = []
    if ids:
        pairs = []
        for finding_id in ids:
            entry = ctx.linkify_with_label(finding_id, compact=True)
            pairs.append((badge_of(entry), entry[entry.index("[") :] if "[" in entry else entry))
        lines += ["Related findings:", id_list(pairs)]
    if controls:
        lines.append("Controls: " + ", ".join(controls))
    return lines


def _result_cell(ctx: Any, row: dict, model: dict, status: str, sections: dict[str, str]) -> str:
    key = str(row.get("id") or "")
    advice = str(row.get("recommendation") or "")
    parts = [plain_text(_sentence(_summary(row)))]
    if status.startswith("⚠️"):
        own = links.finding_id(model, key)
        if own:
            parts.append(f"Fix: {ctx.linkify_with_label(own, compact=True)}")
        elif advice:
            parts.append(plain_text(advice))
        controls = [sections[title] for title in links.related_sections(key) if title in sections]
        parts += _related(ctx, [i for i in links.related_findings(model).get(key, []) if i != own], controls)
    else:
        reason, replaces_advice = _NO_FINDING.get(key, ("", False))
        # A limited response adds no finding at all; the response line above gives that reason.
        if status != _OBSERVATION or (links.check_of(model) is None and key not in _ALWAYS_NO_FINDING):
            reason, replaces_advice = "", False
        parts += [plain_text(text) for text in (reason, "" if replaces_advice else advice) if text]
    return "<br/>".join(part for part in parts if part)


def _certificate(tls: dict) -> list[str]:
    text = f"Valid for {tls.get('host')}"
    if tls.get("issuer"):
        text += f", issued by {tls['issuer']}"
    if tls.get("not_after"):
        text += f", expires {tls['not_after']}"
        days = tls.get("days_remaining")
        if days is not None:
            text += " (less than one day)" if days == 0 else f" ({_count(days, 'day')})"
    renewal = tls.get("renewal") if isinstance(tls.get("renewal"), dict) else {}
    status = {"warning": "⚠️ Renew now", "notice": _NOTICE}.get(str(renewal.get("state")), "✅ Valid")
    parts = [plain_text(text + ".")] + ([plain_text(renewal["summary"])] if renewal.get("summary") else [])
    return ["Certificate", status, "<br/>".join(parts)]


def _response_line(check: dict, http: dict) -> str:
    text = str(check.get("answer") or f"The address answered with HTTP {http.get('status')}.")
    kind = http.get("response_kind")
    if kind:
        label = kind.upper() if kind in ("html", "json") else kind.replace("_", " ")
        text += f" Response type: {label}."
    if reason := http.get("limitation"):
        text += f" Limited response, so no result here is a finding: {reason}"
    elif reason := http.get("notice"):
        text += f" {reason}"
    return plain_text(text)


def _exchange(check: dict) -> list[str]:
    evidence = check.get("evidence")
    if not isinstance(evidence, dict) or not evidence.get("status_line"):
        return []
    request = [str(line) for line in evidence.get("request") or []]
    received = [*request, *([""] if request else []), str(evidence["status_line"])]
    received += [f"{h.get('name')}: {h.get('value')}" for h in evidence.get("headers") or [] if isinstance(h, dict)]
    return [
        "",
        "**Recorded request and response.** Only evaluated headers; cookies and the body are not shown, and nonces, "
        "hashes and query values are masked with ….",
        "",
        "```text",
        *(value.replace("`", "'") for value in received),
        "```",
    ]


def _render_deployment(ctx: Any, model: dict, sections: dict[str, str]) -> list[str]:
    block, check = _deployment(model)
    if check is None:
        return []
    route = check.get("route") or {}
    if route.get("kind") == "proxy":
        way = f"through the proxy {plain_text(route.get('proxy') or '')}".rstrip()
    else:
        way = f"directly to `{route['address']}`" if route.get("address") else "directly"
    tls, http = check.get("tls"), check.get("http")
    facts = [f"**Address:** `{check.get('target')}`", f"checked {_time(check.get('checked_at'))}, {way}"]
    if isinstance(tls, dict):
        facts.append("`" + f"{tls.get('version')}, {tls.get('cipher')}".replace("`", "'") + "`")
    elif str(check.get("target") or "").startswith("http://"):
        facts.append("unencrypted HTTP, so no TLS and no certificate")
    facts.append(f"exposure declared by the operator: {plain_text(block.get('expected_exposure') or 'unknown')}")
    lines = ["### Deployment", "", " · ".join(facts), ""]
    if isinstance(http, dict):
        lines += [f"**Response:** {_response_line(check, http)}", ""]
    failure = check.get("failure")
    if isinstance(failure, dict):
        detail = plain_text(_sentence(failure.get("detail")))
        lines += [
            f"**Result:** ❔ Check failed ({plain_text(failure.get('stage'))}). {detail} The protections are unknown.",
            "",
        ]

    open_ids = {str(row["id"]) for row in links.open_rows(model)}
    shown, other = [], []
    for row in check.get("headers") or []:
        if not isinstance(row, dict):
            continue
        name, status = plain_text(row.get("header")), _status(row, open_ids)
        if status is None:
            text = _summary(row)
            other.append(f"- {name}: {plain_text(row.get('state'))}" + (f" ({plain_text(text)})" if text else ""))
        else:
            shown.append([name, status, _result_cell(ctx, row, model, status, sections)])
    shown.sort(key=lambda cells: _status_rank(cells[1]))
    if shown:
        lines += [_deployment_result(ctx, model, shown), ""]
    if isinstance(tls, dict):
        shown.append(_certificate(tls))
    if shown:
        lines += [fixed_table(("Protection", "Status", "Result and next step"), shown, (24, 17, 59)), ""]

    details = ["**Other headers of this response**", "", *other] if other else []
    details += _exchange(check)
    if check.get("limits"):
        details += ["", f"**Limits.** {plain_text(check['limits'])}"]
    if details:
        summary = "Other headers, recorded request and response, limits" if other else "Details and limits"
        lines += [f"<details><summary>{summary}</summary>", "", *details, "", "</details>", ""]
    return lines


def _deployment_result(ctx: Any, model: dict, shown: list[list[str]]) -> str:
    counts = Counter("open" if _status_rank(status) == 0 else status for _, status, _ in shown)
    parts = []
    if counts["open"]:
        own = links.finding_id(model)
        text = f"⚠️ {_count(counts['open'], 'open protection')}"
        parts.append(text + (f" ({ctx.linkify_with_label(own, compact=True)})" if own else ""))
    elif links.check_of(model) is not None:
        parts.append("✅ No open protection")
    if number := counts[_OBSERVATION] + counts[_NOTICE]:
        parts.append(f"{_count(number, 'observation')} without a finding")
    if counts[_UNKNOWN]:
        parts.append(f"{counts[_UNKNOWN]} not checkable")
    if counts[_IN_PLACE]:
        parts.append(f"{_count(counts[_IN_PLACE], 'protection')} in place")
    return "**Result:** " + " · ".join(parts)


# --- Platform -----------------------------------------------------------------------------------------


def _platform_result(row: dict) -> list[str]:
    """The result line of one repository, with the next step when the access did not suffice."""
    checks = _checks(row)
    counts = Counter(str(c.get("state")) for c in checks)
    reasons = sorted({str(c.get("reason")) for c in checks if c.get("reason")})
    if checks and counts["not checkable"] == len(checks):
        lines = [
            f"**Result:** ❔ Unknown. None of the {len(checks)} settings could be read"
            + (f" ({plain_text(', '.join(reasons))})" if reasons else "")
            + ". That is neither a gap nor a protection."
        ]
    else:
        parts = [
            f"{_PLATFORM_STATES[state].split()[0]} {counts[state]} {state}"
            for state in _PLATFORM_STATES
            if counts[state]
        ]
        lines = ["**Result:** " + " · ".join(parts) + ". A setting that is set is configured, not proven to work."]
        if counts["not checkable"]:
            lines[0] += " Not checkable means unknown, not missing."
    if "missing permission" in reasons:
        step = (
            "Name a read-only token with `--platform-token-env NAME`"
            if row.get("access") == "anonymous"
            else "Use a read-only token of an account with more access"
        )
        lines += ["", f"**Next step:** {step}. Most of these settings need administrator access to the repository."]
    return lines


def _render_platform(model: dict) -> list[str]:
    rows = _repositories(model)
    if not any(row.get("status") == "checked" for row in rows):
        return []
    lines = ["### Hosting Platform", ""]
    for row in rows:
        if row.get("status") != "checked":
            text = _PLATFORM_SKIP_TEXT.get(row.get("reason"), _PLATFORM_SKIP_TEXT["check_failed"])
            lines += [f"**Repository selection {row['selection']}:** {text}.", ""]
            continue
        access = "without a token" if row.get("access") == "anonymous" else "with a token"
        lines += [
            f"**Repository:** `{row.get('repository')}` on {_PLATFORMS.get(row.get('platform'), row.get('platform'))}"
            f" ({row.get('visibility')}) · checked {_time(row.get('checked_at'))}, {access}",
            "",
            *_platform_result(row),
            "",
        ]
        checks = _checks(row)
        order = list(_PLATFORM_STATES)
        checks.sort(key=lambda c: order.index(c["state"]) if c.get("state") in order else len(order))
        cells = [
            [
                f"{c['id']} · {plain_text(c.get('title'))}",
                _PLATFORM_STATES.get(c.get("state"), plain_text(c.get("state"))),
                plain_text(_sentence(c.get("reason"))) or "–",
            ]
            for c in checks
        ]
        if not cells:
            continue
        table = fixed_table(("Setting", "Status", "Reason"), cells, (52, 20, 28))
        if all(c.get("state") == "not checkable" for c in checks):
            # A table of equal rows says nothing the result line does not.
            summary = f"The {len(checks)} settings that could not be read"
            lines += [f"<details><summary>{summary}</summary>", "", table, "", "</details>", ""]
        else:
            lines += [table, ""]
    return lines


# --- Entry points -------------------------------------------------------------------------------------


def render(ctx: Any, section_links: Callable[[], dict[str, str]]) -> str:
    """The appendix, or an empty string when nothing was checked. ``section_links`` gives the link to each §6
    category by its title; it is empty in a report without §6."""
    model = ctx.yaml_data
    if not present(model):
        return ""
    own = links.finding_id(model)
    lines = [
        f'<a id="{links.ANCHOR[1:]}"></a>',
        HEADING,
        "",
        "These checks read the running deployment or the hosting platform, not the source code. They describe the state "
        "at the time of the check, not the examined source revision. "
        + (
            f"They add {ctx.linkify_with_label(own, compact=True)} and change no other finding, severity, or score."
            if own
            else "They change no finding, severity, or score."
        ),
        "",
        *_render_deployment(ctx, model, section_links()),
        *_render_platform(model),
    ]
    return "\n".join(lines).rstrip() + "\n"


def _deployment_scope(ctx: Any, model: dict) -> str:
    _, check = _deployment(model)
    if check is None:
        return ""
    head = f"**Deployment:** one request to `{check.get('target')}`"
    if isinstance(check.get("failure"), dict):
        return head.replace("one request to", "the check of") + " failed, so its protections are unknown"
    if links.check_of(model) is None:
        return head + " got a limited response, so its protections are unknown"
    count = len(links.open_rows(model))
    if not count:
        return head + " found no open protection"
    own = links.finding_id(model)
    named = f" ({ctx.linkify_with_label(own, compact=True)})" if own else ""
    return head + f" found {_count(count, 'open protection')}{named}"


def _platform_scope(model: dict) -> str:
    rows = _repositories(model)
    checked = [row for row in rows if row.get("status") == "checked"]
    if not rows:
        return ""
    if not checked:
        texts = {_PLATFORM_SKIP_TEXT.get(r.get("reason"), _PLATFORM_SKIP_TEXT["check_failed"]) for r in rows}
        return "**Platform settings:** " + "; ".join(sorted(texts))
    counts = Counter(str(c.get("state")) for row in checked for c in _checks(row))
    total = sum(counts.values())
    if counts["not checkable"] == total:
        text = f"unknown, because none of the {total} settings could be read"
        if all(row.get("access") == "anonymous" for row in checked):
            text += " without a token"
    else:
        text = ", ".join(f"{counts[state]} {state}" for state in _PLATFORM_STATES if counts[state])
        text += f" of {_count(total, 'setting')}"
    if len(checked) < len(rows):
        text += f"; {len(rows) - len(checked)} of {len(rows)} repositories not checked"
    return "**Platform settings:** " + text


def scope_lines(ctx: Any) -> list[str]:
    """What was checked beyond the source code, one line per check, for the Scope of §1."""
    model = ctx.yaml_data
    link = f"see [{links.SECTION}]({links.ANCHOR})" if present(model) else ""
    found = [line for line in (_deployment_scope(ctx, model), _platform_scope(model)) if line]
    return [f"{line}{'; ' + link if link else ''}." for line in found]


_SCOPE_END = re.compile(r"^(?:\*\*(?:Out of scope|Basis):\*\*|---\s*$)", re.MULTILINE)


def add_scope_lines(ctx: Any, md: str) -> str:
    """Put the scope lines next to the other coverage statements, before what is out of scope."""
    lines = scope_lines(ctx)
    start = md.find("### Scope")
    if not lines or start < 0:
        return md
    text = "\n\n".join(lines)
    found = _SCOPE_END.search(md, start)
    if found is None:
        return f"{md.rstrip()}\n\n{text}\n"
    return f"{md[: found.start()]}{text}\n\n{md[found.start() :]}"
