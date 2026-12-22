"""Link the HTTPS check of the deployment to report content on the same topic (REQ-053).

The links are derived from fixed tables: each check row belongs to one topic, and each
topic names the CWEs of findings, the strength clusters, and the §6 control categories
it concerns. Only open results (weak, missing, unusable) are linked. A link adds a note;
it never changes a finding, severity, count, verdict, strength rating, or score, and no
model role sees the observation.
"""

from __future__ import annotations

import re

from model import deployment_finding

ANCHOR = "#https-check-of-the-deployment"
SECTION = "HTTPS Check of the Deployment"
OPEN_STATES = ("weak", "missing", "unusable")


# topic: (label, check rows, finding CWEs, strength clusters, §6 category titles without their number)
TOPICS: dict[str, tuple[str, frozenset, frozenset, frozenset, tuple[str, ...]]] = {
    "transport": (
        "transport security",
        frozenset({"https-redirect", "hsts"}),
        # Not CWE-311 or CWE-326: they also name unencrypted or weakly encrypted stored data.
        frozenset({"CWE-319", "CWE-523", "CWE-295", "CWE-297", "CWE-757"}),
        frozenset({"http_stack"}),
        ("Cryptography Secrets and Data Protection",),
    ),
    "csp": (
        "Content Security Policy",
        frozenset(
            {
                "csp",
                "csp-report-only",
                "object-src",
                "base-uri",
                "form-action",
                "connect-src",
                "upgrade-insecure-requests",
            }
        ),
        frozenset({"CWE-79", "CWE-80", "CWE-83", "CWE-87"}),
        frozenset({"http_stack"}),
        ("Browser and Cross-Origin Controls", "Output Encoding and Rendering Controls"),
    ),
    "framing": (
        "framing protection",
        frozenset({"framing"}),
        frozenset({"CWE-1021"}),
        frozenset({"http_stack"}),
        ("Browser and Cross-Origin Controls",),
    ),
    "cors": (
        "CORS",
        frozenset({"cors"}),
        frozenset({"CWE-942", "CWE-346"}),
        frozenset({"http_stack"}),
        ("Browser and Cross-Origin Controls",),
    ),
    "headers": (
        "browser security headers",
        frozenset({"content-type-options", "referrer-policy", "permissions-policy", "coop", "coep", "corp"}),
        frozenset({"CWE-693"}),
        frozenset({"http_stack"}),
        ("Browser and Cross-Origin Controls",),
    ),
    "disclosure": (
        "version disclosure",
        frozenset({"version-headers"}),
        frozenset({"CWE-497"}),
        frozenset(),
        ("Operations Runtime and Supply Chain Controls",),
    ),
    "cookies": (
        "cookie attributes",
        frozenset({"cookies"}),
        frozenset({"CWE-614", "CWE-1004", "CWE-1275", "CWE-352", "CWE-315"}),
        frozenset({"http_stack", "auth_session"}),
        ("Session and Token Controls",),
    ),
}
_TOPIC_OF_ROW = {row: topic for topic, spec in TOPICS.items() for row in spec[1]}


def check_of(yaml_data: dict) -> dict | None:
    meta = (yaml_data or {}).get("meta") or {}
    deployment = meta.get("deployment") if isinstance(meta, dict) else None
    check = deployment.get("https_check") if isinstance(deployment, dict) else None
    if not isinstance(check, dict) or check.get("outcome") != "completed":
        return None
    # Keep limited and older, unclassified observations in the deployment section.
    http = check.get("http")
    return check if isinstance(http, dict) and http.get("representative") is True else None


def open_rows(yaml_data: dict) -> list[dict]:
    """The check rows that leave a protection open, in check order."""
    check = check_of(yaml_data)
    if check is None:
        return []
    return [
        row
        for row in check.get("headers") or []
        if isinstance(row, dict) and row.get("state") in OPEN_STATES and row.get("id") in _TOPIC_OF_ROW
    ]


def _rows_by_topic(yaml_data: dict) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    for row in open_rows(yaml_data):
        grouped.setdefault(_TOPIC_OF_ROW[row["id"]], []).append(row)
    return grouped


def _cwe(finding: dict) -> str:
    return str(finding.get("cwe") or "").strip().upper()


def _finding_id(finding: dict) -> str:
    return str(finding.get("t_id") or finding.get("id") or "").strip()


def results_text(rows: list[dict]) -> str:
    """Open results in fixed words, for example `Content-Security-Policy missing`."""
    return ", ".join(f"{row.get('header')} {row.get('state')}" for row in rows)


def target(yaml_data: dict) -> str:
    return str((check_of(yaml_data) or {}).get("target") or "")


def is_deployment_finding(finding: dict) -> bool:
    """The finding that the check itself raised; it needs no note about the check."""
    return finding.get("source") == deployment_finding.SOURCE


def exchange_fields(yaml_data: dict) -> list[str]:
    """The recorded request and response of the finding the check raised, with a link to the full check."""
    text = deployment_finding.exchange_text(check_of(yaml_data) or {})
    if not text:
        return []
    return [
        "**Recorded request and response** — only evaluated headers; nonces, hashes and query values are masked. "
        f"All results: [{SECTION}]({ANCHOR}).",
        f"```text\n{text}\n```",
    ]


def finding_topics(finding: dict, yaml_data: dict) -> list[dict]:
    """The open check rows on the topic of one finding."""
    cwe = _cwe(finding)
    if not cwe or is_deployment_finding(finding):
        return []
    return [row for topic, rows in _rows_by_topic(yaml_data).items() if cwe in TOPICS[topic][2] for row in rows]


def finding_note(finding: dict, yaml_data: dict) -> str:
    """The card line of a finding whose topic the check found open, or ''."""
    rows = finding_topics(finding, yaml_data)
    if not rows:
        return ""
    return f"**Deployment check:** {results_text(rows)} ([{SECTION}]({ANCHOR}))."


def related_findings(yaml_data: dict) -> dict[str, list[str]]:
    """Per open check row, the ids of findings on the same topic, in register order."""
    findings = [t for t in (yaml_data or {}).get("threats") or [] if isinstance(t, dict)]
    related: dict[str, list[str]] = {}
    for topic, rows in _rows_by_topic(yaml_data).items():
        ids = [
            _finding_id(t)
            for t in findings
            if _cwe(t) in TOPICS[topic][2] and _finding_id(t) and not is_deployment_finding(t)
        ]
        for row in rows:
            # The finding the check raised for this row comes first.
            own = [
                _finding_id(t)
                for t in findings
                if is_deployment_finding(t) and row["id"] in (t.get("open_protections") or [])
            ]
            related[row["id"]] = own + ids
    return related


def related_sections(row_id: str) -> tuple[str, ...]:
    """The §6 category titles on the topic of one check row."""
    topic = _TOPIC_OF_ROW.get(row_id)
    return TOPICS[topic][4] if topic else ()


def cluster_note(cluster_id: str, yaml_data: dict) -> str:
    """The note on a strength cluster that the check contradicts, or ''."""
    rows = [row for topic, rows in _rows_by_topic(yaml_data).items() if cluster_id in TOPICS[topic][3] for row in rows]
    if not rows:
        return ""
    return f"Deployment check: {results_text(rows)} ([{SECTION}]({ANCHOR}))"


def section_notes(yaml_data: dict) -> dict[str, str]:
    """Per §6 category title, the note that names the open check results on its topic."""
    by_title: dict[str, list[dict]] = {}
    for topic, rows in _rows_by_topic(yaml_data).items():
        for title in TOPICS[topic][4]:
            by_title.setdefault(title, []).extend(rows)
    return {
        title: f"**Deployment check:** {results_text(rows)} ([{SECTION}]({ANCHOR}))."
        for title, rows in by_title.items()
    }


def _number(finding_id: str) -> str:
    """F-012 and T-012 name the same finding."""
    return re.sub(r"^[FT]-", "", str(finding_id).strip().upper())


def group_topics(finding_ids: list[str], yaml_data: dict) -> list[str]:
    """The labels of open check topics that concern any finding of a threat group."""
    wanted = {_number(i) for i in finding_ids}
    findings = [
        t for t in (yaml_data or {}).get("threats") or [] if isinstance(t, dict) and _number(_finding_id(t)) in wanted
    ]
    cwes = {_cwe(t) for t in findings}
    return [TOPICS[topic][0] for topic in _rows_by_topic(yaml_data) if cwes & TOPICS[topic][2]]


def effect_text(yaml_data: dict) -> str:
    """What the check adds to the findings: the finding it raised, or nothing."""
    own = next((_finding_id(t) for t in (yaml_data or {}).get("threats") or [] if is_deployment_finding(t)), "")
    if own:
        number = _number(own)
        return f"It changes no other finding, severity, or score. Open protections: [F-{number}](#f-{number})."
    return "It does not change any finding, severity, or score."


def summary_line(yaml_data: dict) -> str:
    """The Management Summary line naming the open check results, or ''."""
    rows = open_rows(yaml_data)
    if not rows:
        return ""
    count = len(rows)
    return (
        f"**Deployment check.** One request to `{target(yaml_data)}` found {count} open "
        f"{'protection' if count == 1 else 'protections'}: {results_text(rows)}. "
        f"See [{SECTION}]({ANCHOR}). {effect_text(yaml_data)}"
    )
