"""The one finding for credentials that fixed rules found in the source (REQ-062).

It is added after all model work, so no model role sees it. A credential that another finding already reports is
linked to that finding instead of being reported again.
"""

from __future__ import annotations

from collections.abc import Mapping

from shared._finding_state import counts_toward_assessment

from model.deployment_finding import _next_id

SOURCE = "secret-check"
COMPONENT = "repository"
COMPONENT_NAME = "Repository"
CWE = "CWE-798"
TITLE = "Credentials stored in the source code"
MAX_ROWS = 500
MAX_UNCHECKED = 50
_MAX_EVIDENCE = 10
# Their format or place shows a real access; the other kinds rest on the name beside the value.
_STRONG = frozenset({"private-key", "provider-token", "connection-password"})
# Weaknesses that say "a credential is stored in the source", and those that say so only at the place itself.
_HARDCODED = frozenset({"CWE-798", "CWE-321", "CWE-259", "CWE-547", "CWE-260", "CWE-1392"})
_EXPOSED = frozenset(
    {"CWE-522", "CWE-1188", "CWE-540", "CWE-256", "CWE-312", "CWE-313", "CWE-200", "CWE-526", "CWE-538"}
)


def is_secret_finding(finding: object) -> bool:
    return isinstance(finding, dict) and finding.get("source") == SOURCE


def check_of(model: dict) -> dict | None:
    check = ((model or {}).get("meta") or {}).get("secret_check")
    return check if isinstance(check, dict) else None


def open_rows(check: dict) -> list[dict]:
    """The locations no other finding reports."""
    return [row for row in check["locations"] if "finding" not in row]


def _places(threat: dict) -> set[tuple[str, int]]:
    evidence = threat.get("evidence") or []
    rows = [*(evidence if isinstance(evidence, list) else [evidence]), *(threat.get("instances") or [])]
    return {
        (row["file"], row["line"])
        for row in rows
        if isinstance(row, dict) and isinstance(row.get("file"), str) and type(row.get("line")) is int
    }


def _reported(threats: list[dict], rows: list[Mapping]) -> dict[int, str]:
    """Credential -> the finding that reports it, at any place that holds the same value."""
    found: dict[int, str] = {}
    for threat in threats:
        cwes = {str(value).upper() for value in [threat.get("cwe"), *(threat.get("cwes") or [])]}
        # A finding the evidence review contradicted reports nothing.
        if not cwes & (_HARDCODED | _EXPOSED) or not counts_toward_assessment(threat):
            continue
        places = _places(threat)
        for row in rows:
            lines = row["near"] | row["uses"] if cwes & _HARDCODED else row["near"]
            if any((row["path"], line) in places for line in lines):
                found.setdefault(row["credential"], threat["id"])
    return found


def add(model: dict, found: Mapping) -> str | None:
    """Record the check in the model and add its finding; return the finding's ID.

    ``found`` is the result of `appsec_analyzer.secret_check.check`. A repeated step replaces an earlier one.
    """
    model["threats"] = [t for t in model.get("threats") or [] if not is_secret_finding(t)]
    model["mitigations"] = [m for m in model.get("mitigations") or [] if m.get("auto_source") != SOURCE]
    reported = _reported(model["threats"], found["rows"])
    rows = [
        {"path": row["path"], "line": row["line"], "kind": row["kind"]}
        | ({"finding": reported[row["credential"]]} if row["credential"] in reported else {})
        for row in found["rows"]
    ]
    # The finding lists the certain kinds first, and they stay when the list is cut.
    rows.sort(key=lambda row: ("finding" in row, row["kind"] not in _STRONG))
    model["meta"]["secret_check"] = {
        "files": found["files"],
        "locations_total": len(rows),
        "reported_elsewhere": sum("finding" in row for row in rows),
        "locations": rows[:MAX_ROWS],
        "left_out": found["left_out"],
        "unchecked_total": len(found["unread"]),
        "unchecked": found["unread"][:MAX_UNCHECKED],
    }
    own = [row for row in rows if "finding" not in row]
    if not own:
        return None
    rating = "High" if any(row["kind"] in _STRONG for row in own) else "Medium"
    # Equal values in several files are the one sign of shared secrets that no model can see, because it reads
    # masked values.
    files: dict[int, set[str]] = {}
    for row in found["rows"]:
        if row["credential"] not in reported:
            files.setdefault(row["credential"], set()).add(row["path"])
    shared = sum(len(paths) > 1 for paths in files.values())
    reuse = (
        f" {shared} {'value is' if shared == 1 else 'values are'} stored in more than one file, so systems or "
        "environments may share a credential."
        if shared
        else ""
    )
    captured = {(row["path"], row["line"]) for row in found["rows"] if row["captured"]}
    evidence = [{"file": r["path"], "line": r["line"]} for r in own if (r["path"], r["line"]) in captured]
    threat_id, fix_id = _next_id(model, "T"), _next_id(model, "M")
    model["threats"].append(
        {
            "id": threat_id,
            "component": COMPONENT,
            "component_name": COMPONENT_NAME,
            "source": SOURCE,
            "stride": "Information Disclosure",
            "cwe": CWE,
            "title": TITLE,
            "scenario": "Fixed rules found passwords, keys or tokens in code or configuration files. Everyone who can "
            "read the repository, a copy of it or its history can use them. The check does not test whether a "
            "credential is still valid." + reuse,
            "impact_description": "Whoever has a valid credential gets the access it gives, for example to a "
            "database, a cloud account or the ability to forge sessions.",
            "likelihood": rating,
            "impact": rating,
            "risk": rating,
            "effective_severity": rating,
            # The report cites captured files only. Files such as `.env` stay out of the capture and are named in
            # `meta.secret_check`.
            **({"evidence": evidence[:_MAX_EVIDENCE]} if evidence else {}),
            "mitigation_ids": [fix_id],
        }
    )
    model["mitigations"].append(
        {
            "id": fix_id,
            "kind": "fix",
            "title": "Replace the stored credentials and keep new ones out of the source",
            "priority": "P1" if rating == "High" else "P2",
            "severity": rating,
            "effort": "Medium",
            "threat_ids": [threat_id],
            "auto_emitted": True,
            "auto_source": SOURCE,
            "steps": [
                "Check each location. Ignore values that give no access, such as sample data.",
                "Replace every credential that is or was in use at its provider or system. Removing it from the "
                "files is not enough, because it stays in the Git history.",
                "Load the new value at run time from a secret store or the environment, and stop the application "
                "when it is missing instead of using a fallback.",
                "Exclude files such as `.env` from Git and check changes for credentials before they are merged.",
            ],
            "verification": "Run the assessment again and confirm that the locations are gone and the old "
            "credentials are rejected.",
        }
    )
    return threat_id
