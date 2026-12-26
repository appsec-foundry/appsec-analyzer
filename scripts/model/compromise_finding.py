"""The one finding for signs that a repository was compromised (REQ-058).

It is added after all model work from the fixed check, so no model role sees it. It asks for a check and never says
that the repository is compromised.
"""

from __future__ import annotations

from model.deployment_finding import _next_id

SOURCE = "compromise-check"
COMPONENT = "repository"
COMPONENT_NAME = "Repository"
CWE = "CWE-506"
TITLE = "Signs of a possible repository compromise"
AUTOSTART = "automatic-start"
RATING = "High"
_MAX_EVIDENCE = 10


def is_compromise_finding(finding: object) -> bool:
    return isinstance(finding, dict) and finding.get("source") == SOURCE


def check_of(model: dict) -> dict | None:
    check = ((model or {}).get("meta") or {}).get("compromise_check")
    return check if isinstance(check, dict) else None


def suspicious(check: dict) -> bool:
    """Whether there is more than automatic start commands, which many projects use legitimately."""
    return any(row["sign"] != AUTOSTART for row in check["signs"])


def add(model: dict) -> str | None:
    """Add the finding for `meta.compromise_check`; return its ID. A repeated step replaces an earlier one."""
    model["threats"] = [t for t in model.get("threats") or [] if not is_compromise_finding(t)]
    model["mitigations"] = [m for m in model.get("mitigations") or [] if m.get("auto_source") != SOURCE]
    check = check_of(model)
    if check is None or not suspicious(check):
        return None
    threat_id, fix_id = _next_id(model, "T"), _next_id(model, "M")
    model["threats"].append(
        {
            "id": threat_id,
            "component": COMPONENT,
            "component_name": COMPONENT_NAME,
            "source": SOURCE,
            "stride": "Tampering",
            "cwe": CWE,
            "title": TITLE,
            "scenario": "The source contains patterns that known attacks leave in repositories. They can have a "
            "legitimate reason, so this does not show that the repository is compromised. Check each location first.",
            "impact_description": "If a location is malicious, its code can run on developer machines, build servers "
            "or in the application and steal credentials.",
            "likelihood": RATING,
            "impact": RATING,
            "risk": RATING,
            "effective_severity": RATING,
            "evidence": [{"file": row["file"], "line": row["line"]} for row in check["signs"][:_MAX_EVIDENCE]],
            "mitigation_ids": [fix_id],
        }
    )
    model["mitigations"].append(
        {
            "id": fix_id,
            "kind": "fix",
            "title": "Check the suspicious locations and remove malicious code",
            "priority": "P1",
            "severity": RATING,
            "effort": "Low",
            "threat_ids": [threat_id],
            "auto_emitted": True,
            "auto_source": SOURCE,
            "steps": [
                "Read each location in a viewer that shows invisible characters. Do not run the code or open the "
                "project in a trusted editor window before that.",
                "Find the commit that added it and ask its author whether the change is theirs.",
                "If nobody can explain it, remove the code and treat every machine and pipeline that ran it as "
                "compromised: rotate the credentials they could read and check their activity.",
            ],
            "verification": "Run the assessment again and confirm that only explained locations remain.",
        }
    )
    return threat_id
