"""Report text of the dependency check: the packages on a finding card and the line under Scope (REQ-057)."""

from __future__ import annotations

from collections import Counter

from model import dependency_finding
from model.dependency_finding import by_package, check_of, is_dependency_finding, is_malware_finding

from renderers.compact_tables import plain_text

_SHOWN_FILES = 3
_REASONS = {
    "no lockfile": "without a lockfile",
    "too large": "too large to read",
    "not readable by the scanner": "not readable by the scanner",
    "no exact version": "with dependencies that name no exact version",
}


def _cwe(value: str) -> str:
    return f"[{value}](https://cwe.mitre.org/data/definitions/{value.removeprefix('CWE-')}.html)"


def _rest(total: int, shown: int) -> list[str]:
    more = total - shown
    if more <= 0:
        return []
    return [f"- {more} more package{'' if more == 1 else 's'} in the YAML result under `meta.dependency_check`"]


def package_fields(finding: dict, model: dict) -> list[str]:
    """The packages behind the finding: every reported one, or the first ones to update and a count of the others."""
    check = check_of(model)
    if check is None or not is_dependency_finding(finding):
        return []
    if is_malware_finding(finding):
        packages = by_package(check["malicious"])
        lines = []
        for rows in packages[:20]:
            versions = ", ".join(dict.fromkeys(r["version"] for r in rows))
            reports = dict.fromkeys(i for r in rows for i in r["reports"])
            links = ", ".join(f"[{i}](https://osv.dev/vulnerability/{i})" for i in list(reports)[:3])
            lines.append(f"- `{rows[0]['name']}` {plain_text(versions)} ({plain_text(rows[0]['ecosystem'])}): {links}")
        return ["**Reported packages:**\n\n" + "\n".join(lines + _rest(len(packages), 20))]
    packages = by_package(check["outdated"])
    lines = []
    for rows in packages[: dependency_finding.SHOWN]:
        worst = rows[0]
        versions = ", ".join(dict.fromkeys(r["version"] for r in rows))
        kinds = " · " + ", ".join(map(_cwe, worst["cwes"])) if worst.get("cwes") else ""
        lines.append(
            f"- `{worst['name']}` {plain_text(versions)}, update to {plain_text(worst['fixed_version'])} or later: "
            f"{worst['severity']}{kinds}"
        )
    return ["**Update first:**\n\n" + "\n".join(lines + _rest(len(packages), len(lines)))]


def scope_line(model: dict) -> str:
    """What the check covered, how current its database was, and what it could not check; '' without a check."""
    check = check_of(model)
    if check is None:
        return ""
    if check["outcome"] == "failed":
        return f"**Dependencies:** not checked, because {plain_text(check['reason'])}."
    total = check.get("unchecked_total", len(check["unchecked"]))
    gaps = ""
    if total:
        names = ", ".join(f"`{row['path']}`" for row in check["unchecked"][:_SHOWN_FILES])
        counts = Counter(_REASONS[row["reason"]] for row in check["unchecked"])
        reasons = ", ".join(f"{number} {reason}" for reason, number in counts.items())
        more = f" and {total - _SHOWN_FILES} more" if total > _SHOWN_FILES else ""
        gaps = f" Not or only partly checked: {names}{more} ({reasons})."
    if check["outcome"] == "not_checked":
        return f"**Dependencies:** not checked, because {plain_text(check['reason'])}.{gaps}"
    database = check["database"]
    when = str(database.get("updated_at") or "unknown date")[:10]
    age = f"as of {when}" if database["current"] else f"saved on {when}, because it could not be updated"
    findings = [t for t in model.get("threats") or [] if is_dependency_finding(t)]
    result = "no finding" if not findings else f"{len(findings)} finding{'' if len(findings) == 1 else 's'}"
    return (
        f"**Dependencies:** {check['packages']} package versions compared with the OSV database {age}: {result}. "
        f"`sbom.cdx.json` lists the packages.{gaps}"
    )


def completion_line(model: dict) -> str:
    """The check's outcome for the closing console summary, malware first; '' without a check."""
    check = check_of(model)
    if check is None:
        return ""
    if check["outcome"] != "completed":
        return f"not checked: {check['reason']}"
    ids = {is_malware_finding(t): t["id"] for t in model.get("threats") or [] if is_dependency_finding(t)}

    def part(rows: list[dict], malware: bool, text: str) -> str:
        number = len(by_package(rows))
        visible = f" ({ids[malware].replace('T-', 'F-', 1)})" if malware in ids else ""
        return f"{number} package{'' if number == 1 else 's'} {text}{visible}"

    malicious, outdated = check["malicious"], check["outdated"]
    parts = [part(malicious, True, "reported as malicious, check first")] if malicious else []
    parts.append(
        part(outdated, False, "with known vulnerabilities to update") if outdated else "no important update open"
    )
    if not malicious:
        parts.append("no reported malware")
    if gaps := check.get("unchecked_total", len(check["unchecked"])):
        parts.append(f"{gaps} file{'' if gaps == 1 else 's'} not or only partly checked")
    return " · ".join(parts)
