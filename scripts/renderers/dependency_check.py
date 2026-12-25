"""Report text of the dependency check: the packages on a finding card and the line under Scope (REQ-057)."""

from __future__ import annotations

from calendar import month_name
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
            lines.append(
                f"- `{rows[0]['name']}` {plain_text(versions)} ({plain_text(rows[0]['ecosystem'])}){_place(rows[0])}: {links}"
            )
        return ["**Reported packages:**\n\n" + "\n".join(lines + _rest(len(packages), 20))]
    packages = by_package(check["outdated"])
    lines = []
    for rows in packages[: dependency_finding.SHOWN]:
        worst = rows[0]
        versions = ", ".join(dict.fromkeys(r["version"] for r in rows))
        since = min((r["public_since"] for r in rows if r.get("public_since")), default="")
        lines.append(
            f"- `{worst['name']}` {plain_text(versions)}, update to {plain_text(worst['fixed_version'])} or later: "
            f"{worst['severity']}{f' · public since {_month(since)}' if since else ''}"
        )
    fields = ["**Update first:**\n\n" + "\n".join(lines + _rest(len(packages), len(lines)))]
    return [*filter(None, [_patching(check, model, len(packages))]), *fields]


def _place(row: dict) -> str:
    place = row.get("evidence")
    return f" in `{place['file']}:{place['line']}`" if place else ""


def _month(day: str) -> str:
    return f"{month_name[int(day[5:7])]} {day[:4]}"


def _patching(check: dict, model: dict, total: int) -> str:
    """How long updates stayed open, and whether the repository shows a practice that would catch them."""
    late, since = dependency_finding.overdue(check)
    parts = []
    if late:
        parts.append(
            f"{late} of {total} package{'' if total == 1 else 's'} {'has' if late == 1 else 'have'} a vulnerability "
            f"that has been public for more than a year, the oldest since {_month(since)}. This points to "
            "irregular updates."
        )
    scanned, updated = (
        dependency_finding.practice(model, title) for title in (dependency_finding.SCANNING, dependency_finding.UPDATES)
    )
    missing = [
        text
        for state, text in ((scanned, "dependency scan (SCA) in the pipeline"), (updated, "Dependabot or Renovate"))
        if state is False
    ]
    if missing:
        them = "both" if len(missing) == 2 else "it"
        parts.append(f"The repository shows no {' and no '.join(missing)}; {them} may run outside it.")
    elif scanned and updated:
        parts.append("The repository has a dependency scan and an update tool, but these updates are still open.")
    return "**Patching:** " + " ".join(parts) if parts else ""


def _result(model: dict, link: bool) -> str:
    """The outcome in one phrase, malware first, so that 'nothing reported' is stated too."""
    check = check_of(model)
    ids = {is_malware_finding(t): t["id"] for t in model.get("threats") or [] if is_dependency_finding(t)}

    def part(rows: list[dict], malware: bool, text: str) -> str:
        number, finding = len(by_package(rows)), ids.get(malware, "").replace("T-", "F-", 1)
        shown = f" ([{finding}](#{finding.lower()}))" if finding and link else f" ({finding})" if finding else ""
        return f"{number} package{'' if number == 1 else 's'} {text}{shown}"

    malicious, outdated = check["malicious"], check["outdated"]
    return " · ".join(
        [
            part(malicious, True, "reported as malicious, check first") if malicious else "no reported malware",
            part(outdated, False, "with known vulnerabilities to update") if outdated else "no important update open",
        ]
    )


def summary_line(model: dict) -> str:
    """The outcome for the counts of the Management Summary; '' without a check."""
    check = check_of(model)
    if check is None:
        return ""
    if check["outcome"] != "completed":
        return f"**Dependencies:** not checked, because {plain_text(check['reason'])}"
    gaps = check.get("unchecked_total", len(check["unchecked"]))
    partly = f" · {gaps} file{'' if gaps == 1 else 's'} not or only partly checked, see [Scope](#scope)" if gaps else ""
    return f"**Dependencies:** {_result(model, link=True)}{partly}"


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
    return (
        f"**Dependencies:** {check['packages']} package versions compared with the OSV database {age}: "
        f"{_result(model, link=True)}. `sbom.cdx.json` lists the packages.{gaps}"
    )


def completion_line(model: dict) -> str:
    """The check's outcome for the closing console summary, malware first; '' without a check."""
    check = check_of(model)
    if check is None:
        return ""
    if check["outcome"] != "completed":
        return f"not checked: {check['reason']}"
    parts = [_result(model, link=False)]
    if gaps := check.get("unchecked_total", len(check["unchecked"])):
        parts.append(f"{gaps} file{'' if gaps == 1 else 's'} not or only partly checked")
    return " · ".join(parts)
