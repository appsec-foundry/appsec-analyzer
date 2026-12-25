"""Report text of the dependency check: the packages on a finding card and the line under Scope (REQ-057)."""

from __future__ import annotations

from calendar import month_name
from collections import Counter

from model import dependency_finding
from model.dependency_finding import by_package, check_of, is_dependency_finding, is_malware_finding

from renderers.compact_tables import fixed_table, plain_text

SUMMARY_HEADING = "### Dependencies (SCA)"
_OSV = "https://osv.dev/vulnerability/"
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
            f"{worst['severity']}{f' · public since {_month(since)}' if since else ''}{_worst(rows)}"
        )
    fields = ["**Update first:**\n\n" + "\n".join(lines + _rest(len(packages), len(lines)))]
    return [*filter(None, [_patching(check, model)]), *fields]


def _place(row: dict) -> str:
    place = row.get("evidence")
    return f" in `{place['file']}:{place['line']}`" if place else ""


def _worst(rows: list[dict]) -> str:
    """The most severe vulnerability of a package with its CVE and the number of further ones; '' without a name."""
    worst = rows[0].get("worst")
    if not worst:
        return ""
    title = f" {plain_text(worst['title'])}" if worst.get("title") else ""
    return f"<br/>[{worst['id']}]({_OSV}{worst['osv_id']}){title}{_further(rows)}"


def _further(rows: list[dict]) -> str:
    more = max(row["vulnerabilities"] for row in rows) - 1
    return f" · {more} more rated High or Critical" if more else ""


def _month(day: str) -> str:
    return f"{month_name[int(day[5:7])]} {day[:4]}"


def _late(check: dict) -> str:
    """How many packages have a vulnerability that was public for over a year; '' without one."""
    late, since = dependency_finding.overdue(check)
    if not late:
        return ""
    total = len(by_package(check["outdated"]))
    return (
        f"{late} of {_count(total, 'vulnerable package')} {'has' if late == 1 else 'have'} a vulnerability "
        f"that has been public for more than a year, the oldest since {_month(since)}. This points to "
        "irregular updates."
    )


def _practice(model: dict) -> str:
    """Whether the repository shows a practice that would catch old packages; '' when that was not rated."""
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
        return f"The repository shows no {' and no '.join(missing)}; {them} may run outside it."
    if scanned and updated and check_of(model)["outdated"]:
        return "The repository has a dependency scan and an update tool, but these updates are still open."
    return ""


def _unsupported(check: dict) -> str:
    """The packages without further updates: up to three by name with the reason, and a count of the others."""
    rows = check.get("unsupported") or []
    if not rows:
        return ""

    def reason(row: dict) -> str:
        if row["status"] == "deprecated":
            return "deprecated by its maintainers"
        return f"end of life since {_month(row['since'])}" if row.get("since") else "end of life"

    names = [
        f"`{row['name']}` {plain_text(row['version'])} ({reason(row)})" for row in rows[: dependency_finding.SHOWN]
    ]
    more = f" and {len(rows) - len(names)} more" if len(rows) > len(names) else ""
    return ", ".join(names) + more


def _patching(check: dict, model: dict) -> str:
    """The state of patching on the finding card, with only what the check and section 6.11 show."""
    old = f"No longer maintained: {names}." if (names := _unsupported(check)) else ""
    parts = [part for part in (_late(check), old, _practice(model)) if part]
    return "**Patching:** " + " ".join(parts) if parts else ""


def _overall(check: dict, model: dict) -> str:
    """The patch level in one statement. Without a sign of poor patching it speaks only for what was checked."""
    late, old, outdated = _late(check), check.get("unsupported") or [], check["outdated"]
    unmaintained = f"{_count(len(old), 'package')} no longer maintained." if old else ""
    if late or any(row["status"] == "end_of_life" for row in old):
        text = " ".join(part for part in ("🟠 **Patching is insufficient.**", late, unmaintained) if part)
    elif old:
        text = f"🟡 {unmaintained}"
    elif outdated:
        text = "🟡 **Updates are open.** None of the packages is known to be overdue for more than a year."
    else:
        return "✅ No sign of poor patching in the checked packages"
    return " ".join(part for part in (text, _practice(model)) if part)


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
    """The outcome for the counts of the Management Summary, with a link to its section; '' without a check."""
    check = check_of(model)
    if check is None:
        return ""
    result = _result(model, link=True) if check["outcome"] == "completed" else "not checked"
    return f"**Dependencies (SCA):** {result}, see [details](#dependencies-sca)"


def summary_section(model: dict) -> str:
    """The section of the Management Summary: malware, vulnerabilities and gaps, each also when nothing was found."""
    check = check_of(model)
    if check is None:
        return ""
    if check["outcome"] != "completed":
        rows = [["Not checked", f"❔ {plain_text(check['reason'])}"]]
    else:
        ids = {is_malware_finding(t): t["id"] for t in model.get("threats") or [] if is_dependency_finding(t)}
        rows = [
            ["Overall", _overall(check, model)],
            ["Malware", _summary_cell(check["malicious"], ids.get(True), "🔴", "reported as malicious, check first")],
            ["Known vulnerabilities", _summary_cell(check["outdated"], ids.get(False), "🟠", "to update")],
        ]
        rows[2][1] += _left_out(check)
        if "unsupported" in check:
            names = _unsupported(check)
            limit = "Only some frameworks and npm deprecation notices are covered."
            rows.append(["No longer maintained", f"🟠 {names}" if names else f"None found. {limit}"])
        rows.append(["Coverage", f"{_count(check['packages'], 'package version')} compared with the OSV database"])
    if gaps := _gaps(check):
        rows[-1][1] += f"<br/>⚠️ {gaps}"
    return "\n".join([SUMMARY_HEADING, "", fixed_table(("Check", "Result"), rows, (24, 76))])


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


def _summary_cell(rows: list[dict], finding: str | None, mark: str, text: str) -> str:
    packages = by_package(rows)
    if not packages:
        return "✅ None reported" if mark == "🔴" else "✅ No High or Critical vulnerability with an available update"
    link = f" ([{(shown := finding.replace('T-', 'F-', 1))}](#{shown.lower()}))" if finding else ""
    lines = [f"{mark} {_count(len(packages), 'package')} {text}{link}"]
    for group in packages[: dependency_finding.SHOWN]:
        first, versions = group[0], ", ".join(dict.fromkeys(row["version"] for row in group))
        line = f"`{first['name']}` {plain_text(versions)}"
        # The cell is HTML, so an external link is written as such.
        if first.get("reports"):
            line += f' · <a href="{_OSV}{first["reports"][0]}">{first["reports"][0]}</a>'
        else:
            line += f" → {plain_text(first['fixed_version'])} · {first['severity']}"
            if worst := first.get("worst"):
                line += f' · <a href="{_OSV}{worst["osv_id"]}">{worst["id"]}</a>{_further(group)}'
        lines.append(line)
    if (more := len(packages) - dependency_finding.SHOWN) > 0:
        lines.append(f"and {more} more")
    return "<br/>".join(lines)


def _left_out(check: dict) -> str:
    """Serious vulnerabilities the finding leaves out, because no version closes them."""
    number = check["counts"].get("without_update", 0)
    if not number:
        return ""
    noun = "vulnerability has" if number == 1 else "vulnerabilities have"
    return (
        f"<br/>⚠️ {number} High or Critical {noun} no update yet and {'is' if number == 1 else 'are'} not in the finding"
    )


def _gaps(check: dict) -> str:
    """The files the check could not or only partly read, with the reasons; '' without a gap."""
    total = check.get("unchecked_total", len(check["unchecked"]))
    if not total:
        return ""
    names = ", ".join(f"`{row['path']}`" for row in check["unchecked"][:_SHOWN_FILES])
    counts = Counter(_REASONS[row["reason"]] for row in check["unchecked"])
    reasons = ", ".join(f"{number} {reason}" for reason, number in counts.items())
    more = f" and {total - _SHOWN_FILES} more" if total > _SHOWN_FILES else ""
    return f"Not or only partly checked: {names}{more} ({reasons})"


def scope_line(model: dict) -> str:
    """What the check covered, how current its database was, and what it could not check; '' without a check."""
    check = check_of(model)
    if check is None:
        return ""
    if check["outcome"] == "failed":
        return f"**Dependencies:** not checked, because {plain_text(check['reason'])}."
    gaps = f" {text}." if (text := _gaps(check)) else ""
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
