"""Terminal rendering of validated score results."""

from __future__ import annotations

import textwrap

from appsec_analyzer.engine import initialize

initialize()
from renderers.term_style import Style

from appsec_analyzer.score.collection import SCANNER_SCHEMAS
from appsec_analyzer.score.progress import _styled_repository_label


def _score_role(score: int | None) -> str:
    if score is None:
        return "warn"
    # Match the retained score renderer's visual bands; these are not CI gates.
    for ceiling, role in ((25, "critical"), (50, "high"), (75, "medium")):
        if score < ceiling:
            return role
    return "ok"


def _source_label(source: dict) -> str:
    if source.get("without_git"):
        return "directory without Git"
    return f"{source['head'][:12]} ({'dirty' if source['dirty'] else 'clean'})"


# How the area table words each control signal; the structured output keeps the signal names.
_SIGNAL_LABELS = {
    "control": "in place",
    "partial control": "partly in place",
    "weak control": "weak",
    "hypothesis": "not proven",
    "no control": "missing",
    "anti-pattern": "unsafe pattern",
}
MIN_LANGUAGE_SHARE = 1.0
MAX_COMPONENT_ROWS = 4


def _signals(row: dict) -> str:
    signals = row.get("signals") or {}
    known = [name for name in _SIGNAL_LABELS if name in signals]
    known += sorted(set(signals) - set(known))
    return ", ".join(f"{signals[name]} {_SIGNAL_LABELS.get(name, name)}" for name in known)


def _component_rows(components: list[dict]) -> list[str]:
    """One text per distinct component; components that differ only in their directory share it."""
    routes: dict[str, list[int]] = {}
    directories: dict[str, list[str]] = {}
    for component in components:
        names = [f"{t['name']} {t['version'] or ''}".strip() for t in component["technologies"]]
        language, runtime = component.get("language"), component.get("runtime")
        if language and not (runtime or "").startswith(f"{language} "):
            names.append(language)
        if runtime:
            names.append(runtime)
        text = " · ".join(names)
        directories.setdefault(text, []).append(component["directory"])
        counted = [t["routes"] for t in component["technologies"] if "routes" in t]
        routes.setdefault(text, []).extend(counted)
    rows = []
    for text, found in directories.items():
        if routes[text]:
            total = sum(routes[text])
            text += f" · {total} {'route' if total == 1 else 'routes'} read"
        if found != ["."]:
            shown = ", ".join("repository root" if name == "." else f"{name}/" for name in found[:2])
            text += f" ({shown}{f', +{len(found) - 2} more' if len(found) > 2 else ''})"
        rows.append(text)
    hidden = len(rows) - MAX_COMPONENT_ROWS
    return rows[:MAX_COMPONENT_ROWS] + ([f"+{hidden} more, see --json"] if hidden > 0 else [])


def _tech_stack_lines(stack: dict, st: Style, width: int) -> list[str]:
    """Declared technologies, then what the checks read of them."""
    languages = [row for row in stack["languages"] if row["share"] >= MIN_LANGUAGE_SHARE]
    rows: list[tuple[str, str]] = []
    if languages:
        rows.append(("Languages", " · ".join(f"{row['name']} {row['share']:.0f}%" for row in languages)))
    for side in ("frontend", "backend"):
        components = [c for c in stack["components"] if c["side"] == side]
        rows += [
            (side.capitalize() if index == 0 else "", text) for index, text in enumerate(_component_rows(components))
        ]
    for label, key in (("Data", "databases"), ("Security", "security_libraries"), ("Deployment", "deployment")):
        if stack[key]:
            rows.append((label, ", ".join(stack[key])))
    if not rows:
        return ["  No known technology declared."]

    checked: dict[str, list[str]] = {"covered": [], "partial": [], "not_covered": []}
    technologies = [t for c in stack["components"] if c["side"] == "backend" for t in c["technologies"]]
    for row in [*languages, *technologies]:
        limit = f" ({row['limit']})" if row.get("limit") else ""
        text = row["name"] + limit
        if text not in checked[row["coverage"]]:
            checked[row["coverage"]].append(text)
    lines: list[str] = []

    def add(label: str, text: str, role: str | None = None) -> None:
        wrapped = textwrap.wrap(text, width=max(20, width - 15), break_on_hyphens=False) or [""]
        for index, part in enumerate(wrapped):
            head = st(f"{label if index == 0 else '':<11}", "bold") if label else " " * 11
            lines.append(f"  {head}  {st(part, role) if role else part}")

    for label, text in rows:
        add(label, text)
    lines.append("")
    for label, key, role in (
        ("Checked", "covered", None),
        ("Partly", "partial", "warn"),
        ("Not checked", "not_covered", "warn"),
    ):
        if checked[key]:
            add(label, ", ".join(checked[key]), role)
    if lines[-1] == "":
        lines.pop()
    return lines


def render_text(result: dict, *, style: Style | None = None, width: int = 88) -> str:
    """Show score, coverage, ranked areas, then actionable finding references."""
    st = style if style is not None else Style(False)
    width = max(40, min(width, 120))
    source = result["source"]
    headline = f"{result['score']} / 100" if result["verdict"] == "scored" else result["verdict"]
    findings = result["findings"]
    complete = sum(status == "complete" for status in result["scanner_status"].values())
    rule = st("─" * min(width, 64), "muted")
    totals = " · ".join(st(f"{findings[severity]} {severity}", severity) for severity in ("critical", "high", "medium"))
    lines = [
        st("Security Score", "accent", "bold"),
        rule,
        f"  {st(headline, _score_role(result['score']), 'bold')}  (limited quick check)",
        "  Not a full security analysis; no exposure context.",
        rule,
        "",
        f"Repository: {_styled_repository_label(result['repo'], st)}",
        f"Coverage:   {result['checks_applicable']}/{result['checks_total']} applicable checks"
        f" · {complete}/{len(SCANNER_SCHEMAS)} scanners complete",
        f"Findings:   {result['findings_total']} (unverified) · {totals}",
    ]
    if result.get("reason"):
        lines += ["", st(f"Result: {result['reason']}", "warn")]
    for field, label in (
        ("unscored_findings", "Findings without a scored baseline"),
        ("excluded_findings", "Findings excluded by severity policy"),
    ):
        if result.get(field):
            detail = ", ".join(f"{count} {severity}" for severity, count in sorted(result[field].items()))
            lines.append(st(f"{label}: {detail}", "warn"))

    if "tech_stack" in result:
        lines += ["", st("Tech stack · as declared in the repository", "accent", "bold"), ""]
        lines += _tech_stack_lines(result["tech_stack"], st, width)

    if result["verdict"] == "scored":
        categories = sorted(
            result["categories"],
            key=lambda row: (row["score"] is None, row["score"] if row["score"] is not None else 0, row["label"]),
        )
        area_heading = "Areas · weakest first"
    else:
        categories = sorted(result["categories"], key=lambda row: row["label"])
        area_heading = "Areas · unscored"
    lines += ["", st(area_heading, "accent", "bold"), ""]
    if categories:
        area_width = max(len("Area"), *(len(row["label"]) for row in categories))
        lines += [
            st(f"  {'Area':<{area_width}}  {'Score':>10}  {'Checks':>6}  {'Findings':>8}  Controls", "bold"),
            st(f"  {'-' * area_width}  {'-' * 10}  {'-' * 6}  {'-' * 8}  {'-' * 8}", "muted"),
        ]
        for row in categories:
            score = f"{row['score']}/100" if result["verdict"] == "scored" and row["score"] is not None else "unscored"
            score = st(f"{score:>10}", _score_role(row["score"]) if result["verdict"] == "scored" else "warn")
            signals = _signals(row)
            lines.append(
                f"  {row['label']:<{area_width}}  {score}  {row['checks']:>6}  {row['findings']:>8}"
                + (f"  {signals}" if signals else "")
            )
    else:
        lines.append("  No applicable scoring areas.")

    lines += ["", st("Top findings · unverified", "accent", "bold"), ""]
    for index, finding in enumerate(result["top_findings"], start=1):
        count = finding["count"]
        severity = finding["severity"]
        role = severity if severity in {"critical", "high", "medium", "low"} else "warn"
        prefix = f"  {index:>2}. {severity.upper():<8} "
        title = textwrap.wrap(finding["title"], width=max(12, width - len(prefix)), break_on_hyphens=False) or [""]
        lines.append(st(f"  {index:>2}.", "muted") + " " + st(f"{severity.upper():<8}", role, "bold") + " " + title[0])
        lines.extend(" " * len(prefix) + part for part in title[1:])
        repeated = f"  · {count} occurrences" if count > 1 else ""
        location = textwrap.wrap(
            finding["location"] + repeated,
            width=width,
            initial_indent="      ",
            subsequent_indent="      ",
            break_on_hyphens=False,
        )
        lines.extend(st(part, "muted") for part in location)
        lines.append("")
    if lines[-1] == "":
        lines.pop()
    if not result["top_findings"]:
        lines.append(
            "  No scored-severity findings reported by the completed scanners; this does not establish safety."
        )
    if result["warnings"]:
        lines += ["", st("Warnings", "warn", "bold")]
        lines.extend(f"  - {warning}" for warning in result["warnings"])
    lines += [
        "",
        f"Source: {_source_label(source)} · {source['captured_files']} captured files",
        "Compare only commits of this repository with matching scoring and coverage settings.",
    ]
    return "\n".join(lines)
