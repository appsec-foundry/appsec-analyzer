#!/usr/bin/env python3
"""REQ-055: the reading guide (README.md) of an assessment result.

Built from the packaged template ``templates/result-readme.md``, the packaged
mapping ``data/result-guide.yaml`` and the delivered model, without a model
call. Titles are the only analysis text in the guide; :func:`plain_title`
makes each one a single, inert line. Counts and severities use the report's
own rules (``renderers/_severity_rollup.py``).
"""

from __future__ import annotations

import collections
import re
import string
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import shared._finding_state as _finding_state  # noqa: E402
import yaml  # noqa: E402

from renderers import _severity_rollup  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / "templates" / "result-readme.md"
MAPPING = ROOT / "data" / "result-guide.yaml"
GUIDE_NAME = "README.md"
MODEL_NAME = "appsec-assessment.yaml"
SOURCE_REPOSITORY = "https://github.com/appsec-foundry/appsec-analyzer"
GENERATOR_NAME = "AppSec Analyzer"
MAX_ROWS = 100
MAX_TITLE = 90

_SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")
_PRIORITIES = ("P1", "P2", "P3")
_RELIABILITY = ("high", "medium", "low")
# The characters that could start markup, a link, HTML or an entity, or end a table cell, inside a cell.
_MARKDOWN_SPECIAL = re.compile(r"([\\`*_\[\]<>|~&])")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
# Web addresses would still become links on some viewers; written defanged, they stay text.
_ADDRESS = re.compile(r"(?i)(?<![\w.])((?:https?|ftp)://|www\.)")


_GUIDE_START = b"---\nguide_version: "


def load_mapping() -> dict:
    return yaml.safe_load(MAPPING.read_text(encoding="utf-8"))


def is_guide(path: Path) -> bool:
    """Whether ``path`` is a regular file that starts like a guide this module writes."""
    if path.is_symlink() or not path.is_file():
        return False
    with path.open("rb") as handle:
        return handle.read(len(_GUIDE_START)) == _GUIDE_START


def generator_info() -> dict:
    """Name, version and source of this Analyzer; release links only for a tagged release build."""
    from appsec_analyzer import ENGINE_VERSION
    from appsec_analyzer.version_info import build_info

    info = build_info() or {}
    tag = info.get("tag") or ""
    if tag:
        return {
            "name": GENERATOR_NAME,
            "version": tag.removeprefix("v"),
            "source": SOURCE_REPOSITORY,
            "release": f"{SOURCE_REPOSITORY}/releases/tag/{tag}",
            "output_schema": f"{SOURCE_REPOSITORY}/blob/{tag}/schemas/threat-model.output.schema.yaml",
        }
    return {
        "name": GENERATOR_NAME,
        "version": ENGINE_VERSION,
        "source": SOURCE_REPOSITORY,
        "release": None,
        "output_schema": None,
    }


def plain_title(value: object) -> str:
    """One line of at most MAX_TITLE characters that renders as plain text in a table cell."""
    text = " ".join(_CONTROL.sub(" ", str(value or "")).split())
    text = _ADDRESS.sub(lambda m: m.group(1).replace("://", "[:]//").replace("www.", "www[.]"), text)
    if len(text) > MAX_TITLE:
        text = text[: MAX_TITLE - 1].rstrip() + "…"
    return _MARKDOWN_SPECIAL.sub(r"\\\1", text) or "—"


def _value(value: object) -> str:
    """A schema value such as ``fully_viable`` or ``Critical`` as code; anything else as a plain title."""
    text = str(value or "")
    return f"`{text}`" if re.fullmatch(r"[A-Za-z0-9_-]{1,40}", text) else plain_title(text)


def _ids(values: object) -> list[str]:
    return [str(v) for v in values if isinstance(v, (str, int))] if isinstance(values, list) else []


def _id_key(value: str) -> tuple:
    """Order IDs by their number, so F-010 follows F-009."""
    return tuple(int(part) if part.isdigit() else part for part in re.split(r"(\d+)", value))


def _table(head: list[str], rows: list[list[str]], *, what: str, where: str) -> str:
    total = len(rows)
    if not rows:
        return f"No {what}."
    lines = ["| " + " | ".join(head) + " |", "| " + " | ".join("---" for _ in head) + " |"]
    lines += ["| " + " | ".join(cells) + " |" for cells in rows[:MAX_ROWS]]
    if total > MAX_ROWS:
        lines += ["", f"{total - MAX_ROWS} more {what} are not shown here; find all of them in `{where}`."]
    return "\n".join(lines)


def _abuse_status(model: dict) -> dict:
    analysis = model.get("abuse_case_analysis")
    if not isinstance(analysis, dict):
        return {"status": "not_run", "cases": 0}
    return {"status": analysis.get("status") or "not_run", "cases": len(analysis.get("cases") or [])}


def _business_status(model: dict) -> str:
    trace = model.get("business_context_trace")
    return (trace.get("status") if isinstance(trace, dict) else None) or "not_run"


def _requirements_status(model: dict) -> dict:
    meta = model.get("meta") or {}
    compliance = model.get("requirements_compliance")
    if isinstance(compliance, dict):
        return {
            "status": "checked",
            "requirements": compliance.get("total", 0),
            "failed": compliance.get("fail", 0),
            "partial": compliance.get("partial", 0),
        }
    return {"status": "not_run" if meta.get("check_requirements") else "not_configured"}


def _accepted_status(model: dict) -> dict:
    accepted = (model.get("meta") or {}).get("accepted_risks")
    count = len(accepted) if isinstance(accepted, list) else 0
    # The model records applied accepted risks only, not whether a list was configured.
    return {"status": "applied" if count else "none_recorded", "count": count}


def _coverage_gaps(meta: dict) -> dict:
    def files(rows):
        return sum(row.get("files", 0) for row in rows or [] if isinstance(row, dict))

    return {
        "unexamined_components": len({row.get("component") for row in meta.get("unexamined_source") or []}),
        "unexamined_files": files(meta.get("unexamined_source")),
        "unanalysed_files": files(meta.get("unanalysed_source")),
        "undecided_targets": len(meta.get("undecided_targets") or []),
    }


def _examined_commit(model: dict):
    inventory = model.get("source_inventory")
    if isinstance(inventory, dict):
        return {row.get("label"): row.get("head") for row in inventory.get("repositories") or []}
    return ((model.get("meta") or {}).get("git") or {}).get("commit_sha")


def front_matter(model: dict, *, generator: dict, generated: str, guide_version: int) -> dict:
    meta = model.get("meta") or {}
    findings = _severity_rollup.register_threats(model)
    tally = _severity_rollup.register_counts(model)
    by_severity = {label: tally[key] for label, key in zip(_SEVERITIES, _severity_rollup.DISTRIBUTION_KEYS)}
    reliability = collections.Counter(_finding_state.reliability(t) for t in findings)
    confirmed, _total = _severity_rollup.finding_confirmation(model)
    priorities = collections.Counter(str(m.get("priority") or "").upper() for m in model.get("mitigations") or [])
    counts = {}
    for key, value in model.items():
        if isinstance(value, list):
            counts[key] = len(value)
        elif key == "abuse_case_analysis" and isinstance(value, dict):
            counts["abuse_cases"] = len(value.get("cases") or [])
        elif key == "test_case_results" and isinstance(value, dict):
            counts["test_case_results"] = len(value.get("results") or [])
    return {
        "guide_version": guide_version,
        "generator": generator,
        "schema_version": meta.get("schema_version"),
        "analysis_version": meta.get("analysis_version"),
        "generated": generated,
        "depth": meta.get("assessment_depth"),
        "examined_commit": _examined_commit(model),
        "authoritative_file": MODEL_NAME,
        "section_counts": counts,
        "findings": {
            "total": sum(by_severity.values()),
            "by_severity": by_severity,
            "by_reliability": {level: reliability.get(level, 0) for level in _RELIABILITY},
            "exploitation_confirmed": confirmed,
        },
        "mitigations_by_priority": {p: priorities.get(p, 0) for p in _PRIORITIES},
        "abuse_case_analysis": _abuse_status(model),
        "business_context": _business_status(model),
        "requirements_catalog": _requirements_status(model),
        "accepted_risks": _accepted_status(model),
        "coverage_gaps": _coverage_gaps(meta),
    }


def _files(names: dict[str, str], mapping: dict) -> str:
    """One fixed line per written file; ``names`` maps each file to the file it copies, or to itself."""
    described = mapping["files"]
    order = {name: index for index, name in enumerate(described)}
    lines = []
    for name in sorted(names, key=lambda n: (order.get(names[n], len(order)), n != names[n], n)):
        base = names[name]
        text = described.get(base, "A file this run wrote.")
        if base != name:
            text = f"A copy of `{base}` with the run's name added."
        lines.append(f"- `{name}`: {text}")
    return "\n".join(lines)


def _findings_table(model: dict) -> str:
    priority = {m.get("id"): str(m.get("priority") or "") for m in model.get("mitigations") or []}
    rows = [
        t
        for t in _severity_rollup.register_threats(model)
        if _severity_rollup.register_severity(t) in ("Critical", "High")
    ]
    rows.sort(key=lambda t: (_SEVERITIES.index(_severity_rollup.register_severity(t)), _id_key(str(t.get("id")))))
    cells = [
        [
            _severity_rollup.display_id(str(t.get("id") or "")),
            _severity_rollup.register_severity(t),
            _finding_state.reliability(t).capitalize(),
            plain_title(t.get("title")),
            ", ".join(f"{mid} ({priority.get(mid) or '—'})" for mid in _ids(t.get("mitigation_ids"))) or "—",
        ]
        for t in rows
    ]
    return _table(
        ["Finding", "Severity", "Reliability", "Title", "Mitigations"],
        cells,
        what="Critical or High findings",
        where="threats",
    )


def _mitigations_table(model: dict) -> str:
    rows = [m for m in model.get("mitigations") or [] if str(m.get("priority") or "").upper() in ("P1", "P2")]
    rows.sort(key=lambda m: (str(m.get("priority")).upper(), _id_key(str(m.get("id")))))
    cells = [
        [
            str(m.get("priority")).upper(),
            str(m.get("id") or ""),
            _value(m.get("kind")),
            plain_title(m.get("title")),
            ", ".join(_severity_rollup.display_id(t) for t in _ids(m.get("threat_ids"))) or "—",
        ]
        for m in rows
    ]
    return _table(
        ["Priority", "Mitigation", "Kind", "Title", "Findings"],
        cells,
        what="P1 or P2 mitigations",
        where="mitigations",
    )


def _abuse_table(model: dict) -> str:
    analysis = model.get("abuse_case_analysis")
    if not isinstance(analysis, dict) or analysis.get("status") != "completed":
        status = analysis.get("status") if isinstance(analysis, dict) else "not_run"
        return f"Abuse case analysis did not run (status `{status}`)."
    cases = [c for c in analysis.get("cases") or [] if isinstance(c, dict)]
    rank = {label: index for index, label in enumerate(_SEVERITIES)}
    cases.sort(key=lambda c: (rank.get(str(c.get("combined_risk")), len(rank)), _id_key(str(c.get("id")))))
    cells = [
        [
            str(c.get("id") or ""),
            str(c.get("combined_risk")) if c.get("combined_risk") in _SEVERITIES else "—",
            _value(c.get("chain_verdict")),
            plain_title(c.get("title")),
            ", ".join(_ids(c.get("matched_finding_ids"))) or "—",
            ", ".join(_ids(c.get("blocking_mitigation_ids"))) or "—",
        ]
        for c in cases
    ]
    return _table(
        ["Abuse case", "Combined risk", "Chain verdict", "Title", "Findings", "Blocking mitigations"],
        cells,
        what="abuse cases",
        where="abuse_case_analysis.cases",
    )


def render_guide(model: dict, files: dict[str, str], *, generator: dict, generated: str) -> str:
    """The guide's Markdown for ``model``; ``files`` maps each written file to the file it copies, or to itself."""
    mapping = load_mapping()
    head = front_matter(model, generator=generator, generated=generated, guide_version=mapping["guide_version"])
    questions = "\n".join(
        f"| {q['question']} | {', '.join(f'`{s}`' for s in q['sections'])} |" for q in mapping["questions"]
    )
    families = "\n".join(
        f"| {f['family']} | `{f['pattern']}` | `{f['id']}` | "
        + (", ".join(f"`{link}`" for link in f["links"]) or "—")
        + " |"
        for f in mapping["id_families"]
    )
    return string.Template(TEMPLATE.read_text(encoding="utf-8")).substitute(
        front_matter=yaml.safe_dump(head, sort_keys=False, allow_unicode=True),
        files=_files(files, mapping),
        questions=questions,
        families=families,
        findings=_findings_table(model),
        mitigations=_mitigations_table(model),
        abuse_cases=_abuse_table(model),
    )
