"""REQ-012: proposed code changes for findings, checked against the examined source.

A model proposes how to fix each register finding that has a source location: a change to the
vulnerable lines, the place where a change that is not local belongs, or an existing control that
may already prevent the finding. This module selects those findings, checks every answer against the
admitted source, and turns accepted answers into the `proposed_fix` field the report renders.

Proposed code is untrusted model output. It is checked here, rendered as encoded code, and never run.
"""

from __future__ import annotations

import re

from runtime.model_secrets import ModelSecretError, quoted_from
from shared._finding_state import is_review_contradicted

# Findings one job proposes changes for; the reply schema allows no more.
FINDINGS_PER_JOB = 6
# Locations of one finding a job sees and may change (the card shows up to three excerpts).
MAX_LOCATIONS = 3
MAX_STEPS = 6
MAX_TEXT = 600
MAX_GUIDANCE = 2
OUTCOMES = ("change", "steps", "existing_control")
_IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]*")


def _clip(text, limit: int) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _locations(threat: dict) -> list[tuple[str, int]]:
    """The finding's distinct locations in register order: its instances, else its first evidence."""
    rows = [row for row in threat.get("instances") or [] if isinstance(row, dict)]
    if len(rows) < 2:
        rows = [row for row in (threat.get("evidence") or [])[:1] if isinstance(row, dict)]
    seen: list[tuple[str, int]] = []
    for row in rows:
        file, line = row.get("file"), row.get("line")
        if isinstance(file, str) and file and type(line) is int and line > 0 and (file, line) not in seen:
            seen.append((file, line))
    return seen


def _requirements(threat: dict, catalog) -> list[dict]:
    """The catalog requirements this finding breaks, with the implementation the catalog prescribes."""
    if not catalog:
        return []
    wanted = [str(rid) for rid in threat.get("violated_requirements") or [] if rid]
    if threat.get("requirement_id"):
        wanted.append(str(threat["requirement_id"]))
    items = {item["id"]: item for row in catalog.get("rows") or [] for item in row.get("requirements") or []}
    found = []
    for rid in dict.fromkeys(wanted):
        item = items.get(rid)
        if item is None:
            continue
        guidance = [
            {"blueprint": g.get("blueprint"), "section": g.get("section"), "guidance": _clip(g.get("guidance"), 1200)}
            for g in (item.get("blueprint_guidance") or [])[:MAX_GUIDANCE]
        ]
        found.append(
            {"id": rid, "text": _clip(item.get("text"), 300), **({"blueprint_guidance": guidance} if guidance else {})}
        )
    return found


def findings_to_fix(model: dict, split, catalog=None) -> dict[str, list[dict]]:
    """Job requests for the register findings with a source location, by component id, in register order.

    `split` turns a workspace location into `(repository_id, path)`. A location it cannot resolve is left out;
    a finding without any resolvable location gets no request and keeps its steps. A finding the evidence review
    contradicted gets no fix (REQ-040, REQ-056).
    """
    groups: dict[str, list[dict]] = {}
    for threat in model.get("threats") or []:
        key, component = str(threat.get("id") or ""), threat.get("component")
        if not re.fullmatch(r"T-\d{3,}", key) or not isinstance(component, str):
            continue
        if is_review_contradicted(threat):
            continue
        locations = []
        for file, line in _locations(threat):
            try:
                rid, path = split(file)
            except ValueError:
                continue
            locations.append({"repository_id": rid, "file": path, "line": line})
            if len(locations) == MAX_LOCATIONS:
                break
        if not locations:
            continue
        remediation = threat.get("remediation") if isinstance(threat.get("remediation"), dict) else {}
        steps = [_clip(step, 300) for step in remediation.get("steps") or [] if isinstance(step, str) and step.strip()]
        request = {
            "key": key,
            "title": _clip(threat.get("title"), 200),
            "severity": str(threat.get("risk") or ""),
            "scenario": _clip(threat.get("scenario"), MAX_TEXT),
            "locations": locations,
            "steps": steps[:MAX_STEPS],
        }
        if threat.get("cwe"):
            request["cwe"] = str(threat["cwe"])
        if requirements := _requirements(threat, catalog):
            request["requirements"] = requirements
        groups.setdefault(component, []).append(request)
    return groups


def _source(scope, cache: dict, repository_id: str, path: str) -> list[str] | None:
    """The admitted, masked lines of one file, as a job is served them; None outside the scope."""
    key = (repository_id, path)
    if key not in cache:
        lines: list[str] = []
        try:
            while True:
                piece = scope.read(repository_id, path, len(lines) + 1, len(lines) + 399)
                lines.extend(piece["lines"])
                if len(piece["lines"]) < 399:
                    break
        except ValueError:  # ScopeError: past the last line, over the byte limit, or outside the scope
            if not lines:
                cache[key] = None
                return None
        cache[key] = lines
    return cache[key]


def _shown(scope, line: str) -> str | None:
    """The line as a job's prompt showed it: masked with every value learned in the scope; None if unmaskable."""
    secrets = getattr(scope, "model_secrets", None)
    if secrets is None:
        return None
    try:
        return secrets.text(line)
    except ModelSecretError:
        return None


def _same(scope, proposed: str, actual: str) -> bool:
    """Whether a proposed line copies the source line as stored or as the prompt showed it."""
    if proposed.rstrip() == actual.rstrip():
        return True
    shown = _shown(scope, actual)
    return shown is not None and proposed.rstrip() == shown.rstrip()


def _place_errors(scope, cache, row: dict, allowed, what: str) -> list[str]:
    """Errors of a cited place: it must be readable in this job and name a line that exists."""
    key = (row["repository_id"], row["file"])
    if key not in allowed:
        return [f"{what} {row['file']} is not a readable source of this job"]
    lines = _source(scope, cache, *key)
    if lines is None or row["line"] > len(lines):
        return [f"{what} {row['file']}:{row['line']} does not exist"]
    return []


def _named_errors(scope, cache, row: dict, allowed, what: str) -> list[str]:
    """A named project part must stand at its cited line, so a reader finds it there."""
    errors = _place_errors(scope, cache, row, allowed, what)
    if errors:
        return errors
    names = _IDENTIFIER.findall(row["name"])
    text = _source(scope, cache, row["repository_id"], row["file"])[row["line"] - 1]
    if not names or not quoted_from(names[-1], text, getattr(scope, "model_secrets", None)):
        return [f"{what} {row['name']!r} is not written at {row['file']}:{row['line']}; cite the line that defines it"]
    return []


def _change_errors(scope, cache, finding: dict, change: dict, allowed) -> list[str]:
    key = (change["repository_id"], change["file"])
    where = f"{change['file']}:{change['start_line']}"
    if key not in allowed:
        return [f"change at {where} is not in a readable source of this job"]
    lines = _source(scope, cache, *key)
    if lines is None:
        return [f"change at {where} names a file outside the examined source"]
    number = change["start_line"]
    errors: list[str] = []
    for row in change["lines"]:
        if row["op"] == "add":
            continue
        if number > len(lines):
            errors.append(f"change at {where}: line {number} does not exist")
            break
        if not _same(scope, row["text"], lines[number - 1]):
            errors.append(
                f"change at {where}: the {row['op']} line {number} differs from the source line; copy removed, "
                "vulnerable and context lines exactly from the served source"
            )
            break
        number += 1
    ops = {row["op"] for row in change["lines"]}
    if not ops & {"remove", "add"}:
        errors.append(f"change at {where} removes and adds nothing")
    if not ops & {"remove", "vulnerable"}:
        errors.append(f"change at {where} marks no vulnerable or removed line")
    return errors


def entry_errors(scope, finding: dict, entry: dict, allowed, cache=None) -> list[str]:
    """Why one proposal cannot stand, checked against the admitted source; [] when it can."""
    cache = {} if cache is None else cache
    errors: list[str] = []
    outcome = entry["outcome"]
    changes = entry.get("changes") or []
    if outcome == "change":
        if not changes:
            errors.append("outcome change needs changes")
        spans: list[tuple[tuple, int, int]] = []
        for change in changes:
            errors += _change_errors(scope, cache, finding, change, allowed)
            kept = sum(row["op"] != "add" for row in change["lines"])
            spans.append(
                ((change["repository_id"], change["file"]), change["start_line"], change["start_line"] + kept - 1)
            )
        for n, (key, start, end) in enumerate(spans):
            if any(key == other and start <= o_end and o_start <= end for other, o_start, o_end in spans[:n]):
                errors.append(f"changes overlap in {key[1]}")
        covered = any(
            (loc["repository_id"], loc["file"]) == key and start <= loc["line"] <= max(start, end)
            for loc in finding["locations"]
            for key, start, end in spans
        )
        if changes and not covered:
            errors.append(
                "no change covers a supplied location; change the vulnerable lines, or use outcome steps with "
                "the location where the change belongs"
            )
    elif changes:
        errors.append(f"outcome {outcome} proposes no changes; leave changes out")
    if outcome == "steps":
        if not entry.get("location"):
            errors.append("outcome steps needs the location where the change belongs")
        else:
            errors += _place_errors(scope, cache, entry["location"], allowed, "location")
    if outcome == "existing_control":
        if not entry.get("control"):
            errors.append("outcome existing_control needs the control with the line that applies it")
        else:
            errors += _named_errors(scope, cache, entry["control"], allowed, "control")
    for row in entry.get("built_on") or []:
        errors += _named_errors(scope, cache, row, allowed, "built_on")
    supplied = {row["id"] for row in finding.get("requirements") or []}
    for rid in entry.get("requirement_ids") or []:
        if rid not in supplied:
            errors.append(f"requirement {rid} was not supplied for this finding")
    return errors


def check(scope, findings: list[dict], artifact: dict, allowed) -> list[str]:
    """Every error of a reply, each prefixed with its finding key; [] when the reply can be accepted."""
    by_key = {finding["key"]: finding for finding in findings}
    cache: dict = {}
    errors: list[str] = []
    seen: set[str] = set()
    for entry in artifact["fixes"]:
        key = entry["key"]
        if key not in by_key:
            errors.append(f"{key}: names no supplied finding")
        elif key in seen:
            errors.append(f"{key}: appears more than once")
        else:
            seen.add(key)
            errors += [f"{key}: {error}" for error in entry_errors(scope, by_key[key], entry, allowed, cache)]
    return errors


def keep_valid(scope, findings: list[dict], artifact: dict, allowed) -> dict:
    """The reply without the proposals that still fail; their findings keep their steps."""
    by_key = {finding["key"]: finding for finding in findings}
    cache: dict = {}
    kept, seen = [], set()
    for entry in artifact.get("fixes") or []:
        key = entry.get("key")
        if key in by_key and key not in seen and not entry_errors(scope, by_key[key], entry, allowed, cache):
            kept.append(entry)
            seen.add(key)
    return {**artifact, "fixes": kept}


def proposed_fix(entry: dict, qualify) -> dict:
    """The report field of one accepted proposal, with workspace locations (`qualify(repository_id, path)`)."""

    def place(row: dict, *, line_key: str = "line") -> dict:
        return {"file": qualify(row["repository_id"], row["file"]), "line": row[line_key]}

    field: dict = {"outcome": entry["outcome"], "reason": entry["reason"], "check": entry["check"]}
    if entry.get("changes"):
        field["changes"] = [
            {
                **place(change, line_key="start_line"),
                "lines": [dict(op=r["op"], text=r["text"]) for r in change["lines"]],
            }
            for change in entry["changes"]
        ]
    if entry.get("built_on"):
        field["built_on"] = [{"name": row["name"], **place(row)} for row in entry["built_on"]]
    if entry.get("requirement_ids"):
        field["requirement_ids"] = list(entry["requirement_ids"])
    if entry.get("location"):
        field["location"] = place(entry["location"])
    if entry.get("control"):
        field["control"] = {"name": entry["control"]["name"], **place(entry["control"])}
    return field


def attach(merged: dict, accepted: dict[str, dict], qualify) -> None:
    """Give each merged finding its accepted proposal; a finding without one keeps no stale proposal."""
    for row in merged.get("threats") or []:
        row.pop("proposed_fix", None)
        entry = accepted.get(row.get("t_id"))
        if entry is not None:
            row["proposed_fix"] = proposed_fix(entry, qualify)
