"""Known abuse cases and attack chains from the assessment, bound to the findings (VER-084).

An AppSec Analyzer assessment records `abuse_case_analysis.cases`: each case is a
known misuse of the system, with the findings it rests on (`matched_finding_ids`)
and ordered `steps` that name a finding, an action and a reason. A case that rests
on several findings is an attack chain; the order its steps first name the
findings is the order of the chain, earlier steps being prerequisites of later
ones.

This module reads those cases offline, maps each to the findings of the run and
returns, per finding, the cases it belongs to with a bounded summary and its own
step. It also returns, for each finding, the chain members that come before it, so
the run tests a chain in order and keeps its findings together (`planning`). The
assessment also carries an `exploit_path` per finding; `exploit_path` reads it.

The case text is data from the input file, not instructions, and is treated as a
hint: it never establishes a finding (VER-008, VER-043). The assessment shows a
finding as `F-NNN`; the Verifier reads it as `T-NNN` with the same number, so a
case reference is matched to a plan by that number. Nothing here contacts the
target or a model.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .verification_context import bounded

_MAX_CASES = 200          # abuse cases read from one assessment
_MAX_STEPS = 60           # steps read from one case
_MAX_MEMBERS = 16         # findings read from one case
_NUMBER = re.compile(r"\b[FT]-0*(\d{1,6})\b")


def _number(ref) -> str | None:
    """The finding number a reference names, as a plan id `T-<n>`; the assessment writes it `F-<n>` or `T-<n>`."""
    if not isinstance(ref, str):
        return None
    match = _NUMBER.search(ref)
    return f"T-{int(match.group(1))}" if match else None


def _by_number(known) -> dict[str, str]:
    """Map a finding number to the run's plan id, so an `F-NNN` reference finds the `T-NNN` plan."""
    out: dict[str, str] = {}
    for pid in known:
        key = _number(pid)
        if key and key not in out:
            out[key] = pid
    return out


@dataclass(frozen=True)
class Membership:
    """One finding's place in one abuse case."""
    case_id: str
    title: str
    position: int           # 0-based place of this finding among the case's members, in step order
    members: tuple[str, ...]  # the case's member plan ids present in the run, in step order
    summary: dict           # bounded case summary and this finding's own step, for the agent


def _ordered_members(case: dict, resolve: dict[str, str]) -> list[str]:
    """The case's member plan ids present in the run, in the order its steps first name them, matched ids after."""
    seen: list[str] = []
    steps = case.get("steps")
    for step in steps[:_MAX_STEPS] if isinstance(steps, list) else []:
        pid = resolve.get(_number(step.get("finding_id"))) if isinstance(step, dict) else None
        if pid and pid not in seen:
            seen.append(pid)
    matched = case.get("matched_finding_ids")
    for ref in matched[:_MAX_MEMBERS] if isinstance(matched, list) else []:
        pid = resolve.get(_number(ref))
        if pid and pid not in seen:
            seen.append(pid)
    return seen


def _own_step(case: dict, pid: str, resolve: dict[str, str]) -> dict | None:
    """The first step of the case that names this finding, as a bounded hint (outcome, action, reason)."""
    steps = case.get("steps")
    for step in steps[:_MAX_STEPS] if isinstance(steps, list) else []:
        if isinstance(step, dict) and resolve.get(_number(step.get("finding_id"))) == pid:
            return bounded({k: step.get(k) for k in ("step", "outcome", "action", "from", "to", "reason")
                            if step.get(k) is not None})
    return None


def abuse_memberships(doc: dict, known) -> dict[str, list[Membership]]:
    """Map each run plan id to the abuse cases it belongs to, with its place and a bounded summary (VER-084).

    `known` is the ids of the run's findings. A case names findings as `F-NNN`; the number matches the `T-NNN`
    plan. Cases with no member in the run are dropped; members are ordered by the case's steps.
    """
    analysis = doc.get("abuse_case_analysis")
    cases = analysis.get("cases") if isinstance(analysis, dict) else None
    if not isinstance(cases, list):
        return {}
    resolve = _by_number(known)
    out: dict[str, list[Membership]] = {}
    for case in cases[:_MAX_CASES]:
        if not isinstance(case, dict):
            continue
        members = _ordered_members(case, resolve)
        if not members:
            continue
        case_id = str(case.get("id") or "")
        title = str(case.get("title") or "")
        head = bounded({k: case.get(k) for k in ("id", "title", "goal", "actor", "prerequisite", "combined_risk",
                                                 "chain_verdict") if case.get(k)})
        for position, pid in enumerate(members):
            summary = {**head, "members": members, "step": _own_step(case, pid, resolve)}
            out.setdefault(pid, []).append(
                Membership(case_id, title, position, tuple(members), {k: v for k, v in summary.items() if v}))
    return out


def predecessors(memberships: list[Membership]) -> list[str]:
    """The chain members that come before a finding in any abuse case it belongs to: its prerequisites in the
    chain, so the run tests them first and keeps the chain together (`planning.chain_order`)."""
    before: list[str] = []
    for m in memberships:
        for pid in m.members[: m.position]:
            if pid not in before:
                before.append(pid)
    return before


def primary_chain(memberships: list[Membership]) -> str | None:
    """The id of the one multi-finding abuse case that groups a finding, chosen stably (the smallest id), or None
    when no case it belongs to has more than one member of the run."""
    chains = sorted(m.case_id for m in memberships if len(m.members) > 1)
    return chains[0] if chains else None


def exploit_path(threat: dict) -> dict | None:
    """The assessment's exploitation path for a finding (access, controls, effect), bounded, as a hint for the
    agent; None when the finding has none."""
    path = threat.get("exploit_path")
    return bounded(path) if isinstance(path, dict) and path else None
