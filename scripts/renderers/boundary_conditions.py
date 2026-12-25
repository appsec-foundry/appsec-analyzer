"""What the report can say about each trust-boundary condition (REQ-005, REQ-006).

A condition is `violated` only when an established finding proves it, `check` when a finding or a
control rating bears on it without proving it, `adequate` when only an adequate control rating does,
and `open` when nothing in the model examined it. An absent finding never reads as a working control.

This is a display derivation. It writes no `boundary_refs`, because such a reference can raise a
finding's effective severity, and it leaves the persisted `assumption_verdict` alone.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Iterable

import yaml
from contexts.prepare_trust_boundary_context import (
    PLUGIN_ROOT,
    boundary_crossing_type,
    boundary_leg_vocabulary,
    boundary_protected_components,
    finding_leg_candidates,
)
from shared._boundary_adjacency import is_adjacent
from shared._finding_state import evidence_established, is_refuted

STATES = ("violated", "check", "adequate", "open")
_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)
_SQL_CWES = frozenset({"CWE-89", "CWE-564"})
_SQL_RE = re.compile(r"(?<!no)sql", re.IGNORECASE)
_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9]{2,}")
# Words a boundary text shares with any query call; a match on one of them names no library or engine.
_GENERIC_WORDS = frozenset(
    "api app application binding builder call client connection construction data database driver embedded entity "
    "interface login memory model models object orm parameter parameters query queries raw repository repositories "
    "server service single spring sql statement storage store string user web".split()
)
_WEAK_RATINGS = ("unsafe", "missing", "weak", "partial")


@dataclass
class Condition:
    """One condition of a crossing with what the model holds against it."""

    text: str
    leg: str = ""
    violated: list[str] = field(default_factory=list)
    to_check: list[str] = field(default_factory=list)
    controls: list[dict] = field(default_factory=list)

    @property
    def state(self) -> str:
        if self.violated:
            return "violated"
        if self.to_check or any(_rating(row) in _WEAK_RATINGS for row in self.controls):
            return "check"
        return "adequate" if self.controls else "open"


@dataclass
class Crossing:
    """One displayed exchange: a boundary, or the two directions of one exchange with an outside party."""

    boundaries: list[dict]
    conditions: list[Condition] = field(default_factory=list)


@lru_cache(maxsize=1)
def _leg_map() -> dict[str, Any]:
    path = PLUGIN_ROOT / "data" / "cwe-boundary-legs.yaml"
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def _cwe(threat: dict) -> str:
    match = _CWE_RE.search(str(threat.get("cwe") or ""))
    return match.group(0).upper() if match else ""


def _in(section: str, name: str, cwe: str) -> bool:
    return bool(cwe) and cwe in ((_leg_map().get(section) or {}).get(name) or [])


def _denies(threat: dict, condition: Condition) -> bool:
    """An established finding whose weakness class is what the condition rules out."""
    cwe = _cwe(threat)
    if not cwe or not evidence_established(threat):
        return False
    terms = [term for rule in _leg_map().get("proof_terms") or [] if cwe in rule["proved_by"] for term in rule["terms"]]
    return any(re.search(rf"\b{re.escape(term)}", condition.text, re.IGNORECASE) for term in terms)


def _rating(control: dict) -> str:
    return str(control.get("effectiveness") or "").strip().casefold()


def _component(row: dict) -> str:
    return str(row.get("component") or row.get("component_id") or "")


def _places(row: dict) -> set[tuple[str, int]]:
    """The `file:line` locations a boundary, finding or control cites."""
    found = set()
    for key in ("evidence", "instances"):
        entries = row.get(key)
        for entry in entries if isinstance(entries, list) else [entries]:
            if isinstance(entry, dict) and entry.get("file") and isinstance(entry.get("line"), int):
                found.add((str(entry["file"]), entry["line"]))
    return found


def _usable(boundary: dict) -> bool:
    return boundary.get("resolution_status") == "resolved"


def _one_exchange(first: dict, second: dict) -> bool:
    """Both directions between one component and an outside party, read at the same code line."""
    return (
        _usable(first)
        and _usable(second)
        and "external" in (first.get("from"), first.get("to"))
        and (first.get("from"), first.get("to")) == (second.get("to"), second.get("from"))
        and bool(_places(first) & _places(second))
    )


def _group(boundaries: list[dict]) -> list[Crossing]:
    crossings: list[Crossing] = []
    for boundary in boundaries:
        partner = next(
            (c for c in crossings if len(c.boundaries) == 1 and _one_exchange(c.boundaries[0], boundary)), None
        )
        if partner:
            partner.boundaries.append(boundary)
        else:
            crossings.append(Crossing([boundary]))
    return crossings


def _legs_of(threat: dict, boundary: dict) -> set[str]:
    """The conditions the finding's weakness class bears on, including the classes used for display only."""
    cwe = _cwe(threat)
    legs = set(finding_leg_candidates(threat, boundary))
    legs |= {leg for leg in boundary_leg_vocabulary(boundary) if _in("display_legs", leg, cwe)}
    return legs


def _is_query_boundary(boundary: dict, tiers: dict[str, str]) -> bool:
    return boundary_crossing_type(boundary) == "internal" and tiers.get(str(boundary.get("to"))) == "data"


def _boundary_words(boundary: dict, names: dict[str, str]) -> set[str]:
    text = f"{boundary.get('enforcement_point') or ''} {names.get(str(boundary.get('to')), '')}"
    return {word.casefold() for word in _WORD_RE.findall(text)} - _GENERIC_WORDS


def _calls_the_store(threat: dict, words: set[str]) -> bool:
    """The traced data flow runs its query on the library or engine the boundary names.

    Only a call on that name counts (`sequelize.query`). An application can hold a second database, so an
    injection alone does not say which store it reaches.
    """
    trace = threat.get("mechanism_trace")
    connection = str(trace.get("connection") or "") if isinstance(trace, dict) else ""
    receivers = {match.casefold() for match in re.findall(r"([A-Za-z]\w*)(?=\.[A-Za-z_])", connection)}
    return bool(words & receivers)


def _is_sql_store(boundary: dict, names: dict[str, str]) -> bool:
    legs = " ".join(str(leg.get("condition") or "") for leg in boundary.get("assumption_legs") or [])
    text = f"{names.get(str(boundary.get('to')), '')} {boundary.get('assumption') or ''} {legs}"
    return bool(_SQL_RE.search(text))


def _conditions(boundary: dict) -> dict[str, Condition]:
    """The declared conditions by leg; the boundary's own sentence stands under the empty key."""
    found = {"": Condition(str(boundary.get("assumption") or ""))}
    for leg in boundary.get("assumption_legs") or []:
        if isinstance(leg, dict) and leg.get("leg") and leg.get("condition"):
            found[str(leg["leg"])] = Condition(str(leg["condition"]), str(leg["leg"]))
    return found


def _file(threat: dict, condition: Condition, *, reached: bool) -> None:
    """File the finding as proof only when it reaches the condition and denies what it says."""
    target = condition.violated if reached and _denies(threat, condition) else condition.to_check
    if threat["id"] not in target:
        target.append(str(threat["id"]))


def _place_finding(
    threat: dict, boundary: dict, conditions: dict[str, Condition], shared_line: bool, context: dict
) -> None:
    """File one finding under the condition it proves or bears on, or nowhere."""
    legs = _legs_of(threat, boundary)
    declared = sorted(leg for leg in legs if leg in conditions)

    links = [
        ref
        for ref in threat.get("boundary_refs") or []
        if isinstance(ref, dict) and ref.get("boundary_id") == boundary.get("id")
    ]
    if links:
        named = [str(ref.get("leg")) for ref in links if str(ref.get("leg")) in conditions]
        leg = named[0] if named else declared[0] if len(declared) == 1 else ""
        _file(threat, conditions[leg], reached=True)
        return
    if not _usable(boundary) or is_refuted(threat):
        return

    if _is_query_boundary(boundary, context["tiers"]):
        cwe = _cwe(threat)
        if not _in("sink_classes", "datastore-query", cwe):
            return
        sql_row = _is_sql_store(boundary, context["names"])
        if (cwe in _SQL_CWES) != sql_row and (sql_row or context["sql_stores"]):
            return
        condition = conditions.get("data-interpretation") or conditions[""]
        named = _calls_the_store(threat, _boundary_words(boundary, context["names"]))
        _file(threat, condition, reached=named and boundary.get("confidence") == "confirmed")
        return

    if is_adjacent(_component(threat), boundary) and _places(threat) & _places(boundary):
        single = len(declared) == 1
        reached = single and len(legs) == 1 and context["confirmed"] and not shared_line
        _file(threat, conditions[declared[0] if single else ""], reached=reached)
        return

    # A component's findings bear on its general entrance. A narrow exchange with one provider is not
    # its entrance: every finding of the component would land there.
    if (
        boundary_crossing_type(boundary) == "ingress"
        and boundary.get("kind") != "third-party"
        and _component(threat) in boundary_protected_components(boundary)
    ):
        if declared:
            _file(threat, conditions[declared[0]], reached=False)
        elif legs and len(conditions) == 1:
            _file(threat, conditions[""], reached=False)


def boundary_results(model: dict, boundaries: Iterable[dict]) -> list[Crossing]:
    """The displayed crossings of `boundaries` with the result of each condition, in the given order."""
    rows = [row for row in boundaries if isinstance(row, dict)]
    components = [row for row in model.get("components") or [] if isinstance(row, dict)]
    threats = [row for row in model.get("threats") or [] if isinstance(row, dict) and row.get("id")]
    controls = [row for row in model.get("security_controls") or [] if isinstance(row, dict)]
    names = {str(row.get("id")): str(row.get("name") or "") for row in components}
    tiers = {str(row.get("id")): str(row.get("tier") or "") for row in components}
    sql_stores = any(_is_query_boundary(row, tiers) and _is_sql_store(row, names) for row in rows)

    crossings = _group(rows)
    for crossing in crossings:
        own = crossing.boundaries
        elsewhere = {place for row in rows if row not in own for place in _places(row)}
        context = {
            "names": names,
            "tiers": tiers,
            "sql_stores": sql_stores,
            "confirmed": any(row.get("confidence") == "confirmed" for row in own),
        }
        by_boundary = [_conditions(row) for row in own]
        for boundary, conditions in zip(own, by_boundary, strict=True):
            for threat in threats:
                shared_line = bool(_places(threat) & _places(boundary) & elsewhere)
                _place_finding(threat, boundary, conditions, shared_line, context)
        proven = {f for conditions in by_boundary for c in conditions.values() for f in c.violated}
        cited: list[str] = []
        for conditions in by_boundary:
            for condition in conditions.values():
                # The other direction of the same exchange may already prove or list the finding.
                condition.to_check = [f for f in condition.to_check if f not in proven and f not in cited]
                cited += condition.to_check
        if not proven and not cited:
            places = {place for row in own if _usable(row) for place in _places(row)}
            by_boundary[0][""].controls = [
                row
                for row in controls
                if _rating(row) in (*_WEAK_RATINGS, "adequate")
                and _places(row) & places
                and any(is_adjacent(cid, b) for cid in row.get("component_ids") or [] for b in own)
            ]
        for conditions in by_boundary:
            stated = [condition for leg, condition in conditions.items() if leg]
            general = conditions[""]
            # The general sentence repeats its declared parts, so it stands only for its own result.
            if general.state != "open" or not stated:
                stated.insert(0, general)
            crossing.conditions += [condition for condition in stated if condition.text]
    return crossings
