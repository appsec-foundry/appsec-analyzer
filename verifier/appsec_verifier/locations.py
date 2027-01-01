"""The code locations of a grouped finding, each tested and reported on its own (VER-082).

`split` narrows a finding of the assessment to each of its locations, offline, for `loader.classify`;
`planning.expand_variants` turns them into the plans a run tests, those a read can test first (`read_first`). The
other functions name a location and its result for the console and the reports.
"""

from __future__ import annotations

import re

_READS = ("GET", "HEAD", "OPTIONS", "PAGE", "ALL")
# The assessment says that a value comes with the URL, so opening a link tests it.
_IN_URL = re.compile(r"\bquery\s+(?:param|string)|\bquery_?params?\b|\breq(?:uest)?\.(?:query|args|GET)\b|"
                     r"\blocation\.(?:hash|search)\b|\bURL\s+(?:param|fragment)", re.IGNORECASE)
# What the finding says of its primary location only; another location keeps it only where its own entry says it.
_PRIMARY_ONLY = ("attack_steps", "attack_walkthrough", "mechanism_trace", "evidence_summary", "controls_in_place",
                 "affected_parameter", "input_source")
_MAX_NAMED = 12


def _spot(place) -> str | None:
    return f"{place['file']}:{place.get('line')}" if isinstance(place, dict) and place.get("file") else None


def _evidence_spots(holder: dict) -> list[str]:
    evidence = holder.get("evidence")
    return [s for e in (evidence if isinstance(evidence, list) else [evidence]) if (s := _spot(e))]


def _place(variant: dict, spots, primary: str | None) -> str | None:
    named = _evidence_spots(variant)
    files = [s.rsplit(":", 1)[0] for s in named]
    return next((s for s in named if s in spots),
                next((s for f in files for s in spots if s.rsplit(":", 1)[0] == f), None if named else primary))


def elsewhere(variants: list[dict], spots) -> list[dict]:
    """The declared variants whose evidence names code, but none of the grouped finding's locations or their files.
    Their request tests another place, such as one the Analyzer reports as a finding of its own, so a proof of it
    says nothing about a location of this finding."""
    return [v for v in variants if _place(v, spots, "primary") is None]


def split(threat: dict) -> list[tuple[str, dict]]:
    """`file:line` and the finding narrowed to it, for each location of a finding that groups several; empty for a
    finding with one. Entries at one line are one location. A request variant goes to the location its evidence
    names, else to the one in the same file; one that names no code belongs to the primary location, and one that
    names other code only to none (`elsewhere`). Another location gets neither the finding's scenario nor its routes:
    a request they name belongs to the primary location."""
    spots: dict[str, list[dict]] = {}
    for instance in threat.get("instances") or []:
        if spot := _spot(instance):
            spots.setdefault(spot, []).append(instance)
    if len(spots) < 2:
        return []
    primary = next((s for s in _evidence_spots(threat) if s in spots), next(iter(spots)))
    context = threat.get("verification_context")
    variants: dict[str, list[dict]] = {}
    for variant in (context or {}).get("variants", []):
        if spot := _place(variant, spots, primary):
            variants.setdefault(spot, []).append(variant)
    routed = any(i.get("route_ids") for rows in spots.values() for i in rows)
    out = []
    for spot, rows in spots.items():
        narrow = dict(threat)
        if spot != primary:
            narrow = {k: v for k, v in threat.items() if k not in _PRIMARY_ONLY}
            narrow.pop("scenario", None)
            narrow.update({k: v for row in reversed(rows) for k in ("scenario", *_PRIMARY_ONLY) if (v := row.get(k))})
        narrow["instances"] = rows
        evidence = threat.get("evidence")
        own = [e for e in (evidence if isinstance(evidence, list) else [evidence]) if _spot(e) == spot]
        narrow["evidence"] = own or [{k: rows[0][k] for k in ("file", "line") if k in rows[0]}]
        narrow["cwe"] = next((i["cwe"] for i in rows if isinstance(i.get("cwe"), str) and i["cwe"]), threat.get("cwe"))
        if routed or spot != primary:
            narrow["route_ids"] = [r for i in rows for r in i.get("route_ids") or []]
        if isinstance(context, dict):
            narrow["verification_context"] = {**context, "variants": variants.get(spot, [])}
        out.append((spot, narrow))
    return out


def read_first(plan) -> int:
    """The order of a finding's locations: 0 when a request the assessment names is a read, 1 when it says that the
    value comes with the URL, 2 when it says neither, 3 when every request it names writes. Ordering only."""
    methods = {str(e.method).upper() for e in plan.endpoints}
    if methods:
        return 0 if methods & set(_READS) else 3
    # The context is bounded and already plain data (verification_context.finding_context).
    return 1 if _IN_URL.search(f"{plan.brief} {plan.context.get('instances')}") else 2


def part(ref: dict) -> str:
    """How a result of a finding with several is named: its location, its declared variant, or both; else empty."""
    return " · ".join(str(ref[k]) for k in ("location", "variant") if ref.get(k))


def plan_part(plan) -> str:
    return part({"location": getattr(plan, "location", None), "variant": getattr(plan, "variant_id", None)})


def located(rows: list[dict]) -> bool:
    return any((r.get("finding_ref") or {}).get("location") for r in rows)


def by_location(rows: list[dict]) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for r in rows:
        ref = r.get("finding_ref") or {}
        out.setdefault(str(ref.get("location") or ref.get("instance") or ""), []).append(r)
    return out


def tested_text(rows: list[dict], further: int = 0) -> str:
    """`2/6 locations tested`, or the count of variants for a finding with one location. `further` locations have no
    result yet."""
    groups = list(by_location(rows).values()) if located(rows) else [[r] for r in rows]
    done = sum(any(r["verdict"] != "not-attempted" for r in g) for g in groups)
    return f"{done}/{len(groups) + further} {'locations' if located(rows) else 'variants'} tested"


_STATES = (("confirmed", "Confirmed at"), ("shown-without-exploit", "Shown without exploit at"),
           ("not-reproducible", "Not reproduced at"), ("blocked-by-control", "Blocked by a control at"),
           ("inconclusive", "Undecided at"), ("not-attempted", "Not tested"))


def location_results(rows: list[dict], overall, name=str) -> list[str]:
    """One phrase per result with the locations that have it, `Confirmed at a.ts:3, b.ts:7`. `overall` gives the
    verdict of one location's rows, `name` renders a location. Empty for a finding with one location."""
    if not located(rows):
        return []
    found: dict[str, list[str]] = {}
    for location, group in by_location(rows).items():
        found.setdefault(overall(group), []).append(name(location))
    out = []
    for state, label in _STATES:
        if names := found.get(state):
            more = f" and {len(names) - _MAX_NAMED} more" if len(names) > _MAX_NAMED else ""
            out.append(f"{label}{':' if state == 'not-attempted' else ''} {', '.join(names[:_MAX_NAMED])}{more}")
    return out
