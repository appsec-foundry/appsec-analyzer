"""model/finding_routes.py: name the entry point of a finding that lies in the code handling it (REQ-064).

Findings name a route only when the step that reported them did. The others cite
lines inside a handler, while the route inventory names where the handler starts.
This joins the two from source, without a model. It runs on the finished register,
because the merge reads route references to tell findings apart.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from analyzers.handler_resolver import HandlerResolver
from analyzers.source_handlers import SourceHandlers, Span

from model.case_candidates import _admitted_files

#: Code that more routes share, such as a common page part, names no particular entry point.
MAX_ROUTES = 8
#: Values of these kinds do not come in with a request, so their lines say nothing about one.
_FIXED_VALUES = frozenset({"constant", "configuration"})


def add_handler_routes(
    threats: list[dict], routes: Iterable[Mapping[str, Any]], attack_surface: list[dict], root: Path
) -> int:
    """Add ``route_ids`` to findings without any, from their evidence or else their data flow.

    Only routes that ``attack_surface`` publishes are named. Returns the number of findings changed.
    """
    open_findings = [t for t in threats if not any(holder.get("route_ids") for holder in (t, *_instances(t)))]
    published = {rid for entry in attack_surface for rid in entry.get("route_ids") or []}
    rows = [row for row in routes if isinstance(row, Mapping) and row.get("route_id") in published]
    if not open_findings or not rows:
        return 0
    spans = _handler_spans(root.resolve(), rows)
    changed = 0
    for threat in open_findings:
        found = _routes_at(threat, threat.get("evidence"), spans)
        for instance in _instances(threat):
            if own := _routes_at(instance, instance, spans):
                instance["route_ids"] = sorted(own)
                found |= own
        if found:
            threat["route_ids"] = sorted(found)
            changed += 1
    return changed


def _instances(threat: Mapping[str, Any]) -> list[dict]:
    return [row for row in threat.get("instances") or [] if isinstance(row, dict)]


def _handler_spans(root: Path, rows: list[Mapping[str, Any]]) -> dict[str, list[tuple[int, int, str]]]:
    """Per file the first and last line of each handler and its route."""
    files = _admitted_files(root)
    admitted = set(files)
    handlers, resolver = SourceHandlers(root, files), HandlerResolver(root)
    spans: dict[str, list[tuple[int, int, str]]] = {}
    for row in rows:
        if not row.get("handler_file") or type(row.get("handler_line")) is not int:
            continue
        own: list[Span] = handlers.spans(row)
        if not own and (lines := resolver.handler_lines(dict(row))):
            own = [lines]
        for rel, first, last in own:
            if rel in admitted:
                spans.setdefault(rel, []).append((first, last, row["route_id"]))
    return spans


def _routes_at(holder: Mapping[str, Any], evidence: Any, spans: dict[str, list[tuple[int, int, str]]]) -> set[str]:
    source = holder.get("input_source")
    values = source.get("values") if isinstance(source, Mapping) else None
    flow = [
        place
        for value in values or []
        if isinstance(value, Mapping) and value.get("kind") not in _FIXED_VALUES
        for place in value.get("evidence") or []
    ]
    for places in (evidence if isinstance(evidence, list) else [evidence], flow):
        found = set().union(*(_handled_at(place, spans) for place in places))
        if found:
            return found if len(found) <= MAX_ROUTES else set()
    return set()


def _handled_at(place: Any, spans: dict[str, list[tuple[int, int, str]]]) -> set[str]:
    """The routes of the innermost handler around a line."""
    if not isinstance(place, Mapping) or type(place.get("line")) is not int:
        return set()
    around = [row for row in spans.get(str(place.get("file")), ()) if row[0] <= place["line"] <= row[1]]
    smallest = min((last - first for first, last, _route in around), default=None)
    return {route for first, last, route in around if last - first == smallest}
