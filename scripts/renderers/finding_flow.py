"""Recorded entry points, parameters and evidence review shared by the report and SVG export."""

from __future__ import annotations

import re
from typing import Any, NamedTuple

from shared import _finding_state

# REQ-054: how a request carries a value, in reader wording.
_INPUT_LOCATION = {
    "json": "JSON field",
    "form": "form field",
    "query": "query parameter",
    "path": "path parameter",
    "header": "header",
}
_ROUTE_SITE = re.compile(r"^(registered|handler): (\S+:\d+)$")


class Entry(NamedTuple):
    point: str
    route_id: str
    shared: bool
    access: str
    site: str


def _route_site(notes: Any) -> str:
    """Where the route inventory found the route's registration, from the notes it wrote for the entry."""
    sites = {}
    for part in str(notes or "").split(";"):
        if match := _ROUTE_SITE.match(part.strip()):
            sites.setdefault(match.group(1), match.group(2))
    site = sites.get("registered") or sites.get("handler")
    return site or ""


def entries_for(t: dict, surface: Any) -> list[Entry]:
    """REQ-054: the entry points of the finding's routes, as the route inventory found them in the code.

    A route without a login is reachable from the internet only if the application is exposed there; the
    repository does not show that, so the line states it as a condition.
    """
    wanted = {str(route) for route in t.get("route_ids") or [] if route}
    if not wanted or not isinstance(surface, list):
        return []
    result = []
    for entry in surface:
        if not isinstance(entry, dict) or not entry.get("entry_point"):
            continue
        routes = entry.get("route_ids") or []
        registrations = entry.get("registrations") or {}
        for route_id in routes:
            if route_id not in wanted:
                continue
            # A combined login flag or location cannot identify a shared route's registration.
            shared = len(routes) > 1 or bool(registrations)
            registration = (registrations.get(route_id) or {}) if shared else entry
            notes = registration.get("notes")
            access = _access(registration.get("auth_required"), notes)
            result.append(Entry(entry["entry_point"], route_id, shared, access, _route_site(notes)))
    return result


def _access(auth: bool | None, notes: str | None) -> str:
    if auth is True:
        return "login required"
    if auth is False:
        access = "no login required"
    elif "public-by-design" in str(notes or ""):
        access = "public by design, no login check found"
    else:
        return "whether a login is required was not determined"
    return access + "; reachable from the internet if the application is exposed there"


def parameters(t: dict) -> list[tuple[str, str]]:
    """REQ-054: the request parameters that carry the input, as the analysis named them.

    The names come from the finding and its verification plan, which are model text; they stay plain text.
    """
    named: list[tuple[str, str]] = []
    context = t.get("verification_context") if isinstance(t.get("verification_context"), dict) else {}
    for variant in context.get("variants") or []:
        request = variant.get("request") if isinstance(variant, dict) else None
        inputs = request.get("inputs") if isinstance(request, dict) else None
        for item in inputs or []:
            if isinstance(item, dict) and str(item.get("name") or "").strip():
                pair = (_INPUT_LOCATION.get(str(item.get("location")), "parameter"), str(item["name"]).strip())
                if pair not in named:
                    named.append(pair)
    affected = str(t.get("affected_parameter") or "").strip()
    if affected and all(name != affected for _, name in named):
        named.insert(0, ("parameter", affected))
    return named


def review_status(t: dict) -> str:
    """How far the traced data flow was checked. The analysis reads code; it never runs the system."""
    if _finding_state.is_review_contradicted(t) or _finding_state.is_discredited(t):
        checked = "the evidence review did not confirm it"
    elif _finding_state.is_carried_from_prior(t):
        checked = "checked in the code by the evidence review of an earlier assessment"
    elif _finding_state.evidence_established(t):
        checked = "checked in the code by the evidence review"
    else:
        checked = "not checked by the evidence review"
    return f"{checked}; not tested against a running system"
