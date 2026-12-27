"""Assessment relationships, bounded planning context and supplemental selection (VER-005/008/026/082)."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import replace
from urllib.parse import urlsplit

from .locations import elsewhere, read_first
from .verification_context import bounded, unsendable_input

TEXT = {"type": "string", "minLength": 10, "maxLength": 1000}
STRATEGY_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["data_flow", "prerequisites", "choice", "counter_hypothesis", "expected", "stop"],
    "properties": {
        **{key: TEXT for key in ("data_flow", "choice", "counter_hypothesis", "expected", "stop")},
        "prerequisites": {
            "type": "array",
            "maxItems": 12,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["condition", "status"],
                "properties": {
                    "condition": TEXT,
                    "status": {"enum": ["observed", "assumed", "missing"]},
                    "steps": {
                        "type": "array",
                        "maxItems": 12,
                        "uniqueItems": True,
                        "items": {"type": "integer", "minimum": 1},
                    },
                },
            },
        },
        "revision_reason": TEXT,
    },
}


def _ids(value, depth=0):
    if depth > 8:
        return set()
    if isinstance(value, str):
        return {value}
    if isinstance(value, list):
        return set().union(*(_ids(v, depth + 1) for v in value[:32])) if value else set()
    if isinstance(value, dict):
        return set().union(
            *(
                _ids(v, depth + 1)
                for k, v in list(value.items())[:32]
                if k in ("id", "ref", "component", "component_id", "from", "to")
            )
        )
    return set()


def enrich(plans, doc):
    """Resolve only related report objects; report text never supplies run authority."""
    from .abuse_cases import abuse_memberships, exploit_path

    known = {p.id for p in plans}
    memberships = abuse_memberships(doc, known)
    threats = {t["id"]: t for t in doc["threats"]}
    chains = doc.get("compound_chains", [])
    chains = chains.get("chains", []) if isinstance(chains, dict) else chains
    chains = chains if isinstance(chains, list) else []
    for p in plans:
        threat = threats[p.id]
        refs = set().union(
            *(_ids(threat.get(k)) for k in ("component", "component_id", "affected_components", "boundary_refs"))
        )
        architecture = {}
        # Boundaries first so their connected components and flows can also be resolved.
        for key in ("trust_boundaries", "components", "data_flows", "security_controls"):
            rows = doc.get(key, [])
            if not isinstance(rows, list):
                continue
            related = [r for r in rows if isinstance(r, dict) and _ids(r) & refs][:12]
            if related:
                architecture[key] = bounded(related)
                for row in related:
                    refs.update(_ids(row))
        dependencies = threat.get("verification_dependencies", [])
        dependencies = [d for d in dependencies if d in known and d != p.id]
        related_chains = [
            c
            for c in chains[:100]
            if isinstance(c, dict)
            and p.id in (_ids(c.get("findings")) | _ids(c.get("keystones")) | _ids(c.get("contributors")))
        ]
        cases = [m.summary for m in memberships.get(p.id, [])]
        extra = {
            "architecture": architecture,
            "dependencies": dependencies,
            "attack_chains": bounded(related_chains),
            "walkthrough": bounded(threat.get("attack_walkthrough", {})),
        }
        if cases:
            extra["abuse_cases"] = cases
        if (path := exploit_path(threat)) is not None:
            extra["exploit_path"] = path
        p.context = {**p.context, **extra}
    return plans


def _chain(plan) -> tuple[str | None, list[str], int]:
    """A finding's abuse-case grouping for ordering (VER-084): the id of the one multi-finding case that groups it
    (the smallest, for stability), that case's member plan ids in chain order, and this finding's place among them.
    Read from the context `enrich` attached. Returns ``(None, [], 0)`` when no case it belongs to has several
    members of the run."""
    multi = [c for c in (plan.context.get("abuse_cases") or []) if len(c.get("members") or []) > 1 and c.get("id")]
    if not multi:
        return None, [], 0
    case = min(multi, key=lambda c: c["id"])
    members = [str(m) for m in case["members"]]
    return case["id"], members, (members.index(plan.id) if plan.id in members else 0)


def chain_predecessors(plan) -> list[str]:
    """The plan ids that come before this finding in any known abuse case it belongs to (VER-084): the chain steps
    it builds on, so the run gives it their results as a starting point (`verify/runner.py`)."""
    before: list[str] = []
    for case in plan.context.get("abuse_cases") or []:
        members = [str(m) for m in (case.get("members") or [])]
        if plan.id in members:
            for pid in members[: members.index(plan.id)]:
                if pid not in before:
                    before.append(pid)
    return before


def chain_order(plans):
    """Keep the findings of one known abuse case together and in chain order, the earlier step before the later one
    (VER-084), without moving findings that belong to no chain. The cluster sits where its earliest member stood,
    so the category and severity order of VER-026 still decides where each chain begins. Ordering only, never
    selection; runs after `dependency_order`."""
    present = {p.id: p for p in plans}
    chains: dict[str, list[str]] = {}
    for p in plans:
        case_id, members, _ = _chain(p)
        if case_id and case_id not in chains:
            chains[case_id] = [m for m in members if m in present]
    emitted: set[str] = set()
    out = []
    for p in plans:
        if p.id in emitted:
            continue
        case_id, _, _ = _chain(p)
        members = chains.get(case_id) if case_id else None
        if members and len(members) > 1:
            for mid in members:
                out.append(present[mid])
                emitted.add(mid)
        else:
            out.append(p)
            emitted.add(p.id)
    return out


def management_candidate(plan):
    """Specific access/exposure findings, never a generic endpoint scan or a health check."""
    if plan.status != "dynamic" or plan.cls != "access-control":
        return False
    for endpoint in plan.endpoints:
        try:
            path = urlsplit(endpoint.path).path.lower()
        except ValueError:
            continue
        if re.search(r"/(?:actuator|management|admin|metrics|debug)(?:/|$)", path) and not re.search(
            r"/(?:health|healthz|ready|readyz|live|livez)(?:/|$)", path
        ):
            return True
    return False


def supplement(selected, eligible, *, enabled=True, cap=8):
    """Extend a severity floor within other explicit selectors, with a fixed additional-finding cap."""
    if not enabled:
        return selected
    chosen = {p.id: p for p in selected}
    available = {p.id: p for p in eligible if p.status == "dynamic"}
    reasons = {}
    pending = list(chosen)
    while pending and len(reasons) < cap:
        parent = pending.pop(0)
        for dep in chosen[parent].context.get("dependencies", []):
            if dep in available and dep not in chosen and len(reasons) < cap:
                chosen[dep] = available[dep]
                reasons[dep] = f"prerequisite named by {parent}; transition remains unverified"
                pending.append(dep)
    for p in eligible:
        if len(reasons) >= cap:
            break
        if p.id not in chosen and management_candidate(p):
            chosen[p.id] = p
            reasons[p.id] = "management access or exposure finding with a concrete endpoint"
    return [replace(p, selection_reason=reasons.get(p.id)) for p in chosen.values()]


_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _finding_number(fid: str) -> int:
    match = re.search(r"(\d+)", fid or "")
    return int(match.group(1)) if match else 1 << 30


_READ_METHODS = ("GET", "HEAD", "OPTIONS", "PAGE", "ALL")


def _ease(plan) -> int:
    """Within one severity, what a finding needs to be reached (VER-026): 0 when the assessment names a request
    a read can send, 1 when every request it names writes, 2 when it names none. Taken from the finding's named
    requests, which its variants share, so the variants of one finding stay together."""
    methods = [str(e.method).upper() for e in getattr(plan, "endpoints", ()) or ()]
    if not methods:
        return 2
    return 0 if any(m in _READ_METHODS for m in methods) else 1


_QUICK_CWES = ("CWE-89", "CWE-943")   # SQL and NoSQL injection
QUICK_REASON = "quick finding, added below the severity selection"


def quick(plan) -> bool:
    """The category `quick` (VER-026): a finding the Verifier can confirm cheaply, XSS or SQL or NoSQL injection
    whose request the assessment names and a read can send."""
    if plan.status != "dynamic":
        return False
    if not (plan.cls == "xss" or (plan.cls == "injection" and (plan.cwe or "").upper() in _QUICK_CWES)):
        return False
    return _ease(plan) == 0


def add_quick(selected, eligible):
    """A severity selection also tests the `quick` findings below it (VER-026), marked as added; `eligible` is
    the selection without its severity, so the other selectors still apply."""
    chosen = {p.id for p in selected}
    return [*selected, *(replace(p, selection_reason=QUICK_REASON)
                         for p in eligible if p.id not in chosen and quick(p))]


def leave_out(plans, *, named=None, test_all: bool = False):
    """Mark the findings the Analyzer's code review contradicts as left out of the test, unless the operator names
    them by id or asks for all findings (VER-026). They stay in the selection, so the report lists them."""
    if test_all:
        return list(plans)
    return [replace(p, left_out=True) if p.status == "dynamic" and p.contradicted_in_code and p.id not in (named or ())
            else p for p in plans]


def severity_order(plans):
    """Quick findings first, then the others, and last the findings whose every variant declares an input the
    Verifier cannot send (VER-026); within each group most severe first, and within one severity findings with a
    named read request before those whose named requests all write, and those before findings without a named
    request; finding number as a stable tiebreaker. Ordering only, never selection: under a limit the budget reaches
    the inexpensive findings before heavier ones spend it. `quick` depends only on what a finding's variants share,
    and the last group is decided over all plans of one finding, so its variants stay together. `category_order`
    and `dependency_order` run after this; the latter only hoists prerequisites, so a prerequisite still precedes
    what depends on it."""
    unsendable = {}
    for p in plans:
        variants = (getattr(p, "verification_context", None) or {}).get("variants", [])
        unsendable[p.id] = (unsendable.get(p.id, True) and bool(variants)
                            and all(unsendable_input(v) for v in variants))
    return sorted(plans, key=lambda p: (unsendable[p.id], not quick(p),
                                        -_SEVERITY_RANK.get((p.severity or "").lower(), 0),
                                        _ease(p), _finding_number(p.id), p.id or ""))


# How the test plan, the console and the report name a category (VER-026).
_CATEGORY_NAMES = {
    "xss": "Cross-Site Scripting (XSS)", "sqli": "SQL injection", "nosqli": "NoSQL injection",
    "command-injection": "Command injection", "code-evaluation": "Code injection",
    "template-injection": "Template injection", "xpath-injection": "XPath injection",
    "ldap-injection": "LDAP injection", "injection": "Injection", "access-control": "Access control",
    "path-traversal": "Path traversal", "open-redirect": "Open redirect",
    "ssrf": "Server-Side Request Forgery (SSRF)", "session": "Session cookies",
}


def category(cls: str | None, technique: str | None = None) -> str:
    """A finding's category (VER-026): its weakness class, and for injection its technique, such as `sqli`."""
    return (technique if cls == "injection" and technique else cls) or ""


def category_name(key: str) -> str:
    """A category as the user reads it, e.g. `Cross-Site Scripting (XSS)` for `xss`."""
    return _CATEGORY_NAMES.get(key) or (key.replace("-", " ").capitalize() if key else "Other")


def category_order(plans):
    """The findings of one category together, in the order they had (VER-026); the categories in the order of their
    first finding, so the run still starts with the inexpensive findings and each category with its most severe
    one. Ordering only, never selection."""
    first: dict[str, int] = {}
    for n, p in enumerate(plans):
        first.setdefault(category(p.cls, p.technique), n)
    return sorted(plans, key=lambda p: first[category(p.cls, p.technique)])


def dependency_order(plans):
    """Stable prerequisite-first order; cyclic relationships stay explicit and unproven."""
    by_id = {p.id: p for p in plans}
    out, visiting, done = [], set(), set()

    for root in plans:
        stack = [(root, False)]
        while stack:
            p, finish = stack.pop()
            if p.id in done:
                continue
            if finish:
                visiting.discard(p.id)
                done.add(p.id)
                out.append(p)
            elif p.id not in visiting:
                visiting.add(p.id)
                stack.append((p, True))
                stack.extend(
                    (by_id[d], False)
                    for d in reversed(p.context.get("dependencies", []))
                    if d in by_id and d not in visiting
                )

    return out


def variant_key(plan, variant):
    material = {"finding": plan.match_key, "variant": {k: v for k, v in (variant or {}).items() if k != "id"}}
    if plan.location:
        material["location"] = plan.location
    return hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()


def _needs_write(variant) -> bool:
    """Whether a variant needs a write (VER-026): its request writes, or it lists the capability state-change."""
    method = str((variant.get("request") or {}).get("method") or "GET").upper()
    return method not in _READ_METHODS or "state-change" in (variant.get("required_capabilities") or [])


# What a location's plan takes from its own entry instead of from the finding (VER-082).
_OF_LOCATION = ("cwe", "instance", "status", "cls", "reason", "technique", "endpoints", "preparation", "brief",
                "verification_context", "location")
# What enrich() adds to a finding's context; it holds for each of its locations.
_OF_FINDING = ("architecture", "dependencies", "attack_chains", "walkthrough", "abuse_cases", "exploit_path")


def _by_location(p):
    """A grouped finding as one plan per location, those a read can test first (VER-082); any other plan alone."""
    if not p.locations:
        return [p]
    return [replace(p, locations=(), variant_digest=variant_key(part, None),
                    context={**part.context, **{k: p.context[k] for k in _OF_FINDING if k in p.context}},
                    **{k: getattr(part, k) for k in _OF_LOCATION})
            for part in sorted(p.locations, key=lambda part: (part.status != "dynamic", read_first(part)))]


def _elsewhere(p):
    """The variants of a grouped finding for code outside its locations: reported, not tested, since their proof would
    say nothing about the finding (VER-082)."""
    if not p.locations:
        return []
    context = p.verification_context
    return [replace(p, locations=(), status="input-incomplete", variant_id=v["id"], variant_digest=variant_key(p, v),
                    verification_context={**context, "variants": [v]},
                    reason="the variant's evidence names none of the finding's locations")
            for v in elsewhere(context.get("variants", []), [part.location for part in p.locations])]


def expand_variants(plans):
    """One plan per location of a grouped finding (VER-082) and per variant. Within a finding or location, variants that
    need no write come first and variants whose declared input the Verifier cannot send last, otherwise in
    assessment order; equivalent completed tests alone permit reuse (VER-026, VER-039). A grouped finding's variants
    for code outside its locations come last and are not tested."""
    out = []
    for p in (part for plan in plans for part in [*_by_location(plan), *_elsewhere(plan)]):
        variants = p.verification_context.get("variants", [])
        if not variants or p.variant_id:        # or expanded already
            out.append(p)
            continue
        for v in sorted(variants, key=lambda v: (unsendable_input(v), _needs_write(v))):
            out.append(
                replace(
                    p,
                    verification_context={**p.verification_context, "variants": [v]},
                    variant_id=v["id"],
                    variant_digest=variant_key(p, v),
                )
            )
    return out


def evidence_id(plan):
    digest = getattr(plan, "variant_digest", None)
    return plan.id + ("-" + digest[:16] if digest else "")


_TITLE_LOCATION = re.compile(r"\s+[—–-]\s+[^\s—–]+:\d+\s*$")   # " — server.ts:369" as the Analyzer appends it


def evidence_name(plan) -> str:
    """The evidence id and the finding's title as file-name words, e.g.
    `T-042-product-update-route-has-no-authorization-guard`: lowercase ASCII letters, digits and hyphens, at most
    60 characters of title, without the location after the title. Nothing of the title can leave the evidence
    directory or change the extension."""
    title = _TITLE_LOCATION.sub("", (getattr(plan, "title", None) or "")[:300])   # bounded before the regex
    ascii_title = unicodedata.normalize("NFKD", title).encode("ascii", "ignore").decode("ascii")
    words = re.sub(r"[^a-z0-9]+", "-", ascii_title.lower()).strip("-")
    if len(words) > 60:
        cut = words[:61]
        words = cut.rsplit("-", 1)[0] if "-" in cut else cut[:60]
    return evidence_id(plan) + (f"-{words}" if words else "")
