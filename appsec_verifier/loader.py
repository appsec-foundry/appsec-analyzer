"""Read the assessment and the verifiable-CWE catalog, and classify each finding
for verification planning (VER-005, VER-006, VER-026), a grouped finding also
per location (VER-082). The assessment is checked against
schemas/assessment.schema.yaml, which covers only the fields read here,
and its finding ids must be unique (VER-032). Error messages name the place and
the rule; the only value they quote is a repeated id, escaped by repr. Each plan
also carries the requests the finding names and its scenario (endpoints.py).
In an assessment of several repositories every location is read as
`<label>/<file>`, as the Analyzer names it (`qualified`, VER-007).
Offline: no network, no model calls.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path

import yaml
from jsonschema.validators import validator_for

from .endpoints import Endpoint, finding_brief, finding_endpoints, preparation_endpoints
from .locations import split
from .matchkey import match_key
from .static_evidence import confirmed_in_code, contradicted_in_code, weakness_in_code
from .verification_context import context_errors, finding_context, read_context
from .version_info import resource_root

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _load_yaml(path: Path) -> dict:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a mapping at the top level")
    return data


def load_verifiable_cwes() -> dict[str, dict]:
    """Map CWE id → {class, proof_method, ...} from data/verifiable-cwes.yaml."""
    doc = _load_yaml(resource_root() / "data" / "verifiable-cwes.yaml")
    return {e["cwe"].strip().upper(): e for e in doc.get("verifiable_cwes", []) if e.get("cwe")}


def list_categories() -> list[str]:
    """Selectable category names: every class and technique in the catalog."""
    names = set()
    for e in load_verifiable_cwes().values():
        if e.get("class"):
            names.add(e["class"])
        if e.get("technique"):
            names.add(e["technique"])
    return sorted(names)


@dataclass
class FindingPlan:
    id: str
    cwe: str
    severity: str
    title: str
    match_key: str | None
    instance: str | None            # "file:line" when the finding has a location
    status: str                     # dynamic | unsupported | static-only (legacy reports) | input-incomplete
    cls: str | None                 # weakness class when dynamic
    reason: str
    technique: str | None = None    # finer category (e.g. idor, sqli) when dynamic
    endpoints: tuple[Endpoint, ...] = ()    # requests the finding names (endpoints.py)
    preparation: tuple[Endpoint, ...] = ()  # evidenced creation requests, owner-only under an accepted plan
    brief: str = ""                 # its scenario and attack steps, for the agent
    context: dict = field(default_factory=dict)
    verification_context: dict = field(default_factory=dict)
    selection_reason: str | None = None
    variant_id: str | None = None
    variant_digest: str | None = None
    rating: dict = field(default_factory=dict)  # the Analyzer's rating and all variants, for VER-039 on the console
    repository: str | None = None   # the label of its location's repository, in an assessment of several
    location: str | None = None     # the one location of a grouped finding this plan tests (VER-082)
    locations: tuple[FindingPlan, ...] = ()  # a grouped finding narrowed to each location; see planning.expand_variants
    confirmed_in_code: bool = False # the Analyzer's static analysis confirmed it; reporting only (VER-081)
    weakness_in_code: bool = False  # the Analyzer's static analysis showed a weakness only; reporting only (VER-081)
    contradicted_in_code: str | None = None  # why its code review contradicts it (VER-081)
    left_out: bool = False          # contradicted in code and not asked for, so not tested (VER-026)


def _first_location(threat: dict) -> str | None:
    insts = threat.get("instances")
    if isinstance(insts, list):
        for i in insts:
            if isinstance(i, dict) and i.get("file"):
                return f"{i['file']}:{i.get('line')}"
    ev = threat.get("evidence")
    if isinstance(ev, list):
        ev = next((e for e in ev if isinstance(e, dict)), {})
    elif not isinstance(ev, dict):
        ev = {}
    if ev.get("file"):
        return f"{ev['file']}:{ev.get('line')}"
    return None


def classify(threat: dict, catalog: dict[str, dict], surface=None) -> FindingPlan:
    cwe = (threat.get("cwe") or "").strip().upper()
    mk = match_key(threat)
    loc = _first_location(threat)
    entry = catalog.get(cwe)
    if entry is None:
        status, cls, reason = "unsupported", None, f"no supported proof method for {cwe or 'missing CWE'}"
    elif mk is None or loc is None:
        status, cls, reason = "input-incomplete", entry["class"], "no evidence file/line in the finding"
    else:
        status, cls, reason = "dynamic", entry["class"], f"proof: {entry.get('proof_method')}"
    endpoints = finding_endpoints(threat, surface)
    # VER-082: a grouped finding is tested once per location, each classified from its own entry.
    parts = [(spot, classify(narrow, catalog, surface)) for spot, narrow in split(threat)] if entry else []
    return FindingPlan(
        id=str(threat.get("id") or ""),
        cwe=cwe,
        severity=str(threat.get("severity") or threat.get("effective_severity") or "").strip(),
        title=str(threat.get("title") or ""),
        match_key=mk,
        instance=loc,
        status=status,
        cls=cls,
        reason=reason,
        technique=(entry.get("technique") if entry else None),
        endpoints=endpoints,
        preparation=preparation_endpoints(threat, surface, endpoints),
        brief=finding_brief(threat),
        context=finding_context(threat),
        verification_context=threat.get("verification_context") or {},
        rating={key: threat.get(key)
                for key in ("likelihood", "impact", "effective_severity", "risk", "verification_context")},
        locations=tuple(replace(part, location=spot, brief=part.brief or finding_brief(threat))
                        for spot, part in parts),
        confirmed_in_code=confirmed_in_code(threat),
        weakness_in_code=weakness_in_code(threat),
        contradicted_in_code=contradicted_in_code(threat),
    )


class AssessmentError(ValueError):
    """The assessment lacks the structure the Verifier reads (VER-005, VER-032)."""

    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors))
        self.errors = errors


_MAX_ERRORS = 10


def _rule(error) -> str:
    if error.validator == "type":
        types = error.validator_value if isinstance(error.validator_value, list) else [error.validator_value]
        return "must be " + " or ".join(t for t in types if t != "null")
    if error.validator == "required":
        return error.message            # names the property from the schema, not a value from the file
    if error.validator == "minLength":
        return "must not be empty"
    return f"fails the {error.validator} rule"


def assessment_errors(doc: dict) -> list[str]:
    """Why `doc` cannot be read as an assessment; empty when it can."""
    with open(resource_root() / "schemas" / "assessment.schema.yaml", encoding="utf-8") as fh:
        schema = yaml.safe_load(fh)
    found = sorted(validator_for(schema)(schema).iter_errors(doc), key=lambda e: list(map(str, e.absolute_path)))
    errors = [f"{'/'.join(map(str, e.absolute_path)) or 'file'}: {_rule(e)}" for e in found]
    if not errors:
        ids = [t["id"] for t in doc["threats"]]
        errors = [f"threats: id {i[:40]!r} is used {n} times" for i, n in Counter(ids).items() if n > 1]
        for n, threat in enumerate(doc["threats"]):
            if "verification_context" in threat:
                errors += [f"threats/{n}/{e}" for e in context_errors(threat["verification_context"])]
    return errors[:_MAX_ERRORS] + ([f"… {len(errors) - _MAX_ERRORS} more"] if len(errors) > _MAX_ERRORS else [])


def _plain_name(label) -> bool:
    """A repository label the Analyzer accepts as a path namespace (`Namespaces` in its
    scripts/orchestrator/assessment_workspace.py): one directory name, not hidden. Stricter here: printable, no
    backslash, at most 255 characters, as the console names it."""
    return (isinstance(label, str) and 0 < len(label) <= 255 and label.isprintable() and not label.startswith(".")
            and "/" not in label and "\\" not in label)


def _inventory(doc: dict) -> list[dict]:
    inventory = doc.get("source_inventory")
    rows = inventory.get("repositories") if isinstance(inventory, dict) else None
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def repository_labels(doc: dict) -> dict[str, str]:
    """`repository_id` → label of each repository an assessment of several repositories lists, for a label that is a
    plain directory name and names one repository only; empty for an assessment of one repository."""
    rows = _inventory(doc)
    if len(rows) < 2:
        return {}
    ids = Counter(r.get("repository_id") for r in rows if isinstance(r.get("repository_id"), str))
    names = Counter(r.get("label") for r in rows if isinstance(r.get("label"), str))
    return {r["repository_id"]: r["label"] for r in rows
            if ids[r.get("repository_id")] == 1 and _plain_name(r.get("label")) and names[r["label"]] == 1}


_QUALIFIERS = ("repository_id", "sha256")


def qualified(doc: dict) -> dict:
    """VER-007: an assessment of several repositories names each location's file relative to its repository, with the
    repository's `repository_id`. This copy names it `<label>/<file>`, as the Analyzer's report, route inventory and
    change keys do (`_project` in its scripts/orchestrator/assessment_workspace.py), so the cross-run key, the tested
    location and a source directory that holds each checkout under its label agree. A location whose repository is
    not listed under a usable label keeps no file and locates nothing. An assessment of one repository, and one
    already qualified, is returned unchanged."""
    if len(_inventory(doc)) < 2:
        return doc
    labels = repository_labels(doc)

    def walk(value):
        if isinstance(value, list):
            return [walk(v) for v in value]
        if not isinstance(value, dict):
            return value
        if "repository_id" not in value:
            return {k: walk(v) for k, v in value.items()}
        label = labels.get(value["repository_id"]) if isinstance(value["repository_id"], str) else None
        row = {k: walk(v) for k, v in value.items() if k not in _QUALIFIERS}
        for key in ("file", "path"):
            if isinstance(value.get(key), str):
                if label:
                    row[key] = f"{label}/{value[key]}"
                else:
                    del row[key]
        return row

    return {k: v if k == "source_inventory" else walk(v) for k, v in doc.items()}


def read_assessment(assessment_path: Path) -> dict:
    """The assessment, or AssessmentError when it lacks the structure read here; locations qualified (`qualified`)."""
    doc = _load_yaml(assessment_path)
    errors = assessment_errors(doc)
    if errors:
        raise AssessmentError(errors)
    return qualified(doc)


def _readable(threat: dict) -> dict:
    """The finding with the part of its verification context this version reads; `doc` keeps all of it, for the
    annotated copy."""
    context = read_context(threat["verification_context"])[0] if "verification_context" in threat else None
    return threat if context is None else {**threat, "verification_context": context}


def left_out_context(doc: dict) -> dict[str, list[str]]:
    """Finding id → the parts of its verification context left out because of a value this version cannot read."""
    notes = {t["id"]: read_context(t["verification_context"])[1] for t in doc["threats"] if "verification_context" in t}
    return {i: n for i, n in notes.items() if n}


def plans_from(doc: dict) -> list[FindingPlan]:
    from .planning import enrich

    doc = qualified(doc)
    catalog = load_verifiable_cwes()
    labels = set(repository_labels(doc).values())
    plans = [classify(_readable(t), catalog, doc.get("attack_surface")) for t in doc["threats"]]
    # The rating counts every variant of the assessment, as the annotated copy does (VER-039).
    plans = [replace(p, rating={**p.rating, "verification_context": t.get("verification_context")})
             for p, t in zip(plans, doc["threats"], strict=True)]
    plans = [replace(p, repository=p.instance.split("/", 1)[0])
             if p.instance and p.instance.split("/", 1)[0] in labels else p for p in plans]
    return enrich(plans, doc)


def load_plans(assessment_path: Path) -> list[FindingPlan]:
    return plans_from(read_assessment(assessment_path))


def select(
    plans: list[FindingPlan], *,
    categories: set[str] | None = None,
    classes: set[str] | None = None,
    severities: set[str] | None = None,
    min_severity: str | None = None,
    cwes: set[str] | None = None,
    ids: set[str] | None = None,
) -> list[FindingPlan]:
    """Apply the VER-026 selectors (AND-combined). `ids` overrides the rest.
    `categories` matches a finding's class OR its finer technique (e.g. "idor"),
    so a category can be selected without naming a CWE; `quick` matches the
    findings the Verifier can confirm cheaply (planning.quick)."""
    if ids:
        return [p for p in plans if p.id in ids]
    from .planning import quick

    cats = {c.lower() for c in (categories or set())}
    floor = _SEVERITY_RANK.get((min_severity or "").lower(), 0)
    out = []
    for p in plans:
        if cats and (p.cls or "").lower() not in cats and (p.technique or "").lower() not in cats and not (
                "quick" in cats and quick(p)):
            continue
        if classes and p.cls not in classes:
            continue
        if cwes and p.cwe not in cwes:
            continue
        if severities and p.severity.lower() not in severities:
            continue
        if floor and _SEVERITY_RANK.get(p.severity.lower(), 0) < floor:
            continue
        out.append(p)
    return out
