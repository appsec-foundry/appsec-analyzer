"""Portable source identity and read-only views of multi-repository models.

The delivered version-2 model retains separate repository and relative-path
fields. Legacy algorithms receive namespaced comparison/display strings only;
these views never select a filesystem root or replace the canonical artifact.
"""

from __future__ import annotations

import copy
import hashlib
import json
from functools import lru_cache
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[2]
OUTPUT_SCHEMA = "threat-model.output-v2.schema.yaml"
RESOURCES = (
    "verification-context.schema.json",
    "threat-model.output.schema.yaml",
    OUTPUT_SCHEMA,
    "multi-repo-scope.schema.json",
    "fragments/components.schema.json",
    "fragments/components-v2.schema.json",
)
MAX_MODEL_NODES = 2_000_000
MAX_MODEL_DEPTH = 64


@lru_cache(maxsize=1)
def output_validator():
    documents = {name: yaml.safe_load((ROOT / "schemas" / name).read_text(encoding="utf-8")) for name in RESOURCES}
    registry = Registry().with_resources(
        (document["$id"], Resource.from_contents(document)) for document in documents.values()
    )
    return Draft202012Validator(documents[OUTPUT_SCHEMA], registry=registry)


def source_key(reference: dict) -> str:
    """Keep equal relative paths in different repositories distinct."""
    path = reference.get("file", reference.get("path", ""))
    repository = reference.get("repository_id")
    return f"{repository}/{path}" if repository else path


def source_rows(value):
    """Bound traversal, including YAML alias expansion and cyclic input."""
    if isinstance(value, dict) and isinstance(value.get("meta"), dict) and "report_attributes" in value["meta"]:
        value = {**value, "meta": {k: v for k, v in value["meta"].items() if k != "report_attributes"}}
    stack = [(value, 0, frozenset())]
    count = 0
    while stack:
        current, depth, ancestors = stack.pop()
        count += 1
        if count > MAX_MODEL_NODES or depth > MAX_MODEL_DEPTH:
            raise ValueError("Model exceeds its structural limits")
        if not isinstance(current, (dict, list)):
            continue
        identity = id(current)
        if identity in ancestors:
            raise ValueError("Model contains a cyclic structure")
        ancestors = ancestors | {identity}
        if isinstance(current, dict):
            if not all(isinstance(key, str) for key in current):
                raise ValueError("Model object keys must be strings")
            if "file" in current:
                yield current
            children = current.values()
        else:
            children = current
        stack.extend((child, depth + 1, ancestors) for child in children)


def cites_admitted_sources(schema) -> bool:
    """Whether a result contract has source citations and each can carry its repository and content hash.

    Every object with a ``file`` property is a source citation (`source_rows`).
    One citation shape without ``repository_id`` or ``sha256`` makes the whole
    contract answer False, so `set_admitted_hashes` never adds a field that
    such a contract would reject.
    """
    found = False
    stack = [schema]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, dict):
            fields = node.get("properties")
            if isinstance(fields, dict) and "file" in fields:
                if not {"repository_id", "sha256"} <= fields.keys():
                    return False
                found = True
            stack.extend(node.values())
    return found


def set_admitted_hashes(scope, artifact):
    """Set each citation of an admitted file to that file's admitted content hash, in place (MR-17).

    The controller holds these bytes, so it sets the hash instead of checking
    the model's copy of 64 hex digits; a missing or mistyped copy would
    otherwise reject a correct citation. A citation without a repository gets
    the one admitted repository that holds its file; when several hold it, the
    model must name one. A citation outside the admitted scope keeps the
    model's value, so the source checks still reject it; scope, retrieval and
    line checks are unchanged.
    """
    files = {repo.repository_id: repo.files for repo in scope.repositories}
    hashes: dict[tuple[str, str], str] = {}
    for row in source_rows(artifact):
        path = row.get("file")
        if "repository_id" not in row and isinstance(path, str):
            holders = [rid for rid, admitted in files.items() if path in admitted]
            if len(holders) == 1:
                row["repository_id"] = holders[0]
        rid = row.get("repository_id")
        if isinstance(rid, str) and isinstance(path, str) and path in files.get(rid, {}):
            if (rid, path) not in hashes:
                hashes[rid, path] = hashlib.sha256(files[rid][path]).hexdigest()
            row["sha256"] = hashes[rid, path]
    return artifact


def claim_cited_files(document: dict) -> list[str]:
    """Let each component list the files its findings and controls are anchored in.

    `validate_portable_model` requires a finding's component to list the file
    its first evidence cites, and a control's components to list each file its
    evidence cites. Producers that run after component finalization (promoted
    abuse-case steps, posture rules, reclassification) give a file no
    component lists to a fallback owner (`resolve_owner`); the file then joins
    that owner, the rule `own_scanner_anchors` applies at finalization. A file
    joins only a component of its own repository, so repository ownership
    never widens, and its hash is the one its evidence carries, which the
    validator still checks against the source inventory. Returns the added
    files as ``<repository_id>:<path>``.
    """
    by_id = {row["id"]: row for row in document["components"]}
    added: list[str] = []

    def listed(components) -> set:
        return {(p["repository_id"], p["path"]) for row in components for p in row["paths"]}

    def claim(candidates, row) -> None:
        key = (row.get("repository_id"), row.get("file"))
        if not isinstance(row.get("sha256"), str) or key in listed(candidates):
            return
        owner = next((c for c in candidates if key[0] in c["repository_ids"]), None)
        if owner is None:
            return  # Another repository's file stays a validation error.
        owner["paths"].append({"repository_id": key[0], "path": key[1], "sha256": row["sha256"]})
        owner["paths"].sort(key=lambda p: (p["repository_id"], p["path"]))
        added.append(f"{key[0]}:{key[1]}")

    for finding in document.get("threats") or []:
        anchor = (finding.get("evidence") or [None])[0]
        component = by_id.get(finding.get("component"))
        if isinstance(anchor, dict) and anchor.get("file") and component is not None:
            claim([component], anchor)
    for control in document.get("security_controls") or []:
        components = [by_id[cid] for cid in control.get("component_ids") or [] if cid in by_id]
        for row in control.get("evidence") or []:
            if components and isinstance(row, dict) and row.get("file"):
                claim(components, row)
    return added


# The analysis returned no runtime context for a finding (REQ-049). The note marks a gap, not a finding without a
# request path; older assessments carry the same text.
MISSING_CONTEXT_NOTE = (
    "The analysis supplied no runtime context; request mapping and runtime-test applicability remain unresolved."
)
# A context the controller removed because it alone kept a result rejected; also a gap.
SALVAGED_CONTEXT_NOTE = (
    "Runtime context was removed after validation failed; source-grounded test details remain unresolved."
)
GAP_NOTES = (MISSING_CONTEXT_NOTE, SALVAGED_CONTEXT_NOTE)


def open_questions(context) -> list[str]:
    """The context's own top-level unknowns, without the controller's gap notes (REQ-049)."""
    if not isinstance(context, dict):
        return []
    return [gap for gap in context.get("unknowns") or [] if isinstance(gap, str) and gap not in GAP_NOTES]


def is_gap_context(context) -> bool:
    """The context only records that the analysis left it out: no variant and no question of its own."""
    return (
        isinstance(context, dict)
        and not context.get("variants")
        and not open_questions(context)
        and any(gap in GAP_NOTES for gap in context.get("unknowns") or [])
    )


def runtime_details(finding) -> str:
    """``variants``, ``no-variant`` or ``none``: what a finding records for a runtime test (REQ-049).

    Reads the validated model only. A missing context or a gap note is ``none``, never "no variant".
    """
    context = finding.get("verification_context") if isinstance(finding, dict) else None
    if not isinstance(context, dict) or is_gap_context(context):
        return "none"
    return "variants" if context.get("variants") else "no-variant"


def validate_verification_variants(document: dict) -> None:
    """Variant IDs identify one concrete experiment within a finding (REQ-049)."""
    for finding in document.get("threats", []):
        context = finding.get("verification_context")
        if context:
            ids = [variant["id"] for variant in context["variants"]]
            if len(ids) != len(set(ids)):
                raise ValueError("verification_context variant ids must be unique within a finding")


def validate_portable_model(document: dict) -> None:
    """Validate the portable model without granting access to local sources."""
    # Check expansion before recursive JSON-Schema validation.
    list(source_rows(document))
    errors = sorted(output_validator().iter_errors(document), key=lambda error: list(error.absolute_path))
    if errors:
        # Name the failing fields so a stopped run says what to fix.
        details = "; ".join(
            f"{'/'.join(str(part) for part in error.absolute_path) or '<root>'}: {error.message[:160]}"
            for error in errors[:5]
        )
        more = f" (+{len(errors) - 5} more)" if len(errors) > 5 else ""
        raise ValueError(f"Multi-repository model violates its versioned output schema: {details}{more}")
    validate_verification_variants(document)
    inventory = document["source_inventory"]
    rows = inventory["repositories"]
    encoded = json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()
    if hashlib.sha256(encoded).hexdigest() != inventory["scope_sha256"]:
        raise ValueError("Portable source inventory fingerprint does not match")
    repositories = {row["repository_id"]: row for row in rows}
    if len(repositories) != len(rows):
        raise ValueError("Portable repository identities are not unique")
    sources = {}
    for repo in rows:
        for file in repo["files"]:
            key = (repo["repository_id"], file["path"])
            if key in sources:
                raise ValueError("Portable source paths are not unique")
            sources[key] = file["sha256"]

    def check(row, path_key):
        key = (row.get("repository_id"), row.get(path_key))
        if key not in sources or row.get("sha256") != sources[key]:
            raise ValueError("Model source reference is outside its inventory or has a stale hash")

    owners = set()
    components = document["components"]
    component_ids = {row["id"] for row in components}
    if len(component_ids) != len(components):
        raise ValueError("Model component identities are not unique")
    for component in components:
        paths = component["paths"]
        owned = {row["repository_id"] for row in paths}
        if set(component["repository_ids"]) != owned:
            raise ValueError("Model component ownership differs from its source paths")
        owners.update(owned)
        for row in paths:
            check(row, "path")
        for row in source_rows(component):
            if row["repository_id"] not in owned:
                raise ValueError("Component evidence belongs to another repository")
    if owners != set(repositories):
        raise ValueError("Model omits a selected repository")
    for row in source_rows(document):
        check(row, "file")
    by_component = {row["id"]: row for row in components}
    # REQ-040: verification may anchor a finding outside its component's files: in a shared helper of no component
    # its job read, or at a candidate the controller assigned, such as a route a file of another component
    # registers. The job's review decides which files; the anchor stays in a repository of the component.
    for finding in document["threats"]:
        if (finding.get("source"), finding["component"]) == ("deployment-check", "deployment"):
            # REQ-053: observed at the running application, so it cites no source of any component.
            if finding.get("evidence") or finding.get("instances"):
                raise ValueError("Deployment finding cites source it did not examine")
            continue
        if (finding.get("source"), finding["component"]) == ("dependency-check", "dependencies"):
            continue  # REQ-057: it cites dependency files, which belong to no single component.
        if (finding.get("source"), finding["component"]) == ("compromise-check", "repository"):
            continue  # REQ-058: it cites files of any component.
        if (finding.get("source"), finding["component"]) == ("secret-check", "repository"):
            continue  # REQ-062: so does this one.
        if finding["component"] not in component_ids:
            raise ValueError("Finding refers to an unknown component")
        anchor = (finding.get("evidence") or [None])[0]
        component = by_component[finding["component"]]
        owned = {(p["repository_id"], p["path"]) for p in component["paths"]}
        if anchor and (anchor["repository_id"], anchor["file"]) not in owned:
            if (
                "verification" not in (finding.get("found_by") or ())
                or anchor["repository_id"] not in component["repository_ids"]
            ):
                raise ValueError("Finding anchor is outside its component ownership")
        for instance in finding.get("instances") or []:
            cid = instance.get("component_id") or finding["component"]
            if cid not in component_ids:
                raise ValueError("Finding instance refers to an unknown component")
            if instance.get("file") and instance["repository_id"] not in by_component[cid]["repository_ids"]:
                raise ValueError("Finding instance source is outside its component ownership")
    for control in document["security_controls"]:
        ids = control.get("component_ids") or []
        if not set(ids) <= component_ids:
            raise ValueError("Security control refers to an unknown component")
        owned = {(p["repository_id"], p["path"]) for cid in ids for p in by_component[cid]["paths"]}
        # A textual statement carries no location, and a system-wide control
        # names no component; every location still passed `check` above.
        locations = [e for e in control.get("evidence") or [] if isinstance(e, dict) and "file" in e]
        if ids and any((e["repository_id"], e["file"]) not in owned for e in locations):
            raise ValueError("Security control evidence is outside its component ownership")
    entities = document.get("external_entities") or []
    entity_ids = {row["id"] for row in entities}
    if len(entity_ids) != len(entities):
        raise ValueError("External entity identities are not unique")
    flow_ids = set()
    for flow in document.get("data_flows") or []:
        if flow["id"] in flow_ids:
            raise ValueError("Data flow identities are not unique")
        flow_ids.add(flow["id"])
        for end in ("from", "to"):
            if flow[end] not in component_ids | {"external"}:
                raise ValueError("Data flow refers to an unknown component")
            entity = flow.get(end + "_entity")
            if entity and (flow[end] != "external" or entity not in entity_ids):
                raise ValueError("Data flow refers to an unknown or misplaced external entity")
    for asset in document["assets"]:
        for reference in asset.get("component_refs") or []:
            if reference["component_id"] not in component_ids:
                raise ValueError("Asset refers to an unknown component")


def presentation_model(document: dict) -> dict:
    """Create a namespaced view for existing renderers and comparisons."""
    meta = document.get("meta")
    if not isinstance(meta, dict) or meta.get("schema_version") != 2:
        return document
    validate_portable_model(document)
    view = copy.deepcopy(document)
    labels = {row["repository_id"]: row["label"] for row in view["source_inventory"]["repositories"]}
    for component in view["components"]:
        component["paths"] = [source_key(row) for row in component["paths"]]
        component["repository_labels"] = [labels[rid] for rid in component["repository_ids"]]
    # File strings are comparison/display locators. No caller may interpret
    # them as local paths; selected roots exist only in the admitted scope.
    seen = set()
    for row in source_rows(view):
        if id(row) not in seen:
            row["file"] = source_key(row)
            seen.add(id(row))
    return view


def location_label(reference: dict, document: dict) -> str:
    """Human-readable locator with an explicit, unambiguous owner."""
    if not reference.get("repository_id"):
        return reference.get("file", "")
    labels = {
        row["repository_id"]: row["label"] for row in (document.get("source_inventory") or {}).get("repositories", [])
    }
    rid = reference["repository_id"]
    if rid not in labels:
        raise ValueError("Source location has no repository in the model inventory")
    return f"{labels[rid]}:{reference['file']}"


def is_portable_model(document) -> bool:
    """Whether a parsed model is the version-2 multi-repository contract."""
    meta = document.get("meta") if isinstance(document, dict) else None
    return isinstance(meta, dict) and meta.get("schema_version") == 2


def model_file_is_portable(path: Path) -> bool:
    """Whether the delivered model file is a version-2 multi-repository model.

    An unreadable file is not one; its consumer reports it as before.
    """
    try:
        document = yaml.load(path.read_text(encoding="utf-8"), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    except (OSError, ValueError, yaml.YAMLError):
        return False
    return is_portable_model(document)


def single_repository_only(tool: str, alternative: str) -> str:
    """The refusal of a follow-on tool that would need a local checkout mapping."""
    return (
        f"This threat model covers several repositories; {tool} supports single-repository models only. {alternative}"
    )


def labelled_model(document: dict) -> dict:
    """Validated read-only view whose every location reads ``<label>:<file>``.

    For tools that show locations to people. The labels never name a local
    path, so no caller can resolve them against the current directory.
    """
    validate_portable_model(document)
    view = copy.deepcopy(document)
    labels = {row["repository_id"]: row["label"] for row in view["source_inventory"]["repositories"]}
    for component in view["components"]:
        component["paths"] = [f"{labels[row['repository_id']]}:{row['path']}" for row in component["paths"]]
        component["repository_labels"] = [labels[rid] for rid in component["repository_ids"]]
    seen = set()
    for row in source_rows(view):
        if id(row) not in seen:
            row["file"] = location_label(row, document)
            seen.add(id(row))
    return view
