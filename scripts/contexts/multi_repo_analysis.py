"""Scoped adapters for semantic stages owned by the assessment controller.

These functions own contracts, source checks and read-only projections. They
do not sequence stages, dispatch models, choose roles or publish reports.
"""

from __future__ import annotations

import copy
import hashlib
import json
import posixpath
import re
from functools import lru_cache
from pathlib import Path, PurePosixPath

import yaml
from jsonschema import Draft202012Validator
from runtime.assessment_host import ExchangeError, Rejection, read_slice
from runtime.multi_repo_scope import ScopeError
from shared.assessment_sources import (
    MISSING_CONTEXT_NOTE,
    SALVAGED_CONTEXT_NOTE,
    set_admitted_hashes,
    source_key,
    source_rows,
    validate_verification_variants,
)
from validators.validate_assessment_architecture import AssessmentArchitectureError, validate_source

ROOT = Path(__file__).resolve().parents[2]
CONTRACTS = (
    "verification-context.schema.json",
    "multi-repo-architecture.schema.json",
    "multi-repo-stride.schema.json",
    "multi-repo-controls.schema.json",
    "multi-repo-evidence-review.schema.json",
    # REQ-040 pilot replies; contexts/case_analysis.contract closes their findings over the STRIDE item.
    "test-case-investigation.schema.json",
    "open-review.schema.json",
    "stride.schema.yaml",
    "threat-model.output.schema.yaml",
    "fragments/components.schema.json",
    "fragments/components-v2.schema.json",
    "fragments/data-flows-v2.schema.json",
    "fragments/assets.schema.json",
    "fragments/security-controls.schema.json",
    "threats-merged-v2.schema.json",
    "threats-merged.schema.yaml",
    "trust-boundary-assessment-input-v2.schema.json",
    "trust-boundary-assessment-input.schema.json",
    "fragments/trust-boundary-candidates-v2.schema.json",
    "fragments/trust-boundary-candidates.schema.json",
    "fragments/trust-boundaries-v3.schema.json",
    "fragments/trust-boundaries.schema.json",
    "trust-boundary-coverage-v2.schema.json",
    "trust-boundary-coverage.schema.json",
)
STRIDE_CATEGORIES = (
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information Disclosure",
    "Denial of Service",
    "Elevation of Privilege",
)


def contract(name: str) -> dict:
    return copy.deepcopy(_contract(name))


def job_share(schema: dict, combined: str, *, jobs: int, used: dict[str, int] | None = None) -> dict:
    """A job schema whose top-level lists fit one equal share of the combined contract's limits.

    The controller concatenates the lists of several jobs into one document
    that the `combined` contract bounds. Each job alone may fit its own schema
    while the concatenation exceeds the combined limit, and no job could repair
    that afterwards. Bounding every job to its share instead turns an excess
    into contract feedback inside that job's exchange. `used` counts entries
    the controller already placed in a combined list.

    The share is rounded up, so while capacity remains every job may return at
    least one entry; each job's share never exceeds the capacity left, so the
    concatenation still fits. A floor share gave every early job of a large
    system zero entries, and a job that had to report one could not.
    """
    result = copy.deepcopy(schema)
    for field, spec in contract(combined).get("properties", {}).items():
        own = result.get("properties", {}).get(field)
        if not isinstance(own, dict) or not isinstance(spec, dict) or "maxItems" not in spec:
            continue
        share = -(-max(0, spec["maxItems"] - (used or {}).get(field, 0)) // max(1, jobs))
        own["maxItems"] = min(own.get("maxItems", share), share)
    return result


@lru_cache(maxsize=1)
def _documents() -> dict:
    # Parsed once for every contract; libyaml is about 13x faster than the pure-Python loader.
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    return {n: yaml.load((ROOT / "schemas" / n).read_text(encoding="utf-8"), Loader=loader) for n in CONTRACTS}


@lru_cache(maxsize=len(CONTRACTS))
def _contract(name: str) -> dict:
    """Resolve only known plugin contracts to a tool-host-compatible schema."""
    if name not in CONTRACTS:
        raise ExchangeError("Unknown multi-repository stage contract")
    documents = _documents()
    by_id = {document["$id"]: document for document in documents.values()}

    def expand(value, document, depth=0):
        if depth > 64:
            raise ExchangeError("Stage schema exceeds its reference-depth limit")
        if isinstance(value, list):
            return [expand(row, document, depth + 1) for row in value]
        if not isinstance(value, dict):
            return value
        if "$ref" in value:
            uri, _, fragment = value["$ref"].partition("#")
            target = by_id.get(uri) if uri else document
            if target is None:
                raise ExchangeError("Stage schema refers to an unavailable plugin contract")
            resource = target
            if fragment:
                if not fragment.startswith("/"):
                    raise ExchangeError("Stage schema uses an unsupported reference")
                for segment in fragment[1:].split("/"):
                    key = segment.replace("~1", "/").replace("~0", "~")
                    try:
                        resource = resource[int(key)] if isinstance(resource, list) else resource[key]
                    except (KeyError, IndexError, ValueError, TypeError):
                        raise ExchangeError("Stage schema contains an invalid local reference") from None
            resolved = expand(resource, target, depth + 1)
            siblings = expand({k: v for k, v in value.items() if k != "$ref"}, document, depth + 1)
            return {"allOf": [resolved, siblings]} if siblings else resolved
        return {k: expand(v, document, depth + 1) for k, v in value.items() if k not in ("$id", "$defs")}

    result = expand(documents[name], documents[name])
    Draft202012Validator.check_schema(result)
    return result


def source_selection(components: list[dict]) -> frozenset:
    return frozenset((row["repository_id"], row["path"]) for c in components for row in c["paths"])


def model_components(components: list[dict]) -> list[dict]:
    """Components as a model job sees them: each path without its content hash.

    A served slice carries its own hash, and acceptance checks citations
    against retrieved slices, never against these rows; a large client app's
    hashes otherwise fill a third of every packet that names it.
    """
    return [
        {**component, "paths": [{k: v for k, v in row.items() if k != "sha256"} for row in component["paths"]]}
        for component in components
    ]


def architecture_components(components: list[dict], repository_id: str, size, budget: int, keep=frozenset()):
    """Components as one repository's architecture job sees them, within `budget` bytes of context.

    A path of `repository_id`, which the context names once, is its relative
    path string; a served slice carries its own hash. While the context still
    measures more than `budget` (`size(components)`), the largest folders at the
    deepest level are folded first: their files become one count per folder in
    `folded_paths`, and `omitted_paths` counts a component's folded files.
    Paths in `keep`, such as serving-unit entry files, stay listed while any
    fold fits. The job's source selection and acceptance keep the full rows,
    so a folded file stays readable by its exact path.
    """

    def compact(row):
        if row["repository_id"] == repository_id:
            return row["path"]
        return {k: v for k, v in row.items() if k != "sha256"}

    view = [{**component, "paths": [compact(row) for row in component["paths"]]} for component in components]
    return _fold_paths(view, size, budget, keep)


def bounded_components(components: list[dict], size, budget: int) -> list[dict]:
    """Components as a trust-boundary, control or evidence job sees them, within `budget` bytes of context.

    As `model_components`, unless the context measures more than `budget`
    (`size(components)`): then the largest folders at the deepest level are
    folded first, each into one count per repository and folder in
    `folded_paths`, as `architecture_components` does for one repository. A
    large application otherwise lists every one of its files, more than the
    packet holds. The job's source selection and acceptance keep the full rows.
    """
    return _fold_paths(model_components(components), size, budget, frozenset(), rows=True)


def _fold_paths(view: list[dict], size, budget: int, keep, *, rows=False) -> list[dict]:
    """`view` with the fewest folders folded into counts that brings `size(view)` within `budget`.

    A path is a string, or with `rows` also a ``{repository_id, path}`` row,
    whose folders then count per repository. Paths in `keep` stay listed while
    any fold fits.
    """
    if size(view) <= budget:
        return view

    def place(path):
        if isinstance(path, str):
            return None, path
        if rows and isinstance(path, dict):
            return path["repository_id"], path["path"]
        return None

    def prefix(path, depth):
        return "/".join(path.split("/")[:depth]) + "/" if depth > 0 else "./"

    def folded(depth, chosen, kept):
        """Fold each file into its folder `depth + 1` levels down, or `depth` levels down when that is `chosen`."""
        result = []
        for component in view:
            listed, counts = [], {}
            for path in component["paths"]:
                where = place(path)
                if where is None or (isinstance(path, str) and path in kept):
                    listed.append(path)
                    continue
                rid, text = where
                levels = text.count("/")
                if levels >= depth and (rid, prefix(text, depth)) in chosen:
                    folder = (rid, prefix(text, depth))
                elif levels >= depth + 1:
                    folder = (rid, prefix(text, depth + 1))
                else:
                    listed.append(path)
                    continue
                counts[folder] = counts.get(folder, 0) + 1
            row = {**component, "paths": listed}
            if counts:
                row["folded_paths"] = [
                    {**({} if rid is None else {"repository_id": rid}), "folder": folder, "files": count}
                    for (rid, folder), count in sorted(counts.items(), key=lambda item: (item[0][0] or "", item[0][1]))
                ]
                row["omitted_paths"] = sum(counts.values())
            result.append(row)
        return result

    places = [(path, where) for c in view for path in c["paths"] if (where := place(path)) is not None]
    deepest = max((text.count("/") for _, (_, text) in places), default=0)
    for depth in range(deepest, -1, -1):
        files: dict[tuple, int] = {}
        for path, (rid, text) in places:
            if not (isinstance(path, str) and path in keep) and text.count("/") >= depth:
                files[(rid, prefix(text, depth))] = files.get((rid, prefix(text, depth)), 0) + 1
        # Largest folders first, so the fewest folders lose their file names.
        order = sorted(files, key=lambda folder: (-files[folder], folder[0] or "", folder[1]))
        if size(folded(depth, frozenset(order), keep)) > budget:
            continue
        low, high = 1, len(order)
        while low < high:
            middle = (low + high) // 2
            if size(folded(depth, frozenset(order[:middle]), keep)) <= budget:
                high = middle
            else:
                low = middle + 1
        return folded(depth, frozenset(order[:low]), keep)
    # Even one count per component is too large with the kept files listed: count those as well.
    return folded(0, frozenset((rid, "./") for _, (rid, _) in places), frozenset())


# Group of `owned_sources` for a readable path that no listed component owns.
OTHER_SOURCES = "other"


def listed_components(components: list[dict]) -> list[dict]:
    """Components as a job sees them beside `owned_sources`, which names each path's owner: without paths."""
    return [{k: v for k, v in component.items() if k != "paths"} for component in components]


def owned_sources(components: list[dict], sources) -> dict:
    """Each readable source once, by repository and by the id of the listed component that owns it.

    A path that no listed component owns, such as a shared helper or a route's
    registration window in another component's file, is grouped under
    `OTHER_SOURCES`. Listing the components' paths beside the readable paths
    repeated every path, about two fifths of a large component's context.
    """
    owners: dict[tuple[str, str], list[str]] = {}
    for component in components:
        for row in component["paths"]:
            owners.setdefault((row["repository_id"], row["path"]), []).append(component["id"])
    grouped: dict[str, dict[str, list[str]]] = {}
    for rid, path in sorted(sources):
        for owner in owners.get((rid, path), [OTHER_SOURCES]):
            grouped.setdefault(rid, {}).setdefault(owner, []).append(path)
    return grouped


def route_resource(path) -> str:
    """A route path up to its first parameter, so collection and item routes form one resource."""
    parts = []
    for part in str(path or "").split("/"):
        if not part:
            continue
        if part[0] in ":{<*(":
            break
        parts.append(part)
    return "/" + "/".join(parts)


@lru_cache(maxsize=1)
def _security_patterns():
    from analyzers.security_relevance_filter import SECURITY_PATTERNS

    return tuple(pattern for _, pattern in SECURITY_PATTERNS)


# REQ-004: client code has its own signals. A browser client rarely names a
# route or a server keyword, yet it binds raw HTML, intercepts requests,
# guards navigation and keeps tokens in browser storage.
_CLIENT_SIGNALS = re.compile(
    r"\[innerHTML\]|v-html\b|bypassSecurityTrust\w*|\bHttpInterceptor\b|\bHttpInterceptorFn\b"
    r"|\bcan(?:Activate|ActivateChild|Match|Load)\b|\bCanActivateFn\b|\bbeforeEach\s*\("
    r"|\b(?:local|session)Storage\b|\bpostMessage\s*\(|\bwindow\.open\s*\(|\bdocument\.cookie\b"
    r"|\binterceptors\.(?:request|response)\b"
)


def has_security_signal(data: bytes) -> bool:
    """Whether the security keyword catalog or a client signal matches a file's content (MR-13, REQ-004).

    Identifiers are also split at camelCase and snake_case joints, so
    ``checkPermission`` and ``custom_permission_check`` match the catalog's
    word-bounded ``permission`` like the plain word does.
    """
    text = data.decode("utf-8", "ignore")
    if _CLIENT_SIGNALS.search(text):
        return True
    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", text).replace("_", " ")
    return any(pattern.search(text) or pattern.search(words) for pattern in _security_patterns())


# A grouped route target lists its routes for the model; the anchor alone
# names only the first. Bounded so one generated router cannot fill a packet.
MAX_TARGET_ROUTES = 32
MAX_TARGET_RELATED = 4
# Files a target imports and guard registrations on its routes remain bounded
# read authority; supporting_preload serves a small part without splitting jobs.
MAX_TARGET_IMPORTS = 12
MAX_TARGET_GUARDS = 8
# A middleware definition is served from its first line; a longer one is read on request.
MAX_MIDDLEWARE_LINES = 40

# Supplemental source fits the existing preload budget, after target batches
# are fixed. These limits bound added context independently of repository size.
MAX_SUPPORT_BYTES = 8_192
MAX_SUPPORT_WINDOWS = 8

# Independent mechanisms, not required findings or a quota of OWASP categories.
# Reuse the surface-decision contract and source windows; no separate model pass.
LLM_REVIEW_QUESTIONS = {
    "client-context": "Can a caller supply privileged message roles, fabricated history or tool results? Trace validation before model use.",
    "stored-context": "Can stored or retrieved user-controlled text become model instructions? Trace each source into system context or tool results.",
    "tool-authority": "Do model-selected tools enforce verified caller identity, ownership, eligibility and allowed actions outside the model?",
    "output-sinks": "Are model outputs and tool arguments validated at their actual sinks, including numeric ranges, queries, rendering and destinations?",
    "disclosure": "Can prompts, tool results, responses or errors expose confidential rules or another identity's data? Distinguish intended disclosure.",
    "consumption": "What bounds request size, history, output tokens, tool steps, retries and caller/provider consumption? Record existing limits.",
}


# A component's template named by a static path, relative to the component file.
_TEMPLATE_REF = re.compile(r"""\btemplateUrl\s*:\s*['"]([^'"\n]+\.html)['"]""")
_TEMPLATE_OWNERS = (".ts", ".js", ".mjs")


def template_pairs(scope, sources) -> dict[tuple, list[str]]:
    """Component files and the templates they name, in both directions (MR-13).

    Logic and markup together decide an output sink; a target in either file
    names the other as related. A template's owner is found among the given
    sources and the same-stem script beside each given template.
    """
    repos = {r.repository_id: r for r in scope.repositories}
    candidates = {(rid, path) for rid, path in sources if path.endswith(_TEMPLATE_OWNERS)}
    for rid, path in sources:
        if path.endswith(".html"):
            stem = path[: -len(".html")]
            candidates.update((rid, stem + suffix) for suffix in _TEMPLATE_OWNERS if stem + suffix in repos[rid].files)
    pairs: dict[tuple, list[str]] = {}
    for rid, path in sorted(candidates):
        for match in _TEMPLATE_REF.finditer(repos[rid].files[path].decode("utf-8", "ignore")):
            template = posixpath.normpath(posixpath.join(posixpath.dirname(path), match.group(1)))
            if template in repos[rid].files and template != path:
                pairs.setdefault((rid, path), []).append(template)
                pairs.setdefault((rid, template), []).append(path)
    return pairs


def analysis_targets(
    scope, component: dict, architecture: dict, scanned: list[dict], *, depth: str = "standard"
) -> list[dict]:
    """Source-backed surfaces to examine, independent of finding counts or repository names.

    These are investigation leads, not vulnerabilities. Full route inventories
    and outbound call sites supplement authored topology, so a missing flow
    cannot also hide the call from STRIDE. Targets stay inside the finalized
    component, and only a route's registration window or a component's
    template may lie outside it (`related_sources`); a scanner result never
    authorizes reading an unrelated file.

    Decision MR-13: routes sharing a registration file, a source window and
    their path up to the first parameter form one resource. A resource with a
    resolved handler module becomes a target in that module listing its
    routes, and every target in the module names the registration lines as
    ``related``, so its job reads handler and guards together; a resource
    without one stays a target at its registration lines. Ownership follows
    the handler: a component owning the handler module but not the
    registration file still decides the route, with the registration window
    as a related read; the registration file's component leaves a route whose
    handler another finalized component owns to that component. Evidence at a
    registration line, whether scanner lead, data flow, capability or outbound
    call, joins the decision of the route registered there instead of becoming
    a second target. A target in a component file
    or in the template it names (`template_pairs`) reads the other file as
    related. A file without any
    other lead becomes a target only when
    the security keyword catalog matches it (`has_security_signal`);
    `unexamined_files` names the rest for the run report. At thorough depth
    every remaining program file becomes a ``coverage`` target as well
    (REQ-004); the controller runs those in optional jobs after the others.

    Each anchor cites a line the STRIDE evidence rule accepts: the surface
    decision must cite it, so a comment or blank anchor, such as the license
    header of a file without a lead, would reject every answer. An anchor on
    such a line moves to the next accepted line, else the previous one; a file
    without one offers no target.
    """
    from runtime.assessment_host import MAX_SLICE_LINES
    from validators.validate_fragment import _cited_line_problem

    own = source_selection([component])
    repos = {r.repository_id: r for r in scope.repositories}
    targets = {}
    texts: dict[tuple, list[str]] = {}

    def code_line(rid, path, line):
        lines = texts.setdefault((rid, path), repos[rid].files[path].decode("utf-8", "ignore").splitlines())
        line = max(1, min(line, len(lines)))
        order = [*range(line, len(lines) + 1), *range(line - 1, 0, -1)]
        return next((n for n in order if _cited_line_problem(lines[n - 1], allow_imports=True) is None), None)

    def add(evidence, kind):
        rid, path = evidence.get("repository_id"), evidence.get("file")
        if (rid, path) not in own:
            return None
        line = code_line(rid, path, evidence.get("line") or 1)
        if line is None:
            return None
        source = {
            "repository_id": rid,
            "file": path,
            "line": line,
            "sha256": hashlib.sha256(repos[rid].files[path]).hexdigest(),
        }
        validate_source(scope, source, path_key="file")
        key = (rid, path, line)
        if key not in targets:
            identifier = "surface-" + hashlib.sha256(json.dumps(key).encode()).hexdigest()[:16]
            targets[key] = {"local_id": identifier, "evidence": source, "kinds": []}
        if kind not in targets[key]["kinds"]:
            targets[key]["kinds"].append(kind)
        return targets[key]

    def relate(target, window):
        related = target.setdefault("related", [])
        if list(window) not in related and len(related) < MAX_TARGET_RELATED:
            related.append(list(window))

    modules = architecture.get("route_handler_modules", {})
    wares = architecture.get("route_middleware", {})
    owners = {
        (row["repository_id"], row["path"]): row_component["id"]
        for row_component in (architecture.get("components") or {}).get("components", [])
        for row in row_component["paths"]
    }

    def handler_of(rid, route):
        return modules.get(rid, {}).get(route.get("route_id"))

    def decided_elsewhere(rid, path, route):
        """Whether another finalized component owns this route's resolved handler module."""
        module = handler_of(rid, route)
        return module not in (None, path) and owners.get((rid, module)) not in (None, component["id"])

    groups: dict[tuple, list[tuple[int, dict]]] = {}
    for rid, inventory in architecture.get("route_inventories", {}).items():
        for route in inventory.get("routes", []):
            path = route.get("handler_file")
            if (rid, path) not in own and (rid, handler_of(rid, route)) not in own:
                continue
            if path not in repos[rid].files:
                continue
            line = code_line(rid, path, route.get("handler_line") or 1)
            if line is not None:
                key = (rid, path, line // MAX_SLICE_LINES, route_resource(route.get("path")))
                groups.setdefault(key, []).append((line, route))
    registrations: dict[tuple, dict[tuple, tuple]] = {}
    # Registration lines whose route is decided at a handler target, or by
    # another component; a scanner lead on such a line joins that decision.
    registered: dict[tuple, list[dict]] = {}

    def list_routes(target, members, rid, path):
        listed = target.setdefault("routes", [])
        listed.extend(
            {
                "method": route.get("method"),
                "path": route.get("path"),
                "line": line,
                **({"graphql": route["graphql"]} if route.get("graphql") else {}),
            }
            for line, route in members[: max(0, MAX_TARGET_ROUTES - len(listed))]
        )
        # MR-19: a guard registered earlier on the route's path may lie outside every preloaded window.
        guards = target.setdefault("guard_lines", [])
        for _line, route in members:
            for guard in route.get("guard_lines") or []:
                if [rid, path, guard] not in guards and len(guards) < MAX_TARGET_GUARDS:
                    guards.append([rid, path, guard])
        if not guards:
            del target["guard_lines"]
        # The definitions of the middlewares the routes run, wherever they stand.
        middleware = target.setdefault("middleware", [])
        for _line, route in members:
            for file, start, end in wares.get(rid, {}).get(route.get("route_id"), []):
                span = [rid, file, start, min(end, start + MAX_MIDDLEWARE_LINES - 1)]
                if file in repos[rid].files and span not in middleware and len(middleware) < MAX_TARGET_GUARDS:
                    middleware.append(span)
        if not middleware:
            del target["middleware"]

    for (rid, path, _, _), members in sorted(groups.items(), key=lambda item: item[0]):
        members.sort(key=lambda member: (member[0], str(member[1].get("method"))))
        # Keep the resource's registrations together without preloading every
        # unrelated route in the same 400-line window for each small handler.
        # Earlier guards and middleware retain their own explicit source anchors.
        window_start = max(1, members[0][0] // MAX_SLICE_LINES * MAX_SLICE_LINES)
        window_end = members[0][0] // MAX_SLICE_LINES * MAX_SLICE_LINES + MAX_SLICE_LINES - 1
        span = (rid, path, max(window_start, members[0][0] - 4), min(window_end, members[-1][0] + 12))
        handlers = sorted(
            module for module in {handler_of(rid, route) for _, route in members} - {None, path} if (rid, module) in own
        )
        # A resolved resource is decided at its handler, with the registration
        # lines (its guards) preloaded beside it; a registration without an own
        # handler module, such as a guard-only line, is decided where it stands.
        anchored = [(module, add({"repository_id": rid, "file": module, "line": 1}, "route")) for module in handlers]
        anchored = [(module, target) for module, target in anchored if target is not None]
        registered_here = (rid, path) in own
        for module, target in anchored:
            windows = registrations.setdefault((rid, module), {})
            registration_key = (rid, path, window_start)
            previous = windows.get(registration_key, span)
            windows[registration_key] = (rid, path, min(previous[2], span[2]), max(previous[3], span[3]))
            # Routes registered in another component's file are listed only at their own handler.
            listed = members if registered_here else [m for m in members if handler_of(rid, m[1]) == module]
            list_routes(target, listed, rid, path)
            for line, _ in listed:
                registered.setdefault((rid, path, line), []).append(target)
        if not anchored and registered_here:
            for line, route in members:
                if decided_elsewhere(rid, path, route):
                    registered.setdefault((rid, path, line), [])
            remaining = [m for m in members if not decided_elsewhere(rid, path, m[1])]
            if remaining:
                target = add({"repository_id": rid, "file": path, "line": remaining[0][0]}, "route")
                if target is not None:
                    list_routes(target, remaining, rid, path)

    def lead(evidence, kind):
        """A target for `evidence`, unless it cites a registration line whose route is decided elsewhere.

        Such evidence joins the handler's target, or none when another
        component decides the route: a second target at the registration
        line would lack the handler and stay unresolved.
        """
        rid, path = evidence.get("repository_id"), evidence.get("file")
        if (rid, path) in own and evidence.get("line"):
            joined = registered.get((rid, path, code_line(rid, path, evidence["line"])))
            if joined is not None:
                for target in joined:
                    if kind not in target["kinds"]:
                        target["kinds"].append(kind)
                return
        add(evidence, kind)

    for rid, destinations in architecture.get("egress_inventories", {}).items():
        for destination in destinations:
            for evidence in destination["evidence"]:
                lead({**evidence, "repository_id": rid}, "outbound-call")
    for evidence in source_rows(component):
        lead(evidence, "component-capability")
    for flow in architecture["data_flows"]["data_flows"]:
        for evidence in source_rows(flow):
            lead(evidence, "data-flow")
    for finding in scanned:
        lead(finding["evidence"], "scanner-lead")
    # A file without a lead is investigated when it shows a security signal;
    # neither a known route elsewhere nor an unsupported stack hides it.
    # A first-code-line lead does not claim to enumerate all mechanisms in a file.
    covered_files = {(rid, path) for rid, path, _ in targets}
    for rid, path in sorted(own - covered_files):
        if has_security_signal(repos[rid].files[path]):
            add({"repository_id": rid, "file": path, "line": 1}, "component-source")
        elif depth == "thorough" and not _TEST_SOURCE_RE.search(path):
            target = add({"repository_id": rid, "file": path, "line": 1}, "coverage")
            if target is not None:
                target["coverage"] = True
    pairs = template_pairs(scope, own | {(rid, path) for rid, path, _ in targets})
    for (rid, path, _), target in targets.items():
        for span in registrations.get((rid, path), {}).values():
            relate(target, span)
        for other in pairs.get((rid, path), []):
            relate(target, (rid, other, 1, MAX_SLICE_LINES - 1))
    # MR-19: an in-process import is no data flow, so the neighborhood withholds the helpers a target calls.
    from analyzers.handler_resolver import direct_imports

    imported: dict[tuple, list[str]] = {}
    for (rid, path, _), target in targets.items():
        if (rid, path) not in imported:
            files = repos[rid].files
            imported[(rid, path)] = [
                other
                for other in direct_imports(path, files[path].decode("utf-8", "ignore"), files.__contains__)
                if (rid, other) not in own and not _TEST_SOURCE_RE.search(other)
            ][:MAX_TARGET_IMPORTS]
        if imported[(rid, path)]:
            target["imports"] = [[rid, other] for other in imported[(rid, path)]]
    result = [targets[key] for key in sorted(targets)]
    # Each evidenced model-integration file gets explicit decisions for the
    # mechanisms a single generic "examined" answer can otherwise conceal.
    # Imported-but-unused SDKs and another component's code add no targets.
    by_file: dict[tuple, dict] = {}
    for target in result:
        e = target["evidence"]
        by_file.setdefault((e["repository_id"], e["file"]), target)
    paths = {(row["repository_id"], row["path"]): row for row in component["paths"]}
    for rid, path in sorted(own):
        if _TEST_SOURCE_RE.search(path):
            continue
        local = {**component, "paths": [paths[rid, path]]}
        leads = model_integration_leads(scope, [local])
        if not leads:
            continue
        anchor = add({"repository_id": rid, **leads[0]["evidence"][0]}, "llm-integration")
        if anchor is None:
            continue
        # Retain the source's existing route, guard and import authority.
        base = {**copy.deepcopy(by_file.get((rid, path), {})), **anchor}
        for mechanism, question in LLM_REVIEW_QUESTIONS.items():
            target = copy.deepcopy(base)
            target["local_id"] = (
                "surface-" + hashlib.sha256((anchor["local_id"] + ":" + mechanism).encode()).hexdigest()[:16]
            )
            target["review_question"] = question
            target["review_check"] = mechanism
            result.append(target)
    if len(result) > 20_000:
        raise ExchangeError("Component investigation exceeds the source-reference limit")
    return result


def related_sources(targets: list[dict]) -> frozenset:
    """Files a STRIDE job may read and cite beyond its neighborhood.

    The targets' related ranges (registrations and templates, MR-13), the
    files their files import directly (MR-19) and the files defining the
    middlewares their routes run; only related ranges are preloaded.
    """
    return frozenset(
        (row[0], row[1])
        for target in targets
        for row in [*target.get("related", []), *target.get("imports", []), *target.get("middleware", [])]
    )


def review_targets(findings: list[dict], targets: list[dict]) -> list[dict]:
    """Retain the route/guard/helper context belonging to this review's findings.

    Scanner findings may cite a registration rather than its handler. Match
    that exact registration, not every route in the same source window.
    """
    anchors = list(source_rows(findings))
    files = {(r["repository_id"], r["file"]) for r in anchors}
    selected = []
    for target in targets:
        anchor = target["evidence"]
        own = (anchor["repository_id"], anchor["file"]) in files
        registration = any(
            (r["repository_id"], r["file"]) == (rid, path)
            and start <= r["line"] <= end
            and any(route.get("line") == r["line"] for route in target.get("routes", []))
            for r in anchors
            for rid, path, start, end in target.get("related", [])
        )
        if own or registration:
            selected.append(target)
    # A scanner anchor need not have an investigation target. It still gets
    # its direct dependencies, subject to the review's existing read authority.
    covered = {(t["evidence"]["repository_id"], t["evidence"]["file"]) for t in selected}
    selected.extend({"evidence": r} for r in anchors if (r["repository_id"], r["file"]) not in covered)
    return selected


def injection_leads(scope, findings, allowed_sources, depth):
    """Look backwards from injection anchors in the admitted snapshot, bounded per review.

    Return only positions for the ordinary preload checks. No file contents, inferred
    verdicts or cross-repository name matches become part of the task.
    """
    from bisect import bisect_left
    from collections import defaultdict, deque

    from analyzers import injection_flow as flow
    from shared._injection import is_injection

    anchors = [f["evidence"] for f in findings if is_injection(f)]
    if not anchors:
        return []
    starts = {(a["repository_id"], a["file"]) for a in anchors} & allowed_sources
    repos = {r.repository_id: r.files for r in scope.repositories}
    owners, definitions, calls, writes = {}, defaultdict(list), defaultdict(list), defaultdict(list)
    assignments = defaultdict(list)
    remaining = 2_000_000
    repositories = {rid for rid, _ in starts}
    eligible = (
        key
        for key in allowed_sources
        if key[0] in repositories
        and not _TEST_SOURCE_RE.search(key[1])
        and PurePosixPath(key[1]).suffix.lower() in _PROGRAM_SUFFIXES
    )
    for rid, path in sorted(eligible, key=lambda key: (key not in starts, key))[:1024]:
        if remaining <= 0 or len(owners) >= 50000:
            break
        data = repos[rid].get(path, b"")[:remaining]
        remaining -= len(data)
        owner = None
        suffix = PurePosixPath(path).suffix.lower()
        for line, (raw, code) in enumerate(
            flow.source_lines(data.decode("utf-8", "ignore"), suffix, 50000 - len(owners)), 1
        ):
            spot = rid, path, line
            name = flow.routine(code, suffix)
            if name:
                owner = name
                definitions[rid, name].append(spot)
            owners[spot] = owner, raw
            for symbol in flow.symbols(code, name):
                calls[rid, symbol].append(spot)
            if binding := flow.assignment(code):
                assignments[rid, path, owner, binding].append(spot)
            if depth != "quick":
                for field in flow.writes(code):
                    writes[rid, field].append(spot)

    queue = deque(((a["repository_id"], a["file"], a["line"]), 0) for a in anchors)
    seen = {spot for spot, _ in queue}
    leads = []
    hops = {"quick": 1, "standard": 3, "thorough": 6}[depth]
    while queue and len(leads) < MAX_SUPPORT_WINDOWS:
        spot, distance = queue.popleft()
        if distance >= hops or spot not in owners:
            continue
        rid, path, line = spot
        owner, text = owners[spot]
        nearby = " ".join(owners.get((rid, path, n), (None, ""))[1] for n in range(max(1, line - 5), line + 1))
        related = calls[rid, owner][: 4 if depth == "thorough" else 1]
        # Trace the latest preceding assignment in this routine. Earlier alternatives
        # are useful only at thorough depth. Never infer a value from a matching name.
        for symbol in sorted(flow.references(text)):
            rows = assignments.get((rid, path, owner, symbol), ())
            end = bisect_left(rows, spot)
            width = 3 if depth == "thorough" else 1
            related.extend(reversed(rows[max(0, end - width) : end]))
        if depth != "quick":
            for key in flow.fields(nearby):
                related.extend(writes[rid, key][: 3 if depth == "thorough" else 1])
        if depth == "thorough":
            for helper in flow.symbols(nearby, None):
                related.extend(definitions[rid, helper][:2])
        for candidate in related:
            if candidate not in seen:
                seen.add(candidate)
                leads.append(candidate)
                queue.append((candidate, distance + 1))
                if len(leads) == MAX_SUPPORT_WINDOWS:
                    break
    return leads


def supporting_preload(
    scope, targets, preload, allowed_sources, *, context, component_sources=frozenset(), max_context_bytes=None
):
    """Add bounded guard, registration and direct-helper slices to a fixed job.

    Only already authorized, captured sources are eligible. Guards precede
    helpers; tests and unauthorized dependencies add nothing.
    A keyword selects a read, never proves a finding. Existing target windows
    stay intact, and overflow remains available through the normal read action.
    """
    from itertools import zip_longest

    from analyzers.handler_resolver import direct_imports
    from runtime.assessment_host import MAX_PRELOAD_WINDOWS, preload_room
    from validators.validate_fragment import _cited_line_problem

    result = list(preload)
    limit = {} if max_context_bytes is None else {"max_context_bytes": max_context_bytes}
    room = min(MAX_SUPPORT_BYTES, max(0, preload_room(context, **limit) - served_bytes(scope, result)))
    slots = min(MAX_SUPPORT_WINDOWS, MAX_PRELOAD_WINDOWS - len(result))
    if room <= 0 or slots <= 0:
        return result
    repos = {r.repository_id: r.files for r in scope.repositories}
    candidates, helpers = [], set()
    for target in targets:
        for rid, path, line in target.get("guard_lines", []):
            candidates.append((rid, path, max(1, line - 4), line + 12))
        # The guard a route runs decides access claims about its handler.
        candidates.extend(tuple(span) for span in target.get("middleware", []))
        for rid, path, start, end in target.get("related", []):
            for route in target.get("routes", []):
                line = route.get("line")
                if type(line) is int and start <= line <= end:
                    candidates.append((rid, path, max(1, line - 4), line + 12))
            if path.endswith((".html", ".htm")):
                helpers.add((rid, path))
    if context.get("findings") and context.get("assessment_depth"):
        for rid, path, line in injection_leads(
            scope, context["findings"], allowed_sources, context["assessment_depth"]
        ):
            candidates.append((rid, path, max(1, line - 8), line + 12))
    for target in targets:
        anchor = target["evidence"]
        rid, path, line = anchor["repository_id"], anchor["file"], anchor["line"]
        candidates.append((rid, path, max(1, line - 8), line + 48))
        files = repos.get(rid, {})
        if (rid, path) not in allowed_sources or path not in files:
            continue
        helpers.update(
            (rid, other)
            for other in direct_imports(path, files[path].decode("utf-8", "ignore"), files.__contains__)
            if (rid, other) in allowed_sources and not _TEST_SOURCE_RE.search(other)
        )
        # A paired script is an input producer for a template, not an import.
        if path.endswith((".html", ".htm")):
            helpers.update((rid, other) for rid, other, _, _ in target.get("related", []) if other != path)
    helper_windows = []

    def helper_order(key):
        data = repos.get(key[0], {}).get(key[1], b"")
        return (key in component_sources, not has_security_signal(data), len(data), key)

    for rid, path in sorted(helpers, key=helper_order):
        data = repos.get(rid, {}).get(path)
        if (
            (rid, path) not in allowed_sources
            or data is None
            or _TEST_SOURCE_RE.search(path)
            or Path(path).suffix.lower() not in _PROGRAM_SUFFIXES | {".html", ".htm"}
        ):
            continue
        windows = []
        lines = data.decode("utf-8", "ignore").splitlines()
        if len(lines) <= 128:
            # Short direct dependencies may implement a decisive parser or
            # control without using a keyword from the security catalog.
            windows.append((rid, path, 1, max(1, len(lines))))
        elif has_security_signal(data):
            end = 0
            for number, text in enumerate(lines, 1):
                if number > end and _cited_line_problem(text, allow_imports=False) is None:
                    if has_security_signal(text.encode()):
                        end = number + 32
                        windows.append((rid, path, max(1, number - 8), end))
        if windows:
            helper_windows.append(windows)
    # Helpers outside every component have no analysis job of their own.
    # Prefer them, security signals, then short implementations. Read one slice
    # of each long helper before its next, so one import cannot crowd out peers.
    candidates.extend(span for turn in zip_longest(*helper_windows) for span in turn if span is not None)
    added = 0
    for rid, path, start, end in dict.fromkeys(candidates):
        if added >= slots:
            break
        if (rid, path) not in allowed_sources:
            continue
        try:
            piece = read_slice(scope, rid, path, start, end)
        except ScopeError:
            continue
        missing = [(start, piece["end_line"])]
        for prior in result:
            if prior[:2] != (rid, path):
                continue
            missing = [
                (lo, hi)
                for lo, hi in missing
                for lo, hi in ((lo, min(hi, prior[2] - 1)), (max(lo, prior[3] + 1), hi))
                if lo <= hi
            ]
        for lo, hi in missing:
            if added >= slots:
                break
            piece = read_slice(scope, rid, path, lo, hi)
            size = len(json.dumps(piece, ensure_ascii=False).encode())
            if size > room:
                continue
            result.append((rid, path, lo, hi))
            room -= size
            added += 1
    return result


# Program code a STRIDE job could analyse; configuration, data and prose are not.
_PROGRAM_SUFFIXES = frozenset(
    ".py .js .jsx .ts .tsx .mjs .cjs .java .kt .kts .scala .go .rb .php .cs .rs .swift .c .cc .cpp .h .hpp "
    ".m .mm .dart .ex .exs .erl .lua .pl .pm .vue .svelte".split()
)
# Further languages and server-side templates, which belong to a component like program code (REQ-004): templates
# render request data with their own output encoding. Plain HTML counts as a template only below a templates or
# views folder, where server frameworks keep theirs. The helpers a job reads keep `_PROGRAM_SUFFIXES`.
_OWNED_SOURCE_SUFFIXES = frozenset(
    ".vb .fs .groovy .cshtml .razor .aspx .ascx .master .jsp .jspx .erb .haml .slim .twig .ejs .hbs .handlebars "
    ".mustache .pug .jinja .jinja2 .j2 .njk .liquid .ftl .vm .gohtml .tmpl".split()
)
_TEMPLATE_FOLDER_RE = re.compile(r"(?:^|/)(?:templates|views)/(?:[^/]+/)*[^/]+\.html?$", re.IGNORECASE)
_TEST_SOURCE_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec|e2e|cypress)(?:/|$)|\.(?:spec|test|cy)\.\w+$|(?:^|/)test_[^/]*$"
)


def is_program_source(path: str) -> bool:
    """Whether a path holds program code or a server-side template that a component's jobs analyse."""
    suffix = PurePosixPath(path).suffix.lower()
    return suffix in _PROGRAM_SUFFIXES or suffix in _OWNED_SOURCE_SUFFIXES or bool(_TEMPLATE_FOLDER_RE.search(path))


def unowned_sources(scope, components: list[dict]) -> list[tuple[str, str]]:
    """Admitted program files and templates outside every component and outside tests: no job analyses them."""
    from analyzers.scan_excludes import is_excluded_name
    from analyzers.serving_units import is_runtime_path

    owned = source_selection(components)
    return sorted(
        (repo.repository_id, path)
        for repo in scope.repositories
        for path in repo.files
        if (repo.repository_id, path) not in owned
        and is_program_source(path)
        and is_runtime_path(path)
        and not is_excluded_name(path)
        and not _TEST_SOURCE_RE.search(path)
    )


def _unowned_by_directory(scope, components: list[dict], qualify) -> dict[str, list[str]]:
    """Reported paths of ``unowned_sources`` per top-level directory."""
    groups: dict[str, list[str]] = {}
    for rid, path in unowned_sources(scope, components):
        reported = qualify(rid, path)
        head, _, rest = path.partition("/")
        key = reported[: -len(path)] + (head + "/" if rest else "(repository root)")
        groups.setdefault(key, []).append(reported)
    return groups


def unowned_summary(scope, components: list[dict], qualify) -> dict | None:
    """``{files, by_directory}`` of ``unowned_sources``, grouped by top-level directory, or None.

    ``qualify(repository_id, path)`` gives the reported path, so a combined
    assessment names each repository's directories apart.
    """
    groups = _unowned_by_directory(scope, components, qualify)
    if not groups:
        return None
    ranked = sorted(((d, len(paths)) for d, paths in groups.items()), key=lambda item: (-item[1], item[0]))[:10]
    return {
        "files": sum(len(paths) for paths in groups.values()),
        "by_directory": [{"directory": d, "files": n} for d, n in ranked],
    }


def unowned_listing(
    scope, components: list[dict], qualify, per_directory: int = 10
) -> list[tuple[str, int, list[str]]]:
    """``(directory, files, first paths)`` for the ten largest directories of ``unowned_summary``."""
    groups = _unowned_by_directory(scope, components, qualify)
    ranked = sorted(groups.items(), key=lambda item: (-len(item[1]), item[0]))[:10]
    return [(directory, len(paths), sorted(paths)[:per_directory]) for directory, paths in ranked]


def unexamined_files(component: dict, targets: list[dict]) -> list[tuple[str, str]]:
    """Component sources no target names; the run reports them (MR-13)."""
    named = {(t["evidence"]["repository_id"], t["evidence"]["file"]) for t in targets}
    return sorted(source_selection([component]) - named)


def known_llm_patterns(scope, component: dict) -> str:
    """Apply the single-repository LLM seed rule to the component's frozen sources.

    A strong AI-integration signal in an owned source file marks an LLM surface
    even when the component's name and authored fields do not; the summary then
    carries every owned signal kind for the agentic and retrieval lenses. Every
    owned file is read, so no repository-wide excerpt cap decides the result.
    The summary selects lenses only; it never establishes a capability or finding.
    """
    from orchestrator.build_stride_dispatch_manifest import _ai_signal_summary

    signals = _owned_ai_signals(scope, component)
    if not any(signal["strength"] == "strong" for signal in signals):
        return ""
    return _ai_signal_summary(signals)


def _owned_ai_signals(scope, component: dict) -> list[dict]:
    from analyzers.recon_patterns import cat13_line_signals
    from orchestrator.build_stride_dispatch_manifest import _is_ai_source_signal

    repos = {r.repository_id: r for r in scope.repositories}
    signals = []
    for rid, path in sorted(source_selection([component])):
        for number, line in enumerate(repos[rid].files[path].decode("utf-8", "replace").splitlines(), 1):
            for kind, strength in cat13_line_signals(line):
                signal = {
                    "subcategory": kind,
                    "strength": strength,
                    "repository_id": rid,
                    "file": path,
                    "line": number,
                    "text": line,
                }
                if _is_ai_source_signal(signal):
                    signals.append(signal)
    return signals


def model_integration_leads(scope, components: list[dict]) -> list[dict]:
    """Strong model-SDK or provider lines per component, as leads for the architecture job.

    A lead says the source names a model integration, not that it calls one or
    where the provider runs; the architecture job decides after reading it.
    Only lines the service-role evidence rule accepts are offered: an import,
    comment or blank line names the SDK but cannot evidence the call, and a
    lead on it invites a citation that rule rejects.
    """
    from analyzers.ai_sdks import MCP_SIGNAL
    from validators.validate_fragment import _cited_line_problem

    repos = {r.repository_id: r for r in scope.repositories}
    leads = []
    for component in components:
        strong = []
        for row in _owned_ai_signals(scope, component):
            if row["strength"] != "strong" or row["subcategory"] == MCP_SIGNAL:
                continue
            problem = _cited_line_problem(row["text"], allow_imports=False)
            if problem is None:
                strong.append(row)
            elif problem == "an import or dependency declaration":
                # An SDK is usually named only where it is imported; its call
                # carries the imported binding, not the provider's name.
                lines = repos[row["repository_id"]].files[row["file"]].decode("utf-8", "replace").splitlines()
                strong.extend(
                    {**row, "line": number}
                    for number in _binding_calls(lines, row["text"])
                    if _cited_line_problem(lines[number - 1], allow_imports=False) is None
                )
        if strong:
            evidence = list(dict.fromkeys((row["file"], row["line"]) for row in strong))[:8]
            leads.append(
                {
                    "component_id": component["id"],
                    "evidence": [{"file": file, "line": line} for file, line in evidence],
                }
            )
    return leads


_IMPORTED_NAMES = (
    # JS/TS: default, namespace and named imports; CommonJS require.
    re.compile(r"^import\s+(?:type\s+)?(\w+)?\s*,?\s*(?:\*\s+as\s+(\w+))?\s*(?:\{([^}]*)\})?\s*from\s"),
    re.compile(r"^(?:const|let|var)\s+(?:(\w+)|\{([^}]*)\})\s*=\s*(?:await\s+)?(?:require|import)\s*\("),
    # Python: `from x import a, b as c` and `import x as y`.
    re.compile(r"^from\s+\S+\s+import\s+\(?([^)#]*)"),
    re.compile(r"^import\s+([\w.]+(?:\s+as\s+\w+)?)\s*$"),
)


def _binding_calls(lines: list[str], import_line: str, limit: int = 4) -> list[int]:
    """One-based lines that call a binding the import line introduces, first occurrences first."""
    names = set()
    for pattern in _IMPORTED_NAMES:
        match = pattern.match(import_line.strip())
        if not match:
            continue
        for group in match.groups():
            for part in (group or "").split(","):
                words = part.replace(" as ", " : ").replace(":", " ").split()
                if words and words[-1].isidentifier() and words[-1] != "type":
                    names.add(words[-1].split(".")[-1])
        break
    if not names:
        return []
    call = re.compile(r"(?<![\w.$])(?:new\s+)?(?:" + "|".join(map(re.escape, sorted(names))) + r")\s*(?:\(|\.\w)")
    found = []
    for number, text in enumerate(lines, 1):
        if text.strip() != import_line.strip() and call.search(text):
            found.append(number)
            if len(found) >= limit:
                break
    return found


def model_integration_gaps(leads: list[dict], flows: dict) -> list[str]:
    """Component IDs with a model-integration lead but no flow to an LLM inference service."""
    connected = llm_inference_flows(flows)
    return [lead["component_id"] for lead in leads if lead["component_id"] not in connected]


def llm_inference_flows(flows: dict) -> dict[str, list[dict]]:
    """The cited evidence of every flow between an end and an LLM inference service, per end."""
    inference = {
        entity["id"]
        for entity in flows.get("external_entities", [])
        if any(role.get("role") == "llm-inference" for role in entity.get("service_roles") or [])
    }
    shown: dict[str, list[dict]] = {}
    # A flow to an external entity names it in `to_entity`/`from_entity`; its
    # `from`/`to` then read "external".
    for flow in flows.get("data_flows", []):
        for end, others in (
            (flow.get("from"), (flow.get("to"), flow.get("to_entity"))),
            (flow.get("to"), (flow.get("from"), flow.get("from_entity"))),
        ):
            if inference.intersection(others):
                shown.setdefault(end, []).extend(row for row in flow.get("evidence") or [] if isinstance(row, dict))
    return shown


def analysis_lenses(scope, component: dict) -> tuple[list[str], str]:
    """Resolve the existing lens selector only to fixed plugin-owned policy."""
    from orchestrator.build_stride_dispatch_manifest import _stride_lens_ids

    files = {
        "llm": "shared/owasp-llm-top10.md",
        "agentic": "shared/owasp-asi-top10.md",
        "rag": "stride-lenses/rag.md",
        "mcp": "stride-lenses/mcp.md",
        "spa": "shared/spa-threats.md",
        "mobile": "stride-lenses/mobile.md",
        "supply-chain": "shared/supply-chain-patterns.md",
    }
    selected = _stride_lens_ids(component, {"known_llm_patterns": known_llm_patterns(scope, component)})
    return selected, "\n\n".join((ROOT / "agents" / files[key]).read_text(encoding="utf-8") for key in selected)


def surface_evidence_normalizer(targets):
    """Insert each target's exact anchor into a decision that cites no evidence or the target's file.

    A model that read the target's file seldom copies its 64-character hash; the
    controller knows the anchor and adds it, and a decision may omit evidence
    entirely (MR-11). A decision citing only another file gains nothing, and
    `validate_surface_coverage` still requires the read. A decision that links a
    finding normally keeps no reason; a mechanism-specific review still needs
    its own answer, since a finding on the same file may concern another path.
    """
    anchors = {target["local_id"]: target["evidence"] for target in targets}
    questions = {target["local_id"] for target in targets if target.get("review_question")}

    def normalize(artifact):
        for row in artifact.get("surface_coverage") or []:
            if (
                row.get("disposition") == "examined"
                and row.get("finding_ids")
                and row.get("target_id") not in questions
            ):
                row.pop("reason", None)
            anchor = anchors.get(row.get("target_id"))
            if anchor is not None and not row.get("evidence"):
                row["evidence"] = [dict(anchor)]
                continue
            evidence = row.get("evidence")
            if anchor is None or not isinstance(evidence, list) or anchor in evidence:
                continue
            same_file = [
                index
                for index, item in enumerate(evidence)
                if isinstance(item, dict)
                and item.get("repository_id") == anchor["repository_id"]
                and item.get("file") == anchor["file"]
            ]
            if same_file:
                if len(evidence) < 4:
                    evidence.append(dict(anchor))
                else:
                    evidence[same_file[0]] = dict(anchor)
        return artifact

    normalize.version = "surface-anchor-3"
    return normalize


# A title's trailing location, which the controller derives from the anchor (MR-17).
_TITLE_LOCATION = re.compile(r"\s*\([^()]*:\d+(?:-\d+)?\)\s*$")


@lru_cache(maxsize=1)
def _title_rule() -> Draft202012Validator:
    # Test case findings close over the STRIDE item, so this one rule governs every finding title.
    return Draft202012Validator(
        contract("multi-repo-stride.schema.json")["properties"]["threats"]["items"]["properties"]["title"]
    )


def located_title(title: str, anchor) -> str:
    """The title without its trailing location, followed by the anchor's file and line when the title rule allows it.

    The location is a convenience the controller adds, so it is left out
    whenever the result would break the contract: a model title that is
    valid on its own stays valid. A title that already ends in its own
    bracket, such as "(IDOR)", allows no second one, and neither does a file
    name the rule rejects or a result over the length limit.
    """
    base = _TITLE_LOCATION.sub("", title).rstrip()
    if isinstance(anchor, dict) and isinstance(anchor.get("file"), str) and type(anchor.get("line")) is int:
        located = f"{base} ({posixpath.basename(anchor['file'])}:{anchor['line']})"
        if _title_rule().is_valid(located):
            return located
    return base


def identity_normalizer(identity):
    """Set the job's identity fields instead of checking the model's copy (MR-17)."""

    def normalize(artifact):
        artifact.update(
            source_scope_sha256=identity["source_scope_sha256"],
            component_inventory_fingerprint=identity["component_inventory_fingerprint"],
        )
        return artifact

    normalize.version = "identity-1"
    return normalize


def boundary_identity_normalizer(projection):
    """Set a boundary batch's identity fields from its crossing input instead of checking the model's copy (MR-17).

    `validate_boundary_candidates` still proves that the crossing input
    matches its own fingerprint; only the model's copy of it is replaced.
    """

    def normalize(artifact):
        artifact.update(
            source_scope_sha256=projection["source_scope_sha256"],
            component_inventory_fingerprint=projection["component_inventory_fingerprint"],
            assessment_input_fingerprint=projection["assessment_input_fingerprint"],
        )
        return artifact

    normalize.version = "boundary-identity-1"
    return normalize


def controls_normalizer(scope, identity):
    """Set identity fields and each admitted citation's file hash instead of checking the model's copy (MR-17).

    A citation outside the admitted scope keeps the model's value, so
    `validate_controls` still rejects it; scope, retrieval and line checks are
    unchanged.
    """
    identify = identity_normalizer(identity)

    def normalize(artifact):
        return set_admitted_hashes(scope, identify(artifact))

    normalize.version = "controls-1"
    return normalize


def note_missing_verification_context(finding):
    """Record an omitted analysis result without inventing a request or claiming inapplicability (REQ-049)."""
    if isinstance(finding, dict) and "verification_context" not in finding:
        finding["verification_context"] = {
            "version": 1,
            "variants": [],
            "unknowns": [MISSING_CONTEXT_NOTE],
        }


def stride_salvage(artifact, exc):
    """A STRIDE result still rejected after the last correction, without its runtime contexts, or None.

    A runtime context is optional planning data (REQ-049). When it alone keeps the result rejected,
    the findings stay and the contexts become explicit gaps. The exchange reviews the reduced result again, so any
    other fault still rejects it.
    """
    threats = [
        threat
        for threat in artifact.get("threats") or []
        if isinstance(threat, dict)
        and isinstance(threat.get("verification_context"), dict)
        and threat["verification_context"].get("variants")
    ]
    if not threats:
        return None
    for threat in threats:
        threat.pop("verification_context", None)
        threat["verification_context"] = {
            "version": 1,
            "variants": [],
            "unknowns": [SALVAGED_CONTEXT_NOTE],
        }
    return artifact


stride_salvage.version = "stride-salvage-2"


def stride_normalizer(targets, component, identity):
    """Derive what the controller knows instead of checking and returning it (MR-17).

    Identity fields come from the job; each category's ``finding_ids`` and
    whether it holds findings come from the threats, keeping the model's reason;
    a missing category is added as ``no-evidence``. A repeated ``local_id``
    is listed once, so ``validate_stride`` names the duplicate instead of the
    contract rejecting the derived list. A title's location bracket is the
    anchor's file and line when the title rule allows it (``located_title``).
    Coverage of investigation targets is normalized as before.
    """
    surface = surface_evidence_normalizer(targets)

    def normalize(artifact):
        artifact = surface(artifact)
        artifact.update(
            schema_version=2,
            source_scope_sha256=identity["source_scope_sha256"],
            component_inventory_fingerprint=identity["component_inventory_fingerprint"],
            component_id=component["id"],
            component_name=component["name"],
        )
        threats = [row for row in artifact.get("threats") or [] if isinstance(row, dict)]
        rows = {
            row.get("category"): row
            for row in reversed(artifact.get("coverage") or [])
            if isinstance(row, dict) and row.get("category") in STRIDE_CATEGORIES
        }
        coverage = []
        for category in STRIDE_CATEGORIES:
            row = dict(rows.get(category) or {"reason": "No finding was reported for this category."})
            ids = [t["local_id"] for t in threats if t.get("stride") == category and isinstance(t.get("local_id"), str)]
            ids = list(dict.fromkeys(ids))
            row.update(category=category, finding_ids=ids)
            if ids:
                row["disposition"] = "finding"
            elif row.get("disposition") in (None, "finding"):
                row["disposition"] = "no-evidence"
            coverage.append(row)
        artifact["coverage"] = coverage
        for threat in threats:
            note_missing_verification_context(threat)
            if isinstance(threat.get("title"), str):
                threat["title"] = located_title(threat["title"], threat.get("evidence"))
        return artifact

    normalize.version = surface.version + "+stride-derive-3"
    return normalize


def unresolved_targets(artifact, targets, *, qualified: bool = True) -> list[str]:
    """`file: reason` of each target a job read but left unresolved (MR-11).

    The anchor line is omitted: a file-level target's anchor is only its first
    code line, and the reason names what is missing. ``qualified`` prefixes the
    repository, which only a combined assessment needs.
    """
    anchors = {target["local_id"]: target["evidence"] for target in targets}
    checks = {target["local_id"]: target.get("review_check") for target in targets}
    return [
        f"{anchor['repository_id'] + '/' if qualified else ''}{anchor['file']}"
        + (f" ({checks[row['target_id']]})" if checks.get(row["target_id"]) else "")
        + f": {row.get('reason') or 'no reason given'}"
        for row in artifact.get("surface_coverage") or []
        if row["disposition"] == "unresolved" and (anchor := anchors.get(row["target_id"]))
    ]


def validate_surface_coverage(artifact, ranges, targets):
    """No authored disposition can substitute for actually retrieving a target.

    A target the job read may stay `unresolved` with its reason; the run names it
    as a warning (MR-11). An unread target is always rejected. Only a decision
    that links a finding may omit its reason, except for an explicit review question.
    """
    expected = {target["local_id"]: target for target in targets}
    rows = artifact.get("surface_coverage", [])
    if len(rows) != len(expected) or {row["target_id"] for row in rows} != set(expected):
        raise ExchangeError("STRIDE surface coverage must decide every supplied target exactly once")
    findings = {row["local_id"] for row in artifact["threats"]}
    errors = []
    surface_issues, reads = [], []
    for row in rows:
        target = expected[row["target_id"]]["evidence"]
        location = f"{target['repository_id']}/{target['file']}:{target['line']}"
        read = any(
            r["repository_id"] == target["repository_id"]
            and r["path"] == target["file"]
            and r["sha256"] == target["sha256"]
            and r["start_line"] <= target["line"] <= r["end_line"]
            for r in ranges
        )
        if not read or target not in row.get("evidence", []):
            issue = "unread" if not read else "citation"
            surface_issues.append({**target, "target_id": row["target_id"], "reason": issue})
            if not read:
                reads.append((target["repository_id"], target["file"], target["line"]))
                correction = "Read this target's source line before completing its decision."
            else:
                correction = (
                    "The target was read, but this surface_coverage row cites another source. "
                    "Cite the target's own file or omit the row's optional evidence so the controller adds "
                    "its exact anchor. Findings may cite supporting files separately."
                )
            errors.append(f"Unexamined source target: {location} (target_id={row['target_id']}). {correction}")
        if not set(row["finding_ids"]) <= findings:
            errors.append("Surface coverage refers to unknown findings")
        if row["disposition"] == "not-applicable" and row["finding_ids"]:
            errors.append("An inapplicable surface cannot carry findings")
        if (
            expected[row["target_id"]].get("review_question")
            or not (row["disposition"] == "examined" and row["finding_ids"])
        ) and not row.get("reason"):
            errors.append(f"Surface decision for {location} needs a reason for this review question or its disposition")
    if errors:
        raise Rejection("STRIDE investigation is incomplete", errors[:3], reads=reads, surface_issues=surface_issues)


def component_stride_contract(jobs: int | None) -> dict:
    """The STRIDE contract of a component analysed in `jobs` bounded jobs (MR-12).

    Each job's own contract keeps its limit of findings; the combined document
    allows that many per job, so findings that every job returned within its
    limit never fail the combination after all jobs were paid. `None` checks a
    combined document whose job count is no longer known: its parts were
    already bounded when it was combined.
    """
    schema = contract("multi-repo-stride.schema.json")
    per_job = schema["properties"]["threats"]["maxItems"]
    for spec in (
        schema["properties"]["threats"],
        schema["properties"]["coverage"]["items"]["properties"]["finding_ids"],
    ):
        if jobs is None:
            spec.pop("maxItems")
        else:
            spec["maxItems"] = per_job * max(1, jobs)
    return schema


def evidence_review_contract(depth: str = "standard") -> dict:
    """Every depth may record the exploitation path; only thorough requires it to confirm (see the validator).

    Below thorough the path is asked after the verdict: the decision lists it last, after its evidence,
    so the model writes the verdict before it describes the path and what stays open (REQ-008).
    """
    if depth not in ("quick", "standard", "thorough"):
        raise ExchangeError("Unsupported evidence review depth")
    schema = contract("multi-repo-evidence-review.schema.json")
    fields = schema["properties"]["decisions"]["items"]["properties"]
    # REQ-056: the controller records the follow-up; a model answer that sets it breaks its contract.
    fields.pop("follow_up")
    if depth != "thorough":
        fields["exploit_conditions"] = fields.pop("exploit_conditions")
    fields["open_conditions"] = fields.pop("open_conditions")
    return schema


def component_evidence_review_contract() -> dict:
    """The evidence-review contract of a component reviewed in several bounded jobs.

    Each job's own contract keeps its limit of decisions; the controller joins
    the parts of one component, so a component with more findings than one
    review may decide never fails the merge after every review was paid.
    """
    schema = contract("multi-repo-evidence-review.schema.json")
    schema["properties"]["decisions"].pop("maxItems")
    return schema


def combine_stride_parts(parts, *, later_parts=False):
    """Fold bounded jobs into the existing one-document-per-component merge input.

    Per-surface decisions remain in each job's validated artifact and receipt.
    All finding IDs and category references are rewritten together; no finding
    is discarded to fit the component contract. ``later_parts`` says further
    parts will join: a single part then already takes the IDs it keeps, so the
    decisions made about its findings stay valid.
    """
    if len(parts) == 1 and not later_parts:
        return parts[0]
    result = copy.deepcopy(parts[0])
    result.pop("surface_coverage", None)
    result["threats"] = []
    for index, part in enumerate(parts, 1):
        for finding in part["threats"]:
            finding = copy.deepcopy(finding)
            # Hash the local identity instead of truncating arbitrary IDs.
            finding["local_id"] = f"part-{index}-" + hashlib.sha256(finding["local_id"].encode()).hexdigest()[:16]
            result["threats"].append(finding)
    for coverage in result["coverage"]:
        category = coverage["category"]
        ids = [f["local_id"] for f in result["threats"] if f["stride"] == category]
        inputs = [next(c for c in part["coverage"] if c["category"] == category) for part in parts]
        dispositions = {c["disposition"] for c in inputs}
        coverage.update(
            finding_ids=ids,
            disposition="finding" if ids else (next(iter(dispositions)) if len(dispositions) == 1 else "no-evidence"),
            reason="Component analysis combines the recorded decisions of all source-target jobs.",
        )
    if not Draft202012Validator(component_stride_contract(len(parts))).is_valid(result):
        raise ExchangeError("Combined STRIDE investigation exceeds its component contract; no findings were dropped")
    return result


def connection_relays(flows: list[dict]) -> dict[str, set[str]]:
    """Map each reviewed connection to its relay nodes, such as a message broker.

    A relay receives one hop of a connection and sends the next one.
    """
    senders: dict[str, set[str]] = {}
    receivers: dict[str, set[str]] = {}
    for row in flows:
        if row.get("connection_id"):
            senders.setdefault(row["connection_id"], set()).add(row["from"])
            receivers.setdefault(row["connection_id"], set()).add(row["to"])
    return {key: senders[key] & receivers.get(key, set()) for key in senders}


def scope_relays(components: list[dict], flows: list[dict], connection_ids, keep=frozenset()) -> list[dict]:
    """Limit each relay's sources to the evidence of the given connections.

    A broker's paths are the producer and consumer evidence of every topic it
    carries. Granting all of them would let one topic's job read another
    topic's repositories. Components in ``keep`` remain unchanged.
    """
    relays = set().union(*connection_relays(flows).values()) - set(keep)
    evidence = {
        (row["repository_id"], row["file"])
        for flow in flows
        if flow.get("connection_id") in connection_ids
        for row in flow.get("evidence", [])
    }
    result = []
    for component in components:
        if component["id"] in relays:
            component = copy.deepcopy(component)
            component["paths"] = [p for p in component["paths"] if (p["repository_id"], p["path"]) in evidence]
            if component["paths"]:
                component["repository_ids"] = sorted({p["repository_id"] for p in component["paths"]})
        result.append(component)
    return result


def component_neighborhood(components: dict, flows: dict, component_id: str) -> list[dict]:
    """Include only finalized incident peers, including evidenced broker hops."""
    by_id = {row["id"]: row for row in components["components"]}
    if component_id not in by_id:
        raise ExchangeError("Analysis component is outside the finalized inventory")
    ids, connections = {component_id}, set()
    for row in flows["data_flows"]:
        if component_id in (row["from"], row["to"]):
            ids.update(endpoint for endpoint in (row["from"], row["to"]) if endpoint in by_id)
            if row.get("connection_id"):
                connections.add(row["connection_id"])
    # A broker is an incident peer, not an authorization to read every tenant
    # or consumer connected to that broker. Further hops need a scoped job.
    return scope_relays([by_id[key] for key in sorted(ids)], flows["data_flows"], connections, {component_id})


def validate_retrieved_sources(scope, artifact, ranges, allowed_sources, outside="is outside this job's sources"):
    """Every evidence claim must cite bytes actually delivered to this job.

    `outside` names the scope a citation outside `allowed_sources` falls out
    of, when a check narrows the job's sources, so the correction names the
    scope the model has to stay in.

    The rejection names each unretrieved or inadmissible citation; a stateless
    correction turn cannot otherwise tell which claim to read, correct or
    remove. Context anchors invite such citations, so the host also serves
    each authorized unread anchor before the correction turn.
    """
    missing, anchors, inadmissible = [], [], False
    for row in source_rows(artifact):
        try:
            validate_source(scope, row, path_key="file")
        except AssessmentArchitectureError as exc:
            inadmissible = True
            missing.append(f"{exc}; correct the citation or remove the claim")
            continue
        key = (row["repository_id"], row["file"])
        location = f"{row['repository_id']}/{row['file']}:{row['line']}"
        if key not in allowed_sources:
            missing.append(f"{location} {outside}; remove the claim")
        elif not any(
            (r["repository_id"], r["path"]) == key
            and r["sha256"] == row["sha256"]
            and r["start_line"] <= row["line"] <= r["end_line"]
            for r in ranges
        ):
            missing.append(location + " was not read; read it or remove the claim")
            anchors.append((row["repository_id"], row["file"], row["line"]))
    if missing:
        # The correction feedback is capped at 2,000 characters; name the rest by count.
        unique = list(dict.fromkeys(missing))
        shown = unique[:12] + ([f"{len(unique) - 12} more rejected citations"] if len(unique) > 12 else [])
        summary = (
            "Analysis evidence cites sources outside the admitted bytes or not retrieved by its authorized job"
            if inadmissible
            else "Analysis evidence was not retrieved by its authorized job"
        )
        raise Rejection(summary, shown, reads=list(dict.fromkeys(anchors)))


def validate_identity(scope, artifact, component_fingerprint):
    if artifact["source_scope_sha256"] != scope.inventory()["scope_sha256"]:
        raise ExchangeError("Analysis artifact belongs to another source scope")
    if artifact["component_inventory_fingerprint"] != component_fingerprint:
        raise ExchangeError("Analysis artifact refers to a stale component inventory")


def validate_controls(scope, components, component_fingerprint, artifact, ranges):
    if not Draft202012Validator(contract("multi-repo-controls.schema.json")).is_valid(artifact):
        raise ExchangeError("Controls violate their versioned contract")
    validate_identity(scope, artifact, component_fingerprint)
    allowed = source_selection(components)
    validate_retrieved_sources(scope, artifact, ranges, allowed)
    by_id = {row["id"]: row for row in components}
    owned = {row["id"]: source_selection([row]) for row in components}
    errors = []
    for index, control in enumerate(artifact["security_controls"]):
        label = f"security_controls[{index}]"
        unknown = [key for key in control["component_ids"] if key not in by_id]
        if unknown:
            errors.append(
                f"{label} names {', '.join(unknown)}, outside this job; use only component IDs of this job: "
                + ", ".join(sorted(by_id))
            )
            continue
        related = source_selection([by_id[key] for key in control["component_ids"]])
        for row in control["evidence"]:
            key = (row["repository_id"], row["file"])
            if key in related:
                continue
            owners = sorted(component for component, files in owned.items() if key in files)
            errors.append(
                f"{label} cites {row['file']}, which none of its component_ids "
                f"({', '.join(control['component_ids'])}) owns; "
                + (
                    f"add {', '.join(owners)} to component_ids or remove the citation"
                    if owners
                    else "cite a file of its components or remove the citation"
                )
            )
    if errors:
        unique = list(dict.fromkeys(errors))
        shown = unique[:12] + ([f"{len(unique) - 12} more scope violations"] if len(unique) > 12 else [])
        raise Rejection("Control components or evidence lie outside their declared scope", shown)
    # The report gate requires a §6 place for every control. Apply the same
    # taxonomy normalization here, so an unplaceable domain becomes a
    # correction turn instead of a failed run after every model call.
    unplaced = _unplaced_controls(artifact["security_controls"])
    if unplaced:
        from renderers.pregenerate_fragments import describe_unplaced_controls

        raise ExchangeError(
            describe_unplaced_controls(unplaced) + ". Use one of these domains: " + "; ".join(_placeable_domains())
        )
    validate_executable_evidence(scope, artifact, "Control evidence does not cite an executable implementation")


def controls_contract() -> dict:
    """The control job's contract with ``domain`` limited to the §6 titles that place a control (MR-17).

    `validate_controls` accepts nothing else, so the output tool enforces the
    choice instead of a correction turn.
    """
    schema = contract("multi-repo-controls.schema.json")
    item = schema["properties"]["security_controls"]["items"]
    item["properties"]["domain"] = {**item["properties"]["domain"], "enum": list(_placeable_domains())}
    return schema


def _unplaced_controls(controls: list[dict]) -> list[dict]:
    """Controls that no §6 section takes after the report's taxonomy normalization."""
    from model.enforce_control_taxonomy import enforce
    from renderers.pregenerate_fragments import unplaced_security_controls

    document = {"security_controls": copy.deepcopy(controls)}
    enforce(document)
    return unplaced_security_controls(document["security_controls"])


@lru_cache(maxsize=1)
def _placeable_domains() -> tuple[str, ...]:
    """The §6 titles a control can carry as its domain, derived from the placement rule itself."""
    from model.enforce_control_taxonomy import _section_titles

    probe = {"control": "Control", "effectiveness": "Weak", "component_ids": [], "evidence": [], "assessment": "-"}
    return tuple(title for title in sorted(_section_titles()) if not _unplaced_controls([{**probe, "domain": title}]))


def _reviewed_call_duplicates(repository_id, artifact, connections) -> dict[str, list[str]]:
    """Each local flow that models a reviewed connection's call again as external, with those connections.

    A service peer is not a role: a flow between a local component and a
    non-role external entity that cites a line of a reviewed connection in this
    repository duplicates that connection. Role flows may cite a served route.
    """
    reviewed = {
        (e["file"], e["line"]): flow["connection_id"]
        for flow in connections
        for e in flow["evidence"]
        if e["repository_id"] == repository_id
    }
    services = {e["id"] for e in artifact["external_entities"] if e["kind"] != "legitimate-role"}
    duplicates = {}
    for flow in artifact["data_flows"]:
        if not {flow.get("from_entity"), flow.get("to_entity")} & services:
            continue
        cited = {
            reviewed[(e["file"], e["line"])] for e in flow.get("evidence") or [] if (e["file"], e["line"]) in reviewed
        }
        if cited:
            duplicates[flow["id"]] = sorted(cited)
    return duplicates


def _reviewed_call_flows(repository_id, artifact, connections) -> list[str]:
    """The reviewed connections whose call a local flow models again as external."""
    duplicates = _reviewed_call_duplicates(repository_id, artifact, connections)
    return sorted({connection for connections in duplicates.values() for connection in connections})


# A line that mounts or opens the browser UI; the first non-blank line otherwise.
_UI_ENTRY_LINE = re.compile(r"<body\b|\b(?:bootstrap\w*|createRoot|render|createApp|mount)\s*\(")


def client_entry_evidence(scope, repository_id: str, local_components: list[dict], units: list[dict]) -> dict:
    """Controller-attested evidence of each client component's browser entry point.

    A client component that lists an entry file of a client-app serving unit
    is cited at that file; other client components get none and keep their
    use with the model.
    """
    from analyzers.serving_units import carriers  # noqa: PLC0415
    from shared._repo_glob import PathIndex  # noqa: PLC0415

    repo = next(r for r in scope.repositories if r.repository_id == repository_id)
    evidence = {}
    for unit in units:
        if unit["kind"] != "client-app":
            continue
        for component in local_components:
            if component.get("tier") != "client" or component["id"] in evidence:
                continue
            view = {**component, "paths": [p["path"] for p in component["paths"]]}
            if not carriers(unit, [view]):
                continue
            # A component carries the unit when it owns an entry file through a folder
            # or a glob too, or, below the unit's root, without owning one at all
            # (`carriers`). Only an owned entry file that was admitted is cited.
            owned = PathIndex(view["paths"])
            path = next((rel for rel in unit["entry_files"] if owned.owns(rel) and rel in repo.files), None)
            if path is None:
                continue
            lines = scope.read(repository_id, path, 1, min(400, max(1, repo.files[path].count(b"\n") + 1)))["lines"]
            numbered = [(n, text) for n, text in enumerate(lines, 1) if text.strip()]
            line = next((n for n, text in numbered if _UI_ENTRY_LINE.search(text)), numbered[0][0] if numbered else 1)
            evidence[component["id"]] = {
                "file": path,
                "line": line,
                "repository_id": repository_id,
                "sha256": hashlib.sha256(repo.files[path]).hexdigest(),
            }
    return evidence


def add_client_use(artifact: dict, entries: dict) -> dict:
    """Add the sole regular role's use of each client that has none; idempotent.

    The flow invariants require a legitimate role to use every client. With
    exactly one regular (non-privileged) role the user is unambiguous, so the
    controller writes that interaction at the client's entry evidence. With
    several roles, which role uses which client stays with the model.

    A browser entry point proves that a person uses the client, even when the
    model names no role, for example because sign-in is delegated to an
    identity provider. Without any legitimate role the controller adds one
    unclassified user at that entry point; the role-access classification
    later derives its access from the request path.
    """
    entities = artifact["external_entities"]
    if entries and not any(e.get("kind") == "legitimate-role" for e in entities):
        taken = {e.get("id") for e in entities}
        role_id = next(c for c in ("ext-user", *(f"ext-user-{n}" for n in range(2, len(taken) + 3))) if c not in taken)
        entities.append(
            {
                "id": role_id,
                "name": "User",
                "kind": "legitimate-role",
                "description": "Person using the client application, evidenced by its browser entry point.",
                "evidence": [dict(entries[sorted(entries)[0]])],
            }
        )
    roles = [
        e["id"] for e in entities if e.get("kind") == "legitimate-role" and e.get("access") != "internet-priv-user"
    ]
    if len(roles) != 1:
        return artifact
    flows = artifact["data_flows"]
    for client in sorted(entries):
        if any(f.get("interaction") and f["to"] == client for f in flows):
            continue
        number = 1 + max((int(f["id"][3:]) for f in flows if str(f.get("id", "")).startswith("df-")), default=0)
        flows.append(
            {
                "id": f"df-{number:03d}",
                "from": "external",
                "from_entity": roles[0],
                "to": client,
                "label": "Browser uses the client application (human interaction)",
                "diagram_label": "Application use",
                "protocol": "HTTPS",
                "data_classification": "Public",
                "direction": "request-response",
                "interaction": True,
                "evidence": [dict(entries[client])],
                "provenance": "recon",
            }
        )
    return artifact


def local_architecture_contract(*, jobs: int, used: dict[str, int] | None = None) -> dict:
    """The schema a local architecture job answers with: its share of the combined flow contract.

    It offers no field that only the controller writes. A flow becomes a
    reviewed cross-repository connection in the connection review alone, so
    the validator rejects a local `connection_id`; offering the field anyway
    invited the model to mark its own call into another repository with it and
    then spend every correction turn on that rejection.
    """
    schema = job_share(
        contract("multi-repo-architecture.schema.json"), "fragments/data-flows-v2.schema.json", jobs=jobs, used=used
    )
    for field in CONTROLLER_LOCAL_FLOW_FIELDS:
        schema["properties"]["data_flows"]["items"]["properties"].pop(field, None)
    return schema


# Flow fields that only the controller writes; a local architecture job never sets them.
CONTROLLER_LOCAL_FLOW_FIELDS = ("connection_id",)


def local_architecture_normalizer(local_components: list[dict], identity: dict | None = None):
    """Set the job's identity and remove each `interaction` flag the local flow invariants can never accept.

    `identity` holds the `repository_id`, `source_scope_sha256` and
    `component_inventory_fingerprint` the controller supplied; they replace
    the model's copy instead of rejecting a mistyped hash (MR-17).

    An interaction is a human legitimate role using a client component with no
    server authentication claim (validators.validate_fragment). A flag on any
    other flow says nothing the flow's endpoints and authentication do not, but
    its consumers skip the flow's route and authentication; without it the flow
    stays an ordinary, analyzed access. A repository without a client
    component can carry no interaction at all, which the model cannot see
    from a rejection alone.
    """
    from validators.validate_fragment import interaction_shape_holds, interaction_targets_client

    tiers = {row["id"]: row.get("tier") for row in local_components}
    fields = ("repository_id", "source_scope_sha256", "component_inventory_fingerprint")

    def normalize(artifact):
        if identity is not None:
            artifact.update({field: identity[field] for field in fields})
        kinds = {row["id"]: row.get("kind") for row in artifact["external_entities"]}
        for flow in artifact["data_flows"]:
            if "interaction" in flow and not (
                flow["interaction"] and interaction_shape_holds(flow, kinds) and interaction_targets_client(flow, tiers)
            ):
                del flow["interaction"]
        return artifact

    normalize.version = "local-architecture-interaction-1" if identity is None else "local-architecture-identity-2"
    return normalize


def _component_schema(schema, component_ids, *, shared_refs):
    scoped = copy.deepcopy(schema)
    artifact = scoped["$defs"]["assessment_artifact"]
    fields = artifact["properties"]
    endpoints = fields["data_flows"]["items"]["properties"]
    refs = fields["assets"]["items"]["properties"]["component_refs"]["items"]["properties"]
    if shared_refs:
        # Count the enum only once against the Codex structured output limits.
        component_ref = {"$ref": "#/$defs/local_component"}
        artifact.setdefault("$defs", {}).update(
            local_component={"type": "string", "enum": component_ids},
            local_endpoint={"anyOf": [component_ref, {"type": "string", "const": "external"}]},
        )
        for side in ("from", "to"):
            endpoints[side] = {"$ref": "#/$defs/local_endpoint"}
        refs["component_id"] = component_ref
    else:
        # Other hosts need not resolve references relative to the nested artifact.
        for side in ("from", "to"):
            endpoints[side]["enum"] = [*component_ids, "external"]
        refs["component_id"]["enum"] = component_ids
    return scoped


def local_architecture_response_constraints(components, *, constrain_evidence=False):
    """Offer local IDs on every host and bind evidence to served lines on Codex."""
    from validators.validate_fragment import _cited_line_problem

    component_ids = sorted({row["id"] for row in components})
    bound_components = 0 < len(component_ids) <= 400 and sum(map(len, component_ids)) <= 15_000

    def constrain(schema, slices, fits):
        if bound_components:
            scoped = _component_schema(schema, component_ids, shared_refs=constrain_evidence)
            # Claude passes the serialized schema as one argv entry. Leave
            # headroom below the Linux 128 KiB per-argument limit.
            if (constrain_evidence or len(json.dumps(scoped)) <= 120 * 1024) and fits(scoped, component_ids):
                schema = scoped
        if not constrain_evidence:
            return schema

        # Union the served code lines by source identity. The range schema
        # binds line numbers to their file, repository and captured bytes.
        eligible = {}
        for piece in slices:
            source = (piece["path"], piece["repository_id"], piece["sha256"])
            lines = eligible.setdefault(source, set())
            for number, line in enumerate(piece["lines"], piece["start_line"]):
                if _cited_line_problem(line.partition(": ")[2], allow_imports=True) is None:
                    lines.add(number)

        variants, range_count = [], 0
        for (file, repository_id, sha256), lines in sorted(eligible.items()):
            ranges = []
            for line in sorted(lines):
                if ranges and line == ranges[-1]["maximum"] + 1:
                    ranges[-1]["maximum"] = line
                else:
                    ranges.append({"type": "integer", "minimum": line, "maximum": line})
                    range_count += 1
                    if range_count > 256:
                        return schema
            if ranges:
                variants.append(
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["file", "line", "repository_id", "sha256"],
                        "properties": {
                            "file": {"type": "string", "const": file},
                            "line": {"anyOf": ranges},
                            "repository_id": {"type": "string", "const": repository_id},
                            "sha256": {"type": "string", "const": sha256},
                        },
                    }
                )
        scoped = copy.deepcopy(schema)
        artifact = scoped["$defs"]["assessment_artifact"]
        flow = artifact["properties"]["data_flows"]["items"]["properties"]
        if variants:
            flow["authentication"]["properties"]["evidence"]["items"] = {"anyOf": variants}
        else:
            del flow["authentication"]
        values = [value for source, lines in eligible.items() if lines for value in source]
        return scoped if fits(scoped, values) else schema

    return constrain


def _independent_flow_errors(artifact, endpoint_ids, local):
    """Check intact flows and group structure without inferring any missing endpoint."""
    from renderers.figure1_security import access_groups
    from validators.validate_fragment import architecture_reference_errors

    intact, groups = [], []
    unresolved = {}
    for flow in artifact["data_flows"]:
        missing = [side for side in ("from", "to") if flow[side] not in endpoint_ids]
        if not missing:
            intact.append({k: v for k, v in flow.items() if k != "access_group"})
        if "access_group" in flow:
            groups.append(flow.copy())
            fields = unresolved.setdefault(flow["access_group"]["id"], set())
            for side in missing:
                fields.update((side, f"{side}_entity"))
    # Omit only the unresolved side from comparisons within its group.
    # Other groups, the opposite side and sequence rules remain checkable.
    for member in groups:
        for field in unresolved[member["access_group"]["id"]]:
            member.pop(field, None)
    _, errors = access_groups(groups)
    return errors + architecture_reference_errors(
        {"components": local, "data_flows": intact, "external_entities": artifact["external_entities"]}
    )


def _unknown_id_kind(local, inventory, entities):
    """Describe what an unknown component ID resembles, without repeating it.

    Failure summaries mask quoted values, so the wrong value itself never
    reaches a log; this unquoted description still tells a reader, and the
    correction turn, which mistake the model made. It names only IDs the
    controller issued.
    """
    local_ids = {c["id"] for c in local}
    foreign = {c["id"] for c in inventory} - local_ids
    entity_ids = {e["id"] for e in entities}

    def slug(text):
        return re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")

    def only(matches):
        return matches[0] if len(set(matches)) == 1 else None

    def kind(value):
        if value in foreign:
            return "a component of another repository"
        if value in entity_ids:
            return "an external entity ID, not a component ID"
        named = only([c["id"] for c in local if value in (c.get("name"), slug(c.get("name", "")))])
        if named:
            return f"the name of {named}; use that ID"
        placed = only([c["id"] for c in local for row in c["paths"] if value == row["path"]])
        if placed:
            return f"a source path of {placed}; use that ID"
        if re.fullmatch(r"component-[a-f0-9]{16}", value):
            return "a component ID in no inventory"
        return "matches no component ID, name or path"

    return kind


def _shared_call_site_errors(repository_id, inventory, local_ids, artifact, connections, outbound):
    """Name each outbound call in a shared file that no flow assigns to its caller, with its read anchor.

    `egress_flows.reconcile` runs after this job and stops on such a call; only
    this job can still author the flow. Coverage is judged as reconcile will see
    it: entity IDs namespaced as the controller does, reviewed connections included.
    """
    from analyzers.egress_flows import unassigned_shared_call_sites

    from contexts.reconcile_multi_repo_architecture import _id

    external_ids = {e["id"]: _id("ext", repository_id, e["id"]) for e in artifact["external_entities"]}
    document = {
        "external_entities": [{**e, "id": external_ids[e["id"]]} for e in artifact["external_entities"]],
        "data_flows": [
            {**flow, **{k: external_ids.get(flow[k], flow[k]) for k in ("from_entity", "to_entity") if k in flow}}
            for flow in artifact["data_flows"]
        ]
        + list(connections),
    }
    errors, reads = [], []
    for row, evidence, owners in unassigned_shared_call_sites(outbound, inventory, document):
        # A component of another repository cannot be a flow endpoint of this job.
        candidates = sorted(owners & local_ids)
        if not candidates:
            continue
        destination = row.get("host") or (
            "a configured endpoint" if row.get("kind") == "configured" else "a request-selected endpoint"
        )
        errors.append(
            f"outbound call at {evidence['file']}:{evidence['line']} to {destination} is in a file that the "
            f"components {', '.join(candidates)} share: add a data flow from the component that makes this "
            "call to its external entity, citing this line"
        )
        reads.append((repository_id, evidence["file"], evidence["line"]))
    return errors, reads


def validate_local_architecture(
    scope, repository_id, components, receipt, artifact, ranges, connections=(), client_entries=None, outbound=()
):
    """Review one repository's architecture job; ``outbound`` is its full egress inventory.

    ``outbound`` rows carry evidence with repository_id and sha256, shaped as
    the controller passes them to `egress_flows.reconcile`.
    """
    if not Draft202012Validator(contract("multi-repo-architecture.schema.json")).is_valid(artifact):
        raise ExchangeError("Local architecture violates its versioned contract")
    if (
        artifact["repository_id"] != repository_id
        or artifact["source_scope_sha256"] != components["source_scope_sha256"]
        or artifact["component_inventory_fingerprint"] != receipt["component_inventory_fingerprint"]
    ):
        raise ExchangeError("Local architecture changed its admitted input identity")
    local = [c for c in components["components"] if c["repository_ids"] == [repository_id]]
    local_ids = {c["id"] for c in local}
    allowed = source_selection(local)
    validate_retrieved_sources(scope, artifact, ranges, allowed)
    endpoint_ids = local_ids | {"external"}
    kind = _unknown_id_kind(local, components["components"], artifact["external_entities"])
    # Every unknown ID with its field: a correction that names only the field
    # leaves the model guessing which value was wrong and which one is right.
    unknown = [
        f"data_flows {flow['id']}.{field} is {flow[field]!r} ({kind(flow[field])})"
        for flow in artifact["data_flows"]
        for field in ("from", "to")
        if flow[field] not in endpoint_ids
    ]
    unresolved_endpoints = bool(unknown)
    unknown += [
        f"assets {asset.get('id', index)} component_refs[{ref_index}].component_id is {ref['component_id']!r} "
        f"({kind(ref['component_id'])})"
        for index, asset in enumerate(artifact["assets"])
        for ref_index, ref in enumerate(asset["component_refs"])
        if ref["component_id"] not in local_ids
    ]
    # Name each flow and what to do with it: a rule alone left the model
    # repeating the same flow in every correction turn.
    detached = [
        f"data_flows {flow['id']}: set from or to to a component of context.components"
        for flow in artifact["data_flows"]
        if flow["from"] == flow["to"] == "external"
    ]
    if detached and not unknown:
        raise Rejection("Local architecture must attach each flow to a selected component", detached)
    # The job schema does not offer the field; this guards results from any other source.
    marked = [flow["id"] for flow in artifact["data_flows"] if "connection_id" in flow]
    if marked:
        raise Rejection(
            "Local architecture cannot mark a flow as a reviewed cross-repository connection; "
            "the connection review alone creates those connections",
            [
                f"data_flows {flow_id}: remove connection_id; if the flow is a call into another repository "
                "that context.reviewed_connections already lists, remove the whole flow"
                for flow_id in marked
            ],
        )
    duplicated = _reviewed_call_duplicates(repository_id, artifact, connections)
    if duplicated:
        raise Rejection(
            "Local architecture models reviewed cross-repository connections again as external services; "
            "context.reviewed_connections already models these calls",
            [
                f"data_flows {flow_id} repeats {', '.join(ids)}: remove this flow, and its external entity "
                "when no other flow uses it"
                for flow_id, ids in duplicated.items()
            ],
        )
    other_errors = list(detached)
    # The model needs at least one asset. Only a sole repository must supply
    # it; in a combined assessment another repository may hold the assets.
    if not artifact["assets"] and len(scope.repositories) == 1:
        missing_asset = (
            "Local architecture names no protected asset; name the data, credentials or capabilities "
            "these components store, process or guard, each with its component_refs"
        )
        if not unknown:
            raise ExchangeError(missing_asset)
        other_errors.append(missing_asset)
    # The combined flow handoff applies the single-root evidence guards later;
    # apply them here too, so this job can still correct its own result.
    from validators.validate_assessment_architecture import flow_invariant_errors, legacy_source_errors

    anchors = []
    source_errors = legacy_source_errors(
        scope,
        "data-flows",
        {"data_flows": artifact["data_flows"], "external_entities": artifact["external_entities"]},
        repository_ids={repository_id},
        anchors=anchors,
    )
    if unresolved_endpoints:
        # Missing endpoints can themselves cause missing role paths or invalid interactions.
        flow_errors = _independent_flow_errors(artifact, endpoint_ids, local)
    else:
        # The combined flow gate enforces these invariants too, but no job can
        # still correct its result there; checking them here lets the analyst
        # repair it in the exchange.
        # Flows the controller adds after the job count as present: the model is
        # never asked for a client use the controller writes itself.
        completed = add_client_use(copy.deepcopy(artifact), client_entries or {})
        flow_errors = flow_invariant_errors(
            {"data_flows": completed["data_flows"], "external_entities": completed["external_entities"]},
            {"components": local},
        )
        # A client is used by people. Without any legitimate role the report would
        # show attackers only; only this job can still name them, so the rule is
        # not part of the combined gate.
        clients = sorted(c["id"] for c in local if c.get("tier") == "client")
        if clients and not any(e.get("kind") == "legitimate-role" for e in completed["external_entities"]):
            flow_errors.append(
                f"no legitimate role uses the client component(s) {', '.join(clients)}: model the people who use "
                "each client as legitimate roles and add their interaction flows"
            )
    shared_reads = []
    if not unresolved_endpoints:
        shared_errors, shared_reads = _shared_call_site_errors(
            repository_id, components["components"], local_ids, artifact, connections, outbound
        )
        flow_errors.extend(shared_errors)
    if unknown:
        flow_errors.extend(other_errors)
        listed = sorted(local_ids)
        shown = ", ".join(listed[:30]) + (f" and {len(listed) - 30} more" if len(listed) > 30 else "")
        # Put independent errors before a potentially long list of repeated bad IDs.
        details = list(dict.fromkeys(flow_errors + source_errors))
        raise Rejection(
            "Local architecture names component IDs outside this repository's inventory. Copy each ID "
            f"exactly from context.components: {shown}; a flow endpoint may also be external",
            unknown[:1]
            + details[:6]
            + unknown[1:12]
            + ([f"{len(unknown) - 12} more unknown IDs"] if len(unknown) > 12 else []),
        )
    if source_errors and flow_errors:
        # A citation-only edit cannot repair the graph. Give the analyst both
        # sets of violations in the same correction before the allowance runs out.
        raise Rejection(
            "Local architecture violates repository evidence rules and flow invariants",
            source_errors + flow_errors,
            reads=shared_reads,
        )
    if source_errors:
        raise Rejection(
            "Local architecture violates repository evidence rules",
            source_errors,
            anchors=anchors if len(anchors) == len(source_errors) else (),
        )
    if flow_errors:
        raise Rejection("Local architecture violates flow invariants", flow_errors, reads=shared_reads)
    validate_executable_evidence(scope, artifact, "Architecture evidence does not cite an executable implementation")


def _comparison(value):
    if isinstance(value, dict):
        projected = {key: _comparison(child) for key, child in value.items() if key not in ("repository_id", "sha256")}
        if "file" in value:
            # Opaque comparison locators stay within legacy path-length
            # constraints. They are never used for rendering or file access.
            projected["file"] = "source-" + hashlib.sha256(source_key(value).encode()).hexdigest()
        return projected
    if isinstance(value, list):
        return [_comparison(row) for row in value]
    return value


def validate_stride(
    scope,
    component,
    neighborhood,
    flows,
    artifact,
    ranges,
    *,
    boundaries=(),
    allowed_requirement_ids=frozenset(),
    targets=None,
    related=frozenset(),
    adopted=frozenset(),
    findings_label=None,
):
    """Preserve legacy policy/trace checks and scoped executable evidence.

    A finding may cite only requirement IDs of the catalog supplied to this job;
    without a catalog the allowed set is empty. `related` names files outside
    the neighborhood that the job's targets read as route registrations; their
    lines may support a finding, whose own anchor stays in the component.
    `adopted` names shared files of no component that the job read, where a
    finding may anchor and still belong to the component; the STRIDE step
    passes none.

    With `findings_label`, as a test case job passes, the checks of single
    findings do not stop at the first violation: every violation names its
    finding as `<label>[index]`, and one rejection lists them all, with the
    indices in its `findings` when every violation concerns a finding.
    Without it, the first violation stops the review as before.
    """
    from validators.validate_intermediate import validate_stride as legacy_validate

    collect = findings_label is not None
    problems: list[tuple[int | None, str]] = []

    if not Draft202012Validator(contract("multi-repo-stride.schema.json")).is_valid(artifact):
        raise ExchangeError("STRIDE job violates its versioned contract")
    try:
        validate_verification_variants(artifact)
    except ValueError as exc:
        raise ExchangeError(str(exc)) from exc
    if artifact["component_id"] != component["id"] or artifact["component_name"] != component["name"]:
        raise ExchangeError("STRIDE job changed its component identity")
    if artifact["source_scope_sha256"] != scope.inventory()["scope_sha256"]:
        raise ExchangeError("STRIDE job belongs to another source scope")
    if artifact["component_inventory_fingerprint"] != flows["component_inventory_fingerprint"]:
        raise ExchangeError("STRIDE job refers to a stale component inventory")
    categories = artifact["coverage"]
    if {row["category"] for row in categories} != set(STRIDE_CATEGORIES) or len(categories) != 6:
        raise ExchangeError("STRIDE job must assess all six categories exactly once")
    identifiers = [row["local_id"] for row in artifact["threats"]]
    if len(identifiers) != len(set(identifiers)):
        raise ExchangeError("STRIDE finding identities are not unique")
    for row in categories:
        actual = {t["local_id"] for t in artifact["threats"] if t["stride"] == row["category"]}
        if set(row["finding_ids"]) != actual or bool(actual) != (row["disposition"] == "finding"):
            raise ExchangeError("STRIDE category coverage does not match its findings")
    allowed = source_selection(neighborhood) | related
    reads = ()
    try:
        validate_retrieved_sources(scope, artifact, ranges, allowed)
    except Rejection as unread:
        if not collect:
            raise
        problems += [(None, error) for error in unread.errors]
        reads = unread.reads
    if targets is not None:
        validate_surface_coverage(artifact, ranges, targets)
    own = source_selection([component])
    if not any((row["repository_id"], row["path"]) in own for row in ranges):
        raise ExchangeError("STRIDE job did not retrieve its component's source")
    for index, finding in enumerate(artifact["threats"]):
        anchor = finding["evidence"]
        if (anchor["repository_id"], anchor["file"]) not in own | adopted:
            if not collect:
                raise Rejection(
                    "Finding evidence is not owned by the assessed component",
                    [
                        f"{finding['local_id']}: evidence lies in {anchor['file']}, outside this component's files; "
                        "anchor it in one of them at a line that itself shows the weakness, otherwise remove it"
                    ],
                )
            problems.append(
                (
                    index,
                    f"{findings_label}[{index}].evidence lies in {anchor['file']}, outside the component's own "
                    "files and the shared files of no component that you read; anchor it in one of them only at "
                    "a line that itself shows the weakness, otherwise remove it, because another component's "
                    "file is covered by that component's own jobs",
                )
            )
        if set(finding.get("violated_requirements") or ()) - set(allowed_requirement_ids):
            if not collect:
                absent = sorted(set(finding["violated_requirements"]) - set(allowed_requirement_ids))
                raise Rejection(
                    "Finding cites requirements absent from this job's catalog",
                    [f"{finding['local_id']}: remove {', '.join(absent)} from violated_requirements"],
                )
            problems.append((index, f"{findings_label}[{index}] cites requirements absent from this job's catalog"))
        trace = finding.get("mechanism_trace")
        if trace and trace["input"]["repository_id"] != anchor["repository_id"]:
            start = {
                c["id"]
                for c in neighborhood
                if (trace["input"]["repository_id"], trace["input"]["file"]) in source_selection([c])
            }
            reached = set(start)
            for _ in range(len(flows["data_flows"]) + 1):
                following = {f["to"] for f in flows["data_flows"] if f["from"] in reached}
                if following <= reached:
                    break
                reached.update(following)
            if component["id"] not in reached:
                summary = "Cross-repository finding trace has no reviewed directional connection"
                detail = (
                    f"mechanism_trace.input lies in {trace['input']['file']} of another repository, and no "
                    "reviewed flow leads from there to this component; start the trace in this repository "
                    "or remove the trace"
                )
                if not collect:
                    raise Rejection(summary, [f"{finding['local_id']}: {detail}"])
                problems.append((index, f"{findings_label}[{index}] {detail}"))
    # MR-22: the highest rating needs a traceable path a reader can check.
    unbacked = [
        (index, finding["local_id"])
        for index, finding in enumerate(artifact["threats"])
        if finding.get("risk") == "Critical" and len(finding.get("attack_steps") or []) < 2
    ]
    if unbacked and not collect:
        raise Rejection(
            "A Critical finding needs at least two attack_steps from the attacker's entry to the impact",
            [f"{local_id}: add two to five attack_steps or rate it below Critical" for _, local_id in unbacked],
        )
    problems += [
        (index, f"{findings_label}[{index}] is Critical: add two to five attack_steps or rate it below Critical")
        for index, _ in unbacked
    ]
    projection = _comparison(artifact)
    projection.pop("schema_version", None)
    ok, errors = legacy_validate(projection)
    if not ok and not collect:
        raise Rejection("STRIDE job violates existing evidence, trace or remediation rules", errors)
    for error in [] if ok else errors:
        # The legacy rules name a finding as threats[i]; the index is the finding's, in the same order.
        named = re.match(r"threats\[(\d+)\]", error)
        problems.append((int(named.group(1)), findings_label + error[len("threats") :]) if named else (None, error))
    from contexts.prepare_trust_boundary_context import validate_finding_boundary_refs

    adjacent = {
        row["id"]
        for row in boundaries
        if component["id"] in (row.get("from"), row.get("to"))
        or component["id"] in (row.get("covers_components") or [])
    }
    for index, finding in enumerate(projection["threats"]):
        if finding.get("boundary_refs"):
            refs, diagnostics = validate_finding_boundary_refs(
                finding,
                boundaries=_comparison(list(boundaries)),
                origin_component_id=component["id"],
                candidate_ids=adjacent,
                require_candidate=True,
                known_component_ids={row["id"] for row in neighborhood},
            )
            if diagnostics or len(refs) != len(finding["boundary_refs"]):
                where = f"(boundaries adjacent to this component: {', '.join(sorted(adjacent)) or 'none'})"
                if not collect:
                    raise Rejection(
                        f"Finding {finding.get('id')} refers to a boundary absent from its validated neighborhood "
                        + where,
                        diagnostics,
                    )
                problems.append(
                    (index, f"{findings_label}[{index}] refers to a boundary outside its neighborhood {where}")
                )
    if problems:
        raise Rejection(
            "Findings violate the evidence, trace or rating rules",
            [message for _, message in problems],
            reads,
            findings=[index for index, _ in problems] if all(index is not None for index, _ in problems) else (),
        )
    validate_executable_evidence(scope, artifact, "STRIDE evidence does not cite an executable implementation")


_MISSING_CONTROL_CWES = frozenset({"CWE-284", "CWE-285", "CWE-306", "CWE-862", "CWE-863"})
_COMMENT_MARKER_RE = re.compile(r"^\s*(?://+|#+|/\*+|\*+)\s*")
# A call or registration such as `app.put('/x', guard())`, optionally ending in `;` or a trailing comment.
_STATEMENT_RE = re.compile(r"[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*\s*\(.*\)\s*;?\s*(?:(?://|#).*|\*/)?")


def _cwes(value) -> list[str]:
    return [value] if isinstance(value, str) else [v for v in value or [] if isinstance(v, str)]


def _commented_out_statement(data: bytes, line: int) -> bool:
    """Whether the line is a comment whose text, without the marker, is a call or registration (MR-20)."""
    lines = data.decode("utf-8", "replace").splitlines()
    if not 1 <= line <= len(lines):
        return False
    text = lines[line - 1]
    marker = _COMMENT_MARKER_RE.match(text)
    return bool(marker) and bool(_STATEMENT_RE.fullmatch(text[marker.end() :].rstrip()))


def validate_executable_evidence(scope, artifact, summary, repository_id=None, absence_findings=frozenset()):
    """Every cited line must be code, not a blank line or comment (MR-15).

    MR-20: evidence of a missing-control finding, a threat with such a CWE or
    a review decision on a local ID in `absence_findings`, may cite a
    commented-out call or registration of the control.

    Each role runs this as its last check: every earlier check passed, so
    naming each failing row lets the exchange ask for its line alone (MR-2).
    A citation accepted here is inherited by later jobs, which would
    otherwise each be rejected for it. A row without its own
    ``repository_id`` belongs to `repository_id`.
    """
    from validators.validate_fragment import repository_evidence_errors

    evidence = list(source_rows(artifact))
    # MR-20: a missing-control finding may cite the disabled statement of that control.
    absence = {
        id(row)
        for threat in (artifact.get("threats") or [] if isinstance(artifact, dict) else [])
        if isinstance(threat, dict) and set(_cwes(threat.get("cwe"))) & _MISSING_CONTROL_CWES
        for row in source_rows(threat)
    } | {
        id(row)
        for decision in (artifact.get("decisions") or [] if isinstance(artifact, dict) else [])
        if isinstance(decision, dict) and decision.get("local_id") in absence_findings
        for row in source_rows(decision)
    }
    for repo in scope.repositories:
        own_evidence = [row for row in evidence if row.get("repository_id", repository_id) == repo.repository_id]
        if absence:
            files = repo.files
            own_evidence = [
                row
                for row in own_evidence
                if not (
                    id(row) in absence
                    and type(row.get("line")) is int
                    and _commented_out_statement(files.get(row.get("file"), b""), row["line"])
                )
            ]
        if own_evidence:
            with scope.scanner_snapshot(repo.repository_id) as root:
                anchors = []
                errors = repository_evidence_errors(
                    own_evidence,
                    root,
                    require_line=True,
                    require_code=True,
                    anchors=anchors,
                    elsewhere=lambda path, own=repo.repository_id: next(
                        (
                            other.repository_id
                            for other in scope.repositories
                            if other.repository_id != own and path in other.files
                        ),
                        None,
                    ),
                )
                if errors:
                    raise Rejection(summary, errors, anchors=anchors if len(anchors) == len(errors) else ())


def target_batches(
    scope, targets, *, room, max_targets, max_windows, window_lines, max_unserved, reserve_bytes=0, reserve_windows=0
):
    """Split one component's investigation targets into jobs that receive their source up front.

    Every target must be read, and the controller knows where: each job gets
    its targets' windows as preloaded slices instead of spending a call to
    request them. A job holds as many windows as fit `room` bytes together
    with its target list, at most `max_windows`, so the job count follows
    source size rather than a fixed small window count. A window the scope cannot serve in one slice, or larger than
    `room`, is left to the model's own reads, at most `max_unserved` per job. Targets sharing a window
    stay together up to `max_targets`. A target's ``related`` ranges (MR-13: a route's handler module,
    a handler's registration lines) are preloaded in the same job when they fit; one the job cannot
    hold is left to the model's reads. The first job keeps `reserve_bytes` and `reserve_windows` free for
    slices its caller adds, such as the lines the component's context cites. Returns ``(targets, preload)``
    pairs.
    """

    def window(target):
        anchor = target["evidence"]
        index = (anchor.get("line") or 1) // window_lines
        start = max(1, index * window_lines)
        return (anchor["repository_id"], anchor["file"], start, index * window_lines + window_lines - 1)

    @lru_cache(maxsize=1024)
    def serve(key):
        try:
            piece = read_slice(scope, *key)
        except ScopeError:
            return None, 0
        size = len(json.dumps(piece, ensure_ascii=False).encode())
        return ((*key[:3], piece["end_line"]), size) if size <= room else (None, 0)

    grouped: dict[tuple, list[dict]] = {}
    for target in sorted(targets, key=lambda row: (window(row), row["local_id"])):
        grouped.setdefault(window(target), []).append(target)
    from collections import deque

    # Size source once per distinct range, including its line-number prefixes.
    sizes = {}

    def source_size(key):
        if key not in sizes:
            sizes[key] = len(json.dumps(read_slice(scope, *key), ensure_ascii=False).encode())
        return sizes[key]

    def include(preload, key):
        if key is None or any(p[:2] == key[:2] and p[2] <= key[2] and key[3] <= p[3] for p in preload):
            return list(preload)
        # A primary window can replace a smaller related range served earlier.
        return [p for p in preload if not (p[:2] == key[:2] and key[2] <= p[2] and p[3] <= key[3])] + [key]

    pending = deque(grouped.items())
    batches: list[tuple[list[dict], list[tuple]]] = []
    unserved = set()
    while pending:
        key, members = pending.popleft()
        if not batches:
            batches.append(([], []))
        part, preload = batches[-1]
        reserved = reserve_bytes if len(batches) == 1 else 0
        cap = max_windows - (reserve_windows if len(batches) == 1 else 0)
        primary, _ = serve(key)
        proposed = include(preload, primary)

        def fits(rows, windows, missing):
            return (
                len(rows) <= max_targets
                and len(windows) <= cap
                and len(missing) <= max_unserved
                and reserved
                + len(json.dumps(rows, ensure_ascii=False).encode())
                + 2
                + sum(source_size(p) + 2 for p in windows)
                <= room
            )

        missing = unserved | ({key} if primary is None else set())
        if not fits([*part, members[0]], proposed, missing):
            if part:
                batches.append(([], []))
                unserved = set()
                pending.appendleft((key, members))
                continue
            # A source window that cannot fit beside its own target metadata
            # stays available to bounded model reads, as an oversized slice does.
            proposed, missing = list(preload), unserved | {key}
            if not fits([members[0]], proposed, missing):
                if len(batches) == 1 and (reserve_bytes or reserve_windows):
                    # The first job reviews the reserved context; no target is lost.
                    batches.append(([], []))
                    unserved = set()
                    pending.appendleft((key, members))
                    continue
                raise ExchangeError("Investigation target metadata exceeds the source batch budget")

        count = 1
        while count < len(members) and fits([*part, *members[: count + 1]], proposed, missing):
            count += 1
        selected = members[:count]
        part.extend(selected)
        preload[:] = proposed
        unserved = missing
        # Related registrations/templates share their bytes and window slots
        # with later primary targets; never charge those sources a second time.
        for extra in dict.fromkeys(tuple(r) for member in selected for r in member.get("related", [])):
            served, _ = serve(extra)
            proposed = include(preload, served)
            if fits(part, proposed, unserved):
                preload[:] = proposed
        if count < len(members):
            pending.appendleft((key, members[count:]))

    return batches


def evidence_batches(findings, *, max_windows, max_findings, window_lines):
    """Split one component's findings so each review can read every anchor.

    A verified decision must cite its own anchor, and one exchange serves a
    bounded number of slices; a batch therefore holds at most ``max_windows``
    distinct anchor windows. Findings sharing a window stay together.
    """

    def window(finding):
        anchor = finding["evidence"]
        line = 0 if anchor.get("kind") == "absence" else (anchor.get("line") or 1) // window_lines
        return (anchor["repository_id"], anchor["file"], line)

    batches: list[list[dict]] = []
    windows: set = set()
    for finding in sorted(findings, key=lambda row: (window(row), row["local_id"])):
        key = window(finding)
        if not batches or len(batches[-1]) >= max_findings or (key not in windows and len(windows) >= max_windows):
            batches.append([])
            windows = set()
        batches[-1].append(finding)
        windows.add(key)
    return batches


def evidence_preload(
    scope, evidence, allowed_sources, *, room, max_windows, before=30, after=90, max_lines=400, ordered=False
):
    """Slices around the anchors a job is told to read, for its first packet.

    A boundary or control job otherwise spends a call only to request source
    the controller already cites. Ranges in one file merge when they overlap;
    an anchor outside ``allowed_sources``, a range the scope cannot serve, and
    whatever exceeds ``room`` bytes or ``max_windows`` slices is left to the
    model's own reads. Files come in path order, or with ``ordered`` in the
    order ``evidence`` first names them, so a caller can rank what the limits
    keep. Returns ``(repository_id, path, start, end)`` keys.
    """
    spans: dict[tuple, list[list[int]]] = {}
    for row in evidence:
        rid, path, line = row.get("repository_id"), row.get("file"), row.get("line")
        if (rid, path) not in allowed_sources or type(line) is not int or line < 1:
            continue
        spans.setdefault((rid, path), []).append([max(1, line - before), line + after])
    keys = []
    for (rid, path), ranges in spans.items() if ordered else sorted(spans.items()):
        ranges.sort()
        merged = [ranges[0]]
        for start, end in ranges[1:]:
            if start <= merged[-1][1] + 1:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        for start, end in merged:
            keys.extend((rid, path, s, min(end, s + max_lines - 1)) for s in range(start, end + 1, max_lines))
    preload, used = [], 0
    for key in keys:
        if len(preload) >= max_windows:
            break
        try:
            piece = read_slice(scope, *key)
        except ScopeError:
            continue
        size = len(json.dumps(piece, ensure_ascii=False).encode())
        if used + size > room:
            continue
        preload.append((*key[:3], piece["end_line"]))
        used += size
    return preload


def follow_up_scope(findings, component_sources) -> frozenset:
    """What the second review round may read beyond the first (REQ-056): analyzed files of the findings' repositories.

    A component's neighborhood follows data flows, so it misses code of the same application that decides a
    finding, such as the file that registers the route or the model a handler saves. Tests decide nothing.
    """
    repositories = {finding["evidence"]["repository_id"] for finding in findings}
    return frozenset(key for key in component_sources if key[0] in repositories and not _TEST_SOURCE_RE.search(key[1]))


def follow_up_listing(component: dict, others, size, budget: int) -> tuple[dict, list[dict]]:
    """The component and the other readable files of a second review round, folded together to fit `budget`."""
    grouped: dict[str, list[str]] = {}
    for rid, path in sorted(others):
        grouped.setdefault(rid, []).append(path)
    rows = [*model_components([component]), *({"repository_id": rid, "paths": paths} for rid, paths in grouped.items())]
    rows = _fold_paths(rows, lambda view: size(view[0], view[1:]), budget, frozenset(), rows=True)
    return rows[0], rows[1:]


MAX_QUESTION_BYTES = 24_576
MAX_QUESTION_WINDOWS = 24
_QUESTION_FILE_RE = re.compile(r"[\w@.-]+(?:/[\w@.-]+)*\.[A-Za-z]\w{0,5}\b")
_QUESTION_NAME_RE = re.compile(r"\b(?:[a-z]+[A-Z]\w*|[A-Za-z]+_\w+|\w+(?=\(\)))")
_IMPORT_LINE_RE = re.compile(r"^\s*(?:import|from|export\s.*\sfrom)\b|\brequire\s*\(")
_IMPORT_WORDS = frozenset("import from as type const let var require export default ts js".split())
_TEMPLATE_RE = re.compile(r"templateUrl\s*:\s*['\"]([^'\"]+)['\"]")


def question_preload(scope, findings, open_decisions, preload, allowed_sources, *, room, routes=None):
    """Add the source that the first round named as missing, or that decides such a question by its place in the code.

    Per finding, in this order: files and names the question mentions; for an injection, the source across the API
    request (`LinkedSource`), found with the inventory `routes` per repository; the template of the finding's
    component; and the places that use the routine around the anchor, such as its route registration or callers. The
    question is model text: it only selects a read among `allowed_sources` and proves nothing. Findings take turns,
    so one finding cannot use up the windows of the others.
    """
    import posixpath
    from itertools import zip_longest

    from analyzers import injection_flow as flow
    from analyzers.client_api_flows import LinkedSource
    from analyzers.handler_resolver import direct_imports
    from shared._injection import is_injection

    repos = {r.repository_id: r.files for r in scope.repositories}
    links: dict[str, LinkedSource] = {}

    def linked(rid, path, line):
        """The server code behind a page, or the page behind server code; only files this round may read."""
        if not (routes or {}).get(rid):
            return []
        if rid not in links:
            readable = {name: data for name, data in repos[rid].items() if (rid, name) in allowed_sources}
            links[rid] = LinkedSource(readable, routes[rid])
        return [(rid, *span) for span in links[rid].spans(path, line)]

    questions = {row["local_id"]: row["question"] for row in open_decisions}
    texts: dict[tuple, list[str]] = {}

    def lines(rid, path):
        if (rid, path) not in texts:
            texts[rid, path] = repos[rid].get(path, b"").decode("utf-8", "ignore").splitlines()
        return texts[rid, path]

    def uses(rid, path, names, most):
        """Windows around the lines of a file that use one of `names`, other than its imports."""
        if not names:
            return []
        pattern = re.compile(r"(?<![\w$])(?:" + "|".join(map(re.escape, sorted(names))) + r")(?![\w$])")
        found = []
        for number, text in enumerate(lines(rid, path), 1):
            if (not found or number > found[-1][3]) and pattern.search(text) and not _IMPORT_LINE_RE.search(text):
                found.append((rid, path, max(1, number - 6), number + 14))
                if len(found) == most:
                    break
        return found

    def leads(finding):
        anchor, question = finding["evidence"], questions.get(finding["local_id"], "")
        rid, path = anchor["repository_id"], anchor["file"]
        files = sorted(other for repo, other in allowed_sources if repo == rid and other in repos.get(rid, {}))
        own = lines(rid, path) if path in repos.get(rid, {}) else []
        line = min(anchor.get("line") or 1, len(own))
        suffix = PurePosixPath(path).suffix.lower()
        # The outermost routine around the anchor: other files call that one, not a helper nested in it.
        routine, inside = None, None
        for text in reversed(own[:line]):
            indent = len(text) - len(text.lstrip())
            if not text.strip() or (inside is not None and indent >= inside):
                continue
            inside = indent
            bound = re.match(r"\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=.*(?:=>|\bfunction\b)", text)
            routine = (bound[1] if bound else flow.routine(text, suffix)) or routine
            if indent == 0:
                break
        names = set(_QUESTION_NAME_RE.findall(question))
        result = []
        for token in dict.fromkeys(_QUESTION_FILE_RE.findall(question)):
            named = [other for other in files if other == token] or [o for o in files if o.endswith("/" + token)]
            near = [other for other in named if posixpath.dirname(other) == posixpath.dirname(path)]
            for other in (near or named)[:2]:
                if other == path:
                    continue
                whole = len(lines(rid, other)) <= 128
                wanted = names | ({routine} if routine else set())
                result.extend(
                    [(rid, other, 1, 128)] if whole else uses(rid, other, wanted, 2) or [(rid, other, 1, 120)]
                )
        for name in sorted(names - {routine}):
            declared = re.compile(
                rf"(?:\b(?:function|def|func|fun|class|const|let|var)\s+{re.escape(name)}\b|^\s*{re.escape(name)}\s*[:=(])"
            )
            spots = [
                (rid, other, max(1, number - 2), number + 24)
                for other in files
                if name.encode() in repos[rid][other]
                for number, text in enumerate(lines(rid, other), 1)
                if declared.search(text)
            ]
            result.extend(spots[:1])
        named, result = result, []
        across = linked(rid, path, line) if own and is_injection(finding) else []
        inserted = set(flow.references(own[line - 1])) if own else set()
        for template in _TEMPLATE_RE.findall("\n".join(own)):
            other = posixpath.normpath(posixpath.join(posixpath.dirname(path), template))
            if (rid, other) in allowed_sources:
                short = len(lines(rid, other)) <= 128
                result.extend(uses(rid, other, inserted, 2) or ([(rid, other, 1, 128)] if short else []))
        stem = PurePosixPath(path).name.split(".")[0]
        callers, importers = [], []
        for other in files:
            data = repos[rid][other]
            if other == path or stem.encode() not in data:
                continue
            if path not in direct_imports(other, data.decode("utf-8", "ignore"), repos[rid].__contains__):
                continue
            if called := uses(rid, other, {routine} if routine else set(), 1):
                callers.extend(called)
            else:
                bound = {
                    word
                    for text in lines(rid, other)
                    if _IMPORT_LINE_RE.search(text) and re.search(rf"[/'\"]{re.escape(stem)}\b", text)
                    for word in flow.references(re.split(r"\bfrom\b|\brequire\b", text)[0])
                }
                importers.extend(uses(rid, other, bound - _IMPORT_WORDS, 1))
        # Without a caller of the routine itself, a use of the file is the best lead to its registration.
        result.extend(callers or importers)
        if across:
            # The question's own leads and those across the request take turns, so neither displaces the other.
            named = [span for turn in zip_longest(named, across) for span in turn if span is not None]
        return list(dict.fromkeys([*named, *result]))[: 8 if across else 5]

    result = list(preload)
    room = min(MAX_QUESTION_BYTES, max(0, room - served_bytes(scope, result)))
    from runtime.assessment_host import MAX_PRELOAD_WINDOWS

    slots = min(MAX_QUESTION_WINDOWS, MAX_PRELOAD_WINDOWS - len(result))
    for span in dict.fromkeys(s for turn in zip_longest(*map(leads, findings)) for s in turn if s is not None):
        if slots <= 0:
            break
        rid, path, start, end = span
        # Windows on neighboring names overlap; only the lines not served yet take room.
        for prior in result:
            if prior[:2] == (rid, path) and prior[2] <= start <= prior[3]:
                start = prior[3] + 1
            elif prior[:2] == (rid, path) and prior[2] <= end <= prior[3]:
                end = prior[2] - 1
        if start > end:
            continue
        try:
            piece = read_slice(scope, rid, path, start, end)
        except ScopeError:
            continue
        size = len(json.dumps(piece, ensure_ascii=False).encode())
        if size <= room:
            result.append((rid, path, start, piece["end_line"]))
            room -= size
            slots -= 1
    return result


def served_bytes(scope, keys) -> int:
    """Packet bytes the slices of `keys` occupy, measured as `evidence_preload` measures them."""
    return sum(len(json.dumps(read_slice(scope, *key), ensure_ascii=False).encode()) for key in keys)


def validate_evidence_review(
    scope, findings, component_fingerprint, artifact, ranges, allowed_sources, *, depth="standard"
):
    if not Draft202012Validator(evidence_review_contract(depth)).is_valid(artifact):
        raise ExchangeError("Evidence review violates its versioned contract")
    validate_identity(scope, artifact, component_fingerprint)
    expected = {finding["local_id"] for finding in findings}
    supplied = [row["local_id"] for row in artifact["decisions"]]
    if len(supplied) != len(set(supplied)) or set(supplied) != expected:
        # Name the IDs: a bare count gives the correction turn nothing to fix.
        gaps = {
            "missing": sorted(expected - set(supplied)),
            "not supplied": sorted(set(supplied) - expected),
            "repeated": sorted({i for i in supplied if supplied.count(i) > 1}),
        }
        exc = ExchangeError(
            "Evidence review must decide each finding exactly once; "
            + "; ".join(f"{label}: {', '.join(ids[:20])}" for label, ids in gaps.items() if ids)
        )
        # Which of two decisions on one finding counts is open, so `follow_up_salvage` drops both.
        surplus = {*gaps["not supplied"], *gaps["repeated"]}
        exc.findings = tuple(i for i, local_id in enumerate(supplied) if local_id in surplus)
        raise exc

    def cites_unretrieved(decision):
        try:
            validate_retrieved_sources(scope, decision, ranges, allowed_sources)
        except Rejection:
            return True
        return False

    try:
        validate_retrieved_sources(scope, artifact, ranges, allowed_sources)
    except Rejection as exc:
        # The message names the citation, not the decision, so `follow_up_salvage` needs the positions.
        exc.findings = tuple(i for i, row in enumerate(artifact["decisions"]) if cites_unretrieved(row))
        raise
    unread, anchors = [], []
    for decision in artifact["decisions"]:
        original = next(finding for finding in findings if finding["local_id"] == decision["local_id"])
        anchor = original["evidence"]
        # An absence has no line of its own: reading any retrieved range of
        # its anchor file is the independent reading.
        absence = anchor.get("kind") == "absence"
        fields = ("repository_id", "file") if absence else ("repository_id", "file", "line")
        if decision["verdict"] == "verified" and not any(
            tuple(row[key] for key in fields) == tuple(anchor[key] for key in fields) for row in decision["evidence"]
        ):
            where = anchor["file"] if absence else f"{anchor['file']}:{anchor['line']}"
            unread.append(
                f"{decision['local_id']}: cite the anchor {where} in this decision's evidence after reading it, "
                "or change the verdict"
            )
            if not absence:
                anchors.append((anchor["repository_id"], anchor["file"], anchor["line"]))
    if unread:
        # The host serves each anchor's window with the correction, so the
        # reading the verdict needs is in front of the model.
        raise Rejection("Verified finding lacks an independent reading of its anchor", unread, reads=anchors)
    mechanism_errors = []
    for decision in artifact["decisions"]:
        original = next(finding for finding in findings if finding["local_id"] == decision["local_id"])
        # Below thorough the path is optional and never rejects a review: the merge keeps only its
        # supported parts, so a malformed path cannot cost a correction turn or change a verdict.
        if depth != "thorough":
            continue
        trace = original.get("mechanism_trace")
        conditions = decision.get("exploit_conditions")
        if conditions:
            for role, condition in conditions.items():
                if any(index >= len(decision["evidence"]) for index in condition["evidence_indices"]):
                    mechanism_errors.append(
                        f"{decision['local_id']}: {role} references evidence absent from this decision"
                    )
                if condition.get("shown", True) and not condition["evidence_indices"]:
                    mechanism_errors.append(
                        f"{decision['local_id']}: {role} is shown but cites no evidence; cite it or set shown false"
                    )
        if (
            conditions
            and not trace
            and decision["verdict"] == "verified"
            and original.get("evidence_tier") == "confirmed-exploitable"
            and not all(condition.get("shown", True) for condition in conditions.values())
        ):
            mechanism_errors.append(
                f"{decision['local_id']}: a confirmed exploit needs every exploit condition shown; "
                "use ambiguous when one is not"
            )
        if (
            decision["verdict"] == "verified"
            and original.get("evidence_tier") == "confirmed-exploitable"
            and not trace
            and not conditions
        ):
            mechanism_errors.append(
                f"{decision['local_id']}: provide exploit_conditions for access, effect and controls, "
                "each with a reason and evidence_indices into this decision's served evidence"
            )
        if decision["verdict"] == "verified" and original.get("evidence_tier") == "confirmed-exploitable" and trace:
            # The producer's reading is not the independent review's reading.
            # Requiring citations also subjects every endpoint to the source
            # authority, hash and served-range checks above. A shared location
            # may support several roles; it need not be cited more than once.
            locations = {
                "input": trace.get("input"),
                "sink": trace.get("sink"),
                "control": (trace.get("control") or {}).get("location"),
            }
            fields = ("repository_id", "file", "line", "sha256")
            cited = {tuple(row.get(key) for key in fields) for row in decision["evidence"]}
            missing = [
                role
                for role, location in locations.items()
                if not location or tuple(location.get(key) for key in fields) not in cited
            ]
            if missing:
                mechanism_errors.append(f"{decision['local_id']}: missing mechanism citations for {', '.join(missing)}")
    if mechanism_errors:
        raise Rejection(
            "Verified exploitation lacks independent mechanism evidence",
            [
                *mechanism_errors,
                "Cite the supplied locations from authorized source slices and verify the connection and control "
                "outcome; use ambiguous if they cannot be established, or refuted if source contradicts the claim.",
            ],
        )
    source_errors = input_source_errors(findings, artifact, scope=scope, ranges=ranges)
    if source_errors:
        raise Rejection(
            "Injection finding lacks the source of its inserted values",
            [
                *source_errors,
                "For every injection finding that is not refuted, return input_source: outside, unknown, constant "
                "or configuration with a reason and values for each path. Cite each established step "
                "in the decision's evidence and explain any unknown source or safeguard.",
            ],
        )
    try:
        validate_executable_evidence(
            scope,
            artifact,
            "Review evidence does not cite an executable implementation",
            absence_findings={f["local_id"] for f in findings if set(_cwes(f.get("cwe"))) & _MISSING_CONTROL_CWES},
        )
    except Rejection as exc:
        # As above, the message names the citation. Without anchors not every rejected row is known.
        rejected = {id(row) for row, _problem in exc.anchors}
        exc.findings = tuple(
            i for i, decision in enumerate(artifact["decisions"]) if rejected & {id(r) for r in source_rows(decision)}
        )
        raise


def validate_evidence_follow_up(
    scope, findings, open_decisions, component_fingerprint, artifact, ranges, allowed_sources, *, depth="standard"
):
    """REQ-056: the checks of the evidence review, and new verdicts cite source that answers the open question.

    A decision may be missing: its finding then stays as the first round left it. A verified weakness may stay
    verified without new source if the answer does not claim to close a gap the first round named. Whether a line
    answers the question is the model's judgment; the code only rejects a new verdict that cites
    nothing beyond the anchor and the lines the first round cited, since those left it open.
    """
    from shared._injection import FIXED_KINDS

    supplied = {row["local_id"] for row in artifact["decisions"]}
    validate_evidence_review(
        scope,
        [finding for finding in findings if finding["local_id"] in supplied],
        component_fingerprint,
        artifact,
        ranges,
        allowed_sources,
        depth=depth,
    )

    def location(row):
        return row["repository_id"], row["file"], row.get("line")

    known = {row["local_id"]: {location(cited) for cited in row["evidence"]} for row in open_decisions}
    for finding in findings:
        known[finding["local_id"]].add(location(finding["evidence"]))
    first = {row["local_id"]: row for row in open_decisions}

    def needs_first(row):
        return any(condition["kind"] == "other-weakness" for condition in row.get("open_conditions") or [])

    def claims_answer(row):
        if row["verdict"] == "refuted" or (row.get("input_source") or {}).get("kind") in FIXED_KINDS:
            return True
        if row["verdict"] != "verified" or first[row["local_id"]]["verdict"] != "verified":
            return row["verdict"] == "verified"
        # The weakness stands. Only a gap the first round named needs source beyond what that round cited.
        parts = (row.get("exploit_conditions") or {}).values()
        named = first[row["local_id"]].get("exploit_conditions")
        if needs_first(first[row["local_id"]]):
            if parts and not needs_first(row):
                return True
            if all(part.get("shown", True) for part in (named or {}).values()):
                return False
        return bool(named and parts) and all(part.get("shown", True) for part in parts)

    unanswered = [
        f"{row['local_id']}: cite the source that answers the open question, beyond the anchor and the lines "
        "already cited for it, or leave it open and name what is missing"
        for row in artifact["decisions"]
        if claims_answer(row) and {location(cited) for cited in row["evidence"]} <= known[row["local_id"]]
    ]
    if unanswered:
        raise Rejection("New verdict cites no source that answers the open question", unanswered)


def follow_up_salvage(artifact, exc):
    """A follow-up still rejected after the last correction, without the decisions the rejection names, or None.

    A rejection names a decision by its ID or, for a citation or a finding the job did not ask about or got
    decided twice, by its position. A job whose every decision is rejected by position has answered nothing,
    so it stays failed and is reported as a gap.
    """
    decisions = artifact.get("decisions") or []
    named = {error.split(":", 1)[0] for error in getattr(exc, "errors", ())}
    cited = set(getattr(exc, "findings", ()))
    kept = [row for i, row in enumerate(decisions) if i not in cited and row.get("local_id") not in named]
    if len(kept) == len(decisions) or (cited and not kept):
        return None
    return {**artifact, "decisions": kept}


follow_up_salvage.version = "follow-up-salvage-3"


def _value_path_error(source, decision, exploit):
    """The aggregate must cover every path, including unresolved callers."""
    from shared._injection import supports_exploitation

    values = source.get("values")
    if not values:
        return "supply input_source.values for every value and caller path"
    kinds = {row["kind"] for row in values}
    aggregate = next(k for k in ("unknown", "outside", "configuration", "constant") if k in kinds)
    if source["kind"] != aggregate:
        return f"input_source.kind must be {aggregate} across the supplied paths"
    for row in values:
        indices = row["evidence_indices"]
        if any(type(i) is not int or not 0 <= i < len(decision["evidence"]) for i in indices):
            return "a value path cites evidence absent from this decision"
        if not indices and (row["kind"] != "unknown" or row["safeguard"] != "unknown"):
            return "cite the evidence for each established value source and safeguard"
        if row["kind"] != "unknown" and indices[0] not in source["evidence_indices"]:
            return "cite the source of each value in the aggregate evidence"
    if exploit and not supports_exploitation(source):
        return "verified exploitation needs an outside path with absent or ineffective protection"
    return None


def _fixed_input_error(scope, ranges, anchor, source, decision):
    """Only use admitted, served lines to check for omitted inputs. Never echo source into feedback."""
    from analyzers.injection_flow import assignment, inserted_names, references, source_lines

    rid, path, line = anchor["repository_id"], anchor["file"], anchor["line"]
    at_use = {
        i
        for i, row in enumerate(decision["evidence"])
        if (row["repository_id"], row["file"], row["line"]) == (rid, path, line)
    }
    if any(not at_use.intersection(row["evidence_indices"]) for row in source["values"]):
        return "cite the affected operation in every fixed input path, or use unknown"
    windows = [
        r for r in ranges if (r["repository_id"], r["path"]) == (rid, path) and r["start_line"] <= line <= r["end_line"]
    ]
    if not windows:
        return "cite the affected operation in served source, or use unknown"
    start = max(line - 16, min(r["start_line"] for r in windows))
    end = min(line + 8, max(r["end_line"] for r in windows))
    try:
        lines = scope.read(rid, path, start, end)["lines"]
    except ScopeError:
        return "the affected operation exceeds the available source window, use unknown"
    suffix = PurePosixPath(path).suffix.lower()
    names = inserted_names(lines, suffix, line - start)
    if names is None:
        return "the affected operation could not be read completely, use unknown"
    reviewed = set()
    # A citation of the use alone cannot account for a separate, visible assignment.
    preceding = "\n".join(lines[: line - start])
    assigned = {assignment(code) for _, code in source_lines(preceding, suffix, 16)}
    for row in source["values"]:
        identifiers = references(row["name"]) & names
        if len(identifiers) == 1:
            reviewed.update(identifiers)
            if identifiers & assigned and at_use.issuperset(row["evidence_indices"]):
                return "cite the separate source of the inserted value as well as the operation, or use unknown"
    if names - reviewed:
        return "name each inserted identifier in a separate path at the affected operation, or use unknown"
    return None


def input_source_errors(findings, artifact, *, scope=None, ranges=()) -> list[str]:
    """REQ-009: every injection finding the review does not refute names the source of its inserted values."""
    from shared._injection import FIXED_KINDS, is_injection

    errors = []
    originals = {finding["local_id"]: finding for finding in findings}
    for decision in artifact["decisions"]:
        original = originals.get(decision["local_id"])
        if original is None or not is_injection(original) or decision["verdict"] == "refuted":
            continue
        source = decision.get("input_source")
        if not source:
            errors.append(f"{decision['local_id']}: name the source of the inserted values in input_source")
            continue
        if (
            decision["verdict"] == "verified"
            and original.get("evidence_tier") == "confirmed-exploitable"
            and source["kind"] != "outside"
        ):
            errors.append(
                f"{decision['local_id']}: only outside input supports verified exploitation; "
                "use ambiguous for an unknown source"
            )
        indices = source["evidence_indices"]
        if any(type(index) is not int or not 0 <= index < len(decision["evidence"]) for index in indices):
            errors.append(f"{decision['local_id']}: input_source references evidence absent from this decision")
            continue
        if source["kind"] in FIXED_KINDS and not indices:
            errors.append(
                f"{decision['local_id']}: input_source {source['kind']} must cite each declaration or read; "
                "use unknown when the source cannot be shown"
            )
            continue
        exploit = decision["verdict"] == "verified" and original.get("evidence_tier") == "confirmed-exploitable"
        error = _value_path_error(source, decision, exploit)
        if not error and scope is not None and source["kind"] in FIXED_KINDS:
            error = _fixed_input_error(scope, ranges, original["evidence"], source, decision)
        if error:
            errors.append(f"{decision['local_id']}: {error}")
    return errors


def validate_boundary_candidates(scope, assessment, artifact, ranges, allowed_sources):
    from validators.validate_fragment import fragment_invariant_errors

    if not Draft202012Validator(contract("trust-boundary-assessment-input-v2.schema.json")).is_valid(assessment):
        raise ExchangeError("Crossing input violates its versioned contract")
    fingerprint_body = {k: v for k, v in assessment.items() if k != "assessment_input_fingerprint"}
    expected_input = (
        "sha256:"
        + hashlib.sha256(
            json.dumps(fingerprint_body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        ).hexdigest()
    )
    if assessment["assessment_input_fingerprint"] != expected_input:
        raise ExchangeError("Crossing input fingerprint does not match its immutable contents")
    if not Draft202012Validator(contract("fragments/trust-boundary-candidates-v2.schema.json")).is_valid(artifact):
        raise ExchangeError("Boundary candidates violate their versioned contract")
    validate_identity(scope, artifact, assessment["component_inventory_fingerprint"])
    if artifact["assessment_input_fingerprint"] != assessment["assessment_input_fingerprint"]:
        raise ExchangeError("Boundary candidates belong to another immutable crossing input")
    validate_retrieved_sources(scope, artifact, ranges, allowed_sources)
    errors = fragment_invariant_errors(
        "trust-boundary-candidates", _comparison(artifact), context=_comparison(assessment)
    )
    if errors:
        raise Rejection("Boundary candidates violate existing coverage and crossing invariants", errors)
    validate_executable_evidence(scope, artifact, "Boundary evidence does not cite an executable implementation")
