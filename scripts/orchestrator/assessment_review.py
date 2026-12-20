"""Abuse-case verification and architect review of a combined assessment.

Both stages run in the private legacy-shaped workspace of a qualified
multi-repository assessment, with the same deterministic scripts, order and
gates as the single-repository pipeline. Only the semantic dispatches differ:
each one is a tool-less job whose source reads the controller authorizes and
whose artifact is validated against a strict contract before it is written
into the workspace. Every workspace location is ``<label>/<relative path>``;
a model sees and cites qualified ``(repository_id, path)`` pairs instead.

This module sequences no other stage and publishes nothing. The controller
supplies the job runner, role instructions, script runner and model rebuild.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml
from runtime.assessment_host import ExchangeError

from appsec_analyzer.assessment.console import CASE_GROUPS
from appsec_analyzer.assessment.events import AbuseCoverage, ArchitectCoverage, send_event
from orchestrator.assessment_workspace import WorkspaceError, read_json, write_json

PLUGIN_ROOT = Path(__file__).resolve().parents[2]
# Same bound and identifier rule as the single-repository verifier fan-out.
MAX_CANDIDATES = 64
_ABUSE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_ABUSE_GATE_EXIT = 2
# Repository-local case locations the resolver loads relative to its root.
_CASE_DIRECTORIES = ("docs/security/abuse-cases", ".appsec/abuse-cases")
_CASE_SUFFIXES = (".yaml", ".yml")
# What a case's console line adds about its origin; the other origins go without saying in their group.
_CASE_NOTES = {"derived": "(model-derived)", "org": "(organization)"}
# One architect job holds up to 24 packets of 16 KiB; an exchange context is
# bounded at 256 KiB, so a large job is reviewed in several exchanges.
_ARCHITECT_EXCHANGE_BYTES = 196_608
# advance_review plans at most one job per packet (128 packets).
_MAX_ARCHITECT_WAVES = 130

_EVIDENCE = {
    "type": "object",
    "additionalProperties": False,
    "required": ["repository_id", "file", "line", "excerpt"],
    "properties": {
        "repository_id": {"type": "string", "pattern": "^repo-[a-f0-9]{16}$"},
        "file": {"type": "string", "minLength": 1, "maxLength": 512},
        "line": {"type": "integer", "minimum": 1},
        "excerpt": {"type": "string", "maxLength": 1000},
    },
}

_FINDING_REVIEW = {
    "type": "object",
    "additionalProperties": False,
    "required": ["finding_id", "verdict", "reason", "condition_resolution", "evidence"],
    "properties": {
        "finding_id": {"type": "string", "pattern": "^T-[0-9]{3,}$"},
        "verdict": {"enum": ["verified", "refuted", "ambiguous"]},
        "reason": {"type": "string", "minLength": 1, "maxLength": 300},
        "condition_resolution": {"type": ["string", "null"], "minLength": 1, "maxLength": 1000},
        "evidence": {"type": "array", "minItems": 1, "maxItems": 8, "items": _EVIDENCE},
    },
}


def _LABEL(limit: int) -> dict:  # noqa: N802 - a schema fragment like the constants above
    """A short label of model text; the canonical analysis keeps it as one line of plain text."""
    return {"type": "string", "minLength": 1, "maxLength": limit}


class AssessmentReviewError(ValueError):
    """A combined review stage cannot run faithfully or its gate failed."""


def _verdict_schema(candidate: str, steps: list[int]) -> dict:
    """Strict step-verdict contract of one candidate (agents/appsec-abuse-case-verifier.md)."""
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["abuse_case_id", "step_verdicts"],
        "properties": {
            "abuse_case_id": {"const": candidate},
            "step_verdicts": {
                "type": "array",
                "minItems": len(steps),
                "maxItems": len(steps),
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": [
                        "step",
                        "verdict",
                        "state",
                        "matched_finding_id",
                        "reason",
                        "evidence",
                        "controls_found",
                        "action",
                        "from",
                        "to",
                    ],
                    "properties": {
                        "step": {"enum": steps},
                        # REQ-014: the step as one arrow between two parts of the system in the exported diagram.
                        "action": _LABEL(80),
                        "from": _LABEL(60),
                        "to": _LABEL(60),
                        "verdict": {"enum": ["confirmed", "blocked", "refuted", "inconclusive"]},
                        # A completed exchange has no interrupted step.
                        "state": {"const": "decided"},
                        "matched_finding_id": {"type": ["string", "null"], "maxLength": 100},
                        "reason": {"type": "string", "minLength": 1, "maxLength": 600},
                        "evidence": {"anyOf": [_EVIDENCE, {"type": "null"}]},
                        "controls_found": {
                            "type": "array",
                            "maxItems": 16,
                            "items": {"type": "string", "minLength": 1, "maxLength": 300},
                        },
                        "finding_review": {"anyOf": [_FINDING_REVIEW, {"type": "null"}]},
                    },
                    "allOf": [
                        {
                            "if": {"properties": {"verdict": {"enum": ["confirmed", "blocked"]}}},
                            "then": {"properties": {"evidence": _EVIDENCE}},
                        }
                    ],
                },
            },
        },
    }


def scan_case_files(scope, names, files) -> list[str]:
    """Per-scan case files as paths below the assessment root, or a refusal.

    The matcher reads these files below the root it is given, which is the
    controller's copy of the admitted files, never the checkout. A sole
    repository's files sit at that root itself, so a file of that repository
    keeps its repository-relative path. Several repositories share one root
    without origin attribution, so the files are refused there.
    """
    if not files:
        return []
    if not names.single:
        raise AssessmentReviewError("per-scan abuse-case files are not supported for a multi-repository assessment yet")
    repo = scope.repositories[0]
    relative = []
    for raw in files:
        path = Path(raw)
        try:
            rel = path.resolve().relative_to(repo.root.resolve()) if path.is_absolute() else Path(raw)
        except ValueError:
            raise AssessmentReviewError(f"abuse-case file {raw} is outside the selected repository") from None
        if rel.as_posix() not in repo.files:
            raise AssessmentReviewError(f"abuse-case file {raw} is not an admitted file of the selected repository")
        relative.append(rel.as_posix())
    return relative


def reject_repository_case_files(scope, names, cfg: dict) -> None:
    """Refuse per-repository and per-scan case files the combined root cannot attribute.

    The resolver loads repository-local cases relative to one root and records
    no origin repository, so in the combined root they would be dropped or
    attributed to the wrong checkout. A sole repository's files sit at the
    combined root itself, so the resolver attributes them as a single scan does.
    """
    scan_case_files(scope, names, cfg.get("abuse_case_files"))
    if names.single:
        return
    found = []
    for repo in scope.repositories:
        label = names.prefix[repo.repository_id]
        for path in sorted(repo.files):
            for location in (path, f"{label}/{path}"):
                directory, _, name = location.rpartition("/")
                if directory in _CASE_DIRECTORIES and name.endswith(_CASE_SUFFIXES):
                    found.append(f"{label}:{path}")
                    break
    if found:
        raise AssessmentReviewError(
            "repository abuse-case files are not supported for a multi-repository assessment yet ("
            + ", ".join(found[:10])
            + "); pass --no-abuse-cases or assess that repository on its own"
        )


def _qualified_sources(names, values) -> frozenset:
    """Admitted ``(repository_id, path)`` pairs of namespaced workspace paths."""
    allowed = set()
    for value in values:
        try:
            rid, path = names.split(value)
        except WorkspaceError:
            continue
        if path in names.files.get(rid, {}):
            allowed.add((rid, path))
    return frozenset(allowed)


def _cited_paths(candidate: dict) -> list[str]:
    paths = list(candidate.get("preselected_sources") or [])
    for row in candidate.get("step_matches") or []:
        paths += [(row.get("evidence") or {}).get("file"), (row.get("source_window") or {}).get("file")]
    for step in candidate.get("chain") or []:
        paths += [anchor.get("file") for anchor in (step.get("probe") or {}).get("anchors") or []]
    for row in candidate.get("related_findings") or []:
        paths += [row.get("file"), (row.get("source_window") or {}).get("file")]
    return [path for path in paths if isinstance(path, str)]


def _validate_retrieved(artifact: dict, ranges: list[dict], allowed: frozenset) -> None:
    """Every read is authorized and every cited line was actually served."""
    for row in ranges:
        if (row["repository_id"], row["path"]) not in allowed:
            raise ExchangeError("Review job read a source outside its authorization")
    for step in artifact.get("step_verdicts") or []:
        evidence_rows = [step.get("evidence"), *((step.get("finding_review") or {}).get("evidence") or [])]
        for evidence in evidence_rows:
            if evidence is None:
                continue
            key = (evidence["repository_id"], evidence["file"])
            if key not in allowed or not any(
                (row["repository_id"], row["path"]) == key and row["start_line"] <= evidence["line"] <= row["end_line"]
                for row in ranges
            ):
                raise ExchangeError("Abuse-case evidence was not retrieved by its authorized job")


def _case_matches(workspace: Path) -> dict[str, dict]:
    """``{AC-ID: match}`` from the matcher sidecar, for the console's progress lines.

    Best-effort: without a readable sidecar a case is shown by its ID alone.
    """
    try:
        matches = json.loads((workspace / ".abuse-case-matches.json").read_text(encoding="utf-8")).get("matches")
    except (OSError, ValueError, AttributeError):
        return {}
    return {
        str(match["abuse_case_id"]): match
        for match in matches or []
        if isinstance(match, dict) and match.get("abuse_case_id")
    }


def _candidate_titles(workspace: Path) -> dict[str, str]:
    """``{AC-ID: title}`` of the cases the matcher names."""
    return {case: str(match.get("title") or "").strip() for case, match in _case_matches(workspace).items()}


def _case_group(match: dict) -> str:
    """The console group of a case; who supplied it decides before what it checks."""
    if match.get("origin") in ("org", "repo", "explicit"):
        return "Custom"
    return "Business" if match.get("source") == "descriptive" else "Technical"


def _listed_cases(workspace: Path, candidates: list[str]) -> list[str]:
    """One console step per group with cases, listing one aligned ``ID  title`` per line."""
    matches = _case_matches(workspace)
    width = max(map(len, candidates))
    steps = []
    for group in CASE_GROUPS:
        lines = [f"Abuse cases to verify · {group}"]
        for case in sorted(candidates):
            match = matches.get(case, {})
            if _case_group(match) == group:
                note = _CASE_NOTES.get(match.get("origin"), "")
                text = " ".join(part for part in (" ".join(str(match.get("title") or "").split()), note) if part)
                lines.append(f"{case:<{width}}  {text}" if text else case)
        if len(lines) > 1:
            steps.append("\n".join(lines))
    return steps


def _case_source_support(scope, anchors):
    """Resolve bounded direct helpers and route guards inside captured sources only."""
    from analyzers.handler_resolver import HandlerResolver, direct_imports
    from analyzers.route_inventory import build_inventory

    support = {}
    for repo in scope.repositories:
        selected = [row for row in anchors if row["repository_id"] == repo.repository_id and row["file"] in repo.files]
        if not selected:
            continue
        with scope.scanner_snapshot(repo.repository_id) as root:
            resolver = HandlerResolver(root)
            routes = build_inventory(root)["routes"]
            for anchor in selected:
                rid, path = repo.repository_id, anchor["file"]
                target = {"evidence": anchor, "related": [], "middleware": [], "guard_lines": [], "routes": []}
                helpers = direct_imports(path, repo.files[path].decode("utf-8", "ignore"), repo.files.__contains__)[:8]
                target["imports"] = [[rid, other] for other in helpers]
                for route in routes:
                    registration = route.get("handler_file")
                    line = route.get("handler_line")
                    if resolver.handler_module(route) != path and not (registration == path and line == anchor["line"]):
                        continue
                    if registration in repo.files and type(line) is int:
                        target["related"].append([rid, registration, max(1, line - 4), line + 12])
                        target["routes"].append({"line": line})
                        target["guard_lines"] += [[rid, registration, n] for n in route.get("guard_lines") or []]
                    target["middleware"] += [
                        [rid, other, start, min(end, start + 31)]
                        for other, start, end in resolver.middleware_definitions(route)
                        if other in repo.files
                    ]
                for key in ("related", "middleware", "guard_lines", "routes"):
                    target[key] = target[key][:8]
                support[(rid, path, anchor["line"])] = target
    return support


def _verify_candidate(scope, jobs, names, workspace: Path, candidate: str, *, instructions, support=None) -> None:
    from contexts import multi_repo_analysis as analysis
    from model.promote_verified_abuse_cases import claim_for_review

    context = read_json(workspace / ".dispatch-context/abuse-cases" / f"{candidate}.json")
    body = context["candidate"]
    steps = [row["step"] for row in body.get("chain") or body.get("steps") or []]
    if not steps:
        raise AssessmentReviewError(f"abuse-case candidate {candidate} has no steps")
    finding_ids = {row.get("matched_finding_id") for row in body.get("step_matches") or []}
    finding_ids |= {row.get("id") for row in body.get("related_findings") or []}
    finding_ids.discard(None)
    allowed = _qualified_sources(names, _cited_paths(body))
    merged_path = workspace / ".threats-merged.json"
    previous = read_json(merged_path).get("threats", []) if merged_path.exists() else []
    claims, claim_bytes = {}, 0
    for row in previous:
        if row.get("t_id") not in finding_ids:
            continue
        claim = claim_for_review(row)
        size = len(json.dumps(claim).encode())
        if claim_bytes + size <= 16_384:
            claims[row["t_id"]] = claim
            claim_bytes += size
    anchors = []
    for row in body.get("step_matches") or []:
        evidence = row.get("evidence") or {}
        if evidence.get("file") and type(evidence.get("line")) is int:
            try:
                rid, path = names.split(evidence["file"])
            except WorkspaceError:
                continue
            if (rid, path) in allowed:
                anchors.append({"repository_id": rid, "file": path, "line": evidence["line"]})
    targets = [
        (support or {}).get((row["repository_id"], row["file"], row["line"]), {"evidence": row}) for row in anchors
    ]
    allowed |= analysis.related_sources(targets)
    allowed = frozenset((rid, path) for rid, path in allowed if path in names.files.get(rid, {}))
    exchange_context = {
        "candidate_context": context,
        "prior_findings": claims,
        "sources": [
            {"repository_id": rid, "path": path, "workspace_path": names.qualify(rid, path)}
            for rid, path in sorted(allowed)
        ],
    }
    # These are current, authorized slices from the captured source, not a
    # previous model's claim that a line exists. The host revalidates hashes.
    preload = analysis.evidence_preload(scope, anchors, allowed, room=16_384, max_windows=8)
    preload = analysis.supporting_preload(scope, targets, preload, allowed, context=exchange_context)

    def validate(artifact, ranges):
        _validate_retrieved(artifact, ranges, allowed)
        if sorted(row["step"] for row in artifact["step_verdicts"]) != sorted(steps):
            raise ExchangeError("Abuse-case verdict does not answer every step exactly once")
        if any(row["matched_finding_id"] not in finding_ids | {None} for row in artifact["step_verdicts"]):
            raise ExchangeError("Abuse-case verdict binds a finding outside its candidate")
        for step in artifact["step_verdicts"]:
            decision = step.get("finding_review")
            if decision:
                fid = decision["finding_id"]
                if fid not in claims or fid != step["matched_finding_id"]:
                    raise ExchangeError("Abuse-case finding review is outside its bound claim")
                if (
                    decision["verdict"] == "verified"
                    and claims[fid].get("evidence_review_unproven")
                    and not decision["condition_resolution"]
                ):
                    raise ExchangeError("A finding review must resolve its recorded open condition")
                if decision["verdict"] == "verified" and claims[fid].get("evidence_review_unproven"):
                    evidence = claims[fid].get("evidence") or {}
                    anchor = (evidence.get("file"), evidence.get("line"))
                    cited = {
                        (names.qualify(row["repository_id"], row["file"]), row["line"]) for row in decision["evidence"]
                    }
                    if not cited - {anchor}:
                        raise ExchangeError(
                            "Resolving an open condition requires its supporting source, beyond the original anchor"
                        )
        from contexts.multi_repo_analysis import validate_executable_evidence

        validate_executable_evidence(scope, artifact, "Abuse-case evidence does not cite an executable implementation")

    artifact = jobs.execute(
        role="abuse_case_verifier",
        selector="abuse:" + candidate,
        instructions=instructions(
            "abuse_case_verifier",
            "Return the step verdicts for the supplied candidate, one per step, each with state decided. "
            "File locations in the candidate are workspace paths; `sources` maps each one to the repository_id "
            "and path you may read. Only those sources are readable. Cite evidence as repository_id, file "
            "(repository-relative path), line and the verbatim excerpt of that line, and cite only lines you "
            "read in this job; a source window in the candidate is not a read. A confirmed or blocked step "
            "requires evidence. source_slices are current controller-served evidence and need no repeated read. "
            "Reuse prior_findings only for the same operation and claim; they do not prove the entire case. "
            "Investigate the remaining prerequisites and request missing permitted source before leaving them open. "
            "matched_finding_id is null or an id the candidate supplies. For each step also give action, a short "
            "imperative phrase of what the attacker does in this step (such as 'Steal the session token'), and "
            "from and to, the two parties the step passes between, named consistently across the steps: "
            "'Attacker' for the attacker, otherwise a short name of the part of the system or person involved "
            "(such as 'Victim browser' or 'API server'). "
            "If this check settles or contradicts "
            "the full bound finding, return finding_review with its exact finding_id, independent evidence, "
            "verdict and reason. For a previously open finding, condition_resolution must explain how the new "
            "evidence resolves the recorded uncertainty and cite the supporting source beyond its original anchor. "
            "A step verdict alone changes no such uncertainty; "
            "a different operation or an unknown runtime setting leaves the finding review ambiguous.",
        ),
        context=exchange_context,
        schema=_verdict_schema(candidate, steps),
        allowed_sources=allowed,
        preload=preload,
        validate=validate,
        # Without a verdict file the merge records the case as not checked (OR-39).
        on_failure=lambda reason: None,
    )
    if artifact is None:
        return
    verdict = {"abuse_case_id": candidate, "step_verdicts": []}

    def qualify(evidence):
        return {
            "file": names.qualify(evidence["repository_id"], evidence["file"]),
            "line": evidence["line"],
            "excerpt": evidence["excerpt"],
        }

    for row in artifact["step_verdicts"]:
        evidence = row["evidence"]
        if evidence is not None:
            evidence = qualify(evidence)
        if decision := row.get("finding_review"):
            row = {
                **row,
                "finding_review": {
                    **decision,
                    "evidence": [qualify(e) for e in decision["evidence"]],
                    "reviewed_claim": claims[decision["finding_id"]],
                },
            }
        verdict["step_verdicts"].append({**row, "evidence": evidence})
    write_json(workspace / f".abuse-case-verdict-{candidate}.json", verdict)


def _derive(jobs, workspace: Path, *, instructions) -> list[str]:
    """Thorough depth: admit model-derived business cases once, before matching (AC-12)."""
    import model.derive_abuse_cases as derive_abuse_cases

    context = read_json(derive_abuse_cases.write_context(workspace))
    schema = json.loads((PLUGIN_ROOT / "schemas/abuse-case-deriver-output.schema.json").read_text(encoding="utf-8"))

    def validate(artifact, ranges):
        if ranges:
            raise ExchangeError("The abuse-case deriver has no source authorization")

    artifact = jobs.execute(
        role="abuse_case_deriver",
        selector="abuse-derive",
        instructions=instructions(
            "abuse_case_deriver",
            "Return the proposals document for the supplied deriver context. No source files are available in "
            "this job; derive cases only from the supplied components, actors, assets and use case.",
        ),
        context=context,
        schema=schema,
        allowed_sources=frozenset(),
        validate=validate,
        # A failed derivation proposes no case; the catalog cases still run (OR-39).
        on_failure=lambda reason: {"cases": []},
    )
    write_json(workspace / derive_abuse_cases.OUTPUT_FILE, artifact)
    result = derive_abuse_cases.admit(workspace)
    write_json(workspace / ".abuse-case-derivation.json", {"schema_version": 1, **result})
    return [f"derived business cases admitted: {len(result['admitted'])}, dropped: {len(result['dropped'])}"]


def run_abuse_cases(
    scope,
    jobs,
    names,
    workspace,
    root,
    cfg,
    *,
    instructions,
    run_script,
    rebuild,
    progress,
    concurrently,
    merge_review=None,
    review_injection=None,
) -> list[str]:
    """Stage 1d on the workspace: match, verify per candidate, finalize, render and gate.

    ``rebuild()`` is the controller's own model build, so a rebuild with the
    verified chains keeps every field the controller adds to the model.
    ``merge_review(verdict, groups)`` is the controller's merger review for the
    findings that promotion adds after the merge. ``concurrently(jobs, items,
    work)`` is the controller's bounded pool.
    """
    if cfg.get("skip_abuse_case_verification"):
        return ["Abuse verification disabled"]
    reject_repository_case_files(scope, names, cfg)
    workspace, root = Path(workspace), Path(root)
    receipts: list[str] = []
    progress("Matching abuse cases")
    settings = cfg.get("depth_settings")
    # REQ-018: the depth setting decides whether the model derives cases; without one, thorough depth does.
    derive = settings["derived_abuse_cases"] > 0 if settings else cfg.get("assessment_depth") == "thorough"
    if derive and not cfg.get("only_abuse_case_ids"):
        progress("Deriving application-specific business abuse cases")
        receipts += _derive(jobs, workspace, instructions=instructions)
    org = ["--org-profile", str(cfg["org_profile_path"])] if cfg.get("org_profile_path") else []
    match = run_script(
        "model/match_abuse_cases.py",
        [
            "match",
            "--output-dir",
            str(workspace),
            "--repo-root",
            str(root),
            "--signals",
            str(workspace / ".recon-signals.json"),
            # A confirmed step becomes a finding of the component listing its file.
            "--component-owned-only",
            *org,
        ],
        acceptable=(0, 1, 2),
    )
    # A catalog, org-profile or selection error writes no matches at all; read
    # as "none matched" it would skip every configured case and release gate.
    if match.returncode != 0:
        detail = (match.stderr or match.stdout or "").strip()
        raise AssessmentReviewError(f"the abuse-case matcher rejected its case sources: {detail[-500:]}")
    listed = run_script("model/match_abuse_cases.py", ["list-candidates", "--output-dir", str(workspace)])
    candidates = [item for item in (listed.stdout or "").split() if _ABUSE_ID_RE.fullmatch(item)]
    if len(candidates) > MAX_CANDIDATES:
        raise AssessmentReviewError(
            f"abuse verifier fan-out has {len(candidates)} candidates; maximum is {MAX_CANDIDATES}"
        )
    receipts.append(f"abuse candidates: {len(candidates)}")
    if not candidates:
        # The controller console's phase result step (`_phase_result`); the
        # numbered verification steps below count the checked cases.
        progress("Phase result: Abuse cases: none matched")
    if candidates:
        run_script(
            "contexts/build_abuse_case_contexts.py",
            ["--output-dir", str(workspace), "--repo-root", str(root)]
            + [arg for candidate in candidates for arg in ("--candidate", candidate)],
        )
        titles = _candidate_titles(workspace)
        support_anchors = []
        for match in _case_matches(workspace).values():
            for row in match.get("step_matches") or []:
                evidence = row.get("evidence") or {}
                if evidence.get("file") and type(evidence.get("line")) is int:
                    try:
                        rid, path = names.split(evidence["file"])
                    except WorkspaceError:
                        continue
                    support_anchors.append({"repository_id": rid, "file": path, "line": evidence["line"]})
        support = _case_source_support(scope, support_anchors)
        # The cases run concurrently, whatever their group: the console names them once instead of one line per start.
        for listed_cases in _listed_cases(workspace, candidates):
            progress(listed_cases)

        def verify(position, candidate, jobs):
            title = f" — {titles[candidate]}" if titles.get(candidate) else ""
            progress(f"Verifying abuse case: {candidate}{title} ({position}/{len(candidates)})")
            _verify_candidate(scope, jobs, names, workspace, candidate, instructions=instructions, support=support)

        # Each candidate reads its own context and writes its own verdict, so the candidates run concurrently.
        concurrently(jobs, candidates, verify)
    run_script("validators/verify_abuse_cases.py", ["merge", "--output-dir", str(workspace)])
    run_script("model/match_abuse_cases.py", ["finalize", "--output-dir", str(workspace)])
    before = _threat_ids(workspace)
    if review_injection is None:
        run_script("model/promote_verified_abuse_cases.py", ["--output-dir", str(workspace)])
    else:
        from model.promote_verified_abuse_cases import promote

        promote(workspace, review_injection=review_injection)
    merging = _merge_promoted(workspace, before, merge_review)
    receipts += run_architect_review(
        scope,
        jobs,
        names,
        workspace,
        cfg,
        instructions=instructions,
        run_script=run_script,
        progress=progress,
        post_abuse=True,
    )
    if (workspace / ".abuse-case-verdicts.json").is_file():
        # A confirmed step changes a finding's evidence, and the weakness register derives from it.
        run_script("model/merge_threats.py", ["refresh-weaknesses", "--output-dir", str(workspace)])
        rebuild()
        run_script("model/triage_compute_ranking.py", [str(workspace), "--if-deterministic-owner"])
    if merging:
        model = yaml.safe_load((workspace / "threat-model.yaml").read_text(encoding="utf-8"))
        progress(f"{merging} · {len(model.get('threats') or [])} findings in the report")
    persist_abuse_cases(workspace, root, cfg, run_script)
    if candidates:
        for result in _group_results(workspace):
            progress(result)
        send_event(progress, _abuse_coverage(workspace, candidates))
        # What came out of the checks; the numbered steps above already counted the cases.
        if result := _abuse_result(workspace):
            progress(f"Phase result: Abuse cases: {result}")
    receipts.append("Canonical abuse-case analysis persisted")
    gate = run_script(
        "validators/abuse_case_gate.py", ["--output-dir", str(workspace)], acceptable=(0, _ABUSE_GATE_EXIT)
    )
    if gate.returncode == _ABUSE_GATE_EXIT:
        raise AssessmentReviewError("abuse-case release gate failed: " + (gate.stderr or gate.stdout).strip()[-500:])
    return receipts


def _threat_ids(workspace: Path) -> set[str]:
    merged = read_json(workspace / ".threats-merged.json")
    return {threat.get("t_id") for threat in merged.get("threats") or [] if threat.get("t_id")}


def _merge_promoted(workspace: Path, before: set[str], merge_review) -> str:
    """Fold the findings promotion added into the merged findings and say what happened (REQ-008).

    Promotion binds a step to a finding at the same location and weakness family; a finding of the same
    weakness elsewhere needs the merge's own grouping and review, which ran before promotion. A folded
    finding's abuse-case bindings move to the finding that absorbed it. Returns the console line, or ""
    when promotion added nothing.
    """
    from model.merge_threats import merge_late_findings

    path = workspace / ".threats-merged.json"
    merged = read_json(path)
    late = [
        threat["t_id"] for threat in merged.get("threats") or [] if threat.get("t_id") and threat["t_id"] not in before
    ]
    if not late:
        return ""
    # Without the component registry no group is known to stay inside one repository, so none goes to review.
    registry = workspace / ".components.json"
    components = read_json(registry)["components"] if registry.is_file() else []
    merged["threats"], folded = merge_late_findings(merged["threats"], late, components, merge_review)
    if folded:
        write_json(path, merged)
        for name in (".abuse-case-matches.json", ".abuse-case-verdicts.json"):
            if (workspace / name).is_file():
                write_json(workspace / name, _rebind(read_json(workspace / name), folded))
    parts = [f"{len(folded)} joined {', '.join(sorted(set(folded.values())))}"] if folded else []
    if added := len(late) - len(folded):
        parts.append(f"{added} added as {'a new finding' if added == 1 else 'new findings'}")
    return "Merge of abuse-case findings · " + " · ".join(parts)


def _rebind(value, folded: dict[str, str]):
    """``value`` with each folded T-ID replaced by its survivor; a list of IDs names each survivor once."""
    if isinstance(value, dict):
        return {key: _rebind(item, folded) for key, item in value.items()}
    if isinstance(value, list):
        items = [_rebind(item, folded) for item in value]
        if items != value and all(isinstance(item, str) for item in items):
            items = list(dict.fromkeys(items))
        return items
    return folded.get(value, value) if isinstance(value, str) else value


def _abuse_coverage(workspace: Path, candidates: list[str]) -> AbuseCoverage:
    """Count completed decisions, partial checks and gaps from the validated export."""
    model = yaml.safe_load((workspace / "threat-model.yaml").read_text(encoding="utf-8"))
    analysis = model.get("abuse_case_analysis") or {}
    cases = {case["id"]: case for case in analysis.get("cases") or []}
    checked = partial = 0
    for candidate in candidates:
        case = cases.get(candidate, {})
        if case.get("verification_complete") is True:
            checked += 1
        elif any(step.get("unverified") is False for step in case.get("steps") or []):
            partial += 1
    return AbuseCoverage(checked, partial, len(candidates) - checked - partial)


def _abuse_result(workspace: Path) -> str:
    """The cases' verdicts for the phase's done line, in the report's own words; "" when the model names none."""
    from renderers.summarize_threat_model import abuse_case_line

    model = yaml.safe_load((workspace / "threat-model.yaml").read_text(encoding="utf-8"))
    return abuse_case_line(model.get("abuse_case_analysis"))


def _group_results(workspace: Path) -> list[str]:
    """One console step per group with a result, in the words of the phase's done line."""
    from renderers.summarize_threat_model import abuse_case_line

    model = yaml.safe_load((workspace / "threat-model.yaml").read_text(encoding="utf-8"))
    analysis = model.get("abuse_case_analysis") or {}
    groups = {case: _case_group(match) for case, match in _case_matches(workspace).items()}
    steps = []
    for group in CASE_GROUPS:
        own = {
            key: [row for row in analysis.get(key) or [] if groups.get(row["id"]) == group]
            for key in ("cases", "not_performed")
        }
        if line := abuse_case_line(own):
            steps.append(f"Abuse case result · {group}: {line}")
    return steps


def persist_abuse_cases(workspace, root, cfg, run_script) -> None:
    """Render the abuse-case section and write its canonical analysis into threat-model.yaml.

    Every model build starts the analysis at ``not_run``; a build after Stage 1d
    must call this again, or the published model loses the verified cases the
    report still shows.
    """
    org = ["--org-profile", str(cfg["org_profile_path"])] if cfg.get("org_profile_path") else []
    run_script("renderers/render_abuse_cases.py", ["--output-dir", str(workspace), "--repo-root", str(root), *org])


def _component_sources(components: dict, component_id: str, names) -> frozenset:
    component = components.get(component_id)
    if component is None:
        raise AssessmentReviewError(f"architect review names an unknown component {component_id}")
    return _qualified_sources(names, component.get("paths") or [])


def _packet_chunks(packets: list[dict]) -> list[list[dict]]:
    chunks: list[list[dict]] = [[]]
    size = 0
    for packet in packets:
        length = len(json.dumps(packet, separators=(",", ":")).encode())
        if chunks[-1] and size + length > _ARCHITECT_EXCHANGE_BYTES:
            chunks.append([])
            size = 0
        chunks[-1].append(packet)
        size += length
    return chunks


def _review_job(jobs, workspace: Path, job: dict, allowed: frozenset, *, instructions) -> dict:
    document = read_json(workspace / job["input_artifact"])
    proposals: dict = {}
    for index, packets in enumerate(_packet_chunks(document["packets"]), 1):
        packet_ids = [packet["packet_id"] for packet in packets]
        schema = {
            "type": "object",
            "additionalProperties": False,
            "required": ["schema_version", "job_id", "proposals"],
            "properties": {
                "schema_version": {"const": 1},
                "job_id": {"const": job["job_id"]},
                "proposals": {
                    "type": "object",
                    "propertyNames": {"enum": packet_ids},
                    "additionalProperties": {"type": "object"},
                },
            },
        }

        def validate(artifact, ranges):
            for row in ranges:
                if (row["repository_id"], row["path"]) not in allowed:
                    raise ExchangeError("Architect review read a source outside its component")

        artifact = jobs.execute(
            role="architect_reviewer",
            selector=f"architect:{job['job_id']}:{index}",
            instructions=instructions(
                "architect_reviewer",
                "Return the proposals document for the supplied job packets, one correction proposal per "
                "packet_id under the architect correction contract. `sources` lists the only files you may "
                "read, the reviewed component's own sources; read them only to check a rating or a fix.",
            ),
            context={
                **{key: document[key] for key in ("schema_version", "job_id", "run_id", "component_id")},
                "packets": packets,
                "sources": [{"repository_id": rid, "path": path} for rid, path in sorted(allowed)],
            },
            schema=schema,
            allowed_sources=allowed,
            validate=validate,
            # Packets without a proposal stay unreviewed, which OR-33 reports (OR-39).
            on_failure=lambda reason: {"proposals": {}},
        )
        proposals.update(artifact["proposals"])
    return {"schema_version": 1, "job_id": job["job_id"], "proposals": proposals}


def run_architect_review(
    scope, jobs, names, workspace, cfg, *, instructions, run_script, progress, post_abuse=False
) -> list[str]:
    """Review every evidenced finding per component before triage; apply corrections deterministically."""
    from analyzers.architect_review import ReviewError
    from analyzers.architect_review_runtime import advance_review, load_review, review_coverage

    if not cfg.get("architect_review") or cfg.get("dry_run"):
        return ["Architect review disabled"]
    workspace = Path(workspace)
    analyst = workspace / ".stride-analyst-context.json"
    if not analyst.exists():
        # No per-component business or architecture declarations exist in a
        # combined assessment; the review context records them as null.
        write_json(analyst, {})
    review_cfg = {**cfg, "run_id": cfg.get("run_id") or "assessment-" + scope.inventory()["scope_sha256"][:32]}
    components = {row["id"]: row for row in read_json(workspace / ".components.json")["components"]}
    try:
        for _ in range(_MAX_ARCHITECT_WAVES):
            wave = advance_review(workspace, review_cfg, post_abuse=post_abuse)
            if wave is None:
                break
            for job in wave:
                label = "Reviewing promoted findings as architect" if post_abuse else "Reviewing findings as architect"
                progress(label + ": " + job["component_id"])
                allowed = _component_sources(components, job["component_id"], names)
                proposals = _review_job(jobs, workspace, job, allowed, instructions=instructions)
                write_json(workspace / job["output_artifact"], proposals)
        else:
            raise AssessmentReviewError("architect review exceeded its wave bound")
        from model.build_threat_model_yaml import build_threats

        threats, _ = build_threats(
            read_json(workspace / ".threats-merged.json"), cfg.get("register_severity_floor", "medium")
        )
        coverage = review_coverage(load_review(workspace), finding_ids={row["id"] for row in threats})
    except (OSError, ReviewError) as exc:
        raise AssessmentReviewError("architect review transaction failed") from exc
    run_script("validators/validate_intermediate.py", ["threats_merged", str(workspace / ".threats-merged.json")])
    send_event(progress, ArchitectCoverage(coverage["reviewed"], coverage["unresolved"], coverage["unreviewed"]))
    return [
        f"architect review {coverage['outcome']}: {coverage['reviewed']} reviewed "
        f"({coverage['unresolved']} unresolved), {coverage['unreviewed']} unreviewed"
    ]
