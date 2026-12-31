"""Semantic jobs retain qualified evidence and cannot invent peer authority."""

import copy
import hashlib
import json
import re
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from contexts import multi_repo_analysis as stage
from runtime.assessment_host import ExchangeError, Rejection
from runtime.multi_repo_scope import AssessmentScope, RepositoryView

FP = "sha256:" + "a" * 64


def sources(tmp_path, path="app.py"):
    repos = tuple(
        RepositoryView(
            f"repo-{i:016x}", tmp_path / f"repo{i}", "b" * 40, "c" * 64, {path: b"result = request.args['input']\n"}
        )
        for i in (1, 2)
    )
    scope = AssessmentScope(repos, tmp_path / "output")
    components = [
        dict(
            id=f"component-{i}",
            name="Service",
            tier="application",
            repository_ids=[r.repository_id],
            paths=[dict(repository_id=r.repository_id, path=path, sha256=hashlib.sha256(r.files[path]).hexdigest())],
        )
        for i, r in enumerate(repos, 1)
    ]
    evidence = [
        dict(repository_id=r.repository_id, file=path, line=1, sha256=components[i]["paths"][0]["sha256"])
        for i, r in enumerate(repos)
    ]
    ranges = [
        dict(repository_id=e["repository_id"], path=e["file"], sha256=e["sha256"], start_line=1, end_line=1)
        for e in evidence
    ]
    identity = dict(
        schema_version=2, source_scope_sha256=scope.inventory()["scope_sha256"], component_inventory_fingerprint=FP
    )
    return scope, components, evidence, ranges, identity


def stride(component, evidence, identity):
    finding = dict(
        local_id="issue-1",
        title="Unvalidated input reaches the request handler",
        stride="Tampering",
        scenario="An attacker submits malformed input to the request handler.",
        likelihood="Medium",
        impact="Medium",
        risk="Medium",
        evidence=evidence,
        evidence_tier="insecure-practice",
        threat_category_id="TH-01",
        cwe="CWE-20",
        remediation=dict(
            effort="Low",
            steps=["Validate the input against the accepted data type.", "Reject requests that fail validation."],
            verification="Submit malformed input and assert that the endpoint rejects it.",
        ),
    )
    coverage = [
        dict(
            category=category,
            disposition="finding" if category == "Tampering" else "no-evidence",
            finding_ids=["issue-1"] if category == "Tampering" else [],
            reason="Retrieved source does not establish another finding.",
        )
        for category in stage.STRIDE_CATEGORIES
    ]
    return dict(
        **identity,
        component_id=component["id"],
        component_name=component["name"],
        analyzed_at="2026-01-01T00:00:00Z",
        partial=False,
        skipped_categories=[],
        coverage=coverage,
        threats=[finding],
    )


def test_valid_stride_and_independent_verification_preserve_sources(tmp_path):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    artifact = stride(components[0], evidence[0], identity)
    original = copy.deepcopy(artifact)
    stage.validate_stride(
        scope, components[0], components, dict(component_inventory_fingerprint=FP, data_flows=[]), artifact, ranges[:1]
    )
    assert artifact == original
    review = dict(
        **identity,
        decisions=[
            dict(
                local_id="issue-1",
                verdict="verified",
                reason="The independently read anchor implements the reported practice.",
                evidence=[evidence[0]],
            )
        ],
    )
    stage.validate_evidence_review(
        scope, artifact["threats"], FP, review, ranges[:1], stage.source_selection(components)
    )


@pytest.mark.parametrize(
    "kind", ["valid", "missing", "duplicate", "unread", "unresolved", "foreign", "unknown-finding"]
)
def test_source_surface_coverage_cannot_be_satisfied_by_category_labels(tmp_path, kind):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    architecture = {
        "data_flows": {"data_flows": []},
        "route_inventories": {
            evidence[0]["repository_id"]: {"routes": [{"handler_file": "app.py", "handler_line": 1}]},
        },
    }
    targets = stage.analysis_targets(scope, components[0], architecture, [])
    assert len(targets) == 1 and targets[0]["kinds"] == ["route"]
    artifact = stride(components[0], evidence[0], identity)
    row = dict(
        target_id=targets[0]["local_id"],
        disposition="examined",
        reason="The handler consumes the retrieved input.",
        finding_ids=["issue-1"],
        evidence=[evidence[0]],
    )
    artifact["surface_coverage"] = [row]
    if kind == "missing":
        artifact.pop("surface_coverage")
    elif kind == "duplicate":
        artifact["surface_coverage"].append(copy.deepcopy(row))
    elif kind == "unread":
        ranges = ranges[1:]
    elif kind == "unresolved":
        row["disposition"] = "unresolved"
    elif kind == "foreign":
        row["evidence"] = [evidence[1]]
    elif kind == "unknown-finding":
        row["finding_ids"] = ["not-a-finding"]
    if kind in ("valid", "unresolved"):
        # MR-11: a target the job read may stay unresolved; the run names it.
        stage.validate_surface_coverage(artifact, ranges, targets)
        assert bool(stage.unresolved_targets(artifact, targets)) is (kind == "unresolved")
        if kind == "unresolved":
            # The file and the model's reason say what is open; the anchor line of a
            # file-level target is arbitrary, and one repository needs no qualifier.
            anchor = targets[0]["evidence"]
            assert stage.unresolved_targets(artifact, targets, qualified=False) == [
                f"{anchor['file']}: The handler consumes the retrieved input."
            ]
            assert stage.unresolved_targets(artifact, targets) == [
                f"{anchor['repository_id']}/{anchor['file']}: The handler consumes the retrieved input."
            ]
    else:
        with pytest.raises(ValueError):
            stage.validate_surface_coverage(artifact, ranges, targets)


@pytest.mark.parametrize("kind", ["other-line", "extra-anchors", "foreign", "unread"])
def test_a_read_target_needs_no_exact_anchor_copy_but_an_unread_one_still_fails(tmp_path, kind):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    architecture = {
        "data_flows": {"data_flows": []},
        "route_inventories": {
            evidence[0]["repository_id"]: {"routes": [{"handler_file": "app.py", "handler_line": 1}]},
        },
    }
    targets = stage.analysis_targets(scope, components[0], architecture, [])
    artifact = stride(components[0], evidence[0], identity)
    cited = {**evidence[0], "line": evidence[0]["line"] + 1, "sha256": "f" * 64}
    rows = {
        "other-line": [cited],
        "extra-anchors": [cited] * 4,
        "foreign": [evidence[1]],
        "unread": [cited],
    }[kind]
    artifact["surface_coverage"] = [
        dict(
            target_id=targets[0]["local_id"],
            disposition="examined",
            reason="The handler consumes the retrieved input.",
            finding_ids=["issue-1"],
            evidence=copy.deepcopy(rows),
        )
    ]
    if kind == "unread":
        ranges = ranges[1:]
    normalized = stage.surface_evidence_normalizer(targets)(copy.deepcopy(artifact))
    assert stage.surface_evidence_normalizer(targets)(copy.deepcopy(normalized)) == normalized
    if kind in ("other-line", "extra-anchors"):
        stage.validate_surface_coverage(normalized, ranges, targets)
        assert len(normalized["surface_coverage"][0]["evidence"]) <= 4
    else:
        with pytest.raises(ValueError):
            stage.validate_surface_coverage(normalized, ranges, targets)


@pytest.mark.parametrize("missing", ["read", "citation"])
def test_surface_feedback_distinguishes_unread_source_from_wrong_citation(tmp_path, missing):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    target = {"local_id": "surface-check", "evidence": evidence[0]}
    artifact = stride(components[0], evidence[0], identity)
    artifact["surface_coverage"] = [
        dict(target_id=target["local_id"], disposition="examined", finding_ids=["issue-1"], evidence=[evidence[1]])
    ]
    served = ranges[1:] if missing == "read" else ranges
    with pytest.raises(Rejection) as caught:
        stage.validate_surface_coverage(artifact, served, [target])
    rejection = caught.value
    assert "target_id=surface-check" in str(rejection)
    assert rejection.surface_issues[0]["reason"] == ("unread" if missing == "read" else "citation")
    assert bool(rejection.reads) == (missing == "read")
    if missing == "citation":
        assert "The target was read" in str(rejection) and "omit the row's optional evidence" in str(rejection)
    # The correction is a new explicit model decision; it never makes unread source acceptable.
    artifact["surface_coverage"][0].pop("evidence")
    normalized = stage.surface_evidence_normalizer([target])(artifact)
    if missing == "read":
        with pytest.raises(Rejection):
            stage.validate_surface_coverage(normalized, served, [target])
    else:
        stage.validate_surface_coverage(normalized, served, [target])


def test_a_component_keeps_every_finding_its_bounded_jobs_returned():
    """MR-12: the combined document allows each job's limit, so no paid finding fails the merge."""
    per_job = stage.contract("multi-repo-stride.schema.json")["properties"]["threats"]["maxItems"]
    assert stage.component_stride_contract(3)["properties"]["threats"]["maxItems"] == 3 * per_job
    finding_ids = stage.component_stride_contract(3)["properties"]["coverage"]["items"]["properties"]["finding_ids"]
    assert finding_ids["maxItems"] == 3 * per_job
    assert "maxItems" not in stage.component_stride_contract(None)["properties"]["threats"]
    # A single job keeps its own limit.
    assert stage.component_stride_contract(1)["properties"]["threats"]["maxItems"] == per_job


def _types(node):
    kind = node.get("type")
    return None if kind is None else set(kind if isinstance(kind, list) else [kind])


def _rejected_value(value, checked):
    """Why `checked` rejects one value a contract enumerates, or None."""
    kind = {str: "string", bool: "boolean", int: "integer", float: "number", type(None): "null"}[type(value)]
    allowed = _types(checked)
    if allowed is not None and kind not in allowed and not (kind == "integer" and "number" in allowed):
        return f"{value!r} is not of type {sorted(allowed)}"
    if "enum" in checked and value not in checked["enum"]:
        return f"{value!r} is not one of {checked['enum']}"
    if isinstance(value, str) and not (
        checked.get("minLength", 0) <= len(value) <= checked.get("maxLength", len(value))
    ):
        return f"{value!r} breaks the length bounds"
    if isinstance(value, str) and "pattern" in checked and not re.search(checked["pattern"], value):
        return f"{value!r} does not match {checked['pattern']!r}"
    return None


def _admitted_but_rejected(offered, checked, path="", *, closed, ignored):
    """Each value class the contract `offered` admits and the later schema `checked` rejects.

    Covers the keywords these contracts use. A `closed` pair checks one document,
    so required fields and closed objects count too; otherwise only the fields
    the handoff passes on are compared. `ignored` names fields the handoff
    replaces before the check sees them.
    """
    if not isinstance(offered, dict) or not isinstance(checked, dict):
        return []
    if "if" in checked and "else" in checked and "properties" not in checked:
        checked = checked["else"]  # the legacy STRIDE root: a parse-error stub or the document
    options = offered.get("oneOf") or offered.get("anyOf")
    if options is not None:
        expected = checked.get("oneOf") or checked.get("anyOf")
        return [
            gap
            for index, option in enumerate(options)
            for gap in _admitted_but_rejected(
                option,
                expected[index] if expected and len(expected) == len(options) else checked,
                f"{path}<{index}>",
                closed=closed,
                ignored=ignored,
            )
        ]
    if checked.get("oneOf") or checked.get("anyOf"):
        return [f"{path}: only the later check branches; compare it by hand"]
    values = offered["enum"] if "enum" in offered else [offered["const"]] if "const" in offered else None
    if values is not None:
        return [f"{path}: {reason}" for value in values if (reason := _rejected_value(value, checked))]
    gaps = []
    if "enum" in checked or "const" in checked:
        gaps.append(f"{path}: the check allows only {checked.get('enum', [checked.get('const')])}")
    checked_types = _types(checked)
    if checked_types is not None:
        extra = (_types(offered) or {"any"}) - checked_types - ({"integer"} if "number" in checked_types else set())
        if extra:
            gaps.append(f"{path}: the contract admits type {sorted(extra)}, the check {sorted(checked_types)}")
    for key in ("minLength", "minItems", "minimum"):
        if key in checked and offered.get(key, float("-inf")) < checked[key]:
            gaps.append(f"{path}: {key} {offered.get(key)} is below the check's {checked[key]}")
    for key in ("maxLength", "maxItems", "maximum"):
        if key in checked and offered.get(key, float("inf")) > checked[key]:
            gaps.append(f"{path}: {key} {offered.get(key)} exceeds the check's {checked[key]}")
    if "pattern" in checked and offered.get("pattern") != checked["pattern"]:
        gaps.append(f"{path}: the check requires the pattern {checked['pattern']!r}")
    own, theirs = offered.get("properties") or {}, checked.get("properties") or {}
    if closed:
        if missing := set(checked.get("required") or ()) - set(offered.get("required") or ()) - ignored:
            gaps.append(f"{path}: the check requires {sorted(missing)}")
        if checked.get("additionalProperties") is False and (extra := set(own) - set(theirs) - ignored):
            gaps.append(f"{path}: the check rejects the fields {sorted(extra)}")
    for name in sorted(set(own) & set(theirs) - ignored):
        gaps += _admitted_but_rejected(own[name], theirs[name], f"{path}.{name}", closed=closed, ignored=ignored)
    if "items" in offered and "items" in checked:
        gaps += _admitted_but_rejected(offered["items"], checked["items"], f"{path}[]", closed=closed, ignored=ignored)
    return gaps


_THREATS = ("properties", "threats", "items")
_CONTROLS = ("properties", "security_controls", "items")
# The STRIDE review checks a projection without repository IDs, hashes and the
# schema version, and with an opaque locator in place of each file.
_PROJECTED = frozenset({"repository_id", "sha256", "schema_version", "file"})
_QUALIFIED = frozenset({"repository_id", "sha256"})


@pytest.mark.parametrize(
    "offered,offered_at,checked,checked_at,closed,ignored",
    [
        (lambda: stage.contract("multi-repo-stride.schema.json"), (), "stride.schema.yaml", (), True, _PROJECTED),
        (
            lambda: stage.contract("multi-repo-stride.schema.json"),
            _THREATS,
            "threats-merged-v2.schema.json",
            _THREATS,
            False,
            _QUALIFIED,
        ),
        (
            lambda: stage.contract("multi-repo-stride.schema.json"),
            _THREATS,
            "threats-merged.schema.yaml",
            _THREATS,
            False,
            _QUALIFIED,
        ),
        (
            stage.controls_contract,
            _CONTROLS,
            "fragments/security-controls.schema.json",
            _CONTROLS,
            False,
            _QUALIFIED,
        ),
        *(
            (
                lambda: stage.contract("multi-repo-architecture.schema.json"),
                ("properties", field, "items"),
                "fragments/data-flows-v2.schema.json",
                ("properties", field, "items"),
                False,
                frozenset(),
            )
            for field in ("data_flows", "external_entities")
        ),
    ],
    ids=[
        "stride-review",
        "stride-merge",
        "stride-merged-file",
        "controls-posture",
        "flows-combined-gate",
        "entities-combined-gate",
    ],
)
def test_every_value_a_job_contract_admits_passes_its_later_checks(
    offered, offered_at, checked, checked_at, closed, ignored
):
    """MR-17: the output tool enforces the contract, so no later schema may reject what it lets through.

    A value the review rejects costs correction turns that never named it; one
    that only the merge or the report gate rejects stops the run after every
    job was paid, with no turn left to repair it.
    """
    offered_schema, checked_schema = offered(), stage.contract(checked)
    for key in offered_at:
        offered_schema = offered_schema[key]
    for key in checked_at:
        checked_schema = checked_schema[key]
    assert _admitted_but_rejected(offered_schema, checked_schema, closed=closed, ignored=ignored) == []


_DEP_SCAN = dict(
    vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
    base_score=9.3,
    severity="Critical",
    source="dep-scan",
)
_REQUIREMENTS = [f"REQ-{n:03d}" for n in range(1, 10)]


@pytest.mark.parametrize(
    "field,value",
    [
        ("likelihood", "Critical"),
        ("likelihood", "Informational"),
        ("impact", "Informational"),
        ("risk", "Informational"),
        ("control_scope", ""),
        ("violated_requirements", _REQUIREMENTS),
        ("architectural_theme", None),
        ("generic_threat_title", None),
        ("cvss_v4", _DEP_SCAN),
    ],
    ids=[
        "critical-likelihood",
        "informational-likelihood",
        "informational-impact",
        "informational-risk",
        "empty-control-scope",
        "nine-requirements",
        "null-theme",
        "null-generic-title",
        "dep-scan-cvss",
    ],
)
def test_a_value_a_later_check_rejects_is_refused_by_the_job_contract(tmp_path, field, value):
    """The contract, which the output tool enforces, refuses it before any correction turn."""
    scope, components, evidence, ranges, identity = sources(tmp_path)
    artifact = stride(components[0], evidence[0], identity)
    artifact["threats"][0][field] = copy.deepcopy(value)
    with pytest.raises(ExchangeError, match="versioned contract"):
        stage.validate_stride(
            scope,
            components[0],
            components,
            dict(component_inventory_fingerprint=FP, data_flows=[]),
            artifact,
            ranges[:1],
            allowed_requirement_ids=frozenset(_REQUIREMENTS),
        )


@pytest.mark.parametrize(
    "changes",
    [
        dict(likelihood="High", impact="Critical", risk="High"),
        dict(likelihood="Low", impact="Low", risk="Low"),
        dict(control_scope=None),
        dict(control_scope="gateway-authz-middleware"),
        dict(violated_requirements=_REQUIREMENTS[:8]),
        dict(architectural_theme="InputValidation", generic_threat_title="Missing input validation"),
    ],
    ids=["high-likelihood", "low-ratings", "null-control-scope", "control-scope", "eight-requirements", "theme"],
)
def test_values_every_later_check_accepts_still_pass_the_review(tmp_path, changes):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    artifact = stride(components[0], evidence[0], identity)
    artifact["threats"][0].update(copy.deepcopy(changes))
    stage.validate_stride(
        scope,
        components[0],
        components,
        dict(component_inventory_fingerprint=FP, data_flows=[]),
        artifact,
        ranges[:1],
        allowed_requirement_ids=frozenset(_REQUIREMENTS),
    )


@pytest.mark.parametrize("corrected", [True, False])
@pytest.mark.parametrize("preloaded", [True, False])
def test_surface_correction_requires_a_new_valid_model_answer(tmp_path, corrected, preloaded):
    from runtime.assessment_host import ModelAnswerFailure, run_exchange

    from tests.test_assessment_host import Model

    scope, components, evidence, _, identity = sources(tmp_path)
    target = {"local_id": "surface-" + "b" * 16, "evidence": evidence[0]}
    artifact = stride(components[0], evidence[0], identity)
    artifact["surface_coverage"] = [
        dict(target_id=target["local_id"], disposition="examined", finding_ids=["issue-1"], evidence=[evidence[1]])
    ]
    fixed = copy.deepcopy(artifact)
    fixed["surface_coverage"][0].pop("evidence")
    answers = [artifact, fixed] if corrected else [artifact] * 3
    model = Model([dict(action="complete", reads=[], artifact=copy.deepcopy(a)) for a in answers])
    schema = stage.contract("multi-repo-stride.schema.json")
    schema["required"].append("surface_coverage")

    def run():
        return run_exchange(
            model,
            scope,
            instructions="Decide every supplied target from its source.",
            context={"investigation_targets": [target]},
            artifact_schema=schema,
            allowed_sources=stage.source_selection([components[0]]),
            timeout_s=30,
            should_stop=lambda: False,
            preload=[(evidence[0]["repository_id"], "app.py", 1, 1)] if preloaded else [],
            normalize=stage.stride_normalizer([target], components[0], identity),
            review=lambda result, ranges: stage.validate_surface_coverage(result, ranges, [target]),
        )

    if corrected:
        result = run()
        assert result.calls == 2
        assert result.artifact["surface_coverage"][0]["evidence"] == [evidence[0]]
        assert {r["repository_id"] for r in result.source_slices} == {evidence[0]["repository_id"]}
    else:
        with pytest.raises(ModelAnswerFailure) as caught:
            run()
        assert caught.value.attempts == 3
        assert caught.value.rejection.surface_issues[0]["reason"] == "citation"
    if preloaded:
        assert "The target was read" in model.prompts[1]
    else:
        assert "The controller added the cited source windows" in model.prompts[1]
    assert "target_id=" + target["local_id"] in model.prompts[1]


@pytest.mark.parametrize("path", ["policy/check.py", "domain/permit.kt"])
def test_files_without_scanner_signals_still_need_investigation(tmp_path, path):
    from dataclasses import replace

    scope, components, evidence, _, _ = sources(tmp_path)
    repo = scope.repositories[0]
    repo = replace(repo, files={**repo.files, path: b"custom_permission_check()\n", "empty.txt": b""})
    scope = replace(scope, repositories=(repo, scope.repositories[1]))
    component = components[0]
    component["paths"] += [dict(repository_id=repo.repository_id, path=p) for p in (path, "empty.txt")]
    architecture = {"data_flows": {"data_flows": [{"evidence": [evidence[0]]}]}}
    targets = stage.analysis_targets(scope, component, architecture, [])
    assert {t["evidence"]["file"] for t in targets} == {"app.py", path}
    assert next(t for t in targets if t["evidence"]["file"] == path)["kinds"] == ["component-source"]


@pytest.mark.parametrize(
    "path,source,expected",
    [
        # A license header precedes the first statement of a file without a lead.
        # Each file carries a security signal (MR-13), so it is a target at all.
        (
            "models/order.ts",
            b"/*\n * Copyright (c) Example\n */\n\nimport { Model } from 'orm'\nclass Order { query() {} }\n",
            5,
        ),
        (
            "store/ledger.py",
            b"#!/usr/bin/env python3\n# SPDX-License-Identifier: MIT\n\nrows = load()\nexec(rows)\n",
            4,
        ),
        # A file that starts with code keeps its first line.
        ("lib/basket.ts", b"export const total = 0\n// end\nexport const token = ''\n", 1),
    ],
)
def test_file_targets_cite_the_first_line_the_evidence_rule_accepts(tmp_path, path, source, expected):
    from validators.validate_fragment import _cited_line_problem

    scope, component = _owned_sources(
        tmp_path, {path: source, "notes.ts": b"// only a comment\n\n"}, [path, "notes.ts"]
    )
    targets = stage.analysis_targets(scope, component, {"data_flows": {"data_flows": []}}, [])
    # A comment-only file offers no line to cite and therefore no target.
    assert [(t["evidence"]["file"], t["evidence"]["line"]) for t in targets] == [(path, expected)]
    assert _cited_line_problem(source.decode().splitlines()[expected - 1], allow_imports=True) is None


@pytest.mark.parametrize("lead,expected", [(2, 3), (4, 3), (3, 3)])
def test_a_lead_on_a_comment_moves_to_the_nearest_following_code_line(tmp_path, lead, expected):
    source = b"import express from 'express'\n// handler\nrouter.get('/order', show)\n\n"
    scope, component = _owned_sources(tmp_path, {"routes/order.ts": source}, ["routes/order.ts"])
    architecture = {
        "data_flows": {"data_flows": []},
        "route_inventories": {
            scope.repositories[0].repository_id: {"routes": [{"handler_file": "routes/order.ts", "handler_line": lead}]}
        },
    }
    targets = stage.analysis_targets(scope, component, architecture, [])
    # A trailing blank lead has no following code line and falls back to the previous one.
    assert [(t["evidence"]["line"], t["kinds"]) for t in targets] == [(expected, ["route"])]


@pytest.mark.parametrize("path", ["api/submit.py", "web/ingest.ts"])
def test_surface_targets_include_egress_without_a_modelled_flow(tmp_path, path):
    scope, components, evidence, ranges, identity = sources(tmp_path, path)
    # The projection uses an arbitrary existing source anchor, not a filename heuristic.
    anchor = evidence[0]
    architecture = {
        "data_flows": {"data_flows": []},
        "egress_inventories": {
            anchor["repository_id"]: [{"evidence": [{"file": path, "line": 1}]}],
            evidence[1]["repository_id"]: [{"evidence": [{"file": path, "line": 1}]}],
        },
    }
    targets = stage.analysis_targets(scope, components[0], architecture, [])
    assert len(targets) == 1 and targets[0]["evidence"] == anchor
    assert targets[0]["kinds"] == ["outbound-call"]


def test_surface_batches_preserve_all_targets_and_reserve_followup_reads(tmp_path):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    targets = [dict(local_id=f"surface-{i:016x}", evidence={**evidence[0], "line": 400 * i + 1}) for i in range(15)]
    batches = stage.evidence_batches(targets, max_windows=6, max_findings=64, window_lines=400)
    assert [len(batch) for batch in batches] == [6, 6, 3]
    assert {t["local_id"] for b in batches for t in b} == {t["local_id"] for t in targets}


def test_stride_parts_keep_every_finding_and_remap_category_references(tmp_path):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    parts = [stride(components[0], evidence[0], identity) for _ in range(2)]
    combined = stage.combine_stride_parts(parts)
    assert len(combined["threats"]) == 2
    ids = {f["local_id"] for f in combined["threats"]}
    assert len(ids) == 2
    assert set(next(c for c in combined["coverage"] if c["category"] == "Tampering")["finding_ids"]) == ids
    assert parts[0]["threats"][0]["local_id"] == "issue-1"


def test_selected_lenses_use_existing_selector_and_plugin_policy(tmp_path):
    scope, components, _, _, _ = sources(tmp_path)
    selected, policy = stage.analysis_lenses(
        scope, {**components[0], "id": "client", "name": "Portal", "tier": "client"}
    )
    assert selected == ["spa"] and (stage.ROOT / "agents/shared/spa-threats.md").read_text() == policy
    selected, policy = stage.analysis_lenses(
        scope, {**components[0], "id": "worker", "name": "Worker", "lens_ids": ["../../foreign"]}
    )
    assert selected == [] and policy == ""


def _owned_sources(tmp_path, files, owned):
    repo = RepositoryView("repo-" + "1" * 16, tmp_path / "repo", "b" * 40, "c" * 64, files)
    scope = AssessmentScope((repo,), tmp_path / "output")
    component = dict(
        id="component-1",
        name="Service",
        tier="application",
        repository_ids=[repo.repository_id],
        paths=[dict(repository_id=repo.repository_id, path=path) for path in owned],
    )
    return scope, component


@pytest.mark.parametrize(
    "path,source",
    [
        ("service/reply.py", b"from anthropic import Anthropic\nclient = Anthropic()\n"),
        (
            "features/helper.ts",
            b"import { createOpenAICompatible } from '@ai-sdk/openai-compatible'\nconst provider = createOpenAICompatible({name: 'assistant'})\n",
        ),
    ],
)
def test_llm_surfaces_require_separate_mechanism_decisions_without_a_finding_quota(tmp_path, path, source):
    scope, component = _owned_sources(tmp_path, {path: source}, [path])
    targets = stage.analysis_targets(scope, component, {"data_flows": {"data_flows": []}}, [])
    questions = [t for t in targets if t.get("review_question")]
    assert {t["review_check"] for t in questions} == set(stage.LLM_REVIEW_QUESTIONS)
    assert len(questions) == 6
    assert len({t["local_id"] for t in targets}) == len(targets)
    # Shared anchors reuse a read window, not six independent jobs.
    assert len(stage.evidence_batches(targets, max_windows=6, max_findings=64, window_lines=400)) == 1
    ranges = [{**t["evidence"], "path": path, "start_line": 1, "end_line": 2} for t in targets]
    artifact = {
        "threats": [],
        "surface_coverage": [
            {
                "target_id": t["local_id"],
                "disposition": "not-applicable",
                "finding_ids": [],
                "reason": "The supplied source constructs a client but exposes no model action.",
                "evidence": [t["evidence"]],
            }
            for t in targets
        ],
    }
    stage.validate_surface_coverage(artifact, ranges, targets)
    row = next(r for r in artifact["surface_coverage"] if r["target_id"] == questions[0]["local_id"])
    row.update(disposition="examined", finding_ids=["issue-1"])
    artifact["threats"] = [{"local_id": "issue-1"}]
    normalized = stage.surface_evidence_normalizer(targets)(copy.deepcopy(artifact))
    assert (
        next(r for r in normalized["surface_coverage"] if r["target_id"] == row["target_id"])["reason"] == row["reason"]
    )
    row.pop("reason")
    with pytest.raises(Rejection, match="incomplete"):
        stage.validate_surface_coverage(artifact, ranges, targets)
    row.update(disposition="unresolved", finding_ids=[], reason="The tool implementation is unavailable.")
    stage.validate_surface_coverage(artifact, ranges, targets)
    assert stage.unresolved_targets(artifact, targets, qualified=False) == [
        f"{path} (client-context): The tool implementation is unavailable."
    ]


@pytest.mark.parametrize("mode", ["unused", "foreign", "test"])
def test_llm_review_questions_do_not_promote_unused_or_unowned_integrations(tmp_path, mode):
    source = b"from anthropic import Anthropic\n" + (b"" if mode == "unused" else b"client = Anthropic()\n")
    path = "tests/test_chat.py" if mode == "test" else "chat.py"
    scope, component = _owned_sources(
        tmp_path, {path: source, "app.py": b"value = 1\n"}, ["app.py"] if mode == "foreign" else [path]
    )
    targets = stage.analysis_targets(scope, component, {"data_flows": {"data_flows": []}}, [])
    assert not [t for t in targets if t.get("review_question")]


def test_controller_keeps_llm_decisions_in_the_existing_stride_exchange(tmp_path):
    from orchestrator import orchestration_controller as controller
    from runtime.assessment_jobs import AssessmentBudget, AssessmentJobs
    from runtime.multi_repo_scope import admit

    from tests.test_multi_repo_controller import Host, checkout

    roots = [tmp_path / name for name in ("service", "peer")]
    for root in roots:
        checkout(root)
    path = roots[0] / "app.py"
    path.write_text(path.read_text() + "from anthropic import Anthropic\nclient = Anthropic()\n")
    scope = admit([str(root) for root in roots], str(tmp_path / "out"))
    host = Host(scope)
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(2, 0.05, 60, 120),
        host.factory,
        lambda: False,
        lambda: None,
    )
    architecture = controller._assessment_architecture(scope, jobs, progress=lambda _: None)
    documents, _, _ = controller._assessment_stride(scope, jobs, architecture, [], [], progress=lambda _: None)
    calls = [ctx for role, ctx in host.calls if role == "stride_analyzer"]
    assert len(calls) == 2  # one preloaded exchange per component, including the ordinary peer
    questions = [t for ctx in calls for t in ctx["investigation_targets"] if t.get("review_question")]
    assert {t["review_check"] for t in questions} == set(stage.LLM_REVIEW_QUESTIONS)
    assert any("Answer each review_question independently" in system for system in host.systems)
    decisions = {row["target_id"]: row for document in documents for row in document["surface_coverage"]}
    assert all(decisions[t["local_id"]].get("reason") for t in questions)


@pytest.mark.parametrize(
    "path,source",
    [
        ("routes/chat.ts", b"import { createOpenAICompatible } from '@ai-sdk/openai-compatible'\n"),
        ("svc/assistant/reply.py", b"from anthropic import Anthropic\nclient = Anthropic()\n"),
        ("src/components/Ask.vue", b'<script setup>\nimport OpenAI from "openai"\nconst c = new OpenAI()\n</script>\n'),
        ("src/routes/+page.svelte", b'<script>\nimport Anthropic from "@anthropic-ai/sdk"\n</script>\n'),
    ],
)
def test_owned_llm_source_selects_the_llm_lens_for_a_generic_component(tmp_path, path, source):
    # Twenty-five strong hits elsewhere precede the owned file; a repository-wide
    # excerpt cap must not decide whether this component receives the lens.
    noise = {f"aaa/other{i}.py": b"import openai\n" for i in range(25)}
    scope, component = _owned_sources(
        tmp_path, {**noise, path: source, "server.ts": b"app.listen(3000)\n"}, [path, "server.ts"]
    )
    selected, policy = stage.analysis_lenses(scope, component)
    assert "llm" in selected
    assert (stage.ROOT / "agents/shared/owasp-llm-top10.md").read_text() in policy


@pytest.mark.parametrize(
    "files,owned",
    [
        # Prompt vocabulary alone is weak and does not prove a model call.
        ({"routes/verify.ts": b"const systemPrompt = loadSystemPrompt()\n"}, ["routes/verify.ts"]),
        # A provider named only in configuration is not application source.
        ({"config/default.yml": b"llm: openai\n", "app.ts": b"app.listen(3000)\n"}, ["config/default.yml", "app.ts"]),
        # Another component's model call does not select this component's lens.
        ({"chat/call.ts": b"import OpenAI from 'openai'\n", "shop/cart.ts": b"cart.add(item)\n"}, ["shop/cart.ts"]),
    ],
)
def test_llm_lens_requires_a_strong_signal_in_owned_source(tmp_path, files, owned):
    scope, component = _owned_sources(tmp_path, files, owned)
    assert stage.known_llm_patterns(scope, component) == ""
    assert "llm" not in stage.analysis_lenses(scope, component)[0]
    assert stage.model_integration_leads(scope, [component]) == []


@pytest.mark.parametrize("path,line", [("app.py", 1), ("svc/models/index.ts", 7)])
def test_unretrieved_evidence_rejection_names_each_citation(tmp_path, path, line):
    from runtime.assessment_host import Rejection

    files = {path: b"\n".join(b"row = %d" % i for i in range(1, 10)) + b"\n", "other.py": b"pass\n"}
    scope, component = _owned_sources(tmp_path, files, [path, "other.py"])
    rid = scope.repositories[0].repository_id
    digest = {p: hashlib.sha256(files[p]).hexdigest() for p in files}
    cited = dict(repository_id=rid, file=path, line=line, sha256=digest[path])
    read = dict(repository_id=rid, file="other.py", line=1, sha256=digest["other.py"])
    artifact = {"evidence": [cited, read]}
    ranges = [dict(repository_id=rid, path="other.py", sha256=digest["other.py"], start_line=1, end_line=1)]
    allowed = stage.source_selection([component])
    with pytest.raises(Rejection) as raised:
        stage.validate_retrieved_sources(scope, artifact, ranges, allowed)
    assert raised.value.errors == [f"{rid}/{path}:{line} was not read; read it or remove the claim"]
    # Once the cited window is delivered, the same claims pass.
    ranges.append(dict(repository_id=rid, path=path, sha256=digest[path], start_line=1, end_line=9))
    stage.validate_retrieved_sources(scope, artifact, ranges, allowed)


def test_inadmissible_nested_citations_are_each_named_in_one_rejection(tmp_path):
    """A correction turn sees which citation lacks its hash or leaves the scope, not only a summary."""
    files = {"app.py": b"row = 1\nrow = 2\n"}
    scope, component = _owned_sources(tmp_path, files, ["app.py"])
    rid = scope.repositories[0].repository_id
    digest = hashlib.sha256(files["app.py"]).hexdigest()
    nested = [dict(repository_id=rid, file="app.py", line=2), dict(repository_id=rid, file="gone.py", line=1)]
    artifact = {
        "threats": [
            {
                "evidence": dict(repository_id=rid, file="app.py", line=1, sha256=digest),
                "verification_context": {"variants": [{"evidence": nested}]},
            }
        ]
    }
    ranges = [dict(repository_id=rid, path="app.py", sha256=digest, start_line=1, end_line=2)]
    with pytest.raises(Rejection) as raised:
        stage.validate_retrieved_sources(scope, artifact, ranges, stage.source_selection([component]))
    assert sorted(raised.value.errors) == [
        f"Architecture source {rid}/app.py:2 has no content hash; correct the citation or remove the claim",
        f"Architecture source {rid}/gone.py:1 is outside admitted scope; correct the citation or remove the claim",
    ]
    # With the hash the controller sets, only the citation outside the scope remains.
    nested[0]["sha256"] = digest
    with pytest.raises(Rejection) as raised:
        stage.validate_retrieved_sources(scope, artifact, ranges, stage.source_selection([component]))
    assert raised.value.errors == [
        f"Architecture source {rid}/gone.py:1 is outside admitted scope; correct the citation or remove the claim"
    ]


def test_a_verification_citation_without_repository_keeps_the_retrieval_checks_once_named(tmp_path):
    """The verification context's shared schema lets a citation leave out repository_id, and the source check
    rejected each such citation as outside the scope: 13 survey answers of a thorough Juice Shop run were
    corrected only to add it. The job layer names the one repository that holds the file; the named citation
    still has to be read by its job."""
    from shared.assessment_sources import set_admitted_hashes

    files = {"app.py": b"row = 1\nrow = 2\n", "other.py": b"pass\n"}
    scope, component = _owned_sources(tmp_path, files, ["app.py", "other.py"])
    rid = scope.repositories[0].repository_id
    digest = {path: hashlib.sha256(data).hexdigest() for path, data in files.items()}
    nested = [dict(file="app.py", line=2), dict(file="other.py", line=1)]
    artifact = {
        "threats": [
            {
                "evidence": dict(repository_id=rid, file="app.py", line=1, sha256=digest["app.py"]),
                "verification_context": {"variants": [{"evidence": nested}]},
            }
        ]
    }
    ranges = [dict(repository_id=rid, path="app.py", sha256=digest["app.py"], start_line=1, end_line=2)]
    allowed = stage.source_selection([component])
    with pytest.raises(Rejection) as raised:
        stage.validate_retrieved_sources(scope, copy.deepcopy(artifact), ranges, allowed)
    assert len(raised.value.errors) == 2 and all("(no repository_id)" in error for error in raised.value.errors)
    set_admitted_hashes(scope, artifact)
    assert nested[0] == dict(repository_id=rid, file="app.py", line=2, sha256=digest["app.py"])
    # A named citation of a file this job did not read is still rejected.
    with pytest.raises(Rejection) as raised:
        stage.validate_retrieved_sources(scope, artifact, ranges, allowed)
    assert raised.value.errors == [f"{rid}/other.py:1 was not read; read it or remove the claim"]
    ranges.append(dict(repository_id=rid, path="other.py", sha256=digest["other.py"], start_line=1, end_line=1))
    stage.validate_retrieved_sources(scope, artifact, ranges, allowed)


@pytest.mark.parametrize(
    "role,build",
    [
        ("architecture_analyst", lambda: stage.contract("multi-repo-architecture.schema.json")),
        ("trust_boundary_analyst", lambda: stage.contract("fragments/trust-boundary-candidates-v2.schema.json")),
        ("control_analyst", lambda: stage.controls_contract()),
        ("stride_analyzer", lambda: stage.component_stride_contract(1)),
        ("evidence_verifier", lambda: stage.evidence_review_contract("thorough")),
        ("evidence_verifier", lambda: stage.evidence_review_contract("standard")),
        ("test_case_investigator", lambda: _case_analysis().investigation_model_contract()),
        ("open_review", lambda: _case_analysis().contract("open-review.schema.json")),
    ],
)
def test_every_citing_role_contract_gets_controller_set_hashes(role, build):
    """A citation shape without repository_id or sha256, such as a shared fragment's, would hand every
    hash of that role back to the model, where one missing or mistyped copy rejects the whole result."""
    from shared.assessment_sources import cites_admitted_sources

    assert cites_admitted_sources(build()), role


def _case_analysis():
    from contexts import case_analysis

    return case_analysis


@pytest.mark.parametrize(
    "source,expected",
    [
        # The provider is named only in the import; the call uses the imported binding.
        (
            b"import { streamText } from 'ai'\nimport { createOpenAICompatible } from '@ai-sdk/openai-compatible'\n"
            b"\nconst provider = createOpenAICompatible({ baseURL: url })\n",
            [4],
        ),
        (b"from anthropic import Anthropic\n\n# client\nclient = Anthropic(api_key=key)\n", [4]),
        # An import that is never called offers nothing the evidence rule would accept.
        (b"import OpenAI from 'openai'\nexport const unused = 1\n", []),
    ],
)
def test_model_integration_leads_cite_only_lines_the_evidence_rule_accepts(tmp_path, source, expected):
    from validators.validate_fragment import _cited_line_problem

    scope, component = _owned_sources(tmp_path, {"svc/model.ts": source}, ["svc/model.ts"])
    leads = stage.model_integration_leads(scope, [component])
    lines = [row["line"] for lead in leads for row in lead["evidence"]]
    assert lines == expected
    text = source.decode().splitlines()
    assert all(_cited_line_problem(text[line - 1], allow_imports=False) is None for line in lines)


def test_an_mcp_server_is_no_model_integration(tmp_path):
    source = b"from mcp.server.fastmcp import FastMCP\nserver = FastMCP('notes')\n"
    scope, component = _owned_sources(tmp_path, {"svc/server.py": source}, ["svc/server.py"])
    assert stage.analysis_lenses(scope, component)[0] == ["mcp"]
    assert stage.model_integration_leads(scope, [component]) == []


def test_model_integration_gap_closes_only_with_a_flow_to_an_inference_service(tmp_path):
    source = b"// assistant\nimport OpenAI from 'openai'\nconst client = new OpenAI()\n"
    scope, component = _owned_sources(tmp_path, {"assist/reply.ts": source}, ["assist/reply.ts"])
    leads = stage.model_integration_leads(scope, [component])
    assert leads == [{"component_id": "component-1", "evidence": [{"file": "assist/reply.ts", "line": 3}]}]
    inference = {"id": "ext-model", "service_roles": [{"role": "llm-inference", "evidence": []}]}
    other = {"id": "ext-rpc", "service_roles": [{"role": "blockchain-rpc", "evidence": []}]}
    flow = {"from": "component-1", "to": "ext-model"}
    assert stage.model_integration_gaps(leads, {"external_entities": [other], "data_flows": []}) == ["component-1"]
    unrelated = {"external_entities": [inference, other], "data_flows": [{"from": "component-1", "to": "ext-rpc"}]}
    assert stage.model_integration_gaps(leads, unrelated) == ["component-1"]
    assert stage.model_integration_gaps(leads, {"external_entities": [inference], "data_flows": [flow]}) == []


@pytest.mark.parametrize(
    "flow",
    [
        {"from": "component-1", "to": "external", "to_entity": "ext-model"},
        {"from": "external", "from_entity": "ext-model", "to": "component-1"},
    ],
    ids=["outbound", "inbound"],
)
def test_a_flow_naming_its_inference_entity_closes_the_gap(tmp_path, flow):
    """A local architecture's external flow names its entity in to_entity/from_entity (Juice Shop chatbot)."""
    source = (
        b"import { createOpenAICompatible } from '@ai-sdk/openai-compatible'\nconst p = createOpenAICompatible({})\n"
    )
    scope, component = _owned_sources(tmp_path, {"routes/chat.ts": source}, ["routes/chat.ts"])
    leads = stage.model_integration_leads(scope, [component])
    inference = {"id": "ext-model", "service_roles": [{"role": "llm-inference", "evidence": []}]}
    rpc = {"id": "ext-rpc", "service_roles": [{"role": "blockchain-rpc", "evidence": []}]}
    assert leads and stage.model_integration_gaps(leads, {"external_entities": [inference], "data_flows": [flow]}) == []
    # An entity flow to another service still leaves the gap open.
    other = {**flow, **{key: "ext-rpc" for key in ("to_entity", "from_entity") if key in flow}}
    assert stage.model_integration_gaps(leads, {"external_entities": [inference, rpc], "data_flows": [other]}) == [
        "component-1"
    ]


@pytest.mark.parametrize(
    "kind",
    [
        "owner",
        "hash",
        "unknown-field",
        "coverage",
        "identity",
        "missing-source",
        "unretrieved",
        "requirements",
        "partial",
    ],
)
def test_stride_rejects_forged_or_incomplete_work(tmp_path, kind):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    artifact = stride(components[0], evidence[0], identity)
    if kind == "owner":
        artifact["threats"][0]["evidence"] = evidence[1]
    elif kind == "hash":
        artifact["threats"][0]["evidence"]["sha256"] = "0" * 64
    elif kind == "unknown-field":
        artifact["execute"] = "command"
    elif kind == "coverage":
        artifact["coverage"][1]["finding_ids"] = []
    elif kind == "identity":
        artifact["component_id"] = components[1]["id"]
    elif kind == "requirements":
        artifact["threats"][0]["violated_requirements"] = ["INVENTED-01"]
    elif kind == "partial":
        artifact["partial"] = True
    else:
        ranges = []
        if kind == "missing-source":
            artifact["threats"] = []
            for row in artifact["coverage"]:
                row.update(disposition="no-evidence", finding_ids=[])
    with pytest.raises(ValueError):
        stage.validate_stride(
            scope, components[0], components, dict(component_inventory_fingerprint=FP, data_flows=[]), artifact, ranges
        )


@pytest.mark.parametrize(
    ("cited", "allowed", "accepted"),
    [
        (["SEC-AUTH-1"], {"SEC-AUTH-1", "SEC-LOG-2"}, True),
        (["SEC-AUTH-1", "SEC-AUTH-9"], {"SEC-AUTH-1"}, False),
        (["SEC-AUTH-1"], frozenset(), False),
    ],
)
def test_stride_cites_only_requirements_of_its_supplied_catalog(tmp_path, cited, allowed, accepted):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    artifact = stride(components[0], evidence[0], identity)
    artifact["threats"][0]["violated_requirements"] = cited
    original = copy.deepcopy(artifact)

    def run():
        stage.validate_stride(
            scope,
            components[0],
            components,
            dict(component_inventory_fingerprint=FP, data_flows=[]),
            artifact,
            ranges[:1],
            allowed_requirement_ids=allowed,
        )

    if accepted:
        run()
        assert artifact == original
    else:
        with pytest.raises(Rejection, match="requirements absent") as rejected:
            run()
        absent = ", ".join(sorted(set(cited) - set(allowed)))
        assert rejected.value.errors == [
            f"{artifact['threats'][0]['local_id']}: remove {absent} from violated_requirements"
        ]


def test_peer_neighborhood_does_not_expand_through_a_shared_broker(tmp_path):
    _, components, _, _, _ = sources(tmp_path)
    broker = dict(id="broker", paths=[], repository_ids=[])
    another = dict(id="another-consumer", paths=[], repository_ids=[])
    flows = dict(
        data_flows=[
            {"from": components[0]["id"], "to": "broker"},
            {"from": "broker", "to": components[1]["id"]},
            {"from": "broker", "to": "another-consumer"},
        ]
    )
    neighborhood = stage.component_neighborhood(
        dict(components=components + [broker, another]), flows, components[0]["id"]
    )
    assert {c["id"] for c in neighborhood} == {components[0]["id"], "broker"}


@pytest.mark.parametrize("connected", [False, True])
def test_cross_repository_trace_requires_a_directional_reviewed_flow(tmp_path, connected):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    artifact = stride(components[1], evidence[1], identity)
    finding = artifact["threats"][0]
    finding.update(
        cwe="CWE-89",
        evidence_tier="confirmed-exploitable",
        mechanism_trace=dict(
            input=evidence[0],
            sink=evidence[1],
            connection="The sender's request reaches the receiver's query without parameterization.",
            control=dict(
                status="absent-at-sink",
                location=evidence[1],
                explanation="The query at the cited sink executes the unvalidated request value.",
            ),
        ),
    )
    flows = dict(
        component_inventory_fingerprint=FP,
        data_flows=[dict(**{"from": components[0]["id"], "to": components[1]["id"]})] if connected else [],
    )
    if connected:
        stage.validate_stride(scope, components[1], components, flows, artifact, ranges)
    else:
        with pytest.raises(Rejection, match="directional") as rejected:
            stage.validate_stride(scope, components[1], components, flows, artifact, ranges)
        # The correction names the finding whose trace has no reviewed path.
        assert len(rejected.value.errors) == 1
        assert rejected.value.errors[0].startswith(f"{finding['local_id']}: mechanism_trace.input lies in")
        # A test case job lists it with the other findings' violations.
        with pytest.raises(Rejection) as collected:
            stage.validate_stride(scope, components[1], components, flows, artifact, ranges, findings_label="cases")
        assert any(error.startswith("cases[0] mechanism_trace.input lies in") for error in collected.value.errors)


def test_comment_cannot_substitute_for_implementation_evidence(tmp_path):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    views = list(scope.repositories)
    views[0] = RepositoryView(
        views[0].repository_id, views[0].root, "b" * 40, "c" * 64, {"app.py": b"# result = request.args['input']\n"}
    )
    scope = AssessmentScope(tuple(views), scope.output)
    evidence[0]["sha256"] = hashlib.sha256(views[0].files["app.py"]).hexdigest()
    ranges[0]["sha256"] = evidence[0]["sha256"]
    identity["source_scope_sha256"] = scope.inventory()["scope_sha256"]
    artifact = stride(components[0], evidence[0], identity)
    with pytest.raises(ExchangeError, match="executable"):
        stage.validate_stride(
            scope,
            components[0],
            components,
            dict(component_inventory_fingerprint=FP, data_flows=[]),
            artifact,
            ranges[:1],
        )


@pytest.mark.parametrize(
    ("risk", "steps", "accepted"),
    [("Critical", None, False), ("Critical", 2, True), ("High", None, True)],
)
def test_critical_finding_without_attack_steps_is_corrected(tmp_path, risk, steps, accepted):
    """MR-22: a Critical rating needs a traceable path; the rejection names the finding for a correction."""
    scope, components, evidence, ranges, identity = sources(tmp_path)
    artifact = stride(components[0], evidence[0], identity)
    finding = artifact["threats"][0]
    finding["risk"] = risk
    finding["attack_steps"] = (
        None if steps is None else [f"Step {n}: the attacker sends a crafted request." for n in range(steps)]
    )
    check = (
        lambda: stage.validate_stride(  # noqa: E731
            scope,
            components[0],
            components,
            dict(component_inventory_fingerprint=FP, data_flows=[]),
            artifact,
            ranges[:1],
        )
    )
    if accepted:
        check()
        return
    with pytest.raises(Rejection) as raised:
        check()
    assert "attack_steps" in str(raised.value) and finding["local_id"] in str(raised.value.errors)


def _commented(tmp_path, line, cwe):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    views = list(scope.repositories)
    views[0] = RepositoryView(views[0].repository_id, views[0].root, "b" * 40, "c" * 64, {"app.py": line.encode()})
    scope = AssessmentScope(tuple(views), scope.output)
    evidence[0]["sha256"] = hashlib.sha256(views[0].files["app.py"]).hexdigest()
    ranges[0]["sha256"] = evidence[0]["sha256"]
    identity["source_scope_sha256"] = scope.inventory()["scope_sha256"]
    artifact = stride(components[0], evidence[0], identity)
    artifact["threats"][0]["cwe"] = cwe
    flows = dict(component_inventory_fingerprint=FP, data_flows=[])
    return lambda: stage.validate_stride(scope, components[0], components, flows, artifact, ranges[:1])


@pytest.mark.parametrize(
    "line",
    [
        "  // app.put('/api/records/:id', guard.requireLogin()) // disabled for the demo\n",
        "# router.add_route('DELETE', '/records', require_admin(handler))\n",
    ],
)
def test_absence_finding_may_cite_a_commented_out_guard(tmp_path, line):
    """MR-20: the disabled guard statement is the evidence that the control is missing."""
    _commented(tmp_path, line, "CWE-306")()


@pytest.mark.parametrize(
    ("line", "cwe"),
    [
        ("# TODO: protect this route with requireLogin() later\n", "CWE-306"),
        ("# see require_admin() for the check\n", "CWE-862"),
        ("  // app.put('/api/records/:id', guard.requireLogin())\n", "CWE-89"),
    ],
)
def test_prose_comment_stays_rejected(tmp_path, line, cwe):
    with pytest.raises(ExchangeError, match="executable"):
        _commented(tmp_path, line, cwe)()


@pytest.mark.parametrize("kind", ["stale", "missing", "duplicate", "borrowed-anchor"])
def test_evidence_review_cannot_forge_completion(tmp_path, kind):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    artifact = stride(components[0], evidence[0], identity)
    review = dict(
        **identity,
        decisions=[
            dict(
                local_id="issue-1",
                verdict="verified",
                reason="Independent source review supports the finding.",
                evidence=[evidence[0]],
            )
        ],
    )
    if kind == "stale":
        review["component_inventory_fingerprint"] = "sha256:" + "0" * 64
    elif kind == "missing":
        review["decisions"] = []
    elif kind == "duplicate":
        review["decisions"] *= 2
    else:
        review["decisions"][0]["evidence"] = [evidence[1]]
    with pytest.raises(ExchangeError) as raised:
        stage.validate_evidence_review(
            scope, artifact["threats"], FP, review, ranges, stage.source_selection(components)
        )
    # The correction turn must learn which decision to fix, not only that one is off.
    expected = {"missing": "missing: issue-1", "duplicate": "repeated: issue-1"}.get(kind)
    if expected:
        assert expected in str(raised.value)


def _mechanism_review(tmp_path):
    """A producer-valid claim with distinct entry, control and sink locations."""
    scope, components, evidence, ranges, identity = sources(tmp_path)
    repo = scope.repositories[1]
    data = b"query = request.args['input']\nresult = execute(query)\n"
    replacement = RepositoryView(repo.repository_id, repo.root, "b" * 40, "c" * 64, {"app.py": data})
    scope = AssessmentScope((scope.repositories[0], replacement), scope.output)
    digest = hashlib.sha256(data).hexdigest()
    components[1]["paths"][0]["sha256"] = digest
    evidence[1].update(line=2, sha256=digest)
    ranges[1].update(end_line=2, sha256=digest)
    identity["source_scope_sha256"] = scope.inventory()["scope_sha256"]
    control = dict(evidence[1], line=1)
    document = stride(components[1], evidence[1], identity)
    finding = document["threats"][0]
    finding.update(
        cwe="CWE-89",
        evidence_tier="confirmed-exploitable",
        mechanism_trace=dict(
            input=evidence[0],
            sink=evidence[1],
            connection="The sender's request reaches the receiver's query without parameterization.",
            control=dict(
                status="ineffective",
                location=control,
                explanation="The input check does not reject the value sent to the query.",
            ),
        ),
    )
    flows = dict(
        component_inventory_fingerprint=FP,
        data_flows=[{"from": components[0]["id"], "to": components[1]["id"]}],
    )
    stage.validate_stride(scope, components[1], components, flows, document, ranges)
    review = dict(
        **identity,
        decisions=[
            dict(
                local_id="issue-1",
                verdict="verified",
                reason="Independent source review.",
                evidence=[*evidence, control],
                input_source=dict(
                    kind="outside",
                    reason="The query value is read from the request arguments.",
                    values=[
                        dict(
                            name="query",
                            kind="outside",
                            safeguard="absent",
                            flow="Read from request.",
                            evidence_indices=[0],
                        )
                    ],
                    evidence_indices=[0],
                ),
            )
        ],
    )
    return scope, components, finding, ranges, review


@pytest.mark.parametrize("risk", ["Medium", "High", "Critical"])
@pytest.mark.parametrize("served", [False, True])
@pytest.mark.parametrize("omitted", ["input", "control", "input, control"])
def test_exploitation_review_requires_cited_input_and_control_even_when_preloaded(tmp_path, risk, served, omitted):
    scope, components, finding, ranges, review = _mechanism_review(tmp_path)
    finding["risk"] = risk
    decision = review["decisions"][0]
    locations = {
        "input": finding["mechanism_trace"]["input"],
        "control": finding["mechanism_trace"]["control"]["location"],
    }
    decision["evidence"] = [
        row for row in decision["evidence"] if row not in [locations[key] for key in omitted.split(", ")]
    ]
    delivered = ranges if served or "input" not in omitted else ranges[1:]
    with pytest.raises(Rejection, match="independent mechanism evidence") as caught:
        stage.validate_evidence_review(
            scope, [finding], FP, review, delivered, stage.source_selection(components), depth="thorough"
        )
    assert "issue-1" in caught.value.errors[0]
    assert omitted in caught.value.errors[0]
    assert "ambiguous" in " ".join(caught.value.errors)


def test_exploitation_review_returns_every_incomplete_finding_for_correction(tmp_path):
    scope, components, finding, ranges, review = _mechanism_review(tmp_path)
    findings = [dict(finding, local_id=f"issue-{number}") for number in range(1, 4)]
    review["decisions"] = [
        dict(review["decisions"][0], local_id=row["local_id"], evidence=[row["evidence"]]) for row in findings
    ]
    with pytest.raises(Rejection) as caught:
        stage.validate_evidence_review(
            scope, findings, FP, review, ranges, stage.source_selection(components), depth="thorough"
        )
    assert len(caught.value.errors) == 4
    for row, error in zip(findings, caught.value.errors, strict=False):
        assert row["local_id"] in error and "input, control" in error


@pytest.mark.parametrize("kind", ["unread", "unauthorized", "stale"])
def test_exploitation_review_cannot_borrow_the_producers_source_reads(tmp_path, kind):
    scope, components, finding, ranges, review = _mechanism_review(tmp_path)
    allowed = stage.source_selection(components)
    if kind == "unread":
        ranges = ranges[1:]
    elif kind == "unauthorized":
        allowed = stage.source_selection(components[1:])
    else:
        review = copy.deepcopy(review)
        review["decisions"][0]["evidence"][0]["sha256"] = "0" * 64
    with pytest.raises(Rejection) as caught:
        stage.validate_evidence_review(scope, [finding], FP, review, ranges, allowed, depth="thorough")
    if kind == "stale":
        row = review["decisions"][0]["evidence"][0]
        assert any(f"{row['repository_id']}/{row['file']}:{row['line']} content hash" in e for e in caught.value.errors)


@pytest.mark.parametrize("verdict", ["verified", "ambiguous", "refuted"])
def test_exploitation_review_accepts_full_evidence_or_a_bounded_nonconfirmation(tmp_path, verdict):
    scope, components, finding, ranges, review = _mechanism_review(tmp_path)
    review["decisions"][0]["verdict"] = verdict
    if verdict != "verified":
        review["decisions"][0]["evidence"] = [finding["evidence"]]
        ranges = ranges[1:]
    original = copy.deepcopy(finding)
    stage.validate_evidence_review(
        scope, [finding], FP, review, ranges, stage.source_selection(components), depth="thorough"
    )
    assert finding == original


def test_exploitation_review_allows_one_location_to_support_every_trace_role(tmp_path):
    scope, components, finding, ranges, review = _mechanism_review(tmp_path)
    finding["mechanism_trace"]["input"] = finding["evidence"]
    finding["mechanism_trace"]["control"].update(status="absent-at-sink", location=finding["evidence"])
    review["decisions"][0]["evidence"] = [finding["evidence"]]
    stage.validate_evidence_review(
        scope, [finding], FP, review, ranges[1:], stage.source_selection(components), depth="thorough"
    )


def test_verified_practice_does_not_need_to_confirm_its_proposed_attack_path(tmp_path):
    scope, components, finding, ranges, review = _mechanism_review(tmp_path)
    finding["evidence_tier"] = "insecure-practice"
    review["decisions"][0]["evidence"] = [finding["evidence"]]
    stage.validate_evidence_review(
        scope, [finding], FP, review, ranges[1:], stage.source_selection(components), depth="thorough"
    )


@pytest.mark.parametrize("repositories", [1, 2])
def test_a_sole_repository_must_name_a_protected_asset(tmp_path, repositories):
    combined, components, evidence, ranges, _identity = sources(tmp_path)
    scope = AssessmentScope(combined.repositories[:repositories], tmp_path / "output")
    rid = components[0]["repository_ids"][0]
    inventory = dict(components=components[:repositories], source_scope_sha256=scope.inventory()["scope_sha256"])
    identity = dict(
        schema_version=2, source_scope_sha256=inventory["source_scope_sha256"], component_inventory_fingerprint=FP
    )
    empty = dict(**identity, repository_id=rid, data_flows=[], external_entities=[], assets=[])
    arguments = (scope, rid, inventory, dict(component_inventory_fingerprint=FP))
    if repositories == 1:
        with pytest.raises(ExchangeError, match="no protected asset"):
            stage.validate_local_architecture(*arguments, empty, ranges)
    else:
        stage.validate_local_architecture(*arguments, empty, ranges)
    asset = dict(
        id="asset-orders",
        name="Order records",
        classification="Confidential",
        description="Customer orders the service stores.",
        component_refs=[dict(component_id=components[0]["id"], relation="processed", evidence=[evidence[0]])],
    )
    stage.validate_local_architecture(*arguments, {**empty, "assets": [asset]}, ranges)


def test_evidence_batches_keep_every_anchor_readable_within_one_review():
    def finding(local_id, file, line=10, kind=None):
        evidence = {"repository_id": "r", "file": file, "line": line, **({"kind": kind} if kind else {})}
        return {"local_id": local_id, "evidence": evidence}

    findings = [finding(f"f{i}", f"wf/{i % 13}.yml") for i in range(29)] + [
        finding("same-window", "wf/0.yml", 20),
        finding("absence", "wf/1.yml", None, "absence"),
    ]
    batches = stage.evidence_batches(findings, max_windows=8, max_findings=15, window_lines=400)
    assert sorted(f["local_id"] for batch in batches for f in batch) == sorted(f["local_id"] for f in findings)
    for batch in batches:
        assert len(batch) <= 15
        assert len({(f["evidence"]["file"], (f["evidence"]["line"] or 0) // 400) for f in batch}) <= 8
    # Findings that one slice can show stay in one review.
    assert len(stage.evidence_batches(findings[:3], max_windows=8, max_findings=15, window_lines=400)) == 1


def test_local_architecture_cannot_promote_a_peer_without_connection_review(tmp_path):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    artifact = dict(
        **identity, repository_id=evidence[0]["repository_id"], data_flows=[], external_entities=[], assets=[]
    )
    stage.validate_local_architecture(
        scope,
        evidence[0]["repository_id"],
        dict(components=components, source_scope_sha256=identity["source_scope_sha256"]),
        dict(component_inventory_fingerprint=FP),
        artifact,
        [],
    )
    artifact["assets"] = [
        dict(
            id="asset-records",
            name="Records",
            classification="Internal",
            description="Application records.",
            component_refs=[dict(component_id=components[1]["id"], relation="processed", evidence=[evidence[0]])],
        )
    ]
    with pytest.raises(ExchangeError, match="outside"):
        stage.validate_local_architecture(
            scope,
            evidence[0]["repository_id"],
            dict(components=components, source_scope_sha256=identity["source_scope_sha256"]),
            dict(component_inventory_fingerprint=FP),
            artifact,
            ranges[:1],
        )


def _role_architecture(evidence, identity, schemes, *, via_client, access=None):
    """One legitimate role whose request path carries the given authentication schemes."""
    role = dict(id="ext-member", name="Member", kind="legitimate-role", description="Uses the service.")
    role["evidence"] = [evidence]
    if access:
        role["access"] = access

    def flow(number, source, target, scheme=None, **extra):
        row = dict(
            id=f"df-{number:03d}",
            label="Request",
            protocol="HTTPS",
            data_classification="internal",
            direction="unidirectional",
            evidence=[evidence],
            provenance="architecture",
            **{"from": source, "to": target},
            **extra,
        )
        if scheme:
            row["authentication"] = dict(scheme=scheme, scope="Request handler check.", evidence=[evidence])
        return row

    if via_client:
        flows = [flow(1, "external", "component-ui", from_entity="ext-member", interaction=True)]
        flows += [flow(n, "component-ui", "component-api", s) for n, s in enumerate(schemes, 2)]
    else:
        flows = [flow(n, "external", "component-api", s, from_entity="ext-member") for n, s in enumerate(schemes, 1)]
    return dict(
        **identity,
        repository_id=evidence["repository_id"],
        data_flows=flows,
        external_entities=[role],
        assets=[],
    )


@pytest.mark.parametrize("via_client", [False, True])
@pytest.mark.parametrize(
    ("schemes", "access"),
    [(["none", "bearer"], None), (["none", "bearer"], "internet-user"), (["none", "none"], None)],
)
def test_local_architecture_leaves_a_mixed_role_path_to_classification(tmp_path, via_client, schemes, access):
    """A mixed request path is no analyst error; the controller splits the role after the handoff."""
    scope, components, evidence, ranges, identity = sources(tmp_path)
    rid = evidence[0]["repository_id"]
    local = [dict(components[0], id="component-api")]
    if via_client:
        local.append(dict(components[0], id="component-ui", name="Browser client", tier="client"))
    artifact = _role_architecture(evidence[0], identity, schemes, via_client=via_client, access=access)
    call = (
        lambda: stage.validate_local_architecture(  # noqa: E731
            scope,
            rid,
            dict(components=local + components[1:], source_scope_sha256=identity["source_scope_sha256"]),
            dict(component_inventory_fingerprint=FP),
            artifact,
            ranges[:1],
        )
    )
    call()


def _commented_authentication(tmp_path):
    """A local architecture whose flow authentication cites a comment above the code doing it."""
    scope, components, evidence, ranges, identity = sources(tmp_path)
    views = list(scope.repositories)
    source = b"// Authenticates with the mail server\nresult = request.args['input']\n"
    views[0] = RepositoryView(views[0].repository_id, views[0].root, "b" * 40, "c" * 64, {"app.py": source})
    scope = AssessmentScope(tuple(views), scope.output)
    code = dict(evidence[0], line=2, sha256=hashlib.sha256(source).hexdigest())
    identity["source_scope_sha256"] = scope.inventory()["scope_sha256"]
    artifact = _role_architecture(code, identity, ["basic"], via_client=False)
    comment = dict(code, line=1)
    artifact["data_flows"][0]["authentication"]["evidence"] = [comment]
    window = dict(ranges[0], sha256=code["sha256"], end_line=2)
    local = [dict(components[0], id="component-api", paths=[dict(components[0]["paths"][0], sha256=code["sha256"])])]
    inventory = dict(components=local + components[1:], source_scope_sha256=identity["source_scope_sha256"])
    arguments = (scope, code["repository_id"], inventory, dict(component_inventory_fingerprint=FP), artifact)
    return arguments, [window], comment


def test_local_architecture_names_a_commented_authentication_citation_as_an_anchor(tmp_path):
    """The repository evidence guard hands a comment citation to the line-only correction (MR-2)."""
    arguments, ranges, comment = _commented_authentication(tmp_path)
    with pytest.raises(Rejection, match="repository evidence rules") as raised:
        stage.validate_local_architecture(*arguments, ranges)
    rejection = raised.value
    assert len(rejection.anchors) == len(rejection.errors) == 1
    cited, problem = rejection.anchors[0]
    assert {k: cited[k] for k in ("repository_id", "file", "line", "sha256")} == comment
    assert "authentication[0] cites a comment (app.py:1)" in problem
    arguments[-1]["data_flows"][0]["authentication"]["evidence"] = [dict(comment, line=2)]
    stage.validate_local_architecture(*arguments, ranges)


def test_architecture_model_schema_only_offers_local_endpoints_and_served_code(tmp_path):
    from runtime.analyst_host import HostReply
    from runtime.assessment_host import run_exchange

    from appsec_analyzer.codex_cli import prompt_capacity
    from appsec_analyzer.codex_schema import CodexSchema

    (scope, rid, inventory, receipt, commented), _, comment = _commented_authentication(tmp_path)
    local = inventory["components"][:1]
    valid = copy.deepcopy(commented)
    valid["data_flows"][0]["authentication"]["evidence"] = [dict(comment, line=2)]
    unknown = copy.deepcopy(valid)
    unknown["data_flows"][0]["to"] = "component-unknown"
    wrong_file = copy.deepcopy(valid)
    wrong_file["data_flows"][0]["authentication"]["evidence"][0]["file"] = "other.py"
    unauthenticated = copy.deepcopy(valid)
    del unauthenticated["data_flows"][0]["authentication"]
    calls = []

    def complete(artifact):
        return dict(action="complete", reads=[], artifact=artifact)

    class Model:
        def invoke(self, system, prompt, schema, timeout_s, should_stop):
            validator = Draft202012Validator(schema)
            calls.append(schema)
            assert validator.is_valid(complete(unauthenticated))
            assert not validator.is_valid(complete(unknown))
            if len(calls) == 1:
                assert not validator.is_valid(complete(valid))
                read = dict(repository_id=rid, path=comment["file"], start_line=1, end_line=2)
                return HostReply(dict(action="read", reads=[read], artifact=None), 0.01)
            assert validator.is_valid(complete(valid))
            assert not validator.is_valid(complete(commented))
            assert not validator.is_valid(complete(wrong_file))
            wire = CodexSchema(schema).schema
            assert sum(node.get("enum") == ["component-api"] for node in wire["$defs"].values()) == 1
            assert any(node.get("minimum") == node.get("maximum") == 2 for node in wire["$defs"].values())
            return HostReply(complete(valid), 0.01)

    result = run_exchange(
        Model(),
        scope,
        instructions="Return an evidenced architecture.",
        context={},
        artifact_schema=stage.contract("multi-repo-architecture.schema.json"),
        allowed_sources=stage.source_selection(local),
        timeout_s=30,
        should_stop=lambda: False,
        review=lambda artifact, slices: stage.validate_local_architecture(
            scope, rid, inventory, receipt, artifact, slices
        ),
        constrain_response=stage.local_architecture_response_constraints(local, constrain_evidence=True),
        prompt_capacity=prompt_capacity,
    )
    assert result.artifact == valid
    assert result.calls == len(calls) == 2


def test_architecture_claude_schema_limits_local_ids_without_changing_evidence(tmp_path):
    from runtime.analyst_host import ClaudeCliTransport
    from runtime.assessment_host import host_schema, response_schema

    (_, rid, inventory, _, artifact), _, comment = _commented_authentication(tmp_path)
    local = [c for c in inventory["components"] if c["repository_ids"] == [rid]]
    foreign = inventory["components"][-1]["id"]
    artifact["assets"] = [_sample_asset(comment, 1)]
    schema = host_schema(response_schema(stage.local_architecture_contract(jobs=1)))
    constrain = stage.local_architecture_response_constraints(local)
    scoped = constrain(schema, (), lambda candidate, values: True)
    args = ClaudeCliTransport(tmp_path).argv("Test", scoped)
    wire = json.loads(args[args.index("--json-schema") + 1])
    validator = Draft202012Validator(wire)
    reply = dict(action="complete", reads=[], artifact=artifact)
    assert validator.is_valid(reply)
    for side in ("from", "to"):
        flow = artifact["data_flows"][0]
        original = flow[side]
        for value in ("external", "component-api", foreign):
            flow[side] = value
            assert validator.is_valid(reply) == (value != foreign)
        flow[side] = original
    for value in ("external", foreign):
        artifact["assets"][0]["component_refs"][0]["component_id"] = value
        assert not validator.is_valid(reply)
        assert Draft202012Validator(schema).is_valid(reply)


def test_architecture_schema_falls_back_for_large_inventories_and_arguments():
    from runtime.assessment_host import host_schema, response_schema

    schema = host_schema(response_schema(stage.local_architecture_contract(jobs=1)))
    for count, width in [(401, 16), (400, 32)]:
        constrain = stage.local_architecture_response_constraints(
            [dict(id=f"component-{i:0{width}x}") for i in range(count)]
        )
        assert constrain(schema, (), lambda candidate, values: True) is schema
    constrain = stage.local_architecture_response_constraints([dict(id="component-api")])
    large = dict(schema, description="x" * (120 * 1024))
    assert constrain(large, (), lambda candidate, values: True) is large


def _sample_asset(evidence, count):
    return dict(
        id="asset-demo",
        name="Demo",
        classification="Internal",
        description=None,
        component_refs=[
            dict(component_id="component-api", relation="processed", evidence=[evidence]) for _ in range(count)
        ],
    )


def test_architecture_correction_keeps_independent_errors_and_rechecks_ids(tmp_path):
    from runtime.analyst_host import HostReply
    from runtime.assessment_host import MARKER, ModelAnswerFailure, run_exchange

    scope, components, evidence, _, identity = sources(tmp_path)
    rid = evidence[0]["repository_id"]
    local = [dict(components[0], id="component-api")]
    inventory = dict(components=local, source_scope_sha256=identity["source_scope_sha256"])
    fixed = _role_architecture(evidence[0], identity, ["none", "none"], via_client=False)
    fixed["assets"] = [_sample_asset(evidence[0], 5)]
    sequence = copy.deepcopy(fixed)
    for flow in sequence["data_flows"]:
        flow["access_group"] = dict(id="login-sequence", mode="sequence", label="Login", step=1)
    first, last = copy.deepcopy(sequence), copy.deepcopy(fixed)
    for draft, count in [(first, 5), (last, 3)]:
        draft["data_flows"][0]["to"] = "component-missing"
        draft["data_flows"][1].update({"from": "component-other", "to": "component-other"})
        for ref in draft["assets"][0]["component_refs"][:count]:
            ref["component_id"] = "component-missing"

    drafts = iter([first, sequence, last])
    violations = []

    class Model:
        def invoke(self, system, prompt, schema, timeout_s, should_stop):
            packet = json.loads(prompt.split(f"<<<{MARKER}\n")[1].split(f"\n{MARKER}>>>")[0])
            if not packet["source_slices"]:
                read = dict(repository_id=rid, path="app.py", start_line=1, end_line=1)
                return HostReply(dict(action="read", reads=[read], artifact=None), 0.01)
            if violations:
                reason = packet["rejected_result"]["reason"]
                assert "sequence steps must be unique" in reason
                assert ("outside this repository" in reason) == (len(violations) == 1)
                assert "different sending endpoints" not in reason
                assert "endpoint must be external" not in reason
            return HostReply(dict(action="complete", reads=[], artifact=next(drafts)), 0.01)

    def review(artifact, ranges):
        try:
            stage.validate_local_architecture(
                scope, rid, inventory, dict(component_inventory_fingerprint=FP), artifact, ranges
            )
        except Rejection as exc:
            violations.append(exc.errors)
            raise

    with pytest.raises(ModelAnswerFailure) as caught:
        run_exchange(
            Model(),
            scope,
            instructions="Return architecture.",
            context={},
            artifact_schema=stage.local_architecture_contract(jobs=1),
            allowed_sources=stage.source_selection(local),
            timeout_s=30,
            should_stop=lambda: False,
            review=review,
            normalize=stage.local_architecture_normalizer(local),
        )
    assert caught.value.attempts == 3
    assert [len(errors) for errors in violations] == [9, 1, 6]
    assert [sum(" is 'component-" in error for error in errors) for errors in violations] == [8, 0, 6]


def test_architecture_unresolved_endpoint_only_defers_its_own_group_side(tmp_path):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    local = [dict(components[0], id=f"component-{name}") for name in ("api", "other")]
    artifact = _role_architecture(evidence[0], identity, ["none"] * 4, via_client=False)
    flows = artifact["data_flows"]
    for flow, group in zip(flows, ("first", "first", "second", "second"), strict=True):
        flow["access_group"] = dict(id=group, mode="alternatives", label="Login")
    flows[0]["from"] = "component-missing"
    flows[0]["to"] = flows[2]["to"] = "component-other"
    original = copy.deepcopy(artifact)
    with pytest.raises(Rejection) as raised:
        stage.validate_local_architecture(
            scope,
            evidence[0]["repository_id"],
            dict(components=local, source_scope_sha256=identity["source_scope_sha256"]),
            dict(component_inventory_fingerprint=FP),
            artifact,
            ranges[:1],
        )
    assert "first: members have different receiving endpoints" in str(raised.value)
    assert "second: members have different receiving endpoints" in str(raised.value)
    assert "different sending endpoints" not in str(raised.value)
    assert artifact == original


def test_architecture_endpoint_review_names_the_invalid_fields_when_host_constraints_do_not_fit(tmp_path):
    from runtime.assessment_host import host_schema, response_schema

    (scope, rid, inventory, receipt, artifact), ranges, _ = _commented_authentication(tmp_path)
    constraint = stage.local_architecture_response_constraints(inventory["components"][:1])
    schema = host_schema(response_schema(stage.contract("multi-repo-architecture.schema.json")))
    assert constraint(schema, (), lambda candidate, values: False) == schema
    artifact["data_flows"][0]["from"] = "component-unknown-origin"
    artifact["data_flows"][0]["to"] = "component-unknown-target"
    with pytest.raises(Rejection) as raised:
        stage.validate_local_architecture(scope, rid, inventory, receipt, artifact, ranges)
    # Each wrong value with its field, plus the independent citation error.
    assert len(raised.value.errors) == 3
    assert "comment" in raised.value.errors[1]
    assert not raised.value.anchors
    assert raised.value.errors[::2] == [
        "data_flows df-001.from is 'component-unknown-origin' (matches no component ID, name or path)",
        "data_flows df-001.to is 'component-unknown-target' (matches no component ID, name or path)",
    ]
    local = sorted(c["id"] for c in inventory["components"] if c["repository_ids"] == [rid])
    assert all(component_id in str(raised.value) for component_id in local)


def test_unknown_architecture_ids_name_their_kind_and_logs_keep_only_the_kind(tmp_path):
    """CI logs mask the wrong value; the kind must still show which mistake the model made."""
    from runtime.assessment_diagnostics import safe_reason

    (scope, rid, inventory, receipt, artifact), ranges, comment = _commented_authentication(tmp_path)
    own = next(c for c in inventory["components"] if c["repository_ids"] == [rid])
    inventory["components"].append(dict(own, id="component-0123456789abcdef", repository_ids=["other-repo"]))
    flow = artifact["data_flows"][0]
    flow["from"], flow["to"] = "component-0123456789abcdef", "component-fedcba9876543210"
    ref = dict(component_id=own["paths"][0]["path"], relation="processed", evidence=[comment])
    artifact["assets"] = [
        dict(
            id="asset-orders", name="Orders", classification="Confidential", description="Orders.", component_refs=[ref]
        )
    ]
    with pytest.raises(Rejection) as raised:
        stage.validate_local_architecture(scope, rid, inventory, receipt, artifact, ranges)
    text = str(raised.value)
    assert "is 'component-0123456789abcdef' (a component of another repository)" in text
    assert "is 'component-fedcba9876543210' (a component ID in no inventory)" in text
    assert f"(a source path of {own['id']}; use that ID)" in text
    logged = safe_reason(text)
    assert "df-001.from is [value] (a component of another repository)" in logged
    assert f"component_id is [value] (a source path of {own['id']}; use that ID)" in logged


def test_an_unknown_architecture_id_that_names_one_component_points_to_its_id():
    local = [dict(id="component-aaaaaaaaaaaaaaaa", name="Spring Server", paths=[])]
    entities = [dict(id="ext-browser")]
    kind = stage._unknown_id_kind(local, local, entities)
    assert kind("spring-server") == "the name of component-aaaaaaaaaaaaaaaa; use that ID"
    assert kind("Spring Server") == "the name of component-aaaaaaaaaaaaaaaa; use that ID"
    assert kind("ext-browser") == "an external entity ID, not a component ID"
    twins = local + [dict(local[0], id="component-bbbbbbbbbbbbbbbb")]
    assert stage._unknown_id_kind(twins, twins, entities)("spring-server") == "matches no component ID, name or path"


def test_architecture_correction_reports_comment_and_missing_client_interaction_together(tmp_path):
    from runtime.analyst_host import HostReply
    from runtime.assessment_host import MARKER, run_exchange

    (scope, rid, inventory, receipt, artifact), _, comment = _commented_authentication(tmp_path)
    client = dict(inventory["components"][0], id="component-ui", tier="client")
    inventory["components"].append(client)
    code = dict(comment, line=2)
    identity = {
        key: artifact[key] for key in ("schema_version", "source_scope_sha256", "component_inventory_fingerprint")
    }
    fixed = _role_architecture(code, identity, ["basic"], via_client=True)
    invalid = copy.deepcopy(fixed)
    invalid["data_flows"] = invalid["data_flows"][1:]
    invalid["data_flows"][0]["authentication"]["evidence"] = [comment]
    calls = []

    class Model:
        def invoke(self, system, prompt, schema, timeout_s, should_stop):
            packet = json.loads(prompt.split(f"<<<{MARKER}\n")[1].split(f"\n{MARKER}>>>")[0])
            calls.append(packet)
            if len(calls) == 1:
                return HostReply(dict(action="complete", reads=[], artifact=invalid), 0.01)
            feedback = packet["rejected_result"]
            assert "authentication[0] cites a comment (app.py:1)" in feedback["reason"]
            assert "add an interaction flow from the role that uses each client" in feedback["reason"]
            assert feedback["result"] == invalid
            return HostReply(dict(action="complete", reads=[], artifact=fixed), 0.01)

    result = run_exchange(
        Model(),
        scope,
        instructions="Return an evidenced architecture.",
        context={},
        artifact_schema=stage.contract("multi-repo-architecture.schema.json"),
        allowed_sources=stage.source_selection([client]),
        preload=[(rid, comment["file"], 1, 2)],
        timeout_s=30,
        should_stop=lambda: False,
        review=lambda artifact, slices: stage.validate_local_architecture(
            scope, rid, inventory, receipt, artifact, slices
        ),
    )
    assert result.calls == len(calls) == 2
    assert result.artifact == fixed


@pytest.mark.parametrize("client_id", ["component-ui", "component-portal"])
def test_a_client_without_any_legitimate_role_returns_to_the_analyst_unless_its_entry_proves_the_user(
    tmp_path, client_id
):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    rid = evidence[0]["repository_id"]
    local = [dict(components[0], id="component-api"), dict(components[0], id=client_id, tier="client")]
    artifact = _role_architecture(evidence[0], identity, ["cookie"], via_client=True)
    artifact["external_entities"] = []
    artifact["data_flows"] = [
        {**f, "from": client_id} if f["from"] == "component-ui" else f
        for f in artifact["data_flows"]
        if not f.get("interaction")
    ]
    arguments = (
        scope,
        rid,
        dict(components=local + components[1:], source_scope_sha256=identity["source_scope_sha256"]),
        dict(component_inventory_fingerprint=FP),
        artifact,
        ranges[:1],
    )
    with pytest.raises(Rejection) as raised:
        stage.validate_local_architecture(*arguments)
    assert f"no legitimate role uses the client component(s) {client_id}" in str(raised.value.errors)
    stage.validate_local_architecture(*arguments, client_entries={client_id: evidence[0]})


def test_controls_cannot_borrow_evidence_from_another_owner(tmp_path):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    artifact = dict(
        **identity,
        security_controls=[
            dict(
                domain="Input Validation",
                control="Request Validation",
                effectiveness="Partial",
                assessment="Only part of the request is validated.",
                component_ids=[components[0]["id"]],
                evidence=[evidence[0]],
            )
        ],
    )
    stage.validate_controls(scope, components, FP, artifact, ranges)
    artifact["security_controls"][0]["evidence"] = [evidence[1]]
    with pytest.raises(Rejection) as raised:
        stage.validate_controls(scope, components, FP, artifact, ranges)
    assert raised.value.errors == [
        "security_controls[0] cites app.py, which none of its component_ids (component-1) owns; "
        "add component-2 to component_ids or remove the citation"
    ]


def test_a_control_rejection_names_every_scope_violation(tmp_path):
    """A correction that names only the first violation leaves the model guessing at the rest."""
    scope, components, evidence, ranges, identity = sources(tmp_path)

    def control(component_ids, rows):
        return dict(
            domain="Input Validation",
            control="Request Validation",
            effectiveness="Partial",
            assessment="Only part of the request is validated.",
            component_ids=component_ids,
            evidence=rows,
        )

    artifact = dict(
        **identity,
        security_controls=[
            control(["component-1"], [evidence[1]]),
            control(["component-1", "component-9"], [evidence[0]]),
            control(["component-2"], [evidence[0]]),
        ],
    )
    with pytest.raises(Rejection) as raised:
        stage.validate_controls(scope, components, FP, artifact, ranges)
    errors = raised.value.errors
    assert len(errors) == 3
    assert errors[1] == (
        "security_controls[1] names component-9, outside this job; use only component IDs of this job: "
        "component-1, component-2"
    )
    assert "add component-1 to component_ids" in errors[2]


def test_controls_take_the_admitted_file_hash_instead_of_the_models_copy(tmp_path):
    """MR-17: a mistyped hash of an admitted, retrieved file is no correction turn."""
    scope, components, evidence, ranges, identity = sources(tmp_path)
    normalize = stage.controls_normalizer(scope, identity)
    assert normalize.version != stage.identity_normalizer(identity).version
    control = dict(
        domain="Input Validation",
        control="Request Validation",
        effectiveness="Partial",
        assessment="Only part of the request is validated.",
        component_ids=[components[0]["id"]],
        evidence=[dict(evidence[0], sha256="f" * 64)],
    )
    artifact = normalize(dict(**identity, security_controls=[control]))
    assert artifact["security_controls"][0]["evidence"][0]["sha256"] == evidence[0]["sha256"]
    assert normalize(copy.deepcopy(artifact)) == artifact
    stage.validate_controls(scope, components, FP, artifact, ranges)


def test_normalized_control_hashes_keep_scope_and_retrieval_checks(tmp_path):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    normalize = stage.controls_normalizer(scope, identity)

    def controls(row):
        control = dict(
            domain="Input Validation",
            control="Request Validation",
            effectiveness="Partial",
            assessment="Only part of the request is validated.",
            component_ids=[components[0]["id"]],
            evidence=[row],
        )
        return normalize(dict(**identity, security_controls=[control]))

    outside = controls(dict(evidence[0], file="missing.py", sha256="f" * 64))
    assert outside["security_controls"][0]["evidence"][0]["sha256"] == "f" * 64
    with pytest.raises(ValueError, match="outside admitted scope"):
        stage.validate_controls(scope, components, FP, outside, ranges)
    with pytest.raises(Rejection, match="not retrieved"):
        stage.validate_controls(scope, components, FP, controls(dict(evidence[0], sha256="f" * 64)), ranges[1:])


@pytest.mark.parametrize(
    "path,source,line,problem",
    [
        ("app.py", b"token = issue()\n\nstore(token)\n", 2, "blank line"),
        ("web/signin.ts", b"const t = auth()\n// keep the token\nlocalStorage.setItem('t', t)\n", 2, "comment"),
    ],
    ids=["blank-line", "comment"],
)
def test_a_control_citing_a_blank_line_is_corrected_in_its_own_job(tmp_path, path, source, line, problem):
    """MR-15: a control is held to STRIDE's executable-line check, so later jobs never inherit its bad anchor."""
    from runtime.assessment_host import Rejection

    repo = RepositoryView("repo-" + "1" * 16, tmp_path / "repo", "b" * 40, "c" * 64, {path: source})
    scope = AssessmentScope((repo,), tmp_path / "output")
    digest = hashlib.sha256(source).hexdigest()
    component = dict(
        id="component-1",
        name="Client",
        tier="application",
        repository_ids=[repo.repository_id],
        paths=[dict(repository_id=repo.repository_id, path=path, sha256=digest)],
    )
    identity = dict(
        schema_version=2, source_scope_sha256=scope.inventory()["scope_sha256"], component_inventory_fingerprint=FP
    )
    ranges = [dict(repository_id=repo.repository_id, path=path, sha256=digest, start_line=1, end_line=3)]
    evidence = dict(repository_id=repo.repository_id, file=path, line=line, sha256=digest)
    control = dict(
        domain="Authentication",
        control="Client-side token storage",
        effectiveness="Weak",
        assessment="The token is readable by any script.",
        component_ids=[component["id"]],
        evidence=[evidence],
    )
    artifact = dict(**identity, security_controls=[control])
    with pytest.raises(Rejection, match="Control evidence") as raised:
        stage.validate_controls(scope, [component], FP, artifact, ranges)
    assert problem in str(raised.value)
    # Named for an anchor-only correction (MR-2), not a regenerated result.
    assert [row["line"] for row, _ in raised.value.anchors] == [line]
    control["evidence"] = [dict(evidence, line=3)]
    stage.validate_controls(scope, [component], FP, artifact, ranges)


@pytest.mark.parametrize(
    ("domain", "control"),
    [
        ("Trust-boundary enforcement", "postMessage origin validation"),
        ("Perimeter hygiene", "Open redirect and navigation validation"),
    ],
)
def test_a_control_no_report_section_takes_is_corrected_in_its_job(tmp_path, domain, control):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    row = dict(
        domain=domain,
        control=control,
        effectiveness="Missing",
        assessment="No check was found.",
        component_ids=[components[0]["id"]],
        evidence=[evidence[0]],
    )
    artifact = dict(**identity, security_controls=[row])
    with pytest.raises(ExchangeError, match="Browser and Cross-Origin Controls") as caught:
        stage.validate_controls(scope, components, FP, artifact, ranges)
    assert "Security Control Overview" not in str(caught.value)
    # The everyday domains the report normalizes keep passing.
    artifact["security_controls"] = [dict(row, domain="Authentication", control="Password hashing")]
    stage.validate_controls(scope, components, FP, artifact, ranges)


def test_stage_contracts_are_closed_and_local_refs_do_not_fetch_network():
    for name in stage.CONTRACTS[:4]:
        schema = stage.contract(name)
        assert schema["additionalProperties"] is False
        Draft202012Validator.check_schema(schema)
    with pytest.raises(ExchangeError, match="Unknown"):
        stage.contract("https://example.invalid/remote.json")


@pytest.mark.parametrize(("kind", "accepted"), [("absence", True), (None, False)])
def test_an_absence_is_verified_by_any_retrieved_range_of_its_anchor_file(tmp_path, kind, accepted):
    data = b"COPY . .\nRUN install\nCMD start\n"
    repo, other = (
        RepositoryView(f"repo-{i:016x}", tmp_path / f"repo{i}", "b" * 40, "c" * 64, {"Dockerfile": data})
        for i in (1, 2)
    )
    scope = AssessmentScope((repo, other), tmp_path / "output")
    sha = hashlib.sha256(data).hexdigest()
    anchor = dict(repository_id=repo.repository_id, file="Dockerfile", line=1, sha256=sha)
    if kind:
        anchor.update(kind=kind, searched_files=["Dockerfile"], searched_file_count=1)
    identity = dict(
        schema_version=2, source_scope_sha256=scope.inventory()["scope_sha256"], component_inventory_fingerprint=FP
    )
    cited = dict(repository_id=repo.repository_id, file="Dockerfile", line=3, sha256=sha)
    review = dict(
        **identity,
        decisions=[
            dict(
                local_id="cfg-1",
                verdict="verified",
                reason="The whole file declares no runtime user.",
                evidence=[cited],
            )
        ],
    )
    ranges = [dict(repository_id=repo.repository_id, path="Dockerfile", sha256=sha, start_line=2, end_line=3)]
    allowed = frozenset({(repo.repository_id, "Dockerfile")})
    check = lambda: stage.validate_evidence_review(  # noqa: E731
        scope, [dict(local_id="cfg-1", evidence=anchor)], FP, review, ranges, allowed
    )
    if accepted:
        check()
    else:
        with pytest.raises(Rejection, match="independent reading") as rejected:
            check()
        # The correction names the decision and its anchor, and the host serves that line with it.
        assert rejected.value.errors == [
            "cfg-1: cite the anchor Dockerfile:1 in this decision's evidence after reading it, or change the verdict"
        ]
        assert list(rejected.value.reads) == [(repo.repository_id, "Dockerfile", 1)]


def test_local_architecture_returns_every_combined_flow_invariant_to_its_author(tmp_path):
    """Rules beyond the role check, here a human interaction aimed at a server, reach the analyst too."""
    scope, components, evidence, ranges, identity = sources(tmp_path)
    local = [dict(components[0], id="component-api")]
    artifact = _role_architecture(evidence[0], identity, ["none"], via_client=False, access="internet-anon")
    artifact["data_flows"][0]["interaction"] = True
    artifact["data_flows"][0].pop("authentication")
    with pytest.raises(ExchangeError, match="human interaction must target a client component"):
        stage.validate_local_architecture(
            scope,
            evidence[0]["repository_id"],
            dict(components=local + components[1:], source_scope_sha256=identity["source_scope_sha256"]),
            dict(component_inventory_fingerprint=FP),
            artifact,
            ranges[:1],
        )


@pytest.mark.parametrize("corrected", [True, False])
def test_architecture_read_rounds_leave_room_to_correct_real_flow_invariants(tmp_path, corrected):
    from runtime.analyst_host import HostReply
    from runtime.assessment_host import MARKER, MAX_EXCHANGES, ModelAnswerFailure, run_exchange

    scope, components, evidence, _, identity = sources(tmp_path)
    rid = evidence[0]["repository_id"]
    local = [dict(components[0], id="component-api")]
    fixed = _role_architecture(evidence[0], identity, ["none", "none"], via_client=False)
    invalid = copy.deepcopy(fixed)
    for flow in invalid["data_flows"]:
        flow["access_group"] = dict(id="login-sequence", mode="sequence", label="Login", step=1)

    class ReadsUntilDraftRequired:
        def __init__(self):
            self.prompts, self.drafts = [], 0

        def invoke(self, system, prompt, schema, timeout_s, should_stop):
            self.prompts.append(prompt)
            packet = json.loads(prompt.split(f"<<<{MARKER}\n")[1].split(f"\n{MARKER}>>>")[0])
            if not packet["completion_required"]:
                return HostReply(
                    dict(
                        action="read",
                        artifact=None,
                        reads=[
                            dict(repository_id=rid, path="app.py", start_line=1, end_line=1),
                        ],
                    ),
                    0.01,
                )
            self.drafts += 1
            if self.drafts > 1:
                assert "sequence steps must be unique consecutive" in packet["rejected_result"]["reason"]
            artifact = fixed if corrected and self.drafts == 3 else invalid
            return HostReply(dict(action="complete", reads=[], artifact=copy.deepcopy(artifact)), 0.01)

    model = ReadsUntilDraftRequired()

    def run():
        return run_exchange(
            model,
            scope,
            instructions="Return evidenced architecture and correct rejected drafts.",
            context={},
            artifact_schema=stage.contract("multi-repo-architecture.schema.json"),
            allowed_sources=stage.source_selection(local),
            timeout_s=30,
            should_stop=lambda: False,
            review=lambda artifact, slices: stage.validate_local_architecture(
                scope,
                rid,
                dict(components=local + components[1:], source_scope_sha256=identity["source_scope_sha256"]),
                dict(component_inventory_fingerprint=FP),
                artifact,
                slices,
            ),
        )

    if corrected:
        result = run()
        assert result.calls == MAX_EXCHANGES
        assert result.artifact == fixed
        assert len(result.artifact["data_flows"]) == len(invalid["data_flows"])
    else:
        with pytest.raises(ModelAnswerFailure) as caught:
            run()
        assert caught.value.attempts == 3 and caught.value.read_rounds == 3
    assert len(model.prompts) == MAX_EXCHANGES and model.drafts == 3
    # The invalid group was not silently repaired or accepted by the controller.
    assert all("access_group" in f for f in invalid["data_flows"])


@pytest.mark.parametrize(
    ("scheme", "entity_kind", "with_client"),
    [
        # The run that exposed it: a password login and a cookie request marked as interactions, no client at all.
        ("password", "legitimate-role", False),
        ("cookie", "legitimate-role", False),
        # The same flag on an unauthenticated server request, or from a non-human entity, beside a real client.
        (None, "legitimate-role", True),
        (None, "external-service", True),
    ],
)
def test_an_impossible_interaction_flag_is_removed_not_returned_for_correction(
    tmp_path, scheme, entity_kind, with_client
):
    """The controller knows every fact that decides an interaction; a wrong flag never costs a correction turn."""
    scope, components, evidence, ranges, identity = sources(tmp_path)
    local = [dict(components[0], id="component-api")]
    artifact = _role_architecture(evidence[0], identity, [scheme or "none"], via_client=False)
    if with_client:
        local.append(dict(components[0], id="component-ui", name="Browser client", tier="client"))
        artifact["data_flows"].append(
            dict(artifact["data_flows"][0], id="df-009", to="component-ui", interaction=True, authentication=None)
        )
        artifact["data_flows"][-1].pop("authentication")
    artifact["external_entities"][0]["kind"] = entity_kind
    artifact["data_flows"][0]["interaction"] = True
    if scheme is None:
        artifact["data_flows"][0].pop("authentication", None)
    validate = (
        lambda value: stage.validate_local_architecture(  # noqa: E731
            scope,
            evidence[0]["repository_id"],
            dict(components=local + components[1:], source_scope_sha256=identity["source_scope_sha256"]),
            dict(component_inventory_fingerprint=FP),
            value,
            ranges[:1],
        )
    )
    if entity_kind == "legitimate-role":
        with pytest.raises(ExchangeError, match="interaction"):
            validate(copy.deepcopy(artifact))
    normalize = stage.local_architecture_normalizer(local)
    fixed = normalize(copy.deepcopy(artifact))
    assert "interaction" not in fixed["data_flows"][0]
    # The flow stays an analyzed access with its own authentication claim.
    assert fixed["data_flows"][0].get("authentication") == artifact["data_flows"][0].get("authentication")
    assert normalize(copy.deepcopy(fixed)) == fixed
    if entity_kind == "legitimate-role":
        validate(fixed)
    if with_client:
        # A human-to-client interaction is kept; a non-human entity's is not.
        assert ("interaction" in fixed["data_flows"][-1]) is (entity_kind == "legitimate-role")


@pytest.mark.parametrize(("jobs", "used", "expected"), [(5, 0, 100), (2, 100, 200), (3, 500, 0), (600, 0, 1)])
def test_each_job_gets_its_share_of_a_combined_list_limit(jobs, used, expected):
    """Concatenated job lists can no longer exceed the combined contract that bounds them."""
    schema = stage.job_share(
        stage.contract("multi-repo-architecture.schema.json"),
        "fragments/data-flows-v2.schema.json",
        jobs=jobs,
        used={"data_flows": used},
    )
    assert schema["properties"]["data_flows"]["maxItems"] == expected
    assert schema["properties"]["external_entities"]["maxItems"] == -(-64 // jobs)
    assert stage.contract("multi-repo-architecture.schema.json")["properties"]["data_flows"]["maxItems"] == 500


@pytest.mark.parametrize("jobs", [3, 499, 500, 501, 800])
def test_jobs_that_fill_their_shares_never_exceed_the_combined_limit_or_starve_early(jobs):
    used, shares = 0, []
    for index in range(jobs):
        schema = stage.job_share(
            stage.contract("multi-repo-architecture.schema.json"),
            "fragments/data-flows-v2.schema.json",
            jobs=jobs - index,
            used={"data_flows": used},
        )
        share = schema["properties"]["data_flows"]["maxItems"]
        shares.append(share)
        used += share
    assert used <= 500
    # Every job may return an entry while the combined list has room for one.
    assert all(share >= 1 for share in shares[: min(jobs, 500)])


def test_local_group_names_of_two_repositories_never_join_their_flows():
    from orchestrator.orchestration_controller import _namespace_local_flow

    def local():
        return {
            "id": "df-001",
            "from": "external",
            "from_entity": "ext-client",
            "to": "component-api",
            "access_group": {"id": "inbound-api", "mode": "alternatives", "label": "Inbound API"},
            "protocol_group": "Sign-in",
        }

    first = _namespace_local_flow(local(), "repo-0000000000000001", "edge", {"ext-client": "ext-a"})
    second = _namespace_local_flow(local(), "repo-0000000000000002", "service", {"ext-client": "ext-b"})
    assert first["access_group"]["id"] != second["access_group"]["id"]
    assert first["protocol_group"] != second["protocol_group"]
    assert first["access_group"]["label"] == "Inbound API" and first["protocol_group"].startswith("Sign-in")


def test_a_local_flow_cannot_claim_a_reviewed_connection(tmp_path):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    artifact = _role_architecture(evidence[0], identity, ["none"], via_client=False, access="internet-anon")
    check = (
        lambda: stage.validate_local_architecture(  # noqa: E731
            scope,
            evidence[0]["repository_id"],
            dict(
                components=[dict(components[0], id="component-api")] + components[1:],
                source_scope_sha256=identity["source_scope_sha256"],
            ),
            dict(component_inventory_fingerprint=FP),
            artifact,
            ranges[:1],
        )
    )
    check()
    artifact["data_flows"][0]["connection_id"] = "connection-" + "a" * 16
    with pytest.raises(Rejection, match="reviewed cross-repository connection") as rejected:
        check()
    # The correction names the flow and says what to do with it.
    assert len(rejected.value.errors) == 1
    assert rejected.value.errors[0].startswith("data_flows df-001: remove connection_id")


def test_a_flow_between_two_external_entities_is_named_in_its_rejection(tmp_path):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    artifact = _role_architecture(evidence[0], identity, ["none"], via_client=False, access="internet-anon")
    artifact["data_flows"][0]["to"] = "external"
    with pytest.raises(Rejection, match="attach each flow") as rejected:
        stage.validate_local_architecture(
            scope,
            evidence[0]["repository_id"],
            dict(
                components=[dict(components[0], id="component-api")] + components[1:],
                source_scope_sha256=identity["source_scope_sha256"],
            ),
            dict(component_inventory_fingerprint=FP),
            artifact,
            ranges[:1],
        )
    assert rejected.value.errors == ["data_flows df-001: set from or to to a component of context.components"]


def test_the_local_architecture_job_is_not_offered_a_field_only_the_controller_writes(tmp_path):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    artifact = _role_architecture(evidence[0], identity, ["none"], via_client=False, access="internet-anon")
    artifact["data_flows"][0]["connection_id"] = "connection-" + "a" * 16
    # The combined contract keeps the field for flows of the connection review ...
    assert Draft202012Validator(stage.contract("multi-repo-architecture.schema.json")).is_valid(artifact)
    # ... but the job's own schema refuses it at the flow, so the host names where it is.
    schema = stage.local_architecture_contract(jobs=2)
    errors = list(Draft202012Validator(schema).iter_errors(artifact))
    assert [list(error.absolute_path) for error in errors] == [["data_flows", 0]]
    assert "connection_id" in errors[0].message
    for field in stage.CONTROLLER_LOCAL_FLOW_FIELDS:
        assert field not in schema["properties"]["data_flows"]["items"]["properties"]
    # The share of the combined list limits is unchanged.
    shared = stage.job_share(
        stage.contract("multi-repo-architecture.schema.json"), "fragments/data-flows-v2.schema.json", jobs=2
    )
    assert schema["properties"]["data_flows"]["maxItems"] == shared["properties"]["data_flows"]["maxItems"]


def test_the_local_architecture_normalizer_sets_the_job_identity(tmp_path):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    artifact = _role_architecture(evidence[0], identity, ["none"], via_client=False, access="internet-anon")
    expected = dict(
        repository_id=artifact["repository_id"],
        source_scope_sha256=identity["source_scope_sha256"],
        component_inventory_fingerprint=FP,
    )
    artifact.update(source_scope_sha256="0" * 64, component_inventory_fingerprint="sha256:" + "b" * 64)
    normalized = stage.local_architecture_normalizer(components, expected)(copy.deepcopy(artifact))
    assert {key: normalized[key] for key in expected} == expected
    # Without an identity the normalizer keeps the model's values, as before.
    kept = stage.local_architecture_normalizer(components)(copy.deepcopy(artifact))
    assert kept["source_scope_sha256"] == "0" * 64


@pytest.mark.parametrize(("kind", "rejected"), [("external-service", True), ("legitimate-role", False)])
def test_local_architecture_cannot_repeat_a_reviewed_call_as_an_external_service(tmp_path, kind, rejected):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    rid = evidence[0]["repository_id"]
    local = next(c for c in components if c["repository_ids"] == [rid])
    peer = dict(id="ext-peer", name="peer", kind=kind, description="Called peer.", evidence=[evidence[0]])
    flow = dict(
        id="df-001",
        **(
            {"from": local["id"], "to": "external", "to_entity": "ext-peer"}
            if kind != "legitimate-role"
            else {"from": "external", "from_entity": "ext-peer", "to": local["id"]}
        ),
        label="Peer call",
        protocol="HTTP",
        data_classification="unknown",
        direction="unidirectional",
        evidence=[evidence[0]],
        provenance="architecture",
    )
    artifact = dict(**identity, repository_id=rid, data_flows=[flow], external_entities=[peer], assets=[])
    reviewed = [dict(connection_id="connection-" + "a" * 16, evidence=[evidence[0]])]
    arguments = (
        scope,
        rid,
        dict(components=components, source_scope_sha256=identity["source_scope_sha256"]),
        dict(component_inventory_fingerprint=FP),
        artifact,
        ranges,
    )
    if rejected:
        with pytest.raises(Rejection, match="already models these calls") as rejection:
            stage.validate_local_architecture(*arguments, reviewed)
        assert rejection.value.errors == [
            f"data_flows df-001 repeats connection-{'a' * 16}: remove this flow, and its external entity "
            "when no other flow uses it"
        ]
    # Without a reviewed connection the same external call stays a valid local flow.
    assert stage._reviewed_call_flows(rid, artifact, []) == []
    assert stage._reviewed_call_flows(rid, artifact, reviewed) == (["connection-" + "a" * 16] if rejected else [])


def _file_targets(scope, files, lines=(1,)):
    rid = scope.repositories[0].repository_id
    return [
        {"local_id": f"surface-{path}-{line}", "evidence": {"repository_id": rid, "file": path, "line": line}}
        for path in files
        for line in lines
    ]


@pytest.mark.parametrize("prefix", ["routes", "handlers/v2"])
def test_target_jobs_follow_source_size_and_preload_every_window(tmp_path, prefix):
    files = {f"{prefix}/h{i:02d}.ts": b"export const handle = (req) => req.body\n" for i in range(20)}
    scope, _ = _owned_sources(tmp_path, files, sorted(files))
    targets = _file_targets(scope, sorted(files))
    # Twenty small windows are one job when they fit, not ceil(20 / 6) jobs.
    roomy = stage.target_batches(
        scope, targets, room=100_000, max_targets=64, max_windows=36, window_lines=400, max_unserved=6
    )
    assert len(roomy) == 1 and len(roomy[0][1]) == 20
    tight = stage.target_batches(
        scope, targets, room=1_500, max_targets=64, max_windows=36, window_lines=400, max_unserved=6
    )
    assert 1 < len(tight) < 20
    for batch in (roomy, tight):
        assert sorted(t["local_id"] for part, _ in batch for t in part) == sorted(t["local_id"] for t in targets)
        assert all(len(preload) == len({t["evidence"]["file"] for t in part}) for part, preload in batch)


@pytest.mark.parametrize("reserve_bytes,reserve_windows", [(1_000, 0), (0, 32)], ids=["bytes", "windows"])
def test_only_the_first_target_job_reserves_room_for_context_lines(tmp_path, reserve_bytes, reserve_windows):
    files = {f"routes/h{i:02d}.ts": b"export const handle = (req) => req.body\n" for i in range(20)}
    scope, _ = _owned_sources(tmp_path, files, sorted(files))
    targets = _file_targets(scope, sorted(files))
    arguments = dict(room=2_500, max_targets=64, max_windows=36, window_lines=400, max_unserved=6)
    plain = stage.target_batches(scope, targets, **arguments)
    reserved = stage.target_batches(
        scope, targets, **arguments, reserve_bytes=reserve_bytes, reserve_windows=reserve_windows
    )
    # The first job holds fewer windows; every later job keeps its full room.
    assert len(reserved[0][1]) < len(plain[0][1])
    assert all(len(preload) == len(plain[1][1]) for _, preload in reserved[1:-1])
    assert sorted(t["local_id"] for part, _ in reserved for t in part) == sorted(t["local_id"] for t in targets)


@pytest.mark.parametrize("room, expected_jobs", [(3_000, 2), (4_000, 1)])
def test_targets_sharing_a_window_stay_together_and_oversized_windows_are_left_to_the_model(
    tmp_path, room, expected_jobs
):
    files = {"server.ts": b"app.get('/a', a)\n" * 50, "big.ts": b"const x = '" + b"y" * 5_000 + b"'\n"}
    scope, _ = _owned_sources(tmp_path, files, sorted(files))
    targets = _file_targets(scope, ["server.ts"], lines=range(1, 40, 3)) + _file_targets(scope, ["big.ts"])
    batches = stage.target_batches(
        scope, targets, room=room, max_targets=64, max_windows=36, window_lines=400, max_unserved=6
    )
    server = [part for part, _ in batches if any(t["evidence"]["file"] == "server.ts" for t in part)]
    assert len(server) == expected_jobs
    assert sum(t["evidence"]["file"] == "server.ts" for part in server for t in part) == 13
    assert all(stage.served_bytes(scope, preload) + len(json.dumps(part).encode()) <= room for part, preload in batches)
    # A window larger than the room is not preloaded; the model reads it within its own allowance.
    assert all(key[1] != "big.ts" for _, preload in batches for key in preload)


def test_a_window_with_more_targets_than_one_job_decides_is_split(tmp_path):
    scope, _ = _owned_sources(tmp_path, {"server.ts": b"app.get('/a', a)\n" * 50}, ["server.ts"])
    targets = _file_targets(scope, ["server.ts"], lines=range(1, 40, 3))
    batches = stage.target_batches(
        scope, targets, room=100_000, max_targets=5, max_windows=36, window_lines=400, max_unserved=6
    )
    assert [len(part) for part, _ in batches] == [5, 5, 3]
    assert all(len(preload) == 1 for _, preload in batches)


def test_a_job_preloads_at_most_its_window_limit(tmp_path):
    files = {f"h{i:02d}.ts": b"export const handle = 1\n" for i in range(9)}
    scope, _ = _owned_sources(tmp_path, files, sorted(files))
    batches = stage.target_batches(
        scope,
        _file_targets(scope, sorted(files)),
        room=100_000,
        max_targets=64,
        max_windows=4,
        window_lines=400,
        max_unserved=6,
    )
    assert [len(preload) for _, preload in batches] == [4, 4, 1]


def _route(route_id, method, path, file, line):
    return {"route_id": route_id, "method": method, "path": path, "handler_file": file, "handler_line": line}


def test_compact_registrations_pack_handlers_without_losing_routes_or_guards(tmp_path):
    lines = ["// unrelated registration context " + "x" * 40] * 400
    files, routes, handlers = {}, [], {}
    for index in range(8):
        line = 20 + index * 40
        path = f"routes/handler{index}.ts"
        files[path] = b"export const handler = req => req.user\n" * 20
        lines[line - 1] = f"app.get('/resource{index}', authenticate, handler{index}())"
        routes.append({**_route(f"R-{index}", "GET", f"/resource{index}", "server.ts", line), "guard_lines": [2]})
        handlers[f"R-{index}"] = path
    lines[1] = "app.use(authenticate)"
    files["server.ts"] = "\n".join(lines).encode()
    scope, component = _owned_sources(tmp_path, files, sorted(handlers.values()))
    rid = scope.repositories[0].repository_id
    architecture = {
        "data_flows": {"data_flows": []},
        "route_inventories": {rid: {"routes": routes}},
        "route_handler_modules": {rid: handlers},
    }
    targets = stage.analysis_targets(scope, component, architecture, [])
    batches = stage.target_batches(
        scope, targets, room=27_000, max_targets=64, max_windows=36, window_lines=400, max_unserved=6
    )
    assert len(batches) == 1
    part, preload = batches[0]
    assert len(part) == len(routes)
    assert set(handlers.values()) <= {p[1] for p in preload}
    assert all(any(p[1] == "server.ts" and p[2] <= r["handler_line"] <= p[3] for p in preload) for r in routes)
    allowed = stage.source_selection([component]) | stage.related_sources(targets)
    supplied = stage.supporting_preload(scope, targets, preload, allowed, context={})
    assert any(p[1] == "server.ts" and p[2] <= 2 <= p[3] for p in supplied)


def test_a_related_window_becoming_a_primary_target_is_counted_once(tmp_path):
    files = {"a.ts": b"render(request.body)\n" * 20, "b.html": b"<div>{{content}}</div>\n" * 20}
    scope, _ = _owned_sources(tmp_path, files, sorted(files))
    targets = _file_targets(scope, sorted(files))
    rid = scope.repositories[0].repository_id
    targets[0]["related"] = [[rid, "b.html", 1, 399]]
    targets[1]["related"] = [[rid, "a.ts", 1, 399]]
    windows = [(rid, path, 1, 20) for path in sorted(files)]
    room = stage.served_bytes(scope, windows) + len(json.dumps(targets).encode()) + 20
    batches = stage.target_batches(
        scope, targets, room=room, max_targets=64, max_windows=2, window_lines=400, max_unserved=6
    )
    assert len(batches) == 1
    assert batches[0][0] == targets and batches[0][1] == windows


def test_compact_registrations_keep_all_resources_of_one_handler(tmp_path):
    lines = ["const app = express()"] * 400
    routes = []
    for index in range(12):
        line = 10 + index * 25
        lines[line - 1] = f"app.get('/resource{index}', handler())"
        routes.append(_route(f"R-{index}", "GET", f"/resource{index}", "server.ts", line))
    files = {"server.ts": "\n".join(lines).encode(), "handler.ts": b"export const handler = req => req.user\n"}
    scope, component = _owned_sources(tmp_path, files, ["handler.ts"])
    rid = scope.repositories[0].repository_id
    architecture = {
        "data_flows": {"data_flows": []},
        "route_inventories": {rid: {"routes": routes}},
        "route_handler_modules": {rid: {r["route_id"]: "handler.ts" for r in routes}},
    }
    (target,) = stage.analysis_targets(scope, component, architecture, [])
    assert len(target["routes"]) == 12
    assert len(target["related"]) == 1
    assert all(any(p[2] <= r["handler_line"] <= p[3] for p in target["related"]) for r in routes)


def test_shared_window_targets_split_by_actual_utf8_bytes_and_keep_first_job_reserve(tmp_path):
    scope, _ = _owned_sources(tmp_path, {"server.ts": b"handle(request)\n" * 50}, ["server.ts"])
    targets = _file_targets(scope, ["server.ts"], lines=range(1, 40, 3))
    for target in targets:
        target["review_question"] = "\u00e4" * 150
    batches = stage.target_batches(
        scope,
        targets,
        room=3_000,
        max_targets=64,
        max_windows=36,
        window_lines=400,
        max_unserved=6,
        reserve_bytes=300,
        reserve_windows=1,
    )
    assert len(batches) > 1
    assert sorted(t["local_id"] for part, _ in batches for t in part) == sorted(t["local_id"] for t in targets)
    for index, (part, preload) in enumerate(batches):
        size = len(json.dumps(part, ensure_ascii=False).encode()) + stage.served_bytes(scope, preload)
        assert size + (300 if index == 0 else 0) <= 3_000
        assert len(preload) == 1


def test_unserved_windows_stay_bounded_and_oversized_target_metadata_is_rejected(tmp_path):
    files = {f"{i}.ts": b"export const data = '" + b"x" * 5_000 + b"'\n" for i in range(5)}
    scope, _ = _owned_sources(tmp_path, files, sorted(files))
    targets = _file_targets(scope, sorted(files))
    options = dict(room=1_000, max_targets=64, max_windows=36, window_lines=400, max_unserved=2)
    batches = stage.target_batches(scope, targets, **options)
    assert [len(part) for part, _ in batches] == [2, 2, 1]
    assert all(not preload for _, preload in batches)
    targets[0]["review_question"] = "x" * 2_000
    with pytest.raises(ExchangeError, match="target metadata exceeds"):
        stage.target_batches(scope, targets, **options)


@pytest.mark.parametrize(
    "registration,handler", [("server.ts", "routes/items.ts"), ("src/app.js", "handlers/v2/catalog.js")]
)
def test_a_resolved_route_resource_is_one_target_at_its_handler_with_its_guards(tmp_path, registration, handler):
    """MR-13: collection and item routes are one decision, read beside their registration lines."""
    files = {
        registration: (
            b"const app = express()\n"
            b"app.get('/api/Items', items.list())\n"
            b"app.put('/api/Items/:id', security.denyAll())\n"
            b"app.get('/rest/login', login())\n"
        ),
        handler: b"export const list = () => (req, res) => db.query(req.query)\n",
    }
    scope, component = _owned_sources(tmp_path, files, sorted(files))
    rid = scope.repositories[0].repository_id
    architecture = {
        "data_flows": {"data_flows": []},
        "route_inventories": {
            rid: {
                "routes": [
                    _route("R-1", "GET", "/api/Items", registration, 2),
                    _route("R-2", "PUT", "/api/Items/:id", registration, 3),
                    _route("R-3", "GET", "/rest/login", registration, 4),
                ]
            }
        },
        "route_handler_modules": {rid: {"R-1": handler}},
    }
    targets = stage.analysis_targets(scope, component, architecture, [])
    by_file = {t["evidence"]["file"]: t for t in targets}
    assert len(targets) == 2 and set(by_file) == {registration, handler}
    resource = by_file[handler]
    assert resource["kinds"] == ["route"]
    assert [(r["method"], r["path"]) for r in resource["routes"]] == [("GET", "/api/Items"), ("PUT", "/api/Items/:id")]
    assert resource["related"] == [[rid, registration, 1, 15]]
    # A resource without a resolved handler, here the inline login, stays at its registration.
    assert by_file[registration]["evidence"]["line"] == 4
    assert [r["path"] for r in by_file[registration]["routes"]] == ["/rest/login"]
    # Even a job holding only the handler preloads the registration window with its guards.
    batches = stage.target_batches(
        scope, targets, room=100_000, max_targets=1, max_windows=36, window_lines=400, max_unserved=6
    )
    handler_job = next(preload for part, preload in batches if part[0]["evidence"]["file"] == handler)
    assert {key[1] for key in handler_job} == {handler, registration}
    login_job = next(preload for part, preload in batches if part[0]["evidence"]["file"] == registration)
    assert [key[1] for key in login_job] == [registration]


@pytest.mark.parametrize(
    ("handler", "helper", "spec"),
    [
        ("routes/redirect.ts", "lib/allow.ts", "../lib/allow"),
        ("api/v2/upload.js", "shared/xml/parse.js", "../../shared/xml/parse"),
    ],
)
def test_imported_helper_of_another_component_is_readable(tmp_path, handler, helper, spec):
    """MR-19: a target may read the files its file imports, whichever component owns them, unpreloaded."""
    files = {
        handler: f"import {{ check }} from '{spec}'\nimport express from 'express'\n"
        f"export const go = (req, res) => check(req.query.to) && res.redirect(req.query.to)\n".encode(),
        helper: b"export const check = (url) => url.includes('example.invalid')\n",
        "lib/unused.ts": b"export const other = 1\n",
    }
    scope, component = _owned_sources(tmp_path, files, [handler])
    rid = scope.repositories[0].repository_id
    architecture = {"data_flows": {"data_flows": []}, "route_inventories": {}, "route_handler_modules": {}}
    [target] = [
        t for t in stage.analysis_targets(scope, component, architecture, []) if t["evidence"]["file"] == handler
    ]
    assert target["imports"] == [[rid, helper]]
    assert stage.related_sources([target]) == {(rid, helper)}
    # Authorized, never preloaded: no related window names the helper.
    assert all(row[1] != helper for row in target.get("related", []))


def test_guard_registration_outside_the_route_window_is_related(tmp_path):
    """MR-19: a guard registered far above its route is named, so the job can read it."""
    registration = "server.ts"
    files = {
        registration: b"const app = express()\n"
        + b"app.use('/rest/account', guard())\n"
        + b"\n" * 600
        + b"app.get('/rest/account/details', details())\n",
        "routes/details.ts": b"export const details = () => (req, res) => res.json(req.user)\n",
    }
    scope, component = _owned_sources(tmp_path, files, sorted(files))
    rid = scope.repositories[0].repository_id
    route = {**_route("R-1", "GET", "/rest/account/details", registration, 603), "guard_lines": [2]}
    architecture = {
        "data_flows": {"data_flows": []},
        "route_inventories": {rid: {"routes": [route]}},
        "route_handler_modules": {rid: {"R-1": "routes/details.ts"}},
    }
    by_file = {t["evidence"]["file"]: t for t in stage.analysis_targets(scope, component, architecture, [])}
    resource = by_file["routes/details.ts"]
    assert resource["guard_lines"] == [[rid, registration, 2]]
    # The compact registration window misses the earlier guard; its anchor stays explicit.
    assert resource["related"] == [[rid, registration, 599, 615]]
    assert (rid, registration) in stage.related_sources([resource])
    # Without a guard the target names none.
    route.pop("guard_lines")
    assert (
        "guard_lines"
        not in {t["evidence"]["file"]: t for t in stage.analysis_targets(scope, component, architecture, [])}[
            "routes/details.ts"
        ]
    )


@pytest.mark.parametrize("registration,handler", [("server.ts", "routes/login.ts"), ("src/app.js", "auth/session.js")])
def test_a_route_is_decided_by_the_component_that_owns_its_handler(tmp_path, registration, handler):
    """MR-13 across components: the handler's owner decides the route and reads its registration guards."""
    files = {
        registration: (
            b"const app = express()\n"
            b"app.post('/rest/user/login', login())\n"
            b"app.get('/rest/health', (req, res) => res.send('ok'))\n"
        ),
        handler: b"export const login = () => (req, res) => db.query(req.body.email)\n",
    }
    scope, server = _owned_sources(tmp_path, files, [registration])
    rid = scope.repositories[0].repository_id
    auth = dict(server, id="component-2", name="Auth", paths=[dict(repository_id=rid, path=handler)])
    architecture = {
        "components": {"components": [server, auth]},
        "data_flows": {"data_flows": []},
        "route_inventories": {
            rid: {
                "routes": [
                    _route("R-1", "POST", "/rest/user/login", registration, 2),
                    _route("R-2", "GET", "/rest/health", registration, 3),
                ]
            }
        },
        "route_handler_modules": {rid: {"R-1": handler}},
    }
    lead = {"evidence": {"repository_id": rid, "file": registration, "line": 2}}
    server_targets = stage.analysis_targets(scope, server, architecture, [lead])
    # The registration file keeps only the route it decides itself; the lead on
    # the login registration belongs to the handler owner's decision.
    assert [(t["evidence"]["line"], [r["path"] for r in t["routes"]]) for t in server_targets] == [
        (3, ["/rest/health"])
    ]
    auth_targets = stage.analysis_targets(scope, auth, architecture, [])
    (target,) = auth_targets
    assert target["evidence"]["file"] == handler
    assert [r["path"] for r in target["routes"]] == ["/rest/user/login"]
    assert target["related"] == [[rid, registration, 1, 14]]
    assert stage.related_sources(auth_targets) == {(rid, registration)}
    batches = stage.target_batches(
        scope, auth_targets, room=100_000, max_targets=64, max_windows=36, window_lines=400, max_unserved=6
    )
    assert {key[1] for _, preload in batches for key in preload} == {handler, registration}
    # A handler module no finalized component owns leaves the route at its registration.
    orphan = {**architecture, "components": {"components": [server]}}
    assert sorted(r["path"] for t in stage.analysis_targets(scope, server, orphan, []) for r in t["routes"]) == [
        "/rest/health",
        "/rest/user/login",
    ]


@pytest.mark.parametrize(
    "registration,handler", [("server.ts", "routes/items.ts"), ("src/app.js", "handlers/v2/catalog.js")]
)
def test_a_scanner_lead_on_a_registration_line_joins_its_route_decision(tmp_path, registration, handler):
    files = {
        registration: (
            b"const app = express()\n"
            b"app.get('/api/Items', items.list())\n"
            b"const sessionSecret = process.env.SECRET || 'fallback'\n"
        ),
        handler: b"export const list = () => (req, res) => db.query(req.query)\n",
    }
    scope, component = _owned_sources(tmp_path, files, sorted(files))
    rid = scope.repositories[0].repository_id
    architecture = {
        "data_flows": {"data_flows": []},
        "route_inventories": {rid: {"routes": [_route("R-1", "GET", "/api/Items", registration, 2)]}},
        "route_handler_modules": {rid: {"R-1": handler}},
    }

    def lead(line):
        return {"evidence": {"repository_id": rid, "file": registration, "line": line}}

    targets = stage.analysis_targets(scope, component, architecture, [lead(2), lead(3)])
    by_anchor = {(t["evidence"]["file"], t["evidence"]["line"]): t for t in targets}
    # The registration-line lead is decided with the handler that reads the guards beside it.
    assert (registration, 2) not in by_anchor
    assert by_anchor[(handler, 1)]["kinds"] == ["route", "scanner-lead"]
    # A lead on any other line stays its own target.
    assert by_anchor[(registration, 3)]["kinds"] == ["scanner-lead"]


@pytest.mark.parametrize(
    "registration,handler", [("server.ts", "routes/login.ts"), ("src/app.js", "handlers/v2/session.js")]
)
@pytest.mark.parametrize("owner", ["same", "other"])
def test_data_flow_evidence_on_a_registration_line_joins_its_route_decision(tmp_path, registration, handler, owner):
    """A data flow citing a registration line adds no handler-less target there (it would stay unresolved)."""
    files = {
        registration: (
            b"const app = express()\n"
            b"app.post('/rest/user/login', login())\n"
            b"const sessionSecret = process.env.SECRET || 'fallback'\n"
        ),
        handler: b"export const login = () => (req, res) => db.query(req.body.email)\n",
    }
    scope, server = _owned_sources(tmp_path, files, sorted(files) if owner == "same" else [registration])
    rid = scope.repositories[0].repository_id
    auth = dict(server, id="component-2", name="Auth", paths=[dict(repository_id=rid, path=handler)])

    def cite(line):
        return {"repository_id": rid, "file": registration, "line": line}

    architecture = {
        "components": {"components": [server] + ([auth] if owner == "other" else [])},
        "data_flows": {"data_flows": [{"id": "df-1", "evidence": [cite(2), cite(3)]}]},
        "route_inventories": {rid: {"routes": [_route("R-1", "POST", "/rest/user/login", registration, 2)]}},
        "route_handler_modules": {rid: {"R-1": handler}},
    }
    by_anchor = {
        (t["evidence"]["file"], t["evidence"]["line"]): t
        for t in stage.analysis_targets(scope, server, architecture, [])
    }
    assert (registration, 2) not in by_anchor
    if owner == "same":
        # Decided with the handler, which reads the registration beside it.
        assert by_anchor[(handler, 1)]["kinds"] == ["route", "data-flow"]
    else:
        # The handler's owner decides the route; this component adds nothing for it.
        assert handler not in {file for file, _ in by_anchor}
    # Data-flow evidence on any other line stays its own target.
    assert by_anchor[(registration, 3)]["kinds"] == ["data-flow"]


@pytest.mark.parametrize(
    "script,reference,template",
    [
        ("src/app/about/about.component.ts", "./about.component.html", "src/app/about/about.component.html"),
        ("web/views/panel.js", "../templates/panel.html", "web/templates/panel.html"),
    ],
)
def test_a_component_and_its_template_are_read_together(tmp_path, script, reference, template):
    """MR-13: logic and markup decide an output sink together, from either side."""
    files = {
        script: f"@Component({{ templateUrl: '{reference}' }})\nexport class View {{ html = this.render(input) }}\n".encode(),
        template: b'<div [innerHTML]="html"></div>\n',
        "src/inline.component.ts": b"@Component({ template: '<b>{{ x }}</b>' })\nexport class Inline { x = input }\n",
    }
    scope, component = _owned_sources(tmp_path, files, sorted(files))
    rid = scope.repositories[0].repository_id

    def lead(path):
        return {"evidence": {"repository_id": rid, "file": path, "line": 2 if path != template else 1}}

    architecture = {"data_flows": {"data_flows": []}}
    for start, other in ((script, template), (template, script)):
        (target,) = [
            t
            for t in stage.analysis_targets(scope, component, architecture, [lead(start)])
            if t["evidence"]["file"] == start
        ]
        assert target["related"] == [[rid, other, 1, 399]]
    # An inline template names no file, so nothing is related.
    (inline,) = [
        t
        for t in stage.analysis_targets(scope, component, architecture, [lead("src/inline.component.ts")])
        if t["evidence"]["file"] == "src/inline.component.ts"
    ]
    assert "related" not in inline


@pytest.mark.parametrize("path,line", [("routes/basket.ts", 19), ("svc/orders/handler.py", 4)])
def test_a_coverage_decision_with_a_finding_needs_no_reason(path, line):
    """MR-11: a linked finding states the reason; every other decision states its own, and the anchor is inserted."""
    from runtime.assessment_host import Rejection

    anchor = {"repository_id": "repo-" + "1" * 16, "file": path, "line": line, "sha256": "a" * 64}
    target = {"local_id": "surface-" + "b" * 16, "evidence": anchor}
    ranges = [
        {"repository_id": anchor["repository_id"], "path": path, "sha256": "a" * 64, "start_line": 1, "end_line": 99}
    ]
    item = Draft202012Validator(
        stage.contract("multi-repo-stride.schema.json")["properties"]["surface_coverage"]["items"]
    )
    normalize = stage.surface_evidence_normalizer([target])

    def decided(**row):
        artifact = {"threats": [{"local_id": "f-1"}], "surface_coverage": [{"target_id": target["local_id"], **row}]}
        assert item.is_valid(artifact["surface_coverage"][0])
        artifact = normalize(artifact)
        stage.validate_surface_coverage(artifact, ranges, [target])
        return artifact["surface_coverage"][0]

    linked = decided(
        disposition="examined", finding_ids=["f-1"], reason="The handler reads the basket without an owner check."
    )
    assert "reason" not in linked and linked["evidence"] == [anchor]
    assert decided(disposition="unresolved", finding_ids=[], reason="The guard module was not read.")["evidence"] == [
        anchor
    ]
    for disposition in ("examined", "not-applicable", "unresolved"):
        with pytest.raises(Rejection, match="needs a reason"):
            decided(disposition=disposition, finding_ids=[])
    # A reason stays one short sentence.
    assert not item.is_valid(
        {"target_id": target["local_id"], "disposition": "unresolved", "finding_ids": [], "reason": "x" * 161}
    )


@pytest.mark.parametrize(
    "path,resource",
    [
        ("/api/Users/:id/orders", "/api/Users"),
        ("/users/{user_id}", "/users"),
        ("/files/<name>", "/files"),
        ("/assets/*", "/assets"),
        # A path without parameters is its own resource, so distinct actions stay apart.
        ("/rest/user/login", "/rest/user/login"),
    ],
)
def test_route_resources_end_at_the_first_parameter(path, resource):
    assert stage.route_resource(path) == resource


@pytest.mark.parametrize(
    "acl", [b"export function checkPermission(user) {}\n", b"def custom_permission_check(): pass\n"]
)
def test_a_file_without_a_security_signal_is_reported_instead_of_targeted(tmp_path, acl):
    files = {
        "lib/format.ts": b"export const pad = (s) => s.padStart(2)\n",
        "lib/acl.code": acl,
        "views/card.html": b'<div [innerHTML]="text"></div>\n',
    }
    scope, component = _owned_sources(tmp_path, files, sorted(files))
    targets = stage.analysis_targets(scope, component, {"data_flows": {"data_flows": []}}, [])
    # Authorization logic in an identifier and a template sink are signals; formatting is not.
    assert {t["evidence"]["file"] for t in targets} == {"lib/acl.code", "views/card.html"}
    assert stage.unexamined_files(component, targets) == [(scope.repositories[0].repository_id, "lib/format.ts")]


def test_program_files_outside_every_component_are_listed_per_directory_and_capped(tmp_path):
    files = {"src/api.ts": b"x\n", "top.js": b"x\n", **{f"lib/m{n:02}.ts": b"x\n" for n in range(12)}}
    scope, component = _owned_sources(tmp_path, files, ["src/api.ts"])
    listing = stage.unowned_listing(scope, [component], lambda rid, path: path, per_directory=3)
    assert listing == [
        ("lib/", 12, ["lib/m00.ts", "lib/m01.ts", "lib/m02.ts"]),
        ("(repository root)", 1, ["top.js"]),
    ]
    # The counts the report keeps are the same ones the listing starts from.
    summary = stage.unowned_summary(scope, [component], lambda rid, path: path)
    assert [(row["directory"], row["files"]) for row in summary["by_directory"]] == [(d, n) for d, n, _ in listing]


def test_unowned_coverage_uses_the_existing_assignment_exclusions(tmp_path):
    files = {
        "frontend/src/main.ts": b"export const app = true\n",
        "frontend/src/assets/private/three.js": b"var THREE = {}\n",
        "frontend/src/assets/private/dat.gui.min.js": b"var gui = {}\n",
        "frontend/src/assets/private/stats.min.js": b"var stats = {}\n",
        "frontend/src/mocks/ng-gallery.ts": b"export class Gallery {}\n",
        "frontend/src/vitest.d.ts": b'/// <reference types="vitest/globals" />\n',
        "frontend/src/assets/scene.js": b"export const scene = {}\n",
        "templates/customer.html": b"<p>{{ customer }}</p>\n",
    }
    scope, component = _owned_sources(tmp_path, files, ["frontend/src/main.ts"])
    assert [path for _, path in stage.unowned_sources(scope, [component])] == [
        "frontend/src/assets/scene.js",
        "templates/customer.html",
    ]
    assert stage.unowned_summary(scope, [component], lambda rid, path: path)["files"] == 2
    listing = stage.unowned_listing(scope, [component], lambda rid, path: path)
    assert sum(count for _, count, _ in listing) == 2


def test_server_side_templates_and_further_languages_count_as_program_code(tmp_path):
    """REQ-004: a template renders request data, so code outside every component includes it."""
    files = {
        "src/api.ts": b"x\n",
        "Views/Home/Index.cshtml": b"x\n",
        "app/views/users/show.html.erb": b"x\n",
        "templates/page.html": b"x\n",
        "src/main/webapp/search.jsp": b"x\n",
        "Module1.vb": b"x\n",
        # Plain HTML outside a templates or views folder is a page, not a template.
        "static/index.html": b"x\n",
        "README.html": b"x\n",
    }
    scope, component = _owned_sources(tmp_path, files, ["src/api.ts"])
    assert [path for _, path in stage.unowned_sources(scope, [component])] == [
        "Module1.vb",
        "Views/Home/Index.cshtml",
        "app/views/users/show.html.erb",
        "src/main/webapp/search.jsp",
        "templates/page.html",
    ]


def test_program_files_outside_every_component_are_summarised_by_directory(tmp_path):
    files = {
        "src/api.ts": b"x\n",
        "lib/parse.ts": b"x\n",
        "lib/sub/hash.py": b"x\n",
        "tools/build.js": b"x\n",
        "lib/parse.test.ts": b"x\n",
        "tests/api_test.py": b"x\n",
        "docs/guide.md": b"x\n",
        "config.json": b"{}\n",
    }
    scope, component = _owned_sources(tmp_path, files, ["src/api.ts"])
    assert stage.unowned_summary(scope, [component], lambda rid, path: path) == {
        "files": 3,
        "by_directory": [{"directory": "lib/", "files": 2}, {"directory": "tools/", "files": 1}],
    }
    assert (
        stage.unowned_summary(
            scope,
            [
                {
                    **component,
                    "paths": component["paths"]
                    + [
                        {"repository_id": component["repository_ids"][0], "path": p}
                        for p in ("lib/parse.ts", "lib/sub/hash.py", "tools/build.js")
                    ],
                }
            ],
            lambda rid, path: path,
        )
        is None
    )


def test_evidence_preload_serves_cited_ranges_inside_the_job_bounds(tmp_path):
    files = {"a.ts": b"".join(b"line_%d()\n" % n for n in range(1, 301)), "foreign.ts": b"x()\n"}
    scope, component = _owned_sources(tmp_path, files, ["a.ts"])
    rid = scope.repositories[0].repository_id
    allowed = stage.source_selection([component])
    cited = [
        {"repository_id": rid, "file": "a.ts", "line": 10},
        {"repository_id": rid, "file": "a.ts", "line": 50},
        {"repository_id": rid, "file": "a.ts", "line": 260},
        {"repository_id": rid, "file": "foreign.ts", "line": 1},
    ]
    # Overlapping ranges merge, the end clamps to the file, and an unselected file is never served.
    assert stage.evidence_preload(scope, cited, allowed, room=100_000, max_windows=36) == [
        (rid, "a.ts", 1, 140),
        (rid, "a.ts", 230, 300),
    ]
    assert stage.evidence_preload(scope, cited, allowed, room=100_000, max_windows=1) == [(rid, "a.ts", 1, 140)]
    assert stage.evidence_preload(scope, cited, allowed, room=100, max_windows=36) == []


def test_model_components_drop_only_the_path_hashes(tmp_path):
    scope, components, _, _, _ = sources(tmp_path)
    original = copy.deepcopy(components)
    view = stage.model_components(components)
    assert components == original
    assert [row for c in view for row in c["paths"]] == [
        {k: v for k, v in row.items() if k != "sha256"} for c in original for row in c["paths"]
    ]
    assert all(
        {k: v for k, v in c.items() if k != "paths"} == {k: v for k, v in o.items() if k != "paths"}
        for c, o in zip(view, original, strict=True)
    )


def _many_paths(count):
    rid = "repo-1"
    rows = [
        dict(repository_id=rid, path=f"app/area{i // 500}/views/group{i // 50:03d}/module_{i:05d}.py", sha256="a" * 64)
        for i in range(count)
    ]
    component = dict(id="component-1", local_id="web", name="Web", tier="application", repository_ids=[rid])
    return rid, [dict(component, paths=[dict(repository_id=rid, path="manage.py", sha256="b" * 64), *rows])]


def _size(components):
    return len(json.dumps({"components": components}, ensure_ascii=False).encode())


def test_architecture_components_name_paths_of_their_repository_without_hashes():
    rid, components = _many_paths(3)
    components[0]["paths"].append(dict(repository_id="repo-2", path="shared.py", sha256="c" * 64))
    original = copy.deepcopy(components)
    (view,) = stage.architecture_components(components, rid, _size, 1_000_000)
    assert components == original
    assert view["paths"] == [
        "manage.py",
        *(row["path"] for row in original[0]["paths"][1:4]),
        dict(repository_id="repo-2", path="shared.py"),
    ]
    assert {k: v for k, v in view.items() if k != "paths"} == {k: v for k, v in original[0].items() if k != "paths"}


def test_architecture_components_fold_the_largest_deep_folders_first_within_the_budget():
    rid, components = _many_paths(2400)
    original = copy.deepcopy(components)
    kept = "app/area1/views/group010/module_00500.py"
    assert _size(stage.architecture_components(components, rid, _size, 10**9)) > 100_000
    (view,) = stage.architecture_components(components, rid, _size, 100_000, keep=frozenset({kept}))
    assert components == original and _size([view]) <= 100_000
    # Only as many of the deepest folders as needed lose their file names; each keeps a count.
    assert view["folded_paths"] == [
        {"folder": f"app/area0/views/group00{i}/", "files": 50} for i in range(len(view["folded_paths"]))
    ]
    assert view["omitted_paths"] == 50 * len(view["folded_paths"]) == 2401 - len(view["paths"])
    assert "manage.py" in view["paths"] and kept in view["paths"]
    # A tighter budget folds shallower folders; the kept and top-level files stay listed.
    (shallow,) = stage.architecture_components(components, rid, _size, 600, keep=frozenset({kept}))
    assert shallow["paths"] == ["manage.py", kept]
    assert shallow["folded_paths"][0] == {"folder": "app/area0/views/", "files": 500}
    assert shallow["omitted_paths"] == sum(row["files"] for row in shallow["folded_paths"]) == 2399
    # Without room even for the kept files, one count per component remains.
    (least,) = stage.architecture_components(components, rid, _size, 100, keep=frozenset({kept}))
    assert least["paths"] == [] and least["folded_paths"] == [{"folder": "./", "files": 2401}]
    assert least["omitted_paths"] == 2401


def test_bounded_components_fold_each_repository_s_folders_only_beyond_the_budget():
    rid, components = _many_paths(2400)
    components[0]["paths"] += [
        dict(repository_id="repo-2", path=f"lib/part{i // 100}/file_{i:04d}.js", sha256="c" * 64) for i in range(400)
    ]
    original = copy.deepcopy(components)
    assert stage.bounded_components(components, _size, 10**9) == stage.model_components(components)
    (view,) = stage.bounded_components(components, _size, 20_000)
    assert components == original and _size([view]) <= 20_000
    assert all(set(row) == {"repository_id", "path"} for row in view["paths"])
    folders = {(row["repository_id"], row["folder"]): row["files"] for row in view["folded_paths"]}
    assert view["omitted_paths"] == sum(folders.values()) == 2801 - len(view["paths"])
    # Each repository's folders are counted on their own, even where two share a name.
    assert {repository for repository, _ in folders} == {rid, "repo-2"}
    # Without room for any listed file, one count per repository remains.
    (least,) = stage.bounded_components(components, _size, 100)
    assert least["paths"] == []
    assert least["folded_paths"] == [
        {"repository_id": rid, "folder": "./", "files": 2401},
        {"repository_id": "repo-2", "folder": "./", "files": 400},
    ]


def test_owned_sources_list_each_readable_path_once_under_its_owner():
    components = [
        dict(
            id="component-a",
            name="API",
            paths=[
                dict(repository_id="repo-1", path="api/b.ts", sha256="1" * 64),
                dict(repository_id="repo-1", path="api/a.ts", sha256="2" * 64),
            ],
        ),
        dict(id="component-b", name="Web", paths=[dict(repository_id="repo-2", path="web/main.ts", sha256="3" * 64)]),
    ]
    original = copy.deepcopy(components)
    readable = {("repo-1", "api/a.ts"), ("repo-1", "api/b.ts"), ("repo-1", "lib/shared.ts"), ("repo-2", "web/main.ts")}
    assert stage.owned_sources(components, readable) == {
        "repo-1": {"component-a": ["api/a.ts", "api/b.ts"], stage.OTHER_SOURCES: ["lib/shared.ts"]},
        "repo-2": {"component-b": ["web/main.ts"]},
    }
    # Only readable sources are listed: a component's path outside them is not added.
    assert stage.owned_sources(components, {("repo-1", "api/a.ts")}) == {"repo-1": {"component-a": ["api/a.ts"]}}
    assert stage.listed_components(components) == [
        dict(id="component-a", name="API"),
        dict(id="component-b", name="Web"),
    ]
    assert components == original


@pytest.mark.parametrize("line,problem", [(2, "blank"), (3, "comment")])
def test_a_non_executable_finding_anchor_is_named_for_an_anchor_only_correction(tmp_path, line, problem):
    from runtime.assessment_host import Rejection

    source = b"result = request.args['input']\n\n# Blocking sleep helper\nsleep(result)\n"
    repo = RepositoryView("repo-" + "1" * 16, tmp_path / "repo", "b" * 40, "c" * 64, {"app.py": source})
    scope = AssessmentScope((repo,), tmp_path / "output")
    digest = hashlib.sha256(source).hexdigest()
    component = dict(
        id="component-1",
        name="Service",
        tier="application",
        repository_ids=[repo.repository_id],
        paths=[dict(repository_id=repo.repository_id, path="app.py", sha256=digest)],
    )
    evidence = dict(repository_id=repo.repository_id, file="app.py", line=line, sha256=digest)
    identity = dict(
        schema_version=2, source_scope_sha256=scope.inventory()["scope_sha256"], component_inventory_fingerprint=FP
    )
    ranges = [dict(repository_id=repo.repository_id, path="app.py", sha256=digest, start_line=1, end_line=4)]
    flows = dict(component_inventory_fingerprint=FP, data_flows=[])
    with pytest.raises(Rejection) as raised:
        stage.validate_stride(scope, component, [component], flows, stride(component, evidence, identity), ranges)
    assert problem in str(raised.value)
    assert [row["line"] for row, _ in raised.value.anchors] == [line]
    # An executable anchor passes the same validation.
    stage.validate_stride(
        scope, component, [component], flows, stride(component, {**evidence, "line": 1}, identity), ranges
    )


@pytest.mark.parametrize(
    "damage",
    ["coverage-mismatch", "missing-category", "stale-identity"],
)
def test_stride_coverage_and_identity_are_derived_before_validation(tmp_path, damage):
    """MR-17: what the controller knows is set, not checked and returned to the model."""
    scope, components, evidence, ranges, identity = sources(tmp_path)
    component = components[0]
    artifact = stride(component, evidence[0], identity)
    flows = dict(component_inventory_fingerprint=FP, data_flows=[])
    if damage == "coverage-mismatch":
        artifact["coverage"] = [dict(row, disposition="no-evidence", finding_ids=[]) for row in artifact["coverage"]]
    elif damage == "missing-category":
        artifact["coverage"] = [row for row in artifact["coverage"] if row["category"] != "Tampering"]
    else:
        artifact.update(component_name="Renamed", source_scope_sha256="0" * 64)
    with pytest.raises(ExchangeError):
        stage.validate_stride(scope, component, [component], flows, copy.deepcopy(artifact), ranges[:1])
    normalized = stage.stride_normalizer([], component, identity)(copy.deepcopy(artifact))
    stage.validate_stride(scope, component, [component], flows, normalized, ranges[:1])
    tampering = next(row for row in normalized["coverage"] if row["category"] == "Tampering")
    assert tampering["disposition"] == "finding" and tampering["finding_ids"] == ["issue-1"]
    assert [row["category"] for row in normalized["coverage"]] == list(stage.STRIDE_CATEGORIES)


@pytest.mark.parametrize(
    "title,expected",
    [
        ("Unvalidated input reaches the handler (old/place.py:99)", "Unvalidated input reaches the handler (app.py:1)"),
        ("Unvalidated input reaches the handler", "Unvalidated input reaches the handler (app.py:1)"),
        ("A" * 75, "A" * 75),
        # The title rule allows one trailing bracket; a second one broke a valid model title.
        ("Basket checkout lacks ownership check (IDOR)", "Basket checkout lacks ownership check (IDOR)"),
    ],
    ids=["replaced", "added", "dropped-when-too-long", "own-bracket-kept"],
)
def test_a_title_location_comes_from_its_anchor(tmp_path, title, expected):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    artifact = stride(components[0], evidence[0], identity)
    artifact["threats"][0]["title"] = title
    normalized = stage.stride_normalizer([], components[0], identity)(artifact)
    assert normalized["threats"][0]["title"] == expected
    assert Draft202012Validator(stage.contract("multi-repo-stride.schema.json")).is_valid(normalized)


@pytest.mark.parametrize("file", ["assets/logo@2x.ts", "src/app (copy).py"], ids=["at-digit", "bracket"])
def test_a_title_keeps_no_location_its_rule_rejects(file):
    assert stage.located_title("Weak hash protects reset tokens", {"file": file, "line": 3}) == (
        "Weak hash protects reset tokens"
    )


def test_a_repeated_finding_id_is_named_by_the_review_not_the_derived_coverage(tmp_path):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    component = components[0]
    artifact = stride(component, evidence[0], identity)
    artifact["threats"].append(copy.deepcopy(artifact["threats"][0]))
    normalized = stage.stride_normalizer([], component, identity)(artifact)
    assert Draft202012Validator(stage.contract("multi-repo-stride.schema.json")).is_valid(normalized)
    flows = dict(component_inventory_fingerprint=FP, data_flows=[])
    with pytest.raises(ExchangeError, match="identities are not unique"):
        stage.validate_stride(scope, component, [component], flows, normalized, ranges[:1])


def test_the_control_job_may_only_choose_a_placeable_domain():
    """MR-17 (RC-L): the output tool enforces the §6 domains `validate_controls` accepts."""
    from jsonschema import Draft202012Validator

    schema = stage.controls_contract()
    domain = schema["properties"]["security_controls"]["items"]["properties"]["domain"]
    assert domain["enum"] == list(stage._placeable_domains())
    assert not stage._unplaced_controls(
        [
            dict(control="x", effectiveness="Weak", component_ids=[], evidence=[], assessment="-", domain=d)
            for d in domain["enum"]
        ]
    )
    assert not Draft202012Validator(domain).is_valid("Recovery")


@pytest.mark.parametrize("guard_file", ["lib/insecurity.ts", "shared/owner.js"])
def test_the_middleware_a_route_runs_reaches_its_target_and_preload(tmp_path, guard_file):
    """A guard defined outside handler and registration is served with the target that relies on it."""
    registration = "server.ts"
    files = {
        registration: b"const app = express()\n" + b"\n" * 600 + b"app.get('/wallet', bindOwner(), balance())\n",
        "routes/wallet.ts": b"export const balance = () => (req, res) => res.json(lookup(req.body.UserId))\n",
        guard_file: b"\n" * 40 + b"export const bindOwner = () => (req, res, next) => {\n"
        b"  req.body.UserId = req.user.id\n  next()\n}\n",
    }
    scope, component = _owned_sources(tmp_path, files, [registration, "routes/wallet.ts"])
    rid = scope.repositories[0].repository_id
    route = _route("R-1", "GET", "/wallet", registration, 602)
    architecture = {
        "data_flows": {"data_flows": []},
        "route_inventories": {rid: {"routes": [route]}},
        "route_handler_modules": {rid: {"R-1": "routes/wallet.ts"}},
        "route_middleware": {rid: {"R-1": [[guard_file, 41, 44]]}},
    }
    by_file = {t["evidence"]["file"]: t for t in stage.analysis_targets(scope, component, architecture, [])}
    target = by_file["routes/wallet.ts"]
    assert target["middleware"] == [[rid, guard_file, 41, 44]]
    # The guard's file is no component source, yet the target may read it.
    allowed = stage.source_selection([component]) | stage.related_sources([target])
    assert (rid, guard_file) in allowed
    supplied = stage.supporting_preload(scope, [target], [], allowed, context={})
    assert (rid, guard_file, 41, 44) in supplied
    # A route without resolved middleware names none.
    architecture["route_middleware"] = {}
    by_file = {t["evidence"]["file"]: t for t in stage.analysis_targets(scope, component, architecture, [])}
    assert "middleware" not in by_file["routes/wallet.ts"]
    assert all(
        p[1] != guard_file
        for p in stage.supporting_preload(scope, [by_file["routes/wallet.ts"]], [], allowed, context={})
    )


@pytest.mark.parametrize("handler,helper", [("routes/read.ts", "lib/parser.ts"), ("api/get.js", "shared/check.js")])
def test_supporting_sources_close_guard_and_helper_gaps_without_more_jobs(tmp_path, handler, helper):
    import posixpath

    spec = posixpath.relpath(helper, posixpath.dirname(handler))
    files = {
        "entry.ts": b"const app = express()\n"
        + b"\n" * 396
        + b"app.use('/records', authorize())\n"
        + b"\n" * 202
        + b"app.get('/records', read())\n",
        handler: f"import {{ parse }} from '{spec}'\nexport const read = req => parse(req.body.xml)\n".encode(),
        helper: b"export const parse = xml => parser.parse(xml, { resolveEntities: true })\n",
        "lib/unrelated.ts": b"export const secret = 'unrelated-private-data'\n",
    }
    scope, component = _owned_sources(tmp_path, files, [handler, "entry.ts"])
    rid = scope.repositories[0].repository_id
    target = {
        "local_id": "surface-read",
        "evidence": {"repository_id": rid, "file": handler, "line": 2},
        "related": [[rid, "entry.ts", 400, 799]],
        "guard_lines": [[rid, "entry.ts", 398]],
        "imports": [[rid, helper]],
        "routes": [{"line": 601, "path": "/records"}],
    }
    batches = stage.target_batches(
        scope, [target], room=100_000, max_targets=64, max_windows=36, window_lines=400, max_unserved=6
    )
    assert len(batches) == 1
    allowed = stage.source_selection([component]) | stage.related_sources([target])
    original = batches[0][1]
    supplied = stage.supporting_preload(scope, [target], original, allowed, context={})
    assert not any(p[1] == "entry.ts" and p[2] <= 398 <= p[3] for p in original)
    assert any(p[1] == "entry.ts" and p[2] <= 398 <= p[3] for p in supplied)
    assert any(p[1] == helper for p in supplied)
    assert all(p[1] != "lib/unrelated.ts" for p in supplied)
    assert supplied[: len(original)] == original and len(batches) == 1
    assert stage.served_bytes(scope, supplied) - stage.served_bytes(scope, original) <= stage.MAX_SUPPORT_BYTES
    # Existing control code remains visible too; reads do not imply a vulnerability.
    assert "authorize()" in "\n".join(text for p in supplied for text in stage.read_slice(scope, *p)["lines"])
    # Reapplying the supplement never duplicates source or spends more budget.
    assert stage.supporting_preload(scope, [target], supplied, allowed, context={}) == supplied


@pytest.mark.parametrize("limit", ["bytes", "windows", "authority"])
def test_supporting_sources_respect_capacity_and_read_authority(tmp_path, limit):
    files = {"entry.ts": b"authorize()\n" * 700, "private.ts": b"secret()\n"}
    scope, component = _owned_sources(tmp_path, files, ["entry.ts"])
    rid = scope.repositories[0].repository_id
    target = {
        "evidence": {"repository_id": rid, "file": "entry.ts", "line": 601},
        "guard_lines": [[rid, "private.ts", 1]],
    }
    original = [(rid, "entry.ts", 400, 700)]
    context = {}
    if limit == "bytes":
        context = {"already_supplied": "x" * 253_000}
    elif limit == "windows":
        original = [(rid, "entry.ts", n, n) for n in range(601, 637)]
    allowed = stage.source_selection([component])
    supplied = stage.supporting_preload(scope, [target], original, allowed, context=context)
    assert supplied == original


def test_supporting_sources_do_not_spend_the_budget_on_overlap_or_one_large_import(tmp_path):
    files = {
        "handler.ts": b"import { authorize } from './aaa-large'\n"
        b"import { parse } from './zzz-parser'\nparse(request.body)\n",
        "entry.ts": b"authorize()\n" * 700,
        "aaa-large.ts": b"authorize(request)\n" * 900,
        "zzz-parser.ts": b"export const parse = xml => parser.parse(xml, { resolveEntities: true })\n",
    }
    scope, component = _owned_sources(tmp_path, files, ["handler.ts", "entry.ts", "aaa-large.ts"])
    rid = scope.repositories[0].repository_id
    target = {
        "evidence": {"repository_id": rid, "file": "handler.ts", "line": 3},
        "guard_lines": [[rid, "entry.ts", 398], [rid, "entry.ts", 399]],
    }
    original = [(rid, "handler.ts", 1, 3), (rid, "entry.ts", 1, 399), (rid, "entry.ts", 400, 700)]
    owned = stage.source_selection([component])
    supplied = stage.supporting_preload(
        scope, [target], original, owned | {(rid, "zzz-parser.ts")}, context={}, component_sources=owned
    )
    extra = supplied[len(original) :]
    assert extra[0][1] == "zzz-parser.ts"
    assert all(p[1] != "entry.ts" for p in extra)
    assert any(p[1] == "aaa-large.ts" for p in extra)
    assert len(extra) <= stage.MAX_SUPPORT_WINDOWS
    assert stage.served_bytes(scope, supplied) - stage.served_bytes(scope, original) <= stage.MAX_SUPPORT_BYTES
    for i, p in enumerate(supplied):
        assert not any(p[:2] == q[:2] and max(p[2], q[2]) <= min(p[3], q[3]) for q in supplied[i + 1 :])


def test_review_targets_follow_exact_registration_and_mechanism_sources(tmp_path):
    rid = "repo-" + "1" * 16

    def target(file, line):
        return {
            "evidence": {"repository_id": rid, "file": file, "line": 1},
            "related": [[rid, "entry.ts", 400, 799]],
            "routes": [{"line": line}],
        }

    read, write = target("read.ts", 601), target("write.ts", 602)
    finding = {
        "evidence": {"repository_id": rid, "file": "entry.ts", "line": 601},
        "mechanism_trace": {"input": {"repository_id": rid, "file": "input.ts", "line": 4}},
    }
    chosen = stage.review_targets([finding], [read, write])
    assert read in chosen and write not in chosen
    assert any(t["evidence"]["file"] == "input.ts" for t in chosen)
    assert stage.review_targets([], [read, write]) == []


def test_stride_accepts_bounded_action_title_and_preserves_it_in_legacy_projection(tmp_path):
    from model.build_threat_model_yaml import build_mitigations
    from orchestrator.assessment_workspace import Namespaces, project_document

    scope, components, evidence, ranges, identity = sources(tmp_path)
    artifact = stride(components[0], evidence[0], identity)
    title = "Validate request fields before processing"
    artifact["threats"][0]["mitigation_title"] = title
    schema = stage.contract("multi-repo-stride.schema.json")
    assert Draft202012Validator(schema).is_valid(artifact)
    assert stage._comparison(artifact)["threats"][0]["mitigation_title"] == title
    projected = project_document(artifact, Namespaces(scope))
    finding = {**projected["threats"][0], "id": "T-001"}
    assert build_mitigations([finding])[0]["title"] == title
    artifact["threats"][0]["mitigation_title"] = "x" * 81
    assert not Draft202012Validator(schema).is_valid(artifact)


@pytest.mark.parametrize(("depth", "expected"), [("standard", []), ("quick", []), ("thorough", ["src/format.ts"])])
def test_thorough_depth_gives_every_signal_free_program_file_a_coverage_target(tmp_path, depth, expected):
    sources = {
        "src/format.ts": b"export const label = (value: string) => value.trim()\n",
        "src/format.spec.ts": b"it('trims', () => expect(label(' a ')).toBe('a'))\n",
    }
    scope, component = _owned_sources(tmp_path, sources, list(sources))
    targets = stage.analysis_targets(scope, component, {"data_flows": {"data_flows": []}}, [], depth=depth)
    assert [t["evidence"]["file"] for t in targets if t.get("coverage")] == expected
    assert all(t["kinds"] == ["coverage"] for t in targets if t.get("coverage"))
    unexamined = {path for _, path in stage.unexamined_files(component, targets)}
    assert ("src/format.ts" in unexamined) is (depth != "thorough")


@pytest.mark.parametrize(
    "source",
    [
        b'<div [innerHTML]="body"></div>\n',
        b"export const authInterceptor: HttpInterceptorFn = (req, next) => next(req)\n",
        b"export const adminGuard: CanActivateFn = () => true\n",
        b"localStorage.setItem('k', value)\n",
        b'<p v-html="text"></p>\n',
    ],
)
def test_client_code_has_its_own_security_signals(source):
    assert stage.has_security_signal(source)


def test_plain_client_markup_has_no_security_signal():
    assert not stage.has_security_signal(b'<button class="primary" (click)="next()">Next</button>\n')


def test_a_boundary_batch_takes_its_identity_from_its_crossing_input():
    projection = dict(
        source_scope_sha256="1" * 64,
        component_inventory_fingerprint=FP,
        assessment_input_fingerprint="sha256:" + "2" * 64,
        signals=[],
    )
    answer = dict(
        schema_version=2,
        source_scope_sha256="0" * 64,
        component_inventory_fingerprint="sha256:" + "b" * 64,
        assessment_input_fingerprint="sha256:" + "c" * 64,
        candidates=[],
        dispositions=[],
    )
    normalized = stage.boundary_identity_normalizer(projection)(answer)
    identity = ("source_scope_sha256", "component_inventory_fingerprint", "assessment_input_fingerprint")
    assert {key: normalized[key] for key in identity} == {key: projection[key] for key in identity}
    assert normalized["candidates"] == [] and normalized["dispositions"] == []


def test_every_unrefuted_injection_decision_names_the_source_of_its_values():
    """REQ-009: the review must say where injection values come from; constant and configuration need citations."""
    from contexts.multi_repo_analysis import input_source_errors

    findings = [
        {"local_id": "sql", "cwe": "CWE-89"},
        {"local_id": "authz", "cwe": "CWE-862"},
        {"local_id": "xss", "cwe": ["CWE-79"]},
        {"local_id": "gone", "cwe": "CWE-78"},
        {"local_id": "const", "cwe": "CWE-943"},
    ]
    evidence = [{"repository_id": "r", "file": "a.js", "line": 1, "sha256": "0" * 64}]
    artifact = {
        "decisions": [
            {"local_id": "sql", "verdict": "verified", "evidence": evidence},
            {"local_id": "authz", "verdict": "verified", "evidence": evidence},
            {
                "local_id": "xss",
                "verdict": "ambiguous",
                "evidence": evidence,
                "input_source": {"kind": "outside", "reason": "From the query string.", "evidence_indices": [3]},
            },
            {"local_id": "gone", "verdict": "refuted", "evidence": evidence},
            {
                "local_id": "const",
                "verdict": "verified",
                "evidence": evidence,
                "input_source": {"kind": "constant", "reason": "Looks like a constant.", "evidence_indices": []},
            },
        ]
    }
    errors = input_source_errors(findings, artifact)
    assert [error.split(":")[0] for error in errors] == ["sql", "xss", "const"]
    artifact["decisions"][0]["input_source"] = {
        "kind": "unknown",
        "reason": "Callers not served.",
        "evidence_indices": [],
    }
    artifact["decisions"][2]["input_source"]["evidence_indices"] = [0]
    artifact["decisions"][4]["input_source"]["evidence_indices"] = [0]
    for row in artifact["decisions"]:
        if source := row.get("input_source"):
            source["values"] = [
                dict(
                    name="value",
                    kind=source["kind"],
                    safeguard="unknown",
                    flow=source["reason"],
                    evidence_indices=source["evidence_indices"],
                )
            ]
    assert input_source_errors(findings, artifact) == []


@pytest.mark.parametrize("depth", ["quick", "standard", "thorough"])
def test_unknown_source_cannot_verify_exploitation(tmp_path, depth):
    scope, components, finding, ranges, review = _mechanism_review(tmp_path)
    decision = review["decisions"][0]
    decision["input_source"] = dict(
        kind="unknown",
        reason="The caller was not served.",
        evidence_indices=[],
        values=[
            dict(name="query", kind="unknown", safeguard="unknown", flow="Caller not served.", evidence_indices=[])
        ],
    )
    allowed = stage.source_selection(components)
    with pytest.raises(Rejection, match="source"):
        stage.validate_evidence_review(scope, [finding], FP, review, ranges, allowed, depth=depth)
    decision["verdict"] = "ambiguous"
    stage.validate_evidence_review(scope, [finding], FP, review, ranges, allowed, depth=depth)
    finding["evidence_tier"] = "insecure-practice"
    decision["verdict"] = "verified"
    stage.validate_evidence_review(scope, [finding], FP, review, ranges, allowed, depth=depth)


@pytest.mark.parametrize("depth", ["quick", "standard", "thorough"])
@pytest.mark.parametrize("change", ["mixed", "missing", "uncited", "foreign", "all_protected", "hidden_gap", "invalid"])
def test_reviewed_value_paths(tmp_path, depth, change):
    scope, components, finding, ranges, review = _mechanism_review(tmp_path)
    source = review["decisions"][0]["input_source"]
    paths = source["values"]
    paths.append(dict(paths[0], name="id", safeguard="effective", flow="The ID uses a bound parameter."))
    if change == "missing":
        del source["values"]
    elif change == "uncited":
        paths[0]["evidence_indices"] = []
    elif change == "foreign":
        paths[0]["evidence_indices"] = [7]
    elif change == "all_protected":
        paths[0]["safeguard"] = "effective"
    elif change == "hidden_gap":
        paths[1]["kind"] = "unknown"
    elif change == "invalid":
        paths[1]["safeguard"] = "safe"

    def validate():
        stage.validate_evidence_review(
            scope, [finding], FP, review, ranges, stage.source_selection(components), depth=depth
        )

    if change == "mixed":
        validate()
    else:
        with pytest.raises(stage.ExchangeError if change == "invalid" else Rejection):
            validate()


@pytest.mark.parametrize("depth", ["quick", "standard", "thorough"])
@pytest.mark.parametrize("origin", ["request", "stored record", "tenant setting"])
def test_external_input_paths_across_injection_families(tmp_path, depth, origin):
    from shared._injection import INJECTION_CWES

    scope, components, finding, ranges, review = _mechanism_review(tmp_path)
    source = review["decisions"][0]["input_source"]
    source["values"][0].update(name=origin, flow=f"Read from {origin} and passed through unchanged.")
    for cwe in sorted(INJECTION_CWES):
        finding["cwe"] = cwe
        stage.validate_evidence_review(
            scope, [finding], FP, review, ranges, stage.source_selection(components), depth=depth
        )
        missing = copy.deepcopy(review)
        del missing["decisions"][0]["input_source"]
        with pytest.raises(Rejection, match="source"):
            stage.validate_evidence_review(
                scope, [finding], FP, missing, ranges, stage.source_selection(components), depth=depth
            )
