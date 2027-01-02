"""Runtime hypotheses keep controls and admitted sources through export (REQ-049)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from contexts import multi_repo_analysis as stage
from jsonschema import Draft202012Validator
from model.build_threat_model_yaml import build_assessment_model
from model.merge_threats import _merge_member_metadata, combined_verification_context
from renderers.render_pentest_tasks import build_document
from runtime.assessment_host import ExchangeError
from shared.assessment_sources import (
    MISSING_CONTEXT_NOTE,
    SALVAGED_CONTEXT_NOTE,
    open_questions,
    runtime_details,
    validate_portable_model,
)
from validators.validate_intermediate import validate_pentest_tasks, validate_threat_model_output

from tests.test_multi_repo_analysis import FP, sources, stride
from tests.test_multi_repo_builder import inputs
from tests.test_pentest_tasks import _merged, _stride_threat

ROOT = Path(__file__).resolve().parents[1]


def context(evidence):
    return {
        "version": 1,
        "variants": [
            {
                "id": "search",
                "request": {"method": "GET", "path": "/search", "inputs": [{"location": "query", "name": "q"}]},
                "hypothesis": "A condition in the quoted input changes the selected records",
                "mechanism": {"expression": "SELECT id FROM items WHERE name = '<input>'", "binding": "concatenated"},
                "processing": [
                    {
                        "operation": "filter",
                        "description": "Reject uppercase UNION before decoding",
                        "evidence": [evidence],
                    },
                    {"operation": "decode", "description": "Decode the accepted value", "evidence": [evidence]},
                ],
                "controls": [
                    {
                        "kind": "blacklist",
                        "description": "Case-sensitive keyword match",
                        "status": "observed",
                        "limitation": "Other predicates require a runtime check",
                        "evidence": [evidence],
                    }
                ],
                "prerequisites": ["Operator supplies a known harmless record"],
                "expected_observations": ["The selected id stays stable for the baseline and true condition"],
                "negative_controls": ["Repeat a false condition and compare the selected id, not a reflected input"],
                "unknowns": ["Deployed database driver is unknown"],
                "evidence": [evidence],
                "required_capabilities": ["query"],
            }
        ],
    }


def test_context_survives_assembly_and_pentest_export(tmp_path):
    scope, kwargs = inputs(tmp_path)
    finding = kwargs["merged"]["threats"][0]
    expected = context(copy.deepcopy(finding["evidence"]))
    finding["verification_context"] = expected
    document, _ = build_assessment_model(scope, **kwargs)
    validate_portable_model(document)
    assert validate_threat_model_output(document)[0]
    exported = next(t for t in document["threats"] if t["id"] == finding["t_id"])
    assert exported["verification_context"] == expected
    for dialect in ("generic", "strix"):
        tasks = build_document(
            _merged(_stride_threat(verification_context=exported["verification_context"])),
            dialect,
            "appsec-assessment.yaml",
            None,
            "fixture",
        )
        task = tasks["tasks"][0]
        assert task["verification_context"] == expected
        assert task["test_strategy"]["variants"][0]["negative_controls"] == expected["variants"][0]["negative_controls"]
        assert validate_pentest_tasks(tasks)[0]
    finding.pop("verification_context")
    older, _ = build_assessment_model(scope, **kwargs)
    assert validate_threat_model_output(older)[0]
    assert "verification_context" not in older["threats"][0]


@pytest.mark.parametrize("mutation", ["outside-job", "unread", "stale", "duplicate"])
def test_context_sources_must_be_served(tmp_path, mutation):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    artifact = stride(components[0], evidence[0], identity)
    artifact["threats"][0]["verification_context"] = context(copy.deepcopy(evidence[0]))
    flows = dict(component_inventory_fingerprint=FP, data_flows=[])
    stage.validate_stride(scope, components[0], components, flows, artifact, ranges[:1])
    ctx = artifact["threats"][0]["verification_context"]
    if mutation == "outside-job":
        ctx["variants"][0]["evidence"] = [evidence[1]]
        components = components[:1]
    elif mutation == "unread":
        ctx["variants"][0]["evidence"] = [evidence[1]]
    elif mutation == "stale":
        ctx["variants"][0]["evidence"][0]["sha256"] = "0" * 64
    else:
        ctx["variants"].append(copy.deepcopy(ctx["variants"][0]))
    with pytest.raises((ExchangeError, ValueError)):
        stage.validate_stride(scope, components[0], components, flows, artifact, ranges[:1])


@pytest.mark.parametrize("mutation", ["unread", "stale", "duplicate"])
def test_a_context_that_alone_keeps_a_survey_result_rejected_goes_and_the_findings_stay(tmp_path, mutation):
    """REQ-049: after the last correction a faulty runtime context costs the context, not the survey job."""
    scope, components, evidence, ranges, identity = sources(tmp_path)
    artifact = stride(components[0], evidence[0], identity)
    artifact["threats"][0]["verification_context"] = context(copy.deepcopy(evidence[0]))
    ctx = artifact["threats"][0]["verification_context"]
    if mutation == "unread":
        ctx["variants"][0]["evidence"] = [evidence[1]]
    elif mutation == "stale":
        ctx["variants"][0]["evidence"][0]["sha256"] = "0" * 64
    else:
        ctx["variants"].append(copy.deepcopy(ctx["variants"][0]))
    flows = dict(component_inventory_fingerprint=FP, data_flows=[])
    with pytest.raises((ExchangeError, ValueError)) as rejected:
        stage.validate_stride(scope, components[0], components, flows, artifact, ranges[:1])
    kept = stage.stride_salvage(copy.deepcopy(artifact), rejected.value)
    stage.validate_stride(scope, components[0], components, flows, kept, ranges[:1])
    assert [t["local_id"] for t in kept["threats"]] == [t["local_id"] for t in artifact["threats"]]
    assert all(t["verification_context"]["variants"] == [] for t in kept["threats"])
    assert "validation failed" in kept["threats"][0]["verification_context"]["unknowns"][0]
    # Without a context to drop there is nothing to salvage: any other fault keeps the result rejected.
    assert stage.stride_salvage(copy.deepcopy(kept), rejected.value) is None


@pytest.mark.parametrize("supplied", [False, True])
def test_survey_records_missing_context_without_inventing_runtime_facts(tmp_path, supplied):
    scope, components, evidence, ranges, identity = sources(tmp_path)
    artifact = stride(components[0], evidence[0], identity)
    if supplied:
        artifact["threats"][0]["verification_context"] = context(copy.deepcopy(evidence[0]))
    expected = copy.deepcopy(artifact["threats"][0].get("verification_context"))
    normalized = stage.stride_normalizer([], components[0], identity)(artifact)
    stage.validate_stride(
        scope,
        components[0],
        components,
        dict(component_inventory_fingerprint=FP, data_flows=[]),
        normalized,
        ranges[:1],
    )
    result = normalized["threats"][0]["verification_context"]
    if supplied:
        assert result == expected
    else:
        assert result["variants"] == []
        assert "remain unresolved" in result["unknowns"][0]
        assert Draft202012Validator(
            json.loads((ROOT / "schemas/verification-context.schema.json").read_text())
        ).is_valid(result)


def test_gap_annotation_does_not_replace_invalid_model_context():
    finding = {"verification_context": {"version": 2, "variants": []}}
    original = copy.deepcopy(finding)
    stage.note_missing_verification_context(finding)
    assert finding == original
    validator = Draft202012Validator(json.loads((ROOT / "schemas/verification-context.schema.json").read_text()))
    assert not validator.is_valid(finding["verification_context"])


@pytest.mark.parametrize("mutation", ["version", "authority", "oversize", "evidence", "order", "unknowns"])
def test_context_schema_rejects_malformed_data(mutation):
    schema = json.loads((ROOT / "schemas/verification-context.schema.json").read_text())
    validator = Draft202012Validator(schema)
    value = context({"file": "routes.py", "line": 1})
    assert validator.is_valid(value)
    if mutation == "version":
        value["version"] = 2
    elif mutation == "authority":
        value["allow_intrusive"] = True
    elif mutation == "oversize":
        value["variants"][0]["mechanism"]["expression"] = "x" * 3001
    elif mutation == "evidence":
        value["variants"][0]["evidence"] = []
    elif mutation == "order":
        value["variants"][0]["processing"][0]["operation"] = "run-shell"
    else:
        value["variants"][0].pop("unknowns")
    assert not validator.is_valid(value)


def _vc_validator():
    return Draft202012Validator(json.loads((ROOT / "schemas/verification-context.schema.json").read_text()))


def test_a_raw_body_input_validates_with_a_template_and_content_type():
    """REQ-066: a `body` input records the raw body as a template with its content type."""
    value = context({"file": "routes.py", "line": 1})
    value["variants"][0]["request"] = {
        "method": "POST",
        "path": "/xmlrpc",
        "content_type": "text/xml",
        "inputs": [{"location": "body", "name": "methodCall"}],
        "body": {
            "template": "<methodCall><methodName>{{input}}</methodName><params>{{marker}}</params></methodCall>",
            "content_type": "text/xml",
        },
    }
    assert _vc_validator().is_valid(value), list(_vc_validator().iter_errors(value))


def test_a_raw_body_object_needs_both_template_and_content_type():
    """REQ-066: the body object is rejected without both fields."""
    value = context({"file": "routes.py", "line": 1})
    value["variants"][0]["request"]["body"] = {"template": "<x>{{input}}</x>"}
    assert not _vc_validator().is_valid(value)


def test_a_derived_request_carries_route_inventory_provenance():
    """REQ-067: a derived request names method, path and inventory origin, and only that origin."""
    value = {
        "version": 1,
        "variants": [],
        "derived_requests": [
            {"method": "POST", "path": "/api/upload", "route_id": "R-038", "origin": "route-inventory"}
        ],
    }
    assert _vc_validator().is_valid(value), list(_vc_validator().iter_errors(value))
    value["derived_requests"][0]["origin"] = "observed"
    assert not _vc_validator().is_valid(value)


def test_combined_findings_keep_distinct_variants():
    first = _stride_threat(verification_context=context({"file": "routes.py", "line": 1}))
    second = copy.deepcopy(first)
    second["verification_context"]["variants"][0]["request"]["path"] = "/other"
    survivor = copy.deepcopy(first)
    _merge_member_metadata(survivor, [first, second, first], systemic=True)
    variants = survivor["verification_context"]["variants"]
    assert [v["request"]["path"] for v in variants] == ["/search", "/other"]
    assert len({v["id"] for v in variants}) == 2
    assert first["verification_context"]["variants"][0]["id"] == "search"


def test_a_missing_context_note_gives_way_to_the_context_of_another_part():
    placeholder = copy.deepcopy(_missing())
    stage.note_missing_verification_context(placeholder)
    gap = placeholder["verification_context"]
    real = context({"file": "routes.py", "line": 1})
    without_variant = {"version": 1, "variants": [], "unknowns": ["The route that renders this value is unresolved."]}

    combined = combined_verification_context([gap, real, gap])
    assert [v["request"]["path"] for v in combined["variants"]] == ["/search"]
    assert MISSING_CONTEXT_NOTE not in combined["unknowns"]

    combined = combined_verification_context([gap, without_variant])
    assert combined == without_variant

    # Only gaps: the result is still the documented gap, not an empty context without a reason.
    assert combined_verification_context([gap, None, gap]) == gap


def test_an_older_combined_note_is_dropped_beside_real_variants():
    older = {"version": 1, "variants": [], "unknowns": [MISSING_CONTEXT_NOTE, "The write route is unresolved."]}
    combined = combined_verification_context([older, context({"file": "routes.py", "line": 1})])
    assert combined["unknowns"] == ["The write route is unresolved."]
    assert len(combined["variants"]) == 1


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, "none"),
        ({"version": 1, "variants": [], "unknowns": [MISSING_CONTEXT_NOTE]}, "none"),
        ({"version": 1, "variants": [], "unknowns": [SALVAGED_CONTEXT_NOTE]}, "none"),
        ({"version": 1, "variants": [], "unknowns": ["The render route is unresolved."]}, "no-variant"),
        ({"version": 1, "variants": [], "unknowns": []}, "no-variant"),
        ("variants", "variants"),
    ],
)
def test_runtime_details_tell_a_gap_from_a_finding_without_a_variant(value, expected):
    finding = {"local_id": "s1"}
    if value == "variants":
        value = context({"file": "routes.py", "line": 1})
        value["unknowns"] = [MISSING_CONTEXT_NOTE]
    if value is not None:
        finding["verification_context"] = value
    original = copy.deepcopy(finding)
    assert runtime_details(finding) == expected
    assert MISSING_CONTEXT_NOTE not in open_questions(finding.get("verification_context"))
    assert finding == original


def test_a_removed_context_gives_way_like_a_missing_one():
    removed = {"version": 1, "variants": [], "unknowns": [SALVAGED_CONTEXT_NOTE]}
    combined = combined_verification_context([removed, context({"file": "routes.py", "line": 1})])
    assert SALVAGED_CONTEXT_NOTE not in combined["unknowns"] and len(combined["variants"]) == 1
    assert combined_verification_context([removed, None]) == removed


def test_salvage_uses_the_shared_removed_context_note(tmp_path):
    artifact = {"threats": [{"local_id": "s1", "verification_context": context({"file": "a.py", "line": 1})}]}
    assert stage.stride_salvage(artifact, None)["threats"][0]["verification_context"]["unknowns"] == [
        SALVAGED_CONTEXT_NOTE
    ]


def _missing():
    return {"local_id": "s1"}


@pytest.mark.parametrize("role", ["stride_analyzer", "test_case_investigator", "open_reviewer"])
def test_every_finding_carries_a_context_or_its_reason(role):
    from orchestrator.orchestration_controller import _assessment_role_instructions

    prompt = _assessment_role_instructions(role, "Inspect this component.")
    # REQ-049: an omitted field reads as "no context"; a finding without a request path says why instead.
    assert "omit it only" not in prompt
    assert "Add `verification_context` version 1 in this same response to every finding." in prompt
    assert "never omit the field" in prompt


@pytest.mark.parametrize("role", ["stride_analyzer", "test_case_investigator", "open_reviewer"])
def test_every_finding_role_receives_runtime_context_guidance(role):
    from orchestrator.orchestration_controller import _assessment_role_instructions

    prompt = _assessment_role_instructions(role, "Inspect this component.")
    # REQ-049: expected for every finding, and named where each finding's fields are listed.
    assert "optional `verification_context`" not in prompt
    assert "and `verification_context` (see Runtime verification context)" in prompt
    assert "processing` in execution order" in prompt
    assert "negative controls" in prompt and "only served evidence" in prompt
    assert "Do not contact a running application" in prompt
    assert "Before completing this response" in prompt
    assert "write route and the later read/render route" in prompt
    assert "Separate variants are alternatives, not a shared executable workflow" in prompt
