"""The canonical assembler preserves scoped evidence and existing policy gates."""

import copy
import hashlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from contexts.multi_repo_analysis import contract
from jsonschema import Draft202012Validator
from model.build_threat_model_yaml import build_assessment_model
from model.finalize_component_inventory import component_inventory_fingerprint
from model.merge_threats import merge_assessment
from shared.assessment_sources import presentation_model, validate_portable_model
from validators.validate_intermediate import validate_threat_model_output

from tests.test_multi_repo_analysis import stride
from tests.test_multi_repo_boundaries import crossing_input

ROOT = Path(__file__).resolve().parents[1]


def inputs(tmp_path, *, names=("edge", "service")):
    scope, components, receipt, flows, _ = crossing_input(tmp_path, names=names)
    identity = dict(
        schema_version=2,
        source_scope_sha256=components["source_scope_sha256"],
        component_inventory_fingerprint=receipt["component_inventory_fingerprint"],
    )
    documents, reviews = [], []
    for component, evidence in zip(components["components"], flows["data_flows"][0]["evidence"], strict=True):
        document = stride(component, evidence, identity)
        document["threats"][0]["cwe"] = "CWE-20"
        documents.append(document)
        reviews.append(
            dict(
                **identity,
                decisions=[
                    dict(
                        local_id="issue-1",
                        verdict="verified",
                        reason="Source confirms the practice.",
                        evidence=[evidence],
                    )
                ],
            )
        )
    merged = merge_assessment(scope, components, documents, reviews, boundaries=[])
    return scope, _assembly(components, receipt, flows, merged)


def _assembly(components, receipt, flows, merged):
    """The assembler's inputs besides the scope."""
    return dict(
        skill_cfg=dict(
            assessment_scope="multiple-repositories",
            source_scope_sha256=components["source_scope_sha256"],
            mode="full",
            stride_model="test",
            invocation_args="--repo /private/root --token hidden",
        ),
        architecture=dict(components=components, finalization=receipt, data_flows=flows, assets=[]),
        controls=[],
        boundaries=dict(schema_version=3, source_scope_sha256=components["source_scope_sha256"], trust_boundaries=[]),
        merged=merged,
        plugin_root=ROOT,
        project="Combined system",
    )


def test_cited_catalog_requirements_reach_the_merged_and_combined_model(tmp_path, monkeypatch):
    real = stride

    def citing(component, evidence, identity):
        document = real(component, evidence, identity)
        document["threats"][0]["violated_requirements"] = ["SEC-AUTH-1"]
        return document

    monkeypatch.setitem(globals(), "stride", citing)
    scope, kwargs = inputs(tmp_path)
    cited = [t.get("violated_requirements") for t in kwargs["merged"]["threats"]]
    assert cited == [["SEC-AUTH-1"], ["SEC-AUTH-1"]]
    with pytest.raises(ValueError, match="outside the captured catalog"):
        build_assessment_model(scope, **kwargs)
    with pytest.raises(ValueError, match="outside the captured catalog"):
        build_assessment_model(scope, **kwargs, context={"requirements": {"ids": ["SEC-LOG-2"]}})
    document, _ = build_assessment_model(scope, **kwargs, context={"requirements": {"ids": ["SEC-AUTH-1"]}})
    assert [t.get("violated_requirements") for t in document["threats"]] == [["SEC-AUTH-1"], ["SEC-AUTH-1"]]
    assert document["meta"]["check_requirements"] is True


@pytest.mark.parametrize("names", [("edge", "service"), ("gateway", "processor")])
def test_assembler_preserves_all_roots_and_qualified_nested_findings(tmp_path, names):
    scope, kwargs = inputs(tmp_path, names=names)
    original = copy.deepcopy(kwargs)
    document, _ = build_assessment_model(scope, **kwargs)
    assert kwargs == original
    assert validate_threat_model_output(document)[0]
    assert document["meta"]["schema_version"] == 2
    assert "git" not in document["meta"] and "repo_url" not in document["meta"]
    assert "invocation" not in document["meta"] and "enrichment_pass" not in document["meta"]
    assert document["source_inventory"] == scope.inventory()
    assert len(document["threats"]) == len(document["components"]) == 2
    anchors = [t["evidence"][0] for t in document["threats"]]
    assert len({e["repository_id"] for e in anchors}) == 2
    assert {e["file"] for e in anchors} == {"app.py"}
    assert document["abuse_case_analysis"]["status"] == "not_run"
    assert document["business_context_trace"]["status"] == "not_configured"
    assert document["mitigations"]
    for component in document["components"]:
        assert component["threat_ids"] == [t["id"] for t in document["threats"] if t["component"] == component["id"]]
    view = presentation_model(document)
    assert len({t["evidence"][0]["file"] for t in view["threats"]}) == 2
    assert not scope.output.exists()


@pytest.mark.parametrize(
    "kind", ["scope", "fingerprint", "owner", "hash", "component", "duplicate", "requirements", "business", "project"]
)
def test_assembler_rejects_stale_foreign_or_unrepresented_inputs(tmp_path, kind):
    scope, kwargs = inputs(tmp_path)
    if kind == "scope":
        kwargs["skill_cfg"]["source_scope_sha256"] = "0" * 64
    elif kind == "fingerprint":
        kwargs["merged"]["component_inventory_fingerprint"] = "sha256:" + "0" * 64
    elif kind == "owner":
        kwargs["merged"]["threats"][0]["evidence"]["repository_id"] = kwargs["merged"]["threats"][1]["evidence"][
            "repository_id"
        ]
    elif kind == "hash":
        kwargs["merged"]["threats"][0]["evidence"]["sha256"] = "0" * 64
    elif kind == "component":
        kwargs["merged"]["threats"][0]["component_id"] = "foreign-component"
    elif kind == "duplicate":
        kwargs["merged"]["threats"][1]["t_id"] = kwargs["merged"]["threats"][0]["t_id"]
    elif kind == "requirements":
        kwargs["skill_cfg"]["check_requirements"] = True
    elif kind == "business":
        kwargs["skill_cfg"]["business_context_source"] = "configured-context"
    else:
        kwargs["project"] = "Forged\nreport"
    with pytest.raises(ValueError):
        build_assessment_model(scope, **kwargs)
    assert not scope.output.exists()


def test_refuted_findings_never_reenter_through_the_weakness_register(tmp_path):
    scope, kwargs = inputs(tmp_path)
    refuted = kwargs["merged"]["threats"][0]
    refuted["evidence_check"] = "refuted"
    refuted["evidence_basis"] = "refuted"
    refuted["evidence_check_reason"] = "The implementation contradicts this claim."
    document, _ = build_assessment_model(scope, **kwargs)
    assert refuted["t_id"] not in {t["id"] for t in document["threats"]}
    for weakness in document.get("weaknesses", []):
        assert refuted["t_id"] not in str(weakness)


def test_explicit_skips_remain_distinct_from_missing_context(tmp_path):
    scope, kwargs = inputs(tmp_path)
    kwargs["skill_cfg"].update(
        skip_business_context=True, skip_abuse_case_verification=True, business_context_source="ignored-by-request"
    )
    document, _ = build_assessment_model(scope, **kwargs)
    assert document["business_context_trace"]["status"] == "skipped"
    assert document["abuse_case_analysis"]["status"] == "skipped"


def _duplicated(tmp_path, other_verdict, names=("edge", "service")):
    scope, components, receipt, flows, _ = crossing_input(tmp_path, names=names)
    identity = dict(
        schema_version=2,
        source_scope_sha256=components["source_scope_sha256"],
        component_inventory_fingerprint=receipt["component_inventory_fingerprint"],
    )
    documents, reviews = [], []
    for component, evidence in zip(components["components"], flows["data_flows"][0]["evidence"], strict=True):
        document = stride(component, evidence, identity)
        # Same location and mechanism, reported again with a higher rating.
        duplicate = dict(copy.deepcopy(document["threats"][0]), local_id="issue-2")
        duplicate.update(likelihood="High", impact="Critical", risk="Critical")
        document["threats"].append(duplicate)
        next(row for row in document["coverage"] if row["category"] == "Tampering")["finding_ids"].append("issue-2")
        documents.append(document)
        verdicts = {"issue-1": "verified", "issue-2": other_verdict}
        reviews.append(
            dict(
                **identity,
                decisions=[
                    dict(local_id=key, verdict=value, reason="Source review decision.", evidence=[evidence])
                    for key, value in verdicts.items()
                ],
            )
        )
    return merge_assessment(scope, components, documents, reviews, boundaries=[])


def _reviewed_in_parts(tmp_path, findings, names=("edge", "service"), verdict="verified"):
    """Each component holds `findings` findings, all decided by one joined multi-job review."""
    scope, components, receipt, flows, _ = crossing_input(tmp_path, names=names)
    identity = dict(
        schema_version=2,
        source_scope_sha256=components["source_scope_sha256"],
        component_inventory_fingerprint=receipt["component_inventory_fingerprint"],
    )
    documents, reviews = [], []
    for component, evidence in zip(components["components"], flows["data_flows"][0]["evidence"], strict=True):
        document = stride(component, evidence, identity)
        first = document["threats"][0]
        document["threats"] = [dict(copy.deepcopy(first), local_id=f"issue-{n}") for n in range(1, findings + 1)]
        tampering = next(row for row in document["coverage"] if row["category"] == first["stride"])
        tampering["finding_ids"] = [t["local_id"] for t in document["threats"]]
        documents.append(document)
        reviews.append(
            dict(
                **identity,
                decisions=[
                    dict(local_id=t["local_id"], verdict=verdict, reason="Source review decision.", evidence=[evidence])
                    for t in document["threats"]
                ],
            )
        )
    return merge_assessment(scope, components, documents, reviews, boundaries=[])


@pytest.mark.parametrize("findings", [101, 160])
@pytest.mark.parametrize("names", [("edge", "service"), ("gateway", "processor")])
def test_a_component_reviewed_in_several_jobs_keeps_every_paid_decision(tmp_path, findings, names):
    """One review job decides at most its own limit; the joined review of a component may hold more."""
    per_job = contract("multi-repo-evidence-review.schema.json")["properties"]["decisions"]["maxItems"]
    assert findings > per_job
    merged = _reviewed_in_parts(tmp_path, findings, names)
    assert merged["threats"]


def test_a_joined_review_still_rejects_an_invalid_decision(tmp_path):
    with pytest.raises(ValueError, match="invalid evidence review"):
        _reviewed_in_parts(tmp_path, 101, verdict="plausible")


@pytest.mark.parametrize("other_verdict", ["refuted", "ambiguous"])
@pytest.mark.parametrize("names", [("edge", "service"), ("gateway", "processor")])
def test_differently_reviewed_duplicate_cannot_absorb_a_verified_finding(tmp_path, other_verdict, names):
    merged = _duplicated(tmp_path, other_verdict, names)
    verified = [t for t in merged["threats"] if t["evidence_check"] == "verified"]
    assert len(verified) == 2
    assert {t["evidence"]["repository_id"] for t in verified} == {
        t["evidence"]["repository_id"] for t in merged["threats"]
    }


def test_equally_reviewed_duplicates_still_merge(tmp_path):
    merged = _duplicated(tmp_path, "verified")
    assert len(merged["threats"]) == 2
    assert all(t["evidence_check"] == "verified" for t in merged["threats"])


@pytest.mark.parametrize("names", [("edge", "service"), ("gateway", "processor")])
def test_a_merge_candidate_spanning_repositories_never_reaches_the_merger(tmp_path, names):
    from model.merge_threats import _group_candidates

    scope, components, receipt, flows, _ = crossing_input(tmp_path, names=names)
    identity = dict(
        schema_version=2,
        source_scope_sha256=components["source_scope_sha256"],
        component_inventory_fingerprint=receipt["component_inventory_fingerprint"],
    )
    documents, reviews = [], []
    for component, evidence in zip(components["components"], flows["data_flows"][0]["evidence"], strict=True):
        document = stride(component, evidence, identity)
        document["threats"][0]["cwe"] = "CWE-20"
        documents.append(document)
        decision = dict(local_id="issue-1", verdict="verified", reason="Source confirms it.", evidence=[evidence])
        reviews.append(dict(**identity, decisions=[decision]))
    offered = []
    merged = merge_assessment(
        scope,
        components,
        documents,
        reviews,
        boundaries=[],
        review_groups=lambda verdict, groups: offered.append((verdict, groups)) or [],
    )
    # The two findings form a candidate group, but one per repository.
    assert _group_candidates(copy.deepcopy(merged["threats"]))
    assert offered == []
    assert len(merged["threats"]) == 2


def test_stride_finding_without_cwe_is_rejected_at_its_contract(tmp_path):
    from contexts.multi_repo_analysis import contract
    from jsonschema import Draft202012Validator

    scope, components, receipt, flows, _ = crossing_input(tmp_path)
    identity = dict(
        schema_version=2,
        source_scope_sha256=components["source_scope_sha256"],
        component_inventory_fingerprint=receipt["component_inventory_fingerprint"],
    )
    component, evidence = components["components"][0], flows["data_flows"][0]["evidence"][0]
    document = stride(component, evidence, identity)
    validator = Draft202012Validator(contract("multi-repo-stride.schema.json"))
    assert validator.is_valid(document)
    for value in (None, "missing"):
        broken = copy.deepcopy(document)
        if value is None:
            broken["threats"][0]["cwe"] = None
        else:
            del broken["threats"][0]["cwe"]
        assert not validator.is_valid(broken)


def _linked(tmp_path, owner_index):
    """A verified authorization finding at the line an internal boundary cites.

    Both roots hold an `app.py` with the same line, so a match on the bare file
    name would also link the other root's finding. The CWE carries no sink class,
    so the link depends only on the cited root and line.
    """
    scope, components, receipt, flows, _ = crossing_input(tmp_path)
    identity = dict(
        schema_version=2,
        source_scope_sha256=components["source_scope_sha256"],
        component_inventory_fingerprint=receipt["component_inventory_fingerprint"],
    )
    evidences = flows["data_flows"][0]["evidence"]
    documents, reviews = [], []
    for component, evidence in zip(components["components"], evidences, strict=True):
        document = stride(component, evidence, identity)
        document["threats"][0]["cwe"] = "CWE-862"
        documents.append(document)
        reviews.append(
            dict(
                **identity,
                decisions=[dict(local_id="issue-1", verdict="verified", reason="Raw query.", evidence=[evidence])],
            )
        )
    ids = [row["id"] for row in components["components"]]
    boundary = dict(
        id="tb-1",
        name="Service to store",
        to=ids[1 - owner_index],
        kind="process",
        assumption="Queries bind every value.",
        evidence=[copy.deepcopy(evidences[owner_index])],
        confidence="confirmed",
        resolution_status="resolved",
        sources=["detected"],
        **{"from": ids[owner_index]},
    )
    return merge_assessment(scope, components, documents, reviews, boundaries=[boundary]), ids


@pytest.mark.parametrize("owner_index", [0, 1])
def test_qualified_merge_links_only_the_root_whose_line_the_boundary_cites(tmp_path, owner_index):
    merged, ids = _linked(tmp_path, owner_index)
    linked = {
        threat["component_id"]: [ref["boundary_id"] for ref in threat.get("boundary_refs") or []]
        for threat in merged["threats"]
    }
    assert linked[ids[owner_index]] == ["tb-1"]
    assert linked[ids[1 - owner_index]] == []


def _verification(
    tmp_path,
    *changes,
    verdicts=("verified", "verified"),
    scanner=False,
    combine_texts=None,
    review_verification=None,
    review_repeats=None,
    assemble=False,
):
    """One survey finding per component and verification findings of the first component at its location.

    Each of ``changes`` edits one verification finding; ``scanner`` makes the first component's finding a
    scanner finding instead of a survey finding. The first repository also holds ``SHARED``, a file of no
    component. ``assemble`` returns the scope and the assembler's inputs instead of the merge alone.
    ``review_verification`` stands for the evidence review of verification findings of their own,
    ``review_repeats`` for the merge review of those that may repeat another finding.
    """
    from model.finding_intake import apply_intake

    # A second line, so that a neighbouring line holds code.
    text = "return_value = validate_request(payload)\nreturn_value = validate_request(other)\n"
    files = {name: {"app.py": text} for name in ("edge", "service")}
    files["edge"][SHARED] = SHARED_TEXT
    scope, components, receipt, flows, _ = crossing_input(tmp_path, files=files)
    identity = dict(
        schema_version=2,
        source_scope_sha256=components["source_scope_sha256"],
        component_inventory_fingerprint=receipt["component_inventory_fingerprint"],
    )
    documents, reviews, scanned = [], [], {}
    for component, evidence, verdict in zip(
        components["components"], flows["data_flows"][0]["evidence"], verdicts, strict=True
    ):
        document = stride(component, evidence, identity)
        local_id = "issue-1"
        if scanner and not documents:
            row = dict(document["threats"].pop(), local_id="deterministic-scan-001", source="source-scan")
            row.update(source_check_id="INJ-001", architectural_violation=False)
            apply_intake(row, dispatch_component=component["id"], component_name=component["name"])
            scanned[component["id"]] = [row]
            for coverage in document["coverage"]:
                coverage.update(disposition="no-evidence", finding_ids=[])
            local_id = row["local_id"]
        documents.append(document)
        decision = dict(local_id=local_id, verdict=verdict, reason="Source review decision.", evidence=[evidence])
        reviews.append(dict(**identity, decisions=[decision]))
    first = components["components"][0]
    survey = copy.deepcopy(stride(first, flows["data_flows"][0]["evidence"][0], identity)["threats"][0])
    findings = []
    for number, change in enumerate(changes, 1):
        finding = {key: value for key, value in copy.deepcopy(survey).items() if key != "local_id"}
        finding.update(
            id=f"TCF-{number:03d}",
            component_id=first["id"],
            aspect="InputVal",
            test_case_ids=["TC-INPUT-01"],
            title="Verification: request handler accepts unvalidated input",
            remediation=dict(
                effort="Low",
                steps=["Validate the input against the accepted data type.", "Log each rejected request."],
                verification="Submit malformed input and assert that the endpoint rejects it.",
            ),
            route_ids=[],
            post_check_confirmed=False,
        )
        change(finding)
        findings.append(finding)
    merged = merge_assessment(
        scope,
        components,
        documents,
        reviews,
        boundaries=[],
        scanner_threats=scanned,
        verification_threats={first["id"]: findings},
        combine_texts=combine_texts,
        review_verification=review_verification,
        review_repeats=review_repeats,
    )
    if assemble:
        return scope, _assembly(components, receipt, flows, merged), first["id"]
    return merged, first["id"]


# A shared helper of the first repository that no component owns.
SHARED = "lib/shared.py"
SHARED_TEXT = "def parse(document):\n    return load(document)\n"


def _in_shared_file(finding):
    finding["evidence"] = dict(
        finding["evidence"], file=SHARED, line=2, sha256=hashlib.sha256(SHARED_TEXT.encode()).hexdigest()
    )


def _held(merged, finding_id):
    (threat,) = [t for t in merged["threats"] if finding_id in (t.get("verification") or {}).get("finding_ids", [])]
    return threat


@pytest.mark.parametrize("category", ["TH-01", "TH-02"])
def test_a_verification_finding_on_a_survey_line_becomes_part_of_it(tmp_path, category):
    """REQ-040: same line and CWE family make one finding, whatever category each method assigned."""
    merged, first = _verification(tmp_path, lambda f: f.update(threat_category_id=category))
    assert len(merged["threats"]) == 2
    threat = _held(merged, "TCF-001")
    assert threat["component_id"] == first and threat["found_by"] == ["survey", "verification"]
    assert threat["verification"] == {"finding_ids": ["TCF-001"], "test_case_ids": ["TC-INPUT-01"]}
    assert threat["test_case_ids"] == ["TC-INPUT-01"]
    # Equal risk keeps the reviewed finding's text and verdict; the steps of both parts are listed once each.
    assert threat["title"] == "Unvalidated input reaches the request handler"
    assert (threat["evidence_check"], threat["evidence_basis"]) == ("verified", "llm-verified")
    assert threat["remediation"]["steps"] == [
        "Validate the input against the accepted data type.",
        "Reject requests that fail validation.",
        "Log each rejected request.",
    ]
    assert [i["source_ref"] for i in threat["instances"]] == ["issue-1", "TCF-001"]
    (other,) = [t for t in merged["threats"] if t is not threat]
    assert other["found_by"] == ["survey"] and "verification" not in other


def test_a_riskier_verification_finding_stays_with_the_reviewed_verdict(tmp_path):
    merged, _ = _verification(tmp_path, lambda f: f.update(likelihood="High", impact="High", risk="High"))
    threat = _held(merged, "TCF-001")
    assert threat["title"].startswith("Verification:") and threat["risk"] == "High"
    assert (threat["evidence_check"], threat["evidence_basis"]) == ("verified", "llm-verified")
    assert threat["found_by"] == ["survey", "verification"]
    assert {i["source_ref"] for i in threat["instances"]} == {"issue-1", "TCF-001"}


def test_a_verification_finding_on_a_scanner_line_names_the_scanner_rule(tmp_path):
    merged, _ = _verification(tmp_path, lambda f: None, scanner=True)
    assert len(merged["threats"]) == 2
    threat = _held(merged, "TCF-001")
    assert threat["found_by"] == ["scanners", "verification"]
    assert any(i.get("source_check_id") == "INJ-001" for i in threat["instances"])


@pytest.mark.parametrize(
    "change",
    [
        lambda f: f["evidence"].update(line=f["evidence"]["line"] + 1),
        lambda f: f.update(cwe="CWE-798"),
    ],
    ids=["neighbouring line", "other family"],
)
@pytest.mark.parametrize("confirmed", [False, True])
def test_a_verification_finding_elsewhere_stays_a_finding_of_its_own(tmp_path, change, confirmed):
    """REQ-040: without a reviewed partner, a post-check scores it; model review alone leaves it unscored."""
    merged, first = _verification(tmp_path, lambda f: (change(f), f.update(post_check_confirmed=confirmed)))
    assert len(merged["threats"]) == 3
    threat = _held(merged, "TCF-001")
    assert threat["found_by"] == ["verification"] and threat["component_id"] == first
    assert "post_check_confirmed" not in threat and "aspect" not in threat
    if confirmed:
        assert (threat["evidence_check"], threat["evidence_basis"]) == ("verified", "post-check")
    else:
        assert threat["evidence_check"] == "ambiguous" and threat["evidence_tier"] == "insecure-practice"
        assert "cvss_v4" not in threat


def test_a_refuted_finding_never_absorbs_a_verification_finding(tmp_path):
    merged, _ = _verification(tmp_path, lambda f: None, verdicts=("refuted", "verified"))
    assert len(merged["threats"]) == 3
    threat = _held(merged, "TCF-001")
    assert threat["found_by"] == ["verification"] and threat["evidence_check"] == "ambiguous"
    (refuted,) = [t for t in merged["threats"] if t["evidence_check"] == "refuted"]
    assert refuted["found_by"] == ["survey"] and "verification" not in refuted


def _elsewhere(finding):
    finding["evidence"]["line"] += 1


def _decided(verdict):
    """An evidence review that decides every finding it receives, recording what it received."""
    received = []

    def review(ids):
        received.append(list(ids))
        reason = "The reviewer read the handler and its guards."
        return {} if verdict is None else {i: {"local_id": i, "verdict": verdict, "reason": reason} for i in ids}

    return review, received


@pytest.mark.parametrize("verdict", ["verified", "refuted", "ambiguous", None])
def test_a_verification_finding_of_its_own_passes_the_evidence_review(tmp_path, verdict):
    """REQ-040: confirmed, it is scored; refuted, it stays unscored and marked; otherwise model review only."""
    review, received = _decided(verdict)
    merged, _ = _verification(tmp_path, _elsewhere, review_verification=review)
    assert received == [["TCF-001"]] and len(merged["threats"]) == 3
    threat = _held(merged, "TCF-001")
    assert threat["found_by"] == ["verification"]
    if verdict == "verified":
        assert (threat["evidence_check"], threat["evidence_basis"]) == ("verified", "llm-verified")
        assert "evidence_review_contradicted" not in threat
        return
    assert threat["evidence_check"] == "ambiguous" and threat["evidence_tier"] == "insecure-practice"
    assert "cvss_v4" not in threat
    if verdict == "refuted":
        assert threat["evidence_review_contradicted"] == {"reason": "The reviewer read the handler and its guards."}
        assert "evidence_review_unproven" not in threat
    else:
        assert "evidence_review_contradicted" not in threat
        reason = {"reason": "The reviewer read the handler and its guards."} if verdict else None
        assert threat.get("evidence_review_unproven") == reason


def test_a_survey_finding_the_review_left_open_keeps_the_reason(tmp_path):
    merged = _reviewed_in_parts(tmp_path, 1, verdict="ambiguous")
    assert merged["threats"] and all(t["evidence_check"] == "ambiguous" for t in merged["threats"])
    for threat in merged["threats"]:
        assert threat["evidence_review_unproven"]["reason"]


def test_a_confirmed_finding_carries_no_open_review_reason(tmp_path):
    merged = _reviewed_in_parts(tmp_path, 1, verdict="verified")
    assert not any("evidence_review_unproven" in threat for threat in merged["threats"])


def test_a_verification_finding_joining_an_open_finding_takes_its_reason(tmp_path):
    """The riskier verification finding survives the join, and the open review's reason must survive with it."""
    merged, _ = _verification(
        tmp_path,
        lambda f: f.update(risk="Critical", likelihood="High", impact="High"),
        verdicts=("ambiguous", "verified"),
    )
    threat = _held(merged, "TCF-001")
    assert threat["evidence_check"] == "ambiguous"
    assert threat["evidence_review_unproven"]["reason"]


def test_only_unchecked_verification_findings_of_their_own_are_reviewed(tmp_path):
    """REQ-040: a finding part of a reviewed one, or one a post-check confirmed, is not reviewed again."""
    review, received = _decided("refuted")
    merged, _ = _verification(
        tmp_path,
        lambda f: None,
        lambda f: (_elsewhere(f), f.update(post_check_confirmed=True)),
        lambda f: f.update(cwe="CWE-798"),
        review_verification=review,
    )
    assert received == [["TCF-003"]]
    assert _held(merged, "TCF-001")["found_by"] == ["survey", "verification"]
    assert _held(merged, "TCF-002")["evidence_basis"] == "post-check"
    assert "evidence_review_contradicted" in _held(merged, "TCF-003")


def test_no_evidence_review_without_a_verification_finding_of_its_own(tmp_path):
    review, received = _decided("verified")
    _verification(tmp_path, lambda f: None, review_verification=review)
    assert received == []


@pytest.mark.parametrize("verdict", ["verified", "refuted", "ambiguous", None])
def test_duplicate_verification_findings_share_one_review_and_keep_every_item_link(tmp_path, verdict):
    review, received = _decided(verdict)
    merged, _ = _verification(
        tmp_path,
        _elsewhere,
        lambda f: (
            _elsewhere(f),
            f.update(risk="High", likelihood="High", impact="High", test_case_ids=["TC-INPUT-02"]),
        ),
        review_verification=review,
    )
    assert received == [["TCF-002"]]  # Review the highest-risk claim.
    one, two = _held(merged, "TCF-001"), _held(merged, "TCF-002")
    assert one is two and one["risk"] == "High"
    assert set(one["verification"]["test_case_ids"]) == {"TC-INPUT-01", "TC-INPUT-02"}
    assert {i["source_ref"] for i in one["instances"]} == {"TCF-001", "TCF-002"}
    assert one["evidence_check"] == ("verified" if verdict == "verified" else "ambiguous")
    assert ("evidence_review_contradicted" in one) == (verdict == "refuted")


@pytest.mark.parametrize("routes", [(["one"], ["two"]), ([], ["two"]), (["one"], ["one", "two"])])
def test_verification_reviews_keep_different_or_unknown_route_scopes_separate(tmp_path, routes):
    review, received = _decided("verified")
    merged, _ = _verification(
        tmp_path,
        lambda f: (_elsewhere(f), f.update(route_ids=routes[0])),
        lambda f: (_elsewhere(f), f.update(route_ids=routes[1])),
        review_verification=review,
    )
    assert received == [["TCF-001", "TCF-002"]]
    assert _held(merged, "TCF-001") is not _held(merged, "TCF-002")


def test_a_partial_postcheck_does_not_confirm_an_unreviewed_duplicate(tmp_path):
    review, received = _decided("refuted")
    merged, _ = _verification(
        tmp_path,
        lambda f: (_elsewhere(f), f.update(post_check_confirmed=True)),
        _elsewhere,
        review_verification=review,
    )
    assert received == [["TCF-002"]]
    assert _held(merged, "TCF-001") is not _held(merged, "TCF-002")
    assert _held(merged, "TCF-001")["evidence_basis"] == "post-check"
    assert _held(merged, "TCF-002")["evidence_check"] == "ambiguous"


def test_fully_postchecked_duplicates_keep_every_link_without_another_review(tmp_path):
    review, received = _decided("verified")
    change = lambda f: (_elsewhere(f), f.update(post_check_confirmed=True))
    merged, _ = _verification(tmp_path, change, change, review_verification=review)
    assert received == []
    assert _held(merged, "TCF-001") is _held(merged, "TCF-002")
    assert _held(merged, "TCF-001")["evidence_basis"] == "post-check"


@pytest.mark.parametrize(
    "change",
    [
        lambda row: row.update(component_id="other"),
        lambda row: row.update(evidence={"file": "repo-other/server.ts", "line": 5}),
        lambda row: row.update(cwe="CWE-79"),
        lambda row: row.update(mechanism_trace={"sink": {"file": "other.ts", "line": 2}}),
    ],
)
def test_verification_deduplication_preserves_different_components_sources_and_mechanisms(change):
    from model.merge_threats import _unique_verification

    one = {
        "component_id": "api",
        "evidence": {"file": "repo-one/server.ts", "line": 5},
        "cwe": "CWE-639",
        "route_ids": ["R-001"],
    }
    two = copy.deepcopy(one)
    change(two)
    assert _unique_verification([one, two]) == [one, two]


def test_a_refuted_verification_finding_stays_in_the_valid_model(tmp_path):
    """REQ-040: the reader sees the finding the review refuted, with the review's reason, in a valid model."""
    review, _ = _decided("refuted")
    scope, kwargs, _ = _verification(tmp_path, _elsewhere, review_verification=review, assemble=True)
    document, _ = build_assessment_model(scope, **kwargs)
    assert validate_threat_model_output(document)[0]
    (threat,) = [t for t in document["threats"] if t.get("evidence_review_contradicted")]
    assert threat["found_by"] == ["verification"] and threat["evidence_check"] == "ambiguous"


def test_verification_findings_about_different_routes_on_one_line_stay_apart(tmp_path):
    """REQ-040: one line can register several routes; the second route's finding is no repeat."""
    merged, _ = _verification(
        tmp_path, lambda f: f.update(route_ids=["route-1"]), lambda f: f.update(route_ids=["route-2"])
    )
    assert len(merged["threats"]) == 3
    joined, alone = _held(merged, "TCF-001"), _held(merged, "TCF-002")
    assert joined["found_by"] == ["survey", "verification"] and alone is not joined
    assert alone["found_by"] == ["verification"]
    # REQ-014: a standalone finding needs its route even when it has no instances.
    assert alone["route_ids"] == ["route-2"]
    assert joined["route_ids"] == ["route-1"]


def test_verification_findings_must_belong_to_their_component(tmp_path):
    with pytest.raises(ValueError, match="verification finding under another component"):
        _verification(tmp_path, lambda f: f.update(component_id="foreign-component"))


def test_a_verification_finding_in_a_file_of_no_component_stays_with_its_component(tmp_path):
    """REQ-040: verification may anchor in a shared helper its job read, and the model keeps the finding there."""
    scope, kwargs, first = _verification(tmp_path, _in_shared_file, assemble=True)
    document, _ = build_assessment_model(scope, **kwargs)
    (threat,) = [t for t in document["threats"] if t["evidence"][0]["file"] == SHARED]
    assert threat["component"] == first


@pytest.mark.parametrize("repeats", [True, False])
def test_a_verification_finding_beside_a_survey_finding_joins_it_only_when_the_merge_review_agrees(tmp_path, repeats):
    """REQ-040: neighbouring lines of one operation are one finding; every location and method stays named."""
    asked = []

    def review(verdict, groups):
        asked.extend(groups)
        merge = {"action": "merge", "merge_target_index": 1} if repeats else {"action": "keep"}
        return [
            {"group_id": group["group_id"], "member_indices": [0, 1], "rationale": "x", **merge} for group in groups
        ]

    confirm = _decided("verified")[0]
    scope, kwargs, _ = _verification(
        tmp_path, _elsewhere, review_verification=confirm, review_repeats=review, assemble=True
    )
    assert [group["group_key"] for group in asked] == ["verification_repeat"]
    document, _ = build_assessment_model(scope, **kwargs)
    validate_portable_model(document)
    assert len(document["threats"]) == (2 if repeats else 3)
    held = next(t for t in document["threats"] if t.get("verification"))
    assert held["found_by"] == (["survey", "verification"] if repeats else ["verification"])
    if repeats:
        assert {(i["file"], i["line"]) for i in held["instances"]} == {("app.py", 1), ("app.py", 2)}


def _owned_by_another_component(kwargs):
    """Give ``SHARED`` to a new component of the first repository, as a central router file belongs to its server."""
    architecture = kwargs["architecture"]
    components = architecture["components"]["components"]
    rid = components[0]["repository_ids"][0]
    sha = hashlib.sha256(SHARED_TEXT.encode()).hexdigest()
    components.append(
        dict(components[0], id="component-3", name="Router", paths=[dict(repository_id=rid, path=SHARED, sha256=sha)])
    )
    fingerprint = component_inventory_fingerprint(components)
    architecture["finalization"].update(
        component_inventory_fingerprint=fingerprint, component_ids=[c["id"] for c in components]
    )
    for document in (architecture["data_flows"], kwargs["merged"]):
        document["component_inventory_fingerprint"] = fingerprint


def test_a_verification_finding_in_a_file_of_another_component_stays_with_its_component(tmp_path):
    """REQ-040: verification may anchor at a candidate the controller assigned, such as a route another file registers."""
    scope, kwargs, first = _verification(tmp_path, _in_shared_file, assemble=True)
    _owned_by_another_component(kwargs)
    document, _ = build_assessment_model(scope, **kwargs)
    validate_portable_model(document)
    (threat,) = [t for t in document["threats"] if t["evidence"][0]["file"] == SHARED]
    assert threat["component"] == first


@pytest.mark.parametrize(
    "case", ["survey finding", "survey finding in a file of another component", "file of another repository"]
)
def test_a_finding_anchor_outside_its_component_is_still_refused(tmp_path, case):
    """Only verification may anchor outside its component's files, and only in a repository of the component."""
    scope, kwargs, _ = _verification(tmp_path, _in_shared_file, assemble=True)
    threats = kwargs["merged"]["threats"]
    (shared,) = [t for t in threats if t["evidence"]["file"] == SHARED]
    if case.startswith("survey finding"):
        shared["found_by"] = ["survey"]
        if case.endswith("another component"):
            _owned_by_another_component(kwargs)
    else:
        (other,) = [t for t in threats if t["component_id"] != shared["component_id"]]
        shared["evidence"] = dict(other["evidence"])
    with pytest.raises(ValueError, match="anchor is outside its component ownership"):
        build_assessment_model(scope, **kwargs)


def _rewrite(scenario):
    """A combiner that rewrites every requested finding with ``scenario(request)``."""
    requests = []

    def combine(batch):
        requests.extend(batch)
        return [
            {
                "key": request["key"],
                "title": "Combined: request handler accepts unvalidated input",
                "scenario": scenario(request),
                "remediation": {
                    "steps": ["Validate the input against the accepted data type.", "Log each rejected request."],
                    "verification": "Submit malformed input and assert a rejection and a log entry.",
                },
            }
            for request in batch
        ]

    return combine, requests


def test_a_finding_of_several_methods_gets_a_text_written_from_its_parts_only(tmp_path):
    """REQ-040: the model writes title, scenario and remediation; the code keeps every other field."""
    combine, requests = _rewrite(lambda r: "An attacker sends malformed input to " + " and ".join(r["locations"]) + ".")
    merged, _ = _verification(tmp_path, lambda f: None, combine_texts=combine)
    threat = _held(merged, "TCF-001")
    (request,) = requests
    # The request names each part's method, location and texts, never a repository ID or source.
    assert request["locations"] == ["app.py:1"] and [p["methods"] for p in request["parts"]] == [
        ["survey"],
        ["verification"],
    ]
    assert {p["location"] for p in request["parts"]} == {"app.py:1"} and "repository_id" not in str(request)
    assert request["location_count"] == 1
    assert threat["title"] == "Combined: request handler accepts unvalidated input"
    assert threat["scenario"] == "An attacker sends malformed input to app.py:1."
    assert threat["remediation"]["verification"] == "Submit malformed input and assert a rejection and a log entry."
    assert threat["risk"] == "Medium" and threat["found_by"] == ["survey", "verification"]
    assert all("_combination_parts" not in t for t in merged["threats"])


def test_a_combination_request_names_how_many_places_the_finding_holds():
    """REQ-040: each part cites one location, so the combiner gets the finding's count instead of counting parts."""
    from model.merge_threats import _combine_texts

    def at(line):
        return {"file": "repo-1/server.ts", "line": line}

    def part(line, method):
        remediation = {"steps": [], "verification": None}
        return dict(methods=[method], **at(line), title="t", scenario="s", attack_steps=[], remediation=remediation)

    threat = {
        "risk": "High",
        "evidence": [at(309)],
        "instances": [at(309), at(607), at(614), at(676)],
        "_combination_parts": [part(309, "scanners"), part(614, "verification")],
    }
    requests = []
    _combine_texts([threat], lambda batch: requests.extend(batch))
    (request,) = requests
    assert request["locations"] == ["server.ts:309", "server.ts:614"]
    assert request["location_count"] == 4


@pytest.mark.parametrize("combine", [None, "uncited", "failed"])
def test_without_a_faithful_rewrite_the_most_severe_part_keeps_its_text(tmp_path, combine):
    """REQ-040: no call, a text that drops a location, or no reply keep the fallback."""
    if combine == "uncited":
        combine, _ = _rewrite(lambda r: "An attacker sends malformed input to the request handler.")
    elif combine == "failed":
        combine = lambda batch: []  # noqa: E731
    merged, _ = _verification(tmp_path, lambda f: f.update(risk="High", impact="High"), combine_texts=combine)
    threat = _held(merged, "TCF-001")
    assert threat["title"].startswith("Verification:") and threat["risk"] == "High"
    assert threat["remediation"]["steps"] == [
        "Validate the input against the accepted data type.",
        "Log each rejected request.",
        "Reject requests that fail validation.",
    ]
    assert all("_combination_parts" not in t for t in merged["threats"])


def test_a_finding_of_one_method_is_never_rewritten(tmp_path):
    combine, requests = _rewrite(lambda r: " ".join(r["locations"]))
    merged, _ = _verification(tmp_path, lambda f: f.update(cwe="CWE-798"), combine_texts=combine)
    assert requests == [] and all(t["found_by"] in (["survey"], ["verification"]) for t in merged["threats"])


def test_the_reviewed_exploit_path_reaches_the_assessment_without_changing_the_verdict(tmp_path, monkeypatch):
    # POC exploit path: the review's access, effect and controls reach the published finding with qualified
    # locations; a part the review could not show, or that cites no valid evidence, stays visibly not shown.
    import model.merge_threats as merge_threats

    real = merge_threats.merge_assessment

    def with_path(scope, components, documents, reviews, **kwargs):
        reviews = copy.deepcopy(reviews)
        for review in reviews:
            decision = review["decisions"][0]
            decision["verdict"] = "ambiguous"
            decision["exploit_conditions"] = {
                "access": dict(reason="Any caller reaches the handler through the public route.", evidence_indices=[0]),
                "effect": dict(
                    reason="The value reaches the parser unchecked and alters the result.", evidence_indices=[5]
                ),
                "controls": dict(
                    shown=False,
                    reason="The gateway rule that may filter the value was not served.",
                    evidence_indices=[],
                ),
            }
        return real(scope, components, documents, reviews, **kwargs)

    monkeypatch.setitem(globals(), "merge_assessment", with_path)
    scope, kwargs = inputs(tmp_path)
    document, _ = build_assessment_model(scope, **kwargs)
    assert validate_threat_model_output(document)[0]
    assert Draft202012Validator(contract("threats-merged-v2.schema.json")).is_valid(kwargs["merged"])
    for threat in document["threats"]:
        path = threat["exploit_path"]
        assert path["access"]["shown"] is True
        assert path["access"]["evidence"] == [threat["evidence"][0]]
        assert path["effect"] == {
            "shown": False,
            "reason": "The value reaches the parser unchecked and alters the result.",
        }
        assert path["controls"]["shown"] is False and "evidence" not in path["controls"]
        assert threat["evidence_check"] == "ambiguous"


def _injection_reviews(monkeypatch, source, *, risk="High"):
    """Make every finding a SQL injection and give each review decision the supplied input_source."""
    import model.merge_threats as merge_threats

    real = merge_threats.merge_assessment

    def reviewed(scope, components, documents, reviews, **kwargs):
        documents, reviews = copy.deepcopy(documents), copy.deepcopy(reviews)
        for document in documents:
            document["threats"][0]["cwe"] = "CWE-89"
            document["threats"][0]["risk"] = risk
        for review in reviews:
            decision = review["decisions"][0]
            if source is not None:
                decision["input_source"] = copy.deepcopy(source)
        return real(scope, components, documents, reviews, **kwargs)

    monkeypatch.setitem(globals(), "merge_assessment", reviewed)


@pytest.mark.parametrize("risk", ["High", "Critical"])
@pytest.mark.parametrize("kind", ["constant", "configuration"])
def test_an_injection_with_only_untainted_values_leaves_the_findings(tmp_path, monkeypatch, kind, risk):
    from exporters.export_sarif import build_sarif
    from renderers.compose_threat_model import _register_threats, _untainted_injection_lines

    from tests.test_compose_threat_model_cov import _mk_ctx

    # REQ-009: cited constant or configuration sources make the location an insecure practice without a finding.
    _injection_reviews(
        monkeypatch,
        {"kind": kind, "reason": "Every inserted value has a fixed source.", "evidence_indices": [0]},
        risk=risk,
    )
    scope, kwargs = inputs(tmp_path)
    merged = kwargs["merged"]
    assert Draft202012Validator(contract("threats-merged-v2.schema.json")).is_valid(merged)
    assert merged["threats"] == []
    sites = merged["untainted_injection_sites"]
    assert len(sites) == 2
    for site in sites:
        assert site["input_source"]["kind"] == kind
        assert site["input_source"]["evidence"][0]["repository_id"] == site["evidence"]["repository_id"]
        assert "/" not in site["evidence"]["file"].split("/", 1)[0] or site["evidence"]["file"]
    document, _ = build_assessment_model(scope, **kwargs)
    assert validate_threat_model_output(document)[0]
    assert document["threats"] == []
    assert len(document["untainted_injection_sites"]) == 2
    ctx = _mk_ctx(tmp_path, yaml_data=document)
    assert _register_threats(ctx) == []
    lines = _untainted_injection_lines(ctx)
    assert len(lines) == 2 and all(kind in line and "app.py:1" in line for line in lines)
    assert build_sarif(document)["runs"][0]["results"] == []


@pytest.mark.parametrize(
    ("source", "risk", "kind"),
    [
        (
            {"kind": "outside", "reason": "The value is read from the request parameter.", "evidence_indices": [0]},
            "High",
            "outside",
        ),
        (
            {"kind": "unknown", "reason": "The callers of this helper were not served.", "evidence_indices": []},
            "Medium",
            "unknown",
        ),
        (
            {"kind": "constant", "reason": "The name looks constant but nothing is cited.", "evidence_indices": []},
            "Medium",
            "unknown",
        ),
    ],
    ids=["outside", "unknown", "uncited-constant"],
)
def test_an_injection_is_rated_by_the_source_of_its_values(tmp_path, monkeypatch, source, risk, kind):
    _injection_reviews(monkeypatch, source)
    _, kwargs = inputs(tmp_path)
    merged = kwargs["merged"]
    assert "untainted_injection_sites" not in merged
    assert {t["input_source"]["kind"] for t in merged["threats"]} == {kind}
    assert {t["risk"] for t in merged["threats"]} == {risk}


@pytest.mark.parametrize("post_check", [False, True])
@pytest.mark.parametrize("kind", ["outside", "constant", "configuration", "unknown", "refuted", None])
def test_verification_injection_source(tmp_path, kind, post_check):
    received = []
    evidence = []

    def injection(finding):
        finding.update(cwe="CWE-89", risk="High", impact="High", likelihood="High", post_check_confirmed=post_check)
        evidence.append(dict(finding["evidence"]))

    def review(ids):
        received.extend(ids)
        if kind is None:
            return {}
        decision = dict(
            verdict="refuted" if kind == "refuted" else "verified", reason="Independent review.", evidence=evidence
        )
        if kind != "refuted":
            decision["input_source"] = dict(
                kind=kind,
                reason="Review of the inserted value.",
                evidence_indices=[0],
                values=[
                    dict(
                        name="id",
                        kind=kind,
                        safeguard="unknown",
                        flow="Reviewed the value at this use.",
                        evidence_indices=[0],
                    )
                ],
            )
        return {ids[0]: decision}

    scope, kwargs, component = _verification(tmp_path, injection, review_verification=review, assemble=True)
    assert received == ["TCF-001"]
    document, _ = build_assessment_model(scope, **kwargs)
    assert validate_threat_model_output(document)[0]
    if kind in ("constant", "configuration"):
        (site,) = document["untainted_injection_sites"]
        assert site["component_id"] == component and site["input_source"]["kind"] == kind
        assert site["input_source"]["evidence"] == evidence
        assert site["input_source"]["values"][0]["evidence"] == evidence
        assert all("verification" not in t["found_by"] for t in document["threats"])
        return
    finding = _held(document, "TCF-001")
    if kind == "refuted":
        assert finding["evidence_review_contradicted"] and "input_source" not in finding
        return
    assert finding["input_source"]["kind"] == (kind or "unknown")
    if kind:
        assert finding["input_source"]["values"][0]["evidence"] == evidence
    assert finding["risk"] == ("High" if kind == "outside" else "Medium")
    if kind == "unknown":
        assert finding["evidence_check"] == "verified"
    if kind is None:
        assert finding["evidence_check"] == "ambiguous"


def test_joined_injection_retains_reviewed_source(tmp_path, monkeypatch):
    _injection_reviews(monkeypatch, dict(kind="unknown", reason="The caller was missing.", evidence_indices=[]))
    merged, _ = _verification(tmp_path, lambda f: f.update(cwe="CWE-89", risk="High", impact="High", likelihood="High"))
    finding = _held(merged, "TCF-001")
    assert set(finding["found_by"]) == {"survey", "verification"}
    assert finding["input_source"]["kind"] == "unknown"
    assert finding["risk"] == "Medium"


@pytest.mark.parametrize("depth", ["quick", "standard", "thorough"])
@pytest.mark.parametrize("failed", [True, False])
def test_scanner_hint_cannot_replace_independent_review(tmp_path, depth, failed):
    from exporters.export_sarif import _build_result
    from model.assessment_scanner_findings import scan
    from orchestrator.orchestration_controller import _unreviewed_evidence
    from renderers.compose_threat_model import _code_check_card, _unknown_source_card

    files = {"edge": {"app.py": 'TABLE = "users"\ncur.execute(f"SELECT * FROM {TABLE}")\n'}}
    scope, components, receipt, flows, _ = crossing_input(tmp_path, files=files)
    identity = dict(
        schema_version=2,
        source_scope_sha256=components["source_scope_sha256"],
        component_inventory_fingerprint=receipt["component_inventory_fingerprint"],
    )
    scanned = scan(scope, components, depth=depth)
    documents, reviews = [], []
    for component, evidence in zip(components["components"], flows["data_flows"][0]["evidence"], strict=True):
        doc = stride(component, evidence, identity)
        documents.append(doc)
        rows = scanned[component["id"]]
        review = _unreviewed_evidence(identity, doc["threats"] + rows)
        if not failed:
            for decision in review["decisions"][1:]:
                decision.update(
                    reason="The caller was not served.",
                    input_source=dict(kind="unknown", reason="The caller was not served.", evidence_indices=[]),
                )
        reviews.append(review)
    (hit,) = [f for rows in scanned.values() for f in rows if f.get("cwe") == "CWE-89"]
    assert hit["input_source"]["kind"] == "constant"
    merged = merge_assessment(scope, components, documents, reviews, boundaries=[], scanner_threats=scanned)
    assert "untainted_injection_sites" not in merged
    document, _ = build_assessment_model(scope, **_assembly(components, receipt, flows, merged))
    assert validate_threat_model_output(document)[0]
    (finding,) = [t for t in document["threats"] if t.get("cwe") == "CWE-89"]
    assert finding["risk"] == "Medium" and "cvss_v4" not in finding
    assert "Verified" not in _code_check_card(finding) and "Check first" in _unknown_source_card(finding)
    properties = _build_result(finding, {}, {})["properties"]
    assert properties["inputSource"] == "unknown" and properties["evidenceTier"] == "insecure-practice"


def test_injection_review_does_not_cover_a_different_caller(tmp_path, monkeypatch):
    _injection_reviews(monkeypatch, dict(kind="outside", reason="Value from a request.", evidence_indices=[0]))
    calls = []

    def review(ids):
        calls.extend(ids)
        return {}

    merged, _ = _verification(
        tmp_path,
        lambda f: f.update(cwe="CWE-89", route_ids=["other"], post_check_confirmed=True, risk="High"),
        review_verification=review,
    )
    assert calls == ["TCF-001"]
    finding = _held(merged, "TCF-001")
    assert finding["found_by"] == ["verification"] and finding["input_source"]["kind"] == "unknown"
    assert finding["risk"] == "Medium"
    assert all(t["input_source"]["kind"] == "outside" for t in merged["threats"] if "survey" in t["found_by"])


def test_initially_critical_injection_with_unresolved_input_keeps_the_manual_check(tmp_path, monkeypatch):
    from exporters.export_sarif import build_sarif
    from renderers.compose_threat_model import _code_check_card, _unknown_source_card

    _injection_reviews(
        monkeypatch, dict(kind="unknown", reason="The caller was not served.", evidence_indices=[]), risk="Critical"
    )
    scope, kwargs = inputs(tmp_path)
    document, _ = build_assessment_model(scope, **kwargs)
    assert len(document["threats"]) == 2
    for finding in document["threats"]:
        assert finding["risk"] == "Medium" and "cvss_v4" not in finding
        assert "Check first" in _unknown_source_card(finding)
        assert "Verified" not in _code_check_card(finding)
    results = build_sarif(document)["runs"][0]["results"]
    assert len(results) == 2
    assert all(r["level"] == "warning" and r["properties"]["inputSource"] == "unknown" for r in results)


@pytest.mark.parametrize("kind", ["outside", "constant", "configuration", "unknown"])
def test_value_paths_reach_the_report(tmp_path, monkeypatch, kind):
    from renderers.compose_threat_model import _injection_card

    path = dict(
        name="sort",
        kind=kind,
        safeguard="unknown",
        flow="Caller [link](https://bad) <script> missing.",
        evidence_indices=[0],
    )
    _injection_reviews(
        monkeypatch, dict(kind=kind, reason="Source reviewed at this location.", evidence_indices=[0], values=[path])
    )
    scope, kwargs = inputs(tmp_path)
    document, _ = build_assessment_model(scope, **kwargs)
    valid, errors = validate_threat_model_output(document)
    assert valid, errors
    section = "untainted_injection_sites" if kind in {"constant", "configuration"} else "threats"
    assert len(document[section]) == 2
    for finding in document[section]:
        (value,) = finding["input_source"]["values"]
        assert value["kind"] == kind
        evidence = finding["evidence"]
        anchor = evidence[0] if isinstance(evidence, list) else evidence
        assert value["evidence"][0]["repository_id"] == anchor["repository_id"]
        card = _injection_card(finding)
        assert "app.py:1" in card and "safeguard unknown" in card
        assert "<script>" not in card and "[link](" not in card
