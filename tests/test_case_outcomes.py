"""Outcomes of rules test cases and links from scanner findings to test cases (REQ-040)."""

from __future__ import annotations

import json

import pytest
from model import case_outcomes as tcr


@pytest.fixture(scope="module")
def catalog():
    return tcr.load_catalog()


def _case(catalog, case_id):
    return next(case for case in catalog["test_cases"] if case["id"] == case_id)


def _result(catalog, case_id, statuses, threats=(), disabled=None):
    results = tcr.evaluate(catalog, statuses, list(threats), disabled)
    return next(row for row in results if row["test_case_id"] == case_id)


def _all(catalog, case_id, status):
    return {rule: status for rule in _case(catalog, case_id)["starting_points"]["rules"]}


def test_only_rules_test_cases_get_an_outcome_without_a_model(catalog):
    results = tcr.evaluate(catalog, {}, [])
    assert {row["test_case_id"] for row in results} == {
        case["id"] for case in catalog["test_cases"] if case["mode"] == "rules"
    }


def test_control_needs_every_applicable_rule_satisfied(catalog):
    statuses = _all(catalog, "TC-CI-01", tcr.SATISFIED)
    row = _result(catalog, "TC-CI-01", statuses)
    assert row["outcome"] == "control"
    assert row["candidates"] == {"applicable": 2, "evidenced": 2}


def test_one_violated_rule_makes_a_finding_even_when_others_are_satisfied(catalog):
    statuses = _all(catalog, "TC-CI-01", tcr.SATISFIED)
    statuses["IAC-010"] = tcr.VIOLATED
    row = _result(catalog, "TC-CI-01", statuses)
    assert row["outcome"] == "finding"
    assert row["candidates"] == {"applicable": 2, "evidenced": 1}


def test_not_applicable_rules_do_not_count_as_candidates(catalog):
    statuses = _all(catalog, "TC-CI-01", tcr.NOT_APPLICABLE)
    assert _result(catalog, "TC-CI-01", statuses)["outcome"] == "not_applicable"
    statuses["IAC-010"] = tcr.SATISFIED
    assert _result(catalog, "TC-CI-01", statuses)["outcome"] == "control"


@pytest.mark.parametrize(
    ("case_id", "rule"),
    [
        ("TC-DEVAGENT-01", "IAC-071"),  # No bad flag: the workflows may start no coding agent at all.
        ("TC-INFRA-02", "IAC-024"),  # No exposed port: the compose file may hold no data service at all.
        ("TC-CI-01", "IAC-015"),  # Not too broad: a token scope may still be missing.
    ],
)
def test_a_rule_that_only_found_no_violation_shows_no_control(catalog, case_id, rule):
    statuses = _all(catalog, case_id, tcr.NOT_APPLICABLE)
    statuses[rule] = tcr.SATISFIED
    row = _result(catalog, case_id, statuses)
    assert row["outcome"] == "no_finding"
    assert "none shows a control" in row["reason"]


def test_unknown_rules_beside_a_mere_absence_of_violations_stay_undecidable(catalog):
    statuses = _all(catalog, "TC-CI-01", tcr.NOT_APPLICABLE)
    statuses["IAC-015"] = tcr.SATISFIED
    del statuses["IAC-010"]
    row = _result(catalog, "TC-CI-01", statuses)
    assert row["outcome"] == "undecidable"
    assert "no rule shows a control" in row["reason"]


def test_a_violated_rule_still_makes_a_finding_beside_a_mere_absence_of_violations(catalog):
    statuses = _all(catalog, "TC-INFRA-02", tcr.NOT_APPLICABLE)
    statuses["IAC-024"] = tcr.VIOLATED
    assert _result(catalog, "TC-INFRA-02", statuses)["outcome"] == "finding"


def test_every_configuration_rule_of_a_rules_item_is_classified_from_the_shipped_checks(catalog):
    rules = {rule for case in catalog["test_cases"] for rule in case["starting_points"]["rules"]}
    no_violation = tcr._no_violation_rules()
    assert {"IAC-071", "IAC-024", "IAC-015"} <= no_violation
    assert {"IAC-001", "IAC-010", "IAC-050"}.isdisjoint(no_violation)
    assert no_violation & rules


def test_a_missing_scanner_result_is_never_read_as_a_control(catalog):
    assert _result(catalog, "TC-CI-01", {})["outcome"] == "undecidable"
    partial = _result(catalog, "TC-CI-01", {"IAC-010": tcr.SATISFIED})
    assert partial["outcome"] == "partial"
    assert partial["candidates"] == {"applicable": 2, "evidenced": 1}


def test_a_disabled_test_case_reports_disabled_and_keeps_its_findings_linked(catalog):
    threat = {"id": "T-001", "config_check_id": "IAC-010"}
    tcr.annotate_threats([threat], catalog)
    row = _result(catalog, "TC-CI-01", _all(catalog, "TC-CI-01", tcr.SATISFIED), [threat], {"TC-CI-01": "central CI"})
    assert row["outcome"] == "disabled"
    assert row["reason"] == "central CI"
    assert row["finding_ids"] == ["T-001"]
    assert threat["test_case_ids"] == ["TC-CI-01"]


def test_annotation_links_rules_and_instances_and_leaves_other_threats_alone(catalog):
    jwt = {"id": "T-1", "source_check_id": "AUTHZ-005"}
    folded = {"id": "T-2", "instances": [{"config_check_id": "IAC-030"}, {"config_check_id": "IAC-031"}]}
    model_only = {"id": "T-3", "title": "Wallet top-up trusts the client amount"}
    unknown_rule = {"id": "T-4", "source_check_id": "NOT-A-RULE"}
    assert tcr.annotate_threats([jwt, folded, model_only, unknown_rule], catalog) == 2
    assert jwt["rule_ids"] == ["AUTHZ-005"] and jwt["test_case_ids"] == ["TC-AUTHN-02"]
    assert folded["rule_ids"] == ["IAC-030", "IAC-031"] and folded["test_case_ids"] == ["TC-SUPPLY-02"]
    assert "test_case_ids" not in model_only and "test_case_ids" not in unknown_rule


def test_statuses_follow_the_recorded_scanner_results(catalog):
    config = {"rules_evaluated": [{"check_id": "IAC-010", "status": "violated", "files": 1}]}
    coverage = {
        "rules_evaluated": [
            {"rule_id": "ARCH-SUPPLY-001", "status": "present", "applies": True},
            {"rule_id": "ARCH-TLS-001", "status": "missing", "applies": True},
            {"rule_id": "ARCH-JWT-001", "status": "missing", "applies": False},
        ]
    }
    statuses = tcr.rule_statuses(catalog, config, coverage)
    assert statuses == {
        "IAC-010": tcr.VIOLATED,
        "ARCH-SUPPLY-001": tcr.SATISFIED,
        "ARCH-TLS-001": tcr.VIOLATED,
        "ARCH-JWT-001": tcr.NOT_APPLICABLE,
    }


def test_a_skipped_config_scan_makes_iac_rules_not_applicable_not_satisfied(catalog):
    skipped = {"parse_error": "skipped: no IaC surface detected", "findings": []}
    statuses = tcr.rule_statuses(catalog, skipped, None)
    assert statuses["IAC-010"] == tcr.NOT_APPLICABLE
    assert "ARCH-SUPPLY-001" not in statuses
    assert _result(catalog, "TC-CI-01", statuses)["outcome"] == "not_applicable"


def test_build_block_reads_sidecars_and_tolerates_missing_or_broken_ones(catalog, tmp_path):
    threats = [{"id": "T-1", "config_check_id": "IAC-010"}]
    block = tcr.build_block(tmp_path, threats)
    assert block["catalog_version"] == catalog["catalog_version"]
    assert {row["outcome"] for row in block["results"]} == {"undecidable"}
    assert threats[0]["test_case_ids"] == ["TC-CI-01"]

    (tmp_path / ".config-scan-findings.json").write_text("{not json", encoding="utf-8")
    assert {row["outcome"] for row in tcr.build_block(tmp_path, [])["results"]} == {"undecidable"}

    document = {"rules_evaluated": [{"check_id": "IAC-010", "status": "satisfied", "files": 2}]}
    (tmp_path / ".config-scan-findings.json").write_text(json.dumps(document), encoding="utf-8")
    ci = next(row for row in tcr.build_block(tmp_path, [])["results"] if row["test_case_id"] == "TC-CI-01")
    assert ci["outcome"] == "partial"


def test_an_invalid_catalog_is_refused(tmp_path):
    broken = tmp_path / "test-cases.yaml"
    broken.write_text("version: 1\n", encoding="utf-8")
    with pytest.raises(ValueError):
        tcr.load_catalog(broken)


def _block_validator():
    from pathlib import Path

    import yaml
    from jsonschema import Draft202012Validator

    schema = yaml.safe_load(
        (Path(__file__).resolve().parents[1] / "schemas" / "threat-model.output.schema.yaml").read_text(
            encoding="utf-8"
        )
    )
    return Draft202012Validator(schema["properties"]["test_case_results"])


def test_the_result_block_matches_the_output_schema(tmp_path):
    validator = _block_validator()
    assert list(validator.iter_errors(tcr.build_block(tmp_path, []))) == []


@pytest.mark.parametrize(
    "change",
    [
        lambda block: block["results"][0].update(outcome="secure"),
        lambda block: block["results"][0].update(extra="field"),
        lambda block: block["results"][0]["rules"][0].update(status="passed"),
        lambda block: block["results"][0].pop("reason"),
    ],
)
def test_the_output_schema_rejects_malformed_results(tmp_path, change):
    block = tcr.build_block(tmp_path, [])
    change(block)
    assert list(_block_validator().iter_errors(block))


def test_appendix_lists_every_catalog_test_case_and_never_shows_an_unexamined_one_as_a_control(tmp_path):
    from renderers import compose_threat_model as compose

    from tests.test_compose_threat_model_cov import _mk_ctx

    catalog = tcr.load_catalog()
    block = tcr.build_block(tmp_path, [])
    ctx = _mk_ctx(tmp_path, yaml_data={"test_case_results": block})
    out = compose._render_appendix_test_cases(ctx, None, {})
    assert out.startswith('<a id="appendix-verification-items"></a>\n## Appendix: Verification Items')
    for case in catalog["test_cases"]:
        assert f'<a id="{case["id"].lower()}"></a>' in out
    unexamined = out.split("### Not examined", 1)[1].split("\n### ", 1)[0]
    assert '<a id="tc-authz-01"></a><a href="#tc-authz-01">TC-AUTHZ-01</a>' in unexamined and ">AuthZ<" in unexamined
    not_decided = out.split("### Not decided", 1)[1].split("\n### ", 1)[0]
    assert '<a href="#tc-ci-01">TC-CI-01</a> Workflows run with least-privilege tokens' in not_decided
    assert ">Repository<" in not_decided and "No scanner result was recorded" in not_decided
    assert "### Controls evidenced" not in out


def test_the_appendix_names_what_the_source_cannot_answer_in_one_line(catalog, tmp_path):
    """REQ-063: whether secrets are really replaced is a question for people, whatever the outcome of the items."""
    from renderers import compose_threat_model as compose

    from tests.test_compose_threat_model_cov import _mk_ctx

    def appendix(*rows):
        block = {**tcr.build_block(tmp_path, []), "results": list(rows)}
        return compose._render_appendix_test_cases(_mk_ctx(tmp_path, yaml_data={"test_case_results": block}), None, {})

    rows = [
        tcr.component_outcome(_case(catalog, f"TC-SECRET-0{number}"), component, [_cand("control")])
        for number in (1, 3)
        for component in ("api", "web")
    ]
    (line,) = [line for line in appendix(*rows).splitlines() if "the source cannot show it" in line]
    assert line.startswith("**Secret management, open") and "Are secrets replaced regularly" in line
    # Nothing is open where no item of the aspect applied; the item on embedded secrets applies everywhere.
    embedded = tcr.component_outcome(_case(catalog, "TC-DATA-03"), "api", [_cand("control")])
    skipped = [{**row, "outcome": "not_applicable"} for row in rows]
    assert "the source cannot show it" not in appendix(embedded, *skipped)


def test_appendix_is_absent_without_results(tmp_path):
    from renderers import compose_threat_model as compose

    from tests.test_compose_threat_model_cov import _mk_ctx

    assert compose._render_appendix_test_cases(_mk_ctx(tmp_path, yaml_data={}), None, {}) == ""


def _pilot(catalog, tmp_path):
    """A pilot sidecar with a finding, a partial and a no-finding result of the `api` component."""
    rows = [
        tcr.component_outcome(_case(catalog, "TC-AUTHZ-01"), "api", [_cand("weakness")], finding_ids=["TCF-001"]),
        tcr.component_outcome(_case(catalog, "TC-AUTHZ-02"), "api", [_cand("control"), _cand("neither")]),
        tcr.component_outcome(_case(catalog, "TC-AUTHZ-03"), "api", [_cand("neither")]),
    ]
    finding = {
        "id": "TCF-001",
        "component_id": "api",
        "aspect": "AuthZ",
        "test_case_ids": ["TC-AUTHZ-01"],
        "title": "Order [access](javascript:alert(1)) | lacks an owner check",
        "stride": "Elevation of Privilege",
        "risk": "High",
        "cwe": "CWE-639",
        "evidence": {"file": "server.js", "line": 8},
    }
    document = {"schema_version": 1, "aspects": ["AuthZ"], "results": rows, "findings": [finding]}
    (tmp_path / tcr.PILOT_SIDECAR).write_text(json.dumps(document), encoding="utf-8")
    return document


def test_build_block_appends_the_pilot_rows_after_the_unchanged_rules_rows(catalog, tmp_path):
    import yaml
    from jsonschema import Draft202012Validator

    rules = tcr.build_block(tmp_path, [])["results"]
    document = _pilot(catalog, tmp_path)
    block = tcr.build_block(tmp_path, [])
    assert block["results"] == rules + document["results"]
    assert list(_block_validator().iter_errors(block)) == []
    # Saved models from before verification findings joined the register list them apart.
    schema = yaml.safe_load((tcr.ROOT / "schemas" / "threat-model.output.schema.yaml").read_text(encoding="utf-8"))
    findings = schema["properties"]["test_case_findings"]
    assert list(Draft202012Validator(schema).descend(document["findings"], findings)) == []
    malformed = [{**document["findings"][0], "id": "T-001", "test_case_ids": []}]
    assert len(list(Draft202012Validator(schema).descend(malformed, findings))) == 2


def test_appendix_shows_one_row_per_component_and_never_words_partial_or_no_finding_as_a_control(catalog, tmp_path):
    from renderers import compose_threat_model as compose

    from tests.test_compose_threat_model_cov import _mk_ctx

    _pilot(catalog, tmp_path)
    model = {"test_case_results": tcr.build_block(tmp_path, []), "components": [{"id": "api", "name": "Order API"}]}
    # The verification finding is part of a finding of the register (REQ-040).
    model["threats"] = [{"id": "T-001", "verification": {"finding_ids": ["TCF-001"], "test_case_ids": ["TC-AUTHZ-01"]}}]
    out = compose._render_appendix_test_cases(_mk_ctx(tmp_path, yaml_data=model), None, {})
    attention = out.split("### Results that need attention", 1)[1].split("\n### ", 1)[0]
    assert "Verification item</th><th>Where</th><th>Result</th><th>Findings" in attention
    assert ">Order API<" in attention and '<a href="#f-001">F-001</a>' in attention
    assert "<em>model review only</em>" in attention and "Holds at" in attention
    assert "Partial, not a control" not in attention
    no_finding = out.split("### No finding, no control", 1)[1]
    assert "TC-AUTHZ-03" in no_finding and ">Order API<" in no_finding and "\n### " not in no_finding
    assert "TC-AUTHZ-04" in out.split("### Not examined", 1)[1].split("\n### ", 1)[0]
    assert "Control evidenced" not in out and "Partial control" not in out
    assert "Item details" not in out and "What must hold:" not in out and "Evidence for a control:" not in out
    assert "Fails at 1 of 1 location" in attention
    # One below the register's floor is counted, and a saved model that lists them apart keeps its IDs.
    model["threats"] = []
    out = compose._render_appendix_test_cases(_mk_ctx(tmp_path, yaml_data=model), None, {})
    assert "🟢&nbsp;1 not reported" in out and "see [§11](#11-out-of-scope)" in out
    model["test_case_findings"] = [{"id": "TCF-001", "test_case_ids": ["TC-AUTHZ-01"]}]
    out = compose._render_appendix_test_cases(_mk_ctx(tmp_path, yaml_data=model), None, {})
    assert 'TCF-001 (see <a href="#verification-findings">Verification Findings</a>)' in out


def test_a_finding_outcome_rests_on_the_evidence_review_only_when_it_confirmed_every_finding(catalog, tmp_path):
    """REQ-040: an outcome no post-check confirmed is model review only unless the review confirmed its findings."""
    from renderers import compose_threat_model as compose

    from tests.test_compose_threat_model_cov import _mk_ctx

    _pilot(catalog, tmp_path)
    block = tcr.build_block(tmp_path, [])
    (row,) = [r for r in block["results"] if r["test_case_id"] == "TC-AUTHZ-01"]
    assert (row["outcome"], row["evidence_basis"], row["finding_ids"]) == ("finding", "model", ["TCF-001"])
    verification = {"finding_ids": ["TCF-001"], "test_case_ids": ["TC-AUTHZ-01"]}
    # A review that left the finding open, or a post-check, is no confirmation by the evidence review.
    for basis in ("ambiguous", "pointer-resolved"):
        assert tcr.mark_reviewed([{"evidence_basis": basis, "verification": verification}], block["results"]) == 0
    threats = [{"id": "T-001", "evidence_basis": "llm-verified", "verification": verification}]
    assert tcr.mark_reviewed(threats, block["results"]) == 1 and row["evidence_basis"] == "review"
    assert list(_block_validator().iter_errors(block)) == []
    model = {"test_case_results": block, "components": [{"id": "api", "name": "Order API"}], "threats": threats}
    out = compose._render_appendix_test_cases(_mk_ctx(tmp_path, yaml_data=model), None, {})
    attention = out.split("### Results that need attention", 1)[1].split("</table>", 1)[0]
    finding_row = next(line for line in attention.splitlines() if 'href="#f-001"' in line)
    assert "Fails at 1 of 1 location" in finding_row and "model review only" not in finding_row
    # One finding left unconfirmed keeps the outcome on model review only, and a control is never relabelled.
    rows = [
        {"outcome": "finding", "evidence_basis": "model", "finding_ids": ["TCF-001", "TCF-002"]},
        {"outcome": "control", "evidence_basis": "model", "finding_ids": ["TCF-001"]},
    ]
    assert tcr.mark_reviewed(threats, rows) == 0 and {r["evidence_basis"] for r in rows} == {"model"}


def test_a_finding_below_the_register_floor_still_counts_as_reviewed(tmp_path):
    """REQ-040: the floor removes a finding from the model, not the review that confirmed it."""
    low = {"risk": "Low", "evidence_basis": "llm-verified", "verification": {"finding_ids": ["TCF-001"]}}
    (tmp_path / ".threats-merged.json").write_text(json.dumps({"threats": [low]}), encoding="utf-8")
    row = {"outcome": "finding", "evidence_basis": "model", "finding_ids": ["TCF-001"]}
    assert tcr.mark_reviewed([], [row]) == 0
    assert tcr.mark_reviewed(tcr.reviewed_scope([], tmp_path), [row]) == 1
    assert row["evidence_basis"] == "review"


def test_a_missing_merged_file_leaves_only_the_register_in_review_scope(tmp_path):
    assert tcr.reviewed_scope([{"id": "T-001"}], tmp_path) == [{"id": "T-001"}]


def _appendix(tmp_path, results, threats=(), meta=None):
    from renderers import compose_threat_model as compose

    from tests.test_compose_threat_model_cov import _mk_ctx

    model = {
        "test_case_results": {"catalog_version": "1", "results": results},
        "components": [{"id": "api", "name": "Order API"}, {"id": "web", "name": "Web Client"}],
        "threats": list(threats),
        "meta": meta or {},
    }
    return compose._render_appendix_test_cases(_mk_ctx(tmp_path, yaml_data=model), None, {})


def _row(case_id, outcome, reason, *, findings=(), component="api", basis="review"):
    row = {
        "test_case_id": case_id,
        "outcome": outcome,
        "reason": reason,
        "finding_ids": list(findings),
        "evidence_basis": basis,
        "scope": "component",
        "component_id": component,
    }
    return row if component else {**row, "scope": "repository"}


def test_a_rules_item_links_the_register_findings_it_names(tmp_path):
    """A rules item holds T- IDs, which the filter for verification findings once dropped."""
    threat = {"id": "T-107", "title": "Container Runs as Root", "risk": "Medium"}
    row = _row("TC-INFRA-01", "finding", "1 of 6 applicable rules violated", findings=["T-107"], component=None)
    row["evidence_basis"] = "deterministic"
    out = _appendix(tmp_path, [row], [threat])
    assert "Fails 1 of 6 rules" in out and '<a href="#f-107">F-107</a>' in out
    assert ">Repository<" in out and 'id="tc-infra-01"' in out


def test_results_run_by_risk_each_finding_counted_once_and_lighter_ones_collapse(tmp_path):
    threats = [
        {"id": "T-001", "title": "a", "risk": "Critical"},
        {"id": "T-002", "title": "b", "risk": "High"},
        {"id": "T-003", "title": "c", "risk": "High"},
        {"id": "T-004", "title": "d", "risk": "Medium"},
    ]
    weak = "weakness at 1 of 2 candidate locations"
    results = [
        _row("TC-AUTHN-02", "finding", weak, findings=["T-004"]),
        _row("TC-AUTHZ-01", "finding", weak, findings=["T-002", "T-003"]),
        _row("TC-INPUT-01", "finding", weak, findings=["T-001"]),
    ]
    out = _appendix(tmp_path, results, threats)
    visible, collapsed = out.split("### Results that need attention", 1)[1].split("<details>", 1)
    assert visible.index("TC-INPUT-01") < visible.index("TC-AUTHZ-01")
    assert "TC-AUTHN-02" not in visible and "F-001" in visible and "F-002" in visible
    assert "1 more results without Critical or High findings" in collapsed.replace("</summary>", " ")
    assert "F-004" in collapsed.split("</details>", 1)[0]


def test_results_stay_open_when_none_has_critical_or_high_findings(tmp_path):
    threat = {"id": "T-004", "title": "d", "risk": "Medium"}
    row = _row("TC-AUTHN-02", "finding", "weakness at 1 of 2 candidate locations", findings=["T-004"])
    out = _appendix(tmp_path, [row], [threat])
    assert "<details>" not in out.split("### Results that need attention", 1)[1].split("### ", 1)[0]


def test_an_item_stands_once_over_its_components(tmp_path):
    threats = [{"id": "T-001", "title": "a", "risk": "High"}]
    weak = "weakness at 1 of 2 candidate locations"
    results = [
        _row("TC-AUTHZ-01", "finding", weak, findings=["T-001"]),
        _row("TC-AUTHZ-01", "finding", weak, findings=["T-001"], component="web"),
    ]
    out = _appendix(tmp_path, results, threats)
    table = out.split("### Results that need attention", 1)[1].split("</table>", 1)[0]
    assert 'rowspan="2"' in table and table.count("TC-AUTHZ-01") == 1


def test_appendix_keeps_result_links_without_catalog_instructions_or_duplicate_details(catalog, tmp_path):
    from copy import deepcopy

    from renderers import compose_threat_model as compose

    from tests.test_compose_threat_model_cov import _mk_ctx

    _pilot(catalog, tmp_path)
    model = {"test_case_results": tcr.build_block(tmp_path, [])}
    ctx = _mk_ctx(tmp_path, yaml_data=model)
    before = deepcopy(ctx.yaml_data)
    out = compose.keep_known_markup(compose._render_appendix_test_cases(ctx, None, {}))
    assert ctx.yaml_data == before
    assert "### Item details" not in out and "item details below" not in out
    assert "What must hold:" not in out and "Evidence for a control:" not in out
    assert _case(catalog, "TC-AUTHZ-01")["objective"] not in out
    for case in catalog["test_cases"]:
        # Finding cards and older exports keep their existing link targets, once per item.
        assert out.count(f'<a id="{case["id"].lower()}"></a>') == 1
        assert case["title"] in out
    assert out.count("Object access checks the owner") == 1
    assert "### Results that need attention" in out and "### Not decided" in out


@pytest.mark.parametrize("outcome", ["no_finding", "not_applicable", "disabled"])
def test_a_finding_in_one_component_keeps_other_components_outcomes_and_disable_reasons(tmp_path, outcome):
    reason = 'Team excludes [this check](https://example.test) <img src=x onerror="alert(1)">'
    rows = [
        _row("TC-AUTHZ-01", "finding", "weakness at 1 of 1 candidate locations", findings=["T-001"]),
        _row("TC-AUTHZ-01", outcome, reason, component="web"),
    ]
    out = _appendix(tmp_path, rows, [{"id": "T-001", "risk": "High"}])
    attention = out.split("### Results that need attention", 1)[1].split("\n### ", 1)[0]
    assert ">Order API<" in attention and 'href="#f-001"' in attention
    heading = {"no_finding": "### No finding, no control", "disabled": "### Disabled items"}.get(outcome)
    if heading:
        other = out.split(heading, 1)[1].split("\n### ", 1)[0]
        assert "TC-AUTHZ-01" in other and ">Web Client<" in other
    else:
        # A not applicable result is only counted.
        assert "1 not applicable" in out and "Web Client" not in out
    assert out.count('<a id="tc-authz-01"></a>') == 1
    if outcome == "disabled":
        assert "Team excludes" in other and "&lt;img" in other
        assert "<img" not in other and "[this check](https://" not in other


def test_each_disabled_component_keeps_its_own_reason(tmp_path):
    out = _appendix(
        tmp_path,
        [
            _row("TC-AUTHZ-01", "disabled", "Reviewed separately", component="api"),
            _row("TC-AUTHZ-01", "disabled", "Excluded by team", component="web"),
        ],
    )
    rows = [line for line in out.split("### Disabled items", 1)[1].splitlines() if "TC-AUTHZ-01" in line]
    assert [(">Order API<" in row, ">Reviewed separately<" in row) for row in rows] == [(True, True), (False, False)]
    assert ">Web Client<" in rows[1] and ">Excluded by team<" in rows[1]
    assert "All components" not in out


def test_mixed_results_keep_protection_uncertainty_and_coverage_without_details(catalog, tmp_path):
    case = _case(catalog, "TC-AUTHZ-01")
    row = tcr.component_outcome(
        case,
        "api",
        [_cand("weakness", confirmed=True), _cand("control", confirmed=True), _cand("control"), _cand("undecidable")],
        unexamined=2,
        finding_ids=["T-001"],
    )
    out = _appendix(tmp_path, [row], [{"id": "T-001", "risk": "High"}])
    assert "Fails at 1 of 6 locations" in out
    assert "Protection found at 2 locations (1 by model review only)" in out
    assert "1 location unresolved" in out and "2 locations not examined" in out
    assert "### Controls evidenced" not in out and "### Item details" not in out


def test_partial_protection_keeps_unexamined_locations_and_its_model_only_basis(catalog, tmp_path):
    row = tcr.component_outcome(
        _case(catalog, "TC-AUTHZ-01"), "api", [_cand("control"), _cand("undecidable")], unexamined=2
    )
    out = _appendix(tmp_path, [row])
    assert "Holds at 1 of 4 locations" in out and "<em>model review only</em>" in out
    assert "1 location unresolved" in out and "2 locations not examined" in out
    assert "### Controls evidenced" not in out


def test_findings_below_the_threshold_are_counted_with_the_badge_below_it(tmp_path):
    row = _row("TC-AUTHZ-01", "finding", "weakness at 1 of 1 candidate locations", findings=["TCF-009"])
    out = _appendix(tmp_path, [row], meta={"register_severity_floor": "medium"})
    assert "🟢&nbsp;1 not reported" in out and "see [§11](#11-out-of-scope)" in out
    assert "TCF-009" not in out and "Item details" not in out


def test_what_only_the_identity_provider_decides_is_one_open_line(tmp_path):
    title = "OAuth and OpenID Connect, open because the source cannot show it"
    applied = [_row("TC-AUTHN-06", "finding", "weakness"), _row("TC-AUTHN-10", "no_finding", "none")]
    assert _appendix(tmp_path, applied).count(title) == 1
    # Another sign-in question or an item that does not apply says nothing about a provider.
    other = [_row("TC-AUTHN-04", "finding", "weakness"), _row("TC-AUTHN-09", "not_applicable", "no signal")]
    assert title not in _appendix(tmp_path, other)


def test_not_decided_groups_places_by_reason_and_leads_with_open_questions(tmp_path):
    from orchestrator.assessment_test_cases import NO_CANDIDATE_REASON

    results = [
        _row("TC-AUTHN-04", "undecidable", NO_CANDIDATE_REASON),
        _row("TC-AUTHN-04", "undecidable", NO_CANDIDATE_REASON, component="web"),
        _row("TC-FILE-01", "undecidable", "1 of 1 candidate locations undecidable: the sources cannot settle it"),
    ]
    out = _appendix(tmp_path, results)
    table = out.split("### Not decided", 1)[1].split("</table>", 1)[0]
    assert table.index("TC-FILE-01") < table.index("TC-AUTHN-04")
    assert "Order API<br/>Web Client" in table and table.count("No location found, model not run") == 1
    assert "1 of 1 location: the sources cannot settle it" in table
    assert "Undecidable" not in table and "could not settle" not in out


def test_the_short_reasons_cover_the_sentences_the_pipeline_writes():
    from orchestrator.assessment_test_cases import NO_CANDIDATE_REASON
    from renderers import compose_threat_model as compose

    assert set(compose._NO_LOCATION_REASONS) == {NO_CANDIDATE_REASON, tcr.NOTHING_EXAMINED_REASON}


def test_a_control_shows_its_count_without_repeating_the_heading(tmp_path):
    row = _row("TC-CI-01", "control", "all 2 applicable rules satisfied", component=None)
    table = _appendix(tmp_path, [row]).split("### Controls evidenced", 1)[1]
    assert "Meets 2 of 2 rules" in table and "<th>Outcome</th>" not in table


def test_the_appendix_counts_keep_labels_with_commas_apart(tmp_path):
    results = [
        _row("TC-AUTHZ-01", "partial", "control evidenced by model review only at 6 of 8 candidate locations"),
        _row("TC-AUTHN-02", "no_finding", "every candidate location was rejected with evidence"),
    ]
    assert "in this run: 1 partial · 1 no finding." in _appendix(tmp_path, results)


def test_a_verification_finding_the_evidence_review_refuted_shows_the_reason_as_text():
    """REQ-040: the review's reason is model text; it cannot create links or markup in the report."""
    from renderers import compose_threat_model as compose

    block = {"finding_ids": ["TCF-001"], "test_case_ids": ["TC-AUTHZ-01"]}
    reason = "A guard at [entry.ts](https://example.test) <b>rejects</b> foreign IDs."
    threat = {"found_by": ["verification"], "verification": block, "evidence_review_contradicted": {"reason": reason}}
    assert compose._found_by(threat) == "verification ([TC-AUTHZ-01](#tc-authz-01))"
    second = compose._contradiction_cards(threat)
    assert second.startswith("**Contradicted by the evidence review:** A guard at \\[entry.ts\\](https://")
    assert "<b>" not in second and second.endswith(" Check this finding before acting on it.")


def test_appendix_only_counts_results_that_are_not_applicable(catalog, tmp_path):
    from renderers import compose_threat_model as compose

    from tests.test_compose_threat_model_cov import _mk_ctx

    _pilot(catalog, tmp_path)
    case = _case(catalog, "TC-AUTHZ-04")
    rows = []
    for component in ("api", "store", "ci"):
        row = tcr.component_outcome(case, component, [])
        row.update(
            outcome="not_applicable", reason="no applicability signal of the test case shows in the examined code"
        )
        rows.append(row)
    block = tcr.build_block(tmp_path, [])
    block["results"] += rows
    names = [{"id": "api", "name": "Order API"}, {"id": "store", "name": "Store"}, {"id": "ci", "name": "CI"}]
    out = compose._render_appendix_test_cases(
        _mk_ctx(tmp_path, yaml_data={"test_case_results": block, "components": names}), None, {}
    )
    # The item is not named, but a link to it still resolves, to the sentence about the count.
    assert "3 not applicable" in out and "TC-AUTHZ-04" not in out
    (counted,) = [line for line in out.splitlines() if "Not applicable results are only counted" in line]
    assert '<a id="tc-authz-04"></a>' in counted
    # When another component has another outcome, only that one is named.
    rows[1].update(outcome="no_finding", reason="every candidate location was rejected with evidence")
    out = compose._render_appendix_test_cases(
        _mk_ctx(tmp_path, yaml_data={"test_case_results": block, "components": names}), None, {}
    )
    (row,) = [line for line in out.split("### No finding, no control", 1)[1].splitlines() if "TC-AUTHZ-04" in line]
    assert ">Store<" in row and "Order API" not in row and ">CI<" not in row
    assert "2 not applicable" in out and out.count('<a id="tc-authz-04"></a>') == 1


@pytest.mark.parametrize(
    ("confirmed", "reason"),
    [
        ((True, True), "control evidenced at all 2 candidate locations"),
        ((False, False), "control evidenced by model review only at all 2 candidate locations"),
        ((True, False), "control evidenced at all 2 candidate locations, by model review only at 1 of them"),
    ],
)
def test_a_reason_names_controls_that_only_model_review_supports(catalog, confirmed, reason):
    controls = [_cand("control", confirmed=value) for value in confirmed]
    assert _outcome(catalog, controls)["reason"] == reason
    finding = _outcome(catalog, [_cand("weakness"), *controls])["reason"]
    assert finding.startswith("weakness at 1 of 3 candidate locations; control evidenced")
    assert ("model review only" in finding) is (not all(confirmed))


def test_test_case_findings_are_listed_apart_and_their_model_text_stays_text(catalog, tmp_path):
    from renderers import compose_threat_model as compose

    from tests.test_compose_threat_model_cov import _mk_ctx

    findings = _pilot(catalog, tmp_path)["findings"]
    model = {"test_case_findings": findings, "components": [{"id": "api", "name": "Order API"}]}
    out = compose._render_test_case_findings(_mk_ctx(tmp_path, yaml_data=model), None, {})
    assert out.startswith('<a id="verification-findings"></a>\n## Verification Findings')
    assert "do not count in the totals of the findings register" in out
    row = next(line for line in out.splitlines() if line.startswith("| TCF-001 |"))
    assert "[TC-AUTHZ-01](#tc-authz-01)" in row and "Order API" in row and "server.js:8" in row
    # Model-written text cannot add a link or a table column.
    assert "Order \\[access\\](javascript:alert(1)) \\| lacks" in row and row.count(" | ") == 5
    assert compose._render_test_case_findings(_mk_ctx(tmp_path, yaml_data={}), None, {}) == ""


# --- model investigations (REQ-040 pilot) ------------------------------------------


def _cand(status, origin="pre-check", confirmed=False, reason=None):
    return {"status": status, "origin": origin, "confirmed": confirmed, "reason": reason}


def _outcome(catalog, candidates, **kwargs):
    return tcr.component_outcome(_case(catalog, "TC-AUTHZ-01"), "api", candidates, **kwargs)


@pytest.mark.parametrize(
    ("candidates", "unexamined", "outcome", "basis", "reason"),
    [
        ([_cand("weakness", confirmed=True), _cand("control")], 0, "finding", "deterministic", "weakness at 1 of 2"),
        ([_cand("weakness"), _cand("control", confirmed=True)], 0, "finding", "model", "control evidenced at 1"),
        ([_cand("control", confirmed=True)] * 2, 0, "control", "deterministic", "control evidenced at all 2"),
        ([_cand("control", confirmed=True), _cand("neither")], 0, "partial", "deterministic", "1 of 2"),
        # Overflow never yields a control, and an unexamined set alone is undecidable.
        ([_cand("control", confirmed=True)] * 2, 3, "partial", "deterministic", "2 of 5 candidate locations; 3 not"),
        ([], 2, "undecidable", "model", "2 of 2 candidate locations did not fit"),
        # A control over a candidate set the model alone defined is model-evidenced.
        ([_cand("control", origin="model", confirmed=True)], 0, "control", "model", "all 1"),
        ([_cand("control"), _cand("control", confirmed=True)], 0, "control", "model", "all 2"),
        (
            [_cand("undecidable", reason=tcr.DOCUMENTATION_REASON), _cand("neither")],
            0,
            "undecidable",
            "model",
            "1 of 2",
        ),
        ([_cand("rejected"), _cand("rejected")], 0, "no_finding", "model", "every candidate location was rejected"),
        ([_cand("neither"), _cand("rejected")], 0, "no_finding", "model", "no weakness or control at 1 examined"),
        # Nothing was examined, so nothing was settled.
        ([], 0, "undecidable", "model", "examined no candidate location"),
    ],
)
def test_component_outcome_table(catalog, candidates, unexamined, outcome, basis, reason):
    row = _outcome(catalog, candidates, unexamined=unexamined)
    assert (row["outcome"], row["evidence_basis"]) == (outcome, basis)
    assert reason in row["reason"]
    assert row["candidates"]["applicable"] == sum(c["status"] != "rejected" for c in candidates) + unexamined
    assert row["candidates"]["unexamined"] == unexamined
    assert list(_block_validator().iter_errors({"catalog_version": "1", "results": [row]})) == []


@pytest.mark.parametrize("goal", [case["id"] for case in tcr.load_catalog()["test_cases"] if case.get("goal")])
def test_a_goal_examined_without_a_finding_records_no_finding_and_never_a_control(catalog, goal):
    # A goal test case has no starting candidates; its search covers the component, not single locations.
    case = _case(catalog, goal)
    row = tcr.component_outcome(case, "api", [], proposed_outcome="no_finding")
    assert (row["outcome"], row["reason"], row["evidence_basis"]) == ("no_finding", tcr.GOAL_NO_FINDING_REASON, "model")
    assert "proposed_outcome" not in row
    for proposed in (None, "undecidable", "control", "partial"):
        assert tcr.component_outcome(case, "api", [], proposed_outcome=proposed)["outcome"] == "undecidable"
    # A concrete test case without an examined location stays undecidable, whatever the model proposed.
    assert _outcome(catalog, [], proposed_outcome="no_finding")["outcome"] == "undecidable"
    # A replaced job overrides the goal's answer.
    assert tcr.replacement_result(case, "api", "failure")["outcome"] == "undecidable"


def test_a_weakness_whose_finding_was_dropped_is_undecidable_with_the_fixed_reason(catalog):
    case = _case(catalog, "TC-AUTHZ-01")
    dropped = {
        "candidate_id": "m-1",
        "origin": "model",
        "anchor": {"repository_id": "repo-" + "1" * 16, "file": "server.js", "line": 9},
        "status": "undecidable",
        "undecidable_reason": "finding-dropped",
        "evidence": [],
        "finding_ids": [],
    }
    records, _ = tcr.assess_candidates(case, {"candidates": [dropped]}, [])
    row = tcr.component_outcome(case, "api", records)
    assert row["outcome"] == "undecidable" and tcr.UNDECIDABLE_REASONS["finding-dropped"] in row["reason"]


def test_the_proposed_outcome_is_kept_only_when_it_differs(catalog):
    assert "proposed_outcome" not in _outcome(catalog, [_cand("neither")], proposed_outcome="no_finding")
    assert _outcome(catalog, [_cand("neither")], proposed_outcome="control")["proposed_outcome"] == "control"


# A route whose handler reads an object by identifier without comparing its owner.
_FACTS = {
    "files": ["server.js"],
    "routes": {
        rid: {
            "route_id": rid,
            "method": "GET",
            "path": f"/api/{name}/:id",
            "handler_file": "server.js",
            "handler_line": line,
            "handler_module": None,
            "chain": [],
            "handler_read": True,
            "object_access": True,
            "ownership_predicate": rid == "R-003",
        }
        for rid, name, line in (("R-001", "orders", 4), ("R-002", "orders", 9), ("R-003", "invoices", 12))
    },
    "components": {"api": {"files": ["server.js"], "route_ids": ["R-001", "R-002", "R-003"]}},
}
PC1, PC3 = "pc-" + "1" * 16, "pc-" + "3" * 16
_PRECHECK = [
    {"candidate_id": PC1, "origin": "pre-check", "anchor": {"file": "server.js", "line": 4}, "route_id": "R-001"},
    {"candidate_id": PC3, "origin": "pre-check", "anchor": {"file": "server.js", "line": 12}, "route_id": "R-003"},
]
_EVIDENCE = {"repository_id": "repo-" + "1" * 16, "file": "server.js", "line": 5, "sha256": "a" * 64}


def _answer(first, third, finding_ids=()):
    return {
        "test_case_id": "TC-AUTHZ-01",
        "proposed_outcome": "control",
        "reason": "model text that never reaches a result",
        "candidates": [
            {
                "candidate_id": PC1,
                "origin": "pre-check",
                "evidence": [_EVIDENCE],
                "finding_ids": list(finding_ids),
                **first,
            },
            {"candidate_id": PC3, "origin": "pre-check", "evidence": [_EVIDENCE], "finding_ids": [], **third},
        ],
    }


def test_a_contradicted_control_becomes_undecidable_and_a_confirmed_one_deterministic(catalog):
    case = _case(catalog, "TC-AUTHZ-01")
    control = {"status": "control", "control_kind": "code"}
    records, checks = tcr.assess_candidates(case, _answer(control, control), _PRECHECK, _FACTS)
    first, third = records
    assert (first["status"], first["contradicted"], first["reason"]) == ("undecidable", True, tcr_owner_missing())
    assert (third["status"], third["confirmed"]) == ("control", True)
    assert {(row["candidate_id"], row["check"], row["result"]) for row in checks} == {
        (PC1, "route-registered", "confirmed"),
        (PC1, "handler-chain-lacks-guard", "contradicted"),
        (PC3, "route-registered", "confirmed"),
        (PC3, "handler-chain-lacks-guard", "confirmed"),
    }
    row = tcr.component_outcome(case, "api", records, post_checks=checks)
    assert (row["outcome"], row["evidence_basis"]) == ("partial", "deterministic")
    assert "model text" not in json.dumps(row)


def tcr_owner_missing():
    from model.case_postchecks import OWNER_MISSING

    return OWNER_MISSING


def test_a_location_without_a_route_runs_only_the_site_check(catalog):
    from model.case_postchecks import SITE_LINE

    facts = {**_FACTS, "sites": {"raw_query": [["server.js", 20]]}}
    location = [{"candidate_id": PC1, "origin": "pre-check", "anchor": {"file": "server.js", "line": 20}}]
    weakness = {"status": "weakness", "evidence": [_EVIDENCE], "finding_ids": []}
    answer = {
        "test_case_id": "TC-INPUT-01",
        "proposed_outcome": "finding",
        "reason": "text",
        "candidates": [{"candidate_id": PC1, "origin": "pre-check", **weakness}],
    }
    records, checks = tcr.assess_candidates(_case(catalog, "TC-INPUT-01"), answer, location, facts)
    assert checks == [
        {
            "candidate_id": PC1,
            "check": "site-reached",
            "site": "raw_query",
            "claim": "weakness",
            "result": "confirmed",
            "reason": SITE_LINE,
        }
    ]
    assert not records[0]["confirmed"]
    assert tcr.component_outcome(_case(catalog, "TC-INPUT-01"), "api", records)["evidence_basis"] == "model"
    # The route checks of an owner test case still need a route.
    owner = {**answer, "test_case_id": "TC-AUTHZ-01"}
    assert tcr.assess_candidates(_case(catalog, "TC-AUTHZ-01"), owner, location, facts)[1] == []


def test_a_documentation_control_is_undecidable_and_runs_no_check(catalog):
    case = _case(catalog, "TC-AUTHZ-01")
    doc = {"status": "control", "control_kind": "code", "evidence": [{**_EVIDENCE, "file": "docs/authz.md"}]}
    records, checks = tcr.assess_candidates(case, _answer(doc, {"status": "neither"}), _PRECHECK, _FACTS)
    assert (records[0]["status"], records[0]["reason"]) == ("undecidable", tcr.DOCUMENTATION_REASON)
    assert checks == []
    assert tcr.is_documentation("README.rst") and tcr.is_documentation("docs/guide/auth.js")
    assert not tcr.is_documentation("src/docs.js")


def test_investigation_results_drop_contradicted_findings_and_list_unreviewed_variants(catalog):
    reply = {
        "test_cases": [_answer({"status": "weakness"}, {"status": "weakness"}, ["api-001"])],
        "findings": [
            {"local_id": "api-001", "test_case_ids": ["TC-AUTHZ-01"], "candidate_ids": [PC1]},
            {"local_id": "api-002", "test_case_ids": ["TC-AUTHZ-01"], "candidate_ids": [PC3]},
        ],
    }
    reply["test_cases"][0]["candidates"][1]["finding_ids"] = ["api-002"]
    result = tcr.investigation_results(
        reply, "api", precheck={"TC-AUTHZ-01": _PRECHECK}, overflow={"TC-AUTHZ-01": 1}, facts=_FACTS
    )
    row = result["results"][0]
    # R-003 compares the owner, so its weakness claim is contradicted and its finding leaves the merge input.
    assert result["dropped_finding_ids"] == ["api-002"]
    assert result["findings"]["api-001"]["post_check_confirmed"] is True
    assert (row["outcome"], row["finding_ids"], row["proposed_outcome"]) == ("finding", ["api-001"], "control")
    assert row["candidates"]["unexamined"] == 1 and row["candidates"]["undecidable"] == 1
    assert row["unreviewed_variants"] == {"count": 1, "route_ids": ["R-002"]}
    assert list(_block_validator().iter_errors({"catalog_version": "1", "results": [row]})) == []


def test_candidates_of_a_replaced_job_are_undecidable_and_the_answered_ones_keep_their_outcome(catalog):
    # The job holding PC3 failed; the other job answered PC1.
    answer = _answer({"status": "weakness"}, {"status": "neither"}, ["api-001"])
    answer["candidates"] = answer["candidates"][:1]
    reply = {
        "test_cases": [answer],
        "findings": [{"local_id": "api-001", "test_case_ids": ["TC-AUTHZ-01"], "candidate_ids": [PC1]}],
    }
    precheck = {"TC-AUTHZ-01": _PRECHECK}
    (row,) = tcr.investigation_results(reply, "api", precheck=precheck, facts=_FACTS, replaced={PC3: "failure"})[
        "results"
    ]
    assert (row["outcome"], row["finding_ids"]) == ("finding", ["api-001"])
    assert {key: row["candidates"][key] for key in ("applicable", "undecidable", "unexamined")} == {
        "applicable": 2,
        "undecidable": 1,
        "unexamined": 0,
    }
    # Without a weakness, the replaced candidate leaves the test case undecidable for its job's cause.
    answer["candidates"][0].update(status="neither", finding_ids=[])
    (row,) = tcr.investigation_results(
        {"test_cases": [answer], "findings": []}, "api", precheck=precheck, facts=_FACTS, replaced={PC3: "budget"}
    )["results"]
    assert row["outcome"] == "undecidable"
    assert row["reason"] == f"1 of 2 candidate locations undecidable: {tcr.REPLACEMENT_REASONS['budget']}"
    assert list(_block_validator().iter_errors({"catalog_version": "1", "results": [row]})) == []


def test_a_replaced_investigation_is_undecidable_with_a_fixed_reason(catalog):
    row = tcr.replacement_result(_case(catalog, "TC-AUTHZ-01"), "api", "budget", unexamined=4)
    assert (row["outcome"], row["reason"]) == ("undecidable", tcr.REPLACEMENT_REASONS["budget"])
    with pytest.raises(ValueError):
        tcr.replacement_result(_case(catalog, "TC-AUTHZ-01"), "api", "anything")


@pytest.mark.parametrize(
    "change",
    [
        lambda row: row.pop("component_id"),
        lambda row: row["post_checks"].append({"candidate_id": "x", "check": "route-registered"}),
        lambda row: row.update(proposed_outcome="secure"),
        lambda row: row["candidates"].update(unexamined=-1),
    ],
)
def test_the_output_schema_rejects_malformed_component_results(catalog, change):
    row = _outcome(catalog, [_cand("control", confirmed=True)])
    change(row)
    assert list(_block_validator().iter_errors({"catalog_version": "1", "results": [row]}))


# --- survey and verification combined (REQ-040) -------------------------------------


def _survey(threat_id, cwe, file, line, *instances, found_by="survey"):
    return {
        "id": threat_id,
        "found_by": [found_by],
        "cwe": cwe,
        "risk": "Medium",
        "evidence_check": "verified",
        "evidence_basis": "llm-verified",
        "evidence": [{"file": file, "line": line}],
        "instances": [{"file": f, "line": n} for f, n in instances],
    }


def _verified(finding_id, cwe, file, line, case="TC-AUTHZ-01"):
    return {
        "local_id": finding_id,
        "found_by": ["verification"],
        "verification": {"finding_ids": [finding_id], "test_case_ids": [case]},
        "test_case_ids": [case],
        "cwe": cwe,
        "risk": "Medium",
        "evidence": {"file": file, "line": line},
    }


def _joined(threats, findings):
    """The merge's step that makes each verification finding part of the finding it repeats."""
    from model.merge_threats import _join_verification

    for threat in threats:
        # The merge reads a finding's anchor as one record; the model holds a list of them.
        threat["evidence"] = threat["evidence"][0]
    merged = _join_verification(threats, findings)
    for threat in merged:
        threat["evidence"] = [threat["evidence"]]
    return merged


def _held(threats, finding_id):
    return [t.get("id") for t in threats if finding_id in (t.get("verification") or {}).get("finding_ids", [])]


def test_a_verification_finding_at_a_survey_or_scanner_location_with_the_same_weakness_is_shown_once():
    threats = [
        _survey("T-001", "CWE-639", "routes/basket.ts", 19, ("server.ts", 426)),
        _survey("T-002", "CWE-79", "routes/basket.ts", 20),
        _survey("T-003", "CWE-639", "routes/order.ts", 35, found_by="scanners"),
        _survey("T-004", "CWE-95", "routes/profile.ts", 61),
    ]
    findings = [
        _verified("TCF-001", "CWE-639", "routes/basket.ts", 19),
        _verified("TCF-002", "CWE-639", "server.ts", 426, case="TC-AUTHZ-02"),
        # Another CWE of the same family at the same line is the same weakness.
        _verified("TCF-003", "CWE-862", "routes/basket.ts", 19, case="TC-AUTHZ-02"),
        _verified("TCF-004", "CWE-94", "routes/profile.ts", 61, case="TC-INPUT-03"),
        # A neighbouring line and another family at the same line stay apart.
        _verified("TCF-005", "CWE-639", "routes/basket.ts", 20),
        _verified("TCF-006", "CWE-943", "routes/basket.ts", 19, case="TC-INPUT-02"),
        # A scanner finding at the same place is the same weakness too.
        _verified("TCF-007", "CWE-639", "routes/order.ts", 35),
    ]
    merged = _joined(threats, findings)
    assert merged[0]["verification"] == {
        "finding_ids": ["TCF-001", "TCF-002", "TCF-003"],
        "test_case_ids": ["TC-AUTHZ-01", "TC-AUTHZ-02"],
    }
    assert merged[0]["test_case_ids"] == ["TC-AUTHZ-01", "TC-AUTHZ-02"]
    assert merged[0]["found_by"] == ["survey", "verification"]
    assert [_held(merged, f"TCF-{n:03d}") for n in range(1, 8)] == [
        ["T-001"],
        ["T-001"],
        ["T-001"],
        ["T-004"],
        [None],
        [None],
        ["T-003"],
    ]
    assert merged[2]["found_by"] == ["scanners", "verification"]
    assert "verification" not in merged[1] and len(merged) == 6
    assert merged[3]["input_source"]["kind"] == "unknown"
    assert merged[3]["evidence_tier"] == "insecure-practice"


def test_unclassified_cwes_join_only_when_they_are_identical():
    findings = [
        _verified("TCF-001", "CWE-200", "routes/memory.ts", 24, case="TC-DATA-01"),
        _verified("TCF-002", "CWE-359", "routes/memory.ts", 24, case="TC-DATA-01"),
        # Neither a verification nor a survey finding without a CWE matches anything.
        _verified("TCF-003", None, "routes/memory.ts", 24, case="TC-DATA-01"),
    ]
    merged = _joined([_survey("T-001", "CWE-359", "routes/memory.ts", 24)], findings)
    assert [_held(merged, f"TCF-{n:03d}") for n in range(1, 4)] == [[None], ["T-001"], [None]]
    merged = _joined([_survey("T-002", None, "a.ts", 1)], [_verified("TCF-004", None, "a.ts", 1)])
    assert _held(merged, "TCF-004") == [None]


def test_a_control_verified_at_a_survey_location_contradicts_the_finding_but_keeps_it(catalog):
    threats = [
        _survey("T-001", "CWE-639", "routes/payment.ts", 30),
        _survey("T-002", "CWE-79", "routes/payment.ts", 30),
        _survey("T-003", "CWE-639", "routes/wallet.ts", 12),
        _survey("T-004", "CWE-862", "routes/payment.ts", 30),
        _survey("T-005", "CWE-639", "routes/refund.ts", 40),
    ]
    results = [
        {"test_case_id": "TC-AUTHZ-01", "control_locations": [{"file": "routes/payment.ts", "line": 30}]},
        {"test_case_id": "TC-AUTHZ-01", "control_locations": [{"file": "routes/wallet.ts", "line": 12}]},
        # A control on a neighbouring line belongs to another statement and contradicts nothing.
        {"test_case_id": "TC-AUTHZ-01", "control_locations": [{"file": "routes/refund.ts", "line": 41}]},
    ]
    # A weakness that verification found at the same place outweighs its control elsewhere.
    threats[2]["verification"] = {"finding_ids": ["TCF-001"], "test_case_ids": ["TC-AUTHZ-01"]}
    assert tcr.mark_contradicted(threats, results, catalog) == 1
    assert threats[0]["verification_contradicted"] == [
        {"test_case_id": "TC-AUTHZ-01", "file": "routes/payment.ts", "line": 30}
    ]
    # Only a CWE of the verification item is contradicted, not another CWE of its family:
    # an ownership check does not show that a role check exists.
    assert all("verification_contradicted" not in threat for threat in threats[1:])


def test_a_control_verified_at_a_scanner_location_records_the_disagreement_and_keeps_the_finding(catalog):
    threats = [
        # A rule finding whose instances verification examined: the owner field is set from the session.
        _survey(
            "T-001",
            "CWE-639",
            "routes/export.ts",
            26,
            ("routes/wallet.ts", 12),
            ("routes/wallet.ts", 24),
            found_by="scanners",
        ),
        # The same rule at a place that verification did not examine stays as it is.
        _survey("T-002", "CWE-639", "routes/order.ts", 148, found_by="scanners"),
        # A finding of verification alone is never contradicted by its own controls.
        _survey("T-003", "CWE-639", "routes/wallet.ts", 12, found_by="verification"),
    ]
    threats[0]["risk"] = "Critical"
    results = [
        {
            "test_case_id": "TC-AUTHZ-01",
            "control_locations": [{"file": "routes/wallet.ts", "line": 24}, {"file": "routes/wallet.ts", "line": 12}],
        }
    ]
    assert tcr.mark_contradicted(threats, results, catalog) == 1
    assert threats[0]["verification_contradicted"] == [
        {"test_case_id": "TC-AUTHZ-01", "file": "routes/wallet.ts", "line": 24},
        {"test_case_id": "TC-AUTHZ-01", "file": "routes/wallet.ts", "line": 12},
    ]
    # The mark removes and rescores nothing.
    assert threats[0]["risk"] == "Critical" and len(threats) == 3
    assert all("verification_contradicted" not in threat for threat in threats[1:])


def test_the_consolidation_counts_each_aspect_as_the_report_combines_the_methods(catalog):
    from orchestrator import assessment_test_cases

    threats = [
        _survey("T-001", "CWE-639", "routes/basket.ts", 19),
        _survey("T-002", "CWE-639", "routes/payment.ts", 30),
        _survey("T-003", "CWE-862", "routes/wallet.ts", 12),
        # A scanner finding and a survey finding of another aspect count for no AuthZ line.
        _survey("T-004", "CWE-639", "routes/order.ts", 35, found_by="scanners"),
        _survey("T-005", "CWE-89", "routes/search.ts", 23),
    ]
    findings = [
        _verified("TCF-001", "CWE-639", "routes/basket.ts", 19),
        _verified("TCF-002", "CWE-639", "routes/order.ts", 50),
        _verified("TCF-003", "CWE-89", "routes/search.ts", 23, case="TC-INPUT-01"),
    ]
    threats = _joined(threats, findings)
    threats[5]["id"] = "T-006"
    results = [{"test_case_id": "TC-AUTHZ-01", "control_locations": [{"file": "routes/payment.ts", "line": 30}]}]
    tcr.mark_contradicted(threats, results, catalog)
    assert assessment_test_cases.method_lines(threats, ["AuthZ", "DataProt"], catalog) == [
        "AuthZ · 1 found by both · 1 only by Verify · 2 only by the survey · 1 contradicted",
        "DataProt · 0 found by both · 0 only by Verify · 0 only by the survey",
    ]


def test_the_method_total_counts_each_report_finding_once():
    from orchestrator import assessment_test_cases

    threats = [
        {"found_by": ["verification"]},
        {"found_by": ["verification"]},
        {"found_by": ["survey"]},
        {"found_by": ["scanners"]},
        {"found_by": ["survey", "verification"]},
        {"found_by": ["scanners", "survey", "verification"]},
    ]
    assert assessment_test_cases.method_total_line(threats, verified=True) == (
        "All findings · 2 by several methods · 2 only by Verify · 1 only by the survey · 1 only by the scanners"
    )
    # A run without verification has nothing to say about it.
    assert assessment_test_cases.method_total_line(threats[2:4], verified=False) == (
        "All findings · 0 by several methods · 1 only by the survey · 1 only by the scanners"
    )


def test_the_survey_line_counts_its_findings_and_those_the_evidence_review_refuted():
    from orchestrator import assessment_test_cases

    # Local IDs repeat across components: each component's review decides its own findings.
    documents = [
        {"threats": [{"local_id": "a"}, {"local_id": "b"}, {"local_id": "c"}]},
        {"threats": [{"local_id": "a"}, {"local_id": "b"}]},
    ]
    reviews = [
        {"decisions": [{"local_id": "a", "verdict": "verified"}, {"local_id": "b", "verdict": "ambiguous"}]},
        {"decisions": [{"local_id": "a", "verdict": "verified"}, {"local_id": "b", "verdict": "refuted"}]},
    ]
    line = assessment_test_cases.survey_line(documents, reviews)
    # The console adds the survey's cost, so the line states none of its own.
    assert line == "Survey done · 5 findings, 1 refuted by the evidence review"
    # Without refuted findings the line names none.
    assert assessment_test_cases.survey_line(documents[:1], reviews[:1]) == "Survey done · 3 findings"


def test_an_aspect_line_counts_its_findings_and_each_items_outcome_per_component():
    from orchestrator import assessment_test_cases

    results = [
        {"test_case_id": "TC-AUTHZ-01", "aspect": "AuthZ", "component_id": "api", "outcome": "finding"},
        {"test_case_id": "TC-AUTHZ-01", "aspect": "AuthZ", "component_id": "web", "outcome": "control"},
        {"test_case_id": "TC-AUTHZ-02", "aspect": "AuthZ", "component_id": "api", "outcome": "no_finding"},
        {"test_case_id": "TC-AUTHZ-02", "aspect": "AuthZ", "component_id": "web", "outcome": "no_finding"},
        {"test_case_id": "TC-INPUT-01", "aspect": "InputVal", "component_id": "api", "outcome": "not_applicable"},
    ]
    findings = [{"aspect": "AuthZ"}, {"aspect": "AuthZ"}, {"aspect": "InputVal"}]
    line = assessment_test_cases.aspect_line("AuthZ", results, findings, 3.104)
    # The outcomes add up to the items times the components: 2 x 2 = 4.
    assert (
        line
        == "AuthZ · 2 findings · ≈ USD 3.10 · 4 component check results (2 items across 2 components): 1 with a finding, 1 control, 2 no finding"
    )
    # Without monetary accounting the line states no amount.
    assert assessment_test_cases.aspect_line("InputVal", results, findings, None) == (
        "InputVal · 1 finding · 1 component check result (1 item across 1 component): 1 not applicable"
    )


def test_investigation_results_name_the_locations_of_evidenced_controls(catalog):
    control = {"status": "control", "control_kind": "code"}
    reply = {"test_cases": [_answer(control, control)], "findings": []}
    result = tcr.investigation_results(reply, "api", precheck={"TC-AUTHZ-01": _PRECHECK}, facts=_FACTS, catalog=catalog)
    # The first control was contradicted by its post-check, so only the confirmed one names its location.
    assert result["results"][0]["control_locations"] == [{"file": "server.js", "line": 12}]
    # A line that registers another route too, as one call of a REST generator does, is no single location:
    # its control stays the outcome but contradicts no survey finding.
    shared = {**_FACTS, "routes": {**_FACTS["routes"], "R-004": {**_FACTS["routes"]["R-003"], "route_id": "R-004"}}}
    result = tcr.investigation_results(reply, "api", precheck={"TC-AUTHZ-01": _PRECHECK}, facts=shared, catalog=catalog)
    assert result["results"][0]["outcome"] in ("control", "partial") and "control_locations" not in result["results"][0]


def test_control_locations_stay_valid_when_the_combined_model_qualifies_them(catalog):
    """A verified control stopped every combined run: qualification added fields the schema refused."""
    from orchestrator.assessment_workspace import _qualify

    class Names:
        def split(self, file):
            return "repo-" + "1" * 16, file

        def sha256(self, repository_id, path):
            return "a" * 64

    control = {"status": "control", "control_kind": "code"}
    reply = {"test_cases": [_answer(control, control)], "findings": []}
    block = {
        "catalog_version": "1",
        "results": tcr.investigation_results(
            reply, "api", precheck={"TC-AUTHZ-01": _PRECHECK}, facts=_FACTS, catalog=catalog
        )["results"],
    }
    validator = _block_validator()
    assert list(validator.iter_errors(block)) == []
    qualified = _qualify(block, Names())
    (spot,) = qualified["results"][0]["control_locations"]
    assert spot == {"file": "server.js", "line": 12, "repository_id": "repo-" + "1" * 16, "sha256": "a" * 64}
    assert list(validator.iter_errors(qualified)) == []
    spot["extra"] = "field"
    assert list(validator.iter_errors(qualified))


def test_build_block_keeps_the_aspects_the_budget_left_incomplete(tmp_path):
    (tmp_path / tcr.PILOT_SIDECAR).write_text(json.dumps({"results": [], "incomplete_aspects": ["AuthZ"]}))
    assert tcr.build_block(tmp_path, [])["incomplete_aspects"] == ["AuthZ"]
    (tmp_path / tcr.PILOT_SIDECAR).write_text(json.dumps({"results": [], "incomplete_aspects": []}))
    assert "incomplete_aspects" not in tcr.build_block(tmp_path, [])


def test_the_report_names_both_methods_a_contradiction_and_an_incomplete_aspect(catalog, tmp_path):
    from renderers import compose_threat_model as compose

    from tests.test_compose_threat_model_cov import _mk_ctx

    block = {"finding_ids": ["TCF-001"], "test_case_ids": ["TC-AUTHZ-01"]}
    # A finding names its methods when several or verification found it, with the verification items.
    assert compose._found_by({"found_by": ["survey", "verification"], "verification": block}) == (
        "survey and verification ([TC-AUTHZ-01](#tc-authz-01))"
    )
    assert compose._found_by({"found_by": ["verification"], "verification": block}) == (
        "verification ([TC-AUTHZ-01](#tc-authz-01))"
    )
    every = {"found_by": ["survey", "scanners", "verification"], "verification": block}
    assert compose._found_by(every).startswith("survey, scanners and verification (")
    assert compose._found_by({"found_by": ["survey", "scanners"]}) == "survey and scanners"
    assert compose._found_by({"found_by": ["survey"]}) == ""
    # A saved model from before names the linked verification findings.
    assert (
        compose._found_by({"verification": block}) == "survey and verification (TCF-001; [TC-AUTHZ-01](#tc-authz-01))"
    )
    disputed = {"verification_contradicted": [{"test_case_id": "TC-AUTHZ-01", "file": "routes/a.ts", "line": 3}]}
    assert compose._contradiction_cards(disputed) == (
        "**Contradicted by verification:** a control was evidenced at [TC-AUTHZ-01](#tc-authz-01) at routes/a.ts:3. "
        "Check this finding before acting on it."
    )
    # The methods join the Reliability line; the contradiction stands as its own field.
    both = {**disputed, "found_by": ["survey", "scanners"]}
    assert compose._reliability_card(both).endswith(" · found by survey and scanners")
    assert compose._found_by({}) == "" and compose._contradiction_cards({}) == ""
    findings = [
        {**_verified("TCF-001", "CWE-639", "a.ts", 1), "survey_finding_ids": ["T-001"], "title": "x", "risk": "High"},
        {**_verified("TCF-002", "CWE-639", "b.ts", 1), "title": "Only verification", "risk": "High"},
    ]
    for row in findings:
        row["id"] = row.pop("local_id")
    out = compose._render_test_case_findings(_mk_ctx(tmp_path, yaml_data={"test_case_findings": findings}), None, {})
    assert "| TCF-002 |" in out and "| TCF-001 |" not in out
    assert "1 further verification finding matched a survey finding" in out
    block = {"catalog_version": "1", "results": [], "incomplete_aspects": ["AuthZ"]}
    appendix = compose._render_appendix_test_cases(_mk_ctx(tmp_path, yaml_data={"test_case_results": block}), None, {})
    assert "Verification of AuthZ is incomplete: the model budget ended before every job ran" in appendix


@pytest.mark.parametrize(
    ("threat", "start"),
    [
        (
            {"evidence_basis": "llm-verified", "found_by": ["survey", "verification"]},
            "**Reliability:** High · a model review found the weakness in the code · found by survey and verification",
        ),
        (
            {"evidence_basis": "llm-verified", "found_by": ["scanners", "survey"]},
            "**Reliability:** Medium · a model review found the weakness in the code · found by survey and scanners",
        ),
        (
            {"evidence_basis": "llm-verified", "found_by": ["survey"]},
            "**Reliability:** Medium · a model review found the weakness in the code; found by one method",
        ),
        (
            {"evidence_basis": "post-check", "found_by": ["verification"]},
            "**Reliability:** Medium · an automatic check confirmed part of the claim · found by verification",
        ),
        ({"evidence_basis": "ambiguous"}, "**Reliability:** Low · not confirmed"),
        (
            {"evidence_basis": "llm-verified", "verification_contradicted": [{"file": "a.ts"}]},
            "**Reliability:** Low · this may",
        ),
    ],
)
def test_a_finding_card_states_its_reliability(threat, start):
    from renderers import compose_threat_model as compose

    assert compose._reliability_card(threat).startswith(start)


def test_the_reason_of_an_open_review_stays_text_on_the_card():
    """REQ-047: the reason is model text derived from repository content, so it cannot create links or markup."""
    from renderers import compose_threat_model as compose

    reason = "See [here](https://evil.example) <img src=x onerror=alert(1)>\nNew line"
    card = compose._reliability_card({"evidence_basis": "ambiguous", "evidence_review_unproven": {"reason": reason}})
    # An escaped bracket renders as text, so "\\](https" is no link.
    assert "<img" not in card and "&lt;img" in card and "\\[here\\](https" in card and "\n" not in card
    assert card.startswith("**Reliability:** Low · not confirmed, this may be a false positive: See \\[here\\]")


def test_a_finding_card_shows_the_reviewed_exploit_path():
    """REQ-054: shown parts cite their locations, a part not shown names the gap, and a part that claims to be
    shown without a location reads as not shown. Model and repository text stays text."""
    from renderers import compose_threat_model as compose

    card = compose._exploit_path_card(
        {
            "exploit_path": {
                "controls": {"shown": False, "reason": "The middleware registration was not served."},
                "access": {
                    "shown": True,
                    "reason": "Any signed-in user posts a chosen UserId.",
                    "evidence": [{"file": "routes/export.ts", "line": 18}, {"file": "routes/export.ts", "line": 26}],
                },
                "effect": {"shown": True, "reason": "See [here](https://evil.example) <img src=x>", "evidence": []},
            }
        }
    )
    assert card.splitlines() == [
        "**How it could be exploited:**",
        "",
        "- Access: Any signed-in user posts a chosen UserId (routes/export.ts:18, routes/export.ts:26)",
        "- Effect: not shown in the reviewed source: See \\[here\\](https://evil.example) &lt;img src=x&gt;",
        "- Controls: not shown in the reviewed source: The middleware registration was not served",
    ]


def test_the_exploit_path_names_entry_points_and_parameters_after_access():
    """REQ-054: the access part is followed by the entry points from the route inventory and the parameters."""
    from renderers import compose_threat_model as compose

    route = {"entry_point": "POST /export", "auth_required": True, "route_ids": ["R-007"]}
    path = {
        "access": {
            "shown": True,
            "reason": "Any signed-in user posts a UserId.",
            "evidence": [{"file": "a.ts", "line": 1}],
        },
        "effect": {"shown": False, "reason": "Not served."},
    }
    threat = {"exploit_path": path, "route_ids": ["R-007"], "affected_parameter": "UserId"}
    assert compose._exploit_path_card(threat, [route]).splitlines()[2:] == [
        "- Access: Any signed-in user posts a UserId (a.ts:1)",
        "- Entry: `POST /export` · login required",
        "- Parameter: parameter `UserId`",
        "- Effect: not shown in the reviewed source: Not served",
    ]
    without_access = {"exploit_path": {"effect": path["effect"]}, "route_ids": ["R-007"]}
    assert (
        compose._exploit_path_card(without_access, [route]).splitlines()[2]
        == "- Entry: `POST /export` · login required"
    )


@pytest.mark.parametrize("threat", [{}, {"exploit_path": None}, {"exploit_path": {}}, {"exploit_path": {"x": {}}}])
def test_a_finding_without_an_exploit_path_has_no_exploit_card(threat):
    from renderers import compose_threat_model as compose

    assert compose._exploit_path_card(threat) == ""


def test_mixed_candidate_confirmation_needs_review(catalog):
    answer = _answer({"status": "weakness"}, {"status": "weakness", "finding_ids": ["api-001"]}, ["api-001"])
    finding = {"local_id": "api-001", "test_case_ids": ["TC-AUTHZ-01"], "candidate_ids": [PC1, PC3]}
    reply = {"test_cases": [answer], "findings": [finding]}
    result = tcr.investigation_results(reply, "api", precheck={"TC-AUTHZ-01": _PRECHECK}, facts=_FACTS)
    assert result["findings"]["api-001"]["post_check_confirmed"] is False
    assert result["dropped_finding_ids"] == []
