"""Report writer produces schema-valid verification.yaml + readable md, an
additive assessment annotation, and the Analyzer re-ingest export (VER-020/021/027)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
import yaml

from appsec_verifier.limits import Limits
from appsec_verifier.loader import FindingPlan
from appsec_verifier.verify import build_annotations, run_verification, write_reports
from appsec_verifier.verify import report as report_module
from appsec_verifier.verify.report import HOW_TESTED, annotate_assessment, to_markdown

SCOPE = {"base_url": "https://app.example.com", "hosts": ["app.example.com"], "ports": [443],
         "schemes": ["https"], "window": {"from": "2026-01-01T00:00:00Z", "until": "2099-12-31T23:59:59Z"},
         "owner": {"name": "tester"}}
SCHEMA = Path(__file__).resolve().parent.parent / "schemas" / "verification.schema.yaml"


def _doc():
    plan = FindingPlan(id="T-037", cwe="CWE-79", severity="High", title="Stored XSS",
                       match_key="about.ts|CWE-79", instance="about.ts:119", status="dynamic", cls="xss", reason="p")
    return run_verification(
        assessment_path=Path("security-assessment.yaml"), scope=SCOPE, scope_path=Path("scope.yaml"),
        plans=[plan], limits=Limits(), identities=[], registry=__import__(
            "appsec_verifier.verify", fromlist=["default_registry"]).default_registry(),
        verifier_version="test", target_base="https://app.example.com",
        authorization={"confirmed": True, "mode": "ci-flag", "at": "2026-11-06T12:00:00Z"},
        safe=True, read_only=True, contacted=False,
    )


def _check_required(instance, schema, where="$"):
    """Minimal structural validation when jsonschema is unavailable."""
    t = schema.get("type")
    if t == "object" and isinstance(instance, dict):
        for req in schema.get("required", []):
            assert req in instance, f"{where}: missing required '{req}'"
        for k, sub in (schema.get("properties") or {}).items():
            if k in instance and instance[k] is not None:
                _check_required(instance[k], sub, f"{where}.{k}")
    if t == "array" and isinstance(instance, list):
        item = schema.get("items") or {}
        for i, el in enumerate(instance):
            _check_required(el, item, f"{where}[{i}]")


def test_verification_doc_is_schema_valid():
    doc = _doc()
    schema = yaml.safe_load(SCHEMA.read_text())
    try:
        from jsonschema.validators import validator_for
        cls = validator_for(schema)
        cls.check_schema(schema)
        errs = sorted(e.message for e in cls(schema).iter_errors(doc))
        assert not errs, errs
    except ModuleNotFoundError:
        _check_required(doc, schema)
        assert doc["results"][0]["result_id"].startswith("VF-")


def test_exchange_evidence_is_schema_valid():
    from jsonschema.validators import validator_for

    doc = _doc()
    doc["results"][0].update(verdict="confirmed", evidence=[
        {"kind": "exchange", "path": "evidence/T-037-exchanges.json", "redacted": True, "sha256": "ab" * 32}])
    schema = yaml.safe_load(SCHEMA.read_text())
    assert not list(validator_for(schema)(schema).iter_errors(doc))


def test_write_reports_roundtrip(tmp_path):
    doc = _doc()
    paths = write_reports(doc, tmp_path)
    assert paths["yaml"].is_file() and paths["md"].is_file() and paths["evidence"].is_dir()
    back = yaml.safe_load(paths["yaml"].read_text())
    assert back["results"][0]["finding_ref"]["id"] == "T-037"
    assert "Stored XSS" in paths["md"].read_text()


def test_build_annotations_keyed_by_id_and_match_key():
    ann = build_annotations(_doc(), verification_report="verification.yaml")
    a = ann["annotations"][0]
    assert a["finding_id"] == "T-037" and a["match_key"] == "about.ts|CWE-79"
    assert a["verdict"] == "not-attempted"
    assert ann["meta"]["verification_report"] == "verification.yaml"


def test_annotate_assessment_is_additive():
    assessment = {"threats": [{"id": "T-037", "cwe": "CWE-79", "severity": "High",
                               "evidence": [{"file": "about.ts", "line": 119}], "scenario": "orig"}]}
    doc = _doc()
    out = annotate_assessment(assessment, doc, verification_report="verification/verification.yaml")
    t = out["threats"][0]
    assert t["scenario"] == "orig"          # original untouched
    assert t["dynamic_verification"]["verdict"] == "not-attempted"
    assert "T-037" == t["id"]               # identity preserved
    assert out["dynamic_verification"] == {"schema_version": 2, "generated": doc["meta"]["generated"],
                                           "context_counts": {"variants": 0, "no-variant": 0, "none": 1},
                                           "verifier_version": "test",
                                           "verification_report": "verification/verification.yaml"}
    # original dict not mutated
    assert "dynamic_verification" not in assessment["threats"][0] and "dynamic_verification" not in assessment
    assert t["dynamic_verification"]["context"] == {"status": "none", "sources": []}


# AppSec Analyzer's own `threats[].verification` (REQ-040) must survive annotation unchanged (VER-027).
ANALYZER_BLOCK = {"finding_ids": ["TCF-001"], "test_case_ids": ["TC-SQLI-01"]}


def test_annotation_leaves_the_analyzers_verification_block_alone():
    assessment = {"threats": [
        {"id": "T-037", "cwe": "CWE-79", "verification": dict(ANALYZER_BLOCK)},
        {"id": "T-099", "cwe": "CWE-89", "verification": dict(ANALYZER_BLOCK)},   # not in this run
    ]}
    out = annotate_assessment(assessment, _doc(), verification_report="v.yaml")
    tested, untested = out["threats"]
    assert tested["verification"] == ANALYZER_BLOCK and untested["verification"] == ANALYZER_BLOCK
    assert tested["dynamic_verification"]["result_ref"] == "VF-001"
    assert "dynamic_verification" not in untested


def test_a_finding_that_only_shares_the_key_of_a_tested_one_gets_no_result():
    """VER-027: another finding with the same cross-run key was not tested and must not carry the result."""
    assessment = {"threats": [{"id": "T-037", "cwe": "CWE-79", "evidence": [{"file": "about.ts", "line": 119}]},
                              {"id": "T-086", "cwe": "CWE-79", "evidence": [{"file": "about.ts", "line": 7}]}]}
    tested, other = annotate_assessment(assessment, _doc(), verification_report="v.yaml")["threats"]
    assert tested["dynamic_verification"]["result_ref"] == "VF-001"
    assert "dynamic_verification" not in other


def test_the_key_finds_a_result_whose_finding_has_a_new_id_only_when_it_is_unique():
    threat = {"id": "T-100", "cwe": "CWE-79", "evidence": [{"file": "about.ts", "line": 119}]}
    out = annotate_assessment({"threats": [threat]}, _doc(), verification_report="v.yaml")
    assert out["threats"][0]["dynamic_verification"]["result_ref"] == "VF-001"
    twins = annotate_assessment({"threats": [threat, {**threat, "id": "T-101"}]}, _doc(), verification_report="v")
    assert all("dynamic_verification" not in t for t in twins["threats"])


def test_variant_annotation_goes_to_the_verifiers_own_block():
    doc = _doc()
    r = doc["results"][0]
    r.update(verdict="confirmed")
    r["finding_ref"]["variant"] = "v1"
    r["proof"] = {"checked": True, "variant": "v1"}
    assessment = {"threats": [{"id": "T-037", "cwe": "CWE-79", "verification": dict(ANALYZER_BLOCK),
                               "verification_context": {"variants": [{"id": "v1"}, {"id": "v2"}]}}]}
    t = annotate_assessment(assessment, doc, verification_report="v.yaml")["threats"][0]
    assert t["verification"] == ANALYZER_BLOCK
    assert t["dynamic_verification"]["verdict"] == "confirmed"
    assert t["dynamic_verification"]["coverage"] == "partial"
    assert [v["variant"] for v in t["dynamic_verification"]["variants"]] == ["v1"]


# ── the annotated copy: schema, pointers, rating after verification (VER-027, VER-039) ──

ANNOTATED_SCHEMA = Path(__file__).resolve().parent.parent / "schemas" / "annotated-assessment.schema.yaml"


def _confirmed_doc():
    doc = _doc()
    r = doc["results"][0]
    r.update(verdict="confirmed", confidence="high",
             poc={"file": "evidence/T-037-poc.har", "steps": []},
             evidence=[{"kind": "screenshot", "path": "evidence/T-037-xss-1.png"},
                       {"kind": "browser-event", "path": "evidence/T-037-xss-1.json"}])
    r["proof"] = {"checked": True, "contract": 3, "scope": "cited requests only"}
    return doc


def _analyzer_threat(**extra):
    return {"id": "T-037", "cwe": "CWE-79", "title": "Stored XSS", "likelihood": "Medium", "impact": "High",
            "risk": "High", "effective_severity": "High", "verification": dict(ANALYZER_BLOCK), **extra}


def test_annotated_copy_matches_its_schema():
    from jsonschema.validators import validator_for

    out = annotate_assessment({"threats": [_analyzer_threat()]}, _confirmed_doc(), verification_report="v.yaml")
    schema = yaml.safe_load(ANNOTATED_SCHEMA.read_text())
    cls = validator_for(schema)
    cls.check_schema(schema)
    assert not sorted(e.message for e in cls(schema).iter_errors(out))


def test_annotation_adds_only_its_own_key():
    """The Analyzer's schema accepts extra fields at the root and on threats; nothing else may change."""
    assessment = {"meta": {"project": "p"}, "threats": [_analyzer_threat(), {"id": "T-099", "risk": "Low"}]}
    out = annotate_assessment(assessment, _confirmed_doc(), verification_report="v.yaml")
    assert {k: v for k, v in out.items() if k != "dynamic_verification"} == {
        "meta": {"project": "p"}, "threats": out["threats"]}
    for before, after in zip(assessment["threats"], out["threats"], strict=True):
        assert {k: v for k, v in after.items() if k != "dynamic_verification"} == before


# Opt-in: AppSec Analyzer's schema is not part of this repository, so the comparison needs its path.
ANALYZER_SCHEMA = os.environ.get("APPSEC_VERIFIER_ANALYZER_SCHEMA")


@pytest.mark.skipif(not ANALYZER_SCHEMA, reason="set APPSEC_VERIFIER_ANALYZER_SCHEMA to the path of AppSec "
                    "Analyzer's schemas/threat-model.output.schema.yaml")
def test_annotation_adds_no_error_under_the_analyzers_schema():
    """The copy stays valid against the Analyzer's current assessment schema (VER-027): the added fields
    cause no error the original does not have. The original holds only a finding id, so that no field of
    its own hides an error about added ones; the errors of an incomplete assessment are the same in both."""
    from jsonschema.validators import validator_for

    schema = yaml.safe_load(Path(ANALYZER_SCHEMA).read_text(encoding="utf-8"))
    cls = validator_for(schema)
    cls.check_schema(schema)
    validator = cls(schema)

    def where(e):
        return tuple(e.absolute_path), tuple(e.schema_path)

    assessment = {"threats": [{"id": "T-037"}]}
    out = annotate_assessment(assessment, _confirmed_doc(), verification_report="v.yaml")
    assert "dynamic_verification" in out and "dynamic_verification" in out["threats"][0]
    before = {where(e) for e in validator.iter_errors(assessment)}
    added = [f"{'/'.join(map(str, e.absolute_path)) or 'root'}: {e.message}"
             for e in validator.iter_errors(out) if where(e) not in before]
    assert not added


def test_annotation_points_to_the_proof_but_carries_none_of_it():
    t = annotate_assessment({"threats": [_analyzer_threat()]}, _confirmed_doc(), verification_report="v.yaml")
    block = t["threats"][0]["dynamic_verification"]
    assert block["proof_of_concept"] == ["evidence/T-037-poc.har"]
    assert block["screenshots"] == ["evidence/T-037-xss-1.png"]
    assert "poc" not in block and "evidence" not in block


def test_a_result_kept_from_an_earlier_run_states_when_it_was_tested():
    """VER-037: after --resume each annotated finding keeps the time its own result was tested."""
    doc = _confirmed_doc()
    doc["results"][0]["timing"] = {"started": "2026-11-01T10:00:00Z", "finished": "2026-11-01T10:05:00Z"}
    block = annotate_assessment({"threats": [_analyzer_threat()]}, doc,
                                verification_report="v.yaml")["threats"][0]["dynamic_verification"]
    assert block["verified_at"] == "2026-11-01T10:05:00Z" != doc["meta"]["generated"]


def test_annotation_carries_the_rating_after_verification():
    block = annotate_assessment({"threats": [_analyzer_threat()]}, _confirmed_doc(),
                                verification_report="v.yaml")["threats"][0]["dynamic_verification"]
    assert block["rating"]["analyzer"] == {"likelihood": "Medium", "impact": "High", "severity": "High"}
    assert block["rating"]["after_verification"] == {"likelihood": "High", "impact": "High", "severity": "Critical"}
    assert block["rating"]["changed"] is True


def _variant_doc(*verdicts):
    doc = _doc()
    base = doc["results"][0]
    doc["results"] = [{**base, "result_id": f"VF-00{i}", "verdict": verdict,
                       "finding_ref": {**base["finding_ref"], "variant": f"v{i}"},
                       "proof": {"checked": True, "variant": f"v{i}"}}
                      for i, verdict in enumerate(verdicts, start=1)]
    return doc


def test_a_block_lowers_the_rating_only_when_every_variant_was_blocked():
    def rating(*verdicts):
        threat = _analyzer_threat(verification_context={"variants": [{"id": "v1"}, {"id": "v2"}]})
        out = annotate_assessment({"threats": [threat]}, _variant_doc(*verdicts), verification_report="v.yaml")
        return out["threats"][0]["dynamic_verification"]["rating"]

    assert rating("blocked-by-control")["changed"] is False                     # v2 untested
    assert rating("blocked-by-control", "inconclusive")["changed"] is False
    both = rating("blocked-by-control", "blocked-by-control")
    assert both["changed"] is True and both["after_verification"]["severity"] == "Medium"


def _variant_block(*verdicts):
    doc = _variant_doc(*verdicts)
    for row in doc["results"]:
        untested = row["verdict"] == "not-attempted"
        row.update(confidence="low" if untested else "high", **({"proof": None} if untested else {}))
    threat = _analyzer_threat(verification_context={"variants": [{"id": "v1"}, {"id": "v2"}]})
    return annotate_assessment({"threats": [threat]}, doc, verification_report="v.yaml")["threats"][0][
        "dynamic_verification"]


def test_a_finding_with_variants_gets_the_verdict_the_report_gives_it():
    """VER-027: the verdict is the one verification.md gives the finding, and agrees with the rating's reason."""
    blocked = _variant_block("blocked-by-control", "blocked-by-control")
    assert blocked["verdict"] == "blocked-by-control" and blocked["rating"]["changed"] is True
    assert _variant_block("not-reproducible", "not-reproducible")["verdict"] == "not-reproducible"
    assert _variant_block("blocked-by-control", "not-attempted")["verdict"] == "inconclusive"
    untested = _variant_block("not-attempted", "not-attempted")
    assert untested["verdict"] == "not-attempted"
    assert untested["rating"]["reason"] == "the verdict not-attempted does not change the rating"


def test_the_head_of_a_variant_block_cites_the_result_that_carries_its_verdict():
    confirmed = _variant_block("confirmed", "not-attempted")
    assert confirmed["verdict"] == "confirmed" and confirmed["coverage"] == "partial"
    assert confirmed["result_ref"] == "VF-001" and confirmed["confidence"] == "high"
    assert confirmed["tested_scope"] == {"checked": True, "variant": "v1"}


def test_a_variant_carries_what_its_proof_covers_but_nothing_it_observed():
    """VER-027: pointers and scope only; text the proof observed in the target's answers stays in the report."""
    doc = _variant_doc("confirmed", "not-reproducible")
    doc["results"][0]["proof"].update(contract=3, scope="cited requests only", steps=[3, 4],
                                      observation_text="admin@example.test", hypothesis="the model's guess")
    threat = _analyzer_threat(verification_context={"variants": [{"id": "v1"}, {"id": "v2"}]})
    block = annotate_assessment({"threats": [threat]}, doc, verification_report="v.yaml")["threats"][0][
        "dynamic_verification"]
    assert [v["tested_scope"] for v in block["variants"]] == [
        {"checked": True, "contract": 3, "variant": "v1", "scope": "cited requests only"},
        {"checked": True, "variant": "v2"}]
    dumped = yaml.safe_dump(block)
    assert "admin@example.test" not in dumped and "the model's guess" not in dumped


# ── verification.md: overview, entry, not tested, appendix (VER-020, VER-024, VER-039) ──

DEVIATION = ("Deviation: the owner created its own test resource with POST /items, a route the assessment names "
             "for this resource outside this finding (VER-043).")


def _report_doc():
    doc = _confirmed_doc()
    tested = doc["results"][0]
    tested.update(rationale="The agent's account\n```\n# not a heading", observations=[DEVIATION],
                  planning=[{"step": 1, "path": "/x", "hypothesis": "q reaches innerHTML"}])
    doc["results"].append({**tested, "result_id": "VF-002", "verdict": "not-attempted", "confidence": None,
                           "rationale": "not tested: no marker_file in the scope", "poc": None, "evidence": [],
                           "planning": [], "observations": [], "proof": None,
                           "finding_ref": {"id": "T-038", "title": "Path | traversal\n<b>x</b>", "cwe": "CWE-22",
                                           "match_key": "f|CWE-22"}})
    return doc


def _report():
    assessment = {"threats": [_analyzer_threat(), {"id": "T-038", "risk": "High"}]}
    return to_markdown(_report_doc(), assessment)


def test_the_summary_links_tested_findings_with_colour_rating_and_what_the_test_showed():
    md = _report()
    summary = md.split("## Summary", 1)[1].split("## Tested findings", 1)[0]
    assert summary.splitlines()[2] == HOW_TESTED
    assert summary.splitlines()[4] == "🟥 **1 verified** · ▫ 1 not tested · 2 of 2 findings selected"
    assert ("| 🟥 **Verified** | [T-037](#t-037) · Stored XSS | **🟠 High → 🔴 Critical** | "
            "The injected script ran in the browser. |") in summary
    assert "Ratings changed after verification: [T-037](#t-037)" in summary
    assert "### Cross-Site Scripting (XSS) · 1 of 1 verified\n\n| Result | Finding |" in summary
    assert md.index("## Summary") < md.index('### Cross-Site Scripting (XSS)\n\n<a id="t-037"></a>\n#### 🟥 T-037') \
        < md.index("## Appendix")


def test_the_summary_and_the_entries_follow_the_categories_in_the_order_tested():
    """VER-026: a table for each category, headed with how many of its findings it confirmed, the categories in the
    order the run tested them, within one the confirmed findings first; the entries under the same categories."""
    doc = _confirmed_doc()
    xss = doc["results"][0]

    def result(fid, cwe, cls, verdict):
        return {**xss, "result_id": f"VF-{fid}", "verdict": verdict, "class": cls, "proof": None, "poc": None,
                "evidence": [], "finding_ref": {"id": fid, "title": f"title {fid}", "cwe": cwe,
                                                "match_key": f"{fid}|{cwe}"}}

    doc["results"] = [result("T-050", "CWE-79", "xss", "inconclusive"),
                      result("T-051", "CWE-89", "injection", "not-reproducible"), xss]
    md = to_markdown(doc, {"threats": [_analyzer_threat()]})
    summary = md.split("## Summary", 1)[1].split("## Tested findings", 1)[0]
    headings = [line for line in summary.splitlines() if line.startswith("### ")]
    assert headings == ["### Cross-Site Scripting (XSS) · 1 of 2 verified", "### SQL injection · 0 of 1 verified"]
    first = summary.split(headings[0], 1)[1].split(headings[1], 1)[0]
    assert first.index("T-037") < first.index("T-050") and "T-051" not in first
    assert summary.count("| Result | Finding | Severity | What the test showed |") == 2
    tested = md.split("## Tested findings", 1)[1].split("## Appendix", 1)[0]
    assert [line for line in tested.splitlines() if line.startswith("### ")] == [
        "### Cross-Site Scripting (XSS)", "### SQL injection"]
    assert tested.index("#### 🟥 T-037") < tested.index("#### 🟨 T-050") < tested.index("### SQL injection") \
        < tested.index("#### ⬜ T-051")


def test_a_tested_entry_leads_with_its_card_what_the_test_showed_and_deviation():
    entry = _report().split("#### 🟥 T-037", 1)[1].split("## Appendix", 1)[0]
    assert "| 🟥 **Verified**, high confidence | **🟠 High → 🔴 Critical** | CWE-79 · XSS |" in entry
    assert "**What the test showed:** The injected script ran in the browser." in entry
    assert f"- **Deviation:** {DEVIATION.removeprefix('Deviation: ')}" in entry and "- **Rating changed:** " in entry
    assert "The agent's account" not in entry and "q reaches innerHTML" not in entry    # in the appendix
    assert "Cross-run key `about.ts|CWE-79`" in entry and "[test details](#details-t-037)" in entry
    assert "In the assessment report" not in entry                                    # no Analyzer report given


def test_findings_not_tested_say_what_the_run_lacked_and_keep_their_text_in_one_cell():
    rows = [line for line in _report().split("### Not tested", 1)[1].splitlines() if "T-038" in line]
    assert rows == ['| <a id="t-038"></a>T-038 · Path \\| traversal &lt;b&gt;x&lt;/b&gt; | 🟠 High | '
                    'needs a marker file on the target: marker_file in a scope file |']


@pytest.mark.parametrize(("rationale", "said"), [
    ("not tested: no supported proof method for CWE-922", "no test method for CWE-922"),
    ("not tested: no read request to run controls on, and no injection_inputs entry",
     "needs a read request, or an injection_inputs entry in a scope file"),
    ("not tested: no GET request to read with, and no write request that changes the record",
     "needs a request that reads or changes the record; the finding names none"),
    ("not tested: the run was interrupted", "the run was interrupted"),                     # no wording: as recorded
])
def test_a_reason_not_to_test_is_said_as_what_the_run_lacked(rationale, said):
    assert report_module._not_tested(rationale) == said


def test_the_appendix_is_collapsed_and_holds_plan_explanation_and_observations_as_fenced_text():
    appendix = _report().split("## Appendix: test details", 1)[1]
    assert '<a id="details-t-037"></a>\n<details>\n<summary>T-037: test plan' in appendix
    assert "q reaches innerHTML" in appendix and appendix.rstrip().endswith("</details>")
    assert "````text\nThe agent's account\n```\n# not a heading\n````" in appendix   # model text cannot escape


def test_without_the_assessment_the_report_still_lists_every_finding():
    md = to_markdown(_report_doc())
    assert "| 🟥 **Verified** | [T-037](#t-037) · Stored XSS | – |" in md and "no rating changed" not in md
    assert "<a id=\"t-038\"></a>T-038" in md


def test_write_reports_shows_the_rating_and_links_the_analyzer_s_report_next_to_the_assessment(tmp_path):
    source = tmp_path / "in" / "security-assessment.yaml"
    source.parent.mkdir()
    doc = _report_doc()
    doc["meta"]["source_assessment"] = str(source)
    paths = write_reports(doc, tmp_path / "out", {"threats": [_analyzer_threat()]})
    md = paths["md"].read_text()
    assert "**🟠 High → 🔴 Critical**" in md and "In the assessment report" not in md      # no report next to it
    (source.parent / "security-assessment.md").write_text("<a id=\"t-037\"></a><a id=\"f-037\"></a>\n")
    md = write_reports(doc, tmp_path / "out", {"threats": [_analyzer_threat()]})["md"].read_text()
    assert "[F-037](../in/security-assessment.md#t-037)" in md
    assert "[the Analyzer's report](../in/security-assessment.md)" in md
    assert "[T-038]" not in md.split("### Not tested", 1)[1].split("## Tested", 1)[0]  # an untested row is its entry


def test_the_analyzer_s_html_report_is_linked_before_its_markdown_report(tmp_path):
    source = tmp_path / "in" / "appsec-assessment.yaml"
    source.parent.mkdir()
    doc = _report_doc()
    doc["meta"]["source_assessment"] = str(source)
    (source.parent / "appsec-assessment.md").write_text("x")
    (source.parent / "appsec-assessment.html").write_text("x")
    md = write_reports(doc, tmp_path / "out", {"threats": [_analyzer_threat()]})["md"].read_text()
    assert "[F-037](../in/appsec-assessment.html#t-037)" in md and "appsec-assessment.md" not in md
    (source.parent / "appsec-assessment.html").unlink()
    assert report_module._analyzer_report(doc, tmp_path / "out") == "../in/appsec-assessment.md"


def test_a_symlinked_analyzer_report_is_not_linked(tmp_path):
    source = tmp_path / "security-assessment.yaml"
    (tmp_path / "elsewhere.md").write_text("x")
    (tmp_path / "security-assessment.md").symlink_to(tmp_path / "elsewhere.md")
    doc = _report_doc()
    doc["meta"]["source_assessment"] = str(source)
    assert report_module._analyzer_report(doc, tmp_path / "out") is None


def _steps_doc(scope: str, lines: list[tuple[int, str]], **proof) -> dict:
    return {"verdict": "confirmed", "class": "access-control",
            "proof": {"checked": True, "kind": "access-control", "scope": scope, **proof},
            "poc": {"steps": [{"step": n, "line": f"http_request {line}", "decisive": True} for n, line in lines]}}


@pytest.mark.parametrize(("result", "said"), [
    (_steps_doc("cited requests only, on a resource u-a created and another account wrote to", [
        (3, "POST https://app.example.com/api/Products as u-a → 201, 9 bytes"),
        (6, "PUT https://app.example.com/api/Products/5 as u-b → 200, 9 bytes"),
        (7, "GET https://app.example.com/api/Products/5 as u-a → 200, 9 bytes")], marker="m1", second_marker="m2"),
     "u-b changed a record that u-a created (`PUT /api/Products/5`, step 6); u-a's next read showed u-b's marker "
     "(step 7)."),
    (_steps_doc("cited requests only, on a resource u-a created", [
        (2, "POST https://app.example.com/api/Notes as u-a → 201, 9 bytes"),
        (3, "GET https://app.example.com/api/Notes/9 as anonymous → 401, 9 bytes"),
        (4, "GET https://app.example.com/api/Notes/9 as u-b → 200, 9 bytes")], marker="m1"),
     "u-b read the record that u-a created, with its marker (`GET /api/Notes/9`, step 4); without a login the "
     "marker did not show (step 3)."),
    (_steps_doc("cited requests only; the same answer as for admin-1 does not show that the function is meant", [
        (2, "GET https://app.example.com/rest/users as admin-1 → 200, 9 bytes"),
        (3, "GET https://app.example.com/rest/users as u-a → 200, 9 bytes"),
        (4, "GET https://app.example.com/rest/users as anonymous → 401, 9 bytes")]),
     "u-a got the same answer as admin-1 (`GET /rest/users`, steps 2 and 3); without a login: 401 (step 4)."),
])
def test_what_an_access_control_proof_showed_is_built_from_its_checked_steps(result, said):
    assert report_module._shown(result) == said
    assert "(" not in report_module._shown(result, detail=False)                # the summary: no requests, no steps


def test_an_unchecked_or_unconfirmed_result_shows_nothing_and_a_one_account_test_says_what_is_missing():
    doc = _steps_doc("x", [(1, "GET https://app.example.com/a/1 as u-a → 200, 9 bytes")])
    assert report_module._shown({**doc, "proof": {**doc["proof"], "checked": False}}) is None
    tested = {**doc, "verdict": "inconclusive", "proof": None}
    assert report_module._shown(tested) is None
    assert report_module.why_not_confirmed(tested) == (
        "No proof: only u-a sent requests; the comparison with another account is missing.")


def test_a_comparison_without_credentials_is_not_said_to_lack_another_account():
    """T-039: the comparison of VER-057 needs one account and requests without credentials; its result names the
    test agent's assessment, not a missing second account."""
    doc = _steps_doc("x", [(3, "GET https://app.example.com/keys/a.pub as u-a → 200, 9 bytes"),
                           (4, "GET https://app.example.com/keys/a.pub as anonymous → 200, 9 bytes"),
                           (5, "GET https://app.example.com/keys/vrf01 as anonymous → 404, 9 bytes")])
    tested = {**doc, "verdict": "inconclusive", "proof": None, "rationale": "The key is public by design."}
    assert report_module.why_not_confirmed(tested) == "Agent's assessment: The key is public by design."


@pytest.mark.parametrize("rationale, kind, said", [
    ("stopped by limit: request cap reached", "requests",
     "Limit reached: the run's requests to the target; raise them with --max-requests."),
    ("stopped: request cap reached", "stagnation", "Agent stuck: it made no progress and was stopped. A new run may "
                                                   "get further."),
])
def test_a_stopped_finding_says_whether_a_limit_or_a_stuck_test_agent_stopped_it(rationale, kind, said):
    """A budget's stop names the option that raises it; a test agent that made no progress is not a limit."""
    stopped = {"verdict": "inconclusive", "rationale": rationale, "limits_hit": kind}
    assert report_module.why_not_confirmed(stopped) == said


_STUCK = "stopped: repeated tool failures without a usable observation; the last: "
_HEADER = {"id": "variant-001", "request": {"method": "GET", "path": "/vulnerabilities/bac/", "inputs": [
    {"location": "header", "name": "X-Forwarded-For"}, {"location": "query", "name": "user_id"}]}}


@pytest.mark.parametrize("result, variant, said", [
    # The cases of a DVWA run, each said by its kind first: what the operator can change, or that they cannot.
    ({"limits_hit": "stagnation", "rationale": _STUCK + "plan_test (refused): fixed gives the request's other inputs "
      "to controls the Verifier generates; controls you choose carry none and support only a negative verdict"},
     None, "Agent stuck: the Verifier refused its steps repeatedly, the last a test plan with values it chose itself, "
           "which cannot confirm. A new run may get further."),
    ({"limits_hit": "stagnation", "rationale": _STUCK + "http_request (refused): request must carry the accepted "
      "experiment's sink value; send 'target' in json with one of '127.0.0.1'"},
     None, "Agent stuck: the Verifier refused its steps repeatedly, the last a request that did not match its "
           "accepted test plan. A new run may get further."),
    ({"limits_hit": "stagnation", "rationale": _STUCK + "plan_test (refused): request has no matching route in this "
      "finding or its operator-declared resources; allowed: POST /setup.php"},
     None, "Agent stuck: the Verifier refused its steps repeatedly, the last a request this finding may not send. "
           "A new run may get further."),
    ({"limits_hit": "stagnation", "rationale": _STUCK + "derive_request (schema): something new"},
     None, "Agent stuck: the Verifier refused its steps repeatedly, the last a step the Verifier refused. A new run "
           "may get further."),
    ({"rationale": "Variant-001 requires injecting a payload via the X-Forwarded-For HTTP header."},
     _HEADER, "Not possible: the input is the X-Forwarded-For header, and the Verifier sends no custom headers."),
    ({"proof": {"checked": False, "missing": ["observed access has no independently established access "
                                              "restriction"]}},
     None, "Needs a rule: access was observed, but no rule says it should be refused; access_rules or "
           "access_policies in the scope declare it."),
    ({"limits_hit": "time", "rationale": "stopped by limit: execution deadline reached"},
     None, "Limit reached: the run's time limit; raise it with --max-duration."),
    ({"verdict": "not-attempted", "rationale": "not tested: the run's time limit was reached by an earlier finding"},
     None, "Limit reached before this finding: the run's time limit; raise it with --max-duration."),
    ({"verdict": "not-attempted", "rationale": "not tested: no supported proof method for CWE-915"},
     None, "Not possible: the Verifier has no test method for CWE-915."),
    ({"verdict": "not-attempted", "rationale": "not tested: no marker_file in the scope"},
     None, "Needs an option: a marker file on the target (marker_file in a scope file)."),
    ({"verdict": "not-attempted", "limits_hit": "safe-mode",
      "rationale": "not tested: safe mode; the finding needs POST /x, which this run does not send; run with "
                   "--allow-intrusive"},
     None, "Needs an option: --allow-intrusive (its test needs POST /x)."),
    ({"observations": ["Runtime prerequisite security level is medium: not-observed (recorded steps [3])."],
      "rationale": "Variant-002 requires a session at security level medium."},
     None, "Prerequisite not met: the target did not show that security level is medium."),
    ({"observations": ["Experiment without proof: a syntax-breaking metacharacter raised an engine error but its "
                       "balanced counterpart did too, so the break is not what caused it",
                       "Experiment without proof: the true and false predicates did not separate the observation "
                       "into two classes"],
      "rationale": "Source confirms first_name is concatenated unescaped. However, no runtime split was observed."},
     None, "No proof: the test ran, but the true and false conditions got the same answer, so the answer does not "
           "show the injected condition."),
    # The control the controls stopped at, not how many were recorded (VER-011); a stop is said as a fact.
    ({"observations": ["Experiment without proof: the controls stopped at step 2, where control 'true #1' got HTTP "
                       "500: the template does not form a valid statement there"]},
     None, "No proof: the test ran, but the controls stopped at step 2, where control 'true #1' got HTTP 500: the "
           "template does not form a valid statement there."),
    # T-039: controls that gave the proof the test agent did not confirm are not a missing proof, whatever an
    # earlier experiment lacked.
    ({"observations": ["Experiment without proof: the request without credentials got a 404",
                       "Experiment proof held: steps 3, 4, 5"],
      "rationale": "The handler served jwt.pub without credentials. But it is a public key, meant to be shared."},
     None, "Not confirmed by the test agent: the controls gave the proof (steps 3, 4, 5), but the agent did not take "
           "them as showing the weakness; its assessment says why."),
    # Run 138, T-034: a refused negative verdict is not a refused confirmation; the experiments' own reason comes
    # first, and the refusal stands only when no experiment recorded one. A saved result without the refused
    # verdict reads as before.
    ({"proof": {"checked": False, "claimed": "not-reproducible",
                "missing": ["step 1 is not an answered request; cite only the experiments' requests (steps 6-15)"]},
      "observations": ["Experiment without proof: the selected observation reflects the test input"]},
     None, "No proof: the test ran, but the selected observation reflects the test input."),
    ({"proof": {"checked": False, "claimed": "blocked-by-control", "missing": ["no repeatable rejection"]}},
     None, "No proof: the agent's negative verdict failed the proof check: no repeatable rejection."),
    ({"proof": {"checked": False, "claimed": "confirmed", "missing": ["no executed browser_check"]},
      "observations": ["Experiment without proof: the selected observation reflects the test input"]},
     None, "No proof: the agent's confirmation failed the proof check: no executed browser_check."),
    ({"proof": {"checked": False, "missing": ["no executed browser_check"]}},
     None, "No proof: the agent's confirmation failed the proof check: no executed browser_check."),
    ({"proof": {"checked": False, "missing": ["step 2 precedes every plan; cite the controls of declared experiments"]},
      "observations": ["Experiment without proof: the true and false predicates did not separate the observation"]},
     None, "No proof: the test ran, but the true and false conditions got the same answer, so the answer does not "
           "show the injected condition."),
    ({"rationale": "probe failed: KeyError"},
     None, "Verifier error: the test stopped on an internal error (KeyError); failed-findings.json in the run "
           "directory has the details."),
    ({"rationale": "The session stayed at level low. Changing it needs a POST."},
     None, "Agent's assessment: The session stayed at level low."),
    ({"verdict": "confirmed", "rationale": "it ran"}, None, None),
])
def test_why_a_finding_is_not_confirmed_starts_with_the_kind_of_reason(result, variant, said):
    """VER-024: the reason the console, the results and the report give, from what the code recorded."""
    r = {"verdict": "inconclusive", "finding_ref": {"id": "T-1", "variant": "variant-001"}, **result}
    assert report_module.why_not_confirmed(r, report_module.variant_of(r, [variant] if variant else [])) == said


def test_the_report_finds_the_tested_variant_in_the_assessment_for_its_reason():
    doc = {"meta": {}, "results": [{"result_id": "VF-001", "verdict": "inconclusive", "class": "injection",
                                    "finding_ref": {"id": "T-019", "variant": "variant-001", "title": "Stored XSS"},
                                    "rationale": "needs a header"}]}
    assessment = {"threats": [{"id": "T-019", "verification_context": {"variants": [_HEADER]}}]}
    text = report_module.to_markdown(doc, assessment)
    assert ("**Why not confirmed:** Not possible: the input is the X-Forwarded-For header, and the Verifier sends no "
            "custom headers.") in text


def test_management_counts_findings_and_separates_blockers_limits_and_unsupported():
    doc = _variant_doc("inconclusive", "confirmed")
    for n, extra in enumerate([{"readiness": "blocked"}, {"limits_hit": "time"},
                               {"eligibility": {"status": "unsupported"}}], 38):
        doc["results"].append({"finding_ref": {"id": f"T-{n}", "cwe": "CWE-79"}, "class": "xss",
                               "verdict": "not-attempted", **extra})
    md = to_markdown(doc, {"threats": [_analyzer_threat()]})
    assert "**Confirmed by assessment severity** 1 high" in md
    assert "| Cross-Site Scripting (XSS) | 4 | 1 | 1 | 0 | 0 | 1 | 2 |" in md
    assert "1 missing prerequisites · 1 time limit · 1 unsupported or incomplete" in md


def test_a_mixed_verdict_has_no_invented_confidence_or_effect():
    doc = _variant_doc("blocked-by-control", "not-attempted")
    head = to_markdown(doc).split('<a id="t-037"></a>')[1].split("##### ")[0]
    assert "**Undecided** · confidence unavailable" in head
    assert "1 of 2 variants tested" in head and "What the test showed" not in head
    assert "does not establish a conclusive result" in head


def test_distinct_reviews_on_resume_survive_and_limits_follow_the_checked_form():
    doc = _variant_doc("inconclusive", "confirmed")
    for i, row in enumerate(doc["results"]):
        row.update({"class": "injection", "retained": not i, "evidence_review": {
            "status": "needs-attention", "rounds": 0, "reviews": 1,
            "issues": [{"variant": f"v{i + 1}", "detail": f"Question {i}."}]}})
    doc["results"][0]["proof"] = None
    doc["results"][1]["proof"]["form"] = "predicate"
    md = to_markdown(doc)
    assert md.count("v1: Question 0.") == md.count("v2: Question 1.") == 1
    assert "2 open evidence issues" in md and "a login bypass require separate proof" in md
    doc["results"][1]["proof"]["form"] = "auth-resource"
    assert "a login bypass require separate proof" not in to_markdown(doc)


def test_severity_totals_separate_confirmations_from_findings_shown_without_exploit():
    doc = _variant_doc("inconclusive", "shown-without-exploit")
    md = to_markdown(doc, {"threats": [_analyzer_threat()]})
    assert "**Confirmed by assessment severity** none" in md
    assert "**Shown without exploit by assessment severity** 1 high" in md
    assert "**Verified without exploit**" not in md
