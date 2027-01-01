"""Analyzer REQ-049 and Verifier VER-027/038: supplied context and runtime evidence stay independent."""

from __future__ import annotations

import json
import os
from copy import deepcopy
from pathlib import Path

import pytest
import yaml
from jsonschema.validators import validator_for
from test_annotated_report import DOC, HTML_REPORT, REPORT, THREATS, _result

from appsec_verifier.verification_context import context_errors
from appsec_verifier.verify.annotated_report import annotate_html, annotate_report
from appsec_verifier.verify.annotation_context import GAP_NOTES, annotation_context, context_status
from appsec_verifier.verify.annotation_view import context_note
from appsec_verifier.verify.report import annotate_assessment, merge_reports

SCHEMAS = Path(__file__).resolve().parents[1] / "schemas"
VARIANT = {"id": "v1", "request": {"method": "GET", "path": "/example"}, "hypothesis": "Example",
           "prerequisites": [], "expected_observations": [], "negative_controls": [], "unknowns": [],
           "evidence": [{"file": "example.py", "line": 1}]}
EMPTY = {"version": 1, "variants": []}
CASES = [
    ({}, "none"),
    ({"verification_context": EMPTY}, "no-variant"),
    ({"verification_context": {**EMPTY, "unknowns": [GAP_NOTES[0]]}}, "none"),
    ({"verification_context": {**EMPTY, "unknowns": [GAP_NOTES[1]]}}, "none"),
    ({"verification_context": {**EMPTY, "unknowns": list(GAP_NOTES)}}, "none"),
    ({"verification_context": {**EMPTY, "unknowns": [GAP_NOTES[0], "Which environment?"]}}, "no-variant"),
    ({"verification_context": {**EMPTY, "unknowns": ["No runtime context was supplied."]}}, "no-variant"),
    ({"verification_context": {"version": 1, "variants": [VARIANT], "unknowns": list(GAP_NOTES)}}, "variants"),
]


@pytest.mark.parametrize(("finding", "expected"), CASES)
def test_context_status(finding, expected):
    if "verification_context" in finding:
        assert not context_errors(finding["verification_context"])
    assert context_status(finding) == expected


def _assessment():
    return {"threats": [{**t, **CASES[i][0]} for t, i in zip(THREATS, (2, 5, 7, 0), strict=True)]}


def test_counts_all_findings_once_even_when_skipped_or_outside_run(tmp_path):
    source = _assessment()
    before = deepcopy(source)
    doc = {**DOC, "results": [_result(1, "inconclusive", request_sources=["verifier-derived"]),
                              _result(2, "not-attempted"), _result(3, "inconclusive", request_sources=[])]}
    ann = annotate_assessment(source, doc, verification_report="v")
    assert source == before
    assert ann["dynamic_verification"]["context_counts"] == {"variants": 1, "no-variant": 1, "none": 2}
    assert "dynamic_verification" not in ann["threats"][3]
    assert ann["threats"][0]["dynamic_verification"]["context"] == {"status": "none", "sources": ["verifier-derived"]}
    page = annotate_html(HTML_REPORT, ann, doc, tmp_path)
    for copy in (page, annotate_report(REPORT, ann, doc)):
        assert "2 of 4 findings tested" in copy
        assert "with variants ·" not in copy                 # the groups stand at each finding, not in the summary
        assert "Analyzer context missing · Request source: Verifier derivation" in copy
        assert "Analyzer recorded no request variant" in copy
        assert "Analyzer provided request variants · No request source recorded" in copy
        assert GAP_NOTES[0] not in copy and "Which environment?" not in copy
    for status, n in ann["dynamic_verification"]["context_counts"].items():
        assert page.count(f'data-context="{status}">') == n
        assert f'#ver-{status}:checked' in page and page.count(f'id="ver-{status}"') == 1
    assert '<input id="ver-any-context" type="radio" name="ver-context" checked>' in page


def test_sources_are_structured_and_survive_resume_across_variants():
    first = _result(1, "inconclusive", request_sources=["verifier-derived", "analyzer-variant"])
    second = _result(1, "inconclusive", observations=["Derived request: example"])
    third = _result(1, "not-attempted", request_sources=["assessment"])
    for i, row in enumerate((first, second, third), 1):
        row["finding_ref"].update(variant=f"v{i}", variant_digest=str(i))
    merged = merge_reports({**DOC, "results": [first]}, {**DOC, "results": [second, third]})
    assert merged["results"][0]["retained"]
    source = {"threats": [{**THREATS[0], **CASES[-1][0]}]}
    ann = annotate_assessment(source, merged, verification_report="v")
    assert ann["threats"][0]["dynamic_verification"]["context"] == {
        "status": "variants", "sources": ["analyzer-variant", "verifier-derived"]}
    assert annotation_context({}, [second])["sources"] == ["analyzer-variant"]
    assert ann["dynamic_verification"]["context_counts"]["variants"] == 1
    block = ann["threats"][0]["dynamic_verification"]
    assert context_note({**block, "tested": True}) == "Request sources: Analyzer variant, Verifier derivation"


def test_legacy_observations_cannot_supply_provenance(tmp_path):
    row = _result(1, "inconclusive", observations=["Derived request: GET /example, resolved from the source"])
    doc = {**DOC, "results": [row]}
    ann = annotate_assessment(_assessment(), doc, verification_report="v")
    assert ann["threats"][0]["dynamic_verification"]["context"]["sources"] == ["unknown"]
    for copy in (annotate_html(HTML_REPORT, ann, doc, tmp_path), annotate_report(REPORT, ann, doc)):
        assert "Request source: unknown" in copy and "Verifier derivation" not in copy


def test_schema_requires_context_for_v2_and_reads_legacy_copies():
    schema = yaml.safe_load((SCHEMAS / "annotated-assessment.schema.yaml").read_text())
    validator = validator_for(schema)(schema)
    ann = annotate_assessment(_assessment(), DOC, verification_report="v")
    validator.validate(ann)
    block = ann["threats"][0]["dynamic_verification"]
    block["context"]["sources"] = ["<img>"]
    assert not validator.is_valid(ann)
    for t in ann["threats"]:
        del t["dynamic_verification"]["context"]
    assert not validator.is_valid(ann)
    del ann["dynamic_verification"]["context_counts"]
    ann["dynamic_verification"]["schema_version"] = 1
    validator.validate(ann)


def test_request_sources_are_a_closed_vocabulary_in_saved_results():
    schema = yaml.safe_load((SCHEMAS / "verification.schema.yaml").read_text())
    validator = validator_for(schema)({**schema["properties"]["results"]["items"], "$defs": schema["$defs"]})
    row = _result(1, "inconclusive", eligibility={"status": "dynamic"}, request_sources=["assessment"])
    validator.validate(row)
    for bad in (["<img>"], ["assessment", "assessment"], "verifier-derived", ["unknown"]):
        assert not validator.is_valid({**row, "request_sources": bad})


def test_current_and_legacy_register_labels_survive_annotation(tmp_path):
    register = "".join(
        f'<tr><td><a href="#f-00{i}">F-00{i}</a></td><td>Example<br>{label}</td></tr>'
        for i, label in enumerate(("Exploitation confirmed by static analysis · Check first",
                                   "Exploitation not confirmed", "Exploitation confirmed"), 1))
    ann = annotate_assessment(_assessment(), DOC, verification_report="v")
    for report in (annotate_html(HTML_REPORT.replace("Text.", register), ann, DOC, tmp_path),
                   annotate_report(REPORT.replace("Text.", register), ann, DOC)):
        assert "Static · Exploitation confirmed by static analysis · Check first<br>Runtime · verified" in report
        assert "Static · Exploitation not confirmed<br>Runtime · blocked by a control" in report
        assert "Static · Exploitation confirmed<br>Runtime · not tested" in report


def test_the_overview_of_findings_shows_the_runtime_status_below_the_code_check(tmp_path):
    def table(heads, rows):
        return ("<table><thead><tr>" + "".join(f"<th>{h}</th>" for h in heads) + "</tr></thead>\n<tbody>\n"
                + "\n".join("<tr>" + "".join(f'<td style="x">{c}</td>' for c in row) + "</tr>" for row in rows)
                + "\n</tbody></table>")

    def link(n):
        return f'<a href="#f-00{n}">F-00{n}</a>'

    register = "\n\n".join([
        table(("ID", "Finding", "Code check", "Fix"),
              [(link(1), "One", "Verified", "P1"), (link(2), "Two", "Verified,<br>depends", "P2")]),
        table(("ID", "Code check"), [(link(3), "Not decided"), ('<a href="#f-099">F-099</a>', "Not decided")]),
        table(("ID", "Recommendation"), [(link(1), "Fix it")])])
    ann = annotate_assessment(_assessment(), DOC, verification_report="v")
    for copy in (annotate_report(REPORT.replace("Text.", register), ann, DOC),
                 annotate_html(HTML_REPORT.replace("Text.", register), ann, DOC, tmp_path)):
        assert '<td style="x">Verified<br>Runtime · verified</td><td style="x">P1</td>' in copy
        assert '<td style="x">Verified,<br>depends<br>Runtime · blocked by a control</td>' in copy
        assert '<td style="x">Not decided<br>Runtime · not tested</td>' in copy
        assert '<td style="x">Not decided</td>' in copy and '<td style="x">Fix it</td>' in copy
    fenced = annotate_report(REPORT.replace("Text.", f"```html\n{register}\n```"), ann, DOC)
    assert "<br>Runtime · " not in fenced


# Importing the Analyzer's renderer is opt-in, separate from the data-only schema check in test_report.
ANALYZER = os.environ.get("APPSEC_VERIFIER_ANALYZER_SOURCE")


@pytest.mark.skipif(not ANALYZER, reason="set APPSEC_VERIFIER_ANALYZER_SOURCE to a trusted Analyzer checkout")
@pytest.mark.parametrize("with_duplicate", [False, True])
def test_analyzer_context_and_rendered_register_compatibility(tmp_path, monkeypatch, with_duplicate):
    root = Path(ANALYZER).resolve()
    monkeypatch.syspath_prepend(str(root / "scripts"))
    from exporters.export_html import export_html
    from model.merge_threats import combined_verification_context
    from renderers import compose_threat_model as compose
    from shared import assessment_sources

    name = "verification-context.schema.json"
    assert json.loads((root / "schemas" / name).read_text()) == json.loads((SCHEMAS / name).read_text())
    assert assessment_sources.GAP_NOTES == GAP_NOTES
    for finding, expected in CASES:
        assert assessment_sources.runtime_details(finding) == context_status(finding) == expected

    source = _assessment()
    source["threats"][0].update(evidence_basis="llm-verified", evidence_tier="confirmed-exploitable")
    combined = combined_verification_context([t.get("verification_context") for t in source["threats"]])
    assert combined["unknowns"] == ["Which environment?"] and len(combined["variants"]) == 1
    assert context_status({"verification_context": combined}) == "variants"
    if with_duplicate:
        source["threats"].append({"id": "T-005", "title": "Duplicate", "scenario": "Duplicate of T-001",
                                  "risk": "High"})
    ctx = compose.RenderContext(tmp_path, {}, deepcopy(source), {}, tmp_path)
    register = compose._render_threat_register(ctx, None, {"heading": "## 8. Findings Register"})
    md, page = tmp_path / "report.md", tmp_path / "report.html"
    md.write_text("# Assessment\n\n## Management Summary\n\n" + register)
    assert export_html(md, page, use_mermaid=False, css_path=root / "scripts/assets/print.css") == 0
    doc = {**DOC, "results": [_result(1, "inconclusive", proof=None), *DOC["results"][1:]]}
    ann = annotate_assessment(source, doc, verification_report="v")
    assert ann["dynamic_verification"]["context_counts"] == {
        "variants": 1, "no-variant": 1, "none": 3 if with_duplicate else 2}
    for copy in (annotate_report(md.read_text(), ann, doc), annotate_html(page.read_text(), ann, doc, tmp_path)):
        # The Analyzer's own counts stand unchanged in its register; the Verifier's stand in the annotation only.
        assert copy.count("with variants · 1 without a variant · 2 without details") == 1
        assert copy.count("<br>Runtime · ") == copy.count("Static assessment") == 4
        assert "Verified,<br>conditions not recorded<br>Runtime · no result</td>" in copy
        assert GAP_NOTES[0] not in copy                       # runtime-test details stay off the finding cards
        assert "findings not placed" not in copy
