"""VER-081. What the code shows leads where the runtime test gave no result; nothing saved or rated changes."""

from __future__ import annotations

import io
from copy import deepcopy
from types import SimpleNamespace

import pytest
import yaml
from test_annotated_report import HTML_REPORT, REPORT
from test_report import _doc

from appsec_verifier import cli
from appsec_verifier.loader import classify, load_verifiable_cwes
from appsec_verifier.progress import RunProgress
from appsec_verifier.runs import _read
from appsec_verifier.static_evidence import (
    CONTRADICTED_IN_CODE,
    IN_CODE,
    WEAKNESS_IN_CODE,
    confirmed_in_code,
    contradicted_in_code,
    note_static_evidence,
    weakness_in_code,
)
from appsec_verifier.term_style import Style
from appsec_verifier.verify.analysis import analyze
from appsec_verifier.verify.annotated_report import annotate_html, annotate_report
from appsec_verifier.verify.effort import RunEffort
from appsec_verifier.verify.html_report import to_html
from appsec_verifier.verify.probes import ProbeResult
from appsec_verifier.verify.report import (
    _display_group,
    annotate_assessment,
    build_annotations,
    merge_reports,
    read_report,
    to_markdown,
)
from appsec_verifier.verify.runner import _result_entry
from appsec_verifier.verify.supporting import OBSERVED

CONFIRMED = {"evidence_tier": "confirmed-exploitable", "evidence_basis": "llm-verified", "evidence_check": "verified"}
WEAKNESS = {"evidence_tier": "insecure-practice", "evidence_basis": "llm-verified", "evidence_check": "verified"}
REASON = "The query | also filters by <b>UserId</b>."
CONTRADICTED = {"evidence_tier": "insecure-practice", "evidence_basis": "ambiguous", "evidence_check": "ambiguous",
                "evidence_review_contradicted": {"reason": REASON}}
SUPPORT = {"kind": "cross-account-read", "steps": [2, 3, 4, 5]}


def _threat(n=1, **extra):
    return {"id": f"T-00{n}", "title": f"Finding {n}", "cwe": "CWE-89", "likelihood": "High", "impact": "High",
            "risk": "High", "effective_severity": "High", "evidence": {"file": f"a{n}.ts", "line": 3}, **extra}


def _run(threat, verdict="inconclusive", **result):
    """The report of one tested finding, its rows built from the plan as a run builds them."""
    result = {"confidence": "low", "limits_hit": "time" if verdict == "inconclusive" else None, "rationale": "Unclear.",
              **result}
    plan = classify(threat, load_verifiable_cwes())
    doc = _doc()
    doc["results"] = [_result_entry(1, plan, ProbeResult(verdict=verdict, **result))]
    return plan, doc


def _reports(threats, doc, tmp_path):
    assessment = {"threats": threats}
    annotated = annotate_assessment(assessment, doc, verification_report="v.yaml")
    md = to_markdown(doc, assessment)
    return {"md": md, "html": to_html(md, tmp_path), "annotated md": annotate_report(REPORT, annotated, doc),
            "annotated html": annotate_html(HTML_REPORT, annotated, doc, tmp_path)}


@pytest.mark.parametrize(("fields", "said"), [
    (CONFIRMED, True),
    ({"evidence_tier": "confirmed-exploitable", "evidence_check": "verified"}, True),       # before evidence_basis
    ({**CONFIRMED, "evidence_basis": "verified-prior"}, True),
    ({"confirmed": True}, True),
    ({**CONFIRMED, "confirmed": False}, False),
    ({**CONFIRMED, "evidence_basis": "ambiguous"}, False),
    ({**CONFIRMED, "evidence_basis": "pointer-resolved"}, False),
    ({**CONFIRMED, "evidence_tier": "insecure-practice"}, False),
    ({**CONFIRMED, "evidence_tier": None}, False),
    ({"evidence_basis": "llm-verified"}, False),                                            # tier not stated
    ({"evidence_tier": "confirmed-exploitable"}, False),
    ({**CONFIRMED, "evidence_review_contradicted": {"reason": "guarded"}}, False),
    ({**CONFIRMED, "source": "deployment-check"}, False),
    ({}, False),
])
def test_only_the_analyzers_own_confirmation_counts(fields, said):
    assert confirmed_in_code(_threat(**fields)) is said


def test_reports_lead_with_the_code_and_keep_the_runtime_test_as_a_plain_note(tmp_path):
    threat = _threat(**CONFIRMED)
    _, doc = _run(threat)
    saved = deepcopy(doc)
    reports = _reports([threat], doc, tmp_path)
    for name, report in reports.items():
        assert "confirmed in code" in report.lower() and "AppSec Analyzer, static analysis" in report, name
        assert "Runtime test: no result" in report and "ime limit" in report, name
        assert "low confidence" not in report.split("Saved runtime verdict")[0], name
    body = reports["md"].split("🟦 confirmed in code by the static")[0]     # the legend explains every colour
    assert "🟦 1 confirmed in code" in body and "🟨" not in body
    assert "undecided" not in body.lower().replace("| undecided |", "")     # the column of the category table
    assert "🟨" not in reports["annotated md"] and "undecided" not in reports["annotated md"].lower()
    assert 'class="ver-badge is-undecided' not in reports["annotated html"]
    assert "inconclusive" not in reports["annotated md"].split("<details>")[0]
    assert 'id="ver-in-code"' in reports["annotated html"]
    entry = reports["md"].split("## Tested findings")[1]
    assert entry.index("Confirmed in code") < entry.index("Runtime test: no result")
    assert "**Saved runtime verdict:** `inconclusive`, low confidence" in entry
    assert doc == saved


def test_the_category_table_counts_them_apart():
    threats = [_threat(1, **CONFIRMED), _threat(2), _threat(3, **CONFIRMED)]
    _, doc = _run(threats[0])
    doc["results"] += [_run(threats[1])[1]["results"][0], _run(threats[2], "confirmed", proof={
        "checked": True, "form": "predicate"})[1]["results"][0]]
    md = to_markdown(doc, {"threats": threats})
    assert "| Category | Selected | Tested | Verified | Confirmed in code | Negative | Undecided |" in md
    assert "| SQL injection | 3 | 3 | 1 | 1 | 0 | 1 | 0 | 0 |" in md
    assert "🟦 1 confirmed in code · 🟨 1 undecided" in md


def test_an_assessment_without_the_field_keeps_its_report(tmp_path):
    threat = _threat()
    plan, doc = _run(threat)
    assert plan.confirmed_in_code is False and "confirmed_in_code" not in doc["results"][0]
    assert note_static_evidence(doc, {"threats": [threat]}) == doc
    reports = _reports([threat], doc, tmp_path)
    for report in reports.values():
        assert "undecided" in report.lower() and "confirmed in code" not in report.lower()
    assert "| Category | Selected | Tested | Verified | Negative | Undecided |" in reports["md"]


def test_verdict_rating_and_export_do_not_depend_on_it():
    plain, marked = _threat(), _threat(**CONFIRMED)
    docs = [_run(threat)[1] for threat in (plain, marked)]
    for doc in docs:
        doc["meta"]["generated"] = "2026-12-22T12:00:00Z"
    row, same = docs[1]["results"][0], docs[0]["results"][0]
    assert row.pop("confirmed_in_code") is True and row == same
    row["confirmed_in_code"] = True
    blocks = [annotate_assessment({"threats": [t]}, d, verification_report="v.yaml")["threats"][0][
        "dynamic_verification"] for t, d in zip((plain, marked), docs, strict=True)]
    assert blocks[0] == blocks[1] and blocks[1]["verdict"] == "inconclusive"
    first, second = (build_annotations(d, verification_report="v.yaml") for d in docs)
    assert first == second


@pytest.mark.parametrize(("verdict", "said"), [("not-reproducible", "the tested requests did not reproduce it"),
                                               ("blocked-by-control", "the application refused the attack")])
def test_a_checked_negative_verdict_leads_and_the_contradiction_is_named(verdict, said, tmp_path):
    threat = _threat(**CONFIRMED)
    _, doc = _run(threat, verdict, proof={"checked": True, "steps": [1]})
    assert _display_group(doc["results"]) == verdict
    for name, report in _reports([threat], doc, tmp_path).items():
        assert "Contradiction:" in report and said in report, name
        assert "Contradicts the static analysis" in report and "not verified" in report.lower(), name
        assert "Runtime test: no result" not in report, name
    other = _run(_threat(), verdict, proof={"checked": True, "steps": [1]})[1]
    assert "Contradict" not in to_markdown(other, {"threats": [_threat()]})


def test_a_negative_variant_beside_an_untested_one_is_named_too():
    threat = _threat(**CONFIRMED)
    _, doc = _run(threat, "not-reproducible", proof={"checked": True, "steps": [1]})
    doc["results"].append(_run(threat, "not-attempted")[1]["results"][0])
    for n, row in enumerate(doc["results"], 1):
        row["result_id"], row["finding_ref"]["variant"] = f"VF-00{n}", f"v{n}"
    md = to_markdown(doc, {"threats": [threat]})
    assert _display_group(doc["results"]) == "inconclusive"     # no test without a result to set aside
    assert "**Contradiction:**" in md


def test_supporting_runtime_evidence_stays_below_what_the_code_shows(tmp_path):
    threat = _threat(**CONFIRMED) | {"cwe": "CWE-639"}
    _, doc = _run(threat, supporting_evidence=SUPPORT)
    assert _display_group(doc["results"]) == IN_CODE
    for report in _reports([threat], doc, tmp_path).values():
        assert OBSERVED in report and "undecided · supporting" not in report.lower().replace(
            "🟧 undecided with supporting evidence", "")
    text = "\n".join(cli._results(Style(False), doc, [SimpleNamespace(id="T-001", severity="high")], {}))
    assert "Confirmed in code (1)" in text and "Two accounts received the same record" in " ".join(text.split())
    (tmp_path / "verification.yaml").write_text(yaml.safe_dump(doc))
    analysis = analyze(tmp_path)
    assert "Confirmed in code  1 of 1 inconclusive" in analysis and "Supporting evidence  1 of 1" in analysis


@pytest.mark.parametrize("mode", [{}, {"verbose": True}, {"full": True}])
def test_the_console_shows_a_plain_note_without_the_colour_of_undecided_findings(mode, tmp_path):
    threat = _threat(**CONFIRMED)
    _, doc = _run(threat)
    st = Style(True, truecolor=True)
    warn = st("x", "warn").split("x")[0].removeprefix("\033[").removesuffix("m")
    text = "\n".join(cli._results(st, doc, [SimpleNamespace(id="T-001", severity="high")], {}, **mode))
    text += "\n".join(cli._verify_summary(st, doc, {k: tmp_path / k for k in ("html", "md", "yaml", "evidence")}, []))
    assert "confirmed in code" in text.lower() and "untime test: no result" in text
    assert "undecided" not in text.lower() and warn not in text


@pytest.mark.parametrize("detail", ["compact", "verbose"])
def test_progress_names_the_code_first(detail):
    threat = _threat(**CONFIRMED)
    plan, doc = _run(threat)
    result = ProbeResult(verdict="inconclusive", confidence="low", rationale="Unclear.", limits_hit="time")
    out = io.StringIO()
    progress = RunProgress(out, env={}, live=False, detail=detail)
    progress.begin([plan])
    progress.finding(plan)
    progress.agent_finished(plan, result)
    progress.finished(plan, result)
    progress.finding_result(plan, doc["results"], {"changed": False})
    text = " ".join(out.getvalue().split())
    assert "◆ confirmed in code" in text and "untime test: no result" in text
    assert "undecided" not in text and "confidence low" not in text


def test_a_result_an_earlier_version_saved_gets_the_statement_and_the_tally_follows(tmp_path):
    threat = _threat(**CONFIRMED)
    _, old = _run(threat)
    del old["results"][0]["confirmed_in_code"]
    _, new = _run(_threat(2))
    merged = note_static_evidence(merge_reports(old, new), {"threats": [threat, _threat(2)]})
    assert [r.get("confirmed_in_code") for r in merged["results"]] == [True, None]
    assert merged["meta"]["summary"]["inconclusive"] == 2 and merged["meta"]["summary"]["confirmed_in_code"] == 1
    path = tmp_path / "verification.yaml"
    path.write_text(yaml.safe_dump(merged))
    assert read_report(path)[1] == []
    assert _read("p", tmp_path).verdicts == "1 confirmed in code · 1 undecided"
    effort = dict(RunEffort().lines({**merged, "results": [{**r, "retained": False} for r in merged["results"]]},
                                    show_costs=False))
    assert effort["Undecided"].startswith("1 ") and effort["Confirmed in code, no runtime result"].startswith("1 ")


def test_a_later_assessment_that_withdraws_the_confirmation_wins():
    _, doc = _run(_threat(**CONFIRMED))
    assert "🟨 1 undecided" in to_markdown(doc, {"threats": [_threat()]})
    assert "🟦 1 confirmed in code" in to_markdown(doc)      # without the assessment the saved row speaks


@pytest.mark.parametrize(("fields", "said"), [
    (WEAKNESS, True),
    ({"evidence_tier": "insecure-practice", "evidence_check": "verified"}, True),            # before evidence_basis
    ({**WEAKNESS, "evidence_basis": "verified-prior"}, True),
    ({**WEAKNESS, "evidence_basis": "ambiguous"}, False),
    ({"evidence_tier": "insecure-practice"}, False),                                         # evidence not established
    (CONFIRMED, False),                                                                      # confirmed, not weakness
    ({**WEAKNESS, "evidence_tier": "confirmed-exploitable"}, False),
    ({**WEAKNESS, "evidence_review_contradicted": {"reason": "guarded"}}, False),
    ({**WEAKNESS, "source": "deployment-check"}, False),
    ({**WEAKNESS, "source": "dependency-check"}, False),
    ({}, False),
])
def test_only_an_established_weakness_tier_counts(fields, said):
    assert weakness_in_code(_threat(**fields)) is said


def test_confirmed_and_weakness_are_disjoint():
    assert confirmed_in_code(_threat(**CONFIRMED)) and not weakness_in_code(_threat(**CONFIRMED))
    assert weakness_in_code(_threat(**WEAKNESS)) and not confirmed_in_code(_threat(**WEAKNESS))


def test_weakness_reports_lead_with_the_code_and_keep_exploitability_open(tmp_path):
    threat = _threat(**WEAKNESS)
    _, doc = _run(threat)
    assert _display_group(doc["results"]) == WEAKNESS_IN_CODE
    saved = deepcopy(doc)
    reports = _reports([threat], doc, tmp_path)
    for name, report in reports.items():
        assert "weakness only" in report.lower() and "AppSec Analyzer, static analysis" in report, name
        assert "Runtime test: no result" in report and "ime limit" in report, name
        assert "confirmed in code" not in report.lower(), name
    body = reports["md"].split("⚪ weakness only in the static")[0]      # the legend explains every colour
    assert "⚪ 1 weakness only" in body and "🟨" not in body
    assert "🟨" not in reports["annotated md"] and "undecided" not in reports["annotated md"].lower()
    assert 'class="ver-badge is-undecided' not in reports["annotated html"]
    assert 'id="ver-weakness"' in reports["annotated html"]
    entry = reports["md"].split("## Tested findings")[1]
    assert "**Saved runtime verdict:** `inconclusive`, low confidence" in entry     # exploitability stays open
    assert doc == saved


@pytest.mark.parametrize("fields", [CONFIRMED, WEAKNESS])
def test_a_saved_verdict_without_a_confidence_names_none(fields, tmp_path):
    threat = _threat(**fields)
    _, doc = _run(threat)
    doc["results"][0]["confidence"] = None
    for name, report in _reports([threat], doc, tmp_path).items():
        said = report.split("Saved runtime verdict")[1].split("\n")[0]
        assert "inconclusive" in said and " confidence" not in said, name


def test_the_category_table_counts_weakness_apart():
    threats = [_threat(1, **WEAKNESS), _threat(2), _threat(3, **CONFIRMED)]
    _, doc = _run(threats[0])
    doc["results"] += [_run(threats[1])[1]["results"][0], _run(threats[2])[1]["results"][0]]
    md = to_markdown(doc, {"threats": threats})
    assert "| Confirmed in code | Weakness only |" in md
    assert "🟦 1 confirmed in code · ⚪ 1 weakness only · 🟨 1 undecided" in md


def test_the_weakness_console_shows_a_plain_note_without_the_colour_of_undecided_findings(tmp_path):
    threat = _threat(**WEAKNESS)
    _, doc = _run(threat)
    st = Style(True, truecolor=True)
    warn = st("x", "warn").split("x")[0].removeprefix("\033[").removesuffix("m")
    text = "\n".join(cli._results(st, doc, [SimpleNamespace(id="T-001", severity="high")], {}))
    text += "\n".join(cli._verify_summary(st, doc, {k: tmp_path / k for k in ("html", "md", "yaml", "evidence")}, []))
    assert "weakness only" in text.lower() and "untime test: no result" in text
    assert "undecided" not in text.lower() and warn not in text


def test_weakness_progress_names_the_code_first():
    threat = _threat(**WEAKNESS)
    plan, doc = _run(threat)
    result = ProbeResult(verdict="inconclusive", confidence="low", rationale="Unclear.", limits_hit="time")
    out = io.StringIO()
    progress = RunProgress(out, env={}, live=False, detail="verbose")
    progress.begin([plan])
    progress.finding(plan)
    progress.agent_finished(plan, result)
    progress.finished(plan, result)
    progress.finding_result(plan, doc["results"], {"changed": False})
    text = " ".join(out.getvalue().split())
    assert "◇ weakness only" in text and "untime test: no result" in text
    assert "undecided" not in text and "confidence low" not in text


def test_weakness_run_list_analysis_and_effort(tmp_path):
    threat = _threat(**WEAKNESS)
    _, doc = _run(threat)
    merged = note_static_evidence(doc, {"threats": [threat]})
    assert merged["meta"]["summary"]["weakness_in_code"] == 1
    path = tmp_path / "verification.yaml"
    path.write_text(yaml.safe_dump(merged))
    verdicts = _read("p", tmp_path).verdicts
    assert "1 weakness only in code" in verdicts and "undecided" not in verdicts
    assert "Weakness only in code  1 of 1 inconclusive" in analyze(tmp_path)
    effort = dict(RunEffort().lines({**merged, "results": [{**r, "retained": False} for r in merged["results"]]},
                                    show_costs=False))
    assert effort["Weakness only in code, no runtime result"].startswith("1 ")


def test_weakness_verdict_rating_and_export_do_not_depend_on_it():
    plain, marked = _threat(), _threat(**WEAKNESS)
    docs = [_run(threat)[1] for threat in (plain, marked)]
    for doc in docs:
        doc["meta"]["generated"] = "2026-12-22T12:00:00Z"
    row, same = docs[1]["results"][0], docs[0]["results"][0]
    assert row.pop("weakness_in_code") is True and row == same
    row["weakness_in_code"] = True
    blocks = [annotate_assessment({"threats": [t]}, d, verification_report="v.yaml")["threats"][0][
        "dynamic_verification"] for t, d in zip((plain, marked), docs, strict=True)]
    assert blocks[0] == blocks[1] and blocks[1]["verdict"] == "inconclusive"


@pytest.mark.parametrize(("fields", "said"), [
    (CONTRADICTED, REASON),
    ({"evidence_basis": "refuted"}, "No reason recorded."),
    ({**CONTRADICTED, "evidence_review_contradicted": {"reason": 7}}, "No reason recorded."),
    ({**CONTRADICTED, "source": "deployment-check"}, None),
    ({**CONTRADICTED, "source": "dependency-check"}, None),
    ({"evidence_basis": "ambiguous"}, None),
    ({**CONFIRMED, "verification_contradicted": [{"file": "a.ts", "line": 1}]}, None),     # still confirmed
    (CONFIRMED, None), (WEAKNESS, None), ({}, None),
])
def test_only_a_contradicting_code_review_counts(fields, said):
    assert contradicted_in_code(_threat(**fields)) == said


def test_contradicted_reports_lead_with_the_code_review_and_its_reason(tmp_path):
    threat = _threat(**CONTRADICTED)
    _, doc = _run(threat)
    assert _display_group(doc["results"]) == CONTRADICTED_IN_CODE
    saved = deepcopy(doc)
    reports = _reports([threat], doc, tmp_path)
    for name, report in reports.items():
        assert "contradicted in code" in report.lower() and "AppSec Analyzer, static analysis" in report, name
        assert "Runtime test: no result" in report and "The query" in report and "<b>UserId" not in report, name
    body = reports["md"].split("🟪 contradicted in code by the")[0]      # the legend explains every colour
    assert "🟪 1 contradicted in code" in body and "🟨" not in body
    assert "| Contradicted in code |" in body and "does not mean the weakness is absent" in reports["md"]
    assert "🟨" not in reports["annotated md"] and "undecided" not in reports["annotated md"].lower()
    assert 'class="ver-badge is-undecided' not in reports["annotated html"]
    assert 'id="ver-contradicted"' in reports["annotated html"]
    assert "**Saved runtime verdict:** `inconclusive`, low confidence" in reports["md"]
    assert doc == saved


@pytest.mark.parametrize("verdict", ["confirmed", "shown-without-exploit", "not-reproducible", "not-attempted"])
def test_a_runtime_result_leads_over_the_code_review(verdict):
    threat = _threat(**CONTRADICTED)
    _, doc = _run(threat, verdict)
    assert _display_group(doc["results"]) == verdict
    assert "contradicted_in_code" not in note_static_evidence(doc, {"threats": [threat]})["meta"]["summary"]
    _, open_doc = _run(threat)
    if verdict in ("confirmed", "shown-without-exploit"):      # also when only one variant shows it
        assert _display_group([*open_doc["results"], *doc["results"]]) == verdict


def test_the_console_progress_and_run_list_name_the_code_review(tmp_path):
    threat = _threat(**CONTRADICTED)
    plan, doc = _run(threat)
    st = Style(True, truecolor=True)
    warn = st("x", "warn").split("x")[0].removeprefix("\033[").removesuffix("m")
    plans = [SimpleNamespace(id="T-001", severity="high")]
    text = "\n".join(cli._results(st, doc, plans, {}) + cli._results(st, doc, plans, {}, verbose=True))
    text += "\n".join(cli._verify_summary(st, doc, {k: tmp_path / k for k in ("html", "md", "yaml", "evidence")}, []))
    assert text.count("The query") == 2 and "untime test: no result" in text and "1 contradicted in code" in text
    assert "undecided" not in text.lower() and warn not in text

    result = ProbeResult(verdict="inconclusive", confidence="low", rationale="Unclear.", limits_hit="time")
    for detail in ("verbose", "normal"):
        out = io.StringIO()
        progress = RunProgress(out, env={}, live=False, detail=detail)
        progress.begin([plan])
        progress.finding(plan)
        progress.agent_finished(plan, result)
        progress.finished(plan, result)
        progress.finding_result(plan, doc["results"], {"changed": False})
        text = " ".join(out.getvalue().split())
        assert "◌ contradicted in code" in text and "The query" in text and "undecided" not in text

    merged = note_static_evidence(doc, {"threats": [threat]})
    (tmp_path / "verification.yaml").write_text(yaml.safe_dump(merged))
    verdicts = _read("p", tmp_path).verdicts
    assert "1 contradicted in code" in verdicts and "undecided" not in verdicts
    assert "Contradicted in code  1 of 1 inconclusive" in analyze(tmp_path)
    effort = dict(RunEffort().lines({**merged, "results": [{**r, "retained": False} for r in merged["results"]]},
                                    show_costs=False))
    assert effort["Contradicted in code, no runtime result"].startswith("1 ")


def test_the_code_review_changes_no_saved_verdict_rating_or_export():
    plain, marked = _threat(), _threat(**CONTRADICTED)
    docs = [_run(threat)[1] for threat in (plain, marked)]
    for doc in docs:
        doc["meta"]["generated"] = "2026-12-22T12:00:00Z"
    row = docs[1]["results"][0]
    assert row.pop("contradicted_in_code") == REASON and row == docs[0]["results"][0]
    row["contradicted_in_code"] = REASON
    blocks = [annotate_assessment({"threats": [t]}, d, verification_report="v.yaml")["threats"][0][
        "dynamic_verification"] for t, d in zip((plain, marked), docs, strict=True)]
    assert blocks[0] == blocks[1] and blocks[1]["verdict"] == "inconclusive"
    exports = [build_annotations(d, verification_report="v.yaml") for d in docs]
    assert exports[0] == exports[1]
