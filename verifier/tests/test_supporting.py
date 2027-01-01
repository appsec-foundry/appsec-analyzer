"""VER-076. Only recorded cross-account observations support an undecided read."""

from __future__ import annotations

import io
import json
from copy import deepcopy
from types import SimpleNamespace

import pytest
import yaml
from test_agent_tools import Resp
from test_annotated_report import HTML_REPORT, REPORT
from test_console import SGR
from test_existing_record import context, run, target
from test_report import _doc

from appsec_verifier import cli
from appsec_verifier.progress import RunProgress
from appsec_verifier.term_style import Style
from appsec_verifier.verify.analysis import analyze
from appsec_verifier.verify.annotated_report import annotate_html, annotate_report
from appsec_verifier.verify.html_report import to_html
from appsec_verifier.verify.probes import ProbeRegistry
from appsec_verifier.verify.report import (
    _display_group,
    _overall,
    annotate_assessment,
    build_annotations,
    read_report,
    to_markdown,
)
from appsec_verifier.verify.runner import _result_entry, _verify_one
from appsec_verifier.verify.supporting import ALTERNATIVE, LABEL, MISSING, OBSERVED, SUPPORTING, supporting_evidence


def test_an_id_echo_is_insufficient(tmp_path):
    ctx = context(tmp_path, target("unnamed"))
    result = run(ctx, "confirmed")
    assert result.verdict == "inconclusive"
    assert supporting_evidence(ctx, result) is None  # only the echoed id differs


@pytest.fixture
def observed(tmp_path):
    def records(method, url, headers, **kwargs):
        if not headers.get("Authorization"):
            return Resp(401)
        identifier = int(url.split("/")[-1])
        return Resp(200, json.dumps({"data": {"id": identifier, "items": [identifier]}}))

    ctx = context(tmp_path, records)
    result = run(ctx, "confirmed")
    assert result.verdict == "inconclusive"
    return ctx, result


@pytest.mark.parametrize("case", ["missing", "same identity", "other digest", "static", "unrelated", "not complete",
                                  "public", "role", "no rule", "allowed", "declared policy", "qa", "wrong class",
                                  "checked", "no plan", "mismatched id", "query", "malformed", "echo", "selected",
                                  "contradiction", "no contrast"])
def test_insufficient_or_contradictory_evidence_stays_plain(observed, case):
    ctx, result = observed
    assert supporting_evidence(ctx, result)
    history, answers = ctx.agent_history, ctx.responses
    if case == "missing":
        del answers[3]
    elif case == "same identity":
        answers[4]["identity"] = answers[2]["identity"]
    elif case == "other digest":
        answers[4]["digest"] = "different before redaction"
    elif case == "static":
        answers[5]["digest"] = answers[2]["digest"]
    elif case == "unrelated":
        history[3]["args"]["path"] = "/other/1"
    elif case == "not complete":
        answers[2]["complete"] = False
    elif case == "public":
        history[2]["result"]["status"] = 200
    elif case == "role":
        ctx.identities[1]["privileged"] = True
    elif case == "no rule":
        ctx.assume_restrictions = False
    elif case == "allowed":
        ctx.scope = {"access_rules": [{"request": "GET /api/users/:id", "may": "signed-in"}]}
    elif case == "declared policy":
        ctx.scope = {"access_policies": [{"finding_id": ctx.plan.id}]}
    elif case == "qa":
        result.technical_review = {"status": "needs-attention"}
    elif case == "wrong class":
        ctx.plan = SimpleNamespace(cls="injection")
    elif case == "checked":
        result.verdict = "confirmed"
    elif case == "no plan":
        history[0]["result"]["accepted"] = False
    elif case == "mismatched id":
        answers[2]["body"] = '{"id": 99, "a": 2}'
    elif case == "query":
        history[3]["args"]["params"] = {"other": 1}
    elif case == "malformed":
        answers[4]["body"] = "[" * 2000
    elif case == "echo":
        answers[4]["body"] = '{"id": 1}'
    elif case == "selected":
        answers[4]["access_observation"] = {"matched": True}
    elif case == "contradiction":
        history.append(deepcopy(history[2]))
        history[-1]["result"]["status"] = 200
        answers[len(history)] = answers[3]
    elif case == "no contrast":
        del answers[5]
    assert supporting_evidence(ctx, result) is None


def test_runner_reports_steps_only_without_changing_proof_or_verdict(observed, tmp_path):
    ctx, result = observed
    before = deepcopy(result)
    registry = ProbeRegistry({"access-control": SimpleNamespace(run=lambda _: result)})
    final = _verify_one(ctx.plan, registry, lambda _: ctx)
    row = _result_entry(1, ctx.plan, final)
    assert row.pop("supporting_evidence") == {"kind": "cross-account-read", "steps": [2, 3, 4, 5]}
    assert row == _result_entry(1, ctx.plan, before)
    doc = _doc()
    doc["results"] = [_result_entry(1, ctx.plan, final)]
    path = tmp_path / "verification.yaml"
    path.write_text(yaml.safe_dump(doc))
    loaded, errors = read_report(path)
    assert not errors
    assert loaded["results"] == doc["results"]
    analysis = analyze(tmp_path)
    assert "Verdicts  1 inconclusive" in analysis
    assert "Supporting evidence  1 of 1" in analysis
    assert "T-1  inconclusive · supporting evidence" in analysis
    assert build_annotations(doc, verification_report="v.yaml") == build_annotations(
        {**doc, "results": [row]}, verification_report="v.yaml")
    doc["results"][0]["supporting_evidence"]["steps"] = [2, 2, 4, 5]
    path.write_text(yaml.safe_dump(doc))
    assert read_report(path)[1]


def test_console_reports_and_annotations_distinguish_support_without_changing_rating(observed, tmp_path):
    ctx, result = observed
    result.supporting_evidence = supporting_evidence(ctx, result)
    row = _result_entry(1, ctx.plan, result)
    row["finding_ref"]["id"] = "T-001"
    doc = _doc()
    doc["results"] = [row]
    assessment = {"threats": [{"id": "T-001", "title": "Account record", "risk": "High",
                               "likelihood": "High", "impact": "High"}]}
    annotated = annotate_assessment(assessment, doc, verification_report="v.yaml")
    before = deepcopy(annotated)
    block = annotated["threats"][0]["dynamic_verification"]
    assert block["verdict"] == "inconclusive" and not block["rating"]["changed"]
    md = to_markdown(doc, assessment)
    assert "🟧 1 " + LABEL in md
    for report in [md, to_html(md, tmp_path), annotate_report(REPORT, annotated, doc),
                   annotate_html(HTML_REPORT, annotated, doc, tmp_path)]:
        assert LABEL in report.lower()
        assert "🟧" in report or "ver-badge is-supporting" in report
        assert "steps 2, 3, 4, 5" in report
        assert all(text in report for text in (OBSERVED, MISSING, ALTERNATIVE))
    assert annotated == before
    plain = {**row, "result_id": "VF-002"}
    del plain["supporting_evidence"]
    doc["results"].insert(0, plain)
    assert _overall(doc["results"]) == "inconclusive"
    assert _display_group(doc["results"]) == SUPPORTING
    summary_md = to_markdown(doc, assessment).split("## Tested findings")[0]
    assert "🟧 1 " + LABEL in summary_md and "🟨 1 undecided" not in summary_md
    assert _display_group([row, {**plain, "verdict": "confirmed"}]) == "confirmed"
    plans = [SimpleNamespace(id="T-001", severity="high")]
    st = Style(True, truecolor=True)
    for mode in ({}, {"verbose": True}, {"full": True}):
        text = "\n".join(cli._results(st, doc, plans, {}, **mode))
        assert LABEL in text.lower() and "38;2;239;150;109" in text
        assert OBSERVED in " ".join(SGR.sub("", text).split())
    paths = {kind: tmp_path / kind for kind in ("html", "md", "yaml", "evidence")}
    summary = "\n".join(cli._verify_summary(st, doc, paths, []))
    assert summary.count("undecided") == 1 and st("1 " + LABEL, "high") in summary
    out = io.StringIO()
    progress = RunProgress(out, env={}, live=False)
    progress.begin([ctx.plan])
    progress.finding(ctx.plan)
    progress.agent_finished(ctx.plan, result)
    progress.finished(ctx.plan, result)
    assert LABEL in out.getvalue()


def test_prerequisites_are_not_the_compared_reads(observed):
    """The recorded comparison started after three preparation requests. Keep its actual step numbers."""
    ctx, result = observed
    ctx.assume_restrictions = False
    ctx.scope = {"access_rules": [{"request": "GET /api/users/:id", "may": "owner"}]}
    ctx.agent_history[1:1] = [
        {"tool": "http_request", "args": {"path": "/api/users/1", "prerequisite": True}, "result": {"status": 500}}
        for _ in range(3)
    ]
    ctx.responses = {step + 3: answer for step, answer in ctx.responses.items()}
    for answer in ctx.responses.values():
        if answer["body"].startswith('{"data"'):
            answer["body"] = json.dumps(json.loads(answer["body"])["data"])
    result.limits_hit = "time"
    assert supporting_evidence(ctx, result) == {"kind": "cross-account-read", "steps": [5, 6, 7, 8]}


def test_compact_variants_keep_one_title_and_identify_the_supporting_variant(monkeypatch):
    monkeypatch.setenv("COLUMNS", "100")
    title = "Missing ownership checks on individual records"
    rows = [{"finding_ref": {"id": "T-004", "variant": f"v{n}", "title": title}, "verdict": "inconclusive"}
            for n in range(1, 5)]
    rows[1]["supporting_evidence"] = {"kind": "cross-account-read", "steps": [5, 6, 7, 8]}
    plan = SimpleNamespace(id="T-004", severity="critical")
    text = "\n".join(cli._results(Style(False), {"results": rows}, [plan], {}))
    assert text.count(title) == text.count("supporting evidence") == 1
    assert "4 variants" in text and "v2 · Two accounts" in text and "5, 6, 7, 8" in text
    assert all(len(line) < 100 for line in text.splitlines())
