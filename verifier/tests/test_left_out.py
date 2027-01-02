"""VER-026. A finding the Analyzer's code review contradicts is left out unless the operator asks for it."""

from __future__ import annotations

import argparse
from types import SimpleNamespace

import pytest
import yaml
from test_static_evidence import CONTRADICTED, REASON, WEAKNESS, _threat

from appsec_verifier import cli
from appsec_verifier.loader import classify, load_verifiable_cwes
from appsec_verifier.term_style import Style
from appsec_verifier.tools import httpx_transport
from appsec_verifier.verify.analysis import analyze
from appsec_verifier.verify.effort import short_reason
from appsec_verifier.verify.probes import ProbeResult
from appsec_verifier.verify.report import _gap, why_not_confirmed
from appsec_verifier.verify.runner import _result_entry


def _args(**given):
    names = ("category", "cls", "severity", "min_severity", "cwe", "only")
    return argparse.Namespace(**{**dict.fromkeys(names), "test_all": False, **given})


def _plans():
    catalog = load_verifiable_cwes()
    return [classify(t, catalog) for t in (_threat(1, **CONTRADICTED), _threat(2, **WEAKNESS), _threat(3))]


@pytest.mark.parametrize("given, left_out", [
    ({}, {"T-001"}),
    ({"min_severity": "high"}, {"T-001"}),
    ({"category": "sqli"}, {"T-001"}),
    ({"only": "T-001,T-002"}, set()),        # named by id
    ({"test_all": True}, set()),
])
def test_only_a_contradicted_finding_nobody_asked_for_is_left_out(given, left_out):
    selected = cli._select(_args(**given), _plans())
    assert {p.id for p in selected if p.left_out} == left_out
    assert "T-001" in {p.id for p in selected}       # it stays in the selection, so the report lists it


def _row():
    plan = _plans()[0]
    reason = f"not tested: {cli.CONTRADICTED_REASON}: {plan.contradicted_in_code}"
    return _result_entry(0, plan, ProbeResult(verdict="not-attempted", rationale=reason))


def test_the_results_name_the_code_review_as_the_reason():
    row = _row()
    assert short_reason(row) == "Contradicted in code"
    assert _gap([row]) == "contradicted in code"
    said = why_not_confirmed(row)
    assert said.startswith("Not tested: the Analyzer's code review contradicts this finding: The query")


def test_the_test_plan_counts_them_apart():
    left, *rest = _plans()
    text = "\n".join(cli._test_cases(Style(False), rest, {}, contradicted=[left]))
    assert "2 of 3 findings will be tested" in text
    assert "Contradicted in code  1 finding not tested; the weakness may still exist" in text
    assert "T-001" in text.split("Contradicted in code")[1]


def _verify(tmp_path, monkeypatch, *extra, threats=None):
    """The whole path of `verify` with a fake model and target: the findings the test agent was started for."""
    asked = []

    class Planner:
        def next_step(self, ctx, history):
            asked.append(ctx.plan.id)
            if not history:
                return {"tool": "http_request", "args": {"path": "/rest/search?q=1"}}
            return {"verdict": {"verdict": "inconclusive", "rationale": "checked"}}

    def transport(method, url, headers, **kw):
        return SimpleNamespace(status_code=200, headers={}, text="ok", content=b"ok", url=url)

    scope = {"schema_version": 1, "base_url": "https://app.example.com", "owner": {"name": "tester"},
             "window": {"from": "2026-01-01T00:00:00Z", "until": "2099-12-31T23:59:59Z"}}
    named = {"scenario": "GET /rest/search?q=' breaks the query."}
    threats = threats or [_threat(1, **CONTRADICTED, **named), _threat(2, **named)]
    for name, doc in (("a.yaml", {"threats": threats}), ("s.yaml", scope)):
        (tmp_path / name).write_text(yaml.safe_dump(doc))
    info = {"profile": "anthropic-api", "model": "m", "runtime": "fake", "auth": "none"}
    monkeypatch.setattr(cli, "_build_planner_factory", lambda args: (Planner, info))
    monkeypatch.setattr(httpx_transport, "transport_from_scope", lambda scope: transport)
    code = cli.main(["verify", "--assessment", str(tmp_path / "a.yaml"), "--scope", str(tmp_path / "s.yaml"),
                     "--output", str(tmp_path / "out"), "--yes", "--rate", "0", "--screenshots", "none", *extra])
    return code, set(asked)


def _rows(tmp_path):
    report = yaml.safe_load((tmp_path / "out" / "verification.yaml").read_text())
    return {r["finding_ref"]["id"]: r for r in report["results"]}


def test_a_run_leaves_it_out_and_reports_why(tmp_path, monkeypatch, capsys):
    _, asked = _verify(tmp_path, monkeypatch)
    out = capsys.readouterr().out
    assert asked == {"T-002"}
    assert "1 of 2 findings will be tested" in out and "Contradicted in code  1 finding not tested" in out
    row = _rows(tmp_path)["T-001"]
    assert row["verdict"] == "not-attempted" and row["scheduled"] is False and row["readiness"] != "blocked"
    assert REASON in row["rationale"]
    assert "1 contradicted in code" in analyze(tmp_path / "out")


@pytest.mark.parametrize("extra, tested", [(["--test-all"], {"T-001", "T-002"}), (["--only", "T-001"], {"T-001"})])
def test_a_run_tests_it_when_asked(tmp_path, monkeypatch, extra, tested):
    assert _verify(tmp_path, monkeypatch, *extra)[1] == tested


def test_a_selection_of_only_such_findings_contacts_nothing(tmp_path, monkeypatch, capsys):
    code, asked = _verify(tmp_path, monkeypatch, threats=[_threat(1, **CONTRADICTED)])
    assert code == cli.EXIT_BLOCKED and not asked and not (tmp_path / "out" / "verification.yaml").exists()
    assert "--only" in capsys.readouterr().err


def test_resume_keeps_what_an_earlier_run_said_about_it(tmp_path, monkeypatch):
    _verify(tmp_path, monkeypatch, "--test-all")
    before = _rows(tmp_path)["T-001"]
    assert before["verdict"] == "inconclusive"
    assert _verify(tmp_path, monkeypatch, "--resume")[1] == {"T-002"}
    assert _rows(tmp_path)["T-001"]["rationale"] == before["rationale"]
