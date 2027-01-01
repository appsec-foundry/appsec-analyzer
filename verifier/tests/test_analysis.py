"""Saved measurements and offline analysis (VER-074, VER-075)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from test_report import _doc

from appsec_verifier import cli
from appsec_verifier.verify import analysis, merge_reports
from appsec_verifier.verify.effort import RunEffort

FIXTURE = Path(__file__).parent / "fixtures/full-run/juice-shop-20261209/verification"


def _stamp(n):
    return f"2026-12-01T10:00:{n:02d}Z"


def _row(n, fid, verdict, start=None, label="ready"):
    row = {"result_id": f"VF-{n:03}", "finding_ref": {"id": fid, "match_key": "test", "variant_digest": str(n)},
           "class": "session", "eligibility": {"status": "dynamic"}, "verdict": verdict,
           "readiness": label, "scheduled": label != "blocked"}
    if start is not None:
        row["timing"] = {"started": _stamp(start), "finished": _stamp(start + 5)}
    return row


def _save(path, rows, **meta):
    doc = _doc()
    doc["meta"].update(meta)
    doc["results"] = rows
    (path / "verification.yaml").write_text(yaml.safe_dump(doc))


def test_historical_run_is_read_only(capsys):
    files = {f: f.read_bytes() for f in FIXTURE.iterdir() if f.is_file()}
    assert cli.main(["analyze-run", str(FIXTURE)]) == 0
    out = capsys.readouterr().out
    assert "55 findings · 66 results" in out and "8 findings started · 9 attempts" in out
    assert "4 confirmed" in out and "4 inconclusive" in out and "23 unsupported or incomplete" in out
    assert "inconclusive 1385.97s" in out and "schedule unavailable" in out
    assert "Model time and cost by phase unavailable" in out and "reconstructed" in out
    assert files == {f: f.read_bytes() for f in FIXTURE.iterdir() if f.is_file()}


def test_readiness_bases_rates_on_started_findings(tmp_path):
    _save(tmp_path, [_row(1, "T-1", "inconclusive", 0), _row(2, "T-1", "confirmed", 6),
                     _row(3, "T-2", "inconclusive", 1), _row(4, "T-3", "not-attempted"),
                     _row(5, "T-4", "not-attempted", label="blocked"),
                     _row(6, "T-5", "blocked-by-control", 3, "conditional")], interrupted=True)
    out = analysis.analyze(tmp_path)
    assert "3/4 scheduled findings started · 4/5 runs" in out
    assert "ready  1/2 (50%) · 1 confirmed · 1 inconclusive · 1 unstarted" in out
    assert "conditional  1/1 (100%)" in out and "blocked  n/a" in out
    assert "1 missing prerequisite" in out and "Interrupted" in out
    assert "T-1  confirmed · 10.00s · VF-001 5.00s, VF-002 5.00s" in out
    assert "session 20.00s" in out and "inconclusive 10.00s" in out
    assert "Agent events unavailable" in out


def test_resume_and_interleaved_events(tmp_path):
    old, new = _doc(), _doc()
    old["results"] = [_row(1, "T-1", "confirmed", 0)]
    new["results"] = [_row(2, "T-1", "inconclusive", 10), _row(3, "T-2", "confirmed", 10)]
    doc = merge_reports(old, new)
    (tmp_path / "verification.yaml").write_text(yaml.safe_dump(doc))
    error = {"tool": "test", "args": {"secret": "PRIVATE"}, "result": {"error": "PRIVATE", "error_kind": "refused"}}
    records = [dict(error, finding=fid, time=_stamp(t)) for fid, t in
               [("T-1", 1), ("T-1", 10), ("T-2", 11), ("T-1", 12)]]
    records.extend([{"finding": "T-2", "time": _stamp(13), "refused": "PRIVATE"},
                    {"finding": "T-1", "time": _stamp(14), "tool": "proof_feedback",
                     "result": {"status": "insufficient"}}])
    (tmp_path / "agent-log.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records) + "{")
    out = analysis.analyze(tmp_path)
    assert "1 retained results excluded" in out and "T-1  inconclusive" in out
    assert "1 repeated failed actions" in out and "3 tool refusals" in out and "1 rejected proposals" in out
    assert "1 rejected verdicts" in out and "partial" in out and "PRIVATE" not in out


def test_phase_snapshot_and_cost_visibility(tmp_path):
    effort = RunEffort()
    effort.model_call("Test agent", 1, None)
    effort.model_call("Test agent", 2, 0.1)
    effort.model_call("Evidence QA", 4, 0.2)
    effort.model_call("PRIVATE", 4, 0.3)
    _save(tmp_path, [_row(1, "PRIVATE\n", "confirmed", 2)], model_phases=effort.snapshot(), api_prices=True)
    out = analysis.analyze(tmp_path)
    assert "Test agent  2 calls · 3.00s" in out and "PRIVATE" not in out and "$" not in out
    priced = analysis.analyze(tmp_path, show_costs=True)
    assert "cost unavailable" in priced and "$0.2000 at API prices" in priced


@pytest.mark.parametrize("data", ["!!python/object/apply:builtins.print [PRIVATE]", "meta: [PRIVATE]",
                                  "&x [*x]", "[" * 100 + "]" * 100, "not a report", "!!timestamp 9999-99-99"])
def test_invalid_reports_fail_closed(tmp_path, data, capsys):
    (tmp_path / "verification.yaml").write_text(data)
    assert cli.main(["analyze-run", str(tmp_path)]) == 2
    captured = capsys.readouterr()
    assert not captured.out and "PRIVATE" not in captured.err and str(tmp_path) not in captured.err


def test_link_and_size_limits(tmp_path, monkeypatch):
    file = tmp_path / "verification.yaml"
    file.symlink_to(FIXTURE / file.name)
    with pytest.raises(ValueError):
        analysis.analyze(tmp_path)
    monkeypatch.setattr(analysis, "_MAX_BYTES", 10)
    with pytest.raises(ValueError):
        analysis.analyze(FIXTURE)


def test_saved_plan_matches_console_and_schema(tmp_path, monkeypatch, capsys):
    from test_progress import _verify_run

    info = {"profile": "anthropic-api", "model": "m", "runtime": "Fake API", "auth": "none"}
    _verify_run(tmp_path, monkeypatch, capsys, info)
    directory = tmp_path / "out"
    doc = analysis._report(directory / "verification.yaml")
    row = doc["results"][0]
    assert row["readiness"] == "blocked" and row["scheduled"] is True  # --test-all
    assert row["timing"]["started"] <= row["timing"]["finished"]
    assert doc["meta"]["model_phases"] == {}
    assert "1/1 scheduled findings started" in analysis.analyze(directory)


def test_shared_evidence_can_be_read_and_ambiguous_events_are_not_counted(tmp_path):
    rows = [_row(1, "T-1", "confirmed", 1), _row(2, "T-1", "inconclusive", 2)]
    rows[0]["observations"] = rows[1]["observations"] = ["PRIVATE"]
    _save(tmp_path, rows)
    (tmp_path / "agent-log.jsonl").write_text(json.dumps({"time": _stamp(4), "finding": "T-1", "refused": "PRIVATE"}))
    out = analysis.analyze(tmp_path)
    assert "overlapping variants" in out and "PRIVATE" not in out


def test_a_started_probe_can_end_not_attempted():
    from test_runner import _plan, _run

    from appsec_verifier.verify.probes import ProbeRegistry, ProbeResult

    class Probe:
        cls = "session"

        def run(self, ctx):
            return ProbeResult(verdict="not-attempted", limits_hit="safe-mode")

    registry = ProbeRegistry()
    registry.register(Probe())
    doc = _run([_plan("T-1", "session"), _plan("T-2", "xss")], registry)
    assert "timing" in doc["results"][0] and "timing" not in doc["results"][1]
    assert "1 write refused" in "\n".join(analysis._summary(doc["results"]))


def test_interrupted_and_missing_measurements(tmp_path):
    started = _row(1, "T-1", "inconclusive")
    started["rationale"] = "the run was interrupted while this finding was tested"
    pending = _row(2, "T-2", "not-attempted")
    pending["rationale"] = "not tested: the run was interrupted"
    _save(tmp_path, [started, pending], interrupted=True)
    out = analysis.analyze(tmp_path)
    assert "Stops by attempt  1 interrupted" in out and "Unstarted findings  1 interrupted" in out
    assert "1 missing durations" in out and "time unavailable" in out
    started["scheduled"] = False
    _save(tmp_path, [started])
    with pytest.raises(ValueError):
        analysis.analyze(tmp_path)
