"""The analysis tool that gives each undecided variant of a run one cause and its step counts
(tests/tools/inconclusive_causes.py). Offline: it reads a run directory's files only."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import yaml

_ROOT = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("inconclusive_causes", _ROOT / "tools" / "inconclusive_causes.py")
causes = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(causes)

EXAMPLE = _ROOT.parent / "examples" / "juice-shop" / "result"


def _by_finding(rows):
    return {row["finding"]: row for row in rows}


def test_the_example_run_s_only_inconclusive_variant_is_a_stall_before_any_plan():
    rows = causes.classify(EXAMPLE)
    assert len(rows) == 1
    (row,) = rows
    assert (row["finding"], row["cause"], row["plan_at"]) == ("T-039", "stagnation", None)
    assert (row["decisions"], row["reads"], row["refused"]) == (5, 2, 3)
    assert row["group"].startswith("plan_test: the comparison sends one concrete GET")


def test_controls_the_verifier_sends_are_not_counted_as_decisions():
    rows = _by_finding(r for r in causes.classify(EXAMPLE, include_all=True) if r["logged"])
    # T-034: steps 1, 2, 3, 4, 12, 13, 25 and the verdict at 37; the 27 controls and experiment records between
    # them ran without a model decision, as did the template candidates.
    assert (rows["T-034"]["decisions"], rows["T-034"]["plan_at"], rows["T-034"]["refused"]) == (8, 4, 3)
    # T-058: QA asked after the first proof; of the steps after it, the refused request at step 9 served no proof,
    # the new plan at step 10 did, because the proof cites its controls.
    assert (rows["T-058"]["qa_rounds"], rows["T-058"]["qa_steps"], rows["T-058"]["qa_steps_unused"]) == (1, 4, 1)
    assert all(row["cause"] == "decided" for row in rows.values() if row["verdict"] == "confirmed")


def _record(finding, step, second, **fields):
    return {"time": f"2026-12-01T10:00:{second:02d}Z", "finding": finding, "step": step, **fields}


def _result(finding, variant, verdict, start, end, **fields):
    return {"finding_ref": {"id": finding, "variant": variant}, "class": "access-control", "verdict": verdict,
            "rationale": fields.pop("rationale", ""),
            "timing": {"started": f"2026-12-01T10:00:{start:02d}Z", "finished": f"2026-12-01T10:00:{end:02d}Z"},
            **fields}


def _run(tmp_path, records, results):
    (tmp_path / "agent-log.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    (tmp_path / "verification.yaml").write_text(yaml.safe_dump({"meta": {}, "results": results}), encoding="utf-8")
    return tmp_path


def test_each_undecided_variant_gets_one_cause_and_variants_of_a_finding_stay_apart(tmp_path):
    model = [{"usd": 0.1}]
    records = [
        # T-1 variant-a: three reads, a plan, two requests, then the step bound.
        *(_record("T-1", n, n, tool="read_source", args={}, result={}, model=model) for n in (1, 2, 3)),
        _record("T-1", 4, 4, tool="plan_test", args={}, result={"accepted": True}, model=model),
        _record("T-1", 5, 5, tool="http_request", args={}, result={"status": 200}, model=model, note="x"),
        _record("T-1", 6, 6, tool="http_request", args={}, result={"error": "refused"}, model=model, note="x"),
        _record("T-1", 6, 7, verdict="inconclusive", rationale="step budget exhausted", limits_hit="attempts"),
        _record("T-1", None, 8, tool="technical_review", result={}),
        # T-1 variant-b: reads and a refused step only, then the step bound.
        _record("T-1", 1, 20, tool="read_context", args={}, result={}, model=model),
        _record("T-1", 2, 21, tool="plan_test", args={}, result={"error": "invalid experiment declaration"},
                model=model),
        _record("T-1", 2, 22, verdict="inconclusive", rationale="step budget exhausted", limits_hit="attempts"),
        # T-2: a verdict the proof check refused twice, then the agent's own inconclusive verdict.
        _record("T-2", 1, 30, tool="plan_test", args={}, result={"accepted": True}, model=model),
        _record("T-2", 2, 31, tool="proof_feedback", result={"status": "insufficient"}, model=model),
        _record("T-2", 3, 32, tool="proof_feedback", result={"status": "insufficient"}, model=model),
        _record("T-2", 4, 33, verdict="inconclusive", rationale="no proof", limits_hit=None, model=model),
        # T-3: stopped at the finding's cost share.
        _record("T-3", 1, 40, tool="read_source", args={}, result={}, model=model),
        _record("T-3", 2, 41, stopped="finding-cost", reason="finding cost limit reached"),
    ]
    results = [
        _result("T-1", "variant-a", "inconclusive", 0, 9, limits_hit="attempts"),
        _result("T-1", "variant-b", "inconclusive", 19, 23, limits_hit="attempts"),
        _result("T-2", None, "inconclusive", 29, 34, limits_hit=None,
                proof={"checked": False, "missing": ["the other account's read"]}),
        _result("T-3", None, "inconclusive", 39, 42, limits_hit="finding-cost"),
        _result("T-4", None, "inconclusive", 50, 51, limits_hit=None,
                observations=["Model call failed: Claude CLI call failed: model_refused"]),
        _result("T-5", None, "confirmed", 52, 53, limits_hit=None),
        _result("T-6", None, "inconclusive", 54, 55, limits_hit=None,
                observations=["Model call failed: Claude CLI call failed: budget_exhausted (exit 1)"]),
    ]
    rows = causes.classify(_run(tmp_path, records, results))
    found = {(r["finding"], r["variant"]): r for r in rows}
    assert {key: row["cause"] for key, row in found.items()} == {
        ("T-1", "variant-a"): "attempts-with-plan", ("T-1", "variant-b"): "attempts-without-plan",
        ("T-2", None): "proof-rejected", ("T-3", None): "finding-cost", ("T-4", None): "model-refused",
        ("T-6", None): "run-limit"}
    a, b = found["T-1", "variant-a"], found["T-1", "variant-b"]
    assert (a["decisions"], a["plan_at"], a["reads_before_plan"], a["refused"]) == (6, 4, 3, 1)
    assert (b["decisions"], b["plan_at"], b["reads"], b["refused"]) == (2, None, 1, 1)
    assert found["T-2", None]["proof_feedback"] == 2 and found["T-4", None]["logged"] is False
    assert a["usd"] == 0.6 and a["variants_of_finding"] == 2


def test_the_summary_names_each_cause_once(tmp_path, capsys):
    records = [_record("T-1", 1, 1, tool="read_source", args={}, result={}),
               _record("T-1", 1, 2, verdict="inconclusive", rationale="", limits_hit="attempts")]
    run = _run(tmp_path, records, [_result("T-1", None, "inconclusive", 0, 3, limits_hit="attempts")])
    assert causes.main([str(run)]) == 0
    out = capsys.readouterr().out
    assert "Undecided variants: 1" in out and out.count("| attempts-without-plan | 1 |") == 1


def test_a_stopped_run_without_a_report_is_read_from_the_action_log_alone(tmp_path):
    records = [
        _record("T-1", 1, 0, tool="read_source", note="n", model=[{"usd": 0.1}]),
        _record("T-1", 2, 1, verdict="confirmed", rationale="ok", limits_hit=None),
        _record("T-2", 1, 2, tool="plan_test", args={"variant": "v2"}, result={"accepted": True}, note="n"),
        _record("T-2", 2, 3, stopped="finding-cost", reason="per-finding spend cap reached"),
        _record("T-3", 1, 4, tool="search_source", note="n"),
    ]
    (tmp_path / "agent-log.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    rows = _by_finding(causes.classify(tmp_path, include_all=True))
    assert rows["T-1"]["cause"] == "decided"
    assert (rows["T-2"]["variant"], rows["T-2"]["cause"], rows["T-2"]["plan_at"]) == ("v2", "finding-cost", 1)
    assert (rows["T-3"]["verdict"], rows["T-3"]["cause"], rows["T-3"]["reads"]) == ("aborted", "aborted", 1)
