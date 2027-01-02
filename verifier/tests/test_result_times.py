"""Resumed reports preserve when each result was tested (VER-037)."""

from __future__ import annotations

import copy
from datetime import datetime, timezone

from test_runner import _plan, _run

from appsec_verifier.verify.probes import ProbeRegistry, ProbeResult
from appsec_verifier.verify.report import build_annotations, merge_reports, to_markdown

OLD = "2026-11-01T10:00:00Z"
NEW = "2026-11-09T12:00:00Z"


def report(time, rows):
    return {"meta": {"generated": time}, "results": rows}


def row(fid, time=None):
    result = {"result_id": "VF-001", "finding_ref": {"id": fid}, "verdict": "confirmed"}
    if time:
        result["timing"] = {"started": time, "finished": time}
    return result


def exported(doc):
    return {a["finding_id"]: a["verified_at"]
            for a in build_annotations(doc, verification_report="verification.yaml")["annotations"]}


def test_resume_preserves_test_times_and_updates_only_retested_findings():
    old = report(OLD, [row("T-1", OLD), row("T-2", OLD)])
    before = copy.deepcopy(old)
    merged = merge_reports(old, report(NEW, [row("T-2", NEW)]))
    assert exported(merged) == {"T-1": OLD, "T-2": NEW}
    assert old == before
    markdown = to_markdown(merged)
    assert "Tested" in markdown and "2026-11-01" in markdown and "2026-11-09" in markdown


def test_legacy_fallback_remains_the_original_report_time_across_multiple_merges():
    old = report(OLD, [row("T-1")])
    merged = merge_reports(old, report(NEW, [row("T-2", NEW)]))
    merged = merge_reports(merged, report("2026-11-10T12:00:00Z", []))
    assert exported(merged) == {"T-1": OLD, "T-2": NEW}
    assert "Original report" in to_markdown(merged)
    assert "timing" not in merged["results"][0]  # do not invent a precise test time for old results


def test_runner_keeps_actual_test_times_after_evidence_review():
    class Probe:
        cls = "xss"

        def run(self, ctx):
            return ProbeResult("inconclusive", rationale="offline fixture")

    before = datetime.now(timezone.utc)
    doc = _run([_plan("T-1", "xss"), _plan("T-2", "unsupported")],
               registry=ProbeRegistry({"xss": Probe()}))
    after = datetime.now(timezone.utc)
    timing = doc["results"][0]["timing"]
    started, finished = [datetime.fromisoformat(timing[k].replace("Z", "+00:00")) for k in ("started", "finished")]
    assert before <= started <= finished <= after
    assert "timing" not in doc["results"][1]
    assert exported(doc)["T-1"] == timing["finished"]


def test_resumed_build_is_bound_to_each_result_including_legacy_reports():
    old = report(OLD, [row("T-1"), row("T-2")])
    old["meta"]["target"] = {"detected_build": "build-A", "build_match": "mismatch"}
    new = report(NEW, [row("T-2")])
    new["meta"]["target"] = {"detected_build": "build-B", "build_match": "match"}
    merged = merge_reports(old, new)
    annotations = build_annotations(merged, verification_report="verification.yaml")["annotations"]
    assert [(a["retained"], a["tested_build"]["detected_build"]) for a in annotations] == [
        (True, "build-A"), (False, "build-B")]
    assert "Previous run · build-A" in to_markdown(merged)
    assert merge_reports(merged, new)["results"][0]["tested_build"] == old["meta"]["target"]
    old["meta"]["previous_generated"] = OLD  # legacy aggregate with no reliable per-row attribution
    assert merge_reports(old, new)["results"][0]["tested_build"] == {"detected_build": None, "build_match": "unknown"}


def test_unattempted_results_have_no_test_time_in_either_annotation():
    from appsec_verifier.verify.report import annotate_assessment

    skipped = {**row("T-1", OLD), "verdict": "not-attempted", "source_generated": OLD}
    doc = report(NEW, [skipped, row("T-2", NEW)])
    assert exported(doc) == {"T-1": None, "T-2": NEW}
    ann = annotate_assessment({"threats": [{"id": "T-1"}, {"id": "T-2"}]}, doc, verification_report="v")
    assert [t["dynamic_verification"]["verified_at"] for t in ann["threats"]] == [None, NEW]
    assert ann["dynamic_verification"]["generated"] == NEW
