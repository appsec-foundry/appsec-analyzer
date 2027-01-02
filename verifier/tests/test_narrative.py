"""The plain account of how each finding was verified (verify/narrative.py): read from the
action log, four lines, the agent's words kept apart and never used as proof."""

from __future__ import annotations

from pathlib import Path

import yaml

from appsec_verifier.verify import narrative
from appsec_verifier.verify.narrative import (
    load_passes,
    narrative_console,
    narrative_markdown,
)

FIXTURE = (Path(__file__).resolve().parent / "fixtures" / "full-run" / "juice-shop-20261209"
           / "verification")


def _t038():
    """The two T-038 results and their matching passes from the fixture, in order."""
    doc = yaml.safe_load((FIXTURE / "verification.yaml").read_text())
    passes = load_passes(FIXTURE / "agent-log.jsonl")["T-038"]
    rows = [r for r in doc["results"] if (r.get("finding_ref") or {}).get("id") == "T-038"]
    return rows, passes


def test_load_passes_splits_a_retried_finding_into_passes():
    passes = load_passes(FIXTURE / "agent-log.jsonl")
    assert len(passes["T-038"]) == 2                 # a QA follow-up restarted the test
    assert len(passes["T-008"]) == 1
    # Each pass starts at or below its predecessor's last step.
    first, second = passes["T-038"]
    assert [r.get("step") for r in first][:2] == [1, 2]
    assert [r.get("step") for r in second][:2] == [1, 2]


def test_load_passes_tolerates_a_truncated_last_line(tmp_path):
    log = tmp_path / "agent-log.jsonl"
    log.write_text(
        '{"finding": "T-1", "step": 1, "tool": "http_request", "control": "baseline #1",'
        ' "result": {"status": 200, "length": 10}}\n'
        '{"finding": "T-1", "step": 2, "tool": "experi'          # a cut-off final line
    )
    passes = load_passes(log)
    assert list(passes) == ["T-1"] and len(passes["T-1"]) == 1
    assert len(passes["T-1"][0]) == 1                # the broken line is skipped, not fatal


def test_load_passes_missing_file_is_empty(tmp_path):
    assert load_passes(tmp_path / "nope.jsonl") == {}


def test_markdown_has_four_lines_a_verdict_dot_and_a_fold():
    rows, passes = _t038()
    out = "\n".join(narrative_markdown(rows[1], passes[1], None))
    assert "**How the verification went**" in out
    for label in ("**Idea**", "**Test**", "**Result**", "**Verdict**"):
        assert label in out
    assert narrative._DOT["inconclusive"] in out     # the amber verdict marker (colour without CSS)
    assert "<details>" in out and "</details>" in out and "<summary>" in out


def test_markdown_keeps_the_agents_words_inside_the_fold_only():
    """Doctrine: the agent's words are shown, marked, and never outside a code fence
    (report.why_not_confirmed, "never from the model's words")."""
    rows, passes = _t038()
    lines = narrative_markdown(rows[1], passes[1], None)
    needle = "the agent said:"
    # Every line that quotes the agent must sit inside a fenced block.
    in_fence = False
    for line in lines:
        if line.strip().startswith("```"):
            in_fence = not in_fence
            continue
        if needle in line:
            assert in_fence, f"agent's words leaked outside the fence: {line!r}"
    assert any(needle in line for line in lines)      # and they are shown, not dropped


def test_console_returns_idea_test_result():
    rows, passes = _t038()
    pairs = narrative_console(rows[1], passes[1])
    assert [label for label, _ in pairs] == ["Idea", "Test", "Result"]
    assert all(text for _, text in pairs)


def test_console_and_markdown_are_empty_without_a_pass():
    assert narrative_console({"verdict": "inconclusive"}, None) == []
    assert narrative_markdown({"verdict": "inconclusive"}, [], None) == []


def test_plain_feedback_translates_the_citation_jargon():
    assert "cannot be the proof" in narrative._plain_feedback(
        "step 5 precedes every plan; cite the controls of declared experiments")
    assert "not a new request" in narrative._plain_feedback(
        "step 17 is not an answered request; cite only the experiments' requests (steps 5-14)")
    # An unknown reason falls back to report._plain / the raw text, never an error.
    assert narrative._plain_feedback("something new and unmapped") == "something new and unmapped"


def test_rejected_plan_and_source_only_do_not_imply_target_requests():
    for records in ([{"tool": "read_source"}],
                    [{"tool": "plan_test", "args": {"path": "/rejected"}, "result": {"error": "refused"}}]):
        result = {"class": "access-control", "verdict": "inconclusive"}
        for text in (str(narrative_console(result, records)), "\n".join(narrative_markdown(result, records))):
            assert "No HTTP request was recorded" in text
            assert "/rejected" not in text and "compared the answers" not in text


def test_narrative_uses_answered_controls_across_revisions_without_raw_values():
    result = {"class": "injection", "verdict": "inconclusive"}
    records = [{"tool": "plan_test", "args": {"kind": "boolean"}, "result": {"accepted": True}},
               {"tool": "http_request", "control": "true #1", "result": {"error": "refused"}},
               {"tool": "http_request", "control": "break secret #1", "result": {"status": 500}},
               {"tool": "http_request", "control": "balance secret #1", "result": {"status": 200}}]
    for text in (str(narrative_console(result, records)), "\n".join(narrative_markdown(result, records))):
        assert "2 HTTP responses" in text and "syntax-breaking and balanced inputs" in text
        assert "database" not in text and "always-true" not in text and "secret" not in text
        assert "without a recorded response: 1" in text
    assert "No HTTP response" in dict(narrative_console(result, records[:2]))["Test"]


def test_resumed_attempt_never_claims_an_answer_from_an_older_pass():
    old = {"time": "2026-01-02T03:04:05Z", "tool": "http_request", "result": {"status": 200}}
    current = {"time": "2026-01-02T03:04:10.123Z", "tool": "read_source"}
    passes = [[old], [current, {"time": "invalid", "tool": "http_request"}]]
    records = narrative.records_between(passes, "2026-01-02T03:04:10Z", "2026-01-02T03:04:11Z")
    assert records == [current]
    assert "No HTTP request" in dict(narrative_console({"verdict": "inconclusive"}, records))["Test"]
    assert narrative.records_between(passes, None, "bad") == []
