"""The tool that prepares and scores the experiment on inconclusive findings
(tests/tools/inconclusive_experiment.py). Offline: made-up records and the example run's files only."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest
import yaml

_ROOT = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("inconclusive_experiment",
                                               _ROOT / "tools" / "inconclusive_experiment.py")
exp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(exp)

EXAMPLE = _ROOT.parent / "examples" / "juice-shop" / "result"
OPEN = [f for f in exp.ORDER if f not in exp.CONTROLS]
SECRET_WORDS = ("RATIONALE", "QA-JUDGEMENT", "HYPOTHESIS", "ROLE-LABEL")


def _result(finding, verdict="inconclusive", rid="VF-900", digest="0" * 64, **fields):
    return {"result_id": rid, "finding_ref": {"id": finding, "cwe": "CWE-79", "title": "Stored XSS"},
            "class": "xss", "verdict": verdict, "confidence": "low", "rationale": "RATIONALE of the agent",
            "limits_hit": None, "proof": None, "technical_review": {"reason": "QA-JUDGEMENT"},
            "planning": [{"hypothesis": "HYPOTHESIS"}],
            "observations": ["RATIONALE again", "Derived request: GET /page, resolved. Reason: RATIONALE"],
            "evidence": [{"kind": "har", "path": f"evidence/{finding}-poc.har", "sha256": digest}],
            "poc": {"steps": [{"step": 2, "decisive": True,
                               "line": "http_request POST http://127.0.0.1:3000/api/x as account-1 → 201, 9 bytes"},
                              {"step": 3, "decisive": False,
                               "line": "browser_check GET /#/a?q=<img src=x> as anonymous → 200, 9 bytes, "
                                       "marker not executed, 4 requests"}],
                    "shown": [{"step": 2, "role_label": "ROLE-LABEL",
                               "request": 'POST /api/x HTTP/1.1\n\n{"name":"vrf01234567-a"}',
                               "response": 'HTTP/1.1 201 Created\n\n{"name":"vrf01234567-a"}'}]}, **fields}


def _confirmed(finding, **fields):
    return _result(finding, "confirmed", limits_hit="stagnation", proof={"checked": True, "steps": [2, 3]},
                   rationale="The controls met the proof; the test ended without a verdict (stopped: allowance used).",
                   **fields)


def _report(results):
    out = ["# Report\n"]
    for r in results:
        f = r["finding_ref"]["id"]
        why = "**What the test showed:** PROOF-TEXT" if r["proof"] else \
            "**Why not confirmed:** Agent's assessment: it needs a click."
        out.append(f'<a id="{f.lower()}"></a>\n#### {f} · Stored XSS\n\n| Result | In the assessment report |\n'
                   f"| --- | --- |\n| Undecided | [F-{f[2:]}](../juice-shop.html#{f.lower()}) |\n\n{why}\n\n"
                   f"**Requests**\n\n| Step |\n| --- |\n| 2 |\n\nfiles: `evidence/{f}-poc.har`\n")
    out.append("## Appendix: test details\n")
    out += [f'<a id="details-{r["finding_ref"]["id"].lower()}"></a>\n<details>\nQA-JUDGEMENT\n</details>\n'
            for r in results]
    return "\n".join(out)


def _build(**kwargs):
    reference = [_confirmed(f) if f in exp.CONTROLS else _result(f) for f in exp.ORDER]
    results = {"reference": (reference, _report(reference)), "december-22": ([], ""), "december-14": ([], "")}
    for run, rid in exp.HISTORICAL:
        results[run][0].append(_result("T-500", "not-reproducible", rid))
    rules = {run: {"requirements.md": f"rules of {run}"} for run in exp.RUNS}
    return exp.build(results, kwargs.pop("hars", {}), rules, seed=1, **kwargs)


def _cases(text):
    return text.split("\n## Case ")[1:]


def test_missing_har_files_stop_the_preparation_and_mark_a_trial_pack():
    with pytest.raises(exp.ExperimentError, match="no HAR file with the recorded SHA-256 for .*T-034"):
        _build()
    files = _build(allow_incomplete=True)
    for name in ("key-author/records.md", "reader-1/cases.md", "reader-2/cases.md", "reviewer-1/cases.md"):
        assert "Trial pack, not for the experiment" in files[name]


def test_reader_skill_alone_cannot_reach_the_margin():
    for reader in (1, 2):
        versions = [exp._version(f, reader) for f in OPEN]
        assert abs(versions.count("A") - versions.count("B")) == 1
        assert sorted(exp._version(f, reader) for f in exp.CONTROLS) == ["A", "B"]
    assert all({exp._version(f, 1), exp._version(f, 2)} == {"A", "B"} for f in exp.ORDER)
    for able in (1, 2):
        result = exp.score_readers(_scores(lambda reader, f, version, able=able: reader == able))
        assert abs(result["B minus A"]) < exp.MARGIN
        assert result["decision"].startswith("keep A")


def test_the_versions_differ_only_in_the_opening_summary():
    files = _build(allow_incomplete=True)
    for one, two, f in zip(_cases(files["reader-1/cases.md"]), _cases(files["reader-2/cases.md"]), exp.ORDER,
                           strict=True):
        a, b = (one, two) if exp._version(f, 1) == "A" else (two, one)
        assert a.partition("**Requests**")[2] == b.partition("**Requests**")[2]
        assert "| Why the test ended |" in b and "| Why the test ended |" not in a
        # A checked proof keeps the report's own statement in both versions.
        assert ("PROOF-TEXT" in b) == ("PROOF-TEXT" in a) == (f in exp.CONTROLS)


def test_the_summary_follows_the_record():
    r = _result("T-034")
    text = exp.summary_b(r, exp.exchanges(r, {}), "**Why not confirmed:** Agent's assessment: it needs a click.")
    assert "Inconclusive, low confidence." in text
    assert "The answer to step 2 contains the marked input it sent." in text
    assert "no execution of the marker (step 3)" in text
    assert "Agent's explanation, not checked: it needs a click." in text
    assert "The agent returned the verdict inconclusive. No limit is recorded." in text
    assert exp.why_ended(_confirmed("T-010")) == "The Verifier stopped the test. Recorded reason: allowance used."
    assert exp.why_ended(_result("T-082", rationale="stopped by limit: run time budget 9s exceeded")) == \
        "The Verifier stopped the test. Recorded reason: run time budget 9s exceeded."
    assert exp.why_ended(_result("T-001", rationale="", limits_hit="cost")).endswith("Recorded limit: cost.")
    assert exp.why_ended(_result("T-001", rationale="")) == "Reason unknown."
    assert exp.observation(r, []) == "No request was recorded."


def test_a_later_read_counts_only_when_it_returns_the_marked_input():
    write = {"step": 1, "tool": "http_request", "method": "POST", "status": "201, 9 bytes",
             "sent": json.dumps({"text": 'vrf01234567 "é"'}), "answer": "{}"}
    def read(step, answer):
        return {"step": step, "tool": "http_request", "method": "GET", "status": "200, 9 bytes", "sent": "",
                "answer": answer}
    text = exp.observation(_result("T-032"), [write, read(2, '{"text": ""}'),
                                              read(3, '{"text": "vrf01234567 \\"é\\""}'), read(4, None)])
    assert "The answer to step 1 does not contain all of the marked input it sent." in text
    assert "A later read returned that input (step 3)." in text


def test_reviewers_and_readers_do_not_see_what_is_hidden_from_them():
    files = _build(allow_incomplete=True)
    blinded = files["reviewer-1/cases.md"]
    assert blinded == files["reviewer-2/cases.md"]
    assert len(_cases(blinded)) == len(exp.ORDER) + len(exp.HISTORICAL)
    for word in (*SECRET_WORDS, *exp.VERDICTS, "decisive", "december", "PROOF-TEXT"):
        assert word not in blinded.lower() and word not in blinded, word
    assert "Preparation: Derived request: GET /page, resolved." in blinded
    for name in ("reader-1/cases.md", "reader-2/cases.md", "reviewer-1/cases.md"):
        for word in ("T-034", "F-034", "t-034", "127.0.0.1", "juice-shop"):
            assert word not in files[name], (name, word)
    assert not [n for n in files if n.startswith(("reader", "reviewer")) and ("score" in n or "agreed" in n)]


def test_a_body_comes_from_the_har_file_the_saved_result_names(tmp_path):
    har = next((EXAMPLE / "evidence").glob("T-004-*-poc.har"))
    results = yaml.safe_load((EXAMPLE / "verification.yaml").read_text(encoding="utf-8"))["results"]
    result = next(r for r in results if exp.har_digest(r) == hashlib.sha256(har.read_bytes()).hexdigest())
    rows = exp.exchanges(result, exp.har_index(EXAMPLE / "evidence"))
    assert rows and all(r["answer"] is not None for r in rows if r["tool"] == "http_request")
    changed = tmp_path / har.name
    changed.write_bytes(har.read_bytes() + b"\n")
    assert exp.har_digest(result) not in exp.har_index(tmp_path)


def _scores(right, **unsupported):
    return {f"reader-{n}": {f: {"version": exp._version(f, n),
                                **dict.fromkeys(exp.QUESTIONS, right(n, f, exp._version(f, n))),
                                "unsupported_conclusion": unsupported.get("where") == (f, exp._version(f, n))}
                            for f in exp.ORDER} for n in (1, 2)}


def test_version_b_goes_forward_only_under_all_three_conditions():
    def two_better(reader, f, version):
        return version == "B" or f not in OPEN[:2]
    result = exp.score_readers(_scores(two_better))
    assert result["fully correct"] == {"both": 7, "A only": 0, "B only": 2, "neither": 0}
    assert result["decision"].startswith("take B forward")
    assert exp.score_readers(_scores(two_better, where=("T-032", "A")))["decision"].startswith("take B")
    assert exp.score_readers(_scores(two_better, where=("T-032", "B")))["decision"].startswith("keep A")
    assert exp.score_readers(_scores(lambda r, f, v: v == "B" or f != "T-032"))["decision"].startswith("keep A")
    assert exp.score_readers(_scores(lambda r, f, v: (v == "B") != (f == "T-010")))["decision"].startswith("keep A")


def test_unfilled_scores_are_refused():
    scores = _scores(lambda *a: True)
    scores["reader-1"]["T-032"]["missing"] = None
    with pytest.raises(exp.ExperimentError, match="reader-1 T-032 missing"):
        exp.score_readers(scores)


def _reviews(*cases):
    agreed = {n: {"run": run, "finding": f"T-{n}", "result": f"VF-{n}", "verifier": verifier, "agreed": agreed,
                  "scope_matches": scope} for n, (run, verifier, _, _, agreed, scope) in enumerate(cases, 1)}
    sheets = [{n: {"label": c[i]} for n, c in enumerate(cases, 1)} for i in (2, 3)]
    return agreed, *sheets


def test_reviews_are_counted_per_verdict_and_history_stays_apart():
    ref = "reference"
    result = exp.score_reviews(*_reviews(
        (ref, "confirmed", "confirmed", "confirmed", None, None),
        (ref, "confirmed", "inconclusive", "inconclusive", None, None),
        (ref, "confirmed", "confirmed", "inconclusive", "unassessable", None),
        (ref, "inconclusive", "confirmed", "confirmed", None, None),
        ("december-14", "not-reproducible", "not-reproducible", "not-reproducible", None, True)))
    run = result["reference run"]
    assert run["supported confirmations"] == "1/2"
    assert run["undecided despite sufficient evidence"] == "1/1"
    assert run["supported not-reproducible"] == "unavailable"
    assert (run["unassessable"], run["definite result coverage"]) == (["T-3"], "3/4")
    assert result["initial disagreements"] == [3]
    assert [(c["finding"], c["label"], c["scope_matches"]) for c in result["historical cases"]] == \
        [("T-5", "not-reproducible", True)]


@pytest.mark.parametrize(("case", "message"), [
    (("reference", "confirmed", "confirmed", "inconclusive", None, None), "differ on case 1"),
    (("reference", "confirmed", None, None, None, None), "label None"),
    (("december-14", "not-reproducible", "not-reproducible", "not-reproducible", None, None), "scope_matches"),
])
def test_incomplete_reviews_are_refused(case, message):
    with pytest.raises(exp.ExperimentError, match=message):
        exp.score_reviews(*_reviews(case))


def test_prepare_never_overwrites_filled_sheets(tmp_path, capsys):
    (tmp_path / "answers.yaml").write_text("filled", encoding="utf-8")
    assert exp.main(["prepare", "--runs", str(tmp_path), "--output", str(tmp_path)]) == 1
    assert "not empty" in capsys.readouterr().err
