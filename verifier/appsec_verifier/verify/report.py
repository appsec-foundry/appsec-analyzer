"""Serialize a verification run: the standalone report (verification.yaml +
verification.md, VER-020), the AppSec Analyzer re-ingest export (VER-021), and
an additive annotation of a copy of the assessment (VER-027) with the rating
after verification (VER-039, verify/rating.py). A finding shown without exploit (VER-066) has the colour of a
confirmed one and is counted apart, only a confirmed one in bold. The Analyzer's Markdown and HTML
reports with the results are verify/annotated_report.py (VER-038).

verification.md opens with a summary (VER-020, VER-039, VER-072, VER-076, VER-081): the tested findings by
category (VER-026), each category headed with how many of its findings it
confirmed, linked to their entries, with result, rating and what the test
showed, and the findings not tested with what the run lacked (VER-024). The
entries follow under the same categories. Results and severities
carry colours, the severities as in AppSec Analyzer's report. A tested
finding's entry leads with a card of result, rating, weakness and a link to the
finding in the Analyzer's report, then what the checked proof showed (built
from the cited steps, never from the model's words) or why it is not
confirmed, its requests and its proof of concept (VER-034): the decisive steps
as HTTP excerpts in code fences that target content cannot close, and its
screenshots (VER-035). A collapsed appendix holds the test plan, the test
agent's own text, technical QA (VER-046) and evidence review (VER-042). Recorded responses and
screenshots can show target data; the report says so and the export never
references them (VER-022).

Reports and an annotated assessment are written through a temporary file and a
rename, so an interrupted write leaves the old file or the new one, never a
cut-off one. A report read back for `--resume` or `export` is checked against
schemas/verification.schema.yaml first. Resuming preserves each result's test
time; legacy results retain their original report time as a fallback (VER-037).
"""

from __future__ import annotations

import html
import os
import re
from collections import Counter
from dataclasses import replace
from pathlib import Path
from urllib.parse import quote

import yaml

from ..loader import load_verifiable_cwes
from ..local_time import local_time
from ..locations import by_location, located, location_results, part, tested_text
from ..planning import category, category_name
from ..static_evidence import (
    ATTRIBUTION,
    CODE_STANDS,
    CONTRADICTED_IN_CODE,
    CONTRADICTED_LABEL,
    IN_CODE,
    NO_RESULT,
    WEAKNESS_IN_CODE,
    WEAKNESS_LABEL,
    contradicted_no_result,
    contradiction,
    left_out,
    no_runtime_result,
    note_static_evidence,
    review_reason,
    weakness_no_result,
)
from ..static_evidence import LABEL as IN_CODE_LABEL
from ..verification_context import _is_auth_header
from ..version_info import resource_root
from .annotation_context import annotation_context, context_counts
from .poc import ROLE_TITLES, TARGET_DATA_NOTE
from .presentation import COMPOSED_NOTE
from .probes import proof_shown
from .supporting import ALTERNATIVE, LABEL, MISSING, OBSERVED, SUPPORTING

# VER-013: each verdict as the console, the reports and the images name it, led by whether the weakness is verified;
# the stored values (verification.yaml, the Analyzer's annotations) keep their names.
_VERDICT_LABEL = {
    "confirmed": "verified",
    "shown-without-exploit": "verified without exploit",
    "not-reproducible": "not verified: not reproduced",
    "blocked-by-control": "not verified: blocked by a control",
    IN_CODE: IN_CODE_LABEL,
    WEAKNESS_IN_CODE: WEAKNESS_LABEL,
    CONTRADICTED_IN_CODE: CONTRADICTED_LABEL,
    SUPPORTING: LABEL,
    "inconclusive": "undecided",
    "not-attempted": "not attempted",
}
VERIFIED_VERDICTS = ("confirmed", "shown-without-exploit")
# Opens the summary of every report, for readers who do not know that the findings come from the source code.
HOW_TESTED = ("AppSec Analyzer reported these findings from the source code. AppSec Verifier then tested those it "
              "could in the running application. A finding that is not verified can still be a real weakness.")


# Verdicts a resumed run keeps; a finding with any other result is tested again.
VERIFIED = ("confirmed", "shown-without-exploit", "not-reproducible", "blocked-by-control")
# Run-wide limits: a finding stopped by one, or not tested because of one, was cut off with the run.
RUN_LIMITS = ("requests", "cost", "time", "calls", "window")
# Reports read back are plain data; libyaml's safe loader reads them about nine times faster where it is built in,
# which matters when a run reads earlier runs' reports (VER-068).
_SAFE_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def resume_problems(existing: dict, assessment_sha256: str | None, target: str) -> list[str]:
    """Why a run cannot continue `existing`: it must come from the same assessment,
    unchanged, and the same target, so the merged report describes one test."""
    meta = existing.get("meta") or {}
    problems = []
    if not assessment_sha256 or meta.get("source_assessment_sha256") != assessment_sha256:
        problems.append("it was written for another assessment, or the assessment has changed since")
    if (meta.get("target") or {}).get("base_url") != target:
        problems.append("it was written for another target")
    return problems


def verified_findings(existing: dict) -> set[str]:
    """The findings a resumed run keeps: those with a definite verdict."""
    return {r["finding_ref"]["id"] for r in existing.get("results") or [] if r.get("verdict") in VERIFIED
            and (r.get("proof") or {}).get("checked") is True and (r.get("proof") or {}).get("contract") == 2}


def checked_verdict(r: dict) -> bool:
    """A definite verdict whose proof the code checked under the current contract (3); an access-control
    confirmation also needs its recorded independent restriction. --resume keeps such a result (VER-037), and a
    confirmation of this kind is the only one a later run starts from (VER-068)."""
    proof = r.get("proof") or {}
    return (r.get("verdict") in VERIFIED and proof.get("checked") is True and proof.get("contract") == 3
            and (r.get("class") != "access-control" or r.get("verdict") != "confirmed"
                 or bool(proof.get("access_restriction"))))


def remaining_variants(plans, existing):
    """Old aggregate results never invent coverage for a named variant or location. A location one variant confirmed
    is done: its other variants are not taken up again (VER-026); other locations of the finding are (VER-082)."""
    from ..planning import expand_variants

    checked: dict[str, list[dict]] = {}
    for r in existing.get("results", []):
        if checked_verdict(r):
            checked.setdefault(r["finding_ref"]["id"], []).append(r)
    expanded = expand_variants(plans)
    completed = {id(p): [r for r in checked.get(p.id, []) if _covers(r["finding_ref"], p)] for p in expanded}
    confirmed = {(p.id, p.location) for p in expanded
                 if any(r.get("verdict") == "confirmed" for r in (completed[id(p)] if p.location else
                                                                  checked.get(p.id, [])))}
    return [p for p in expanded if not completed[id(p)] and (p.id, p.location) not in confirmed]


def _covers(ref: dict, plan) -> bool:
    """Whether a result is that of `plan`. One saved without a location, before VER-082, is the result of the
    location or declared variant it tested and of no other."""
    from ..planning import variant_key

    if ref.get("location") or not plan.location:
        return ref.get("variant_digest") == plan.variant_digest
    if plan.variant_id:
        variant = plan.verification_context["variants"][0]
        return ref.get("variant_digest") == variant_key(replace(plan, location=None), variant)
    return not ref.get("variant_digest") and ref.get("instance") == plan.location


def _superseded(row: dict, new: list[dict]) -> bool:
    """Whether a result saved without a location has a new result for the location it tested (VER-082)."""
    ref = row.get("finding_ref") or {}
    if ref.get("location"):
        return False
    return any(n.get("id") == ref.get("id") and n.get("location") and (
        n.get("variant") == ref["variant"] if ref.get("variant") else n["location"] == ref.get("instance"))
        for n in (r.get("finding_ref") or {} for r in new))


def _tested_build(row, meta):
    if "tested_build" in row:
        return row["tested_build"]
    # An older merged file may already have lost the original target metadata.
    target = {} if meta.get("previous_generated") else meta.get("target") or {}
    return {"detected_build": target.get("detected_build"), "build_match": target.get("build_match") or "unknown"}


def merge_reports(existing: dict, new: dict) -> dict:
    """Continue a prior report with a new run's results (VER-027, `--resume`): a
    finding tested again replaces its earlier result; findings not re-tested are
    kept. Result ids are renumbered and the summary recomputed. Meta comes from
    the new run; the earlier generated time is kept as `previous_generated`.
    Each result retains its source report time for legacy timestamp fallback (VER-037)."""
    by_id: dict[str, dict] = {}
    order: list[str] = []
    rows = [dict(r, source_generated=r.get("source_generated", doc["meta"].get("generated")),
                 tested_build=_tested_build(r, doc["meta"]), retained=retained)
            for doc, retained in ((existing, True), (new, False)) for r in doc.get("results") or []
            if not (retained and _superseded(r, new.get("results") or []))]
    for r in rows:
        ref = r.get("finding_ref", {})
        key = (ref.get("id") or r.get("result_id"), ref.get("variant_digest") or
               (r.get("proof") or {}).get("variant"))
        if key not in by_id:
            order.append(key)
        by_id[key] = r
    merged = []
    for i, key in enumerate(order, start=1):
        r = dict(by_id[key])
        r["result_id"] = f"VF-{i:03d}"
        merged.append(r)
    tally = {"confirmed": 0, "shown_without_exploit": 0, "not_reproducible": 0, "blocked": 0, "inconclusive": 0,
             "not_attempted": 0}
    _key = {"confirmed": "confirmed", "shown-without-exploit": "shown_without_exploit",
            "not-reproducible": "not_reproducible", "blocked-by-control": "blocked", "inconclusive": "inconclusive",
            "not-attempted": "not_attempted"}
    for r in merged:
        tally[_key[r["verdict"]]] += 1
    tally["total"] = len(merged)
    meta = dict(new["meta"])
    meta["summary"] = tally
    meta["previous_generated"] = existing.get("meta", {}).get("generated")
    return {"meta": meta, "results": merged}


_MAX_ERRORS = 5


def read_report(path: Path) -> tuple[dict | None, list[str]]:
    """An earlier verification.yaml, or why it cannot be used. The messages name
    the place and the rule, never a value from the file."""
    from jsonschema.validators import validator_for

    from ..loader import _rule

    try:
        with open(path, encoding="utf-8") as fh:
            doc = yaml.load(fh, Loader=_SAFE_LOADER)
    except (OSError, yaml.YAMLError) as exc:
        return None, [f"cannot read it: {type(exc).__name__}"]
    if not isinstance(doc, dict):
        return None, ["it is not a verification report (no mapping at the top level)"]
    with open(resource_root() / "schemas" / "verification.schema.yaml", encoding="utf-8") as fh:
        schema = yaml.safe_load(fh)
    found = sorted(validator_for(schema)(schema).iter_errors(doc), key=lambda e: list(map(str, e.absolute_path)))
    errors = [f"{'/'.join(map(str, e.absolute_path)) or 'file'}: {_rule(e)}" for e in found]
    if errors:
        return None, errors[:_MAX_ERRORS] + ([f"… {len(errors) - _MAX_ERRORS} more"]
                                             if len(errors) > _MAX_ERRORS else [])
    return doc, []


def write_text_atomically(path: Path, text: str) -> None:
    """Atomically replace a regular report while preserving existing permissions."""
    from ..output_files import write_output

    write_output(path, text.encode("utf-8"), preserve_mode=True)


def write_reports(doc: dict, out_dir: Path, assessment: dict | None = None, *, effort=None) -> dict:
    """Write verification.yaml, verification.html + verification.md (+ an empty evidence/ dir) into
    out_dir. With `assessment`, the report shows each finding's rating before and
    after verification (VER-039). Returns the written paths."""
    from .html_report import to_html

    out_dir = Path(out_dir)
    (out_dir / "evidence").mkdir(parents=True, exist_ok=True)
    yaml_path = out_dir / "verification.yaml"
    md_path, html_path = out_dir / "verification.md", out_dir / "verification.html"
    analyzer_report = _analyzer_report(doc, out_dir)
    from .narrative import load_passes

    narratives = load_passes(out_dir / "agent-log.jsonl")
    # The results come first: an error while the report is rendered must not lose them (VER-020).
    write_text_atomically(yaml_path, yaml.safe_dump(doc, sort_keys=False, allow_unicode=True))
    try:
        markdown = to_markdown(doc, assessment, analyzer_report=analyzer_report, narratives=narratives,
                               effort=effort)
        html = to_html(markdown, out_dir, analyzer_report)
    except Exception:
        for stale in (md_path, html_path):      # an earlier run's report does not show these results
            stale.unlink(missing_ok=True)
        raise
    write_text_atomically(md_path, markdown)
    write_text_atomically(html_path, html)
    return {"yaml": yaml_path, "md": md_path, "html": html_path, "evidence": out_dir / "evidence"}


def _analyzer_report(doc: dict, out_dir: Path) -> str | None:
    """The link from out_dir to the Analyzer's report, found as for the annotated report (VER-038): the
    assessment's name with .html, next to it, not a symlink, the Analyzer's report for reading; with .md when there
    is no HTML report. None when there is neither."""
    source = doc["meta"].get("source_assessment")
    if not source:
        return None
    for suffix in (".html", ".md"):
        report = Path(str(source)).with_suffix(suffix)
        if not report.is_symlink() and report.is_file():
            relative = os.path.relpath(os.path.abspath(report), os.path.abspath(out_dir))
            return quote(Path(relative).as_posix())
    return None


_ORDER = ("confirmed", "shown-without-exploit", IN_CODE, WEAKNESS_IN_CODE, SUPPORTING, "blocked-by-control",
          "not-reproducible", "inconclusive", CONTRADICTED_IN_CODE, "not-attempted")
_LABEL = {**_VERDICT_LABEL, "not-attempted": "not tested"}
# Colours as AppSec Analyzer's report shows them: its severity badges (scripts/renderers/compact_tables.py,
# BADGES), and for the result of a test a square, so that a result never reads as a severity.
_SEVERITY_BADGE = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "informational": "⚪", "info": "⚪"}
# By what a result asks of the reader (VER-013): red a verified weakness to fix, yellow an undecided one to check or
# test again, grey one the tested requests did not verify. A finding shown without exploit takes the colour of a
# confirmed one, the label alone tells them apart, and only a confirmed one is set in bold (VER-066). Blue what only
# the static analysis confirmed (VER-081): neither verified at runtime nor open. White a finding the static analysis
# showed as a weakness only, where the runtime test gave no result: the weakness stands, its exploitability is open.
# Purple a finding the Analyzer's code review contradicts, where the runtime test gave no result either.
_RESULT_BADGE = {"confirmed": "🟥", "shown-without-exploit": "🟥", "blocked-by-control": "⬜", "not-reproducible": "⬜",
                 IN_CODE: "🟦", WEAKNESS_IN_CODE: "⚪", CONTRADICTED_IN_CODE: "🟪", SUPPORTING: "🟧",
                 "inconclusive": "🟨", "not-attempted": "▫"}
_LEGEND = ("🟥 verified, also without exploit · 🟧 undecided with supporting evidence · 🟨 undecided · "
           "⬜ not verified: the tested requests did not show the "
           "weakness, which does not mean it is absent · ▫ not tested. Severity as in the assessment: 🔴 Critical, "
           "🟠 High, 🟡 Medium, 🟢 Low.")
_IN_CODE_LEGEND = ("🟦 confirmed in code by the static analysis of AppSec Analyzer, without a result of the runtime "
                   "test · ")
_WEAKNESS_LEGEND = ("⚪ weakness only in the static analysis of AppSec Analyzer, without a result of the runtime "
                    "test; its exploitability stays open · ")
_CONTRADICTED_LEGEND = ("🟪 contradicted in code by the code review of AppSec Analyzer, without a result of the "
                        "runtime test, which does not mean the weakness is absent · ")
_CLASS = {"xss": "XSS", "ssrf": "SSRF", "access-control": "access control", "open-redirect": "open redirect",
          "path-traversal": "path traversal"}
_MAX_STEP_ROWS = 15
# A verdict the proof check lowered names its reason before the agent's claim (agent/proof.py, _downgrade).
_MODEL_CALL_FAILED = "Model call failed: "     # agent/loop.py MODEL_CALL_FAILED: the code's own observation (VER-024)
_EXPERIMENT_NO_PROOF = "Experiment without proof: "   # agent/loop.py EXPERIMENT_NO_PROOF, likewise the code's own
_EXPERIMENT_HELD = "Experiment proof held: "          # agent/loop.py EXPERIMENT_HELD, likewise the code's own
# Refusals only agent/proof.py's check of a negative injection verdict gives, for saved results that lack `claimed`.
_NEGATIVE_REFUSAL = re.compile(r"cite only the experiments' requests|precedes every plan; cite the controls of "
                               r"declared experiments|has no checked negative form")
_PREREQUISITE_MISSING = re.compile(r"Runtime prerequisite (.+): not-observed \(recorded steps")   # agent/loop.py
_LOWERED = re.compile(r"indicative, not (?:proven|executed): (.*?)\. Agent's claim:", re.S)
# A recorded step (verify/poc.py, _line): tool, method, URL or opened page, identity and answer.
_STEP = re.compile(r"(\S+) (\S+) (.+) as (\S+) → (.*)", re.S)
# Why a finding was not tested (cli._blocker, loader.classify, verify/runner.py), said as what the run lacks.
_NOT_TESTED = (
    (r"no supported proof method for (.+)", r"no test method for \1"),
    (r"no read request to run controls on, and no injection_inputs entry",
     "needs a read request, or an injection_inputs entry in a scope file"),
    (r"the proof repeats each control, and every request the assessment names writes",
     "needs a read request: the injection proof repeats requests and never repeats a write"),
    (r"the assessment names no request for this finding.*", "needs a request: the assessment names none"),
    (r"no marker_file in the scope", "needs a marker file on the target: marker_file in a scope file"),
    (r"no callback in the scope", "needs a callback listener: callback in a scope file"),
    (r"no proof browser.*", "needs the proof browser: Playwright and Google Chrome"),
    (r"no test identity.*", "needs test accounts: --identities"),
    (r"safe mode; without a declared test resource.*",
     "needs --allow-intrusive: the Verifier would create its own test record"),
    (r"safe mode; every request the source registers for its handlers writes",
     "needs --allow-intrusive: every request the source registers for its handlers writes"),
    (r"safe mode; the finding needs (.+), which this run does not send.*",      # refused during the test (VER-052)
     r"needs --allow-intrusive: its test needs \1"),
    (r"safe mode;.*", "needs --allow-intrusive: every request it names writes"),
    (r"no declared test resource, and neither.*",
     "needs a test resource (test_resources), two test accounts with --allow-intrusive, or a privileged account"),
    (r"a declared test resource names roles unavailable in this run", "needs the accounts its test resource names"),
    (r"no write request that creates a record.*", "needs a request that creates a test record; the finding names none"),
    (r"no GET request to read with, and no write request that changes the record",
     "needs a request that reads or changes the record; the finding names none"),
    (r"no GET request to read with", "needs a request that reads the record; the finding names none"),
    (r"no operator-identified session cookie.*", "needs the session cookie to check: session_checks in a scope file"),
    (r"declared variants need unavailable capabilities: (.+)", r"needs a capability the Verifier lacks: \1"),
)


def _inline(value, limit: int = 300, *, cell: bool = False) -> str:
    """Text from the assessment, the model or the target on one line of Markdown: no line break or HTML, and
    in a table `cell` no column separator."""
    text = " ".join(str("" if value is None else value).split())[:limit].replace("<", "&lt;").replace(">", "&gt;")
    return text.replace("|", "\\|") if cell else text


def _sentence(value, limit: int = 600) -> str:
    text = _inline(value, limit)
    return text if text.endswith((".", "!", "?")) else text + "."


def _code(value, limit: int = 90, *, cell: bool = False) -> str:
    """A request or path in a code span, shortened; as plain text where a backtick would end the span."""
    text = " ".join(str(value or "").split())
    text = text if len(text) <= limit else text[:limit - 1] + "…"
    if "`" in text:
        return _inline(text, cell=cell)
    return "`" + (text.replace("|", "\\|") if cell else text) + "`"


def _first_sentence(value, limit: int = 240) -> str:
    """The first sentence of a model's text, one line, for a list of issues in a code fence."""
    text = " ".join(str(value or "").split())
    text = re.split(r"(?<=[.!?])\s", text, maxsplit=1)[0]
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _when(value) -> str:
    """A recorded time in this system's time zone, to the minute, as the Analyzer's report shows times."""
    return local_time(value) or " ".join(str(value or "").split())[:300]


def _anchor(finding_id) -> str:
    return re.sub(r"[^a-z0-9_-]", "", str(finding_id or "").lower())


def _overall(rows: list[dict]) -> str:
    """One verdict for a finding's results: theirs when they agree, confirmed when a variant was, else shown without
    exploit when a variant was (VER-066), else inconclusive."""
    verdicts = {r["verdict"] for r in rows}
    if len(verdicts) == 1:
        return verdicts.pop()
    return next((v for v in ("confirmed", "shown-without-exploit") if v in verdicts), "inconclusive")


def _display_group(rows: list[dict]) -> str:
    """VER-076, VER-081. Only split undecided findings, never affect ratings, exports or checked variants. What the
    code shows leads; supporting runtime evidence stays below it."""
    verdict = _overall(rows)
    if verdict == "inconclusive":
        if any(map(no_runtime_result, rows)):
            return IN_CODE
        if any(map(weakness_no_result, rows)):
            return WEAKNESS_IN_CODE
        if any(map(contradicted_no_result, rows)):
            return CONTRADICTED_IN_CODE
        if any(map(_has_support, rows)):
            return SUPPORTING
    return verdict


def _has_support(row: dict) -> bool:
    """VER-076. A row without a result that carries supporting runtime evidence."""
    return row["verdict"] == "inconclusive" and bool(row.get("supporting_evidence"))


def _no_result_text(rows: list[dict], threats: dict | None = None) -> str:
    """VER-081. The runtime test's secondary note on a finding confirmed in code: no result, and why."""
    why = next((w for r in rows if r["verdict"] == "inconclusive"
                and (w := why_not_confirmed(r, _declared_variant(r, threats or {})))), "")
    if len({r["verdict"] for r in rows}) > 1:
        why = f"The {'locations' if located(rows) else 'variants'} gave different results. " + why
    return _sentence(f"{NO_RESULT}. {why[:1].upper()}{why[1:]}".strip())


def _lead(rows: list[dict]) -> dict:
    """The row behind the overall verdict. A mixed undecided verdict may have no such row."""
    verdict = _overall(rows)
    return next((row for row in rows if row["verdict"] == verdict), {})


def _evidence_reviews(rows):
    """The runner copies a shared review to every sibling. A resumed run can have distinct reviews."""
    reviews = []
    for row in rows:
        review = row.get("evidence_review")
        if review and review not in reviews:
            reviews.append(review)
    return reviews


def review_flags(rows: list[dict]) -> list[str]:
    """VER-042, VER-046. Fixed labels only, shared by the console and readable reports."""
    flags = []
    technical = [r.get("technical_review") or {} for r in rows]
    if any(t.get("status") == "needs-attention" or t.get("issues") for t in technical):
        flags.append("Technical QA needs attention")
    if any(t.get("status") == "stopped" for t in technical):
        flags.append("Technical QA stopped")
    return flags + _evidence_flags(rows)


def _evidence_flags(rows: list[dict]) -> list[str]:
    flags = []
    reviews = _evidence_reviews(rows)
    issues = sum(len(r.get("issues") or []) for r in reviews)
    if issues:
        flags.append(f"{issues} open evidence issue" + ("s" if issues != 1 else ""))
    elif any(r["status"] == "needs-attention" for r in reviews):
        flags.append("Evidence review needs attention")
    if any(r["status"] == "stopped" for r in reviews):
        flags.append("Evidence review stopped")
    return flags


def _supporting_lines(row: dict) -> list[str]:
    if not _has_support(row):
        return []
    steps = ", ".join(map(str, row["supporting_evidence"]["steps"]))
    return ["", f"**Observed (steps {steps})** {OBSERVED}", "", f"**Missing evidence** {MISSING}",
            "", f"**Alternative explanation** {ALTERNATIVE}"]


def _rank(rows: list[dict]) -> int:
    verdict = _display_group(rows)
    return _ORDER.index(verdict) if verdict in _ORDER else len(_ORDER)


def _category(r: dict, catalog: dict) -> str:
    """A result's category (VER-026), as the run ordered it: its class, for injection the technique its CWE has in
    the catalog (loader.load_verifiable_cwes)."""
    cwe = str((r.get("finding_ref") or {}).get("cwe") or "").strip().upper()
    return category(r.get("class"), (catalog.get(cwe) or {}).get("technique"))


def _severity(value) -> str:
    """`🟠 High` with the Analyzer's colour, or – when unknown."""
    text = _inline(value, 40, cell=True)
    badge = _SEVERITY_BADGE.get(text.lower())
    return f"{badge} {text.capitalize()}" if badge else (text or "–")


def _severity_of(threat: dict | None) -> str | None:
    threat = threat or {}
    return threat.get("effective_severity") or threat.get("risk") or threat.get("severity")


def _rating_text(rating: dict | None, threat: dict | None = None, *, unchanged: bool = False) -> str:
    """`🟠 High`, with `unchanged` `🟠 High, unchanged`, and `**🟠 High → 🔴 Critical**` for a change (VER-039); for
    a finding not tested the Analyzer's severity alone, or – when unknown."""
    if rating is None:
        return _severity(_severity_of(threat))
    before, after = (_severity(rating[k].get("severity")) for k in ("analyzer", "after_verification"))
    if rating["changed"]:
        return f"**{before} → {after}**"
    return f"{before}, unchanged" if unchanged else before


def _display_id(finding_id) -> str:
    """The id a reader sees in the Analyzer's report: T-NNN appears there as F-NNN, as AppSec Analyzer's
    display_id (scripts/_severity_rollup.py) renders it; other ids stay as they are."""
    return re.sub(r"^T-(\d+)$", r"F-\1", str(finding_id or ""))


def _step_line(step: dict) -> str:
    """A recorded step without the target's origin and the name of the HTTP tool. The line carries a URL the
    model chose, so it is only ever shown in a code fence."""
    tool, _, rest = str(step["line"]).partition(" ")
    rest = re.sub(r"^(\S+ )[a-z][a-z0-9+.-]*://[^/\s]+", r"\1", rest, count=1)   # METHOD scheme://host/path
    name = {"http_request": "", "browser_check": "browser "}.get(tool, tool + " ")
    return f"step {step['step']}: {name}{rest}"


def _steps(r: dict) -> list[dict]:
    """A result's recorded steps (verify/poc.py), with method, path, identity and answer where the line has them."""
    out = []
    for s in (r.get("poc") or {}).get("steps") or []:
        line = str(s.get("line") or "")
        m = _STEP.fullmatch(line)
        tool, method, url, role, answer = m.groups() if m else ("", "", "", "", "")
        status = re.match(r"\d{3}\b", answer)
        path = re.sub(r"^[a-z][a-z0-9+.-]*://[^/\s]+", "", url) or ("/" if url else "")
        out.append({"step": s.get("step"), "decisive": bool(s.get("decisive")), "line": line, "tool": tool,
                    "method": method, "path": path, "role": role, "answer": answer,
                    "status": int(status.group()) if status else None})
    return out


def _refs(*steps) -> str:
    """`step 6`, `steps 2 and 3`."""
    numbers = [str(n) for n in sorted({s["step"] for s in steps if s and isinstance(s.get("step"), int)})]
    if not numbers:
        return ""
    return ("step " if len(numbers) == 1 else "steps ") + (
        numbers[0] if len(numbers) == 1 else ", ".join(numbers[:-1]) + " and " + numbers[-1])


_WRITES = ("POST", "PUT", "PATCH", "DELETE")


def not_verified(r: dict) -> dict | None:
    """For a checked negative verdict (VER-013): where the assessment flagged the weakness, what the test showed, the
    requests the result rests on and what the test left out, from the finding and the recorded steps, never from the
    model's words. None for any other result: not verified says only that these requests did not show it."""
    if r.get("verdict") not in ("blocked-by-control", "not-reproducible") or (r.get("proof") or {}).get("checked") \
            is not True:
        return None
    fr, steps = r.get("finding_ref") or {}, _steps(r)
    tested = list(dict.fromkeys(f"{s['method']} {s['path']}" for s in steps if s["decisive"] and s["method"]))
    untested = "other requests of this finding" + ("" if any(s["method"] in _WRITES for s in steps)
                                                   else "; no write request was sent")
    return {"flagged": ", ".join(str(v) for v in (fr.get("instance"), fr.get("cwe")) if v) or None,
            "showed": ((r.get("poc") or {}).get("why") or {}).get("lead"), "tested": tested, "untested": untested}


def not_verified_text(r: dict) -> str | None:
    """`not_verified` in one paragraph, for the console's done line and its results."""
    said = not_verified(r)
    if said is None:
        return None
    tested = said["tested"][:4]
    return " ".join(filter(None, (
        f"Flagged at {said['flagged']}." if said["flagged"] else "",
        _sentence(said["showed"]) if said["showed"] else "",
        "Tested: " + ", ".join(tested) + (", …" if len(said["tested"]) > 4 else "") + "." if tested else "",
        f"Not tested: {said['untested']}.")))


def _shown(r: dict, *, detail: bool = True) -> str | None:
    """What a confirmed result, or one shown without exploit (VER-066), showed, in one sentence built from the
    proof the code checked and its cited steps, never from the model's words. With `detail` the request and step
    numbers follow in brackets."""
    proof = r.get("proof") or {}
    if r["verdict"] not in ("confirmed", "shown-without-exploit") or not proof.get("checked"):
        return None
    cited = [s for s in _steps(r) if s["decisive"] and s["role"]]

    def at(step, *more, request: bool = True) -> str:
        if not detail or not step:
            return ""
        parts = [_code(f"{step['method']} {step['path']}")] if request else []
        return f" ({', '.join([*parts, _refs(step, *more)])})"

    def who(step) -> str:
        return _inline(step["role"], 60)

    if proof.get("form") in ("selected-access", "declared-exposure"):
        from .probes import PROOF_FORMS

        return PROOF_FORMS[proof["form"]][1] + "."
    if proof.get("kind") == "access-control" and cited:
        writes = [s for s in cited if s["method"] in ("POST", "PUT", "PATCH")]
        reads = [s for s in cited if s["method"] == "GET"]
        owner = writes[0] if writes else None
        anonymous = next((s for s in cited if s["role"] == "anonymous"), None)
        reference = re.search(r"the same answer as for (\S+) ", str(proof.get("scope") or ""))
        if proof.get("second_marker") and owner:
            change = next((s for s in writes if s["role"] != owner["role"]), None)
            after = change and next((s for s in reads if s["role"] == owner["role"] and s["step"] > change["step"]),
                                    None)
            if change and after and change["role"] == "anonymous":
                return (f"A request without a login changed a record that {who(owner)} created{at(change)}; "
                        f"{who(owner)}'s next read showed its marker{at(after, request=False)}.")
            if change and after:
                return (f"{who(change)} changed a record that {who(owner)} created{at(change)}; "
                        f"{who(owner)}'s next read showed {who(change)}'s marker{at(after, request=False)}.")
        elif proof.get("marker") and owner:
            other = next((s for s in reads if s["role"] not in (owner["role"], "anonymous")
                          and (s["status"] or 0) < 300), None)
            if other:
                text = f"{who(other)} read the record that {who(owner)} created, with its marker{at(other)}"
                if anonymous:
                    text += f"; without a login the marker did not show{at(anonymous, request=False)}"
                return text + "."
        elif proof.get("form") == "comparison-without-credentials":     # VER-057
            signed = next((s for s in reads if s["role"] != "anonymous"), None)
            same = next((s for s in reads if s["role"] == "anonymous" and s["path"] == proof.get("tested_path")), None)
            control = next((s for s in reads if s["role"] == "anonymous" and s["path"] != proof.get("tested_path")),
                           None)
            if signed and same:
                text = f"Without a login the same answer as {who(signed)}, compared in code{at(same, signed)}"
                if control and control["status"]:
                    text += f"; a random path next to it: {control['status']}{at(control)}"
                return text + "."
        elif reference:
            privileged = next((s for s in reads if s["role"] == reference.group(1)), None)
            normal = next((s for s in reads if s["role"] not in (reference.group(1), "anonymous")), None)
            if privileged and normal:
                text = f"{who(normal)} got the same answer as {who(privileged)}{at(normal, privileged)}"
                if anonymous and anonymous["status"]:
                    text += f"; without a login: {anonymous['status']}{at(anonymous, request=False)}"
                return text + "."
    shown = (proof_shown(proof, r.get("class")) or (None, None))[1]
    if not shown:
        return None
    first = next((s for s in cited if s["tool"] == "browser_check"), None) if r.get("class") == "xss" else None
    steps = [first] if first else [s for s in _steps(r) if s["decisive"]]
    return shown + (f" ({_refs(*steps)})" if detail and _refs(*steps) else "") + "."


def _not_tested(rationale) -> str:
    """Why a finding was not tested, as what the run lacks; the recorded reason where no wording fits."""
    why = re.sub(r"^not tested: ", "", " ".join(str(rationale or "").split()))
    for pattern, said in _NOT_TESTED:
        if m := re.fullmatch(pattern, why):
            return m.expand(said)
    return why


# What a limit that stopped a finding was, and how to raise it (limits.LimitExceeded kinds).
_LIMITS = {
    "time": "the run's time limit; raise it with --max-duration",
    "cost": "the run's cost limit; raise it with --cost-limit",
    "finding-cost": "this finding's share of the cost limit; raise --cost-limit",
    "attempts": "the test agent's steps for this finding; raise them with --max-attempts",
    "calls": "the run's model calls; raise them with --max-calls",
    "requests": "the run's requests to the target; raise them with --max-requests",
    "window": "the end of the scope's test window",
}
# The last step the Verifier refused before it stopped a stuck test agent (agent/controller.py, agent/tools.py),
# said as what the agent tried; the first pattern found in the refusal applies.
_REFUSED = (
    (r"fixed gives the request's other inputs|the accepted plan is not a challenge",
     "a test plan with values it chose itself, which cannot confirm"),
    (r"request must carry the accepted experiment's sink value|request does not match the accepted test plan",
     "a request that did not match its accepted test plan"),
    (r"a write must carry", "a write without the Verifier's test marker"),
    (r"disabled in safe/read-only mode|need intrusive mode|needs --allow-intrusive", "a write this run does not allow"),
    (r"an exposure finding sends no request of its own|exposure checks use only",   # the latter in saved results
     "a request of its own for an exposure finding, which only the comparison without credentials may send"),
    (r"no matching route|the finding's declared variant inputs|lack recorded evidence|not the finding's evidence"
     r"|a GET the finding does not name", "a request this finding may not send"),
    (r"no recorded response|context field is unavailable|JSON pointer cannot be read",
     "a look-up of something that was not recorded"),
    (r"invalid \S+ arguments|invalid experiment declaration|declare the observation|needs a baseline",
     "an incomplete test plan or step"),
    (r"navigation failed or was blocked", "a page the proof browser could not open"),
)
# An experiment's reason in plain words where the check's own wording is technical (agent/experiments.py).
_EXPERIMENT = (
    (r"the true and false predicates did not separate the observation.*",
     "the true and false conditions got the same answer, so the answer does not show the injected condition"),
    (r"a syntax-breaking metacharacter raised an engine error but its balanced counterpart did too.*",
     "the balanced control raised the same error as the syntax break, so the break did not cause it"),
    (r"no syntax-breaking metacharacter raised a backend engine error.*", "no syntax break raised a database error"),
)


def _plain(said: str) -> str:
    """An experiment's or proof check's reason in plain words where `_EXPERIMENT` has them."""
    said = said.rstrip(".")
    return next((plain for pattern, plain in _EXPERIMENT if re.fullmatch(pattern, said)), said)


def _needed(rationale) -> str:
    """A reason of `_not_tested` as the kind of reason and what it names: what the Verifier lacks is not
    possible, anything else is an option the operator can provide."""
    said = _not_tested(rationale)
    lacks = re.fullmatch(r"needs a capability the Verifier lacks: (.+)", said)
    if lacks:
        return f"Not possible: the Verifier lacks a capability it needs: {lacks.group(1)}"
    if method := re.fullmatch(r"no test method for (.+)", said):
        return f"Not possible: the Verifier has no test method for {method.group(1)}"
    needs = re.fullmatch(r"needs (.+?): (.+)", said)
    return f"Needs an option: {needs.group(1)} ({needs.group(2)})" if needs else f"Not tested: {said}"


def _stuck(rationale: str) -> str:
    """What a test agent the Verifier stopped for making no progress last tried (limits.LimitExceeded)."""
    if "experiment allowance is exhausted" in rationale:
        return "it used the finding's three test plans without a proof"
    if "repetition allowance exhausted" in rationale:
        return "it kept repeating a step it had already taken"
    last = rationale.partition("the last: ")[2]
    if not last:
        return ("the Verifier refused its steps repeatedly" if "repeated tool failures" in rationale
                else "it made no progress and was stopped")
    tool, _, refusal = last.partition(" ")
    tool = tool.rstrip(":")
    tried ={"plan_test": "a test plan", "http_request": "a request", "browser_check": "a browser check"}
    what = next((said for pattern, said in _REFUSED if re.search(pattern, refusal)), None) or (
        tried.get(tool, "a step") + " the Verifier refused")
    return f"the Verifier refused its steps repeatedly, the last {what}"


def variant_of(r: dict, variants) -> dict | None:
    """The declared variant a result tested, from its finding's `verification_context` variants."""
    wanted = (r.get("finding_ref") or {}).get("variant")
    return next((v for v in variants or [] if isinstance(v, dict) and wanted and v.get("id") == wanted), None)


def _declared_variant(r: dict, threats: dict) -> dict | None:
    threat = threats.get((r.get("finding_ref") or {}).get("id")) or {}
    return variant_of(r, (threat.get("verification_context") or {}).get("variants"))


def why_not_confirmed(r: dict, variant: dict | None = None) -> str | None:
    """Why a finding is inconclusive or not tested, for the operator (VER-024): first the kind of reason, then
    what it was. The kinds: an option or scope entry is missing, a limit was reached, the Verifier cannot do it
    or failed itself, the test agent got stuck, a model call failed, the test ran without proof, a prerequisite
    was not met. Each
    comes from what the code recorded; only when none applies, the test agent's own first sentence, marked as
    its assessment. `variant` is the declared variant the result tested, where known."""
    verdict = r.get("verdict")
    if verdict not in ("inconclusive", "not-attempted"):
        return None
    limit, rationale = r.get("limits_hit"), " ".join(str(r.get("rationale") or "").split())
    if limit == "safe-mode":                         # a write the run refused during the test (VER-052)
        return _needed(rationale) + "."
    if verdict == "not-attempted":
        why = re.sub(r"^not tested: ", "", rationale)
        if m := re.fullmatch(r"the run's (\S+) limit was reached by an earlier finding", why):
            reached = _LIMITS.get(m.group(1)) or "the run's " + m.group(1) + " limit"
            return f"Limit reached before this finding: {reached}."
        if why == "the finding's cost limit was reached by an earlier variant":
            return f"Limit reached: {_LIMITS['finding-cost']}; an earlier variant spent it."
        if why == "the finding's cost limit was reached at an earlier location":
            return f"Limit reached: {_LIMITS['finding-cost']}; an earlier location spent it."
        if why == "the run was interrupted":
            return "Interrupted: the run was stopped before this finding."
        if why.startswith("another variant"):
            return f"Not needed: {why.rstrip('.')}."
        return _needed(rationale) + "."
    if crashed := re.fullmatch(r"probe failed: (\S+)", rationale):     # verify/runner.py: the test itself failed
        return (f"Verifier error: the test stopped on an internal error ({crashed.group(1)}); failed-findings.json "
                "in the run directory has the details.")
    # The authentication header a test identity supplies is sendable; only a model-chosen header is not (VER-017).
    header = next((i.get("name") for i in ((variant or {}).get("request") or {}).get("inputs") or []
                   if isinstance(i, dict) and i.get("location") == "header" and not _is_auth_header(i.get("name", ""))),
                  None)
    if header:
        return f"Not possible: the input is the {header} header, and the Verifier sends no custom headers."
    if limit == "stagnation":
        return f"Agent stuck: {_stuck(rationale)}. A new run may get further."
    if limit:
        return f"Limit reached: {_LIMITS.get(limit, f'the {limit} limit')}."
    observations = [str(o) for o in r.get("observations") or []]
    failed = next((o for o in observations if o.startswith(_MODEL_CALL_FAILED)), None)
    if failed:                                       # VER-024: a failed model call, not a test without proof
        failed = failed.removeprefix(_MODEL_CALL_FAILED).rstrip(".")
        if re.search(r"call failed: model_refused\b", failed):    # agent/hosts.py STOP_FAILURES
            return f"Model refused to answer: {failed}. Another model (--model) or a new run may get further."
        if re.search(r"call failed: model_unavailable\b", failed):    # agent/hosts.py classify
            return (f"Model not available: {failed}. Your access to this host may not offer it; choose another "
                    "model with --model.")
        return f"Model call failed: {failed}. A new run may get further."
    experiments = [o.removeprefix(_EXPERIMENT_NO_PROOF) for o in observations if o.startswith(_EXPERIMENT_NO_PROOF)]
    missing = [str(m) for m in (r.get("proof") or {}).get("missing") or []]
    if any("access restriction" in m for m in [*missing, *experiments]):
        return ("Needs a rule: access was observed, but no rule says it should be refused; access_rules or "
                "access_policies in the scope declare it.")
    # A refused negative verdict leaves the finding where its experiments left it: their reason comes first, and
    # the refusal only when none was recorded. A saved result without `claimed` names it by a refusal only the
    # negative check gives (agent/proof.py, _injection_negative).
    claimed = (r.get("proof") or {}).get("claimed")
    negative = (claimed in ("not-reproducible", "blocked-by-control")
                or claimed is None and bool(missing) and _NEGATIVE_REFUSAL.search(missing[0]) is not None)
    if missing and not negative:
        return f"No proof: the agent's confirmation failed the proof check: {_plain(missing[0])}."
    lowered = None if negative else _LOWERED.match(rationale)
    if lowered:
        return f"No proof: {lowered.group(1)}."
    prerequisite = next((m.group(1) for o in observations if (m := _PREREQUISITE_MISSING.match(o))), None)
    if prerequisite:
        return f"Prerequisite not met: the target did not show that {prerequisite.rstrip('.')}."
    held = next((o.removeprefix(_EXPERIMENT_HELD) for o in observations if o.startswith(_EXPERIMENT_HELD)), None)
    if held:                                         # the code's proof held; the test agent did not confirm
        return (f"Not confirmed by the test agent: the controls gave the proof ({held.rstrip('.')}), but the agent "
                "did not take them as showing the weakness; its assessment says why.")
    if experiments:
        return f"No proof: the test ran, but {_plain(experiments[-1])}."
    if missing:
        return f"No proof: the agent's negative verdict failed the proof check: {_plain(missing[0])}."
    answered = [s for s in _steps(r) if s["role"] and s["status"] is not None]
    accounts = {s["role"] for s in answered} - {"anonymous"}
    # A comparison without credentials (VER-057) needs one account only; its answers without one are no gap.
    if (r.get("class") == "access-control" and len(accounts) == 1
            and not any(s["role"] == "anonymous" for s in answered)):
        return f"No proof: only {next(iter(accounts))} sent requests; the comparison with another account is missing."
    said = _first_sentence(rationale) if rationale else ""
    return (f"Agent's assessment: {said.rstrip('.')}." if said
            else "No proof: the test agent ended without a proof the Verifier could check.")


def to_markdown(doc: dict, assessment: dict | None = None, *, analyzer_report: str | None = None,
                narratives: dict | None = None, effort=None) -> str:
    """verification.md (VER-020): the run; a summary of the selected findings, the tested ones by category
    (VER-026), linked to their entries with result, rating before and after verification (VER-039) and what the
    test showed, the ones not tested with what the run lacked (VER-024); each tested finding, under its category,
    led by its result, what the checked proof showed, its steps and its proof of concept (VER-034, VER-035), and
    with `analyzer_report` (a link to the Analyzer's report) a link to the finding there; an appendix, collapsed,
    with the test plan, the test agent's explanation and the evidence review (VER-042). Text from the assessment,
    the model or the target stays on one line, in a code span or in a fence."""
    threats = {t.get("id"): t for t in (assessment or {}).get("threats") or [] if isinstance(t, dict)}
    doc = note_static_evidence(doc, assessment)
    groups: dict[str, list[dict]] = {}
    for r in doc["results"]:
        groups.setdefault((r.get("finding_ref") or {}).get("id") or r["result_id"], []).append(r)
    # A resumed report may replace a variant while the action log still contains the original attempt.
    from .narrative import records_between

    narratives = narratives or {}
    pass_for: dict[int, list] = {}
    for fid, rows in groups.items():
        fpasses = narratives.get(fid) or []
        tested_rows = [r for r in rows if r.get("verdict") != "not-attempted"]
        for i, r in enumerate(tested_rows):
            if timing := r.get("timing"):
                pass_for[id(r)] = records_between(fpasses, timing.get("started"), timing.get("finished"))
            elif i < len(fpasses):  # legacy reports without timestamps
                pass_for[id(r)] = fpasses[i]
    catalog = load_verifiable_cwes()
    kinds = {fid: _category(rows[0], catalog) for fid, rows in groups.items()}
    first: dict[str, int] = {}          # the categories in the order the run tested them
    for n, fid in enumerate(groups):
        first.setdefault(kinds[fid], n)

    def severity(fid) -> int:
        level = str(_severity_of(threats.get(fid)) or "").lower()
        return list(_SEVERITY_BADGE).index(level) if level in _SEVERITY_BADGE else 99

    # Within a category confirmed first, then by severity; the run's order breaks the remaining ties.
    ordered = sorted(groups.items(), key=lambda item: (first[kinds[item[0]]], _rank(item[1]), severity(item[0])))
    ratings = {fid: rating_after_verification(threats[fid], rows) if fid in threats and any(
        r["verdict"] != "not-attempted" for r in rows) else None for fid, rows in groups.items()}
    tested = [(fid, rows) for fid, rows in ordered if _overall(rows) != "not-attempted"]
    untested = [(fid, rows) for fid, rows in ordered if _overall(rows) == "not-attempted"]
    details = {id(r): _details(r, shared=len(rows) > 1) for _, rows in tested for r in rows}
    for _, rows in untested:
        for r in rows:
            if review_flags([r]) or (r.get("technical_review") or {}).get("observations"):
                details[id(r)] = _technical_review_markdown(r, 4) if len(rows) > 1 else _review_markdown(r, 4)
    lines = _run_lines(doc, analyzer_report)
    if effort:
        lines += ["", "## This run", "", *[f"- **{_inline(label)}** {_inline(text)}" for label, text in effort]]
    lines += _summary(tested, untested, threats, ratings, kinds)
    if tested:
        lines += ["", "## Tested findings"]
        for n, (fid, rows) in enumerate(tested):
            if n == 0 or kinds[tested[n - 1][0]] != kinds[fid]:
                lines += ["", f"### {category_name(kinds[fid])}"]
            if len(rows) > 1:
                has_details = any(details[id(r)] for r in rows) or bool(_evidence_reviews(rows))
                lines += _finding_head(fid, rows, ratings[fid], has_details, threats)
            for r in rows:
                lines += _entry(r, ratings[fid], first=len(rows) == 1, details=bool(details[id(r)]),
                                analyzer_report=analyzer_report, several=len(rows) > 1,
                                variant=_declared_variant(r, threats), narrative=pass_for.get(id(r)))
    if any(details.values()) or any(_evidence_reviews(rows) for _, rows in ordered):
        lines += ["", "## Appendix: test details", "",
                  "The test agent's plan and own words and the evidence review, per finding. They are not proof: "
                  "a verdict rests only on the steps the Verifier checked."]
        for fid, rows in ordered:
            folds = []
            for r in rows:
                if body := details.get(id(r)):
                    name = html.escape(f"{fid}{_variant(r) if len(rows) > 1 else ''}")
                    label = "test plan, the test agent's explanation"
                    label += ", evidence review" if len(rows) == 1 else ", technical QA"
                    folds.append((f"{name}: {label}", body))
            if len(rows) > 1 and (review := _evidence_markdown(rows, 4)):
                folds.append((f"{html.escape(fid)}: evidence review", review))
            if folds and (anchor := _anchor(fid)):
                lines += ["", f'<a id="details-{anchor}"></a>']
            for title, body in folds:
                lines += ["<details>", f"<summary>{title}</summary>", *body, "", "</details>"]
    lines += _run_plan(doc)
    return "\n".join(lines) + "\n"


def _run_plan(doc: dict) -> list[str]:
    """The model's plan of the run (VER-084): its summary and, in test order, each finding's part. A resumed report
    also lists the parts of the runs it continues, first."""
    plan = doc["meta"].get("run_plan") or {}
    rows: dict[str, dict] = {}
    for r in doc["results"]:
        if isinstance(r.get("run_plan"), dict):
            rows.setdefault((r.get("finding_ref") or {}).get("id") or r["result_id"], r)
    if not rows:
        return []
    lines = ["", '<a id="run-plan"></a>', "", "## Appendix: run plan", "",
             "Made by the model before the first test. It set the order and gave each test agent a starting point; "
             "it is not evidence."]
    if plan.get("summary"):
        lines += ["", _inline(plan["summary"], 600)]
    shared = plan.get("shared_preparations") or []
    if shared:
        lines += ["", "Shared preparation:", "", *(
            f"- {_inline(s.get('preparation'))}: {', '.join(_inline(f, 20) for f in s.get('findings') or [])}"
            for s in shared)]
    lines += ["", "| Finding | Approach | Needs | After |", "| --- | --- | --- | --- |"]
    for fid, r in sorted(rows.items(), key=lambda item: (not item[1].get("retained"), item[1]["run_plan"].get(
            "position") or 0)):
        part = r["run_plan"]
        title = _inline((r.get("finding_ref") or {}).get("title"), 120, cell=True)
        lines.append(f"| {_inline(fid, 20, cell=True)} {title} | {_inline(part.get('approach'), 400, cell=True)} | "
                     + ("; ".join(_inline(n, 160, cell=True) for n in part.get("needs") or []) or "-") + " | "
                     + (", ".join(_inline(f, 20, cell=True) for f in part.get("builds_on") or []) or "-") + " |")
    if plan.get("unplanned"):
        lines += ["", "Without an entry in the plan: " + ", ".join(_inline(f, 20) for f in plan["unplanned"]) + "."]
    return lines


def _variant(r: dict) -> str:
    ref = r.get("finding_ref") or {}
    return "".join(f" · {key} {_inline(ref[key])}" for key in ("location", "variant") if ref.get(key))



def model_refusals(doc: dict) -> dict:
    """How far model refusals shaped a run (VER-070): ``model_calls`` (an int or None), ``fallbacks``, the calls
    each fallback model answered after the chosen one refused (``{model, refusal_category, calls}``, as
    ``meta.model_fallbacks``), and ``stopped``, the finding id of each test that ended because a model call
    was refused and no fallback answered, in report order."""
    meta = doc.get("meta") or {}
    total = meta.get("model_calls")
    fallbacks = [f for f in meta.get("model_fallbacks") or []
                 if isinstance(f, dict) and isinstance(f.get("calls"), int) and f["calls"] > 0 and f.get("model")]
    stopped = []
    for r in doc.get("results") or []:
        if not isinstance(r, dict):
            continue
        observations = [str(o) for o in r.get("observations") or []]
        if any(o.startswith(_MODEL_CALL_FAILED) and re.search(r"\bmodel_refused\b", o) for o in observations):
            stopped.append(str((r.get("finding_ref") or {}).get("id") or r.get("result_id") or "?"))
    return {"model_calls": total if isinstance(total, int) and total > 0 else None,
            "fallbacks": fallbacks, "stopped": stopped}


def _counted(ids: list[str]) -> list[str]:
    """Each id once, in order, with how often it occurs when more than once: ``T-005 (2)``."""
    counts: dict[str, int] = {}
    for fid in ids:
        counts[fid] = counts.get(fid, 0) + 1
    return [f"{fid} ({n})" if n > 1 else fid for fid, n in counts.items()]

def _run_lines(doc: dict, analyzer_report: str | None = None) -> list[str]:
    meta = doc["meta"]
    target, safety = meta.get("target") or {}, meta.get("safety") or {}
    auth, scope = meta.get("authorization") or {}, meta.get("scope") or {}
    if safety.get("read_only") and safety.get("writes_allowed_for"):     # VER-052
        mode = (f"{safety.get('mode') or 'safe'}, read-only; the operator allowed writes for "
                + ", ".join(_inline(f, 20) for f in safety["writes_allowed_for"][:20])
                + "; what the test created stays on the target")
    elif safety.get("read_only"):
        mode = f"{safety.get('mode') or 'safe'}, read-only"
    else:
        mode = f"{safety.get('mode') or 'intrusive'}, writes allowed"
        if not safety.get("state_changes_cleaned"):
            mode += "; what the test created stays on the target"
    if not meta.get("contacted_target"):
        mode += "; the target was not contacted"
    where = _inline(target.get("base_url")) + (f" ({_inline(target['environment'])})" if target.get("environment")
                                               else "")
    lines = ["# Verification report", "",
             f"- **Target:** {where} · build {_inline(target.get('build_match') or 'unknown')}",
             f"- **Assessment:** {_inline(meta.get('source_assessment'))}"
             + (f" · [the Analyzer's report]({analyzer_report})" if analyzer_report else ""),
             f"- **Run:** {_when(meta.get('generated'))} · AppSec Verifier {_inline(meta.get('verifier_version'))}"
             + (f" · model {_inline(meta['model'])}" if meta.get("model") else "")
             + (f" · effort {_inline(meta['model_effort'])}" if meta.get("model_effort") else ""),
             f"- **Mode:** {mode}",
             f"- **Scope:** scope file of {_inline(scope.get('owner'))}" if scope.get("file")
             else "- **Scope:** no scope file; only the target's host and port",
             "- **Authorisation:** " + (f"confirmed ({_inline(auth.get('mode'))}) at {_when(auth.get('at'))}"
                                       if auth.get("confirmed") else "not confirmed")]
    refusals = model_refusals(doc)
    if refusals["fallbacks"]:       # VER-070: the run's verdicts rest partly on another model than the one chosen
        total = refusals["model_calls"]
        parts = [f"{f['calls']}" + (f" of {total}" if total else "")
                 + f" model calls answered by {_inline(f['model'])}"
                 + (f" after a refusal ({_inline(f['refusal_category'])})" if f.get("refusal_category")
                    else " after a refusal")
                 for f in refusals["fallbacks"]]
        lines.append("- **Fallback model:** " + "; ".join(parts))
    if refusals["stopped"]:         # VER-070: tests that ended because no model answered
        n = len(refusals["stopped"])
        lines.append(f"- **Stopped at a refusal:** {n} test{'s' if n != 1 else ''} ended because no model "
                     "answered: " + ", ".join(_inline(fid) for fid in _counted(refusals["stopped"])))
    if isinstance(run_plan := meta.get("run_plan"), dict):      # VER-084
        if run_plan.get("status") == "used":
            lines.append("- **Run plan:** made by the model before the first test, see [the plan](#run-plan)")
        else:
            why = "turned off (--no-plan)" if run_plan.get("status") == "off" else _inline(run_plan.get("reason"))
            lines.append(f"- **Run plan:** none, {why}; the findings ran in the usual order")
    if meta.get("previous_generated"):
        lines.append(f"- **Continues:** the report of {_when(meta['previous_generated'])}")
    if meta.get("interrupted") and meta.get("stopped_by_error"):
        lines.append("- **Incomplete:** an error in the Verifier ended the run early. The findings without a result "
                     "are listed as not tested; `--resume` continues with them.")
    elif meta.get("interrupted"):
        lines.append("- **Interrupted:** the findings the run did not reach are listed as not tested.")
    raises = [r for r in (meta.get("limits") or {}).get("cost_limit_raises") or []
              if isinstance(r, dict) and all(isinstance(r.get(k), int | float) for k in ("from", "to"))]
    if raises:          # VER-015: each raise the operator typed during the run
        amounts = [raises[0]["from"], *(r["to"] for r in raises)]
        lines.append("- **Cost limit:** raised during the run at the operator's request, "
                     + " → ".join(f"${amount:.2f}" for amount in amounts))
    if any(r.get("poc") or r.get("evidence") for r in doc["results"]):
        lines.append(f"- **Evidence:** the proofs of concept and screenshots {TARGET_DATA_NOTE}.")
    return lines


def _gap(rows: list[dict]) -> str:
    """One reason per wholly untested finding. Legacy files may have no scheduling data."""
    if all((r.get("eligibility") or {}).get("status") in ("unsupported", "static-only", "input-incomplete")
           for r in rows):
        return "unsupported or incomplete"
    if limit := next((r["limits_hit"] for r in rows if r.get("limits_hit") in RUN_LIMITS), None):
        return f"{limit} limit"
    if any(r.get("rationale") == "not tested: the run was interrupted" for r in rows):
        return "interrupted"
    if any(map(left_out, rows)):
        return "contradicted in code"
    reasons = [_not_tested(r.get("rationale")) for r in rows]
    if any(r.get("limits_hit") == "safe-mode" for r in rows) or any(
            reason.startswith("needs --allow-intrusive") for reason in reasons):
        return "write permission"
    if any(r.get("readiness") == "blocked" for r in rows) or any(
            reason.startswith("needs ") for reason in reasons):
        return "missing prerequisites"
    return "other or unknown"


def _management(tested, untested, threats, kinds) -> list[str]:
    """VER-020. Count findings, including the ones without a runnable variant."""
    if not tested and not untested:
        return []
    matrix = {}
    verified = {v: Counter() for v in VERIFIED_VERDICTS}
    gaps = Counter()
    flagged = []
    for fid, rows in [*tested, *untested]:
        verdict = _overall(rows)
        counts = matrix.setdefault(kinds[fid], Counter())
        counts["selected"] += 1
        if verdict == "not-attempted":
            reason = _gap(rows)
            gaps[reason] += 1
            blocked = reason in ("missing prerequisites", "write permission")
            counts["blocked" if blocked else "untested"] += 1
        else:
            counts["tested"] += 1
            if verdict in VERIFIED_VERDICTS:
                level = str(_severity_of(threats.get(fid)) or "").lower()
                verified[verdict][level if level in _SEVERITY_BADGE else "unknown"] += 1
                counts["verified"] += 1
            else:
                shown = _display_group(rows)
                counts["in code" if shown == IN_CODE else
                       "weakness in code" if shown == WEAKNESS_IN_CODE else
                       "against in code" if shown == CONTRADICTED_IN_CODE else
                       "undecided" if verdict == "inconclusive" else "negative"] += 1
        if flags := review_flags(rows):
            anchor = _anchor(fid)
            link = f"[{_inline(fid)}](#{anchor})" if anchor else _inline(fid)
            flagged.append(f"- {link} · " + " · ".join(flags))
    lines = []
    for verdict, levels in verified.items():
        if levels or verdict == "confirmed":
            label = "Confirmed" if verdict == "confirmed" else "Shown without exploit"
            counts = " · ".join(f"{levels[k]} {k}" for k in (*_SEVERITY_BADGE, "unknown") if levels[k])
            lines += ["", f"**{label} by assessment severity** " + (counts or "none")]
    if flagged:
        lines += ["", f"**Findings requiring review ({len(flagged)})**", "", *flagged]
    if gaps:
        lines += ["", "**Coverage gaps** " + " · ".join(f"{n} {reason}" for reason, n in gaps.most_common())]
    columns = {"selected": "Selected", "tested": "Tested", "verified": "Verified", "in code": "Confirmed in code",
               "weakness in code": "Weakness only", "against in code": "Contradicted in code",
               "negative": "Negative", "undecided": "Undecided",
               "blocked": "Blocked", "untested": "Other untested"}
    in_code = any(counts["in code"] for counts in matrix.values())
    weakness = any(counts["weakness in code"] for counts in matrix.values())
    if not in_code:
        del columns["in code"]
    if not weakness:
        del columns["weakness in code"]
    against = any(counts["against in code"] for counts in matrix.values())
    if not against:
        del columns["against in code"]
    lines += ["", "**Coverage by category**", "", "| Category | " + " | ".join(columns.values()) + " |",
              "| --- |" + " --- |" * len(columns)]
    for key, counts in matrix.items():
        values = [counts[k] for k in columns]
        lines.append(f"| {_inline(category_name(key), cell=True)} | " + " | ".join(map(str, values)) + " |")
    lines += ["", "Negative covers tests that did not reproduce the weakness or were blocked by a control. "
              "Blocked findings lacked prerequisites or write permission. Verified includes findings shown "
              "without exploit." + (" Confirmed in code covers findings the static analysis confirmed and the runtime "
                                    "test gave no result for." if in_code else "")
              + (" Weakness only covers findings the static analysis showed as a weakness without a self-standing "
                 "exploit, where the runtime test gave no result." if weakness else "")
              + (" Contradicted in code covers findings the Analyzer's code review speaks against and the runtime test "
                 "gave no result for; it does not mean the weakness is absent." if against else "")]
    return lines


def _proof_limits(rows: list[dict]) -> str:
    """Describe only checked scope. Never infer the impact of a title from a successful probe."""
    lead = _lead(rows)
    proof = lead.get("proof") or {}
    parts = []
    if located(rows):       # VER-082: the confirmed locations by name, the others with their result
        parts += [tested_text(rows).replace("/", " of ") + ".", *(
            f"{said}." for said in location_results(rows, _overall, _code))]
    elif len(rows) > 1:
        attempted = sum(r["verdict"] != "not-attempted" for r in rows)
        parts.append(f"{attempted} of {len(rows)} variants tested.")
        if _overall(rows) in VERIFIED_VERDICTS and (name := (lead.get("finding_ref") or {}).get("variant")):
            parts.append(f"Result based on variant {_inline(name)}.")
    if proof.get("checked"):
        scope = re.sub(r"^cited requests only[;,]?\s*", "", str(proof.get("scope") or ""))
        scope = re.sub(r"^on ", "tested on ", scope)
        parts.append(_sentence(scope[:1].upper() + scope[1:]) if scope else "Only the cited requests are covered.")
        if lead.get("class") == "injection" and lead.get("verdict") in VERIFIED_VERDICTS and (
                proof.get("form") not in ("auth-artifact", "auth-resource")):
            parts.append("Further effects such as a login bypass require separate proof.")
    elif _display_group(rows) in CODE_STANDS:
        parts.append("The runtime test neither reproduced the weakness nor ruled it out.")
    elif _overall(rows) == "inconclusive":
        parts.append("The evidence does not establish a conclusive result for this finding.")
    return " ".join(parts)


def _review_line(rows: list[dict]) -> list[str]:
    """VER-081. Why the Analyzer's code review contradicts the finding, where that leads."""
    reason = review_reason(rows)
    return ["", f"**Code review:** {_sentence(reason)}"] if reason else []


def _result_text(group: str) -> str:
    label = _LABEL.get(group, group).capitalize()
    if group in CODE_STANDS:
        return f"**{label}** ({ATTRIBUTION})"
    return label if group == "shown-without-exploit" else f"**{label}**"


def _finding_head(fid, rows, rating, details, threats=None):
    """The summary link targets the overall finding, even when a later variant carries its verdict."""
    group, lead = _display_group(rows), _lead(rows)
    ref = rows[0].get("finding_ref") or {}
    anchor = _anchor(fid)
    badge = _RESULT_BADGE.get(group, "")
    confidence = _inline(lead.get("confidence")) or "unavailable"
    lines = ["", *([f'<a id="{anchor}"></a>'] if anchor else []),
             f"#### {badge} {_inline(fid)} · {_inline(ref.get('title') or ref.get('cwe'))}", "",
             _result_text(group) + (" · " if group in CODE_STANDS else f" · confidence {confidence} · ")
             + (_rating_text(rating, unchanged=True) if rating else "severity unavailable")]
    if flags := review_flags(rows):
        lines += ["", "**Review** " + " · ".join(flags)]
    if text := contradiction(rows):
        lines += ["", f"**Contradiction:** {text}"]
    if group in CODE_STANDS:
        lines += [*_review_line(rows), "", f"Runtime test: {_no_result_text(rows, threats)}"]
        if any(map(_has_support, rows)):
            lines += ["", f"{OBSERVED} {MISSING}"]
    elif lead and (shown := _shown(lead, detail=False)):
        lines += ["", f"**What the test showed:** {shown}"]
    elif group == SUPPORTING:
        lines += ["", f"{OBSERVED} {MISSING}"]
    elif lead and (negative := not_verified(lead)) and negative["showed"]:
        lines += ["", "**What the test showed:** " + _sentence(negative["showed"])]
    lines += ["", "**Limits:** " + _proof_limits(rows)]
    if details and anchor:
        lines += ["", f"[test details](#details-{anchor})"]
    return lines


def _summary(tested, untested, threats: dict, ratings: dict, kinds: dict) -> list[str]:
    """The overview of the selected findings (VER-020): the counts; the tested findings in a table for each
    category (VER-026), headed with how many of its findings it confirmed, each linked to its entry with result,
    rating (VER-039) and what the test showed or why it is not confirmed; the findings not tested, most severe
    first, with what the run lacked. Their row is their entry."""
    tally = Counter(_display_group(rows) for _, rows in tested)
    unsupported = sum(_gap(rows) == "unsupported or incomplete" for _, rows in untested)
    if len(untested) > unsupported:
        tally["not-attempted"] = len(untested) - unsupported
    counts = [f"{_RESULT_BADGE.get(v, '')} " + (f"**{n} {_LABEL.get(v, v)}**" if v == "confirmed"
                                                  else f"{n} {_LABEL.get(v, v)}")
              for v, n in sorted(tally.items(), key=lambda kv: _ORDER.index(kv[0]) if kv[0] in _ORDER else 99)]
    if unsupported:
        counts.append(f"{unsupported} unsupported or incomplete")
    selected = len(tested) + len(untested)
    counts.append(f"{selected} of {len(threats)} findings selected" if threats else f"{selected} findings selected")
    changed = [(fid, ratings[fid]) for fid, _ in tested if ratings.get(fid) and ratings[fid]["changed"]]
    if any(ratings.values()) and not changed:
        counts.append("no rating changed")
    lines = ["", "## Summary", "", HOW_TESTED, "", " · ".join(counts)]
    lines += _management(tested, untested, threats, kinds)
    if tested:
        for n, (fid, rows) in enumerate(tested):
            if n == 0 or kinds[tested[n - 1][0]] != kinds[fid]:
                members = [r for f, r in tested if kinds[f] == kinds[fid]]
                verified = sum(1 for r in members if _overall(r) in VERIFIED_VERDICTS)
                lines += ["", f"### {category_name(kinds[fid])} · {verified} of {len(members)} verified", "",
                          "| Result | Finding | Severity | What the test showed |", "| --- | --- | --- | --- |"]
            verdict, anchor, fr = _display_group(rows), _anchor(fid), (rows[0].get("finding_ref") or {})
            places = by_location(rows).values()
            confirmed = f"{sum(_overall(g) == verdict for g in places)} of " if verdict in VERIFIED_VERDICTS else ""
            label = _LABEL.get(verdict, verdict).capitalize() + (
                f" ({confirmed}{len(places)} locations)" if located(rows) else
                f" ({len(rows)} variants)" if len(rows) > 1 else "")
            result = f"{_RESULT_BADGE.get(verdict, '')} " + (f"**{label}**" if verdict == "confirmed" else label)
            link = f"[{_inline(fid, cell=True)}](#{anchor})" if anchor else _inline(fid, cell=True)
            if flags := review_flags(rows):
                result += " · " + " · ".join(flags)
            lead = _lead(rows)
            what = _shown(lead, detail=False) if lead else None
            if verdict == SUPPORTING:
                what = f"{OBSERVED} {MISSING}"
            if verdict in CODE_STANDS:
                what = "Runtime test: " + _no_result_text(rows, threats)
                if verdict == CONTRADICTED_IN_CODE:
                    what = f"{_sentence(review_reason(rows))} {what}"
            if what is None and (negative := not_verified(lead)):
                what = negative["showed"]
                if contradiction(rows):
                    what = f"Contradicts the static analysis, which confirmed it in the code. {what or ''}".rstrip()
            if what is None:
                why = next((w for w in (why_not_confirmed(r, _declared_variant(r, threats)) for r in rows) if w), "")
                what = why[:1].upper() + why[1:] + ("." if why and not why.endswith(".") else "")
            room = 420 if verdict == CONTRADICTED_IN_CODE else 220     # the code review's reason comes first
            lines.append(f"| {result} | {link} · {_inline(fr.get('title') or fr.get('cwe'), 110, cell=True)} | "
                         f"{_rating_text(ratings[fid], threats.get(fid))} | {_inline(what, room, cell=True) or '–'} |")
        groups = {_display_group(rows) for _, rows in tested}
        lines += ["", (_IN_CODE_LEGEND if IN_CODE in groups else "")
                  + (_WEAKNESS_LEGEND if WEAKNESS_IN_CODE in groups else "")
                  + (_CONTRADICTED_LEGEND if CONTRADICTED_IN_CODE in groups else "") + _LEGEND]
    if changed:
        lines += ["", "Ratings changed after verification: " + "; ".join(
            f"[{_inline(fid)}](#{_anchor(fid)}) {_inline(rating['reason'])}" for fid, rating in changed) + "."]
    if untested:
        def rank(item):
            severity = str(_severity_of(threats.get(item[0])) or "").lower()
            return (list(_SEVERITY_BADGE).index(severity) if severity in _SEVERITY_BADGE else 99, str(item[0]))

        lines += ["", "### Not tested", "", "| Finding | Severity | Why not tested |", "| --- | --- | --- |"]
        for fid, rows in sorted(untested, key=rank):
            fr, anchor = (rows[0].get("finding_ref") or {}), _anchor(fid)
            mark = f'<a id="{anchor}"></a>' if anchor else ""
            title = _inline(fr.get("title") or fr.get("cwe"), 110, cell=True)
            why = _inline(_not_tested(rows[0].get("rationale")), 220, cell=True)
            lines.append(f"| {mark}{_inline(fid, cell=True)} · {title} | {_rating_text(None, threats.get(fid))} | "
                         f"{why or '–'} |")
    return lines


def _entry(r: dict, rating: dict | None, *, first: bool, details: bool, analyzer_report: str | None = None,
           several: bool = False, variant: dict | None = None, narrative: list | None = None) -> list[str]:
    """A tested finding (VER-020): a card with result, rating, weakness and the link to the finding in the
    Analyzer's report; what the checked proof showed or why it is not confirmed; limits and deviations; the
    requests; the proof of concept; the cross-run key and files."""
    fr, proof, verdict = (r.get("finding_ref") or {}), r.get("proof") or {}, r["verdict"]
    fid = fr.get("id") or r["result_id"]
    group = _display_group([r])
    anchor, badge = _anchor(fid), _RESULT_BADGE.get(group, "")
    result = f"{badge} {_result_text(group)}"
    if group in CODE_STANDS:
        pass                        # the runtime test's confidence is not that of the static analysis (VER-081)
    elif r.get("confidence"):
        result += f", {_inline(r['confidence'], 20, cell=True)} confidence"
    elif verdict != "not-attempted":
        result += ", confidence unavailable"
    weakness = " · ".join(_inline(v, 60, cell=True) for v in (fr.get("cwe"), _CLASS.get(r.get("class"), r.get("class")))
                          if v)
    head = ["Result", "Severity", "Weakness"]
    cells = [result, _rating_text(rating, unchanged=True) if rating else "–", weakness or "–"]
    if review := r.get("technical_review"):
        head.append("Technical QA")
        cells.append(_inline(review["status"], 40, cell=True))
    if tested := (r.get("timing") or {}).get("finished"):
        head.append("Tested")
        cells.append(_when(tested))
    elif generated := r.get("source_generated"):
        head.append("Original report")
        cells.append(_when(generated))
    if r.get("retained") or (r.get("tested_build") or {}).get("detected_build"):
        head.append("Run / build")
        build = r.get("tested_build") or {}
        cells.append(("Previous run" if r.get("retained") else "This run") + " · "
                     + _inline(build.get("detected_build") or build.get("build_match") or "unknown", cell=True))
    if permission := r.get("write_permission"):     # the operator's answer for this finding (VER-052)
        head.append("Writes")
        cells.append(("allowed by the operator" if permission.get("allowed") else
                      "no answer" if permission.get("answer") == "no answer" else "declined by the operator")
                     + (" for the rest of the run" if permission.get("answer") == "rest of the run" else "")
                     + (f", {_when(permission['at'])}" if permission.get("at") else ""))
    if analyzer_report and fr.get("id") and anchor:
        head.append("In the assessment report")
        cells.append(f"[{_inline(_display_id(fid), cell=True)}]({analyzer_report}#{anchor})")
    if not several and (flags := _evidence_flags([r])):
        head.append("Evidence review")
        cells.append(" · ".join(flags))
    title = (f"##### {badge} {'Location' if fr.get('location') else 'Variant'} {_inline(part(fr) or r['result_id'])}"
             if several else
             f"#### {badge} {_inline(fid)} · {_inline(fr.get('title') or fr.get('cwe'))}")
    out = ["", *([f'<a id="{anchor}"></a>'] if first and anchor else []), title,
           "",
           "| " + " | ".join(head) + " |", "|" + " --- |" * len(head), "| " + " | ".join(cells) + " |"]
    why = why_not_confirmed(r, variant)
    if group in CODE_STANDS:        # VER-081: a plain secondary note, not the finding's result
        out += [*_review_line([r]), "",
                f"Runtime test: {_no_result_text([r]) if why is None else _sentence(f'{NO_RESULT}. {why}')}"]
    if text := contradiction([r]):
        out += ["", f"**Contradiction:** {text}"]
    out += _supporting_lines(r)
    comparison = (r.get("poc") or {}).get("why") or {}
    negative = not_verified(r)
    if negative and negative["flagged"]:     # VER-013: where the assessment saw it, before what the test showed
        out += ["", f"**Why it was flagged:** the assessment's finding at {_code(negative['flagged'])}."]
    if comparison.get("checks"):       # why the verdict follows, as in the images (poc.why_summary)
        out += ["", f"**What the test showed:** {_sentence(comparison['lead'])}", "",
                *(f"- {'✓' if c['ok'] else '✗'} **{_inline(c['name'], 60)}:** {_sentence(c['text'])}"
                  for c in comparison["checks"]),
                "", _sentence(comparison["closing"])]
    elif shown := _shown(r):
        out += ["", f"**What the test showed:** {shown}"]
    elif negative and negative["showed"]:
        out += ["", f"**What the test showed:** {_sentence(negative['showed'])}"]
    if negative:                        # VER-013: what the result rests on and what it does not cover
        if negative["tested"]:
            out += ["", "**Tested:** " + ", ".join(_code(t) for t in negative["tested"]) + "."]
        out += ["", f"**Not tested:** {negative['untested']}. Not verified means these requests did not show the "
                    "weakness, not that it is absent."]
    if why and group not in CODE_STANDS:
        out += ["", f"**Why not confirmed:** {_sentence(why)}"]
    notes = []
    restriction = proof.get("access_restriction")
    if isinstance(restriction, dict) and not any(c.get("name") == "Rule" for c in comparison.get("checks") or []):
        description = restriction.get("restriction") or (
            "Allowed: " + ", ".join(restriction.get("allowed_roles", []))
            + "; denied: " + ", ".join(restriction.get("denied_roles", [])))
        notes.append(f"**Expected access:** {_sentence(description)} "
                     f"Source: {_sentence(restriction.get('source'))}")
    observation = proof.get("access_observation")
    if observation:
        notes.append("**Compared observation:** " + _code(observation.get("pointer") or "literal text")
                     + " = " + _code(str(observation.get("value"))) + "; declared by the operator.")
    for item in proof.get("cookie_observations", []):
        attributes = ", ".join(
            f"{c['name']}: Secure={c['secure']}, HttpOnly={c['httponly']}, SameSite={c['samesite'] or 'missing'}"
            for c in item.get("session_cookies", []))
        notes.append("**Login cookie observation:** " + _code(f"{item['method']} {item['path']}")
                     + f" (HTTP {item['status']}, {_inline(item['role'])}): " + _code(attributes))
    if several:
        limits = _inline(proof.get("scope")) if proof.get("checked") else ""
    else:
        limits = _proof_limits([r])
    if limits:
        notes.append(f"**Limits:** {limits}")
    if rating and rating["changed"]:
        notes.append(f"**Rating changed:** {_sentence(rating['reason'])}")
    review = r.get("technical_review") or {}
    if r["verdict"] == "confirmed" and review.get("status") == "needs-attention" and review.get("issues"):
        # VER-046: an objection QA kept beside a checked proof is named where the result is, not only below.
        notes.append(f"**Technical QA objection:** {_sentence(review['issues'][0].get('detail'))}")
    if group in CODE_STANDS:
        notes.append("**Saved runtime verdict:** `inconclusive`" + (
            f", {_inline(r['confidence'], 20)} confidence" if r.get("confidence") else ""))
    deviations = [*([r["deviation"]] if r.get("deviation") else []),
                  *(o for o in r.get("observations") or [] if o.startswith("Deviation:"))]
    notes += [f"**Deviation:** {_sentence(re.sub(r'^Deviation:[ ]*', '', d))}" for d in deviations]
    if r.get("selection_reason"):
        notes.append(f"**Additionally selected:** {_sentence(r['selection_reason'])}")
    if not _application(r):
        unavailable = [o for o in r.get("observations") or [] if o.startswith("Application screenshot unavailable:")]
        if unavailable:
            reason = re.sub(r"^Application screenshot unavailable:\s*", "", unavailable[0]).split(";")[0]
            notes.append(f"**Application screenshot:** none, {_sentence(reason)}")
    out += ["", *(f"- {note}" for note in notes)] if notes else []
    table = _step_table(r)
    if table:
        rests = "proof rests on" if verdict == "confirmed" else "verdict rests on"
        bold = any(s["decisive"] for s in _steps(r))
        out += ["", f"**Requests**{f' (bold: the steps the {rests})' if bold else ''}", "", *table]
    out += _poc_markdown(r, level=5, steps=False, limitations=False)
    if narrative:
        from .narrative import narrative_markdown

        out += narrative_markdown(r, narrative, variant)
    footer = [f"Cross-run key {_code(fr['match_key'])}"] if fr.get("match_key") else []
    files = [_code(e["path"]) for e in r.get("evidence") or [] if e.get("path")]
    if files:
        footer.append("files: " + ", ".join(files))
    if details and first and anchor:
        footer.append(f"[test details](#details-{anchor})")
    out += ["", " · ".join(footer)] if footer else []
    return out


def _application(r: dict) -> list[dict]:
    """The application screenshots of a result (VER-035)."""
    return [e for e in r.get("evidence") or []
            if e.get("kind") == "screenshot" and (e.get("presentation") == "application" or
                re.search(r"-(?:xss|access-control)-[0-9]+\.png$", e.get("path", ""))) and e.get("path")]


def _evidence_images(r: dict) -> list[dict]:
    """The other images of a verified result (VER-035): every PNG or JPEG screenshot its evidence lists that
    _application does not show, such as its HTTP images and the evidence review's explanation panels. A result of
    another verdict shows none; its images stay in evidence/ and in the files line."""
    if r.get("verdict") not in VERIFIED_VERDICTS:
        return []
    shown = {e["path"] for e in _application(r)}
    return [e for e in r.get("evidence") or [] if e.get("kind") == "screenshot" and e.get("path") not in shown
            and _PLAIN_PATH.fullmatch(path := str(e.get("path") or "")) and ".." not in path.split("/")
            and path.lower().endswith((".png", ".jpg", ".jpeg"))]


def _step_table(r: dict, links: str | None = None) -> list[str]:
    """The requests of a result as a table, the steps its verdict rests on in bold; a line format the table
    cannot split stays as lines in a fence. Paths are the model's choice, so they stay in code spans. With
    `links`, the anchor prefix of _poc_markdown, a step shown below links to its request and response."""
    steps = _steps(r)
    shown = {str(s.get("step")) for s in (r.get("poc") or {}).get("shown") or []} if links else set()
    if not steps:
        return []
    if not all(s["method"] for s in steps):
        return [_fenced("\n".join(_step_line(s) for s in steps), "text")]
    rows = ["| Step | Request | Identity | Answer |", "| --- | --- | --- | --- |"]
    for s in steps[:_MAX_STEP_ROWS]:
        number = f"**{s['step']}**" if s["decisive"] else str(s["step"])
        if str(s["step"]) in shown:
            number = f"[{number}](#{links}-step-{_anchor(s['step'])})"
        request = ("browser " if s["tool"] == "browser_check" else "") + f"{s['method']} {s['path']}"
        rows.append(f"| {number} | {_code(request, cell=True)} | {_inline(s['role'], 60, cell=True)} | "
                    f"{_inline(s['answer'], 120, cell=True)} |")
    if len(steps) > _MAX_STEP_ROWS:
        rows.append(f"| … | {len(steps) - _MAX_STEP_ROWS} more in the HAR file | | |")
    return rows


_PLAIN_PATH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,300}")


def _details(r: dict, *, shared: bool) -> list[str]:
    """The appendix part of a tested finding (VER-020): the test plan, the test agent's own explanation and
    observations, technical QA (VER-046) and evidence review (VER-042). Model text stays in code fences."""
    out = []
    if earlier := r.get("earlier_confirmation"):        # VER-068
        tested = f", tested {_inline(earlier['tested'], 40)}" if earlier.get("tested") else ""
        out += ["", f"**Started from an earlier confirmation:** run {_inline(earlier.get('run'), 60)}{tested}. Its "
                "requests were a starting point for the test agent, not evidence."]
    if prepared := r.get("preparation_from"):           # VER-085
        out += ["", "**Preparation from other findings of this run** (a starting point, not evidence): " + "; ".join(
            f"{_inline(p['finding'], 40)} sent {_inline(p['request'], 120)}, answered {p['status']}"
            for p in prepared) + "."]
    if r.get("planning"):
        plan = yaml.safe_dump(r["planning"], sort_keys=False, allow_unicode=True, width=110).rstrip()
        out += ["", "**Test plan** (assumptions are not proof)", "", _fenced(plan, "yaml")]
    if r.get("rationale") and not r.get("limits_hit"):
        out += ["", "**Test agent's explanation** (not proof)", "", _fenced(str(r["rationale"]), "text")]
    notes = [o for o in r.get("observations") or []
             if not o.startswith(("Application screenshot unavailable:", "Deviation:", COMPOSED_NOTE,
                                  _MODEL_CALL_FAILED))]
    if notes:
        out += ["", "**Other observations** (not verified)", "", _fenced("\n".join(notes), "text")]
    return out + (_technical_review_markdown(r, 4) if shared else _review_markdown(r, 4))


def _fenced(text: str, info: str = "http") -> str:
    """`text` in a code fence longer than any backtick run inside it, so target content cannot close it."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{info}\n{text}\n{fence}"


def _review_markdown(r: dict, level: int) -> list[str]:
    technical = _technical_review_markdown(r, level)
    return technical + _evidence_markdown([r], level)


def _variant_names(rows: list[dict]) -> dict[str, str]:
    """The reviewer keys issues by evidence id. Display the assessment's variant name when available."""
    names = {}
    for row in rows:
        ref = row.get("finding_ref") or {}
        if part(ref) and ref.get("variant_digest"):
            names[f"{ref.get('id')}-{ref['variant_digest'][:16]}"] = part(ref)
    return names


def _evidence_markdown(rows: list[dict], level: int) -> list[str]:
    names, out = _variant_names(rows), []
    for review in _evidence_reviews(rows):
        out.extend(_review_details(review, level, names))
    return out


def _review_details(review: dict, level: int, names: dict) -> list[str]:
    shown = review.get("images_reviewed") or []
    seen = ("Screenshots a model reviewed: " + ", ".join(f"`{p}`" for p in shown) + "." if shown
            else "No screenshot was shown to a model.")
    status = (f"{_inline(review['status'], 40)} after {_inline(review['rounds'], 4)} of 2 correction rounds and "
              f"{_inline(review['reviews'], 4)} reviews")
    out = ["", f"{'#' * level} Evidence review", "",
           f"{status[:1].upper() + status[1:]}. The review judges how the evidence is presented, not the verdict. "
           f"{seen}"]
    # The reviewer's words, first sentence each: model text, so it stays in a fence.
    text = [_first_sentence(review.get("reason"), 300)] if review.get("reason") else []
    if review["issues"]:
        text += ["", "Open issues:"]
        for issue in review["issues"]:
            key = issue.get("variant")
            prefix = f"{names.get(key, key)}: " if key else ""
            text.append(f"- {prefix}{_first_sentence(issue['detail'])}")
    if text:
        out += ["", _fenced("\n".join(text), "text")]
    return out


def _technical_review_markdown(r: dict, level: int) -> list[str]:
    """Technical questions stay visible beside, and separate from, checked proof (VER-046)."""
    review = r.get("technical_review")
    if not review:
        return []
    out = ["", f"{'#' * level} Technical QA", "",
           f"{_inline(review['status'], 40)}. {review['reviews']} technical reviews and "
           f"{review['rounds']} correction rounds for this variant; the finding shares at most two rounds. "
           "QA does not assign the technical verdict."]
    text = [review.get("reason", "")]
    for item in review.get("observations", []):
        text.append(f"QA interpretation from review {item['review']}. Step {item['step']} ({item['status']}). "
                    f"{item['summary']}")
    if review.get("inspected_steps"):
        text.append("Additional recorded responses inspected: " + ", ".join(map(str, review["inspected_steps"])))
    for issue in review.get("issues", []):
        text += ["", issue["detail"], "Follow-up question: " + issue["question"]]
    return out + ["", _fenced("\n".join(text), "text")]


def _poc_markdown(r: dict, level: int = 4, *, steps: bool = True, limitations: bool = True,
                 links: str | None = None, portable: bool = False) -> list[str]:
    """The proof of concept (VER-034, VER-035): the application screenshots with the test agent's explanation,
    with `limitations` why there is none, for a verified result its other images, with `steps` the requests as a
    table, then each step the verdict rests on as one HTTP excerpt of request and response, ⟦…⟧ around what the
    proof rests on. With `links`, a prefix for anchors unique in the document (VER-038), the table links each shown
    step to its excerpt. Portable copies name private HAR files without linking to absent sidecars,
    and what the Verifier left out of the agent's presentation stays in verification.md."""
    poc = r.get("poc") or {}
    application = _application(r)
    out = []
    if application:
        out += ["", f"{'#' * level} Exploit in the application", ""]
        for ev in application:
            out += [f"![Application screenshot {ev['path']}]({ev['path']})", ""]
            details = []
            if ev.get("source") == "recorded-html":
                details.append("Rendered from a recorded response; scripts and external resources disabled.")
            elif ev.get("source") == "live-browser":
                details.append("Application browser capture; highlights and captions added by the Verifier.")
            if ev.get("proof_step"):
                details.append(f"Illustrates recorded step {ev['proof_step']}.")
            if ev.get("role"):
                details.append(f"View as {ev['role']}.")
            if ev.get("executed_via"):
                details.append("Dialog drawn from the recorded execution event.")
            if ev.get("credential_masked"):
                details.append("Known credentials masked; each placeholder names its account and kind.")
            if details:
                out += [_fenced(" ".join(details), "text"), ""]
            if ev.get("explanation"):      # model text: fenced, so it stays text (VER-035)
                out += [_fenced(f"Test agent's explanation: {ev['explanation']}", "text"), ""]
    elif limitations:
        unavailable = [o for o in r.get("observations") or [] if o.startswith("Application screenshot unavailable:")]
        out += ["", *(_sentence(o) for o in dict.fromkeys(unavailable))] if unavailable else []
    images = _evidence_images(r)
    if images:
        out += ["", f"{'#' * level} Evidence images", ""]
        for ev in images:
            out += [f"![Evidence image {ev['path']}]({ev['path']})", ""]
    if not poc.get("steps") or not (steps or poc.get("shown")):
        return out
    out += ["", f"{'#' * level} Proof of concept", ""]
    if steps:
        out += [*_step_table(r, links), ""]
    note = "⟦…⟧ marks what the proof rests on. " if any("request_excerpt" in s for s in poc.get("shown") or []) else ""
    if poc.get("file"):
        har = str(poc["file"])
        note += (f"All requests and responses: [{har}]({quote(har)})."
                 if links and not portable and _PLAIN_PATH.fullmatch(har) and ".." not in har.split("/")
                 else f"All requests and responses: {_code(poc['file'])}.")
    out += [note.strip()] if note.strip() else []
    # VER-059: the test agent's presentation, its words fenced as model text, or why the Verifier composed it.
    composed = poc.get("presentation") or {}
    agent = composed.get("composed_by") == "test-agent"
    if agent:
        left_out, not_shown = composed.get("left_out") or [], composed.get("not_shown") or []
        out += ["", "The test agent chose the steps, excerpts and marks below; the Verifier found each in the record."
                + (f" It left out {_inline('; '.join(left_out), 600)}." if left_out and not portable else "")
                + (" After them follow, as the Verifier shows them, the steps the verdict also rests on that the "
                   f"test agent left out: {', '.join(_inline(n, 8) for n in not_shown)}." if not_shown else "")]
        out += ["", _fenced(f"Test agent's account: {composed['summary']}", "text")] if composed.get("summary") else []
    elif composed.get("reason"):
        out += ["", _fenced(f"Excerpts composed by the Verifier: {composed['reason']}.", "text")]
    parsed = {s["step"]: s for s in _steps(r)}
    for shown in poc.get("shown") or []:
        s = parsed.get(shown["step"]) or {}
        mine = agent and shown.get("composed_by") != "verifier"     # a step the agent's presentation shows
        title = f"**Step {_inline(shown['step'], 8)}**"
        if shown.get("role") in ROLE_TITLES:     # the normal requests come first, then the attacks (VER-035)
            title = (f"**{ROLE_TITLES[shown['role']]} · step {_inline(shown['step'], 8)}**"
                     + (f" ({_inline(shown['role_label'], 80)})" if shown.get("role_label") and not mine else ""))
        if s.get("method"):
            title += (f" · {_code(s['method'] + ' ' + s['path'])} as {_inline(s['role'], 60)} → "
                      f"{_inline(s['answer'], 80)}")
        facts = shown.get("facts") or []
        if mine and shown.get("role_label"):       # model text stays in the fence
            facts = [f"Test agent: {shown['role_label']}", *facts]
        out += ["", *([f'<a id="{links}-step-{_anchor(shown["step"])}"></a>'] if links else []), title]
        if facts:
            out += ["", _fenced("\n".join(facts), "text")]
        if any(str(f).startswith("opened in the browser:") for f in facts):
            out += ["", "The page's first request below; the part after # stays in the browser."]
        request = shown.get("request_excerpt", shown["request"]).rstrip()
        response = shown.get("response_excerpt", shown["response"]).rstrip()
        out += ["", _fenced(f"{request}\n\n{response}")]
    return out


def _annotation_time(row: dict, meta: dict) -> str | None:
    """A skipped result has a record time, but no test time (VER-021, VER-027, VER-037)."""
    if not row or row.get("verdict") == "not-attempted":
        return None
    return (row.get("timing") or {}).get("finished") or row.get("source_generated") or meta.get("generated")


def build_annotations(doc: dict, *, verification_report: str) -> dict:
    """Produce the AppSec Analyzer re-ingest document (VER-021)."""
    meta = doc["meta"]
    annotations = []
    for r in doc["results"]:
        fr = r.get("finding_ref", {})
        annotations.append({
            "tested_build": _tested_build(r, meta), "retained": r.get("retained", False),
            "finding_id": fr.get("id"),
            "match_key": fr.get("match_key"),
            "instance": fr.get("instance"),
            "class": r.get("class"),
            "verdict": r["verdict"],
            "confidence": r.get("confidence"),
            "rationale": r.get("rationale"),
            "tested_scope": {k: (r.get("proof") or {})[k]
                             for k in ("checked", "contract", "variant", "tested_path", "scope")
                             if k in (r.get("proof") or {})},
            "verified_at": _annotation_time(r, meta),
            "result_ref": r.get("result_id"),
            # Screenshots and recorded responses can show target data and stay out of the export (VER-022).
            "evidence_ref": next((e.get("path") for e in r.get("evidence") or []
                                  if e.get("kind") not in ("screenshot", "har")), None),
        })
    return {
        "meta": {
            "schema_version": 1,
            "generated": meta.get("generated"),
            "verifier_version": meta.get("verifier_version"),
            "source_assessment": meta.get("source_assessment"),
            "source_assessment_sha256": meta.get("source_assessment_sha256"),
            "verification_report": verification_report,
            "target": {
                "base_url": meta.get("target", {}).get("base_url"),
                "environment": meta.get("target", {}).get("environment"),
                "build_match": meta.get("target", {}).get("build_match"),
            },
        },
        "annotations": annotations,
    }


ANNOTATION_SCHEMA_VERSION = 2


def _rating_input(rows: list[dict], coverage: str | None) -> tuple[str | None, bool]:
    """The verdict a threat's rating after verification rests on (VER-039), and whether its proof was checked.
    Of several variants, one confirmed variant counts; a block counts only when every variant was blocked;
    otherwise the variants' verdict as verification.md gives it."""
    def checked(row):
        return (row.get("proof") or {}).get("checked") is True

    if any(row["verdict"] == "confirmed" and checked(row) for row in rows):
        return "confirmed", True
    if coverage in (None, "complete") and rows and all(
            row["verdict"] == "blocked-by-control" and checked(row) for row in rows):
        return "blocked-by-control", True
    return _overall(rows), False


def _coverage(threat: dict, variants: list[dict]) -> str | None:
    """``complete`` when each variant the threat names has a checked proof, else ``partial``; None for a threat
    tested without variants. Of a grouped finding each location counts: one confirmed variant or a checked proof for
    all of its variants settles it (VER-082)."""
    if located(variants):
        def checked(row):
            return (row.get("proof") or {}).get("checked") is True

        return "complete" if all(any(row["verdict"] == "confirmed" and checked(row) for row in rows)
                                 or all(map(checked, rows)) for rows in by_location(variants).values()) else "partial"
    if not any(row["finding_ref"].get("variant") for row in variants):
        return None
    expected = {v["id"] for v in (threat.get("verification_context") or {}).get("variants", [])}
    completed = {(row.get("proof") or {}).get("variant") for row in variants
                 if (row.get("proof") or {}).get("checked") is True}
    return "complete" if expected and expected <= completed else "partial"


def rating_after_verification(threat: dict, rows: list[dict]) -> dict:
    """The rating after verification (VER-039) of a threat from the results of its tested variants, as
    `annotate_assessment` gives it; the console shows it as soon as the last variant is done."""
    from .rating import rate

    coverage = _coverage(threat, rows)
    return rate(threat, *_rating_input(rows if coverage else rows[:1], coverage))


_TESTED_SCOPE = ("checked", "contract", "variant", "tested_path", "scope")


def _tested_scope(row: dict) -> dict:
    """What a result's checked proof covers (VER-013); never what it observed in the target's answers."""
    proof = row.get("proof") or {}
    return {k: proof[k] for k in _TESTED_SCOPE if k in proof}


def _pointers(rows: list[dict]) -> dict:
    """Paths of the proof of concept and screenshots, relative to the report (VER-027); never their content."""
    har = [row["poc"]["file"] for row in rows if (row.get("poc") or {}).get("file")]
    shots = [ev["path"] for row in rows for ev in row.get("evidence") or []
             if ev.get("kind") == "screenshot" and ev.get("path")]
    return {"proof_of_concept": list(dict.fromkeys(har)), "screenshots": list(dict.fromkeys(shots))}


def annotate_assessment(assessment: dict, doc: dict, *, verification_report: str) -> dict:
    """Return a copy of the assessment with an additive `dynamic_verification`
    block on each matched finding and a top-level `dynamic_verification` record
    of the run that wrote them (VER-027): verdict, confidence, the rating after
    verification (VER-039) and pointers to the proof of concept and screenshots.
    Never changes or removes a finding. The key is the Verifier's own: AppSec
    Analyzer uses `threats[].verification` for its static verification findings
    (REQ-040). The fields are defined in schemas/annotated-assessment.schema.yaml."""
    from ..loader import qualified
    from ..matchkey import match_key
    from .rating import rate

    by_id = {r["finding_ref"]["id"]: r for r in doc["results"] if r["finding_ref"].get("id")}
    # The cross-run key finds a result whose finding has another id in this assessment, and only for a finding
    # that alone carries that key: another finding that shares the key of a tested one was not tested.
    # The keys of an assessment of several repositories name the repository (VER-007); the copy keeps its locations.
    keyed = qualified(assessment).get("threats") or []
    threats = [t for t in keyed if isinstance(t, dict)]
    present = {t.get("id") for t in threats}
    unmatched = [match_key(t) for t in threats if t.get("id") not in by_id]
    by_key = {}
    for r in doc["results"]:
        mk = r["finding_ref"].get("match_key")
        if mk and r["finding_ref"].get("id") not in present and unmatched.count(mk) == 1:
            by_key.setdefault(mk, r)

    import copy
    out = copy.deepcopy(assessment)
    out["dynamic_verification"] = {
        "schema_version": ANNOTATION_SCHEMA_VERSION,
        "context_counts": context_counts(threats),
        "generated": doc["meta"].get("generated"),
        "verifier_version": doc["meta"].get("verifier_version"),
        "verification_report": verification_report,
    }
    for t, k in zip(out.get("threats") or [], keyed, strict=True):
        if not isinstance(t, dict):
            continue
        r = by_id.get(t.get("id")) or by_key.get(match_key(k) or "")
        if not r:
            continue
        # A grouped finding matched by its cross-run key keeps the results of all its locations (VER-082).
        fid = r["finding_ref"].get("id") if r["finding_ref"].get("location") else t.get("id")
        variants = [row for row in doc["results"] if row["finding_ref"].get("id") == fid]
        coverage = _coverage(t, variants)
        rows = variants if coverage else [r]
        # One verdict for all variants, as verification.md gives it; the head cites the result that carries it.
        verdict = _overall(rows)
        lead = _lead(rows)
        t["dynamic_verification"] = {
            "context": annotation_context(t, rows),
            "verdict": verdict,
            "confidence": lead.get("confidence"),
            # When the result was tested, also for one kept from an earlier run (VER-037).
            "verified_at": _annotation_time(lead, doc["meta"]),
            "verifier_version": doc["meta"].get("verifier_version"),
            "result_ref": lead.get("result_id"),
            "tested_scope": _tested_scope(lead),
            "tested_build": _tested_build(lead, doc["meta"]), "retained": lead.get("retained", False),
        }
        if coverage:
            t["dynamic_verification"].update({
                "coverage": coverage,
                "variants": [{"variant": row["finding_ref"].get("variant"),
                              **({"location": row["finding_ref"]["location"]}
                                 if row["finding_ref"].get("location") else {}), "verdict": row["verdict"],
                              "result_ref": row["result_id"], "tested_scope": _tested_scope(row),
                              "tested_build": _tested_build(row, doc["meta"]), "retained": row.get("retained", False)}
                             for row in variants],
            })
        t["dynamic_verification"]["rating"] = rate(t, *_rating_input(rows, coverage))
        t["dynamic_verification"].update(_pointers(rows))
    return out
