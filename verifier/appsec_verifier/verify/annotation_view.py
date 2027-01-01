"""Presentation of the saved results in an assessment (VER-027, VER-035, VER-038, VER-039, VER-081).

Keep this projection separate from proof checks, ratings and the machine-readable verdict vocabulary.
One row is one Analyzer finding. Only the results cited by that finding can supply runtime observations.
"""

from __future__ import annotations

from collections import Counter
from typing import NamedTuple

from ..locations import located, location_results, tested_text
from ..static_evidence import (
    CONTRADICTED_IN_CODE,
    IN_CODE,
    WEAKNESS_IN_CODE,
    contradiction,
    review_reason,
    with_static_evidence,
)
from .annotation_context import annotation_context
from .effort import short_reason
from .poc import TARGET_DATA_NOTE
from .probes import proof_shown
from .rating import LEVELS
from .report import (
    RUN_LIMITS,
    VERIFIED_VERDICTS,
    _application,
    _display_group,
    _gap,
    _lead,
    _overall,
    review_flags,
)
from .supporting import SUPPORTING


def _mechanism_only(lead: dict) -> bool:
    proof = lead.get("proof") or {}
    return (lead.get("class") == "injection" and lead.get("verdict") == "confirmed"
            and proof.get("checked") is True and proof.get("form") not in ("auth-artifact", "auth-resource"))


def _reason(block: dict, rows: list[dict], lead: dict) -> str:
    """Summarise the recorded limitation without treating an agent explanation as proof."""
    if not rows:
        return "No matching result in this run"
    if block["verdict"] == "not-attempted":
        gap = _gap(rows)
        if gap == "other or unknown":
            return short_reason(rows[0])
        return gap.capitalize()
    if block["verdict"] == "inconclusive":
        if not lead:
            return f"{'Location' if located(rows) else 'Variant'} results differ"
        if lead.get("limits_hit"):
            return short_reason(lead)
        if lead.get("class") == "xss" and not any(
            step.get("tool") == "browser_check" for step in (lead.get("poc") or {}).get("steps") or []
        ):
            reports = [s.lower() for s in lead.get("observations") or [] if isinstance(s, str)]
            if any("browser_check" in s and "refused" in s and "route" in s for s in reports):
                return "Agent reports a route restriction on the browser check"
            if any("refused" in s and ("scope" in s or "outside" in s) for s in reports):
                return "Agent reports a scope restriction before browser verification"
            return "No browser execution proof recorded"
        return short_reason(lead)
    if lead.get("verdict") in VERIFIED_VERDICTS:
        proof = lead.get("proof") or {}
        if proof.get("checked") is not True:
            return "No checked proof recorded"
        if _mechanism_only(lead):
            return "Further impact remains unverified"
        if shown := proof_shown(proof, lead.get("class")):
            return shown[0]
    return ""


def _screenshots(rows: list[dict]) -> dict[str, set[str]]:
    images = {"application": set(), "rendered": set(), "http": set(), "explanation": set(), "other": set()}
    for row in rows:
        application = {e["path"] for e in _application(row)}
        for e in row.get("evidence") or []:
            if e.get("kind") != "screenshot" or not (path := e.get("path")):
                continue
            if path in application:
                group = "rendered" if e.get("source") == "recorded-html" else "application"
            elif e.get("presentation_review") or "-explanation-" in path:
                group = "explanation"
            else:
                group = "http" if "-http-" in path else "other"
            images[group].add(path)
    return images


def findings(annotated: dict, doc: dict) -> tuple[dict, list[dict], list[dict]]:
    """Return original result rows, display copies of all findings and the tested subset."""
    results = {r["result_id"]: r for r in doc["results"] if r.get("result_id")}
    entries, tested = [], []
    for t in annotated.get("threats") or []:
        if not isinstance(t, dict) or not t.get("id"):
            continue
        block = t.get("dynamic_verification") or {}
        refs = block.get("variants") or [block]
        rows = [with_static_evidence(results[v["result_ref"]], t) for v in refs if v.get("result_ref") in results]
        results.update((r["result_id"], r) for r in rows)
        lead = _lead(rows) if rows else {}
        verdict = _display_group(rows) if rows else "unmatched"
        if not rows:
            severity = t.get("effective_severity") or t.get("risk")
            block = {"verdict": verdict, "rating": {"changed": False, "analyzer": {"severity": severity}}}
        skipped = verdict in ("not-attempted", "unmatched")
        reason = _reason(block, rows, lead)
        partial = verdict in VERIFIED_VERDICTS and block.get("coverage") == "partial" and not located(rows)
        if partial:
            reason = " · ".join(filter(None, ("Only some variants have checked results", reason)))
        if verdict in VERIFIED_VERDICTS and located(rows):      # VER-082: the section lists the other locations
            reason = " · ".join(filter(None, (reason, location_results(rows, _overall)[0], tested_text(rows))))
        images = _screenshots(rows)
        view = {**block, "verdict": verdict, "reason": reason, "partial": partial,
                "context": annotation_context(t, rows),
                "mechanism_only": _mechanism_only(lead), "contradiction": contradiction(rows),
                "review_reason": review_reason(rows) if verdict == CONTRADICTED_IN_CODE else "",
                "review_flags": [_READER_FLAGS.get(flag, flag) for flag in review_flags(rows)],
                "images": images, "tested": not skipped,
                "gap": (_gap(rows) if rows else "outside this run") if skipped else "",
                "unsupported": skipped and reason == "Unsupported or incomplete"}
        entry = {**t, "dynamic_verification": view}
        entries.append(entry)
        if not skipped:
            tested.append(entry)
    return results, entries, tested


# The names of an internal review step say nothing to a reader of the Analyzer's report (VER-046).
_READER_FLAGS = {"Technical QA needs attention": "Open technical questions",
                 "Technical QA stopped": "Technical review incomplete"}


def context_note(block: dict) -> str:
    """Keep the supplied context separate from the provenance recorded for actual attempts."""
    context = block["context"]
    status = {"variants": "Analyzer provided request variants", "no-variant": "Analyzer recorded no request variant",
              "none": "Analyzer context missing"}[context["status"]]
    if not block["tested"]:
        return status
    labels = {"analyzer-variant": "Analyzer variant", "assessment": "other assessment details",
              "verifier-derived": "Verifier derivation", "unknown": "unknown"}
    sources = context["sources"]
    if not sources:
        return status + " · No request source recorded"
    label = "Request source" if len(sources) == 1 else "Request sources"
    note = label + ": " + ", ".join(labels[key] for key in sources)
    if context["status"] == "variants" and "analyzer-variant" in sources:
        return note
    return status + " · " + note


def rating_change(block: dict) -> str:
    rating = block["rating"]
    if not rating.get("changed"):
        return ""
    return " · ".join(
        f"{key.capitalize()} {rating['analyzer'][key]} → {rating['after_verification'][key]}"
        for key in ("severity", "likelihood")
        if rating["analyzer"][key] != rating["after_verification"][key]
    )


NO_SCREENSHOT = "No application screenshot recorded"


def image_note(block: dict) -> str:
    images = block["images"]
    return " · ".join(filter(None, [
        "Application screenshot recorded" if images["application"] else NO_SCREENSHOT,
        "Rendered response" if images["rendered"] else "",
        "HTTP evidence image" if images["http"] else "",
        "Explanation image" if images["explanation"] else "",
        "Other evidence image" if images["other"] else "",
    ]))


def _note(first: str, *rest: str) -> str:
    return first + "".join(f" {sentence}" for sentence in rest if sentence)


def _verified_note(verified: list[dict]) -> str:
    """The limits of the proof, next to the number they qualify."""
    indirect = sum(b["verdict"] == "shown-without-exploit" for b in verified)
    mechanism = sum(b["mechanism_only"] for b in verified)
    partial = sum(b["partial"] for b in verified)
    limits = ", ".join(filter(None, [
        f"{mechanism} {'proves' if mechanism == 1 else 'prove'} only the injection itself" if mechanism else "",
        f"{partial} {'was' if partial == 1 else 'were'} tested on only some variants" if partial else "",
    ]))
    return _note(f", {indirect} of them without exploit." if indirect else "." if limits else "",
                 limits and limits + ".")


def _outcomes(tested: list[dict]) -> list[tuple[str, str]]:
    """One line per kind of result, runtime results first (VER-081: confirmed in code is counted apart)."""
    counts = Counter(b["verdict"] for b in tested)
    verified = [b for b in tested if b["verdict"] in VERIFIED_VERDICTS]
    negative = {label: counts[v] for v, label in
                (("blocked-by-control", "blocked by a control"), ("not-reproducible", "not reproduced")) if counts[v]}
    reasons = ", ".join(label if len(negative) == 1 else f"{n} {label}" for label, n in negative.items())
    lines = [(len(verified), "verified", _verified_note(verified)),
             (sum(negative.values()), "not verified", f": {reasons}"),
             (counts[IN_CODE], "confirmed in code", ", no runtime result"),
             (counts[WEAKNESS_IN_CODE], "weakness only", ", no runtime result"),
             (counts[CONTRADICTED_IN_CODE], "contradicted in code", ", no runtime result"),
             (counts[SUPPORTING], "undecided with supporting evidence", ""),
             (counts["inconclusive"], "undecided", "")]
    return [(f"{n} {label}", note) for n, label, note in lines if n]


def _untested(blocks: list[dict]) -> str:
    """Name the usual gaps. The table gives the reason of every finding, the rare ones included."""
    gaps = Counter(b["gap"] for b in blocks if not b["tested"])
    other = gaps.pop("other or unknown", 0)
    parts = [f"{n} {gap}" for gap, n in gaps.most_common()]
    if other:
        parts.append(f"{other} other {'reason' if other == 1 else 'reasons'}")
    return ", ".join(parts)


def _rating_direction(rating: dict) -> str:
    """A change of the likelihood alone counts too: the severity can already be at its highest level."""
    for key in ("severity", "likelihood"):
        before, after = rating["analyzer"][key], rating["after_verification"][key]
        if before != after and before in LEVELS and after in LEVELS:
            return "raised" if LEVELS.index(after) > LEVELS.index(before) else "lowered"
    return "changed"


def _ratings(tested: list[dict]) -> tuple[str, str]:
    directions = Counter(_rating_direction(b["rating"]) for b in tested if b["rating"]["changed"])
    changed = sum(directions.values())
    if not changed:
        return "No rating changed", "."
    detail = ", ".join(f"{directions[d]} {d}" for d in ("raised", "lowered") if directions[d])
    return f"{changed} {'rating' if changed == 1 else 'ratings'} changed", f": {detail}." if detail else "."


_BUILD = {"match": "The tested build matches the assessed code.",
          "mismatch": "The tested build differs from the assessed code."}
_BUILD_UNKNOWN = "The tested build could not be matched to the assessed code."


class Summary(NamedTuple):
    """The text above the summary table. Each pair is a phrase to emphasise and the plain text after it."""

    stopped: str                            # why the run is partial, or ""
    coverage: str
    outcomes: list[tuple[str, str]]
    totals: list[tuple[str, str]]
    limits: str


def summary(doc: dict, entries: list[dict]) -> Summary:
    """Count each finding once. A run can finish with unsupported findings."""
    blocks = [t["dynamic_verification"] for t in entries]
    tested = [b for b in blocks if b["tested"]]
    rows = [r for r in doc["results"] if not r.get("retained")]
    limit = next((r["limits_hit"] for r in rows if r.get("limits_hit") in RUN_LIMITS), None)
    if doc["meta"].get("interrupted"):
        stopped = "Partial run: interrupted."
    else:
        stopped = f"Partial run: {limit} limit reached." if limit else ""
    totals = []
    if untested := len(blocks) - len(tested):
        totals.append((f"{untested} not tested", f": {_untested(blocks)}."))
    if tested:
        totals.append(_ratings(tested))
    build = _BUILD.get((doc["meta"].get("target") or {}).get("build_match"), _BUILD_UNKNOWN)
    return Summary(stopped, f"{len(tested)} of {len(blocks)} {'finding' if len(blocks) == 1 else 'findings'} tested",
                   _outcomes(tested), totals,
                   f"{build} Results cover only the checks shown. Images and excerpts {TARGET_DATA_NOTE}.")
