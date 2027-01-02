"""Analyzer context availability and recorded request sources for annotations (VER-027, VER-038).

Mirror runtime_details and GAP_NOTES in AppSec Analyzer's scripts/shared/assessment_sources.py
(REQ-049). The descriptions there are exact historical markers. Other text stays an open question.
These classifications describe the input and the run record only, never eligibility or proof.
"""

from __future__ import annotations

from collections import Counter

GAP_NOTES = (
    "The analysis supplied no runtime context; request mapping and runtime-test applicability remain unresolved.",
    "Runtime context was removed after validation failed; source-grounded test details remain unresolved.",
)
CONTEXT_GROUPS = ("variants", "no-variant", "none")
REQUEST_SOURCES = ("analyzer-variant", "assessment", "verifier-derived")


def context_status(threat: dict) -> str:
    """Classify a validated finding once, independently of its inclusion in a run."""
    context = threat.get("verification_context")
    if not isinstance(context, dict):
        return "none"
    if context.get("variants"):
        return "variants"
    questions = context.get("unknowns") or []
    if questions and all(question in GAP_NOTES for question in questions):
        return "none"
    return "no-variant"


def context_counts(threats: list[dict]) -> dict[str, int]:
    """Use all assessment findings, including those outside the run or without a visible card."""
    counts = Counter(context_status(t) for t in threats if isinstance(t, dict) and t.get("id"))
    return {key: counts[key] for key in CONTEXT_GROUPS}


def annotation_context(threat: dict, rows: list[dict]) -> dict:
    """Report available request sources across attempts. Never infer them from an agent's prose."""
    sources = set()
    for row in rows:
        if row.get("verdict") == "not-attempted":
            continue
        recorded = row.get("request_sources")
        if isinstance(recorded, list):
            sources.update(key for key in REQUEST_SOURCES if key in recorded)
        elif (row.get("finding_ref") or {}).get("variant"):
            # Older reports still identify the variant assigned to this attempt.
            sources.add("analyzer-variant")
        else:
            sources.add("unknown")
    return {"status": context_status(threat),
            "sources": [key for key in (*REQUEST_SOURCES, "unknown") if key in sources]}
