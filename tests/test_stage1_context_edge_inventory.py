"""Drift guard for Stage-1 inputs that consumer contracts name only in their own text."""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_hidden_edges_still_exist_in_consumer_contracts():
    prompt_markers = {
        "agents/appsec-recon-scanner.md": (
            ".recon-patterns.json",
            "data/scan-excludes.yaml",
            "agents/shared/recon-output-template.md",
        ),
        "agents/appsec-actor-discoverer.md": (".recon-signals.json",),
        "agents/appsec-control-analyst.md": ("Requirements violations",),
        "scripts/contexts/build_stride_evidence_bundles.py": ("path_routing",),
        "agents/appsec-triage-validator.md": (".recon-summary.md", "data/critical-criteria.yaml"),
        "agents/appsec-abuse-case-verifier.md": ("ABUSE_CASE_CONTEXT_PATH",),
    }
    for relative, markers in prompt_markers.items():
        text = (REPO_ROOT / relative).read_text(encoding="utf-8")
        for marker in markers:
            assert marker in text, f"{relative} no longer names input {marker}"
