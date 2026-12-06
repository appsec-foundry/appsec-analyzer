"""Drift-guard tests for the sonnet-economy routing tier.

Pins the per-depth × per-agent model assignment so future edits to
``scripts/runtime/resolve_config.py → EXTENDED_MODEL_MATRIX`` cannot silently
drift away from the documented routing policy.

Routing policy (verified against agent specs). Sonnet 4.6 is never selected: every
Sonnet-tier SUBAGENT is pinned to the concrete latest Sonnet (5.5) instead of the bare
`sonnet` alias (which follows the host session); the ORCHESTRATOR stays the alias because
it IS the session model.

| Agent              | Quick     | Standard      | Thorough  |
|--------------------|-----------|---------------|-----------|
| context-resolver   | Haiku     | Haiku         | Haiku     |
| recon-scanner      | Sonnet 5.5| Sonnet 5.5    | Sonnet 5.5|
| qa-routine         | Haiku     | Haiku         | Sonnet 5.5|
| qa-content         | Sonnet 5.5| Sonnet 5.5    | Sonnet 5.5|
| config-scanner     | Haiku     | Haiku         | Haiku     |
| orchestrator       | alias     | alias         | alias     | (= host session)
| renderer           | Sonnet 5.5| Sonnet 5.5    | Sonnet 5.5|
| abuse-verifier     | Sonnet 5.5| Sonnet 5.5    | Sonnet 5.5|

Default tier (sonnet / opus-cheap / opus) routes the two pure-extraction
agents (context-resolver, config-scanner) to Haiku as well. Recon discovers
components and interfaces on Sonnet 5.5 at every depth and tier
(docs/model-selection.md).
The Sonnet 5.5 pin is skipped for the explicit `sonnet` tier
(`--reasoning-model sonnet`), which keeps the alias so the user gets latest
Sonnet. Override per-agent via env var: APPSEC_<AGENT>_MODEL.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest


def _load_resolver():
    spec = importlib.util.spec_from_file_location(
        "_rc",
        Path(__file__).parent.parent / "scripts" / "runtime/resolve_config.py",
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Version-less aliases — the resolver emits these short names so the run
# always binds to the latest model of each tier. Tests pin the alias, never
# a pinned version, so a model bump never breaks the routing drift-guard.
HAIKU = "haiku"
SONNET = "sonnet"
SONNET5 = "claude-sonnet-5-5"


# ---------------------------------------------------------------------------
# Per-depth routing assertions — one row per (depth × agent)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "depth,agent,expected",
    [
        # Quick — pure-extraction agents on Haiku, recon and qa_content pinned to 5.5;
        # orchestrator stays the alias (= host session).
        ("quick", "context_resolver", HAIKU),
        ("quick", "recon_scanner", SONNET5),
        ("quick", "qa_routine", HAIKU),
        ("quick", "qa_content", SONNET5),
        ("quick", "config_scanner", HAIKU),
        ("quick", "orchestrator", SONNET),
        # Standard — qa_content pinned to 5.5 (mechanical/contract stage).
        ("standard", "context_resolver", HAIKU),
        ("standard", "recon_scanner", SONNET5),
        ("standard", "qa_routine", HAIKU),
        ("standard", "qa_content", SONNET5),
        ("standard", "config_scanner", HAIKU),
        ("standard", "orchestrator", SONNET),
        # Thorough — qa_routine + qa_content pinned to 5.5; extraction pair Haiku;
        # orchestrator stays the alias.
        ("thorough", "context_resolver", HAIKU),
        ("thorough", "recon_scanner", SONNET5),
        ("thorough", "qa_routine", SONNET5),
        ("thorough", "qa_content", SONNET5),
        ("thorough", "config_scanner", HAIKU),
        ("thorough", "orchestrator", SONNET),
    ],
)
def test_haiku_economy_routing(depth, agent, expected):
    rc = _load_resolver()
    out = rc.resolve_extended_models("sonnet-economy", depth)
    assert out[f"{agent}_model"] == expected, (
        f"sonnet-economy + {depth} → {agent} expected {expected!r}, got {out[f'{agent}_model']!r}"
    )


# ---------------------------------------------------------------------------
# Default tier (sonnet/opus-cheap/opus) — must be unchanged from today
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tier", ["sonnet", "opus-cheap", "opus"])
@pytest.mark.parametrize("depth", ["quick", "standard", "thorough"])
def test_default_tier_extraction_agents_on_haiku(tier, depth):
    """sonnet/opus-cheap/opus tiers route pure-extraction agents
    (context-resolver, config-scanner) to Haiku — the workload is
    deterministic so the reasoning tier is irrelevant. Recon stays on
    Sonnet 5.5; the remaining agents follow the tier's quality floor."""
    rc = _load_resolver()
    out = rc.resolve_extended_models(tier, depth)
    # Pure-extraction → Haiku regardless of tier; recon → Sonnet 5.5
    assert out["context_resolver_model"] == HAIKU
    assert out["recon_scanner_model"] == SONNET5
    assert out["config_scanner_model"] == HAIKU
    # qa_routine / qa_content are mechanical/contract stages → concrete 5.5 at every
    # depth, except the explicit `sonnet` tier which keeps the alias (latest Sonnet).
    expected_qa = SONNET if tier == "sonnet" else SONNET5
    assert out["qa_routine_model"] == expected_qa
    assert out["qa_content_model"] == expected_qa
    # Orchestrator always stays the alias (= host session; plugin can't pin it).
    assert out["orchestrator_model"] == SONNET


# ---------------------------------------------------------------------------
# Invariants — the entire point of sonnet-economy is preserved
# ---------------------------------------------------------------------------


def test_qa_content_never_haiku():
    """QA content fixes (invariants/ms_structure/contract) must always use a
    Sonnet-tier model — never Haiku — the split-mode design protects content
    reasoning. (Concrete 5.5 at every depth.)"""
    rc = _load_resolver()
    for depth in ("quick", "standard", "thorough"):
        out = rc.resolve_extended_models("sonnet-economy", depth)
        assert out["qa_content_model"] != HAIKU
        assert "sonnet" in out["qa_content_model"]


def test_orchestrator_never_haiku():
    """Orchestrator handles Phase 3-7 architectural content + Phase 11
    fragments — never on Haiku."""
    rc = _load_resolver()
    for depth in ("quick", "standard", "thorough"):
        out = rc.resolve_extended_models("sonnet-economy", depth)
        assert out["orchestrator_model"] == SONNET


def test_context_resolver_always_haiku_in_haiku_economy():
    """File-IO + structured-summary task — Haiku in every depth."""
    rc = _load_resolver()
    for depth in ("quick", "standard", "thorough"):
        out = rc.resolve_extended_models("sonnet-economy", depth)
        assert out["context_resolver_model"] == HAIKU


def test_config_scanner_always_haiku_in_haiku_economy():
    """Pattern-matching against YAML rule list — Haiku in every depth."""
    rc = _load_resolver()
    for depth in ("quick", "standard", "thorough"):
        out = rc.resolve_extended_models("sonnet-economy", depth)
        assert out["config_scanner_model"] == HAIKU


def test_recon_scanner_always_sonnet5_in_haiku_economy():
    """Recon discovers runtime components and communication interfaces;
    it stays on the pinned Sonnet even in the economy tier."""
    rc = _load_resolver()
    for depth in ("quick", "standard", "thorough"):
        out = rc.resolve_extended_models("sonnet-economy", depth)
        assert out["recon_scanner_model"] == SONNET5


def test_extraction_pair_always_haiku_in_default_tiers():
    """The pure-extraction agents stay on Haiku even at the default
    sonnet/opus-cheap/opus tiers — the user's tier choice expresses
    a preference about STRIDE/triage/merger reasoning quality, not
    about deterministic preprocessing."""
    rc = _load_resolver()
    for tier in ("sonnet", "opus-cheap", "opus"):
        for depth in ("quick", "standard", "thorough"):
            out = rc.resolve_extended_models(tier, depth)
            assert out["context_resolver_model"] == HAIKU
            assert out["recon_scanner_model"] == SONNET5
            assert out["config_scanner_model"] == HAIKU


# ---------------------------------------------------------------------------
# Env-var overrides — finest-grained control for debugging
# ---------------------------------------------------------------------------


def test_env_override_per_agent(monkeypatch):
    rc = _load_resolver()
    monkeypatch.setenv("APPSEC_CONTEXT_RESOLVER_MODEL", "opus")
    out = rc.resolve_extended_models("sonnet-economy", "quick")
    assert out["context_resolver_model"] == "opus"
    # Other agents still follow the routing
    assert out["recon_scanner_model"] == SONNET5


# ---------------------------------------------------------------------------
# Configuration-summary rendering — pin the Reasoning + STRIDE Profile lines
# ---------------------------------------------------------------------------


def _minimal_cfg(reasoning_mode="sonnet", stride_label="full", reasoning_label=None):
    """Build a minimum cfg dict that satisfies render_configuration_summary."""
    if reasoning_label is None:
        reasoning_label = f"{reasoning_mode} (STRIDE: sonnet, triage: sonnet, merger: sonnet)"
    return {
        "repo_root": "/repo",
        "output_dir": "/repo/docs/security",
        "plugin_version": "0.4.0-beta",
        "analysis_version": 2,
        "mode_label": "full",
        "mode": "full",
        "depth_label": "quick",
        "requirements_label": "disabled",
        "reasoning_model": reasoning_mode,
        "reasoning_label": reasoning_label,
        "stride_profile": {"stride_profile_label": stride_label},
    }
