"""Content guards for active compact producer prompts and controller gates."""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
RENDERER = REPO_ROOT / "agents" / "appsec-threat-renderer.md"
SEC6_CONTRACT = REPO_ROOT / "agents" / "shared" / "sec6-authoring.md"
CONTROLLER = REPO_ROOT / "scripts" / "orchestrator/orchestration_controller.py"


def test_security_architecture_v2_authoring_contract_is_active():
    assert "agents/shared/sec6-authoring.md" in RENDERER.read_text(encoding="utf-8")
    text = SEC6_CONTRACT.read_text(encoding="utf-8")
    assert "13-section" in text
    assert "**Controls covered:**" in text
    assert "**Security assessment**" in text
    assert "**Relevant findings**" in text
    assert "control_subsection_coverage" in text
    assert "legacy" in text and "remains retired" in text


def test_actor_discovery_output_is_validated_at_both_boundaries():
    # The assessment posture validates the model's discovery output, then every resolution,
    # including the one that reads the discovery, before anything uses it.
    text = (CONTROLLER.parents[1] / "model" / "assessment_posture.py").read_text(encoding="utf-8")
    resolve = text[text.index("def _resolve_actors(") :]
    resolve = resolve[: resolve.index("\ndef ", 1)]
    assert "validate_actors_resolved(" in resolve
    discover = text[text.index("validate_actors_discovered(discovered)") :]
    assert discover.index("validate_actors_discovered(") < discover.index("_resolve_actors(")
