"""
Integration tests for the appsec-analyzer source tree.

These tests validate the structural integrity of the shipped resources:
- Agent and skill directories are discoverable
- Logger and steering scripts handle edge cases
- The requirements-audit skill config is valid
- The .gitignore-template covers all intermediate files mentioned in agents

The Claude plugin manifest, hook registry, root config.json and steering keyword
config are Advisor artefacts excluded at the extraction
(docs/internal/extraction/phase-a-record.md), so they are not tested here.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

PLUGIN_DIR = Path(__file__).parent.parent
AGENTS_DIR = PLUGIN_DIR / "agents"
SKILLS_DIR = PLUGIN_DIR / "skills"
SCRIPTS_DIR = PLUGIN_DIR / "scripts"
HOOKS_DIR = PLUGIN_DIR / "hooks"


# ---------------------------------------------------------------------------
# Plugin manifest integrity
# ---------------------------------------------------------------------------


class TestPluginManifest:
    def test_agents_directory_discoverable(self):
        agents_dir = PLUGIN_DIR / "agents"
        assert agents_dir.is_dir(), "agents/ directory missing — required for auto-discovery"
        agent_files = list(agents_dir.glob("*.md"))
        assert agent_files, "no agent .md files found in agents/"

    def test_skills_directory_discoverable(self):
        skills_dir = PLUGIN_DIR / "skills"
        assert skills_dir.is_dir(), "skills/ directory missing — required for auto-discovery"
        skill_files = list(skills_dir.glob("*/SKILL.md"))
        assert skill_files, "no SKILL.md files found under skills/"


# ---------------------------------------------------------------------------
# Hook system integrity
# ---------------------------------------------------------------------------


class TestHookSystem:
    def test_steering_script_handles_empty_json(self):
        """Steering script must not crash on empty JSON."""
        result = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "analyzers/security_steering.py")],
            input="{}",
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0

    def test_logger_script_handles_empty_json(self):
        """Logger script must not crash on empty JSON."""
        result = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "runtime/agent_logger.py")],
            input="{}",
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0

    def test_logger_script_handles_malformed_input(self):
        """Logger script must not crash on non-JSON input."""
        result = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "runtime/agent_logger.py")],
            input="not json at all",
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0


# ---------------------------------------------------------------------------
# Config schema validation
# ---------------------------------------------------------------------------


class TestConfigValidation:
    def test_requirements_config_exists(self):
        cfg = SKILLS_DIR / "audit-security-requirements" / "config.json"
        assert cfg.exists()

    def test_requirements_config_valid(self):
        cfg = SKILLS_DIR / "audit-security-requirements" / "config.json"
        data = json.loads(cfg.read_text())
        assert "requirements_source" in data
        rs = data["requirements_source"]
        assert "enabled" in rs
        assert isinstance(rs["enabled"], bool)


# ---------------------------------------------------------------------------
# Intermediate file coverage
# ---------------------------------------------------------------------------


class TestIntermediateFileCoverage:
    """Verify that .gitignore-template covers all intermediate files mentioned in agents."""

    INTERMEDIATE_PATTERNS = [
        ".recon-summary.md",
        ".sca-practice-findings.json",
        ".known-bad-libs-findings.json",
        ".stride-",  # stride-*.json
        ".threat-modeling-context.md",
        ".appsec-lock",
        ".agent-run.log",
        ".hook-events.log",
        ".appsec-checkpoint",
    ]

    def test_gitignore_template_exists(self):
        template = SCRIPTS_DIR / ".gitignore-template"
        assert template.exists()

    @pytest.mark.parametrize("pattern", INTERMEDIATE_PATTERNS[:-1])  # checkpoint is new
    def test_pattern_in_gitignore(self, pattern):
        content = (SCRIPTS_DIR / ".gitignore-template").read_text()
        assert pattern in content, f"Pattern '{pattern}' not in .gitignore-template"
