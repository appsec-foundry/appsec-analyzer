"""Release-metadata gate: one version everywhere, a promoted changelog, and a matching tag."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_release_meta  # noqa: E402

CHANGELOG = """# Changelog

## Unreleased

<!-- Add entries here as work lands; promote them into a dated heading at release. -->

## 0.2.0 (2026-11-28)

### Added

- Something users notice.
"""


def _release(root: Path, version: str = "0.2.0", changelog: str = CHANGELOG, badge: str | None = None) -> Path:
    (root / "appsec_analyzer").mkdir(parents=True)
    (root / "setup.py").write_text(f'setup(\n    name="appsec-analyzer",\n    version="{version}",\n)\n')
    (root / "appsec_analyzer/__init__.py").write_text(f'INTERFACE_VERSION = 1\nENGINE_VERSION = "{version}"\n')
    engine = {"engine_version": version, "analysis_version": 6, "compatible_analysis_versions": [5, 6]}
    (root / "engine.json").write_text(json.dumps(engine))
    (root / "README.md").write_text(
        f"[![Version](https://img.shields.io/badge/version-{badge or version}-orange.svg)](engine.json)\n"
    )
    (root / "CHANGELOG.md").write_text(changelog)
    return root


def test_consistent_release_passes(tmp_path):
    done = check_release_meta.check(_release(tmp_path), "v0.2.0")
    assert done[-1] == "tag v0.2.0 matches"


def test_cli_reports_success_and_failure(tmp_path, capsys):
    root = _release(tmp_path / "ok")
    assert check_release_meta.main(["--repo-root", str(root), "--tag", "v0.2.0"]) == 0
    assert "Release metadata is consistent." in capsys.readouterr().out
    assert check_release_meta.main(["--repo-root", str(root), "--tag", "v0.2.1"]) == 1
    assert "does not match version" in capsys.readouterr().err


def test_repository_metadata_names_one_version():
    # Holds on every commit, including development markers between releases.
    assert len(set(check_release_meta.read_versions(ROOT).values())) == 1


@pytest.mark.parametrize(
    "kwargs,message",
    [
        ({"badge": "0.1.9"}, "versions differ"),
        ({"version": "0.2.0.dev0", "changelog": CHANGELOG.replace("0.2.0 ", "0.2.0.dev0 ")}, "development marker"),
        ({"version": "0.2"}, "no heading '## 0.2 (YYYY-MM-DD)'"),
        ({"version": "v0.2.0"}, "not a canonical PEP 440 version"),
        ({"changelog": CHANGELOG.replace("-->\n", "-->\n\n- Pending note.\n")}, "still has notes"),
        ({"changelog": CHANGELOG.replace("## Unreleased", "## Next")}, "no '## Unreleased' heading"),
        ({"changelog": CHANGELOG.replace(" (2026-11-28)", "")}, "no heading '## 0.2.0 (YYYY-MM-DD)'"),
        ({"changelog": CHANGELOG.replace("2026-11-28", "2026-13-01")}, "invalid date"),
    ],
)
def test_incoherent_release_fails(tmp_path, kwargs, message):
    with pytest.raises(check_release_meta.ReleaseMetaError, match=re.escape(message)):
        check_release_meta.check(_release(tmp_path, **kwargs), None)


def test_wrong_tag_fails(tmp_path):
    with pytest.raises(check_release_meta.ReleaseMetaError, match="expected 'v0.2.0'"):
        check_release_meta.check(_release(tmp_path), "0.2.0")


def test_analysis_versions_must_include_current(tmp_path):
    root = _release(tmp_path)
    (root / "engine.json").write_text(
        json.dumps({"engine_version": "0.2.0", "analysis_version": 7, "compatible_analysis_versions": [5, 6]})
    )
    with pytest.raises(check_release_meta.ReleaseMetaError, match="must include analysis_version"):
        check_release_meta.check(root, None)


def test_tag_comes_from_ci_only_on_tag_push(monkeypatch):
    monkeypatch.setenv("GITHUB_REF_NAME", "dev")
    monkeypatch.setenv("GITHUB_REF_TYPE", "branch")
    assert check_release_meta.resolve_tag(None) is None
    monkeypatch.setenv("GITHUB_REF_NAME", "v0.2.0")
    monkeypatch.setenv("GITHUB_REF_TYPE", "tag")
    assert check_release_meta.resolve_tag(None) == "v0.2.0"
    assert check_release_meta.resolve_tag("v9.9.9") == "v9.9.9"
