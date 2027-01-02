"""Release-metadata gate: one version everywhere, a promoted changelog, and a matching tag."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location("check_release_meta", ROOT / "scripts" / "check_release_meta.py")
meta = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(meta)

CHANGELOG = """# Changelog

## Unreleased

<!-- Add entries here. -->

## 0.2.0 (2026-12-28)

- Something users notice.
"""


def _release(root: Path, version: str = "0.2.0", changelog: str = CHANGELOG, badge: str | None = None) -> Path:
    (root / "appsec_verifier").mkdir(parents=True)
    (root / "appsec_verifier/version_info.py").write_text(f'INTERFACE_VERSION = 1\nENGINE_VERSION = "{version}"\n')
    (root / "README.md").write_text(
        f"[![Version](https://img.shields.io/badge/version-{badge or version}-orange.svg)](x)\n")
    (root / "CHANGELOG.md").write_text(changelog)
    return root


def test_repository_metadata_names_one_version():
    # Holds on every commit, including development markers between releases.
    assert len(set(meta.read_versions(ROOT).values())) == 1


def test_cli_reports_success_and_failure(tmp_path, capsys):
    root = str(_release(tmp_path))
    assert meta.main(["--repo-root", root, "--tag", "v0.2.0"]) == 0
    assert "matches tag v0.2.0" in capsys.readouterr().out
    assert meta.main(["--repo-root", root, "--tag", "v0.2.1"]) == 1
    assert "does not match version" in capsys.readouterr().err


@pytest.mark.parametrize(
    "kwargs,message",
    [
        ({"badge": "0.1.9"}, "versions differ"),
        ({"version": "0.2.0.dev0"}, "development marker"),
        ({"version": "v0.2.0"}, "not a canonical PEP 440 version"),
        ({"version": "0.2"}, "no heading '## 0.2 (YYYY-MM-DD)'"),
        ({"changelog": CHANGELOG.replace("-->\n", "-->\n\n- Pending note.\n")}, "still has notes"),
        ({"changelog": CHANGELOG.replace("## Unreleased", "## Next")}, "no '## Unreleased' heading"),
        ({"changelog": CHANGELOG.replace("2026-12-28", "2026-13-01")}, "invalid date"),
    ],
)
def test_incoherent_release_fails(tmp_path, kwargs, message):
    with pytest.raises(meta.ReleaseMetaError, match=re.escape(message)):
        meta.check(_release(tmp_path, **kwargs), None)


def test_tag_comes_from_ci_only_on_a_tag_push(monkeypatch):
    monkeypatch.setenv("GITHUB_REF_NAME", "v0.2.0")
    monkeypatch.setenv("GITHUB_REF_TYPE", "branch")
    assert meta.resolve_tag(None) is None
    monkeypatch.setenv("GITHUB_REF_TYPE", "tag")
    assert meta.resolve_tag(None) == "v0.2.0"
