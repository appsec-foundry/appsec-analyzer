"""`--version` shows a release version, or the commit and its date for any other build."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from appsec_analyzer import ENGINE_VERSION, version_info

ROOT = Path(__file__).resolve().parents[1]
COMMIT = "17f22aa9" + "0" * 32
pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is required")


def _stamp(tmp_path, monkeypatch, info):
    """An installed package: a stamp inside the package directory and no checkout beside it."""
    package = tmp_path / "site-packages" / "appsec_analyzer"
    package.mkdir(parents=True)
    if info is not None:
        (package / "build-info.json").write_text(info if isinstance(info, str) else json.dumps(info))
    monkeypatch.setattr(version_info, "PACKAGE", package)


def _info(**changes):
    return {"commit": COMMIT, "date": "2026-10-26", "tag": None, "dirty": False, **changes}


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({}, "17f22aa9 (2026-10-26)"),
        ({"dirty": True}, "17f22aa9 (2026-10-26)"),
        ({"tag": "v0.2.0"}, "0.2.0"),
        ({"tag": "v0.2.0", "dirty": True}, "0.2.0"),
        ({"tag": "v1.0.0-rc.1"}, "1.0.0-rc.1"),
        ({"branch": "dev"}, "17f22aa9 (2026-10-26) [dev]"),
        ({"branch": "feature/x"}, "17f22aa9 (2026-10-26) [feature/x]"),
        ({"branch": None}, "17f22aa9 (2026-10-26)"),
        ({"branch": "dev\x1b[2J"}, "17f22aa9 (2026-10-26)"),
        ({"branch": 5}, "17f22aa9 (2026-10-26)"),
        ({"tag": "v0.2.0", "branch": "dev"}, "0.2.0"),
        ({"timestamp": "2026-10-26T09:15:00+00:00", "branch": "dev"}, "17f22aa9 (2026-10-26 10:15 CET) [dev]"),
        ({"timestamp": "2026-07-01T09:15:00+00:00"}, "17f22aa9 (2026-07-01 11:15 CEST)"),
        ({"timestamp": "2026-12-31T23:30:00Z"}, "17f22aa9 (2027-01-01 00:30 CET)"),
        ({"timestamp": "2026-12-08T09:00:00-05:00"}, "17f22aa9 (2026-12-08 15:00 CET)"),
        ({"timestamp": "2026-12-08 09:00"}, "17f22aa9 (2026-10-26)"),
        ({"timestamp": "2026-12-08T09:00:00+01:00\x1b[2J"}, "17f22aa9 (2026-10-26)"),
        ({"timestamp": "2026-13-45T99:00:00+01:00"}, "17f22aa9 (2026-10-26)"),
        ({"timestamp": 5}, "17f22aa9 (2026-10-26)"),
        ({"timestamp": "2026-10-26T09:15:00+00:00", "tag": "v0.2.0"}, "0.2.0"),
    ],
)
def test_stamp_gives_release_or_commit_and_date(tmp_path, monkeypatch, changes, expected):
    _stamp(tmp_path, monkeypatch, _info(**changes))
    assert version_info.describe() == expected


@pytest.mark.parametrize(
    "stamp",
    [
        None,
        "not json",
        "[]",
        _info(commit="zz"),
        _info(commit=COMMIT + "\x1b[31m"),
        _info(date="yesterday"),
        _info(tag="latest"),
        _info(tag="v1.0.0\x1b[2J"),
        _info(tag=5),
    ],
)
def test_missing_or_malformed_stamp_is_reported_as_unknown(tmp_path, monkeypatch, stamp):
    _stamp(tmp_path, monkeypatch, stamp)
    assert version_info.describe() == f"{ENGINE_VERSION} (commit unknown)"


def _repository(path):
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.test",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.test",
        "GIT_COMMITTER_DATE": "2026-03-04T12:00:00+00:00",
        "GIT_AUTHOR_DATE": "2026-03-04T12:00:00+00:00",
    }

    def git(*args):
        return subprocess.run(["git", "-C", str(path), *args], check=True, capture_output=True, text=True, env=env)

    path.mkdir(exist_ok=True)
    git("init", "-q")
    (path / "file.txt").write_text("one")
    git("add", "-A")
    git("commit", "-qm", "one")
    return git


def test_read_git_reports_commit_date_tag_and_local_changes(tmp_path):
    git = _repository(tmp_path / "repo")
    git("checkout", "-q", "-B", "dev")
    clean = version_info.read_git(tmp_path / "repo")
    assert clean["commit"] == git("rev-parse", "HEAD").stdout.strip()
    assert (clean["date"], clean["tag"], clean["branch"], clean["dirty"]) == ("2026-03-04", None, "dev", False)
    # Newer Git writes UTC as "Z", older Git as "+00:00"; both name the same moment.
    assert clean["timestamp"] in ("2026-03-04T12:00:00+00:00", "2026-03-04T12:00:00Z")

    git("tag", "v0.3.0")
    (tmp_path / "repo" / "file.txt").write_text("two")
    changed = version_info.read_git(tmp_path / "repo")
    assert (changed["tag"], changed["dirty"]) == ("v0.3.0", True)


def test_without_time_zone_data_the_time_is_shown_in_plain_cet(tmp_path, monkeypatch):
    import zoneinfo

    def missing(key):
        raise zoneinfo.ZoneInfoNotFoundError(key)

    monkeypatch.setattr(zoneinfo, "ZoneInfo", missing)
    _stamp(tmp_path, monkeypatch, _info(timestamp="2026-07-01T09:15:00+00:00"))
    assert version_info.describe() == "17f22aa9 (2026-07-01 10:15 CET)"


def test_read_git_has_no_branch_for_a_detached_checkout(tmp_path):
    git = _repository(tmp_path / "repo")
    git("checkout", "-q", "--detach")
    assert version_info.read_git(tmp_path / "repo")["branch"] is None


def test_other_tags_are_not_releases(tmp_path):
    git = _repository(tmp_path / "repo")
    git("tag", "latest")
    assert version_info.read_git(tmp_path / "repo")["tag"] is None


def test_read_git_is_empty_outside_a_repository(tmp_path):
    assert version_info.read_git(tmp_path) == {}


def _checkout(tmp_path, monkeypatch):
    git = _repository(tmp_path / "repo")
    package = tmp_path / "repo" / "appsec_analyzer"
    package.mkdir()
    monkeypatch.setattr(version_info, "PACKAGE", package)
    return git


def test_a_checkout_without_stamp_is_read_from_git_and_shows_its_branch_in_brackets(tmp_path, monkeypatch):
    git = _checkout(tmp_path, monkeypatch)
    git("checkout", "-q", "-B", "dev")
    assert version_info.describe().endswith(" (2026-03-04 13:00 CET) [dev]")


def test_a_checkout_without_a_branch_or_on_a_release_shows_no_branch(tmp_path, monkeypatch):
    git = _checkout(tmp_path, monkeypatch)
    git("checkout", "-q", "--detach")
    assert version_info.describe().endswith(" (2026-03-04 13:00 CET)")
    git("checkout", "-q", "-B", "dev")
    git("tag", "v0.3.0")
    assert version_info.describe() == "0.3.0"


def test_a_branch_name_with_control_characters_is_not_printed(tmp_path, monkeypatch):
    git = _checkout(tmp_path, monkeypatch)
    git("checkout", "-q", "-B", "dev")
    monkeypatch.setattr(version_info, "read_git", lambda root: _info(branch="dev\x1b[2J"))
    assert version_info.describe() == "17f22aa9 (2026-10-26)"


def test_an_installed_stamp_names_the_branch_it_was_built_from(tmp_path, monkeypatch):
    _stamp(tmp_path, monkeypatch, _info(branch="dev"))
    assert version_info.describe() == "17f22aa9 (2026-10-26) [dev]"


@pytest.mark.parametrize("coloured", [False, True])
def test_assessment_header_names_the_same_build_as_version(tmp_path, monkeypatch, coloured):
    from renderers.term_style import ANSI_RE, Style

    from appsec_analyzer.assessment.console import _AssessmentConsole

    _stamp(tmp_path, monkeypatch, _info())
    lines = []
    console = _AssessmentConsole(False, write=lines.append, live=False)
    console.st = Style(coloured)
    console.columns = lambda: 160
    console.facts("appsec-analyzer — assessment", [("Repository", "/source")])
    text = ANSI_RE.sub("", "\n".join(lines))
    assert version_info.describe() in text
    assert f"v{ENGINE_VERSION}" not in text


def test_installed_version_ignores_checkout_and_pythonpath_packages(tmp_path):
    import venv

    environment = tmp_path / "environment"
    venv.EnvBuilder(with_pip=False).create(environment)
    python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    probe = subprocess.run(
        [str(python), "-I", "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"],
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    package = Path(probe.stdout.strip()) / "appsec_analyzer"
    package.mkdir()
    (package / "__init__.py").write_text("")
    (package / "__main__.py").write_text("print('appsec-analyzer installed-build')\n")
    shutil.copy2(ROOT / "appsec_analyzer/version_info.py", package / "version_info.py")
    marker = tmp_path / "untrusted-code-ran"
    shadows = [tmp_path / "checkout", tmp_path / "pythonpath"]
    for shadow in shadows:
        fake = shadow / "appsec_analyzer"
        fake.mkdir(parents=True)
        (fake / "__init__.py").write_text(f"from pathlib import Path\nPath({str(marker)!r}).touch()\n")
        (fake / "__main__.py").write_text("print('appsec-analyzer shadow-build')\n")
    result = subprocess.run(
        [
            str(python),
            "-I",
            "-c",
            "from appsec_analyzer.version_info import installed_version; print(installed_version())",
        ],
        cwd=shadows[0],
        env={**os.environ, "PYTHONPATH": str(shadows[1])},
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "installed-build"
    assert not marker.exists()


def test_built_package_reports_the_stamp_or_that_the_commit_is_unknown(tmp_path):
    source = tmp_path / "source"
    shutil.copytree(
        ROOT,
        source,
        ignore=shutil.ignore_patterns(
            ".git", ".venv", "build", "dist", "__pycache__", "*.egg-info", ".pytest_cache", ".coverage-data"
        ),
    )
    lib = tmp_path / "lib"

    def build_and_ask():
        built = subprocess.run(
            [sys.executable, "setup.py", "-q", "build_py", "--build-lib", str(lib)],
            cwd=source,
            capture_output=True,
            text=True,
        )
        assert built.returncode == 0, built.stderr
        asked = subprocess.run(
            [sys.executable, "-m", "appsec_analyzer", "--version"],
            cwd=tmp_path,
            env={**os.environ, "PYTHONPATH": str(lib)},
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert asked.returncode == 0, asked.stderr
        return asked.stdout.strip()

    assert build_and_ask() == f"appsec-analyzer {ENGINE_VERSION} (commit unknown)"
    assert not (lib / "appsec_analyzer" / "build-info.json").exists()

    git = _repository(source)
    git("checkout", "-q", "-B", "dev")
    built = build_and_ask()
    assert built.startswith("appsec-analyzer ") and built.endswith(" (2026-03-04 13:00 CET) [dev]")
    assert json.loads((lib / "appsec_analyzer" / "build-info.json").read_text())["branch"] == "dev"
    git("checkout", "-q", "--detach")
    assert build_and_ask().endswith(" (2026-03-04 13:00 CET)")
    git("tag", "v0.5.0")
    assert build_and_ask() == "appsec-analyzer 0.5.0"


def test_wheel_built_from_a_source_archive_keeps_the_stamp(tmp_path):
    source = tmp_path / "source"
    shutil.copytree(
        ROOT,
        source,
        ignore=shutil.ignore_patterns(
            ".git", ".venv", "build", "dist", "__pycache__", "*.egg-info", ".pytest_cache", ".coverage-data"
        ),
    )
    git = _repository(source)
    git("tag", "v0.6.0")
    dist = tmp_path / "dist"
    made = subprocess.run(
        [sys.executable, "setup.py", "-q", "sdist", "--dist-dir", str(dist)],
        cwd=source,
        capture_output=True,
        text=True,
    )
    assert made.returncode == 0, made.stderr
    shutil.unpack_archive(next(dist.glob("*.tar.gz")), tmp_path / "unpacked")
    unpacked = next((tmp_path / "unpacked").iterdir())
    lib = tmp_path / "lib"
    built = subprocess.run(
        [sys.executable, "setup.py", "-q", "build_py", "--build-lib", str(lib)],
        cwd=unpacked,
        capture_output=True,
        text=True,
    )
    assert built.returncode == 0, built.stderr
    asked = subprocess.run(
        [sys.executable, "-m", "appsec_analyzer", "--version"],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(lib)},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert asked.stdout.strip() == "appsec-analyzer 0.6.0", asked.stderr
