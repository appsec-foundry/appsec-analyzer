"""`verify` finds the installed Verifier and passes everything on (REQ-069). No Verifier is started."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from unittest import mock

import pytest

from appsec_analyzer import cli, verify

ROOT = Path(__file__).resolve().parents[1]
MODEL = "appsec-assessment.yaml"


@pytest.fixture
def started(monkeypatch, tmp_path):
    """Arguments the Verifier was started with, with two saved assessments."""
    calls = []
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(sys, "platform", "linux")
    base = tmp_path / "data/appsec-analyzer/assessments"
    for age, name in ((100, "old-00000000"), (10, "new-00000000")):
        (base / name).mkdir(parents=True)
        (base / name / MODEL).write_text("x")
        os.utime(base / name / MODEL, (10**9 - age, 10**9 - age))
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("nothing may be asked"))
    monkeypatch.setattr(verify.shutil, "which", lambda name, path: f"/opt/bin/{name}")

    def taken_over(program, argv, environment):
        assert argv[0] == "appsec-verifier"
        assert environment == {**os.environ, "APPSEC_VERIFIER_CALLED_AS": "appsec-analyzer verify"}
        calls.append([program, *argv[1:]])
        raise SystemExit(7)

    monkeypatch.setattr(verify.os, "execve", taken_over)
    return calls


def _main(*arguments: str, terminal: bool = True) -> int:
    # pytest replaces the streams between a fixture and its test, so the terminal is set here.
    with (
        mock.patch.object(sys.stdin, "isatty", lambda: terminal),
        mock.patch.object(sys.stdout, "isatty", lambda: terminal),
    ):
        try:
            return cli.main(["verify", *arguments])
        except SystemExit as stop:
            return stop.code


@pytest.mark.parametrize(
    "given, passed",
    [
        (["a.yaml", "--url", "http://localhost:3000", "--account", "x y"], None),
        (["preflight", "--scope", "s.yaml"], None),
        (["--help"], None),
        (["--version"], None),
        (["--assessment", "a.yaml", "--yes"], ["verify", "--assessment", "a.yaml", "--yes"]),
        (["--yes", "--assessment=a.yaml"], ["verify", "--yes", "--assessment=a.yaml"]),
    ],
)
def test_arguments_reach_the_verifier_unchanged_with_its_exit_code(started, given, passed):
    assert _main(*given) == 7
    assert started == [["/opt/bin/appsec-verifier", *(passed or given)]]


def test_a_results_directory_stands_for_its_assessment(started, tmp_path):
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / MODEL).write_text("x")
    assert _main(str(tmp_path / "out"), "--yes") == 7
    assert started == [["/opt/bin/appsec-verifier", str(tmp_path / "out" / MODEL), "--yes"]]


@pytest.mark.parametrize("answer, runs", [("", True), ("y", True), ("n", False), ("what", False)])
def test_the_latest_assessment_is_used_only_after_a_yes(started, monkeypatch, capsys, answer, runs):
    monkeypatch.setattr("builtins.input", lambda *a: answer)
    assert _main("--url", "http://localhost:3000") == (7 if runs else 0)
    out = capsys.readouterr().out
    assert "new-00000000" in out and "old-00000000" not in out
    assert len(started) == runs
    if runs:
        assert started[0][1].endswith(f"new-00000000/{MODEL}") and started[0][2:] == ["--url", "http://localhost:3000"]


@pytest.mark.parametrize("case", ["no terminal", "non-interactive", "CI", "no assessment"])
def test_without_a_person_or_a_saved_assessment_it_must_be_named(started, monkeypatch, tmp_path, capsys, case):
    if case == "CI":
        monkeypatch.setenv("CI", "true")
    if case == "no assessment":
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "empty"))
    arguments = ["--non-interactive"] if case == "non-interactive" else []
    assert _main(*arguments, terminal=case != "no terminal") == 2
    assert f"name the assessment: appsec-analyzer verify PATH/{MODEL}" in capsys.readouterr().err
    assert started == []


@pytest.mark.parametrize(
    "version, build, branch",
    [
        ("0.3.0", {"branch": "main"}, "main"),
        ("0.3.0", {"branch": "dev-0.3"}, "main"),
        ("0.3.1.dev0", {"branch": "dev"}, "dev"),
        ("0.3.0.dev0", {"branch": "dev-0.3"}, "dev-0.3"),
        ("0.3.0.dev0", {"branch": "feature/dev-0.3"}, "dev"),
        ("0.3.0.dev0", {}, "dev"),
        ("0.3.0.dev0", None, "dev"),
    ],
)
def test_a_missing_verifier_names_the_installation_and_starts_nothing(
    started, monkeypatch, capsys, version, build, branch
):
    monkeypatch.setattr(verify, "ENGINE_VERSION", version)
    monkeypatch.setattr(verify, "build_info", lambda: build)
    monkeypatch.setattr(verify.shutil, "which", lambda name, path: None)
    assert _main("a.yaml") == 2
    err = capsys.readouterr().err
    assert (
        f'pipx install "git+https://github.com/appsec-foundry/appsec-analyzer.git@{branch}#subdirectory=verifier"'
        in err
    )
    assert started == []


@pytest.mark.skipif(os.name != "posix", reason="the stand-in is a shell script")
def test_the_installed_command_takes_over_terminal_environment_and_exit_code(tmp_path):
    fake = tmp_path / "appsec-verifier"
    fake.write_text('#!/bin/sh\necho "$USER_A_PASSWORD: $*"\nexit 3\n')
    fake.chmod(0o755)
    done = subprocess.run(
        [sys.executable, "-m", "appsec_analyzer", "verify", "a.yaml", "--account", "x"],
        env={**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}", "USER_A_PASSWORD": "example"},
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert (done.returncode, done.stdout, done.stderr) == (3, "example: a.yaml --account x\n", "")


@pytest.mark.skipif(os.name != "posix", reason="takes over the process on POSIX only")
def test_a_verifier_in_a_relative_path_entry_is_not_started(monkeypatch, tmp_path, capsys):
    (tmp_path / "bin").mkdir()
    fake = tmp_path / "bin" / "appsec-verifier"
    fake.write_text("#!/bin/sh\n")
    fake.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", "bin")
    assert _main("--help") == 2
    assert "installed separately" in capsys.readouterr().err


@pytest.mark.parametrize("findings, offered", [(2, True), (0, False)])
def test_the_closing_summary_offers_verify_only_for_published_findings(monkeypatch, tmp_path, findings, offered):
    from appsec_analyzer.engine import initialize

    initialize()
    from orchestrator import orchestration_controller as controller
    from renderers import summarize_threat_model

    monkeypatch.setattr(summarize_threat_model, "completion_severity_counts", lambda output: {"High": findings})
    rows = controller._completion_step_rows(tmp_path, [MODEL], "review-command", "verify-command")
    assert [value for _, value, _ in rows].count("verify-command") == offered
