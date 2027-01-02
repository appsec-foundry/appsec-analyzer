"""`verify` finds the installed Verifier and passes everything on (REQ-069). No Verifier is started."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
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


@pytest.fixture
def assessed(monkeypatch, tmp_path):
    """Run `assess` with a stand-in for the analysis that publishes one finding and misses the PR gate."""
    from appsec_analyzer.engine import initialize

    initialize()
    from orchestrator import orchestration_controller as controller
    from runtime import interactive_budget

    for name in interactive_budget._CI_MARKERS:
        monkeypatch.delenv(name, raising=False)
    output = tmp_path / "my results"
    output.mkdir()

    def run(*options: str, terminal: bool = True, findings: bool = True, code: int = 20) -> int:
        (output / MODEL).write_text(f"threats: {'[{t_id: T-001, risk: High}]' if findings else '[]'}\n")
        outcome = {
            "repositories": ["edge"],
            "output": str(output),
            "calls": 1,
            "spent_usd": 1.0,
            "deliverables": [MODEL],
            "gate_violations": ["T-001"] if code == 20 else [],
            "fail_on": "high",
        }

        def analysis(*arguments, **settings):
            if code == 1:
                raise ValueError("stopped")
            return outcome

        monkeypatch.setattr(controller, "assess_repositories", analysis)
        monkeypatch.setattr(
            cli, "_assess", lambda ns, *, verifiable=None, command: controller.assess_main([], verifiable=verifiable)
        )
        arguments = ["assess", "--repo", str(tmp_path), "--profile", "claude", "--assessment-depth", "quick", *options]
        with (
            mock.patch.object(sys.stdin, "isatty", lambda: terminal),
            mock.patch.object(sys.stdout, "isatty", lambda: terminal),
            mock.patch.object(sys.stderr, "isatty", lambda: terminal),
        ):
            return cli.main(arguments)

    run.command = f"appsec-analyzer verify '{output / MODEL}'"
    run.model = str(output / MODEL)
    return run


def _stand_in(monkeypatch, tmp_path, script: str) -> Path:
    directory = tmp_path / "installed"
    directory.mkdir()
    fake = directory / "appsec-verifier"
    fake.write_text(f"#!/bin/sh\n{script}\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{directory}{os.pathsep}{os.environ['PATH']}")
    return directory / "calls"


@pytest.mark.skipif(os.name != "posix", reason="the stand-in is a shell script")
@pytest.mark.parametrize(
    "answer, starts",
    [
        ("y", True),
        ("YES", True),
        ("", False),
        ("n", False),
        ("what", False),
        (EOFError, False),
        (KeyboardInterrupt, False),
    ],
)
def test_only_a_typed_yes_starts_the_verifier_after_an_assessment(
    assessed, monkeypatch, tmp_path, capsys, answer, starts
):
    calls = _stand_in(
        monkeypatch, tmp_path, 'printf "%s|%s|%s" "$#" "$1" "$APPSEC_VERIFIER_CALLED_AS" > "${0%/*}/calls"\nexit 3'
    )

    def typed(*_):
        if isinstance(answer, str):
            return answer
        raise answer

    monkeypatch.setattr("builtins.input", typed)
    # The gate verdict of the assessment stays the exit code, whatever the Verifier returns.
    assert assessed() == 20
    out = capsys.readouterr().out
    assert out.index("Next steps") < out.index("Set up the test now? [y/N]")
    assert calls.exists() == starts
    if starts:
        assert calls.read_text() == f"1|{assessed.model}|appsec-analyzer verify"
    assert out.count(assessed.command) == (0 if starts else 1)


@pytest.mark.parametrize(
    "case", ["CI", "no terminal", "--quiet", "--non-interactive", "--skip-verify", "no findings", "stopped"]
)
def test_without_a_person_or_findings_nothing_is_asked_after_an_assessment(assessed, monkeypatch, capsys, case):
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("nothing may be asked"))
    monkeypatch.setattr(verify, "_installed", lambda: "/opt/bin/appsec-verifier")
    if case == "CI":
        monkeypatch.setenv("CI", "true")
    code = {"no findings": 0, "stopped": 1}.get(case, 20)
    options = [case] if case.startswith("--") else []
    assert assessed(*options, terminal=case != "no terminal", findings=case != "no findings", code=code) == code
    out = capsys.readouterr().out
    assert "Set up the test now?" not in out
    # A terminal can wrap the path of the command.
    assert out.count("appsec-analyzer verify") == (code == 20)


def test_a_missing_verifier_is_named_after_an_assessment_without_a_question(assessed, monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("nothing may be asked"))
    monkeypatch.setattr(verify, "_installed", lambda: None)
    assert assessed(code=0) == 0
    out = capsys.readouterr().out
    assert out.index(verify.install_command()) < out.index(assessed.command)


@pytest.mark.skipif(os.name != "posix", reason="the stand-in is a shell script")
def test_ctrl_c_during_the_tests_is_left_to_the_verifier(assessed, monkeypatch, tmp_path):
    # Ctrl-C reaches both processes: the stand-in signals its parent, then itself, and still finishes its work.
    calls = _stand_in(
        monkeypatch,
        tmp_path,
        "trap 'sleep 0.5; echo saved > \"${0%/*}/calls\"; exit 130' INT\nkill -INT $PPID\nkill -INT $$\nsleep 5",
    )
    monkeypatch.setattr("builtins.input", lambda *a: "y")
    assert assessed(code=0) == 0
    assert calls.read_text() == "saved\n"


def test_a_verifier_that_cannot_start_leaves_the_result_and_the_command(assessed, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr("builtins.input", lambda *a: "y")
    monkeypatch.setattr(verify, "_installed", lambda: str(tmp_path / "gone"))
    assert assessed() == 20
    assert assessed.command in capsys.readouterr().err


@pytest.mark.parametrize("installed", [True, False])
@pytest.mark.parametrize("asks", [True, False])
def test_the_start_checks_name_the_verifier_only_where_it_is_offered(monkeypatch, tmp_path, asks, installed):
    from appsec_analyzer.engine import initialize

    initialize()
    from orchestrator import orchestration_controller as controller

    from appsec_analyzer import hosts

    requests = []
    monkeypatch.setattr(controller, "assess_main", lambda request, **kw: requests.append((request, kw)) or 0)
    monkeypatch.setattr(hosts, "claude_preflight", lambda: None)
    monkeypatch.setattr(verify, "can_offer", lambda **_: True)
    monkeypatch.setattr(verify, "_installed", lambda: "/opt/bin/appsec-verifier" if installed else None)
    monkeypatch.setattr(verify, "_missing_parts", lambda *_: [])
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    arguments = ["assess", "--repo", str(repo), "--output", str(tmp_path / "out"), "--profile", "claude"]
    arguments += ["--assessment-depth", "quick", "--skip-preflight"]
    # A missing Verifier does not stop the assessment.
    assert cli.main([*arguments, *([] if asks else ["--skip-verify"])]) == 0
    ((request, settings),) = requests
    rows = [message for _, label, message in request.namespace().preflight_checks if label == "Verifier"]
    assert ("verifiable" in settings) == asks and len(rows) == asks
    if asks:
        assert ("pipx install" in rows[0]) != installed


@pytest.mark.skipif(os.name != "posix", reason="the stand-in is a shell script")
@pytest.mark.parametrize("missing", [(), ("XSS tests",), ("Model", "XSS tests")])
def test_the_start_check_names_what_the_verifier_is_not_ready_for(monkeypatch, tmp_path, missing):
    parts = [
        {"name": name, "ready": name not in missing, "without": "x", "detail": f"{name} needs `a command`\\u001b[2J"}
        for name in ("Model", "XSS tests")
    ]
    answer = json.dumps({"kind": "readiness", "ok": True, "parts": parts}).replace("\\\\u", "\\u")
    (tmp_path / "answer").write_text(answer)
    # Exit 2 means that no model is ready; the answer counts all the same.
    _stand_in(monkeypatch, tmp_path, f'[ "$*" = "check --json" ] || exit 1\ncat "{tmp_path}/answer"\nexit 2')
    mark, label, message = verify.start_check()
    assert label == "Verifier" and message.startswith("installed") and "\x1b" not in message
    assert mark == ("·" if missing else "✓")
    assert [name for name in ("Model", "XSS tests") if f"{name} needs" in message] == list(missing[:1])
    assert ("appsec-analyzer verify check" in message) == (len(missing) > 1)


@pytest.mark.skipif(os.name != "posix", reason="the stand-in is a shell script")
@pytest.mark.parametrize(
    "script",
    [
        "echo 'unrecognized arguments: --json' >&2; exit 2",
        "echo '[]'",
        'echo \'{"kind": "readiness", "parts": [{"name": 1}]}\'',
        "sleep 5",
        # A process of the Verifier that outlives the time limit does not hold up the assessment.
        "sleep 5 & wait",
    ],
)
def test_a_verifier_without_a_usable_answer_counts_as_installed(monkeypatch, tmp_path, script):
    _stand_in(monkeypatch, tmp_path, script)
    monkeypatch.setattr(verify, "READINESS_TIMEOUT_S", 0.5)
    started = time.monotonic()
    assert verify.start_check() == ("✓", "Verifier", "installed; offered after the assessment to test the findings")
    assert time.monotonic() - started < 4
