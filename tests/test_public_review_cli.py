"""Offline review handoff, context, and artifact-boundary contracts."""

from __future__ import annotations

import hashlib
import io
import json
import os
import pty
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from appsec_analyzer import cli, review
from appsec_analyzer.review_context import read_context
from tests.test_public_export_cli import _bundle

ROOT = Path(__file__).resolve().parents[1]


def test_capabilities_distinguish_external_review_from_preview():
    capability = cli._capabilities()["review"]
    assert capability["model_calls"] and capability["external_session"]
    assert capability["preview_model_calls"] is False
    assert capability["qualified"] is False


@pytest.fixture(autouse=True)
def signed_in(monkeypatch):
    """Claude Code counts as signed in unless a test says otherwise; the check itself is tested below."""
    from appsec_analyzer import hosts

    checks = []
    monkeypatch.setattr(hosts, "claude_preflight", lambda: checks.append(True))
    return checks


def _assessment(tmp_path, adapter="claude-cli", **kwargs):
    path = _bundle(tmp_path, **kwargs)
    state_path = path / ".assessment-state.json"
    state = json.loads(state_path.read_text())
    if adapter is not None:
        state["operator_profile"] = {
            "schema_version": 1,
            "definition_sha256": "d" * 64,
            "models": {},
            "adapter": adapter,
        }
    state_path.write_text(json.dumps(state))
    return path


@pytest.mark.parametrize("adapter,assistant", [("claude-cli", "claude"), ("codex-cli", "codex")])
def test_preview_uses_recorded_assistant_and_bundled_skill(tmp_path, monkeypatch, capsys, adapter, assistant):
    source = _assessment(tmp_path, adapter)
    before = {p.name: p.read_bytes() for p in source.iterdir()}
    monkeypatch.setattr(review.subprocess, "run", lambda *a, **kw: pytest.fail("preview must not launch"))
    assert cli.main(["review", str(source), "--preview"]) == 0
    output = capsys.readouterr().out
    assert f"Review with {assistant}" in output
    assert (ROOT / "skills/review-assessment/SKILL.md").read_text() in output
    assert str(source / "appsec-assessment.yaml") in output
    assert "query_argv" in output and "review_context.py" in output
    assert "assessment budget does not carry over" in output
    assert {p.name: p.read_bytes() for p in source.iterdir()} == before


def test_preview_of_a_result_without_markdown_names_only_the_yaml_model(tmp_path, monkeypatch, capsys):
    """REQ-014: a result saved with --no-markdown opens for review with its YAML model."""
    source = _assessment(tmp_path, markdown=None)
    monkeypatch.setattr(review.subprocess, "run", lambda *a, **kw: pytest.fail("preview must not launch"))
    assert cli.main(["review", str(source), "--preview"]) == 0
    output = capsys.readouterr().out
    assert str(source / "appsec-assessment.yaml") in output
    assert str(source / "appsec-assessment.md") not in output


@pytest.mark.parametrize("adapter", [None, "openai", "lite", "bedrock", "codex", ["claude-cli"]])
def test_api_and_unknown_adapters_require_selection(tmp_path, adapter, capsys):
    source = _assessment(tmp_path, adapter)
    assert cli.main(["review", str(source), "--preview"]) == 2
    assert "--with" in capsys.readouterr().err
    assert cli.main(["review", str(source), "--with", "codex", "--preview"]) == 0


def test_explicit_selection_overrides_recorded_assistant(tmp_path, capsys):
    source = _assessment(tmp_path)
    assert cli.main(["review", str(source), "--with", "codex", "--preview"]) == 0
    assert "Review with codex" in capsys.readouterr().out


def test_interactive_selection_accepts_only_fixed_assistants(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "codex")
    assert review._select({}, None, interactive=True) == "codex"
    monkeypatch.setattr("builtins.input", lambda _: "codex --dangerously-bypass-approvals-and-sandbox")
    with pytest.raises(review.ReviewError, match="no coding assistant"):
        review._select({}, None, interactive=True)


@pytest.mark.parametrize("assistant", ["claude", "codex"])
def test_launch_passes_context_without_export_or_shell(tmp_path, assistant):
    source = _assessment(tmp_path, assistant + "-cli")
    # Shell metacharacters must remain path data, even across the real exec.
    renamed = tmp_path / "assessment $(touch INJECTED) 'quoted'"
    source.rename(renamed)
    source = renamed
    (source / ".claude").mkdir()
    (source / ".claude/settings.json").write_text('{"hooks":{"SessionStart":[]}}')
    (source / "AGENTS.md").write_text("UNTRUSTED STARTUP INSTRUCTIONS")
    before = {p.name: p.read_bytes() for p in source.iterdir() if p.is_file()}
    binary = tmp_path / "bin"
    binary.mkdir()
    record = binary / "invocation.json"
    executable = binary / assistant
    executable.write_text(
        f"#!{sys.executable}\n"
        "import json, os, pathlib, sys\n"
        # The child process runs the real sign-in check, as assess does.
        "if sys.argv[1:3] == ['auth', 'status']:\n"
        "    print(json.dumps({'loggedIn': True}))\n"
        "    sys.exit(0)\n"
        f"pathlib.Path({str(record)!r}).write_text(json.dumps({{"
        "'argv':sys.argv[1:], 'cwd':os.getcwd(),"
        "'disable_mds':os.environ.get('CLAUDE_CODE_DISABLE_CLAUDE_MDS'),"
        "'nonessential':os.environ.get('CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC'),"
        "'appsec':sorted(k for k in os.environ if k.startswith('APPSEC_'))}))\n"
        "sys.exit(7)\n"
    )
    executable.chmod(0o700)
    master, slave = pty.openpty()
    try:
        process = subprocess.run(
            [sys.executable, "-m", "appsec_analyzer.cli", "review", str(source)],
            cwd=ROOT,
            # An empty APPSEC_CLAUDE_EXECUTABLE counts as unset: claude comes from PATH.
            env={
                **{k: v for k, v in os.environ.items() if k not in ("ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN")},
                "PATH": str(binary),
                "PYTHONPATH": str(ROOT),
                "APPSEC_CLAUDE_EXECUTABLE": "",
                "APPSEC_REVIEW_MARKER": "1",
            },
            stdin=slave,
            stdout=slave,
            stderr=slave,
            timeout=25,
            check=False,
        )
    finally:
        os.close(slave)
        os.close(master)
    assert process.returncode == 7
    launch = json.loads(record.read_text())
    args = launch["argv"]
    assert args[-2] == "--"
    assert not any("dangerously" in arg or "disableAllHooks" in arg or "hooks=false" in arg for arg in args[:-1])
    assert str(source / "appsec-assessment.yaml") in args[-1]
    assert "UNTRUSTED STARTUP INSTRUCTIONS" not in args[-1]
    assert (ROOT / "skills/review-assessment/SKILL.md").read_text() in args[-1]
    work = Path(launch["cwd"])
    assert work != source and work != ROOT and not work.exists()
    if assistant == "codex":
        assert args[args.index("--sandbox") + 1] == "read-only"
        assert args[args.index("--ask-for-approval") + 1] == "on-request"
        assert "project_root_markers=[]" in args
    else:
        assert args[args.index("--permission-mode") + 1] == "plan"
        assert args[args.index("--setting-sources") + 1] == "user"
        assert launch["disable_mds"] == "1"
        # The same environment rules as assess.
        assert launch["nonessential"] == "1" and launch["appsec"] == []
    assert not (ROOT / "INJECTED").exists()
    assert {p.name: p.read_bytes() for p in source.iterdir() if p.is_file()} == before


@pytest.mark.parametrize(
    "defect",
    [
        "changed",
        "symlink",
        "hardlink",
        "fifo",
        "incomplete",
        "invalid-model",
        "public",
        "secret",
        "bad-name",
    ],
)
def test_invalid_assessment_never_launches(tmp_path, monkeypatch, defect):
    marker = "AKIA" + "A" * 16
    source = _assessment(tmp_path, markdown=marker if defect == "secret" else "# Saved report\n")
    model = source / "appsec-assessment.yaml"
    state_path = source / ".assessment-state.json"
    state = json.loads(state_path.read_text())
    if defect == "changed":
        model.write_text("changed")
    elif defect in ("symlink", "hardlink"):
        external = tmp_path / "external"
        model.rename(external)
        if defect == "symlink":
            model.symlink_to(external)
        else:
            os.link(external, model)
    elif defect == "fifo":
        model.unlink()
        os.mkfifo(model)
    elif defect == "incomplete":
        state["status"] = "running"
    elif defect == "invalid-model":
        model.write_text("meta: {}\n")
        state["deliverables"][model.name] = hashlib.sha256(model.read_bytes()).hexdigest()
    elif defect == "bad-name":
        state["deliverables"]["../external"] = "a" * 64
    elif defect == "public":
        source.chmod(0o755)
    state_path.write_text(json.dumps(state))
    monkeypatch.setattr(review.subprocess, "run", lambda *a, **kw: pytest.fail("invalid data must not launch"))
    with pytest.raises(review.ReviewError, match="private, completed") as error:
        review.review_assessment(str(source))
    assert marker not in str(error.value)
    with pytest.raises((ValueError, OSError)):
        read_context(str(source))


def test_state_from_newer_analyzer_names_the_cause_and_never_launches(tmp_path, monkeypatch):
    source = _assessment(tmp_path)
    state_path = source / ".assessment-state.json"
    state = json.loads(state_path.read_text())
    state["field_from_a_newer_analyzer"] = 1
    state_path.write_text(json.dumps(state))
    monkeypatch.setattr(review.subprocess, "run", lambda *a, **kw: pytest.fail("incompatible data must not launch"))
    with pytest.raises(review.ReviewError, match="not valid for this Analyzer version.*update the installed"):
        review.review_assessment(str(source))


def _newer_result(tmp_path):
    source = _assessment(tmp_path)
    state_path = source / ".assessment-state.json"
    state = json.loads(state_path.read_text())
    state["field_from_a_newer_analyzer"] = 1
    state_path.write_text(json.dumps(state))
    return source


def _update_setup(
    monkeypatch,
    *,
    answer="y",
    returncode=0,
    source="https://example.test/appsec-analyzer.git",
    after="9f8e7d6c (2026-10-30)",
):
    calls = []

    def run(argv, **kwargs):
        if argv[1:] == ["-I", "-m", "appsec_analyzer", "--version"]:
            # The new installation reports its version in a process of its own.
            return subprocess.CompletedProcess(argv, 0 if after else 1, stdout=f"appsec-analyzer {after}\n")
        calls.append(argv)
        return subprocess.CompletedProcess(argv, returncode)

    monkeypatch.setattr("appsec_analyzer.version_info.describe", lambda: "1a2b3c4d (2026-10-01)")

    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(review, "_pipx_source", lambda: source)
    monkeypatch.setattr(review.shutil, "which", lambda name, **kw: "/usr/bin/pipx")
    monkeypatch.setattr(review.subprocess, "run", run)
    monkeypatch.setattr("builtins.input", lambda *a: answer)
    return calls


def test_yes_updates_installation_and_does_not_start_review(tmp_path, monkeypatch, capsys):
    source = _newer_result(tmp_path)
    calls = _update_setup(monkeypatch)
    with pytest.raises(review.ReviewError, match="was updated, run the command again"):
        review.review_assessment(str(source))
    assert calls == [["/usr/bin/pipx", "upgrade", "--pip-args=--force-reinstall", "appsec-analyzer"]]
    output = capsys.readouterr().out
    assert "https://example.test/appsec-analyzer.git" in output
    assert output.index("Installed version: 1a2b3c4d (2026-10-01)") < output.index("[y/N]")


@pytest.mark.parametrize(
    "after, note",
    [
        ("9f8e7d6c (2026-10-30)", "installed version: 9f8e7d6c (2026-10-30) (was 1a2b3c4d (2026-10-01))"),
        ("1a2b3c4d (2026-10-01)", "installed version: 1a2b3c4d (2026-10-01) (unchanged)"),
        (None, "check the new version with `appsec-analyzer --version`"),
    ],
)
def test_an_update_names_the_version_it_installed(tmp_path, monkeypatch, after, note):
    source = _newer_result(tmp_path)
    _update_setup(monkeypatch, after=after)
    with pytest.raises(review.ReviewError) as error:
        review.review_assessment(str(source))
    assert note in str(error.value)


def test_failed_update_reports_failure(tmp_path, monkeypatch):
    source = _newer_result(tmp_path)
    _update_setup(monkeypatch, returncode=1)
    with pytest.raises(review.ReviewError, match="the update failed"):
        review.review_assessment(str(source))


@pytest.mark.parametrize("answer", ["", "n", "no", "maybe"])
def test_anything_but_yes_installs_nothing(tmp_path, monkeypatch, answer):
    source = _newer_result(tmp_path)
    calls = _update_setup(monkeypatch, answer=answer)
    with pytest.raises(review.ReviewError, match="not valid for this Analyzer version"):
        review.review_assessment(str(source))
    assert calls == []


def test_end_of_input_installs_nothing(tmp_path, monkeypatch):
    source = _newer_result(tmp_path)
    calls = _update_setup(monkeypatch)

    def closed(*args):
        raise EOFError

    monkeypatch.setattr("builtins.input", closed)
    with pytest.raises(review.ReviewError, match="not valid for this Analyzer version"):
        review.review_assessment(str(source))
    assert calls == []


@pytest.mark.parametrize("case", ["ci", "no-terminal", "not-pipx", "no-pipx-executable"])
def test_no_offer_when_it_cannot_or_must_not_be_made(tmp_path, monkeypatch, case):
    source = _newer_result(tmp_path)
    calls = _update_setup(monkeypatch)
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("must not ask"))
    if case == "ci":
        monkeypatch.setenv("CI", "true")
    elif case == "no-terminal":
        monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    elif case == "not-pipx":
        monkeypatch.setattr(review, "_pipx_source", lambda: None)
    else:
        monkeypatch.setattr(review.shutil, "which", lambda name, **kw: None)
    with pytest.raises(review.ReviewError, match="not valid for this Analyzer version"):
        review.review_assessment(str(source))
    assert calls == []


def test_no_offer_for_a_result_that_is_not_from_a_newer_analyzer(tmp_path, monkeypatch):
    source = _assessment(tmp_path)
    state_path = source / ".assessment-state.json"
    state = json.loads(state_path.read_text())
    state["status"] = "running"
    state_path.write_text(json.dumps(state))
    calls = _update_setup(monkeypatch)
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("must not ask"))
    with pytest.raises(review.ReviewError, match="private, completed") as error:
        review.review_assessment(str(source))
    assert "update the installed" not in str(error.value)
    assert calls == []


def _pipx_prefix(tmp_path, monkeypatch, main_package):
    (tmp_path / "pipx_metadata.json").write_text(json.dumps({"main_package": main_package}))
    monkeypatch.setattr(sys, "prefix", str(tmp_path))


def test_pipx_source_hides_credentials_in_the_recorded_url(tmp_path, monkeypatch):
    _pipx_prefix(
        tmp_path,
        monkeypatch,
        {
            "package": "appsec-analyzer",
            "package_or_url": "git+https://user:token@example.test/team/appsec-analyzer.git",
        },
    )
    shown = review._pipx_source()
    assert shown == "https://example.test/team/appsec-analyzer.git"
    assert "token" not in shown


@pytest.mark.parametrize(
    "main_package",
    [
        {"package": "nordlicht-appsec", "package_or_url": "git+https://example.test/org.git"},
        {"package": "appsec-analyzer", "package_or_url": ""},
        {"package": "appsec-analyzer"},
        "not-a-dict",
    ],
)
def test_pipx_source_ignores_other_installations(tmp_path, monkeypatch, main_package):
    _pipx_prefix(tmp_path, monkeypatch, main_package)
    assert review._pipx_source() is None


def test_pipx_source_is_none_without_pipx_metadata(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "prefix", str(tmp_path))
    assert review._pipx_source() is None


def test_noninteractive_review_never_starts_assistant(tmp_path, monkeypatch, capsys):
    source = _assessment(tmp_path)
    monkeypatch.setattr(review.subprocess, "run", lambda *a, **kw: pytest.fail("must not launch"))
    assert cli.main(["review", str(source)]) == 2
    assert "interactive terminal" in capsys.readouterr().err


def test_missing_assistant_is_actionable(tmp_path, monkeypatch):
    source = _assessment(tmp_path)
    monkeypatch.delenv("APPSEC_CLAUDE_EXECUTABLE")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(review.shutil, "which", lambda *a, **kw: None)
    with pytest.raises(review.ReviewError, match="install and sign in"):
        review.review_assessment(str(source))


def _launch(source, monkeypatch, *extra):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    launched = []

    def run(args, **kwargs):
        launched.append(args)
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(review.subprocess, "run", run)
    assert cli.main(["review", str(source), *extra]) == (0 if launched else 2)
    return launched


def _program(directory, name):
    directory.mkdir(exist_ok=True)
    program = directory / name
    program.write_text("#!/bin/sh\n")
    program.chmod(0o700)
    return program


@pytest.mark.parametrize("by_name", [False, True])
def test_review_starts_the_configured_claude_program(tmp_path, monkeypatch, capsys, by_name):
    source = _assessment(tmp_path)
    program = _program(tmp_path / "gateway", "claude-gateway")
    _program(tmp_path / "bin", "claude")
    monkeypatch.setenv("PATH", os.pathsep.join([str(program.parent) if by_name else "", str(tmp_path / "bin")]))
    monkeypatch.setenv("APPSEC_CLAUDE_EXECUTABLE", (program.name if by_name else str(program)) + " claude")
    launched = _launch(source, monkeypatch)
    assert [args[:2] for args in launched] == [[str(program), "claude"]]
    assert launched[0][launched[0].index("--permission-mode") + 1] == "plan"
    shown = (
        f'Claude command: "{program.name if by_name else program} claude" ({program}, from APPSEC_CLAUDE_EXECUTABLE)'
    )
    assert shown in capsys.readouterr().out


def test_review_names_the_default_claude_program_and_that_aliases_do_not_apply(tmp_path, monkeypatch, capsys):
    source = _assessment(tmp_path)
    program = _program(tmp_path / "bin", "claude")
    monkeypatch.setenv("PATH", str(program.parent))
    monkeypatch.delenv("APPSEC_CLAUDE_EXECUTABLE")
    assert [args[0] for args in _launch(source, monkeypatch)] == [str(program)]
    out = capsys.readouterr().out
    assert f'Claude command: "claude" ({program}).' in out and "Shell aliases do not apply" in out


def test_review_ignores_a_claude_on_a_relative_path_entry_as_assess_does(tmp_path, monkeypatch, capsys):
    source = _assessment(tmp_path)
    _program(tmp_path / "bin", "claude")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", "bin")
    monkeypatch.delenv("APPSEC_CLAUDE_EXECUTABLE")
    assert _launch(source, monkeypatch) == []
    assert "absolute PATH entry" in capsys.readouterr().err


def test_review_checks_the_claude_sign_in_before_it_starts(tmp_path, monkeypatch, capsys):
    from appsec_analyzer import hosts

    source = _assessment(tmp_path)
    program = _program(tmp_path / "bin", "claude")
    monkeypatch.setenv("PATH", str(program.parent))
    monkeypatch.setenv("APPSEC_CLAUDE_EXECUTABLE", "")

    def not_signed_in():
        raise ValueError("Claude CLI is not authenticated")

    monkeypatch.setattr(hosts, "claude_preflight", not_signed_in)
    assert _launch(source, monkeypatch) == []
    assert "Claude CLI is not authenticated; sign in" in capsys.readouterr().err


def test_codex_review_skips_the_claude_sign_in_check(tmp_path, monkeypatch, signed_in):
    source = _assessment(tmp_path, "codex-cli")
    monkeypatch.setenv("PATH", str(_program(tmp_path / "bin", "codex").parent))
    assert len(_launch(source, monkeypatch)) == 1 and signed_in == []


@pytest.mark.parametrize("value", ["", "bin/claude"])
def test_preview_names_the_claude_program_or_why_it_is_unusable(tmp_path, monkeypatch, capsys, value):
    source = _assessment(tmp_path)
    program = _program(tmp_path / "bin", "claude")
    monkeypatch.setenv("PATH", str(program.parent))
    monkeypatch.setenv("APPSEC_CLAUDE_EXECUTABLE", value)
    monkeypatch.setattr(review.subprocess, "run", lambda *a, **kw: pytest.fail("preview must not launch"))
    assert cli.main(["review", str(source), "--preview"]) == 0
    out = capsys.readouterr().out
    if value:
        assert "Claude command: not usable: APPSEC_CLAUDE_EXECUTABLE must start with" in out
    else:
        assert f'Claude command: "claude" ({program}).' in out


def test_codex_ignores_the_claude_program_setting(tmp_path, monkeypatch):
    source = _assessment(tmp_path, "codex-cli")
    codex = _program(tmp_path / "bin", "codex")
    monkeypatch.setenv("PATH", str(codex.parent))
    monkeypatch.setenv("APPSEC_CLAUDE_EXECUTABLE", str(_program(tmp_path / "gateway", "claude-gateway")))
    assert [args[0] for args in _launch(source, monkeypatch)] == [str(codex)]


@pytest.mark.parametrize("setting", ["relative", "inside-assessment", "missing", "option", "open-quote"])
def test_unusable_claude_program_setting_never_launches(tmp_path, monkeypatch, capsys, setting):
    source = _assessment(tmp_path)
    monkeypatch.chdir(tmp_path)
    _program(tmp_path / "bin", "claude")
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    value = {
        "relative": "bin/claude",
        "inside-assessment": str(_program(source / "tools", "claude")) if setting == "inside-assessment" else "",
        "missing": str(tmp_path / "absent" / "claude"),
        "option": "claude --dangerously-skip-permissions",
        "open-quote": "'claude",
    }[setting]
    monkeypatch.setenv("APPSEC_CLAUDE_EXECUTABLE", value)
    assert _launch(source, monkeypatch) == []
    error = capsys.readouterr().err
    assert (
        "outside the assessment directory" if setting == "inside-assessment" else "APPSEC_CLAUDE_EXECUTABLE"
    ) in error


@pytest.mark.parametrize("marker", [".git", ".codex", ".claude", "AGENTS.md", "CLAUDE.md"])
def test_ancestor_configuration_is_excluded_by_native_launch_options(tmp_path, marker):
    parent = tmp_path / "project"
    parent.mkdir()
    (parent / marker).mkdir()
    work = parent / "fresh"
    work.mkdir(mode=0o700)
    review._validate_working_directory(work, tmp_path / "assessment")
    codex = review._arguments("codex", "codex", "review")
    assert "project_root_markers=[]" in codex and "project_doc_max_bytes=0" in codex
    claude = review._arguments("claude", "claude", "review")
    assert claude[claude.index("--setting-sources") + 1] == "user"
    assert "--strict-mcp-config" in claude
    assert not list(work.iterdir())


def test_query_returns_finding_and_linked_mitigations(tmp_path):
    source = _assessment(tmp_path)
    overview = read_context(str(source))
    finding = overview["findings"][0]
    result = read_context(str(source), identifier=finding["id"])
    assert result["found"] and result["finding"]["id"] == finding["id"]
    assert result["finding"]["evidence_check"] == finding["evidence_check"]
    assert result["mitigations"]
    assert not read_context(str(source), identifier="F-99999")["found"]
    filtered = read_context(str(source), severity=finding["severity"])
    assert filtered["findings"]
    assert all(f["severity"] == finding["severity"] for f in filtered["findings"])
    # No admission to private sidecars through the helper.
    (source / ".requirements.yaml").symlink_to(tmp_path / "missing-private-catalog")
    assert read_context(str(source)) == overview
    result = subprocess.run(
        [sys.executable, str(ROOT / "appsec_analyzer/review_context.py"), str(source), "--id", finding["id"]],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["finding"]["id"] == finding["id"]


def test_completion_offers_review(tmp_path):
    from orchestrator.orchestration_controller import _print_completion
    from renderers.term_style import Style

    source = _assessment(tmp_path)
    outcome = {
        "output": str(source),
        "repositories": ["example"],
        "calls": 2,
        "spent_usd": 0.1,
        "deliverables": {"appsec-assessment.yaml": "unused", "appsec-assessment.md": "unused"},
    }
    output = io.StringIO()
    _print_completion(outcome, "1s", Style.for_stream(output), stream=output)
    assert shlex.join(["appsec-analyzer", "review", str(source)]) in output.getvalue()


def test_legacy_artifact_names_remain_reviewable(tmp_path, capsys):
    source = _assessment(tmp_path)
    state_path = source / ".assessment-state.json"
    state = json.loads(state_path.read_text())
    for old in list(state["deliverables"]):
        new = old.replace("appsec-assessment", "threat-model")
        (source / old).rename(source / new)
        state["deliverables"][new] = state["deliverables"].pop(old)
    state_path.write_text(json.dumps(state))
    assert cli.main(["review", str(source), "--preview"]) == 0
    assert str(source / "threat-model.yaml") in capsys.readouterr().out
    assert read_context(str(source))["findings"]


def test_combined_context_keeps_repository_identity(tmp_path):
    import yaml

    from tests.test_multi_repo_builder import build_assessment_model, inputs

    scope, kwargs = inputs(tmp_path)
    model, _ = build_assessment_model(scope, **kwargs)
    source = _assessment(tmp_path, extra={"appsec-assessment.yaml": yaml.safe_dump(model).encode()})
    facts = read_context(str(source))
    locations = [f["location"] for f in facts["findings"]]
    assert len(set(locations)) == 2
    assert all("app.py" in location for location in locations)


def test_change_during_preparation_prevents_launch(tmp_path, monkeypatch):
    source = _assessment(tmp_path)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)

    def resolve(*args, **kwargs):
        (source / "appsec-assessment.md").write_text("changed after admission")
        return "/usr/bin/false"

    monkeypatch.setattr(review.shutil, "which", resolve)
    monkeypatch.setattr(review.subprocess, "run", lambda *a, **kw: pytest.fail("must revalidate before launch"))
    with pytest.raises(review.ReviewError, match="unchanged valid artifacts"):
        review.review_assessment(str(source))


@pytest.mark.parametrize("failure", ["timeout", "interrupt", "os-error"])
def test_launch_failures_preserve_assessment(tmp_path, monkeypatch, failure):
    source = _assessment(tmp_path)
    before = {p.name: p.read_bytes() for p in source.iterdir()}
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(review.shutil, "which", lambda *a, **kw: "/usr/bin/false")
    directories = []

    def run(*args, **kwargs):
        directories.append(kwargs["cwd"])
        assert kwargs["timeout"] == review.SESSION_TIMEOUT
        if failure == "timeout":
            raise subprocess.TimeoutExpired("private diagnostic", review.SESSION_TIMEOUT)
        if failure == "interrupt":
            raise KeyboardInterrupt
        raise OSError("private diagnostic")

    monkeypatch.setattr(review.subprocess, "run", run)
    expected = KeyboardInterrupt if failure == "interrupt" else review.ReviewError
    with pytest.raises(expected) as error:
        review.review_assessment(str(source))
    assert "private diagnostic" not in str(error.value)
    assert all(not p.exists() for p in directories)
    assert {p.name: p.read_bytes() for p in source.iterdir()} == before


def test_assistant_handoff_checks_paths_and_reports_before_launch(tmp_path, monkeypatch, capsys):
    source = _assessment(tmp_path)
    secret = "offline-review-value"
    monkeypatch.setenv("OPENAI_API_KEY", secret)
    renamed = tmp_path / secret
    source.rename(renamed)
    assert cli.main(["review", str(renamed), "--preview"]) == 2
    output = capsys.readouterr()
    assert secret not in output.out + output.err and "withheld" in output.err
    renamed.rename(source)
    report = source / "appsec-assessment.md"
    report.write_text(report.read_text() + "\n" + secret)
    state_path = source / ".assessment-state.json"
    state = json.loads(state_path.read_text())
    state["deliverables"][report.name] = hashlib.sha256(report.read_bytes()).hexdigest()
    state_path.write_text(json.dumps(state))
    assert cli.main(["review", str(source), "--preview"]) == 2
    output = capsys.readouterr()
    assert secret not in output.out + output.err and "withheld" in output.err


def test_review_names_why_a_result_directory_is_refused(tmp_path):
    shared = _assessment(tmp_path)
    shared.chmod(0o755)
    with pytest.raises(review.ReviewError, match=r"private, completed.*mode 0700"):
        review.review_assessment(str(shared))
    empty = tmp_path / "empty"
    empty.mkdir(mode=0o700)
    with pytest.raises(review.ReviewError, match=r"private, completed.*no assessment was found"):
        review.review_assessment(str(empty))
