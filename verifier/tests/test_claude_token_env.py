"""--claude-token-env: a named variable supplies the Claude CLI token for one run (VER-077)."""

from __future__ import annotations

import os

import pytest

from appsec_verifier import cli
from appsec_verifier.auth.program import program_env

API_KEY = "sk-ant-api03-" + "a" * 40
OAUTH_TOKEN = "sk-ant-oat01-" + "b" * 40
VERIFY = ["verify", "--assessment", "missing.yaml", "--url", "http://localhost:3000"]


@pytest.fixture
def clean_env(monkeypatch):
    # Setting first makes monkeypatch restore whatever the option later writes or removes.
    for name in (*cli.CLAUDE_TOKEN_VARIABLES, "TEAM_CLAUDE_TOKEN"):
        monkeypatch.setenv(name, "placeholder")
        monkeypatch.delenv(name)
    return monkeypatch


def _parse(argv):
    if argv[0] in cli.COMMANDS:
        return cli.build_parser().parse_args(argv)
    return cli.build_guided_parser().parse_args(argv)


@pytest.mark.parametrize("argv", [VERIFY, ["preflight", "--assessment", "a.yaml"], ["appsec-assessment.yaml"]])
def test_every_model_command_accepts_the_option(argv):
    assert _parse([*argv, "--claude-token-env", "TEAM_CLAUDE_TOKEN"]).claude_token_env == "TEAM_CLAUDE_TOKEN"


@pytest.mark.parametrize("argv", [["scope", "--scope", "s.yaml"], ["export", "--verification", "v.yaml"],
                                  ["analyze-run", "dir"], ["runs"], ["check"], ["update"]])
def test_commands_without_model_calls_do_not_offer_it(argv, capsys):
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args([*argv, "--claude-token-env", "TEAM_CLAUDE_TOKEN"])
    assert "--claude-token-env" in capsys.readouterr().err


def test_a_token_value_is_refused_as_a_name(capsys):
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args([*VERIFY, "--claude-token-env", API_KEY + "-x.y"])
    err = capsys.readouterr().err
    assert "environment variable name" in err and API_KEY not in err


@pytest.mark.parametrize(("token", "selected"),
                         [(API_KEY, "ANTHROPIC_API_KEY"), (OAUTH_TOKEN, "CLAUDE_CODE_OAUTH_TOKEN")])
@pytest.mark.parametrize("profile", [[], ["--profile", "claude"]])
def test_named_token_replaces_the_default_variables(clean_env, token, selected, profile):
    clean_env.setenv("TEAM_CLAUDE_TOKEN", token)
    clean_env.setenv("ANTHROPIC_API_KEY", "sk-ant-api03-other")
    clean_env.setenv("ANTHROPIC_AUTH_TOKEN", "other-auth")
    clean_env.setenv("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-other")
    assert cli._use_claude_token_variable(_parse([*VERIFY, *profile, "--claude-token-env", "TEAM_CLAUDE_TOKEN"])) \
        is None
    assert os.environ[selected] == token
    assert [name for name in cli.CLAUDE_TOKEN_VARIABLES if name in os.environ] == [selected]
    # The named variable leaves the environment, so a login program (VER-040) does not inherit the token.
    assert "TEAM_CLAUDE_TOKEN" not in os.environ
    assert token not in program_env(os.environ).values()


def test_the_claude_host_uses_the_named_token(clean_env):
    from appsec_verifier.agent.host_claude import ClaudeHost

    clean_env.setenv("TEAM_CLAUDE_TOKEN", OAUTH_TOKEN)
    cli._use_claude_token_variable(_parse([*VERIFY, "--claude-token-env", "TEAM_CLAUDE_TOKEN"]))
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        return 0, "2.1.0 (Claude Code)", ""

    host = ClaudeHost.resolve(model=None, environ=os.environ, which=lambda _: "/usr/bin/claude", run=run)
    assert host.auth == "OAuth token" and not host.api_billing
    assert host.env["CLAUDE_CODE_OAUTH_TOKEN"] == OAUTH_TOKEN and "ANTHROPIC_API_KEY" not in host.env
    assert all(OAUTH_TOKEN not in arg for argv in calls for arg in argv)    # never on the command line


def test_without_the_option_nothing_changes(clean_env):
    clean_env.setenv("ANTHROPIC_API_KEY", API_KEY)
    assert cli._use_claude_token_variable(_parse(VERIFY)) is None
    assert os.environ["ANTHROPIC_API_KEY"] == API_KEY
    assert "CLAUDE_CODE_OAUTH_TOKEN" not in os.environ


@pytest.mark.parametrize("argv", [VERIFY, ["preflight", "--assessment", "missing.yaml", "--offline"],
                                  ["missing.yaml", "--non-interactive"]])
@pytest.mark.parametrize("value", [None, "", "   "])
def test_unset_or_empty_variable_stops_before_anything_is_contacted(clean_env, capsys, argv, value):
    clean_env.setenv("ANTHROPIC_API_KEY", API_KEY)
    if value is not None:
        clean_env.setenv("TEAM_CLAUDE_TOKEN", value)
    code = cli.main([*argv, "--claude-token-env", "TEAM_CLAUDE_TOKEN"])
    err = capsys.readouterr().err
    assert code == cli.EXIT_BLOCKED
    assert "--claude-token-env TEAM_CLAUDE_TOKEN names an unset or empty environment variable" in err
    assert "Nothing was contacted" in err
    # The existing default is left alone when the named variable is unusable.
    assert os.environ["ANTHROPIC_API_KEY"] == API_KEY


@pytest.mark.parametrize("profile", ["anthropic-api", "codex-cli"])
def test_another_profile_is_refused(clean_env, capsys, profile):
    clean_env.setenv("TEAM_CLAUDE_TOKEN", API_KEY)
    code = cli.main([*VERIFY, "--profile", profile, "--claude-token-env", "TEAM_CLAUDE_TOKEN"])
    err = capsys.readouterr().err
    assert code == cli.EXIT_BLOCKED
    assert f"--claude-token-env applies only to the claude profile, not {profile}" in err and API_KEY not in err
    assert os.environ["TEAM_CLAUDE_TOKEN"] == API_KEY and "ANTHROPIC_API_KEY" not in os.environ
