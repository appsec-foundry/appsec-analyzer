"""--claude-token-env: a named variable supplies the Claude CLI token for one run."""

from __future__ import annotations

import os

import pytest

from appsec_analyzer import cli

API_KEY = "sk-ant-api03-" + "a" * 40
OAUTH_TOKEN = "sk-ant-oat01-" + "b" * 40


@pytest.fixture
def clean_env(monkeypatch):
    # Setting first makes monkeypatch restore whatever the option later writes.
    for name in (*cli.CLAUDE_TOKEN_VARIABLES, "TEAM_CLAUDE_TOKEN"):
        monkeypatch.setenv(name, "placeholder")
        monkeypatch.delenv(name)
    return monkeypatch


@pytest.mark.parametrize(
    "argv",
    [
        ["assess", "--repo", "."],
        ["preflight"],
        ["analyze-threats", "--staged"],
        ["audit-requirements", "--repo", ".", "--output", "out", "--host", "claude-cli", "--demo"],
        ["authnz-review"],
    ],
)
def test_every_claude_command_accepts_the_option(argv):
    ns = cli._parser().parse_args([*argv, "--claude-token-env", "TEAM_CLAUDE_TOKEN"])
    assert ns.claude_token_env == "TEAM_CLAUDE_TOKEN"


@pytest.mark.parametrize("argv", [["scan-sources", "--repo", "."], ["score", "."]])
def test_commands_without_model_calls_do_not_offer_it(argv, capsys):
    with pytest.raises(SystemExit):
        cli._parser().parse_args([*argv, "--claude-token-env", "TEAM_CLAUDE_TOKEN"])
    assert "--claude-token-env" in capsys.readouterr().err


def test_a_token_value_is_refused_as_a_name(capsys):
    with pytest.raises(SystemExit):
        cli._parser().parse_args(["assess", "--repo", ".", "--claude-token-env", API_KEY + "-x.y"])
    err = capsys.readouterr().err
    assert "environment variable name" in err and API_KEY not in err


@pytest.mark.parametrize(
    ("token", "selected"), [(API_KEY, "ANTHROPIC_API_KEY"), (OAUTH_TOKEN, "CLAUDE_CODE_OAUTH_TOKEN")]
)
def test_named_token_replaces_the_default_variables(clean_env, token, selected):
    clean_env.setenv("TEAM_CLAUDE_TOKEN", token)
    clean_env.setenv("ANTHROPIC_API_KEY", "sk-ant-api03-other")
    clean_env.setenv("ANTHROPIC_AUTH_TOKEN", "other-auth")
    clean_env.setenv("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-other")
    ns = cli._parser().parse_args(["assess", "--repo", ".", "--claude-token-env", "TEAM_CLAUDE_TOKEN"])
    cli._use_claude_token_variable(ns)
    assert os.environ[selected] == token
    assert [name for name in cli.CLAUDE_TOKEN_VARIABLES if name in os.environ] == [selected]


def test_without_the_option_nothing_changes(clean_env):
    clean_env.setenv("ANTHROPIC_API_KEY", API_KEY)
    cli._use_claude_token_variable(cli._parser().parse_args(["assess", "--repo", "."]))
    assert os.environ["ANTHROPIC_API_KEY"] == API_KEY
    assert "CLAUDE_CODE_OAUTH_TOKEN" not in os.environ


@pytest.mark.parametrize("value", [None, "", "   "])
def test_unset_or_empty_variable_stops_before_any_model_work(clean_env, capsys, value):
    clean_env.setenv("ANTHROPIC_API_KEY", API_KEY)
    if value is not None:
        clean_env.setenv("TEAM_CLAUDE_TOKEN", value)
    code = cli.main(["assess", "--repo", ".", "--claude-token-env", "TEAM_CLAUDE_TOKEN", "--non-interactive"])
    err = capsys.readouterr().err
    assert code != 0
    assert "--claude-token-env TEAM_CLAUDE_TOKEN names an unset or empty environment variable" in err
    # The existing default is left alone when the named variable is unusable.
    assert os.environ["ANTHROPIC_API_KEY"] == API_KEY


def test_the_token_is_redacted_before_model_use(clean_env):
    from runtime.model_secrets import ModelSecrets

    clean_env.setenv("TEAM_CLAUDE_TOKEN", "team-token-without-a-known-prefix-123456")
    cli._use_claude_token_variable(
        cli._parser().parse_args(["assess", "--repo", ".", "--claude-token-env", "TEAM_CLAUDE_TOKEN"])
    )
    secrets = ModelSecrets.configured()
    assert "team-token-without-a-known-prefix-123456" in secrets.values
