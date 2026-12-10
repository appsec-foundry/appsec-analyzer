"""Host-specific preflights kept outside deterministic scanning."""

from __future__ import annotations

import os

# Claude CLI reads its token from these names, for example a gateway token with ANTHROPIC_BASE_URL.
CLAUDE_TOKEN_VARIABLES = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN")


def claude_preflight() -> None:
    from appsec_analyzer.engine import initialize

    initialize()
    from runtime.analyst_host import ClaudeAuthStatusError, claude_auth_status, claude_command, claude_executable

    command = claude_command()
    if not claude_executable(command):
        raise ValueError("Claude CLI is unavailable for the selected claude-cli host")
    if any(os.environ.get(name) for name in CLAUDE_TOKEN_VARIABLES):
        return
    try:
        status = claude_auth_status()
    except ClaudeAuthStatusError as exc:
        raise ValueError(f"Claude CLI authentication status is unavailable: {exc}.{_launcher_hint()}") from None
    if status.get("_returncode") or status.get("loggedIn") is not True:
        raise ValueError(f"Claude CLI is not authenticated.{_launcher_hint()}")


def _launcher_hint() -> str:
    if os.environ.get("APPSEC_CLAUDE_EXECUTABLE"):
        return ""
    return (
        " Analyzer started `claude` from PATH without a shell, so shell aliases and functions do not apply;"
        " if you start Claude through one, set APPSEC_CLAUDE_EXECUTABLE to its command"
    )
