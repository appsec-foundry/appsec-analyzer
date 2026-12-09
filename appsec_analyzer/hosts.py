"""Host-specific preflights kept outside deterministic scanning."""

from __future__ import annotations

import os


def claude_preflight() -> None:
    from appsec_analyzer.engine import initialize

    initialize()
    from runtime.analyst_host import ClaudeAuthStatusError, claude_auth_status, claude_command, claude_executable

    command = claude_command()
    if not claude_executable(command):
        raise ValueError("Claude CLI is unavailable for the selected claude-cli host")
    if os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("CLAUDE_CODE_OAUTH_TOKEN"):
        return
    try:
        status = claude_auth_status()
    except ClaudeAuthStatusError as exc:
        raise ValueError(f"Claude CLI authentication status is unavailable: {exc}") from None
    if status.get("_returncode") or status.get("loggedIn") is not True:
        raise ValueError("Claude CLI is not authenticated")
