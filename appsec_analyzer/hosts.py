"""Host-specific preflights kept outside deterministic scanning."""

from __future__ import annotations

import json
import os
import subprocess


def claude_preflight() -> None:
    from appsec_analyzer.engine import initialize

    initialize()
    from runtime.analyst_host import claude_command, claude_environment, claude_executable

    command = claude_command()
    executable = claude_executable(command)
    if not executable:
        raise ValueError("Claude CLI is unavailable for the selected claude-cli host")
    if os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("CLAUDE_CODE_OAUTH_TOKEN"):
        return
    try:
        result = subprocess.run(
            [executable, *command[1:], "auth", "status"],
            capture_output=True,
            env=claude_environment(),
            timeout=10,
            check=False,
        )
        response = json.loads(result.stdout[:8192])
    except (OSError, subprocess.TimeoutExpired, ValueError):
        raise ValueError("Claude CLI authentication status is unavailable") from None
    if result.returncode or not isinstance(response, dict) or response.get("loggedIn") is not True:
        raise ValueError("Claude CLI is not authenticated")
