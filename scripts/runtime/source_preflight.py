"""Repository preflight shared by assessment, deterministic scan and reviews."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from appsec_analyzer import resource_root

# Exit codes of validators/preflight_untrusted.py with --strict.
FINDINGS_EXIT = 2
UNREADABLE_EXIT = 3
# A repository full of escaping links must not flood the console.
SHOWN_FINDINGS = 10


class SourcePreflightError(ValueError):
    """Selected repositories failed the existing admission preflight."""


def _run(name: str, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(resource_root() / "scripts" / name), *args], text=True, capture_output=True, check=False
    )


def _findings(done: subprocess.CompletedProcess[str]) -> list[dict] | None:
    """The findings of a rejecting preflight, or None when no verdict about the repository came back."""
    if done.returncode == UNREADABLE_EXIT:
        raise SourcePreflightError("Selected repository does not exist or cannot be read. Check the path.")
    if done.returncode == 0:
        return None
    try:
        findings = json.loads(done.stdout)["findings"] if done.returncode == FINDINGS_EXIT else None
    except (ValueError, KeyError, TypeError):
        findings = None
    if not isinstance(findings, list) or not findings or not all(isinstance(f, dict) for f in findings):
        # Not a verdict on the repository, so neither its files nor the trust mode are the way out.
        raise SourcePreflightError(
            f"Repository preflight could not run (exit {done.returncode}). Check the Analyzer installation."
        )
    return findings


def _line(finding: dict) -> str:
    where = str(finding.get("path") or "repository")
    if isinstance(finding.get("entry_index"), int):
        where += f", entry {finding['entry_index'] + 1}"
    return f"  - {where}: {finding.get('note', 'rejected')}"


def check_repositories(roots: list[str], *, trust_option: bool = False, runner=None) -> None:
    """Check every root; repository-owned model configuration stays inert.

    ``trust_option`` says whether the calling command offers ``--trust-mode trusted``;
    only then does the message name it.
    """
    runner = runner or _run
    for root in roots:
        findings = _findings(
            runner(
                "validators/preflight_untrusted.py",
                [
                    "--repo-root",
                    root,
                    "--strict",
                    "--strict-urls",
                    "--isolated-host",
                    "--format",
                    "json",
                    "--output",
                    "-",
                ],
            )
        )
        if findings is None:
            continue
        lines = [_line(f) for f in findings[:SHOWN_FINDINGS]]
        if len(findings) > SHOWN_FINDINGS:
            lines.append(f"  - and {len(findings) - SHOWN_FINDINGS} more")
        if trust_option:
            advice = (
                "Remove these paths from the repository, or, after reviewing them, run again with "
                "--trust-mode trusted. That skips this check for every selected repository; "
                "models still receive no tools."
            )
        else:
            advice = "Remove these paths from the repository and run again."
        raise SourcePreflightError(
            f"Repository preflight rejected {Path(root).name}:\n" + "\n".join(lines) + "\n" + advice
        )
