"""Contract of the temporary ``scripts/run-headless.sh`` compatibility delegate.

The wrapper once owned the headless run (progress monitor, Claude session,
budget derivation, completion gate). The Analyzer CLI owns all of that now, and
its behavior is covered by the public CLI and controller tests. What remains for
the wrapper is to hand every argument to ``appsec-analyzer assess`` unchanged and
to keep the retired generation escape hatches out.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "run-headless.sh"


def _stub_cli(tmp_path: Path, exit_code: int = 0) -> dict[str, str]:
    """Put a recording `appsec-analyzer` first on PATH; return the environment."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub = bin_dir / "appsec-analyzer"
    stub.write_text(
        f'#!/bin/sh\nfor a in "$@"; do printf \'%s\\n\' "$a"; done > "$STUB_ARGS_FILE"\nexit {exit_code}\n',
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "STUB_ARGS_FILE": str(tmp_path / "args"),
    }


def test_the_wrapper_delegates_to_the_assess_command(tmp_path: Path) -> None:
    env = _stub_cli(tmp_path)
    result = subprocess.run(["sh", str(SCRIPT)], env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "args").read_text(encoding="utf-8").splitlines() == ["assess"]


def test_the_wrapper_forwards_every_argument_unchanged(tmp_path: Path) -> None:
    env = _stub_cli(tmp_path)
    args = ["--repo", "a b", "--output", "out dir", "--budget", "5", "it's", "$HOME"]
    result = subprocess.run(["sh", str(SCRIPT), *args], env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "args").read_text(encoding="utf-8").splitlines() == ["assess", *args]


def test_the_wrapper_returns_the_cli_exit_status(tmp_path: Path) -> None:
    env = _stub_cli(tmp_path, exit_code=3)
    result = subprocess.run(["sh", str(SCRIPT)], env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 3


def test_headless_has_no_generation_escape_hatch() -> None:
    body = SCRIPT.read_text(encoding="utf-8")
    assert "APPSEC_CONTEXT_V2" not in body
    assert "CONTEXT_V2_SELECTED" not in body
    assert "PERSISTED_RUNTIME_GENERATION" not in body
