"""Hand `verify` to the separately installed AppSec Verifier (REQ-069).

Analyzer imports nothing from the Verifier and adds no option of its own: it finds the installed
command, proposes the latest assessment when none is named, and passes everything else on. Scope,
limits and confirmations are the Verifier's alone.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from appsec_analyzer import ENGINE_VERSION
from appsec_analyzer.terminal import field
from appsec_analyzer.version_info import build_info

VERIFIER = "appsec-verifier"
CALLED_AS = "APPSEC_VERIFIER_CALLED_AS"
_DEVELOPMENT_BRANCH = re.compile(r"dev(?:-\d+\.\d+)?")


def install_command() -> str:
    """Install the Verifier from main for a release, else from the development branch this Analyzer was built from."""
    branch = "main"
    if ".dev" in ENGINE_VERSION:
        built_from = (build_info() or {}).get("branch") or ""
        # A feature branch may exist only locally or be deleted after its merge.
        branch = built_from if _DEVELOPMENT_BRANCH.fullmatch(built_from) else "dev"
    source = f"git+https://github.com/appsec-foundry/appsec-analyzer.git@{branch}#subdirectory=verifier"
    return f'pipx install "{source}"'


def _verifier() -> str:
    # A relative PATH entry could name a program in the analyzed checkout.
    search_path = os.pathsep.join(p for p in os.get_exec_path() if Path(p).is_absolute())
    if found := shutil.which(VERIFIER, path=search_path):
        return found
    raise ValueError(
        "verify needs AppSec Verifier, which is installed separately. Nothing was sent. Install it with:\n"
        f"  {install_command()}"
    )


def _latest_assessment() -> Path | None:
    """The newest assessment in the default results directory; one written with --output is not found."""
    from appsec_analyzer.engine import initialize

    initialize()
    from shared.artifact_names import MODEL
    from shared.assessment_location import data_base

    return max(data_base().glob(f"*/{MODEL}"), key=lambda path: path.stat().st_mtime, default=None)


def _proposed(command: str, arguments: list[str]) -> Path | None:
    """The latest assessment after a yes, None after a no."""
    name_it = f"name the assessment: {command} verify PATH/appsec-assessment.yaml"
    interactive = sys.stdin is not None and sys.stdin.isatty() and sys.stdout.isatty()
    if os.environ.get("CI") or not interactive or "--non-interactive" in arguments:
        raise ValueError(f"verify without a terminal proposes no assessment; {name_it}")
    latest = _latest_assessment()
    if latest is None:
        raise ValueError(f"no assessment found in the default results directory; {name_it}")
    written = datetime.fromtimestamp(latest.stat().st_mtime).astimezone()
    print(f"Latest assessment: {field(latest.parent.name)}, written {written:%Y-%m-%d %H:%M %Z}\n  {field(latest)}")
    print("Test its findings? [Y/n] ", end="", flush=True)
    try:
        answer = input().strip().lower()
    except EOFError:
        answer = "n"
    return latest if answer in ("", "y", "yes") else None


def _verifier_arguments(command: str, arguments: list[str]) -> list[str] | None:
    """What the Verifier receives; None when the user declined the proposed assessment."""
    from appsec_analyzer.engine import initialize

    initialize()
    from shared.artifact_names import MODEL

    if arguments and not arguments[0].startswith("-"):
        # An assessment, or a command of the Verifier such as `preflight`. `review` takes the results directory too.
        model = Path(arguments[0]) / MODEL
        return [str(model), *arguments[1:]] if model.is_file() else arguments
    if {"-h", "--help", "--version"} & set(arguments):
        return arguments
    if any(argument.partition("=")[0] == "--assessment" for argument in arguments):
        return ["verify", *arguments]
    latest = _proposed(command, arguments)
    return None if latest is None else [str(latest), *arguments]


def run(arguments: list[str], *, command: str = "appsec-analyzer") -> int:
    """Start the Verifier with these arguments and return its exit code."""
    verifier = _verifier()
    passed = _verifier_arguments(command, arguments)
    if passed is None:
        print("Nothing was tested.")
        return 0
    sys.stdout.flush()
    sys.stderr.flush()
    # The Verifier shows this call in its logo, help and commands to copy.
    environment = {**os.environ, CALLED_AS: f"{command} verify"}
    if os.name == "posix":
        # The Verifier takes this process over, with its terminal, signals and exit code.
        os.execve(verifier, [VERIFIER, *passed], environment)
    return subprocess.run([verifier, *passed], env=environment, check=False).returncode
