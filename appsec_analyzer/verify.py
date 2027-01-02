"""Hand `verify` to the separately installed AppSec Verifier, or offer it after an assessment (REQ-069).

Analyzer imports nothing from the Verifier and adds no option of its own: it finds the installed
command, proposes the latest assessment when none is named, and passes everything else on. Scope,
limits and confirmations are the Verifier's alone.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path

from appsec_analyzer import ENGINE_VERSION
from appsec_analyzer.terminal import field
from appsec_analyzer.version_info import build_info

VERIFIER = "appsec-verifier"
CALLED_AS = "APPSEC_VERIFIER_CALLED_AS"
# The check starts the model host's CLI for its version and login, which takes a second or two.
READINESS_TIMEOUT_S = 15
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


def _installed() -> str | None:
    # A relative PATH entry could name a program in the analyzed checkout.
    search_path = os.pathsep.join(p for p in os.get_exec_path() if Path(p).is_absolute())
    return shutil.which(VERIFIER, path=search_path)


def _verifier() -> str:
    if found := _installed():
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


def _environment(command: str) -> dict[str, str]:
    # The Verifier shows this call in its logo, help and commands to copy.
    return {**os.environ, CALLED_AS: f"{command} verify"}


def run(arguments: list[str], *, command: str = "appsec-analyzer") -> int:
    """Start the Verifier with these arguments and return its exit code."""
    verifier = _verifier()
    passed = _verifier_arguments(command, arguments)
    if passed is None:
        print("Nothing was tested.")
        return 0
    sys.stdout.flush()
    sys.stderr.flush()
    environment = _environment(command)
    if os.name == "posix":
        # The Verifier takes this process over, with its terminal, signals and exit code.
        os.execve(verifier, [VERIFIER, *passed], environment)
    return subprocess.run([verifier, *passed], env=environment, check=False).returncode


def can_offer(*, non_interactive: bool, quiet: bool) -> bool:
    """Whether a person is at the terminal to answer after the assessment."""
    from appsec_analyzer.engine import initialize

    initialize()
    from runtime.interactive_budget import can_prompt

    return can_prompt(non_interactive=non_interactive, quiet=quiet) and sys.stdout.isatty()


def _missing_parts(program: str, command: str) -> list[tuple[str, str]]:
    """Name and explanation of each part the Verifier is not ready for, by its own `check`.

    Empty also when it gives no usable answer in time, for example an older Verifier without this command: the
    answer only informs, so the assessment goes on and the Verifier names a missing part itself.
    """
    try:
        # A file, not a pipe: a process the Verifier started could keep a pipe open beyond the time limit.
        with tempfile.TemporaryFile() as out:
            subprocess.run(
                [program, "check", "--json"],
                env=_environment(command),
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=subprocess.DEVNULL,
                timeout=READINESS_TIMEOUT_S,
                check=False,
            )
            out.seek(0)
            answer = json.loads(out.read(65536))
        if answer["kind"] != "readiness":
            return []
        return [
            (field(part["name"]), field(part["detail"]).rstrip(".")) for part in answer["parts"] if not part["ready"]
        ]
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        return []


def start_check(*, command: str = "appsec-analyzer") -> tuple[str, str, str]:
    """The row of the start checks that says whether the Verifier is installed and what it is not ready for."""
    if program := _installed():
        missing = _missing_parts(program, command)
        if not missing:
            return ("✓", "Verifier", "installed; offered after the assessment to test the findings")
        names = ", ".join(name for name, _ in missing)
        more = f". All: {command} verify check" if len(missing) > 1 else ""
        return ("·", "Verifier", f"installed; not ready: {names}. {missing[0][1]}{more}")
    return ("·", "Verifier", f"not installed; optional, to test the findings afterwards: {install_command()}")


def _answered_yes(question: str) -> bool:
    """Only `y` or `yes` typed after the question counts; Enter, Ctrl-C and the end of input decline."""
    print(question, end="", flush=True)
    try:
        import termios
    except ImportError:  # Windows
        pass
    else:
        # Keys pressed during the long run must not answer.
        try:
            termios.tcflush(sys.stdin, termios.TCIFLUSH)
        except (OSError, termios.error):
            pass
    try:
        return input().strip().lower() in ("y", "yes")
    except (EOFError, KeyboardInterrupt):
        print()
        return False


def _start_and_wait(program: str, assessment: Path, command: str) -> None:
    """Run the Verifier's guided setup; it answers Ctrl-C itself, and a SIGTERM to this process reaches it."""
    sys.stdout.flush()
    sys.stderr.flush()
    process = None
    terminated = False

    def terminate(signum, frame):
        nonlocal terminated
        terminated = True
        if process is not None:
            process.terminate()

    # A Python handler is reset in the new process, an ignored signal would stay ignored there.
    previous = {
        signal.SIGINT: signal.signal(signal.SIGINT, lambda signum, frame: None),
        signal.SIGTERM: signal.signal(signal.SIGTERM, terminate),
    }
    try:
        process = subprocess.Popen([program, str(assessment)], env=_environment(command))
        if terminated:
            process.terminate()
        process.wait()
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


def offer(assessment: Path, *, command: str = "appsec-analyzer") -> None:
    """After an assessment with findings, explain the Verifier and start its guided setup after a yes.

    Returns nothing, because the exit code of the assessment must not depend on this step.
    """
    from appsec_analyzer.engine import initialize

    initialize()
    from renderers.term_style import Style

    st = Style.for_stream(sys.stdout)
    later = st(f"{command} verify {shlex.quote(str(assessment))}", "accent")
    program = _installed()
    mark = "?" if program else ""
    print(f"\n{st(f'Next: test these findings in the running application{mark}', 'bold')}")
    print("  AppSec Verifier sends test requests to your application and shows which findings it can reproduce.")
    if program is None:
        print(st("  Test only applications you are authorized to test. The Verifier is installed separately:", "muted"))
        print(f"  1. {st(install_command(), 'accent')}\n  2. {later}")
        return
    print(
        st(
            "  You need: a running instance you are authorized to test, its URL, and test accounts for "
            "access-control findings.\n"
            "  It uses its own model calls. Nothing is sent until you have seen the plan and confirmed it.",
            "muted",
        )
    )
    if not _answered_yes(f"\n{st('Set up the test now? [y/N]', 'bold')} "):
        print(f"  Later: {later}")
        return
    try:
        _start_and_wait(program, assessment, command)
    except OSError as exc:
        reason = field(exc.strerror or type(exc).__name__)
        print(f"AppSec Verifier could not be started: {reason}\n  Later: {later}", file=sys.stderr)
