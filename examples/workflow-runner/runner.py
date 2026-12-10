"""A terminal menu for independently selectable Python steps."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import Enum


class WorkflowError(Exception):
    """An error the workflow can display directly."""


class Outcome(Enum):
    DONE = ("Done", 0)
    SKIPPED = ("Skipped", 0)
    WAITING = ("Waiting", 1)
    FAILED = ("Failed", 1)
    # The Analyzer stopped and saved its state, which its status reports as interrupted.
    PAUSED = ("Interrupted", 3)
    INTERRUPTED = ("Interrupted", 130)

    @property
    def label(self) -> str:
        return self.value[0]

    @property
    def exit_code(self) -> int:
        return self.value[1]


@dataclass(frozen=True)
class Step:
    name: str
    title: str
    action: Callable[[], Outcome]
    # Current state for the menu. Without it, the menu shows the step's last outcome.
    status: Callable[[], str] | None = None


def show(message: str) -> None:
    print("".join(char if char.isprintable() or char == "\n" else "?" for char in message), flush=True)


def ask(question: str) -> str:
    try:
        return input(question).strip()
    except EOFError:
        return ""


# Set by --yes: the workflow's own questions are answered with yes.
ASSUME_YES = False


def confirm(question: str) -> bool:
    if ASSUME_YES:
        show(f"{question} [y/N] y (--yes)")
        return True
    return ask(f"{question} [y/N] ").lower() in ("y", "yes")


def execute(step: Step) -> Outcome:
    show(f"\n{step.title}\n{'-' * len(step.title)}")
    try:
        outcome = step.action()
    except KeyboardInterrupt:
        outcome = Outcome.INTERRUPTED
    except (OSError, WorkflowError) as error:
        show(str(error) if isinstance(error, WorkflowError) else "The step could not access its files or command.")
        outcome = Outcome.FAILED
    show(f"{step.title}: {outcome.label}")
    return outcome


def run(steps: Sequence[Step], selected: Sequence[str]) -> int:
    by_name = {step.name: step for step in steps}
    if len(by_name) != len(steps):
        raise WorkflowError("Workflow step names must be unique.")
    if selected:
        if any(name not in by_name for name in selected):
            raise WorkflowError(f"Choose a step from: {', '.join(by_name)}")
        for name in selected:
            outcome = execute(by_name[name])
            if outcome is not Outcome.DONE:
                return outcome.exit_code
        return 0

    outcomes: dict[str, Outcome] = {}
    while True:
        show(f"\n{'':>3}  {'Step':<26}  {'Status':<20}  Command")
        show("-" * 67)
        for number, step in enumerate(steps, start=1):
            if step.status:
                status = step.status()
            elif step.name in outcomes:
                status = outcomes[step.name].label
            else:
                status = "Ready"
            show(f"{number:>3}  {step.title:<26}  {status:<20}  {step.name}")
        choice = ask("\nChoose a step (0 to exit): ")
        if choice in ("", "0"):
            return 0
        if choice in by_name:
            step = by_name[choice]
        else:
            try:
                index = int(choice)
                if not 1 <= index <= len(steps):
                    raise ValueError
            except ValueError:
                show("Choose a step number or command from the list.")
                continue
            step = steps[index - 1]
        outcomes[step.name] = execute(step)
