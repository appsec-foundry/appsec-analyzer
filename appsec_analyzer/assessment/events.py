"""Structured assessment events and the adapter for existing text callbacks."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import ClassVar, Literal

COMPONENT_PREFIXES = {
    "start": "Surveying component",
    "job": "Finished survey job",
    "review": "Independently verifying evidence",
    "done": "Analyzed component",
}
REUSED = " · reused"


@dataclass(frozen=True)
class ComponentProgress:
    stage: Literal["start", "job", "review", "done"]
    name: str
    position: tuple[int, int] | None = None
    findings: int | None = None
    reused: bool = False

    @property
    def finding_count(self) -> str:
        if self.findings is None:
            return ""
        return f" · {self.findings} finding" + ("" if self.findings == 1 else "s")

    def text(self) -> str:
        counter = f" ({self.position[0]}/{self.position[1]})" if self.position else ""
        return f"{COMPONENT_PREFIXES[self.stage]}: {self.name}{self.finding_count}{counter}" + (
            REUSED if self.reused else ""
        )


@dataclass(frozen=True)
class AbuseCoverage:
    checked: int
    partial: int
    unchecked: int
    label: ClassVar[str] = "abuse-case verification"

    def detail(self) -> str:
        return f"{self.label}: {self.checked} checked, {self.partial} partial, {self.unchecked} unchecked"

    def summary(self) -> tuple[str, str]:
        total = self.checked + self.partial + self.unchecked
        return "Abuse checks", (
            f"{total} planned · {self.checked} checked · {self.partial} partial checks · {self.unchecked} unchecked"
        )


@dataclass(frozen=True)
class ArchitectCoverage:
    reviewed: int
    unresolved: int
    unreviewed: int
    label: ClassVar[str] = "architect review"

    def detail(self) -> str:
        return f"{self.label}: {self.reviewed} reviewed ({self.unresolved} unresolved), {self.unreviewed} unreviewed"

    def summary(self) -> tuple[str, str]:
        return "Review", self.detail()


@dataclass(frozen=True)
class _SavedReview:
    """Keep unfamiliar historical descriptions verbatim without guessing counts."""

    text: str

    def detail(self) -> str:
        return self.text

    def summary(self) -> tuple[str, str]:
        return "Review", self.text


ReviewCoverage = AbuseCoverage | ArchitectCoverage | _SavedReview


def restore_review_coverage(detail: str) -> ReviewCoverage:
    """Decode coverage only at the boundary with text checkpoints and older outcomes."""
    abuse = re.fullmatch(r"abuse-case verification: (\d+) checked, (\d+) partial, (\d+) unchecked", detail)
    if abuse:
        return AbuseCoverage(*map(int, abuse.groups()))
    architect = re.fullmatch(r"architect review: (\d+) reviewed \((\d+) unresolved\), (\d+) unreviewed", detail)
    if architect:
        return ArchitectCoverage(*map(int, architect.groups()))
    return _SavedReview(detail)


@dataclass(frozen=True)
class TaintProgress:
    """A batch entering or leaving independent review, including retries."""

    name: str
    candidates: int
    active: bool

    def text(self) -> str:
        action = "checking" if self.active else "review ended for"
        noun = "candidate" if self.candidates == 1 else "candidates"
        return f"Taint review · {self.name} · {action} {self.candidates} injection {noun}"


AssessmentEvent = ComponentProgress | TaintProgress | AbuseCoverage | ArchitectCoverage


def event_text(event: AssessmentEvent) -> str:
    return (
        event.text() if isinstance(event, (ComponentProgress, TaintProgress)) else "Review coverage: " + event.detail()
    )


@dataclass(frozen=True)
class Progress:
    """Mark a receiver that accepts both events and ordinary status lines."""

    receive: Callable[[str | AssessmentEvent], None]

    def __call__(self, message: str | AssessmentEvent) -> None:
        self.receive(message)


def send_event(progress, event: AssessmentEvent) -> None:
    progress(event if isinstance(progress, Progress) else event_text(event))
