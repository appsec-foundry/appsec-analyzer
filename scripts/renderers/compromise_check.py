"""Report text of the check for signs of a compromised repository (REQ-058)."""

from __future__ import annotations

from collections import Counter

from model.compromise_finding import AUTOSTART, check_of, is_compromise_finding, suspicious

from renderers.compact_tables import plain_text

_SHOWN = 20
_SHOWN_FILES = 3
_REASONS = {
    "hidden-text": "invisible characters that can carry hidden code",
    "decoded-code": "encoded text is decoded and executed directly",
    "workflow-secrets": "the workflow hands over all secrets at once, so a step can output them",
    AUTOSTART: "a command starts when someone opens the project in an editor or coding assistant",
}
_SEARCHED = (
    "code hidden in invisible characters, encoded text that is executed, workflows that hand over all secrets, and "
    "automatic start commands"
)


def _place(path: str, line: int | None = None) -> str:
    """A path of the checked source as code; its name cannot end the code span or the line."""
    clean = "".join(char if char.isprintable() and char != "`" else "?" for char in path)
    return f"`{clean}{f':{line}' if line else ''}`"


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


def location_fields(finding: dict, model: dict) -> list[str]:
    """Every location behind the finding with the reason it is suspicious."""
    check = check_of(model)
    if check is None or not is_compromise_finding(finding):
        return []
    lines = [f"- {_place(row['file'], row['line'])}: {_REASONS[row['sign']]}" for row in check["signs"][:_SHOWN]]
    if (more := check["signs_total"] - len(lines)) > 0:
        lines.append(f"- {_count(more, 'more location')} in the YAML result under `meta.compromise_check`")
    return ["**Check these locations:**\n\n" + "\n".join(lines)]


def _finding_link(model: dict, link: bool) -> str:
    finding = next((t for t in model.get("threats") or [] if is_compromise_finding(t)), None)
    if finding is None:
        return ""
    shown = finding["id"].replace("T-", "F-", 1)
    return f" ([{shown}](#{shown.lower()}))" if link else f" ({shown})"


def _result(model: dict, link: bool) -> str:
    check = check_of(model)
    return f"{_count(check['signs_total'], 'location')} to check{_finding_link(model, link)}"


def summary_line(model: dict) -> str:
    """The line under the counts of the Management Summary; '' without a finding."""
    check = check_of(model)
    if check is None or not suspicious(check):
        return ""
    return f"**Signs of a compromise:** {_result(model, link=True)}"


def completion_line(model: dict) -> str:
    """The outcome for the closing console summary; '' without a finding."""
    check = check_of(model)
    return _result(model, link=False) if check is not None and suspicious(check) else ""


def scope_line(model: dict) -> str:
    """What was searched for, what was found and what could not be read; '' for a result without the check."""
    check = check_of(model)
    if check is None:
        return ""
    if suspicious(check):
        found = f"{_result(model, link=True)}."
    elif starts := check["signs"]:
        places = ", ".join(_place(row["file"], row["line"]) for row in starts[:_SHOWN_FILES])
        more = f" and {check['signs_total'] - _SHOWN_FILES} more" if check["signs_total"] > _SHOWN_FILES else ""
        found = (
            f"only automatic start commands found, in {places}{more}. Many projects use them; make sure you know what "
            "they run."
        )
    else:
        found = "none found. This does not show that the repository is clean."
    text = f"**Signs of a compromise:** {_count(check['files'], 'file')} searched for {_SEARCHED}: {found}"
    if total := check["unchecked_total"]:
        names = ", ".join(_place(row["path"]) for row in check["unchecked"][:_SHOWN_FILES])
        more = f" and {total - _SHOWN_FILES} more" if total > _SHOWN_FILES else ""
        reasons = ", ".join(
            f"{number} {plain_text(reason)}"
            for reason, number in Counter(r["reason"] for r in check["unchecked"]).items()
        )
        text += f" Not searched: {names}{more} ({reasons})."
    return text
