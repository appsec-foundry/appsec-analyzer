"""Find traces that known attacks leave in repositories (REQ-058).

Reads the admitted source only: no model, no network, and nothing of the repository runs. A trace is a reason to
look, never proof. The result joins the report after all model work, so no model role sees it.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from pathlib import Path, PurePosixPath

from appsec_analyzer import lockfile_check
from appsec_analyzer.dependency_check.evaluate import shipped

HIDDEN, DECODED, SECRETS, AUTOSTART = "hidden-text", "decoded-code", "workflow-secrets", "automatic-start"
# One row per file and sign; the total stays exact beyond this number.
MAX_ROWS = 500
MAX_UNCHECKED = 50
MAX_NOTES = 50
MAX_LOCKFILE_BYTES = 32 * 1024 * 1024

_CODE = frozenset(
    ".py .pyw .js .mjs .cjs .jsx .ts .mts .cts .tsx .vue .svelte .rb .php .phtml .sh .bash .zsh .ps1 .psm1 .pl .lua "
    ".go .java .kt .groovy .cs .gradle".split()
)
# Variation selectors and tag characters carry data one byte per character. An emoji uses at most seven in a row.
_HIDDEN = re.compile("[\ufe00-\ufe0f\U000e0000-\U000e007f\U000e0100-\U000e01ef]{8,}")
_DECODE = re.compile(
    r"b(?:64|85|32|16)decode\b|\batob\s*\(|[\"']base64[\"']\s*\)|\bfromCharCode\b|\bzlib\.decompress|\bmarshal\.loads"
    r"|\bunhexlify\b|\bbytes\.fromhex|\bFromBase64String\b|\bbase64_decode\b|\bgzinflate\b|\bdecode64\b"
)
_EXECUTE = re.compile(r"(?<![.\w$])(?:exec|eval|Function)\s*\(|\b(?:Invoke-Expression|IEX|iex)\b[\s(]*")
_SHELL_DECODE = re.compile(
    r"\bbase64\s+(?:-d|-D|--decode)\b[^\n]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\bpowershell(?:\.exe)?\b[^\n]{0,200}\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}",
    re.IGNORECASE,
)
_BLOB = re.compile(r"[A-Za-z0-9+/=]{100,}")
_ASSIGNMENT = re.compile(r"(?<![\w.$])(\$?[A-Za-z_][\w$]*)\s*=(?![=>])\s*([^\n;]{1,600})")
_NAME = re.compile(r"\$?[A-Za-z_][\w$]*")
_ALL_SECRETS = re.compile(r"\$\{\{[^}\n]*\btoJSON\(\s*secrets\s*\)", re.IGNORECASE)
_FOLDER_OPEN = re.compile(r'"runOn"\s*:\s*"folderOpen"')
_SESSION_START = re.compile(r'"SessionStart"\s*:', re.IGNORECASE)
_ASSISTANTS = {
    ".claude": re.compile(r"settings(?:\.local)?\.json|hooks\.json"),
    ".codex": re.compile(r"hooks\.json"),
    ".cursor": re.compile(r"hooks\.json"),
    ".gemini": re.compile(r"settings\.json"),
}
# How far a decoded value may be from the call that executes it.
_NEAR = 3000


def _line(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


def _first_active(pattern: re.Pattern, text: str, comment: str) -> int | None:
    """Position of the first match outside a line comment."""
    for match in pattern.finditer(text):
        if not text[text.rfind("\n", 0, match.start()) + 1 : match.start()].lstrip().startswith(comment):
            return match.start()
    return None


def _argument(text: str, start: int) -> str:
    """The text of the call that starts at an opening bracket, or the rest of the line without one."""
    depth, end = 0, min(len(text), start + 600)
    for at in range(start, end):
        depth += {"(": 1, ")": -1}.get(text[at], 0)
        if depth <= 0 and (text[at] == ")" or text[at] == "\n"):
            return text[start : at + 1]
    return text[start:end]


def _executes_decoded(text: str) -> int | None:
    """The line of a call that executes text decoded in it or shortly before it."""
    if match := _SHELL_DECODE.search(text):
        return _line(text, match.start())
    if not _DECODE.search(text) or not _EXECUTE.search(text):
        return None
    # A long literal between the parts must not push them out of reach. Lines stay the same.
    short = _BLOB.sub("X", text)
    for call in _EXECUTE.finditer(short):
        opening = call.end() - 1 if short[call.end() - 1] == "(" else call.end()
        argument = _argument(short, opening)
        if _DECODE.search(argument) or _decoded_names(short, call.start()).intersection(_NAME.findall(argument)):
            return short.count("\n", 0, call.start()) + 1
    return None


def _decoded_names(text: str, end: int) -> set[str]:
    """The variables that hold decoded text shortly before a position."""
    decoded: set[str] = set()
    for match in _ASSIGNMENT.finditer(text, max(0, end - _NEAR), end):
        name, value = match[1], match[2]
        # One letter names something else in every function of a minified file.
        if len(name.lstrip("$")) == 1:
            continue
        if _DECODE.search(value) or decoded.intersection(_NAME.findall(value)):
            decoded.add(name)
        else:
            decoded.discard(name)
    return decoded


def _is_workflow(path: PurePosixPath) -> bool:
    return path.suffix in (".yml", ".yaml") and (path.parts[-3:-1] == (".github", "workflows") or path.stem == "action")


def _signs(path: str, text: str) -> Iterator[tuple[str, int]]:
    """The signs in one file, each with the line of its first occurrence."""
    where = PurePosixPath(path)
    if match := _HIDDEN.search(text):
        yield HIDDEN, _line(text, match.start())
    if where.suffix.lower() in _CODE and (line := _executes_decoded(text)):
        yield DECODED, line
    if _is_workflow(where) and (at := _first_active(_ALL_SECRETS, text, "#")) is not None:
        yield SECRETS, _line(text, at)
    start = None
    if where.parts[-2:] == (".vscode", "tasks.json"):
        start = _FOLDER_OPEN
    elif len(where.parts) > 1 and (names := _ASSISTANTS.get(where.parts[-2])) and names.fullmatch(where.name):
        start = _SESSION_START
    if start and (at := _first_active(start, text, "//")) is not None:
        yield AUTOSTART, _line(text, at)


def check_files(files: Mapping[str, bytes], exclusions: tuple[dict, ...] = (), root: Path | None = None) -> dict:
    """The signs in one repository, notes on its dependencies, and the files that were not read."""
    rows = [
        {"sign": sign, "file": path, "line": line}
        for path, data in sorted(files.items())
        for sign, line in _signs(path, data.decode("utf-8", "replace"))
    ]
    large, unread = {}, []
    for row in exclusions:
        path, reason = row["path"], row["reason"]
        if lockfile_check.is_lock(path) and shipped(path):
            data = _read_large(root, path) if reason == "oversized" and root else None
            if data is not None:
                large[path] = data
                continue
        elif reason == "deleted" or reason != "nested-repository" and not _could_hold_a_sign(path):
            continue
        if reason != "deleted":
            unread.append({"path": path, "reason": reason})
    # Tests and examples of tools hold odd dependency files on purpose.
    captured = {path: data for path, data in files.items() if shipped(path)}
    signs, notes, unreadable = lockfile_check.compare({**captured, **large})
    return {
        "files": len(files) + len(large),
        "signs": rows + [_placed(row, files) for row in signs],
        "notes": [_placed(row, files) for row in notes],
        "unchecked": unread + unreadable,
    }


def _read_large(root: Path, path: str) -> bytes | None:
    """A lockfile above the size limit of the source capture; None when it cannot be read either."""
    from runtime.multi_repo_scope import ScopeError, _read

    try:
        return _read(root, path, limit=MAX_LOCKFILE_BYTES)
    except ScopeError:
        return None


def _placed(row: dict, files: Mapping[str, bytes]) -> dict:
    """A report cites captured files only, so a large lockfile is named beside its manifest."""
    if row["file"] in files:
        return row
    lock = PurePosixPath(row["file"])
    for name in ("package.json", "pyproject.toml"):
        if (data := files.get(str(lock.parent / name))) is not None:
            at = data.decode("utf-8", "replace").find(f'"{row["package"]}"')
            line = data.count(b"\n", 0, at) + 1 if at > 0 else 1
            return {**row, "file": str(lock.parent / name), "line": line, "lockfile": lock.name}
    return {**row, "file": "", "lockfile": str(lock)}


def check(scope, names) -> dict:
    """The report block of an assessment: what was read, the signs found, and what could not be read."""
    files, signs, notes, unchecked = 0, [], [], []
    for repo in scope.repositories:
        result = check_files(repo.files, repo.exclusions, repo.root)
        files += result["files"]
        # Without a manifest beside it, a large lockfile has no citable place and is named as unread instead.
        lost = [r for r in result["signs"] + result["notes"] if not r["file"]]
        result["unchecked"] += [{"path": path, "reason": "oversized"} for path in {r["lockfile"] for r in lost}]
        for key, target, field in (
            ("signs", signs, "file"),
            ("notes", notes, "file"),
            ("unchecked", unchecked, "path"),
        ):
            target += [{**r, field: names.qualify(repo.repository_id, r[field])} for r in result[key] if r[field]]
    return {
        "files": files,
        "signs_total": len(signs),
        # The signs that make the finding stay when the list is cut.
        "signs": sorted(signs, key=lambda row: row["sign"] == AUTOSTART)[:MAX_ROWS],
        "notes_total": len(notes),
        "notes": notes[:MAX_NOTES],
        "unchecked_total": len(unchecked),
        "unchecked": unchecked[:MAX_UNCHECKED],
    }


def outcome(block: dict) -> tuple[str, str]:
    """The symbol and text of the start checks on the console."""
    strong = sum(row["sign"] != AUTOSTART for row in block["signs"])
    starts = len(block["signs"]) - strong
    note = f"{starts} automatic start command{'' if starts == 1 else 's'} to know about" if starts else ""
    if strong:
        text = f"{strong} suspicious location{'' if strong == 1 else 's'}, check before you open or run the project"
        return "⚠", f"{text} · {note}" if note else text
    return "✓", f"none of the known signs found in {block['files']} files" + (f" · {note}" if note else "")


def _could_hold_a_sign(path: str) -> bool:
    where = PurePosixPath(path)
    return where.suffix.lower() in _CODE or _is_workflow(where) or ".vscode" in where.parts
