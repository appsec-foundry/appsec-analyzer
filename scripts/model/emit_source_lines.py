"""Record the source line and enclosing function at each location a finding's data flow cites (REQ-014).

A saved assessment no longer has the repository. The exported data flow diagrams show the cited code, so the
assessment keeps one line per cited location while the checkout is still there, and the evidence location of
every injection finding, which its diagram shows as the affected code when no trace was recorded. No model is
involved.

Limits:
- Only single-repository locations are read. A location with a ``repository_id`` keeps file and line only.
- A line that may hold a secret, and every line of a secret finding, is recorded without code.
- The function name is a textual guess from the nearest enclosing declaration; it can be missing.
"""

from __future__ import annotations

# Direct CLI execution must resolve the same packages as imports from scripts/.
import sys as _sys
from pathlib import Path as _Path

if not __package__:
    _sys.path.insert(0, str(_Path(__file__).resolve().parents[1]))


import argparse
import re
import sys
from pathlib import Path

import yaml
from shared._atomic_io import atomic_write_text
from shared._injection import is_injection
from validators.secret_scan import scan_text

_MAX_LINES = 64
_MAX_FILE_BYTES = 2_000_000
_CODE_LIMIT = 300
_FUNCTION_LIMIT = 120
_SCAN_UP = 400
# Findings about stored secrets never carry their code into the result.
_SECRET_CWES = {"CWE-259", "CWE-321", "CWE-522", "CWE-547", "CWE-798"}
_NAME = r"([A-Za-z_$][\w$]*)"
_MODIFIERS = (
    r"(?:(?:export|default|async|public|private|protected|internal|static|final|abstract|override|virtual)\s+)*"
)
_DECLARATIONS = (
    re.compile(rf"^{_MODIFIERS}function\s*\*?\s*{_NAME}\s*[(<]"),
    re.compile(
        rf"^{_MODIFIERS}(?:const|let|var)\s+{_NAME}\s*(?::[^=]+)?=\s*(?:async\s+)?(?:function\b|\(|{_NAME[1:-1]}\s*=>)"
    ),
    re.compile(rf"^(?:async\s+)?def\s+{_NAME}"),
    re.compile(rf"^func\s+(?:\([^)]*\)\s*)?{_NAME}\s*[(\[]"),
    re.compile(rf"^(?:\w+\s+)*fun\s+(?:<[^>]*>\s*)?(?:[\w.]+\.)?{_NAME}\s*\("),
    # A method: modifiers, a return type and a name, or a bare name with a body.
    re.compile(rf"^{_MODIFIERS}(?:[\w<>\[\],.?]+\s+)+{_NAME}\s*\([^;]*$"),
    re.compile(rf"^(?:async\s+)?{_NAME}\s*\([^;]*\)\s*(?::\s*[^{{;]+)?\{{\s*$"),
)
_NOT_FUNCTIONS = {"if", "for", "while", "switch", "catch", "return", "new", "else", "do", "try", "with", "elif"}
# A line that starts with one of these is a statement, never a declaration.
_STATEMENTS = {"return", "new", "await", "throw", "yield", "case", "typeof", "delete", "void", "import", "if", "else"}
_SKIP = ("//", "#", "*", "/*", "@", "}", ")", "]")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _declared_name(line: str) -> str | None:
    text = line.strip()
    if not text or text.split(maxsplit=1)[0] in _STATEMENTS:
        return None
    for pattern in _DECLARATIONS:
        if (match := pattern.match(text)) and match.group(1) not in _NOT_FUNCTIONS:
            return match.group(1)[:_FUNCTION_LIMIT]
    return None


def enclosing_function(lines: list[str], line: int) -> str | None:
    """The name of the nearest declaration whose block contains ``line`` (1-based), or None.

    Walk upwards and only accept a declaration indented less than everything between it and the line, so a
    sibling function that ended earlier is never taken for the enclosing one.
    """
    limit = _indent(lines[line - 1])
    if name := _declared_name(lines[line - 1]):
        return name
    for index in range(line - 2, max(-1, line - 2 - _SCAN_UP), -1):
        text = lines[index]
        stripped = text.strip()
        if not stripped or stripped.startswith(_SKIP):
            continue
        indent = _indent(text)
        if indent >= limit:
            continue
        if name := _declared_name(text):
            return name
        if indent == 0:
            return None
        limit = indent
    return None


def _code(text: str) -> str | None:
    code = " ".join(text.split())
    if not code or scan_text(code):
        return None
    if len(code) > _CODE_LIMIT:
        cut = code.rfind(" ", 0, _CODE_LIMIT - 1)
        code = code[: cut if cut > _CODE_LIMIT // 2 else _CODE_LIMIT - 1].rstrip() + " …"
    return code


class _Sources:
    """Bounded reads of repository files, confined to the repository root."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.files: dict[str, list[str] | None] = {}

    def lines(self, file: str) -> list[str] | None:
        if file not in self.files:
            self.files[file] = self._read(file)
        return self.files[file]

    def _read(self, file: str) -> list[str] | None:
        if file.startswith("/") or "\\" in file or ".." in file.split("/"):
            return None
        try:
            path = (self.root / file).resolve()
            if not path.is_relative_to(self.root) or not path.is_file() or path.stat().st_size > _MAX_FILE_BYTES:
                return None
            return path.read_text(encoding="utf-8", errors="replace").splitlines()
        except (OSError, ValueError):
            return None


def _cited(finding: dict) -> list[tuple[str, int]]:
    trace = finding.get("mechanism_trace") or {}
    rows = [trace.get("input"), trace.get("sink"), (trace.get("control") or {}).get("location")]
    source = finding.get("input_source") or {}
    for value in source.get("values") or []:
        if isinstance(value, dict):
            rows.extend(value.get("evidence") or [])
    if is_injection(finding):
        evidence = finding.get("evidence")
        rows.append(evidence[0] if isinstance(evidence, list) and evidence else evidence)
    sites = []
    for row in rows:
        if not isinstance(row, dict) or row.get("repository_id") is not None:
            continue
        file, line = row.get("file"), row.get("line")
        if isinstance(file, str) and file and type(line) is int and line > 0 and (file, line) not in sites:
            sites.append((file, line))
    return sites[:_MAX_LINES]


def source_lines(finding: dict, sources: _Sources) -> list[dict]:
    secret = str(finding.get("cwe") or "").upper() in _SECRET_CWES
    recorded = []
    for file, line in _cited(finding):
        lines = sources.lines(file)
        if not lines or line > len(lines):
            continue
        recorded.append(
            {
                "file": file,
                "line": line,
                "code": None if secret else _code(lines[line - 1]),
                "function": enclosing_function(lines, line),
            }
        )
    return recorded


def apply(output_dir: Path, repo_root: Path) -> int:
    yaml_path = output_dir / "threat-model.yaml"
    try:
        data = yaml.load(yaml_path.read_text(encoding="utf-8"), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    except (OSError, yaml.YAMLError) as exc:
        print(f"emit_source_lines: cannot read the model: {exc}", file=sys.stderr)
        return 1
    if not isinstance(data, dict) or not repo_root.is_dir():
        return 1
    sources = _Sources(repo_root)
    count = 0
    for finding in data.get("threats") or []:
        if not isinstance(finding, dict):
            continue
        finding.pop("source_lines", None)  # Recompute on every pass.
        if recorded := source_lines(finding, sources):
            finding["source_lines"] = recorded
            count += len(recorded)
    atomic_write_text(
        yaml_path,
        yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=4096, default_flow_style=False),
        keep_mode=True,
    )
    print(f"emit_source_lines: recorded {count} cited source lines")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="emit_source_lines.py", description=__doc__)
    parser.add_argument("output_dir", type=Path)
    parser.add_argument("--repo-root", type=Path, required=True)
    args = parser.parse_args(argv)
    return apply(args.output_dir, args.repo_root)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
