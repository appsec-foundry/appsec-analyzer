"""Conservative source hints for injection pattern hits (REQ-009).

Recognize only simple literal concatenation and interpolation. A scanner hint
never substitutes for the independent review of the inserted values.
"""

from __future__ import annotations

import re

from shared._source_lex import call_end, code_only

CONSTANT = "constant"
CONFIGURATION = "configuration"

_LITERAL = r"""(?:"(?:\\.|[^"\\$])*"|'(?:\\.|[^'\\])*'|-?\d+(?:\.\d+)?)"""
_NAME = r"[A-Za-z_]\w*"
STRING_LITERAL = re.compile(r"""(?P<prefix>[fF]?)(?P<q>["'`])(?P<body>(?:\\.|(?!(?P=q))[^\\])*)(?P=q)""")
_SEPARATOR = re.compile(r"\s*[+,]\s*")
_TERM = re.compile(rf"{_NAME}|-?\d+(?:\.\d+)?")


def _region(text: str, start: int, end: int) -> str | None:
    """Read the entire matched template or call, including every argument."""
    if text[start] == "`":
        literal = STRING_LITERAL.match(text, start)
        if literal is None or literal.end() < end:
            return None
        # The catalog can match just the template inside a larger expression.
        if text[:start].rstrip().endswith("+") or text[literal.end() :].lstrip().startswith("+"):
            return None
        return literal[0]
    opening = text.find("(", start, end)
    while opening >= 0:
        closing = call_end(text, opening)
        if text[closing - 1] != ")":
            return None
        inner = text[opening + 1 : closing - 1].strip()
        if inner:
            return inner if closing >= end else None
        # Runtime.getRuntime().exec(...) starts with an empty call.
        opening = text.find("(", closing, end)
    return None


def _values(region: str, suffix: str) -> set[str] | None:
    """Return all simple references. Unsupported syntax leaves the whole hit open."""
    names = set()
    offset = 0
    while offset < len(region):
        literal = STRING_LITERAL.match(region, offset)
        if literal:
            body = literal["body"]
            if literal["q"] == "`" or literal["prefix"]:
                template = literal["q"] == "`"
                if (template and suffix not in {"js", "ts", "jsx", "tsx", "mjs", "cjs"}) or (
                    literal["prefix"] and suffix != "py"
                ):
                    return None
                marker = r"\$" if template else ""
                fields = re.compile(marker + rf"\{{\s*({_NAME})\s*\}}")
                names.update(fields.findall(body))
                if re.search(r"[{}]", fields.sub("", body)):
                    return None
            offset = literal.end()
        else:
            term = _TERM.match(region, offset)
            if not term:
                return None
            if term[0][0].isalpha() or term[0].startswith("_"):
                names.add(term[0])
            offset = term.end()
        if offset == len(region):
            return names
        separator = _SEPARATOR.match(region, offset)
        if not separator:
            return None
        offset = separator.end()
    return None


def _declaration(text: str, code: str, name: str, start: int, suffix: str) -> tuple[str, int] | None:
    """Require a preceding module declaration or Java field and rule out competing bindings."""
    simple = re.escape(name)
    if suffix == "java":
        patterns = (
            (CONSTANT, rf"\b(?:static\s+)?final\s+\w+\s+{simple}\s*=\s*{_LITERAL}\s*;"),
            (
                CONFIGURATION,
                rf'@Value\s*\(\s*"\$\{{[\w.-]+\}}"\s*\)\s*(?:(?:private|protected|public|final)\s+)*\w+\s+{simple}\s*;',
            ),
        )
    elif suffix == "py":
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", name):
            return None
        binding = rf"^{simple}(?:\s*:\s*\w+)?\s*=\s*"
        env = rf"os\.(?:environ\[\s*{_LITERAL}\s*\]|(?:getenv|environ\.get)\(\s*{_LITERAL}\s*(?:,\s*{_LITERAL}\s*)?\))"
        patterns = ((CONSTANT, binding + _LITERAL + r"\s*$"), (CONFIGURATION, binding + env + r"\s*$"))
    else:
        binding = rf"^const\s+{simple}(?:\s*:\s*\w+)?\s*=\s*"
        patterns = (
            (CONSTANT, binding + _LITERAL + r"\s*;?\s*$"),
            (CONFIGURATION, binding + rf"process\.env(?:\.\w+|\[\s*{_LITERAL}\s*\])\s*;?\s*$"),
        )
    for kind, pattern in patterns:
        match = re.search(pattern, text, re.M)
        if not match or match.end() > start or code[match.start()].isspace():
            continue
        if kind == CONFIGURATION and suffix != "java":
            # An application object named os or process is not the environment.
            if suffix == "py":
                if not re.search(r"^import[ \t]+os[ \t]*$", code[: match.start()], re.M):
                    return None
                if re.search(r"\bos\b(?!\s*\.)", re.sub(r"^import[ \t]+os[ \t]*$", "", code, flags=re.M)):
                    return None
            elif re.search(r"\bprocess\b(?!\s*\.env\b)", code):
                return None
        if suffix != "py":
            # Stay in one top-level scope. Nested classes or local declarations need review.
            prefix = code[: match.start()]
            if prefix.count("{") - prefix.count("}") != int(suffix == "java"):
                return None
            if suffix == "java" and re.search(r"\b(?:class|interface|record|enum)\b", code[match.end() : start]):
                return None
        # Ignore quoted text (including template fields) and plain concatenation
        # reads. Any other occurrence could be a parameter, reassignment or alias.
        for use in re.finditer(rf"\b{simple}\b", code):
            if match.start() <= use.start() < match.end():
                continue
            previous = use.start() - 1
            while previous >= 0 and code[previous].isspace():
                previous -= 1
            if previous < 0 or code[previous] != "+":
                return None
        return kind, text.count("\n", 0, match.start()) + 1
    return None


def classify(text: str, start: int, end: int, file_rel: str, sink_line: int) -> dict | None:
    """Cite a simple literal or the declarations of all its inserted values."""
    suffix = file_rel.rsplit(".", 1)[-1]
    if suffix not in {"java", "js", "ts", "jsx", "tsx", "mjs", "cjs", "py"}:
        return None
    region = _region(text, start, end)
    if region is None:
        return None
    values = _values(region, suffix)
    # The independent review can cite at most eight source locations.
    if values is None or len(values) > 8:
        return None
    code = code_only(text)
    kinds: set[str] = set()
    lines: set[int] = set()
    for name in values:
        found = _declaration(text, code, name, start, suffix)
        if found is None:
            return None
        kinds.add(found[0])
        lines.add(found[1])
    kind = CONFIGURATION if CONFIGURATION in kinds else CONSTANT
    if not values:
        reason = "The matched expression contains only literals."
        lines.add(sink_line)
    elif kind == CONSTANT:
        reason = "The referenced names match literal declarations in this file."
    else:
        reason = "The referenced names match environment or property reads and possible literals in this file."
    return {
        "kind": kind,
        "reason": reason,
        "evidence": [{"file": file_rel, "line": line} for line in sorted(lines)],
    }
