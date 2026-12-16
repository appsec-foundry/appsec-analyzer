"""analyzers/injection_source.py — where the values of an injection pattern hit come from (REQ-009).

A catalog injection rule matches the shape of a query, command or URL. This module
reads the first argument of the matched call (or the matched template literal) and
names every value inserted into it. When the file itself shows that each value is
a literal, a constant with a literal initializer, or configuration read from the
environment or a property, the hit is not a weakness: REQ-009 lists it as an
insecure practice without a finding.

The rules are deliberately narrow. A value counts only with a declaration in the
same file that the reader can check; an upper-case name alone proves nothing. Any
other value, a call, a parameter or a field set elsewhere leaves the source unknown
and the hit stays for the evidence review.
"""

from __future__ import annotations

import re

from shared._source_lex import call_end

CONSTANT = "constant"
CONFIGURATION = "configuration"

# A plain literal: a string without interpolation, or a number.
_LITERAL = r"""(?:"(?:\\.|[^"\\$])*"|'(?:\\.|[^'\\])*'|-?\d+(?:\.\d+)?)"""
_STRING = re.compile(
    r"""(?P<prefix>\b[rRbBuU]?[fF][rR]?|\b[rRbBuU]{1,2})?(?P<q>"""
    r'''"""|\'\'\'|"|'|`)(?P<body>(?:\\[\s\S]|(?!(?P=q))[\s\S])*?)(?P=q)'''
)
_NAME = re.compile(r"[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*")
# Calls that only format or wrap the query text; their arguments are read as values.
_FORMATTERS = frozenset({"String.format", "format", "str", "text", "sqlalchemy.text", "String.valueOf"})
_ENV_NAMES = re.compile(r"^(?:process\.env(?:\.\w+)?|os\.environ)$")
_ENV_CALLS = frozenset({"os.getenv", "os.environ.get", "System.getenv", "System.getProperty"})
_SETTINGS = re.compile(r"^settings\.[A-Z][A-Z0-9_]*$")


def _region(text: str, start: int, end: int) -> str | None:
    """The first argument of the matched call, or the template literal the match starts with."""
    # The first call in the match with arguments: `Runtime.getRuntime().exec(cmd)` reads `cmd`.
    inner = None
    opening = text.find("(", start, end)
    while 0 <= opening < end:
        closing = call_end(text, opening)
        if text[opening + 1 : closing - 1].strip():
            inner = text[opening + 1 : closing - 1]
            break
        opening = text.find("(", closing, end)
    if inner is None:
        if text[start : start + 1] != "`":
            return None
        literal = _STRING.match(text, start)
        return literal.group(0) if literal else None
    depth, quote = 0, None
    for index, char in enumerate(inner):
        if quote:
            if char == "\\":
                continue
            if char == quote:
                quote = None
        elif char in "\"'`":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            return inner[:index]
    return inner


def _values(region: str) -> list[tuple[str, bool]] | None:
    """Every value reference in the region as (name, is_call); None when a value cannot be read."""
    expressions: list[str] = []

    def strip(match: re.Match) -> str:
        body, prefix = match.group("body"), (match.group("prefix") or "").lower()
        if match.group("q") == "`":
            expressions.extend(re.findall(r"\$\{([^{}]*)\}", body))
        elif "f" in prefix:
            expressions.extend(re.findall(r"(?<!\{)\{([^{}!:]+)[^{}]*\}(?!\})", body))
        return " _LIT_ "

    code = _STRING.sub(strip, region)
    names: list[tuple[str, bool]] = []
    for part in [code, *expressions]:
        if any(char in part for char in "`\"'"):
            return None  # a nested or unterminated literal this reader does not follow
        for match in _NAME.finditer(part):
            name = re.sub(r"\s+", "", match.group(0))
            if name == "_LIT_":
                continue
            following = part[match.end() :].lstrip()
            names.append((name.removeprefix("_LIT_."), following.startswith("(")))
    return names


def _declaration(text: str, name: str) -> tuple[str, int] | None:
    """(kind, line) of a same-file declaration that fixes `name` to a literal or reads configuration."""
    simple = re.escape(name)
    constant = (
        # Java / C#: static final String NAME = "…";  final int NAME = 3;
        rf"\bfinal\s+[\w<>\[\]]+\s+{simple}\s*=\s*{_LITERAL}\s*;",
        # JavaScript / TypeScript: const NAME = '…'
        rf"\bconst\s+{simple}(?:\s*:\s*[\w\[\]<>]+)?\s*=\s*{_LITERAL}\s*;?\s*$",
    )
    for pattern in constant:
        match = re.search(pattern, text, re.M)
        if match:
            return CONSTANT, text.count("\n", 0, match.start()) + 1
    if re.fullmatch(r"[A-Z][A-Z0-9_]*", name):
        # Python module constant: upper-case name assigned a literal at module level.
        match = re.search(rf"^{simple}\s*(?::\s*\w+)?\s*=\s*{_LITERAL}\s*$", text, re.M)
        if match:
            return CONSTANT, text.count("\n", 0, match.start()) + 1
    # Spring: a field injected from a property, @Value("${…}") String name;
    match = re.search(
        rf"@Value\s*\(\s*\"[^\"]*\"\s*\)\s*(?:(?:private|protected|public|final)\s+)*[\w<>\[\]]+\s+{simple}\s*;",
        text,
    )
    if match:
        return CONFIGURATION, text.count("\n", 0, match.start()) + 1
    # JavaScript / TypeScript / Python: a const or name bound directly to an environment read.
    match = re.search(
        rf"^\s*(?:const\s+)?{simple}(?:\s*:\s*\w+)?\s*=\s*"
        rf"(?:process\.env\.\w+|process\.env\[\s*{_LITERAL}\s*\]|os\.environ\[\s*{_LITERAL}\s*\]|"
        rf"os\.(?:getenv|environ\.get)\s*\(\s*{_LITERAL}\s*(?:,\s*{_LITERAL}\s*)?\))\s*;?\s*$",
        text,
        re.M,
    )
    if match:
        return CONFIGURATION, text.count("\n", 0, match.start()) + 1
    return None


def classify(text: str, start: int, end: int, file_rel: str, sink_line: int) -> dict | None:
    """The established source of every value a pattern hit inserts, or None when one is unknown.

    `text` is the comment-free file; `start`/`end` bound the rule match. The result names the
    kind (`constant` when every value is fixed in the code, `configuration` when any is read from
    configuration) and cites each declaration, or the sink itself for a bare literal.
    """
    region = _region(text, start, max(end, text.find("\n", start) if "\n" in text[start:] else len(text)))
    if region is None:
        return None
    values = _values(region)
    if values is None:
        return None
    kinds: set[str] = set()
    lines: set[int] = set()
    for name, is_call in values:
        if is_call:
            if name in _FORMATTERS or name.endswith(".format"):
                continue
            if name in _ENV_CALLS:
                kinds.add(CONFIGURATION)
                lines.add(sink_line)
                continue
            return None
        if _ENV_NAMES.match(name) or _SETTINGS.match(name):
            kinds.add(CONFIGURATION)
            lines.add(sink_line)
            continue
        found = _declaration(text, name) if "." not in name else None
        if found is None:
            return None
        kinds.add(found[0])
        lines.add(found[1])
    kind = CONFIGURATION if CONFIGURATION in kinds else CONSTANT
    if not values:
        reason = "The inserted text is a literal; no value from outside the system reaches it."
        lines.add(sink_line)
    elif kind == CONSTANT:
        reason = "Every inserted value is a constant with a literal value declared in this file."
    else:
        reason = (
            "Every inserted value is a constant or is read from configuration (environment or property); "
            "no value from outside the system reaches it."
        )
    return {
        "kind": kind,
        "reason": reason,
        "evidence": [{"file": file_rel, "line": line} for line in sorted(lines)],
    }
