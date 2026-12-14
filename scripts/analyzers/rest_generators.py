"""analyzers/rest_generators.py: routes that REST resource generators register.

finale-rest and epilogue, which it continues, register list and create on an
endpoint without a path parameter, and read, update and delete on one with a
parameter. ``actions`` limits them and ``updateMethod`` replaces PUT. A path
built from values the file does not state as string literals is left out.
Shared by the route inventory and the verification case candidates.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Iterator, Mapping

_GENERATOR_IMPORT_RE = re.compile(
    r"""\bimport\s+(?:\*\s+as\s+)?(\w+)\s+from\s*['"](?:finale-rest|epilogue)['"]"""
    r"""|\b(?:const|let|var)\s+(\w+)\s*=\s*require\s*\(\s*['"](?:finale-rest|epilogue)['"]\s*\)"""
)
_GENERATOR_ACTIONS = {
    False: (("list", "GET"), ("create", "POST")),
    True: (("read", "GET"), ("update", None), ("delete", "DELETE")),
}
_ENDPOINTS_RE = re.compile(r"\bendpoints\s*:\s*\[([^\]]{0,500})\]")
_ACTIONS_RE = re.compile(r"\bactions\s*:\s*\[([^\]]{0,200})\]")
_UPDATE_METHOD_RE = re.compile(r"""\bupdateMethod\s*:\s*['"](put|patch|post)['"]""", re.IGNORECASE)
_LITERAL_RE = re.compile(r"""'([^'\n]*)'|"([^"\n]*)"|`([^`\n]*)`""")
_PLACEHOLDER_RE = re.compile(r"\$\{\s*(\w+)\s*\}")
_FOR_OF_RE = re.compile(r"\bfor\s*\(\s*(?:const|let|var)\s*\{([^{}]{1,300})\}\s*of\s+(\w+)\s*\)\s*\{")
# Generated paths and the loop values they are built from are repository text: keep them plain.
_SAFE_PATH_RE = re.compile(r"/[\w\-./:]{0,200}")
_SAFE_VALUE_RE = re.compile(r"[\w\-]{1,64}")
_MAX_CALL_CHARS = 4_000
_MAX_LOOP_CHARS = 20_000
_MAX_LOOPS = 8
_MAX_ARRAY_CHARS = 20_000
# The route inventory's path parameter pattern; kept here because the inventory imports this module.
_PATH_PARAM_RE = re.compile(r":[A-Za-z_][\w-]*|\{[A-Za-z_][\w:-]*\}|<[A-Za-z_][\w:-]*>")
_INITIALIZE_RE = re.compile(r"\binitialize\s*\(\s*\{([^{}]{0,300})\}")
_APP_OPTION_RE = re.compile(r"\bapp\b\s*(?::\s*(\w+))?")


def _closing(code: str, start: int, limit: int) -> int | None:
    """Offset of the bracket that closes the one at ``start``, skipping string literals; None beyond ``limit``.

    A quoted string ends at its line, as in JavaScript, so a stray quote in a
    regex literal cannot hide the rest of the call."""
    opener = code[start]
    closer = {"{": "}", "[": "]", "(": ")"}[opener]
    depth, at, end = 0, start, min(len(code), start + limit)
    while at < end:
        char = code[at]
        if char in "'\"`":
            at += 1
            while at < end and code[at] != char and (char == "`" or code[at] != "\n"):
                at += 2 if code[at] == "\\" else 1
        elif char == opener:
            depth += 1
        elif char == closer:
            depth -= 1
            if depth == 0:
                return at
        at += 1
    return None


def _after_line_comment(code: str, newlines: list[int], position: int) -> bool:
    """Whether ``//`` precedes ``position`` on its line: comment blanking loses track after a regex literal."""
    index = bisect.bisect_left(newlines, position)
    return "//" in code[newlines[index - 1] + 1 if index else 0 : position]


def _literal(match: re.Match) -> str:
    return next(group for group in match.groups() if group is not None)


def _call_routes(code: str, start: int, options: str) -> list[tuple[str, str]]:
    """``(method, path)`` of each route one generator call registers, from its options object literal."""
    endpoints = _ENDPOINTS_RE.search(options)
    if endpoints is None:
        return []
    actions = _ACTIONS_RE.search(options)
    allowed = None if actions is None else {_literal(match) for match in _LITERAL_RE.finditer(actions[1])}
    update = _UPDATE_METHOD_RE.search(options)
    values = _loop_values(code, start)
    found = []
    for literal in _LITERAL_RE.finditer(endpoints[1]):
        for path in _expand(_literal(literal), values):
            for action, method in _GENERATOR_ACTIONS[bool(_PATH_PARAM_RE.search(path))]:
                if allowed is None or action in allowed:
                    found.append((method or (update[1].upper() if update else "PUT"), path))
    return found


def _expand(template: str, values: list[dict[str, str]] | None) -> list[str]:
    """The paths of one endpoint literal: the literal itself, or one per loop element stating each placeholder."""
    names = _PLACEHOLDER_RE.findall(template)
    if not names:
        paths = [template]
    elif values is None:
        return []
    else:
        paths = [
            _PLACEHOLDER_RE.sub(lambda match, element=element: element[match[1]], template)
            for element in values
            if all(name in element for name in names)
        ]
    return [path for path in paths if _SAFE_PATH_RE.fullmatch(path)]


def _loop_values(code: str, position: int) -> list[dict[str, str]] | None:
    """Per element of the innermost ``for (const {...} of list)`` loop around ``position``, its literal values.

    ``list`` must be an array literal of object literals in the same file. An
    element states a destructured name only with a plain string literal."""
    loop = _loop_elements(code, position)
    return None if loop is None else [_element_literals(element, loop[0]) for element in loop[1]]


def _element_literals(element: str, aliases: Mapping[str, str]) -> dict[str, str]:
    values = {}
    for local, prop in aliases.items():
        value = re.search(rf"""\b{re.escape(prop)}\s*:\s*(?:'([^'\n]*)'|"([^"\n]*)")""", element)
        if value and _SAFE_VALUE_RE.fullmatch(_literal(value)):
            values[local] = _literal(value)
    return values


def _loop_elements(code: str, position: int) -> tuple[dict[str, str], list[str]] | None:
    """The innermost ``for (const {...} of list)`` loop around ``position``: each local's property, each element's text."""
    loop = None
    headers = list(_FOR_OF_RE.finditer(code, max(0, position - _MAX_LOOP_CHARS), position))
    for match in headers[-_MAX_LOOPS:]:
        close = _closing(code, match.end() - 1, _MAX_LOOP_CHARS)
        if close is not None and close > position:
            loop = match
    if loop is None:
        return None
    aliases = {}
    for part in loop[1].split(","):
        prop, _, local = part.partition(":")
        prop = prop.split("=")[0].strip()
        local = local.split("=")[0].strip() or prop
        if prop and local:
            aliases[local] = prop
    array = re.search(rf"\b(?:const|let|var)\s+{re.escape(loop[2])}\s*(?::[^=\n]{{0,200}})?=\s*\[", code)
    close = None if array is None else _closing(code, array.end() - 1, _MAX_ARRAY_CHARS)
    if close is None:
        return None
    elements, at = [], array.end()
    while at < close:
        end = _closing(code, at, close - at) if code[at] == "{" else None
        if end is None:
            at += 1
            continue
        elements.append(code[at : end + 1])
        at = end + 1
    return aliases, elements


def resource_calls(code: str, syntax: str) -> Iterator[tuple[int, int | None, str | None]]:
    """``(start, close, options)`` of each ``resource({...})`` call on an imported generator, outside strings.

    ``code`` has its comments blanked and ``syntax`` marks strings as spaces, as
    for the route inventory. ``close`` and ``options`` are None when the call is
    longer than its bound or follows a ``//`` on its line."""
    names = {
        name
        for match in _GENERATOR_IMPORT_RE.finditer(code)
        if not syntax[match.start()].isspace()
        for name in match.groups()
        if name
    }
    if not names:
        return
    newlines = [match.start() for match in re.finditer("\n", code)]
    call_re = re.compile(r"\b(?:" + "|".join(map(re.escape, sorted(names))) + r")\s*\.\s*resource\s*\(\s*\{")
    for call in call_re.finditer(code):
        if syntax[call.start()].isspace():
            continue
        close = _closing(code, call.end() - 1, _MAX_CALL_CHARS)
        if close is None or _after_line_comment(code, newlines, call.start()):
            yield call.start(), None, None
            continue
        yield call.start(), close, code[call.end() - 1 : close + 1]


def generator_app(code: str) -> str:
    """Name of the application object the generator is initialized with; ``app`` when the file does not say."""
    for call in _INITIALIZE_RE.finditer(code):
        option = _APP_OPTION_RE.search(call[1])
        if option is not None:
            return option[1] or "app"
    return "app"
