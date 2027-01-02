"""analyzers/handler_span.py: where the function that handles a declared route ends (REQ-064)."""

from __future__ import annotations

import ast
import re
import warnings
from functools import lru_cache

from analyzers.graphql_js import JsFile, lex
from analyzers.js_source import EXTS as _JS_EXTS
from analyzers.js_source import declaration_end

#: Frameworks whose reader names the line of the function in ``handler_module_line``.
FRAMEWORKS = frozenset({"nestjs", "nextjs", "django", "spring", "aspnet-minimal", "aspnet-mvc"})
_ANNOTATION_RE = re.compile(r"\s*@(?:\w+:)?[\w.]+\s*(\()?")
_ATTRIBUTE_RE = re.compile(r"\s*(\[)")
_CONTINUES_RE = re.compile(r"\s*(?:\.|\?[.:]|&&|\|\||[-+*/]\s)")


_MAX_BODY = 200_000


def handler_end(rel: str, text: str, line: int) -> int | None:
    """The last line of the function or class declared at ``line``, or None when it cannot be read."""
    start = sum(len(row) + 1 for row in text.split("\n")[: line - 1])
    if line < 1 or start >= len(text):
        return None
    suffix = "." + rel.rpartition(".")[2].lower()
    if suffix == ".py":
        return _python_ends(text).get(line)
    if suffix in _JS_EXTS:
        f = _js_file(text)
        end = declaration_end(f, start)
        return f.line(max(end - 1, start))
    if suffix in (".java", ".kt", ".cs"):
        end = c_family_end(text, start, suffix)
        return None if end is None else text.count("\n", 0, max(end - 1, start)) + 1
    return None


@lru_cache(maxsize=8)
def _python_ends(text: str) -> dict[int, int]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            nodes = list(ast.walk(ast.parse(text)))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return {}
    kinds = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    return {n.lineno: n.end_lineno or n.lineno for n in nodes if isinstance(n, kinds)}


@lru_cache(maxsize=8)
def _js_file(text: str) -> JsFile:
    return lex("", text)


def c_family_end(text: str, start: int, suffix: str, *, masked: bool = False) -> int | None:
    """Offset after the body of the method at ``start``, or None for a method without one."""
    from analyzers.handler_resolver import _matching
    from analyzers.spring_security import mask

    # Reading on past any real function costs time on a file without a closing bracket.
    code = text[start : start + _MAX_BODY] if masked else mask(text[start : start + _MAX_BODY])
    at, marker = 0, _ATTRIBUTE_RE if suffix == ".cs" else _ANNOTATION_RE
    while m := marker.match(code, at):
        at = _matching(code, m.start(1)) if m.group(1) else m.end()
    registered = re.compile(r"[^;{\n]*\.\s*Map\w*\s*(?:<[^()]*>)?\s*(\()").match(code, at) if suffix == ".cs" else None
    if registered:
        # A minimal API route holds its handler in the call.
        return start + _matching(code, registered.start(1))
    opening = re.compile(r"[({;=]").search(code, at)
    if opening is None or opening.group() == ";":
        return None
    if opening.group() == "{":
        return start + _matching(code, opening.start())
    after = _matching(code, opening.start()) if opening.group() == "(" else opening.start()
    follows = re.compile(r"[{;]|=>?").search(code, after)
    if follows is None or follows.group() == ";":
        return None
    if follows.group() == "{":
        return start + _matching(code, follows.start())
    # The body is one expression: `=> expression;` or, in Kotlin, `= expression`.
    i, bracket = follows.end(), re.compile(r"[(\[{]|;|[)\]}]|\n")
    seen = False
    while m := bracket.search(code, i):
        seen = seen or bool(code[i : m.start()].strip())
        if m.group() in "([{":
            i, seen = _matching(code, m.start()), True
        elif m.group() == "\n" and (suffix != ".kt" or not seen or _CONTINUES_RE.match(code, m.end())):
            i = m.end()
        else:
            return start + m.start() + (m.group() == ";")
    return start + len(code)
