"""analyzers/graphql_sdl.py: GraphQL schema text and the operation record the GraphQL readers share (REQ-061)."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

KINDS = ("Query", "Mutation", "Subscription")

#: Schema text that defines operations or names the types that hold them.
ROOT_TYPE_RE = re.compile(
    r"(?:^|[\n}\"])\s*(?:extend\s+)?(?:type\s+(?:Query|Mutation|Subscription)\b[^{\n]*\{|schema\b[^{\n]*\{)"
)
_TOKEN_RE = re.compile(
    r'"""[\s\S]*?(?:"""|\Z)|"(?:[^"\\\n]|\\.)*"?|#[^\n]*|\$\{|[_A-Za-z][_0-9A-Za-z]*|\.\.\.|[^\s\w,]|\d[\w.]*'
)
_OPEN, _CLOSE = {"{": "}", "(": ")", "[": "]"}, {"}", ")", "]"}


@dataclass
class Operation:
    """One query, mutation or subscription: where the schema names it and, when found, the code that handles it."""

    kind: str
    name: str
    file: str
    line: int
    args: list[str] = field(default_factory=list)
    returns: str = ""
    #: Directives, decorators, wrappers and handler code in which a guard can be named.
    guards: str = ""
    #: The handler rejects a caller without an identity in the GraphQL context.
    checks_identity: bool = False
    module: str | None = None
    module_line: int | None = None
    #: Read from schema text; code that defines the same operation takes its place.
    from_text: bool = False


@dataclass
class Handler:
    """The code that handles one operation."""

    file: str
    line: int
    guards: str = ""
    checks_identity: bool = False


@dataclass
class _Token:
    text: str
    start: int
    end: int


def _tokens(text: str) -> list[_Token]:
    return [_Token(m.group(), m.start(), m.end()) for m in _TOKEN_RE.finditer(text) if m.group()[0] not in '#"']


def _close(tokens: list[_Token], i: int) -> int:
    """Index of the token closing the bracket at ``i``, or the number of tokens."""
    depth = 0
    for j in range(i, len(tokens)):
        if tokens[j].text in _OPEN or tokens[j].text == "${":
            depth += 1
        elif tokens[j].text in _CLOSE:
            depth -= 1
            if depth == 0:
                return j
    return len(tokens)


def _definitions(tokens: list[_Token]) -> Iterator[tuple[str, str, int, int, int]]:
    """(keyword, name, first token, opening brace, closing brace) of each top-level definition with a body."""
    i = start = 0
    while i < len(tokens):
        if tokens[i].text in ("(", "[", "${"):
            i = _close(tokens, i) + 1
        elif tokens[i].text == "{":
            end = _close(tokens, i)
            words = [t.text for t in tokens[start:i]]
            for at, word in enumerate(words):
                if word in ("type", "schema"):
                    name = words[at + 1] if word == "type" and at + 1 < len(words) else ""
                    yield word, name, start + at, i, end
                    break
            i = start = end + 1
        else:
            # A definition without a body, such as a scalar, ends where the next one begins.
            if tokens[i].text in ("type", "schema", "scalar", "union", "directive", "input", "enum", "interface"):
                if i and tokens[i - 1].text != "@":
                    start = i
            i += 1


def root_types(text: str) -> dict[str, str]:
    """Type name to operation kind, as ``schema { query: RootQuery }`` states it."""
    tokens, found = _tokens(text), {}
    for keyword, _name, _first, opening, closing in _definitions(tokens):
        if keyword != "schema":
            continue
        body = [t.text for t in tokens[opening + 1 : closing]]
        for at in range(len(body) - 2):
            if body[at + 1] == ":" and body[at].capitalize() in KINDS:
                found[body[at + 2]] = body[at].capitalize()
    return found


def operations(
    text: str, file: str, line: int = 1, roots: dict[str, str] | None = None
) -> tuple[list[Operation], bool]:
    """The operations of a schema text that starts at ``line``, and whether all of them could be read."""
    names = {**{kind: kind for kind in KINDS}, **(roots or {}), **root_types(text)}
    tokens = _tokens(text)
    found: list[Operation] = []
    complete = True
    for keyword, name, first, opening, closing in _definitions(tokens):
        if keyword != "type" or name not in names:
            continue
        if closing == len(tokens):
            complete = False
        header = text[tokens[first].end : tokens[opening].start]
        i = opening + 1
        while i < closing:
            field_token = tokens[i]
            args: list[str] = []
            at = i + 1
            if at < closing and tokens[at].text == "(":
                end = _close(tokens, at)
                args = _argument_names(tokens, at + 1, end)
                at = end + 1
            readable = re.fullmatch(r"[_A-Za-z]\w*", field_token.text) and at < closing and tokens[at].text == ":"
            if not readable:
                # An interpolated part, or text that is no schema.
                complete = False
                i = _close(tokens, i) + 1 if field_token.text in _OPEN or field_token.text == "${" else i + 1
                continue
            at += 1
            returns = ""
            while at < closing and tokens[at].text in ("[", "]", "!") or (at < closing and not returns):
                if tokens[at].text not in ("[", "]", "!"):
                    returns = tokens[at].text
                at += 1
            directives = at
            while at < closing and tokens[at].text == "@":
                at += 2
                if at < closing and tokens[at].text == "(":
                    at = _close(tokens, at) + 1
            after = text[tokens[directives].start : tokens[at - 1].end] if at > directives else ""
            if not field_token.text.startswith("__"):
                found.append(
                    Operation(
                        kind=names[name],
                        name=field_token.text,
                        file=file,
                        line=line + text.count("\n", 0, field_token.start),
                        args=args,
                        returns=returns,
                        guards=f"{header} {after}".strip(),
                        from_text=True,
                    )
                )
            i = at
    return found, complete


def _argument_names(tokens: list[_Token], start: int, end: int) -> list[str]:
    names, i = [], start
    while i < end:
        if tokens[i].text in _OPEN:
            i = _close(tokens, i) + 1
            continue
        if i + 1 < end and tokens[i + 1].text == ":" and re.fullmatch(r"[_A-Za-z]\w*", tokens[i].text):
            names.append(tokens[i].text)
            i += 2
            continue
        i += 1
    return names
