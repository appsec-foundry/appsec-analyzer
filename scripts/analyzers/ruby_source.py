"""analyzers/ruby_source.py: the statements of a Ruby file, as far as routing DSLs need them.

`parse` returns nested statements: the tokens of a call, its `do` or brace
block, and the body of `if`, `def`, `class` and similar keywords. It is a
lexical reader, not a Ruby parser, and never runs repository code.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from analyzers.source_route import UNKNOWN


@dataclass(frozen=True)
class Tok:
    kind: str  # id | const | var | sym | label | str | words | regex | num | op | nl
    text: str
    line: int
    parts: tuple = ()  # str: ("text", value) or ("expr", source); words: the words


@dataclass
class Stmt:
    toks: list[Tok]
    line: int
    end: int
    #: Statements of the block or of the keyword's body, None without one.
    body: list[Stmt] | None = None
    #: Names between the bars of the block.
    params: tuple[str, ...] = ()
    #: `if`, `def`, `class`, ... for a statement a keyword opens, else "".
    keyword: str = ""

    @property
    def head(self) -> str:
        return self.toks[0].text if self.toks else ""


_BODY_WORDS = {"if", "unless", "case", "while", "until", "for", "begin", "def", "class", "module"}
_SEPARATORS = {"else", "elsif", "when", "in", "rescue", "ensure", "then"}
_TOKEN = re.compile(
    r"""(?P<space>[ \t\r]+|\\\n)
    |(?P<nl>\n)
    |(?P<comment>\#[^\n]*)
    |(?P<label>[A-Za-z_]\w*[?!]?:(?!:))
    |(?P<var>@@?\w+|\$\w+)
    |(?P<const>[A-Z]\w*)
    |(?P<id>[a-z_]\w*[?!]?)
    |(?P<num>\d[\w.]*(?<!\.))
    |(?P<op>\*\*|=>|==|=~|!=|!~|&&|\|\||&\.|::|\.\.\.?|<<|>>|<=|>=|->|[-+*/%&|^<>=!~?:;,.()\[\]{}])""",
    re.X,
)
_CLOSERS = {"(": ")", "[": "]", "{": "}", "<": ">"}
_HEREDOC = re.compile(r"<<[~-]?(['\"]?)([A-Z_]\w*)\1")
_SYMBOL = re.compile(r":([A-Za-z_]\w*[?!=]?)")


def _delimited(text: str, pos: int, opener: str) -> int:
    """Offset after the delimiter that closes the literal whose body starts at ``pos``."""
    closer, depth = _CLOSERS.get(opener, opener), 1
    while pos < len(text):
        ch = text[pos]
        if ch == "\\":
            pos += 2
            continue
        if text.startswith("#{", pos) and opener != "{":
            pos = _delimited(text, pos + 2, "{")
            continue
        if ch == closer:
            depth -= 1
            if depth == 0:
                return pos + 1
        elif ch == opener:
            depth += 1
        pos += 1
    return len(text)


def _string_parts(body: str) -> tuple:
    parts, last = [], 0
    pos = body.find("#{")
    while pos >= 0:
        end = _delimited(body, pos + 2, "{")
        if pos > last:
            parts.append(("text", body[last:pos]))
        parts.append(("expr", body[pos + 2 : end - 1].strip()))
        last = end
        pos = body.find("#{", end)
    if last < len(body):
        parts.append(("text", body[last:]))
    return tuple(parts)


def lex(text: str) -> list[Tok]:
    text = re.sub(r"^=begin\b[\s\S]*?^=end\b[^\n]*", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.M)
    text = re.split(r"^__END__\s*$", text, maxsplit=1, flags=re.M)[0]
    out: list[Tok] = []
    pos, line = 0, 1
    heredocs: list[str] = []
    while pos < len(text):
        ch = text[pos]
        previous = out[-1] if out else None
        # Where a value is expected, `/` opens a regular expression and `%` a literal.
        value = (
            previous is None
            or previous.kind in ("nl", "label")
            or (previous.kind == "op" and previous.text not in (")", "]", "}"))
            or (
                previous.kind == "id"
                and text[pos - 1 : pos] in (" ", "\t")
                and text[pos + 1 : pos + 2] not in (" ", "=")
            )
        )
        if ch in "'\"`":
            end = _delimited(text, pos + 1, ch)
            body = text[pos + 1 : end - 1]
            if text[end : end + 1] == ":" and text[end + 1 : end + 2] != ":":
                out.append(Tok("label", body, line))
                end += 1
            else:
                parts = _string_parts(body) if ch != "'" else ((("text", body),) if body else ())
                out.append(Tok("str", body, line, parts))
            line += text.count("\n", pos, end)
            pos = end
        elif ch == "/" and value:
            end = _delimited(text, pos + 1, "/")
            while text[end : end + 1].isalpha():
                end += 1
            out.append(Tok("regex", text[pos:end], line))
            line += text.count("\n", pos, end)
            pos = end
        elif ch == "%" and value and (m := re.compile(r"%([wWiIqQrs]?)([^\w\s])").match(text, pos)):
            end = _delimited(text, m.end(), m.group(2))
            body = text[m.end() : end - 1]
            kind = m.group(1)
            if kind in ("w", "W", "i", "I") and kind:
                out.append(Tok("words", body, line, tuple(body.split())))
            elif kind == "r":
                out.append(Tok("regex", body, line))
            else:
                out.append(Tok("str", body, line, _string_parts(body)))
            line += text.count("\n", pos, end)
            pos = end
        elif value and (m := _HEREDOC.match(text, pos)):
            heredocs.append(m.group(2))
            out.append(Tok("str", UNKNOWN, line, (("expr", ""),)))
            pos = m.end()
        elif ch == ":" and text[pos + 1 : pos + 2] in ('"', "'"):
            end = _delimited(text, pos + 2, text[pos + 1])
            out.append(Tok("sym", text[pos + 2 : end - 1], line))
            pos = end
        elif ch == ":" and text[pos - 1 : pos] != ":" and (m := _SYMBOL.match(text, pos)):
            out.append(Tok("sym", m.group(1), line))
            pos = m.end()
        elif m := _TOKEN.match(text, pos):
            kind = m.lastgroup
            word = m.group(0)
            if kind == "label":
                word = word[:-1]
            if kind == "nl":
                out.append(Tok("nl", "\n", line))
                line += 1
                pos = m.end()
                for name in heredocs:
                    stop = re.compile(rf"^[ \t]*{name}[ \t]*$", re.M).search(text, pos)
                    end = min(len(text), stop.end() + 1) if stop else len(text)
                    line += text.count("\n", pos, end)
                    pos = end
                heredocs = []
                continue
            if kind == "space":
                line += word.count("\n")
            elif kind != "comment":
                out.append(Tok(kind, word, line))
            pos = m.end()
        else:
            pos += 1
    out.append(Tok("nl", "\n", line))
    return out


class _Parser:
    def __init__(self, toks: list[Tok]) -> None:
        self.toks = toks
        self.i = 0
        self.depth = 0

    def statements(self, closer: str) -> list[Stmt]:
        """Statements up to `end`, `}` or the end of the file; the closing token is consumed."""
        out: list[Stmt] = []
        while self.i < len(self.toks):
            tok = self.toks[self.i]
            if tok.kind == "nl" or (tok.kind == "op" and tok.text == ";"):
                self.i += 1
            elif closer and tok.text == closer and tok.kind in ("id", "op"):
                self.i += 1
                return out
            elif tok.kind == "id" and tok.text in _SEPARATORS:
                self._rest_of_line(out)
            else:
                before = self.i
                out.append(self.statement(closer))
                self.i = max(self.i, before + 1)
        return out

    def _rest_of_line(self, out: list[Stmt]) -> None:
        """A branch header such as `when x then y`: what follows `then` belongs to the branch."""
        inline = self.toks[self.i].text in ("then", "else", "ensure")
        self.i += 1
        while not inline and self.toks[self.i].kind != "nl" and self.toks[self.i].text != "then":
            self.i += 1

    def statement(self, closer: str) -> Stmt:
        first = self.toks[self.i]
        stmt = Stmt([], first.line, first.line)
        if first.kind == "id" and first.text in _BODY_WORDS and self.depth < 200:
            return self._keyword(stmt)
        nested = 0
        while self.i < len(self.toks):
            tok = self.toks[self.i]
            last = stmt.toks[-1] if stmt.toks else None
            if tok.kind == "nl":
                if nested or self._continues(last):
                    self.i += 1
                    continue
                break
            if tok.kind == "op" and tok.text == ";" and not nested:
                break
            if not nested and tok.text == closer and tok.kind in ("id", "op") and not (last and last.text == "."):
                break
            if tok.kind == "id" and tok.text == "do" and not nested:
                self._block(stmt, "end")
                continue
            opens = tok.kind == "op" and tok.text in ("(", "[", "{")
            if opens and tok.text == "{" and not nested and last and self._takes_block(last):
                self._block(stmt, "}")
                continue
            if (
                tok.kind == "id"
                and tok.text in ("if", "case", "begin", "unless")
                and last
                and last.text in ("=", "(", "||=")
            ):
                inner = self._keyword(Stmt([], tok.line, tok.line))
                stmt.body = [*(stmt.body or []), inner]
                continue
            nested += opens
            nested -= tok.kind == "op" and tok.text in (")", "]", "}")
            if nested < 0:
                break
            stmt.toks.append(tok)
            self.i += 1
        stmt.end = self.toks[min(self.i, len(self.toks) - 1)].line if self.i else stmt.line
        return stmt

    def _takes_block(self, last: Tok) -> bool:
        return last.kind in ("id", "const", "str", "sym", "words") or (last.kind == "op" and last.text in (")", "]"))

    def _continues(self, last: Tok | None) -> bool:
        if last is None:
            return False
        if last.kind == "label" or (last.kind == "op" and last.text not in (")", "]", "}", "?", "!")):
            return True
        following = next((t for t in self.toks[self.i :] if t.kind != "nl"), None)
        return bool(following and following.kind == "op" and following.text in (".", "&."))

    def _block(self, stmt: Stmt, closer: str) -> None:
        self.i += 1
        if self.i < len(self.toks) and self.toks[self.i].text == "|":
            end = next((j for j in range(self.i + 1, len(self.toks)) if self.toks[j].text == "|"), self.i)
            stmt.params = tuple(t.text for t in self.toks[self.i + 1 : end] if t.kind == "id")
            self.i = end + 1
        self.depth += 1
        body = self.statements(closer) if self.depth < 200 else []
        self.depth -= 1
        stmt.body = [*(stmt.body or []), *body]
        stmt.end = self.toks[self.i - 1].line

    def _keyword(self, stmt: Stmt) -> Stmt:
        word = self.toks[self.i].text
        stmt.keyword = word
        self.i += 1
        nested, endless = 0, False
        while self.i < len(self.toks):
            tok = self.toks[self.i]
            nested += tok.kind == "op" and tok.text in ("(", "[", "{")
            nested -= tok.kind == "op" and tok.text in (")", "]", "}")
            if not nested and (
                tok.kind == "nl" or tok.text == ";" or (tok.kind == "id" and tok.text in ("then", "do"))
            ):
                if tok.kind == "nl" and self._continues(stmt.toks[-1] if stmt.toks else None) and word != "def":
                    self.i += 1
                    continue
                self.i += 1
                break
            if word == "begin":
                break
            # `def name = value` and `def name(args) = value` have no `end`.
            if word == "def" and not nested and tok.text == "=" and stmt.toks:
                endless = True
            stmt.toks.append(tok)
            self.i += 1
        if endless and not self._setter(stmt.toks):
            stmt.body = []
            stmt.end = stmt.toks[-1].line
            return stmt
        self.depth += 1
        stmt.body = self.statements("end")
        self.depth -= 1
        stmt.end = self.toks[self.i - 1].line
        return stmt

    @staticmethod
    def _setter(toks: list[Tok]) -> bool:
        """`def name=(value)` defines a method with a body."""
        return len(toks) > 2 and toks[1].text == "=" and toks[2].text == "("


def parse(text: str) -> list[Stmt]:
    return _Parser(lex(text)).statements("")


# ---------------------------------------------------------------------------
# Values
# ---------------------------------------------------------------------------


def split_args(toks: list[Tok], separator: str = ",") -> list[list[Tok]]:
    out: list[list[Tok]] = [[]]
    depth = 0
    for tok in toks:
        if tok.kind == "op":
            depth += tok.text in ("(", "[", "{")
            depth -= tok.text in (")", "]", "}")
            if tok.text == separator and depth == 0:
                out.append([])
                continue
        out[-1].append(tok)
    return [part for part in out if part]


def value(toks: list[Tok], names: dict[str, str]) -> str | list | None:
    """A literal string, symbol or list; None for anything the source does not state."""
    if not toks:
        return None
    first = toks[0]
    if len(toks) == 1:
        if first.kind == "str":
            return "".join(v if k == "text" else names.get(v, UNKNOWN) for k, v in first.parts)
        if first.kind == "sym":
            return first.text
        if first.kind == "words":
            return list(first.parts)
        if first.kind == "id":
            return names.get(first.text)
        return None
    if first.kind == "op" and first.text == "[" and toks[-1].text == "]":
        items = [value(part, names) for part in split_args(toks[1:-1])]
        return [item if isinstance(item, str) else UNKNOWN for item in items]
    return None


def arguments(toks: list[Tok], names: dict[str, str]) -> tuple[list, dict[str, object], dict[str, list[Tok]]]:
    """Positional values, options, and the options' tokens of a call's arguments."""
    if toks and toks[0].text == "(" and toks[0].kind == "op":
        depth = 0
        for i, tok in enumerate(toks):
            depth += tok.kind == "op" and tok.text in ("(", "[", "{")
            depth -= tok.kind == "op" and tok.text in (")", "]", "}")
            if depth == 0:
                toks = toks[1:i]
                break
    # A trailing `if`/`unless` is no argument.
    depth = 0
    for i, tok in enumerate(toks):
        depth += tok.kind == "op" and tok.text in ("(", "[", "{")
        depth -= tok.kind == "op" and tok.text in (")", "]", "}")
        if i and depth == 0 and tok.kind == "id" and tok.text in ("if", "unless"):
            toks = toks[:i]
            break
    positional: list = []
    options: dict[str, object] = {}
    raw: dict[str, list[Tok]] = {}
    for part in split_args(toks):
        pair = split_args(part, "=>")
        if part[0].kind == "label":
            key, rest = part[0].text, part[1:]
        elif len(pair) == 2 and pair[0][0].kind == "sym":
            key, rest = pair[0][0].text, pair[1]
        elif len(pair) == 2:
            path = value(pair[0], names)
            positional.append(path)
            key, rest = "=>", pair[1]
        else:
            positional.append(value(part, names))
            continue
        options[key] = value(rest, names)
        raw[key] = rest
    return positional, options, raw
