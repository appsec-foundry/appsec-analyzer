"""analyzers/js_source.py: what the JavaScript and TypeScript route readers share (REQ-064).

Reads decorated classes and the constant text an expression stands for. Nothing is executed;
a value the source does not state as text stays unknown.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from analyzers.graphql_js import JsFile, expression_end, lex

EXTS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
NAME = r"[A-Za-z_$][\w$]*"
_DECORATOR_RE = re.compile(rf"@({NAME}(?:\.{NAME})*)\s*(\()?")
_CLASS_RE = re.compile(
    rf"(?:(?:export|default|abstract|declare)\s+){{0,4}}class\s+({NAME})(?:\s*<[^{{(;]{{0,1000}}?>)?"
    rf"(?:\s+extends\s+({NAME}(?:\.{NAME}){{0,8}})(\s*\()?)?[^{{;]{{0,2000}}\{{"
)
_METHOD_RE = re.compile(rf"(?:(?:public|private|protected|static|async|override)\s+)*\*?\s*({NAME})\s*(?:<[^(]*>)?\(")
_FIELD_RE = re.compile(rf"(?:(?:public|private|protected|static|readonly|override)\s+)*({NAME})\s*(?::[^=;]+)?=")
_LITERAL = r"""(?:'(?:[^'\\\n$]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`[^`\\$]*`)"""
_MAX_CONSTANT_NAMES = 512
_MAX_DEPTH = 6


@dataclass
class Decorator:
    name: str
    #: Offsets of the arguments, equal without any.
    start: int
    end: int
    line: int


@dataclass
class Method:
    name: str
    line: int
    decorators: list[Decorator]


@dataclass
class JsClass:
    file: JsFile
    name: str
    base: str | None
    #: The base is a call that builds a class, such as `CrudController(Order)`.
    generated_base: bool
    decorators: list[Decorator]
    methods: list[Method] = field(default_factory=list)


class JsRepository:
    """The JavaScript and TypeScript files of one repository; a file is read closely on demand."""

    def __init__(self, texts: dict[str, str]) -> None:
        self.texts = {rel: text for rel, text in texts.items() if rel.lower().endswith(EXTS)}
        self._files: dict[str, JsFile] = {}
        self._constants: dict[str, dict[str, set[str]]] = {}

    def file(self, rel: str) -> JsFile:
        if rel not in self._files:
            self._files[rel] = lex(rel, self.texts[rel])
        return self._files[rel]

    def having(self, *needles: str) -> Iterator[JsFile]:
        for rel, text in self.texts.items():
            if any(needle in text for needle in needles):
                yield self.file(rel)

    # -- values ------------------------------------------------------------
    def text(self, f: JsFile, start: int, end: int, depth: int = 0) -> str | None:
        """The text an expression stands for: a literal, a constant, or both joined with ``+``."""
        start, end = f.trim(start, end)
        raw = f.raw[start:end]
        if depth > _MAX_DEPTH or not raw:
            return None
        if raw[0] in "'\"`":
            closing = f.code.find(raw[0], start + 1)
            if closing == end - 1:
                if raw[0] == "`" and "${" in raw:
                    return self._template(f, start + 1, end - 1, depth)
                return re.sub(r"\\(.)", r"\1", raw[1:-1])
        plus = [m.start() for m in re.compile(r"\+").finditer(f.code, start, end)]
        if plus and not re.search(r"[(){}\[\]?]", f.code[start:end]):
            pieces = [
                self.text(f, a, b, depth + 1)
                for a, b in zip([start, *(p + 1 for p in plus)], [*plus, end], strict=True)
            ]
            return "".join(pieces) if all(p is not None for p in pieces) else None  # type: ignore[arg-type]
        raw = re.sub(r"\s+as\s+const$|!$", "", raw)
        if re.fullmatch(rf"{NAME}(?:\s*\.\s*{NAME})*", raw):
            return self._constant(f, re.sub(r"\s+", "", raw))
        return None

    def _template(self, f: JsFile, start: int, end: int, depth: int) -> str | None:
        out = []
        for part in re.split(r"(\$\{[^{}]*\})", f.raw[start:end]):
            if part.startswith("${"):
                value = self._constant(f, part[2:-1].strip()) if depth <= _MAX_DEPTH else None
                if value is None:
                    return None
                out.append(value)
            else:
                out.append(part)
        return "".join(out)

    def texts_of(self, f: JsFile, start: int, end: int) -> list[str] | None:
        """The texts of one expression or of the array it is."""
        start, end = f.trim(start, end)
        if f.code.startswith("[", start) and f.close(start) == end - 1:
            found = [self.text(f, a, b) for a, b in f.parts(start + 1, end - 1)]
        else:
            found = [self.text(f, start, end)]
        return None if not found or any(value is None for value in found) else found  # type: ignore[return-value]

    def _constant(self, f: JsFile, dotted: str) -> str | None:
        """The value of ``NAME`` or ``OBJECT.NAME``: in this file, else the one all other files agree on."""
        path = dotted.split(".")
        if len(path) > 2:
            return None
        if dotted not in self._constants:
            if len(self._constants) >= _MAX_CONSTANT_NAMES:
                return None
            self._constants[dotted] = self._definitions(path)
        found = self._constants[dotted]
        values = found.get(f.rel) or set().union(*found.values())
        return next(iter(values)) if len(values) == 1 else None

    def _definitions(self, path: list[str]) -> dict[str, set[str]]:
        found: dict[str, set[str]] = {}
        name = re.escape(path[0])
        simple = re.compile(rf"\b(?:const|let|var)\s+{name}\s*(?::[^=;\n]+)?=\s*({_LITERAL})")
        holder = re.compile(
            rf"\b(?:enum\s+{name}\s*|(?:const|let|var)\s+{name}\s*(?::[^=;\n]+)?=\s*(?:Object\.freeze\(\s*)?"
            rf"|class\s+{name}\b[^{{;]*)\{{"
        )
        for rel, text in self.texts.items():
            if path[0] not in text or path[-1] not in text:
                continue
            values = []
            if len(path) == 1:
                values = [m.group(1) for m in simple.finditer(text)]
            else:
                f = self.file(rel)
                member = re.compile(rf"(?<![\w$.]){re.escape(path[1])}['\"]?\s*(?::[^=,;\n'\"`]+=|[:=])\s*({_LITERAL})")
                for m in holder.finditer(f.code):
                    values += [v.group(1) for v in member.finditer(f.raw, m.end(), f.close(m.end() - 1))]
            if values:
                found[rel] = {re.sub(r"\\(.)", r"\1", value[1:-1]) for value in values}
        return found

    # -- classes -----------------------------------------------------------
    def decorators(self, f: JsFile, at: int, limit: int) -> tuple[list[Decorator], int]:
        """The run of decorators at ``at`` and the offset after it."""
        found = []
        while at < limit and (m := _DECORATOR_RE.match(f.code, at)):
            end = f.close(m.end() - 1) if m.group(2) else m.end()
            found.append(Decorator(m.group(1).rsplit(".", 1)[-1], m.end(), end, f.line(m.start())))
            at = f.trim(end + 1 if m.group(2) else end, limit)[0]
        return found, at

    def classes(self, f: JsFile) -> list[JsClass]:
        found, runs, i = [], {}, 0
        while (i := f.code.find("@", i)) >= 0:
            run, after = self.decorators(f, i, len(f.code))
            if run:
                runs[after] = run
            i = max(after, i + 1)
        for m in _CLASS_RE.finditer(f.code):
            cls = JsClass(f, m.group(1), m.group(2), bool(m.group(3)), runs.get(m.start(), []))
            closing, i = f.close(m.end() - 1), m.end()
            step = re.compile(r"[@({\[]")
            while token := step.search(f.code, i, closing):
                if token.group() != "@":
                    i = f.close(token.start()) + 1
                    continue
                decorators, at = self.decorators(f, token.start(), closing)
                i = max(at, token.end())
                if member := _METHOD_RE.match(f.code, at) or _FIELD_RE.match(f.code, at):
                    cls.methods.append(Method(member.group(1), f.line(at), decorators))
                    i = member.end() - 1 if member.re is _METHOD_RE else member.end()
            found.append(cls)
        return found


def _body(f: JsFile, at: int) -> int:
    """Offset of the brace that opens a function body after its parameters, past a return type."""
    i = f.trim(at, len(f.code))[0]
    if not f.code.startswith(":", i):
        return f.code.find("{", i)
    depth, last = 0, i
    for m in re.compile(r"[<>{]|\n\n").finditer(f.code, i):
        if m.group() == "{":
            if depth or re.search(r"[:|&]\s*$", f.code[last : m.start()]):
                continue
            return m.start()
        depth = max(0, depth + (m.group() == "<") - (m.group() == ">"))
    return -1


def declaration_end(f: JsFile, start: int) -> int:
    """End of the function, method or constant declared at ``start``."""
    start = f.trim(start, len(f.code))[0]
    function = re.compile(
        r"(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b[^(]*|" + _METHOD_RE.pattern.removesuffix(r"\(")
    ).match(f.code, start)
    if function and f.code.startswith("(", function.end()):
        body = _body(f, f.close(function.end()) + 1)
        return f.close(body) + 1 if body >= 0 else len(f.code)
    value = re.compile(r"[^=;{]*=(?![=>])|(?:export\s+)?default\s+").match(f.code, start)
    return expression_end(f, value.end() if value else start)
