"""analyzers/php_source.py: PHP files as the route readers see them.

`PhpFile` holds the tokens of one file and evaluates literal expressions;
`PhpRepository` finds the file an `include` names and the file that defines a
class. Repository code never runs. A part of a string the source does not
state becomes `source_route.UNKNOWN`.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass

from analyzers.php_flow import Tok, lex
from analyzers.source_route import UNKNOWN

_OPEN = {"(": ")", "[": "]", "{": "}", "#[": "]"}
_CLOSE = {")", "]", "}"}
_NAMESPACE = re.compile(r"^[ \t]*(?:<\?php\s+)?namespace\s+([\w\\]+)", re.M)
_CLASS = re.compile(r"^[ \t]*(?:(?:abstract|final|readonly)\s+)*class\s+(\w+)(?:\s+extends\s+([\w\\]+))?", re.M)
_DIR = "\x01"
_BASE = "\x02"
_INCLUDES = {"include", "include_once", "require", "require_once"}


def is_op(tok: Tok, *texts: str) -> bool:
    return tok.kind == "op" and tok.text in texts


def close(toks: list[Tok], start: int, end: int | None = None) -> int:
    """The index of the bracket that closes ``toks[start]``, or the end of the range."""
    end = len(toks) if end is None else end
    depth = 0
    for i in range(start, end):
        if toks[i].kind != "op":
            continue
        if toks[i].text in _OPEN:
            depth += 1
        elif toks[i].text in _CLOSE:
            depth -= 1
            if depth == 0:
                return i
    return end


def split(toks: list[Tok], start: int, end: int, separator: str = ",") -> list[tuple[int, int]]:
    """The ranges between top-level separators; empty ranges are left out."""
    out, depth, first = [], 0, start
    for i in range(start, end):
        if toks[i].kind != "op":
            continue
        if toks[i].text in _OPEN:
            depth += 1
        elif toks[i].text in _CLOSE:
            depth -= 1
        elif toks[i].text == separator and depth == 0:
            out.append((first, i))
            first = i + 1
    out.append((first, end))
    return [(a, b) for a, b in out if a < b]


@dataclass(frozen=True)
class PhpClass:
    name: str
    file: str
    line: int
    parent: str | None


class PhpFile:
    def __init__(self, rel: str, text: str) -> None:
        self.rel = rel
        self.text = text
        self.toks = lex(text)
        self.namespace = m.group(1) if (m := _NAMESPACE.search(text)) else ""
        self.uses = self._uses()
        self._values: dict[str, list[tuple[int, int]]] | None = None

    def _uses(self) -> dict[str, str]:
        """Imported class names; a `use` inside a function or class body is a trait or a closure binding."""
        out: dict[str, str] = {}
        toks, depth = self.toks, 0
        for i, tok in enumerate(toks):
            if tok.kind == "op" and tok.text in ("{", "}"):
                depth += 1 if tok.text == "{" else -1
            if depth or tok.kind != "name" or tok.text.lower() != "use" or (i and is_op(toks[i - 1], ")")):
                continue
            end = next((j for j in range(i, len(toks)) if is_op(toks[j], ";")), len(toks))
            brace = next((j for j in range(i, end) if is_op(toks[j], "{")), None)
            prefix = "".join(t.text for t in toks[i + 1 : brace]) if brace else ""
            for a, b in split(toks, brace + 1 if brace else i + 1, end - 1 if brace else end):
                words = [t.text for t in toks[a:b] if t.kind == "name"]
                if not words or words[0].lower() in ("function", "const"):
                    continue
                full = (prefix.rstrip("\\") + "\\" if prefix else "") + words[0]
                alias = words[2] if len(words) == 3 and words[1].lower() == "as" else full.rsplit("\\", 1)[-1]
                out[alias] = full.lstrip("\\")
        return out

    def qualified(self, name: str) -> str:
        head, _, rest = name.partition("\\")
        if head in self.uses:
            return self.uses[head] + ("\\" + rest if rest else "")
        return name if "\\" in name else (self.namespace + "\\" if self.namespace else "") + name

    # -- values ----------------------------------------------------------------
    def _assignments(self) -> dict[str, list[tuple[int, int]]]:
        """Token ranges assigned to each variable, class constant or `define` name of this file."""
        if self._values is None:
            self._values = {}
            toks = self.toks
            for i, tok in enumerate(toks):
                name = first = None
                if tok.kind == "var" and i + 1 < len(toks) and toks[i + 1].kind == "op":
                    if toks[i + 1].text == "=":
                        name, first = "$" + tok.text, i + 2
                    elif toks[i + 1].text.endswith("=") and toks[i + 1].text not in ("==", "===", "!=", "<=", ">="):
                        self._values.setdefault("$" + tok.text, []).append((i, i))
                elif tok.kind == "name" and tok.text.lower() == "const":
                    at = next((j for j in range(i, min(i + 5, len(toks))) if is_op(toks[j], "=")), None)
                    name, first = (toks[at - 1].text, at + 1) if at else (None, None)
                elif (
                    tok.kind == "name" and tok.text.lower() == "define" and is_op(toks[min(i + 1, len(toks) - 1)], "(")
                ):
                    args = split(toks, i + 2, close(toks, i + 1))
                    if len(args) >= 2 and toks[args[0][0]].kind == "str":
                        key = "".join(p[1] for p in toks[args[0][0]].parts if p[0] == "text")
                        self._values.setdefault(key, []).append(args[1])
                if name and first is not None:
                    end = split(
                        toks, first, next((j for j in range(first, len(toks)) if is_op(toks[j], ";")), first), ";"
                    )
                    self._values.setdefault(name, []).append(end[0] if end else (first, first))
        return self._values

    def _named(self, name: str, depth: int, unknown: str) -> str:
        found = self._assignments().get(name, [])
        return self.text_of(*found[0], depth + 1, unknown) if len(found) == 1 and depth < 4 else unknown

    def _parts(self, tok: Tok, depth: int, unknown: str) -> str:
        out = []
        for kind, value in tok.parts:
            if kind == "text":
                out.append(value)
            elif len(value) == 1 and value[0].kind == "var":
                out.append(self._named("$" + value[0].text, depth, unknown))
            else:
                out.append(unknown)
        return "".join(out)

    def text_of(self, start: int, end: int, depth: int = 0, unknown: str = UNKNOWN) -> str:
        """The string an expression evaluates to; each part the file does not state becomes ``unknown``."""
        out = []
        for a, b in split(self.toks, start, end, "."):
            toks = self.toks[a:b]
            while len(toks) > 2 and is_op(toks[0], "(") and close(toks, 0) == len(toks) - 1:
                toks, a, b = toks[1:-1], a + 1, b - 1
            first = toks[0]
            name = first.text if first.kind == "name" else ""
            if len(toks) == 1 and first.kind == "str":
                out.append(self._parts(first, depth, unknown))
            elif len(toks) == 1 and name == "__DIR__":
                out.append(_DIR)
            elif len(toks) == 1 and name == "DIRECTORY_SEPARATOR":
                out.append("/")
            elif len(toks) == 1 and name:
                out.append(self._named(name, depth, unknown))
            elif len(toks) == 1 and first.kind == "var":
                out.append(self._named("$" + first.text, depth, unknown))
            elif len(toks) == 3 and name in ("self", "static") and toks[2].kind == "name" and toks[2].text != "class":
                out.append(self._named(toks[2].text, depth, unknown))
            elif name.lower() == "dirname" and len(toks) >= 4:
                args = split(self.toks, a + 2, b - 1)
                inner = self.toks[args[0][0] : args[0][1]] if args else []
                up = int(self.toks[args[1][0]].text) if len(args) > 1 and self.toks[args[1][0]].kind == "num" else 1
                if len(inner) == 1 and inner[0].text == "__FILE__":
                    out.append(_DIR + "/.." * (up - 1))
                else:
                    out.append((self.text_of(*args[0], depth + 1, unknown) if args else unknown) + "/.." * up)
            elif name in ("base_path", "app_path", "realpath") and len(toks) >= 3:
                arg = self.text_of(a + 2, b - 1, depth + 1, unknown) if b - 1 > a + 2 else ""
                root = {"base_path": _BASE + "/", "app_path": _BASE + "/app/"}.get(name, "")
                out.append(root + (arg.lstrip("/") if root else arg))
            else:
                out.append(unknown)
        return "".join(out)

    def class_of(self, start: int, end: int) -> str | None:
        """The class a `X::class` expression names."""
        toks = self.toks[start:end]
        if len(toks) == 3 and toks[0].kind == "name" and is_op(toks[1], "::") and toks[2].text == "class":
            return self.qualified(toks[0].text)
        return None

    def strings(self, start: int, end: int) -> list[str]:
        """The values of an array or a single value: literals, and the class of `X::class` or `new X(...)`."""
        toks = self.toks
        if start < end and is_op(toks[start], "["):
            items = split(toks, start + 1, close(toks, start, end))
        elif start + 1 < end and toks[start].text.lower() == "array" and is_op(toks[start + 1], "("):
            items = split(toks, start + 2, close(toks, start + 1, end))
        else:
            items = [(start, end)] if start < end else []
        out = []
        for a, b in items:
            name = self.class_of(a, b)
            if name is None and toks[a].kind == "name" and toks[a].text.lower() == "new" and a + 1 < b:
                name = self.qualified(toks[a + 1].text)
            out.append(name or self.text_of(a, b))
        return out

    def pairs(self, start: int, end: int) -> dict[str, tuple[int, int]]:
        """The entries `'key' => value` of an array literal."""
        toks = self.toks
        first = start + 1 if start < end and is_op(toks[start], "[") else start + 2
        out = {}
        for a, b in split(toks, first, max(first, end - 1)):
            parts = split(toks, a, b, "=>")
            if len(parts) == 2:
                out[self.text_of(*parts[0])] = parts[1]
        return out

    # -- structure -------------------------------------------------------------
    def includes(self, start: int, end: int) -> Iterator[tuple[int, str]]:
        """(token index, path expression) of every include in the range; `*` stands for an unknown part."""
        for i in range(start, end):
            if self.toks[i].kind == "name" and self.toks[i].text.lower() in _INCLUDES:
                stop = next((j for j in range(i, end) if is_op(self.toks[j], ";")), end)
                ranges = split(self.toks, i + 1, stop)
                if ranges:
                    yield i, self.text_of(*ranges[0], unknown="*")

    def methods(self, class_name: str) -> dict[str, tuple[int, int]]:
        """Method name to its token range, from `function` to the closing brace."""
        toks, out = self.toks, {}
        for i, tok in enumerate(toks):
            if tok.kind == "name" and tok.text.lower() == "class" and i + 1 < len(toks):
                if toks[i + 1].text != class_name or (i and is_op(toks[i - 1], "::")):
                    continue
                brace = next((j for j in range(i, len(toks)) if is_op(toks[j], "{")), len(toks))
                j, stop = brace + 1, close(toks, brace) if brace < len(toks) else len(toks)
                while j < stop:
                    if toks[j].kind == "name" and toks[j].text.lower() == "function" and j + 1 < stop:
                        name = toks[j + 1].text if toks[j + 1].kind == "name" else toks[min(j + 2, stop - 1)].text
                        body = next((k for k in range(j, stop) if is_op(toks[k], "{", ";")), stop)
                        last = close(toks, body, stop) if body < stop and is_op(toks[body], "{") else body
                        out[name.lower()] = (j, last)
                        j = last
                    elif is_op(toks[j], "{"):
                        j = close(toks, j, stop)
                    j += 1
                break
        return out


class PhpRepository:
    def __init__(self, texts: dict[str, str]) -> None:
        self.texts = texts
        self._files: dict[str, PhpFile] = {}
        self.classes: dict[str, list[PhpClass]] = {}
        for rel, text in texts.items():
            namespace = m.group(1) + "\\" if (m := _NAMESPACE.search(text)) else ""
            for m in _CLASS.finditer(text):
                line = text.count("\n", 0, m.start(1)) + 1
                found = PhpClass(namespace + m.group(1), rel, line, m.group(2))
                self.classes.setdefault(m.group(1).lower(), []).append(found)
        self._by_name: dict[str, list[str]] = {}
        for rel in texts:
            self._by_name.setdefault(rel.rsplit("/", 1)[-1], []).append(rel)

    def file(self, rel: str) -> PhpFile:
        if rel not in self._files:
            self._files[rel] = PhpFile(rel, self.texts[rel])
        return self._files[rel]

    def find_class(self, name: str, prefixes: tuple[str, ...] = ()) -> PhpClass | None:
        """The class with this name, or the only class whose name ends like it."""
        name = name.lstrip("\\")
        rows = self.classes.get(name.rsplit("\\", 1)[-1].lower(), [])
        for full in (name, *(f"{p}\\{name}" for p in prefixes)):
            exact = [c for c in rows if c.name.lower() == full.lower()]
            if len(exact) == 1:
                return exact[0]
        near = [c for c in rows if ("\\" + c.name.lower()).endswith("\\" + name.lower())]
        return near[0] if len(near) == 1 else None

    def find_method(self, found: PhpClass | None, method: str) -> tuple[str, int] | bool | None:
        """(file, line) of the method in the class or its parents; False when no class of a complete chain has it."""
        for _ in range(5):
            if found is None:
                return None
            source = self.file(found.file)
            span = source.methods(found.name.rsplit("\\", 1)[-1]).get(method.lower())
            if span:
                return found.file, source.toks[span[0]].line
            if re.search(r"^[ \t]+use\s+[\w\\, ]+;", source.text, re.M) and self._unread_trait(source):
                return None
            if found.parent is None:
                return False
            parent = self.find_class(source.qualified(found.parent))
            if parent is None and source.qualified(found.parent).startswith(("Illuminate\\Routing", "Symfony\\")):
                return False
            found = parent if parent != found else None
        return None

    def _unread_trait(self, source: PhpFile) -> bool:
        """Whether the file uses a trait beyond the ones of the framework's base controller."""
        used = re.findall(r"^[ \t]+use\s+([\w\\, ]+);", source.text, re.M)
        names = {n.strip().rsplit("\\", 1)[-1] for group in used for n in group.split(",")}
        return bool(names - {"AuthorizesRequests", "DispatchesJobs", "ValidatesRequests"})

    def resolve(self, rel: str, expression: str) -> list[str]:
        """Files an include expression of ``rel`` can name; none when too little of the path is known."""
        folder = posixpath.dirname(rel)
        expression = expression.replace(UNKNOWN, "*")
        if _BASE in expression:
            tail = expression.rsplit(_BASE, 1)[1].lstrip("/")
            bases = [folder]
            while bases[-1]:
                bases.append(posixpath.dirname(bases[-1]))
            for base in bases:
                if found := self._match(posixpath.normpath(posixpath.join(base, tail))):
                    return found
            return []
        absolute = _DIR in expression
        if absolute:
            expression = expression.rsplit(_DIR, 1)[1].lstrip("/")
        elif "*" in expression:
            head, _, tail = expression.partition("*")
            # `$root . 'lib/db.php'`: only the end of the path is known.
            if not head and re.search(r"[\w-]", tail):
                known = tail.lstrip("/").replace("../", "").replace("./", "")
                if "*" in known and "/" not in known.split("*")[0]:
                    return []
                return self._match(known, anywhere=True)
        if not re.search(r"\w", expression.split("*")[0]):
            return []
        if found := self._match(posixpath.normpath(posixpath.join(folder, expression))):
            return found
        return [] if absolute else self._match(re.sub(r"^(?:\.\.?/)+", "", expression), anywhere=True)

    def _match(self, pattern: str, anywhere: bool = False) -> list[str]:
        if "*" not in pattern:
            if not anywhere:
                return [pattern] if pattern in self.texts else []
            rows = self._by_name.get(pattern.rsplit("/", 1)[-1], [])
            return [r for r in rows if r == pattern or r.endswith("/" + pattern)]
        expression = re.compile(
            ("(?:.*/)?" if anywhere else "") + "[^/]*".join(re.escape(p) for p in pattern.split("*"))
        )
        return [r for r in self.texts if expression.fullmatch(r)]
