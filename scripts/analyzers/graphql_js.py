"""analyzers/graphql_js.py: GraphQL operations in JavaScript and TypeScript code (REQ-061).

Reads schema text in template literals and strings, `GraphQLSchema` objects,
and the decorated resolvers of NestJS and TypeGraphQL, and finds the resolver
function of an operation in the resolver maps. Nothing is executed; a schema
built in another way is reported as unread.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from analyzers.graphql_sdl import KINDS, ROOT_TYPE_RE, Handler, Operation, operations, root_types
from analyzers.handler_resolver import HandlerResolver

EXTS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")

_MAX_DEPTH = 6
# Comments, strings, templates and regular expressions; a string ends at its line at the latest.
_LEX_RE = re.compile(
    r"//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)"
    r"|(?P<string>\"(?:[^\"\\\n]|\\[\s\S])*\"?|'(?:[^'\\\n]|\\[\s\S])*'?|`(?:[^`\\]|\\[\s\S])*`?)"
    r"|(?P<before>[=(,:;!&|?{}\[]\s*|\breturn\s+)/(?![/*])(?:[^/\\\n\[]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/"
)
_NAME = r"[A-Za-z_$][\w$]*"
_FUNCTION_RE = re.compile(rf"(?:async\s*)?(?:function\b|\(|<|{_NAME}\s*=>)")
_MEMBER_RE = re.compile(rf"(?:(?:async|public|static)\s+|\*\s*)*(?P<name>{_NAME}|'[^'\n]*'|\"[^\"\n]*\")\s*")
_PATH_RE = re.compile(rf"{_NAME}(?:\s*\??\.\s*{_NAME})*")
_IDENTITY = r"(?:\w*[uU]ser\w*|auth\w*|session|token|identity|account|viewer|principal|jwt|isAuth\w*|loggedIn)"
_CONTEXT_CHECK_RE = re.compile(rf"\b(?:context\w*|ctx|contextValue|info\.context)\s*\??\.[\w$.?]*?\b{_IDENTITY}\b")
_BARE_CHECK_RE = re.compile(rf"^(?:!\s*|typeof\s+)?({_IDENTITY})\b")
_NEGATED_RE = re.compile(r"^!(?!=)|(?<!!)==?=?\s*(?:['\"]undefined['\"]|undefined\b|null\b|false\b)")
_DECORATOR_RE = re.compile(rf"@({_NAME}(?:\.{_NAME})*)\s*(\()?")
_CLIENT_RE = re.compile(
    r"['\"](?:@apollo/client|apollo-client|apollo-link-state|apollo-cache-inmemory)(?:/[^'\"]*)?['\"]"
)
# Schema builders whose operations are not read.
_OTHER_BUILDER_RE = re.compile(
    r"['\"](?:nexus|@nexus/schema|nexus-prisma|@pothos/core|@giraphql/core|graphql-compose[\w-]*|garph|gqtx)['\"]"
)
_BUILDS_SCHEMA_RE = re.compile(
    rf"\bnew\s+(?:{_NAME}\.)?GraphQLSchema\s*\(|\b(?:makeExecutableSchema|buildSchema|buildASTSchema|buildSubgraphSchema"
    r"|buildFederatedSchema)\s*\(|\bnew\s+ApolloServer\s*\(\s*\{"
)
_DECORATED_RE = re.compile(r"['\"](?:@nestjs/graphql|type-graphql)['\"]")


@dataclass
class JsFile:
    rel: str
    raw: str
    #: Same offsets as ``raw``, with comments and the content of literals blank.
    code: str
    #: (start, end) of the content of each string and template.
    literals: list[tuple[int, int]]

    def line(self, offset: int) -> int:
        return self.raw.count("\n", 0, offset) + 1

    def close(self, opening: int) -> int:
        """Offset of the bracket closing the one at ``opening``, or the length of the file."""
        depth = 0
        for m in re.compile(r"[()\[\]{}]").finditer(self.code, opening):
            depth += 1 if m.group() in "([{" else -1
            if depth == 0:
                return m.start()
        return len(self.code)

    def parts(self, start: int, end: int) -> list[tuple[int, int]]:
        """The comma-separated parts of ``start`` to ``end``, without surrounding space."""
        found, at, i = [], start, start
        pattern = re.compile(r"[,()\[\]{}]")
        while m := pattern.search(self.code, i, end):
            if m.group() == ",":
                found.append((at, m.start()))
                at = i = m.end()
            elif m.group() in "([{":
                i = min(self.close(m.start()) + 1, end)
            else:
                i = m.end()
        found.append((at, end))
        return [span for a, b in found if (span := self.trim(a, b))[0] < span[1]]

    def trim(self, start: int, end: int) -> tuple[int, int]:
        while start < end and self.code[start].isspace():
            start += 1
        while end > start and self.code[end - 1].isspace():
            end -= 1
        return start, end


def lex(rel: str, raw: str) -> JsFile:
    out, literals, last = [], [], 0
    for m in _LEX_RE.finditer(raw):
        token = m.group()
        out.append(raw[last : m.start()])
        if m.group("string"):
            closed = len(token) > 1 and token[-1] == token[0]
            inner = token[1:-1] if closed else token[1:]
            literals.append((m.start() + 1, m.start() + 1 + len(inner)))
            out.append(token[0] + re.sub(r"[^\n]", " ", inner) + (token[-1] if closed else ""))
        else:
            kept = m.group("before") or ""
            out.append(kept + re.sub(r"[^\n]", " ", token[len(kept) :]))
        last = m.end()
    return JsFile(rel, raw, "".join(out) + raw[last:], literals)


@dataclass
class Member:
    name: str
    start: int
    end: int
    #: Start of the value; equals ``start`` for a method or shorthand.
    value: int
    form: str  # value, method, shorthand or spread


class JsGraphql:
    """GraphQL schemas and resolvers of one repository's JavaScript and TypeScript files."""

    def __init__(self, texts: dict[str, str], resolver: HandlerResolver) -> None:
        self.files = {rel: lex(rel, text) for rel, text in texts.items()}
        self.resolver = resolver
        self.unread: set[str] = set()
        self.builders = {rel for rel, f in self.files.items() if _BUILDS_SCHEMA_RE.search(f.code)}

    # -- objects -----------------------------------------------------------
    def members(self, f: JsFile, opening: int) -> list[Member]:
        """The members of the object literal at ``opening``."""
        found = []
        for start, end in f.parts(opening + 1, f.close(opening)):
            if f.code.startswith("...", start):
                found.append(Member("", start, end, start + 3, "spread"))
                continue
            m = _MEMBER_RE.match(f.raw, start, end)
            if not m or f.code[start] in "/;":
                continue
            name = m.group("name").strip("'\"")
            if m.end() >= end:
                found.append(Member(name, start, end, start, "shorthand"))
            elif f.code[m.end()] in "(<":
                found.append(Member(name, start, end, start, "method"))
            elif f.code[m.end()] == ":":
                found.append(Member(name, start, end, f.trim(m.end() + 1, end)[0], "value"))
        return found

    def follow(self, f: JsFile, start: int, depth: int = 0) -> tuple[JsFile, int] | None:
        """The expression a name leads to: its initializer here or in the module it is imported from."""
        m = _PATH_RE.match(f.code, start)
        if not m or depth > _MAX_DEPTH:
            return None
        names = re.split(r"\s*\??\.\s*", m.group())
        found = self.definition(f, names[0], depth)
        for at, name in enumerate(names[1:], 1):
            if found is None and at == 1:
                # `import * as resolvers` or `require('./resolvers')`: the member is an export.
                found = self.imported(f, names[0], name, depth)
                continue
            obj = found and self.object(*found, depth=depth + 1)
            if not obj:
                return None
            member = next((x for x in self.members(*obj) if x.name == name), None)
            if member is None:
                return None
            found = (obj[0], member.value) if member.form == "value" else self.shorthand(obj[0], member, depth)
        return found

    def shorthand(self, f: JsFile, member: Member, depth: int) -> tuple[JsFile, int] | None:
        return self.definition(f, member.name, depth) if member.form == "shorthand" else (f, member.start)

    def definition(self, f: JsFile, name: str, depth: int = 0) -> tuple[JsFile, int] | None:
        n = re.escape(name)
        m = re.search(
            rf"\b(?:const|let|var)\s+{n}\s*(?::[^=;]+)?=(?![=>])\s*|\b(?:async\s+)?(?=function\s*\*?\s*{n}\s*[(<])",
            f.code,
        )
        if m and not f.code.startswith("require", m.end()):
            return f, m.end()
        return self.imported(f, name, None, depth)

    def imported(self, f: JsFile, name: str, member: str | None, depth: int) -> tuple[JsFile, int] | None:
        source = self.resolver._js_imports(f.rel).get(name)
        module = self.resolver._module(f.rel, source[0]) if source and source[0].startswith(".") else None
        target = self.files.get(module or "")
        if target is None or target is f or depth > _MAX_DEPTH:
            return None
        return self.export(target, member or source[1], depth + 1)

    def export(self, f: JsFile, name: str, depth: int) -> tuple[JsFile, int] | None:
        """The expression a module exports under ``name``; ``*`` is the default export or `module.exports`."""
        if name in ("*", "default"):
            m = re.search(r"\bexport\s+default\s+|\bmodule\.exports\s*=\s*|\bexports\.default\s*=\s*", f.code)
            return (f, m.end()) if m else None
        m = re.search(rf"(?<![\w$])(?:module\.)?exports\.{re.escape(name)}\s*=\s*", f.code)
        if m:
            return f, m.end()
        if re.search(rf"\b(?:const|let|var|function)\s*\*?\s*{re.escape(name)}\b", f.code):
            return self.definition(f, name, depth)
        whole = self.export(f, "*", depth)
        obj = whole and self.object(*whole, depth=depth + 1)
        for x in self.members(*obj) if obj else []:
            if x.name == name:
                return (obj[0], x.value) if x.form == "value" else self.shorthand(obj[0], x, depth)
        return None

    def object(self, f: JsFile, start: int, depth: int = 0) -> tuple[JsFile, int] | None:
        """(file, opening brace) of the object literal an expression gives, through names and `() => ({…})`."""
        if depth > _MAX_DEPTH:
            return None
        code = f.code
        if code.startswith("{", start):
            return f, start
        thunk = re.compile(r"\(\s*\)\s*(?::[^=]+)?=>\s*(\(\s*)?(?=\{)").match(code, start)
        if thunk:
            if thunk.group(1):
                return f, thunk.end()
            inner = re.compile(r"\breturn\s*\(?\s*(?=\{)").search(code, thunk.end(), f.close(thunk.end()))
            return (f, inner.end()) if inner else None
        path = _PATH_RE.match(code, start)
        if not path or re.compile(r"\s*[(<`]").match(code, path.end()) or path.group() in ("new", "function", "async"):
            return None
        found = self.follow(f, start, depth + 1)
        return self.object(*found, depth=depth + 1) if found and found != (f, start) else None

    # -- handlers ----------------------------------------------------------
    def handler(self, f: JsFile, member: Member, depth: int = 0) -> Handler | None:
        """The function an operation's member holds, names or wraps."""
        text = f.code[member.value : member.end]
        if member.form == "method" or (member.form == "value" and _FUNCTION_RE.match(text)):
            return self.function(f, member.start, member.value, member.end)
        if member.form == "value" and text.startswith("{"):
            inner = [x for x in self.members(f, member.value) if x.name in ("resolve", "subscribe")]
            subscribe = next((x for x in inner if x.name == "subscribe"), inner[0] if inner else None)
            return self.handler(f, subscribe, depth + 1) if subscribe else None
        if member.form == "value" and re.search(r"=>|\bfunction\b", text):
            # A wrapper such as `authenticated((parent, args) => …)`.
            return self.function(f, member.start, member.value, member.end)
        if depth > _MAX_DEPTH:
            return None
        start = member.value
        call = re.match(rf"({_PATH_RE.pattern})\s*\(", text)
        wrapper = ""
        if call:
            # `guard(handler)`: the last argument that names a function is the handler.
            wrapper = f.raw[member.value : member.end]
            opening = member.value + call.end() - 1
            names = [a for a, b in f.parts(opening + 1, f.close(opening)) if _PATH_RE.fullmatch(f.code, a, b)]
            if not names:
                return None
            start = names[-1]
        found = self.follow(f, start, depth)
        if found is None:
            return None
        target, at = found
        end = expression_end(target, at)
        if not _FUNCTION_RE.match(target.code, at) and not re.search(r"=>", target.code[at:end]):
            method = _MEMBER_RE.match(target.raw, at)
            if not (method and target.code.startswith("(", method.end())) or not target.code[at:end].endswith("}"):
                return None
        begin = max(target.code.rfind("\n", 0, at) + 1, 0)
        result = self.function(target, target.trim(begin, end)[0], at, end)
        result.guards += " " + wrapper
        return result

    def function(self, f: JsFile, start: int, value: int, end: int) -> Handler:
        return Handler(f.rel, f.line(start), f.raw[value:end], _checks_identity(f, value, end))

    def resolvers(self, roots: dict[str, str]) -> dict[tuple[str, str], list[Handler]]:
        """(kind, operation) to the functions the resolver maps of the repository name for it."""
        found: dict[tuple[str, str], list[Handler]] = {}
        names = {**{kind: kind for kind in KINDS}, **roots}
        pattern = re.compile(
            rf"(?<![\w$.])(?P<name>{'|'.join(map(re.escape, names))})\s*(?::\s*|(?=[,}}]))"
            rf"|\b(?:const|let|var)\s+(?P<var>{'|'.join(map(re.escape, names))})\s*(?::[^=\n]+)?=\s*(?=\{{)"
            rf"|\bexports\.(?P<exp>{'|'.join(map(re.escape, names))})\s*=\s*"
        )
        for f in self.files.values():
            if f.rel.endswith(".d.ts"):
                continue
            for m in pattern.finditer(f.code):
                kind = names[m.group("name") or m.group("var") or m.group("exp")]
                at = m.end() if ":" in m.group() or "=" in m.group() else m.start()
                self._collect(f, at, kind, found, 0)
            for m in re.finditer(r"(?<![\w$.])rootValue\s*(?::\s*|(?=[,}]))", f.code):
                at = m.end() if ":" in m.group() else m.start()
                self._collect(f, at, None, found, 0)
        return found

    def _collect(self, f: JsFile, start: int, kind: str | None, found: dict, depth: int) -> None:
        """Add the functions of the resolver object at ``start``; the root value serves every kind."""
        obj = self.object(f, start)
        if obj is None or depth > _MAX_DEPTH:
            return
        source, opening = obj
        if ";" in source.code[opening : source.close(opening)] and not self.members(source, opening):
            return
        for member in self.members(source, opening):
            if member.form == "spread":
                self._collect(source, member.value, kind, found, depth + 1)
                continue
            handler = self.handler(source, member)
            for k in (kind,) if kind else KINDS:
                rows = found.setdefault((k, member.name), [])
                if handler and (handler.file, handler.line) not in [(h.file, h.line) for h in rows]:
                    rows.append(handler)

    # -- schemas -----------------------------------------------------------
    def schema_texts(self) -> Iterator[tuple[str, str, int]]:
        """(file, schema text, first line) of the schema texts in literals."""
        for f in self.files.values():
            if _CLIENT_RE.search(f.raw):
                continue
            for start, end in f.literals:
                text = f.raw[start:end]
                if ROOT_TYPE_RE.search(text):
                    yield f.rel, text.replace("\\n", "  ").replace("\\`", " `"), f.line(start)

    def read(self) -> tuple[list[Operation], dict[str, str]]:
        """Every operation the code defines, and the names of the types that hold them."""
        roots: dict[str, str] = {}
        texts = list(self.schema_texts())
        for _rel, text, _line in texts:
            roots.update(root_types(text))
        found = []
        for rel, text, line in texts:
            read, complete = operations(text, rel, line, roots)
            found.extend(read)
            if not complete:
                self.unread.add(rel)
        for f in self.files.values():
            found.extend(self._schema_objects(f))
            found.extend(self._decorated(f))
            if _OTHER_BUILDER_RE.search(f.raw):
                self.unread.add(f.rel)
        return found, roots

    def _schema_objects(self, f: JsFile) -> list[Operation]:
        found = []
        for m in re.finditer(rf"\bnew\s+(?:{_NAME}\.)?GraphQLSchema\s*\(\s*", f.code):
            config = self.object(f, m.end())
            roots = [x for x in self.members(*config) if x.name.capitalize() in KINDS] if config else []
            if not roots:
                self.unread.add(f.rel)
            for root in roots:
                at = root.value if root.form == "value" else root.start
                target = self._type_config(config[0], at)
                fields = target and next((x for x in self.members(*target) if x.name == "fields"), None)
                if not fields:
                    self.unread.add(f.rel)
                    continue
                found += self._fields(target[0], fields, root.name.capitalize(), 0)
        return found

    def _type_config(self, f: JsFile, start: int) -> tuple[JsFile, int] | None:
        """The configuration object of the `new GraphQLObjectType({…})` an expression gives."""
        call = re.compile(rf"new\s+(?:{_NAME}\.)?GraphQLObjectType\s*(?:<[^(]*>)?\(\s*")
        for _ in range(_MAX_DEPTH):
            m = call.match(f.code, start)
            if m:
                return self.object(f, m.end())
            following = self.follow(f, start)
            if following is None or following == (f, start):
                return None
            f, start = following
        return None

    def _fields(self, f: JsFile, member: Member, kind: str, depth: int) -> list[Operation]:
        at = {"value": member.value, "spread": member.value}.get(member.form, member.start)
        if member.form == "method":
            inner = re.compile(r"\breturn\s*\(?\s*(?=\{)").search(f.code, member.start, member.end)
            obj = (f, inner.end()) if inner else None
        else:
            obj = self.object(f, at)
        if obj is None or depth > _MAX_DEPTH:
            self.unread.add(f.rel)
            return []
        source, opening = obj
        found = []
        for x in self.members(source, opening):
            if x.form == "spread":
                found += self._fields(source, x, kind, depth + 1)
                continue
            spec = self.object(source, x.value if x.form == "value" else x.start) if x.form != "method" else None
            if spec is None:
                self.unread.add(source.rel)
                continue
            parts = {y.name: y for y in self.members(*spec)}
            args = parts.get("args")
            arg_object = args and self.object(spec[0], args.value if args.form == "value" else args.start)
            returns = parts.get("type")
            types = re.findall(_NAME, spec[0].code[returns.value : returns.end]) if returns else []
            handler = parts.get("resolve") or parts.get("subscribe")
            operation = Operation(
                kind,
                x.name,
                source.rel,
                source.line(x.start),
                args=[y.name for y in self.members(*arg_object) if y.name] if arg_object else [],
                returns=types[-1] if types else "",
            )
            attach(operation, self.handler(spec[0], handler) if handler else None)
            found.append(operation)
        return found

    def _decorated(self, f: JsFile) -> list[Operation]:
        """Operations of `@Resolver` classes (NestJS, TypeGraphQL)."""
        if not _DECORATED_RE.search(f.raw):
            return []
        found = []
        for cls in re.finditer(rf"\bclass\s+{_NAME}[^{{;]*\{{", f.code):
            before = f.code[: cls.start()]
            head = max(before.rfind("}\n"), before.rfind(";"), 0)
            if not re.search(r"@Resolver\b", before[head:]) and "@Resolver" not in before[before.rfind("\n\n") + 1 :]:
                continue
            class_guards = f.raw[head : cls.start()]
            closing, previous = f.close(cls.end() - 1), cls.end()
            i = cls.end()
            for_brackets = re.compile(r"[@({\[;]")
            while m := for_brackets.search(f.code, i, closing):
                if m.group() == ";":
                    i = previous = m.end()
                    continue
                if m.group() != "@":
                    i = f.close(m.start()) + 1
                    if m.group() == "{":
                        previous = i
                    continue
                # One run of decorators and the method they belong to.
                decorators, at = [], m.start()
                while d := _DECORATOR_RE.match(f.code, at):
                    end = f.close(d.end() - 1) + 1 if d.group(2) else d.end()
                    decorators.append((d.group(1), d.end(), end))
                    at = f.trim(end, closing)[0]
                i = max(at, m.end())
                method = re.compile(
                    rf"(?:(?:public|private|protected|static|async|override)\s+)*({_NAME})\s*(?:<[^(]*>)?\("
                ).match(f.code, at)
                kinds = [d for d in decorators if d[0] in KINDS]
                if not method or not kinds:
                    continue
                params = f.close(method.end() - 1)
                body = f.code.find("{", self._after_type(f, params + 1))
                end = f.close(body) + 1 if 0 <= body < closing else params + 1
                for kind, start, stop in kinds:
                    options = f.raw[start : stop - 1] if stop > start else ""
                    named = re.search(r"\bname\s*:\s*['\"](\w+)['\"]", options) or re.match(
                        r"\s*['\"](\w+)['\"]", options
                    )
                    signature = f.raw[method.end() : params]
                    returns = re.search(rf"=>\s*\[?\s*({_NAME})", options)
                    found.append(
                        Operation(
                            kind,
                            named.group(1) if named else method.group(1),
                            f.rel,
                            f.line(m.start()),
                            args=re.findall(r"@Args?\(\s*(?:\{[^}]*?\bname\s*:\s*)?['\"](\w+)['\"]", signature),
                            returns=returns.group(1) if returns else "",
                            guards=f"{class_guards} {f.raw[previous:end]}",
                            checks_identity=_checks_identity(f, method.start(), end),
                            module=f.rel,
                            module_line=f.line(method.start()),
                        )
                    )
                i = previous = end
        return found

    @staticmethod
    def _after_type(f: JsFile, at: int) -> int:
        """Offset after a return type, whose object type would look like the method body."""
        m = re.compile(r"\s*:\s*[\w$.]*\s*<").match(f.code, at)
        if not m:
            return at
        depth, i = 1, m.end()
        while i < len(f.code) and depth:
            depth += {"<": 1, ">": -1}.get(f.code[i], 0)
            i += 1
        return i


def expression_end(f: JsFile, start: int) -> int:
    """End of the expression, function or method that starts at ``start``."""
    i, pattern = start, re.compile(r"[,;()\[\]{}]|\n(?=\s*(?:const|let|var|export|function|class|module)\b)")
    while m := pattern.search(f.code, i):
        if m.group() not in ("(", "[", "{"):
            return m.start()
        i = f.close(m.start()) + 1
        body = m.group() == "{" and re.search(r"(?:\)|=>|\)\s*:[^{};]+)\s*$", f.code[start : m.start()])
        if body and not re.compile(r"\s*[,).]").match(f.code, i):
            return i
    return len(f.code)


def attach(operation: Operation, handler: Handler | None) -> None:
    if handler is None:
        return
    operation.module, operation.module_line = handler.file, handler.line
    operation.guards = f"{operation.guards} {handler.guards}".strip()
    operation.checks_identity = operation.checks_identity or handler.checks_identity


def _checks_identity(f: JsFile, start: int, end: int) -> bool:
    """Whether the function rejects a caller for whom the GraphQL context holds no identity.

    A lookup that finds no record, such as `if (!user) throw`, is no such check:
    a bare name counts only when the context parameter itself provides it.
    """
    opening = f.code.find("(", start, end)
    params = f.parts(opening + 1, f.close(opening)) if opening >= 0 else []
    context = f.code[slice(*params[2])] if len(params) > 2 else ""
    provided = set(re.findall(_NAME, context)) if context.startswith("{") else set()
    for m in re.compile(r"\bif\s*\(").finditer(f.code, start, end):
        close = f.close(m.end() - 1)
        condition = f.raw[m.end() : close].strip()
        if "&&" in f.code[m.end() : close] or not _NEGATED_RE.search(condition):
            continue
        bare = _BARE_CHECK_RE.match(condition)
        if not _CONTEXT_CHECK_RE.search(condition) and not (bare and bare.group(1) in provided):
            continue
        if re.compile(r"\s*\{?\s*(?:return\b|throw\b)").match(f.code, close + 1):
            return True
    return False
