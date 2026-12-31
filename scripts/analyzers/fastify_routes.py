"""analyzers/fastify_routes.py: the routes of Fastify applications (REQ-064).

Reads the short form (`app.get(…)`) and `app.route({…})` on the application and in plugins, joins
the prefixes under which plugins are registered, and reads the hooks that run before a route.
Nothing is executed; a prefix the source does not state stays unknown.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field

from analyzers.graphql_js import JsFile
from analyzers.handler_resolver import HandlerResolver
from analyzers.js_source import NAME, JsRepository
from analyzers.source_route import (
    MAX_CONTEXTS,
    MAX_DEPTH,
    UNKNOWN,
    Guards,
    SourceInventory,
    SourceRoute,
    join,
    named_guards,
    signals,
    words,
)

_VERBS = "get|post|put|patch|delete|head|options|all|route"
_GENERIC = r"(?:<(?:[^<>()]|<(?:[^<>()]|<[^<>()]*>)*>)*>\s*)?"
_PROVIDER = rf"(?:\s*\.\s*withTypeProvider\s*{_GENERIC}\(\s*\))?"
_CALL_RE = re.compile(rf"(?<![\w$.])({NAME}){_PROVIDER}\s*\.\s*({_VERBS})\s*{_GENERIC}\(")
_REGISTER_RE = re.compile(rf"(?:(?<![\w$.])({NAME})|(?<=\)))\s*\.\s*register\s*{_GENERIC}\(")
_HOOK_RE = re.compile(rf"(?<![\w$.])({NAME})\s*\.\s*addHook\s*\(")
_INSTANCE_RE = re.compile(
    rf"\b(?:const|let|var)\s+({NAME})\s*(?::[^=;]+)?=\s*(?:await\s+)?(?:(?:Fastify|fastify|buildFastify)\s*{_GENERIC}\("
    rf"|({NAME})\s*\.\s*withTypeProvider\b)"
)
_REQUIRED_RE = re.compile(rf"\b(?:const|let|var)\s+({NAME})\s*=\s*require\(\s*['\"]fastify['\"]\s*\)\s*\(")
_FUNCTION_RE = re.compile(
    rf"(?:\bfunction\s*(?P<name>{NAME})?\s*|(?P<arrow>))\(\s*(?P<param>{NAME})\s*(?::[^,(){{}}]*)?(?:,[^(){{}}]*(?:\{{[^{{}}]*\}}[^(){{}}]*)?)?\)"
    rf"\s*(?::[^{{}}=]*)?(?:=>\s*)?(?P<body>\{{)"
)
_USES_INSTANCE = rf"\s*(?:\.\s*withTypeProvider\b|\.\s*(?:{_VERBS}|register|addHook)\s*[(<])"
_HOOKS = ("onRequest", "preParsing", "preValidation", "preHandler")
_CHECKS = {"verify", "authenticate", "require", "ensure", "check", "protect", "assert", "validate", "authorize", "auth"}


@dataclass(eq=False)
class _Scope:
    """A plugin function, or a whole file for the application itself."""

    file: JsFile
    name: str | None
    start: int
    end: int
    instances: set[str]
    hooks: Guards = Guards()
    #: (scope that registers it, prefix)
    parents: list[tuple[_Scope, str]] = field(default_factory=list)


class _Fastify:
    def __init__(self, js: JsRepository, resolver: HandlerResolver) -> None:
        self.js, self.resolver, self.found = js, resolver, SourceInventory()
        self.scopes: dict[str, list[_Scope]] = {}
        self.local: dict[int, str] = {}

    def read(self) -> SourceInventory:
        for rel, text in self.js.texts.items():
            if re.search(rf"\.\s*(?:{_VERBS}|register|addHook)\s*[(<]", text):
                self._scopes(self.js.file(rel))
        for scopes in list(self.scopes.values()):
            for f in {scope.file.rel: scope.file for scope in scopes}.values():
                self._registrations(f)
        for scopes in self.scopes.values():
            f = scopes[0].file
            self._hooks(f)
        for scopes in self.scopes.values():
            self._routes(scopes[0].file)
        return self.found

    def _scopes(self, f: JsFile) -> None:
        own = {m.group(1) for m in _INSTANCE_RE.finditer(f.code) if not m.group(2)}
        own |= {m.group(1) for m in _REQUIRED_RE.finditer(f.raw) if f.code[m.start()] == m.group()[0]}
        found = []
        for m in _FUNCTION_RE.finditer(f.code):
            opening = m.start("body")
            closing = f.close(opening)
            param = m.group("param")
            if not re.search(rf"(?<![\w$.]){re.escape(param)}{_USES_INSTANCE}", f.code[opening:closing]):
                continue
            name = m.group("name")
            if name is None:
                before = re.search(
                    rf"\b(?:const|let|var)\s+({NAME})\s*(?::[^=]+)?=\s*(?:async\s*)?$", f.code[: m.start()]
                )
                name = before.group(1) if before else None
            found.append(_Scope(f, name, opening, closing, {param}))
        if not own and "fastify" not in f.raw.lower() and not found:
            return
        root = _Scope(f, None, -1, len(f.code), own)
        scopes = [root, *found]
        for m in _INSTANCE_RE.finditer(f.code):
            holder = self._at(scopes, m.start())
            if m.group(2) and m.group(2) in holder.instances:
                holder.instances.add(m.group(1))
        self.scopes[f.rel] = scopes

    @staticmethod
    def _at(scopes: list[_Scope], offset: int) -> _Scope:
        return max((s for s in scopes if s.start <= offset < s.end), key=lambda s: s.start)

    def _holder(self, f: JsFile, name: str | None, offset: int) -> _Scope | None:
        """The scope whose instance a name is at an offset."""
        around = sorted((s for s in self.scopes[f.rel] if s.start <= offset < s.end), key=lambda s: -s.start)
        return next((s for s in around if name in s.instances), None)

    # -- plugins -------------------------------------------------------------
    def _registrations(self, f: JsFile) -> None:
        last: _Scope | None = None
        for m in _REGISTER_RE.finditer(f.code):
            holder = self._holder(f, m.group(1), m.start()) if m.group(1) else last
            last = holder
            if holder is None:
                continue
            opening = m.end() - 1
            parts = f.parts(m.end(), f.close(opening))
            if not parts:
                continue
            prefix = self._prefix(f, parts[1]) if len(parts) > 1 else ""
            for target in self._plugins(f, parts[0]):
                if target is not holder:
                    target.parents.append((holder, prefix))
            if "autoload" in f.code[slice(*parts[0])].lower() and len(parts) > 1:
                self._autoload(f, parts[1], holder)

    def _prefix(self, f: JsFile, part: tuple[int, int]) -> str:
        if not f.code.startswith("{", part[0]):
            return ""
        m = re.compile(r"\bprefix\s*:\s*").search(f.code, *part)
        if not m:
            return UNKNOWN if re.search(r"[{,]\s*prefix\s*[,}]", f.code[slice(*part)]) else ""
        spans = [p for p in f.parts(part[0] + 1, part[1] - 1) if p[0] <= m.start() < p[1]]
        value = self.js.text(f, m.end(), spans[0][1]) if spans else None
        return UNKNOWN if value is None else value

    def _plugins(self, f: JsFile, part: tuple[int, int]) -> list[_Scope]:
        """The plugin functions an argument of `register` stands for."""
        inside = [s for s in self.scopes[f.rel] if part[0] <= s.start < part[1]]
        if inside:
            return inside[:1]
        text = f.raw[slice(*part)]
        module = re.search(r"\b(?:import|require)\s*\(\s*['\"]([^'\"]+)['\"]", text)
        if module:
            return self._exported(self.resolver._module(f.rel, module.group(1)), None)
        name = re.match(NAME, text)
        if not name or name.group() in ("async", "function"):
            return []
        local = [s for s in self.scopes[f.rel] if s.name == name.group()]
        if local:
            return local[:1]
        source = self.resolver._js_imports(f.rel).get(name.group())
        if not source:
            return []
        exported = source[1] if source[1] not in ("*", "default") else None
        member = re.match(rf"{NAME}\.({NAME})", text)
        return self._exported(self.resolver._module(f.rel, source[0]), member.group(1) if member else exported)

    def _exported(self, rel: str | None, name: str | None) -> list[_Scope]:
        scopes = self.scopes.get(rel or "", [])[1:]
        if name:
            return [s for s in scopes if s.name == name][:1]
        outer = [s for s in scopes if not any(o is not s and o.start < s.start < o.end for o in scopes)]
        if len(outer) > 1:
            code = outer[0].file.code
            default = re.search(rf"\bexport\s+default\s+(?:\w+\(\s*)?({NAME})|\bmodule\.exports\s*=\s*({NAME})", code)
            named = [s for s in outer if default and s.name in default.groups()]
            return named[:1] or [s for s in outer if re.search(r"(?:default|exports\s*=)[^;{}]*$", code[: s.start])][:1]
        return outer

    def _autoload(self, f: JsFile, part: tuple[int, int], holder: _Scope) -> None:
        """`@fastify/autoload`: every file below a directory is a plugin, with the folders as prefix."""
        options = f.raw[slice(*part)]
        m = re.search(r"\bdir\s*:\s*[^,}]*?(?:join|resolve)\s*\(([^)]*)\)", options)
        folder = "/".join(re.findall(r"['\"]([^'\"]+)['\"]", m.group(1))) if m else ""
        if not folder:
            self.found.unread.add(f.rel)
            return
        base = posixpath.normpath(posixpath.join(posixpath.dirname(f.rel), folder))
        shared = re.search(r"\bprefix\s*:\s*['\"]([^'\"]*)['\"]", options)
        for rel in self.scopes:
            if rel.startswith(base + "/"):
                parts = posixpath.dirname(rel[len(base) + 1 :]).split("/")
                folders = [re.sub(r"^_", ":", p) if "routeParams" in options else p for p in parts if p]
                for target in self._exported(rel, None):
                    target.parents.append((holder, join(shared.group(1) if shared else "", *folders)))

    # -- access checks ---------------------------------------------------------
    @staticmethod
    def _checks(f: JsFile, start: int, end: int) -> Guards:
        """The guards that a hook names, or that an inline hook calls."""
        code = f.code[start:end]
        if "=>" in code or re.search(r"\bfunction\b", code):
            calls = [m.group(1) for m in re.finditer(rf"({NAME})\s*\(", code)]
            return named_guards(name for name in calls if words(name) & _CHECKS)[0]
        return named_guards(name for name in re.findall(rf"(?<!\bnew ){NAME}(?!\s*\.)", code) if name not in _HOOKS)[0]

    def _hooks(self, f: JsFile) -> None:
        for m in _HOOK_RE.finditer(f.code):
            holder = self._holder(f, m.group(1), m.start())
            parts = f.parts(m.end(), f.close(m.end() - 1))
            if holder and len(parts) > 1 and f.raw[slice(*parts[0])].strip("'\"`") in _HOOKS:
                guards = self._checks(f, *parts[1])
                # A hook that looks at the URL lets some requests through.
                if not re.search(r"\b(?:url|routerPath|routeOptions|publicRoutes)\b", f.code[slice(*parts[1])]):
                    holder.hooks |= guards

    def _contexts(self, scope: _Scope, seen: tuple = ()) -> list[tuple[str, Guards]]:
        if scope in seen or len(seen) > MAX_DEPTH:
            return []
        found = [
            (join(outer, prefix), guards | scope.hooks)
            for parent, prefix in scope.parents
            for outer, guards in self._contexts(parent, (*seen, scope))
        ]
        if found or scope.parents:
            return found[:MAX_CONTEXTS]
        # A plugin written into another function runs there.
        around = [
            s for s in self.scopes[scope.file.rel] if s.start < scope.start and scope.end <= s.end and s.start >= 0
        ]
        inherited = max(around, key=lambda s: s.start).hooks if around else Guards()
        return [("", scope.hooks | inherited)]

    # -- routes ------------------------------------------------------------------
    def _routes(self, f: JsFile) -> None:
        for m in _CALL_RE.finditer(f.code):
            holder = self._holder(f, m.group(1), m.start())
            if holder is None or not self._is_fastify(holder):
                continue
            parts = f.parts(m.end(), f.close(m.end() - 1))
            if m.group(2) == "route":
                self._full(f, m.start(), parts, holder)
            elif len(parts) > 1:
                value = self.js.text(f, *parts[0])
                if value is None and f.code[parts[0][0]] in "{(":
                    continue
                options = parts[1] if len(parts) > 2 and f.code.startswith("{", parts[1][0]) else None
                self._add(f, m.start(), holder, [m.group(2).upper()], [value], options, parts[-1])

    def _is_fastify(self, scope: _Scope, seen: tuple = ()) -> bool:
        if "fastify" in scope.file.raw.lower():
            return True
        return any(self._is_fastify(p, (*seen, scope)) for p, _prefix in scope.parents if p not in seen)

    def _full(self, f: JsFile, at: int, parts: list[tuple[int, int]], holder: _Scope) -> None:
        if len(parts) != 1 or not f.code.startswith("{", parts[0][0]):
            return
        options = {}
        for start, end in f.parts(parts[0][0] + 1, parts[0][1] - 1):
            if named := re.compile(rf"['\"]?({NAME})['\"]?\s*:").match(f.raw, start, end):
                options[named.group(1)] = f.trim(named.end(), end)
            elif named := re.compile(rf"(?:async\s+)?({NAME})\s*(\(|$)").match(f.code, start, end):
                options[named.group(1)] = (start, end)
        url = options.get("url") or options.get("path")
        if url is None:
            return
        verbs = self.js.texts_of(f, *options["method"]) if "method" in options else ["GET"]
        self._add(
            f,
            at,
            holder,
            [v.upper() for v in verbs or ["UNKNOWN"]],
            [self.js.text(f, *url)],
            parts[0],
            options.get("handler"),
        )

    def _add(
        self,
        f: JsFile,
        at: int,
        holder: _Scope,
        verbs: list[str],
        paths: list[str | None],
        options: tuple[int, int] | None,
        handler: tuple[int, int] | None,
    ) -> None:
        own, lines = Guards(), []
        if options:
            for m in re.compile(rf"\b(?:{'|'.join(_HOOKS)})\s*[:(]\s*").finditer(f.code, *options):
                around = [p for p in f.parts(options[0] + 1, options[1] - 1) if p[0] <= m.start() < p[1]]
                guards = self._checks(f, m.end(), around[0][1] if around else m.end())
                if guards != Guards():
                    own |= guards
                    lines.append(f.line(m.start()))
        module, line = f.rel, f.line(at)
        module_line = f.line(handler[0]) if handler else line
        name = f.code[slice(*handler)] if handler else ""
        if re.fullmatch(NAME, name) and (site := self.resolver.definition_site(f.rel, name)):
            module, module_line = site
        known = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ALL"}
        for prefix, around_guards in dict.fromkeys(self._contexts(holder)):
            authn, authz = signals(own, "middleware_present", around_guards)
            for path in paths:
                for verb in verbs:
                    route = SourceRoute(
                        verb if verb in known else "UNKNOWN",
                        join(prefix, UNKNOWN if path is None else path),
                        "fastify",
                        f.rel,
                        line,
                        module,
                        module_line,
                        authn,
                        authz,
                        guard_lines=sorted(set(lines)),
                    )
                    self.local[id(route)] = path or UNKNOWN
                    self.found.add(route)


def fastify_routes(js: JsRepository, resolver: HandlerResolver) -> tuple[SourceInventory, dict[int, str]]:
    """The routes, and by ``id`` of a route its path as the registration writes it."""
    if not any("fastify" in text.lower() for text in js.texts.values()):
        return SourceInventory(), {}
    fastify = _Fastify(js, resolver)
    return fastify.read(), fastify.local
