"""analyzers/next_routes.py: the entry points of Next.js applications (REQ-064).

Next.js takes the path of an entry point from its file: `app/**/route.ts` exports one function per
HTTP method, `pages/api/**` one function for all of them, and a file or function marked
`'use server'` can be called from the browser. The checks for a signed-in caller are read in the
function itself, in a function around it, and in the middleware with its `matcher`. They are
signals, never proof. Nothing is executed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from analyzers.graphql_js import JsFile, expression_end
from analyzers.handler_resolver import HandlerResolver
from analyzers.js_source import NAME, JsRepository, declaration_end
from analyzers.source_route import UNKNOWN, Guards, SourceInventory, SourceRoute, join, named_guards, words

_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
_EXT = r"\.(?:[cm]?[jt]s|[jt]sx)$"
_ROUTE_FILE_RE = re.compile(rf"(?:^|/)app/(?:.*/)?route{_EXT}")
_PAGES_API_RE = re.compile(rf"(?:^|/)pages/api/.+{_EXT}")
_MIDDLEWARE_RE = re.compile(rf"(?:^|/)(?:middleware|proxy){_EXT}")
_CONFIG_RE = re.compile(rf"(?:^|/)next\.config{_EXT}")
_NEXT_IMPORT_RE = re.compile(r"""(?:from\s*|require\(\s*)['"]next(?:-auth)?(?:/[^'"]*)?['"]""")
_USE_SERVER_RE = re.compile(r"""\A\s*(?:['"]use strict['"]\s*;?\s*)?['"]use server['"]""")
_INLINE_SERVER_RE = re.compile(r"""\{\s*['"]use server['"]""")
_OBJECT_ID_RE = re.compile(r"(?i)^id$|_id$|Id$|ID$|uuid|slug|Key$")
# `const session = await auth()`, `const { user } = await getUser(req)`.
_SESSION_RE = re.compile(
    rf"\b(?:const|let|var)\s+(?P<bound>\{{[^{{}}=]*(?:\{{[^{{}}]*\}}[^{{}}=]*)*\}}|{NAME})\s*(?::[^=;]+)?=\s*"
    rf"(?:await\s+)?\(?\s*(?:await\s+)?(?P<call>{NAME}(?:\s*\.\s*{NAME}(?:\(\s*\))?)*)\s*\("
)
_STATEMENT_CALL_RE = re.compile(
    rf"(?:^|[;{{}}\n])[ \t]*(?:const\s+[^=;\n]+=\s*)?await\s+(?P<call>{NAME}(?:\s*\.\s*{NAME})*)\s*\("
)
_REQUIRES = {"require", "requires", "ensure", "assert", "enforce", "protect", "must", "verify", "validate"}
_IDENTITY = {"session", "auth", "authenticated", "user", "login", "logged", "token", "jwt", "signed"}
_REJECTS = r"\s*\{?\s*(?:return\b|throw\b|redirect\s*\(|unauthorized\s*\(|notFound\s*\(|(?:await\s+)?res\s*\.)"
_ROLE_RE = re.compile(r"(?i)\brole|permission|isAdmin|\bscopes?\b|\bcan\s*\(")
_WRAPPER_RE = re.compile(rf"\s*({NAME}(?:\.{NAME})*)\s*(?:<[^()]*>)?\(")


@dataclass
class _Program:
    """One Next.js application: its directory and what applies to all its paths."""

    base: str = ""
    middleware: JsFile | None = None


class _Next:
    def __init__(self, js: JsRepository, resolver: HandlerResolver, roots: set[str]) -> None:
        self.js, self.resolver, self.found = js, resolver, SourceInventory()
        self.programs: dict[str, _Program] = {}
        # A directory that holds a package manifest or a Next.js configuration starts an application.
        self.roots = roots | {rel.rpartition("/")[0] for rel in js.texts if _CONFIG_RE.search(rel)}

    def read(self) -> SourceInventory:
        used = any(_CONFIG_RE.search(rel) or _NEXT_IMPORT_RE.search(text) for rel, text in self.js.texts.items())
        for rel in self.js.texts:
            if _CONFIG_RE.search(rel):
                self._base_path(rel)
            elif _MIDDLEWARE_RE.search(rel) and used:
                directory = rel.rpartition("/")[0]
                self._program(directory.removesuffix("src").rstrip("/")).middleware = self.js.file(rel)
        for rel, text in self.js.texts.items():
            if _ROUTE_FILE_RE.search(rel):
                self._route_file(rel)
            elif used and _PAGES_API_RE.search(rel) and not rel.endswith(".d.ts"):
                self._api_page(rel)
            if used and "use server" in text:
                self._actions(rel)
        return self.found

    def _program(self, directory: str) -> _Program:
        return self.programs.setdefault(directory, _Program())

    def _base_path(self, rel: str) -> None:
        f = self.js.file(rel)
        if m := re.search(r"\bbasePath\s*:\s*", f.code):
            end = f.parts(m.end(), expression_end(f, m.end()))
            value = self.js.text(f, *end[0]) if end else None
            self._program(rel.rpartition("/")[0]).base = UNKNOWN if value is None else value

    def _place(self, rel: str, segment: str) -> tuple[_Program, list[str]]:
        """The application and the path parts below its `app` or `pages` directory."""
        parts = rel.split("/")
        places = [i for i, part in enumerate(parts[:-1]) if part == segment]
        starts = {i: "/".join(parts[: i - 1] if i and parts[i - 1] == "src" else parts[:i]) for i in places}
        at = next((i for i in places if starts[i] in self.roots), places[0])
        return self.programs.get(starts[at], _Program()), parts[at + 1 :]

    @staticmethod
    def _path(parts: list[str]) -> str:
        shown = []
        for part in parts:
            if part.startswith("@") or (part.startswith("(") and part.endswith(")")):
                continue  # A slot and a group do not show in the URL.
            m = re.fullmatch(r"\[?\[(?:\.\.\.)?([^\[\]]+)\]\]?", part)
            shown.append("{" + re.sub(r"\W", "_", m.group(1)) + "}" if m else part)
        return join(*shown)

    # -- entry points --------------------------------------------------------
    def _route_file(self, rel: str) -> None:
        program, parts = self._place(rel, "app")
        if any(part.startswith("_") for part in parts[:-1]):
            return
        f = self.js.file(rel)
        path = join(program.base, self._path(parts[:-1]))
        exported = self._exports(f)
        for method in _METHODS:
            if method in exported:
                at, local = exported[method]
                self._add(f, program, method, path, at, local)
        if re.search(r"\bexport\s*\*\s*from\b", f.code):
            self.found.unread.add(rel)

    def _api_page(self, rel: str) -> None:
        program, parts = self._place(rel, "pages")
        f = self.js.file(rel)
        exported = self._exports(f).get("default")
        if exported is None:
            return
        name = re.sub(_EXT, "", parts[-1])
        path = join(program.base, self._path([*parts[:-1], *([] if name == "index" else [name])]))
        compared = set(re.findall(r"\bmethod\s*[!=]==?\s*['\"]([A-Z]+)['\"]", f.raw))
        if re.search(r"\bswitch\s*\([^)]*\bmethod\b", f.code):
            compared |= set(re.findall(r"\bcase\s+['\"]([A-Z]+)['\"]", f.raw))
        for method in [m for m in _METHODS if m in compared and m != "OPTIONS"] or ["ANY"]:
            self._add(f, program, method, path, *exported)

    def _actions(self, rel: str) -> None:
        f = self.js.file(rel)
        if _USE_SERVER_RE.match(re.sub(r"\A(?:\s|//[^\n]*\n|/\*[\s\S]*?\*/)*", "", f.raw)):
            for name, (at, local) in self._exports(f).items():
                self._action(f, name, at, local)
            return
        for m in _INLINE_SERVER_RE.finditer(f.raw):
            if f.code[m.start()] != "{":
                continue
            # Only a function whose body opens here is the action, never the component around it.
            head = re.search(
                rf"(?:\bfunction\s*({NAME})?|\b(?:const|let)\s+({NAME})\s*=\s*(?:async\s*)?|\basync\s*)"
                r"\s*\((?:[^()]|\([^()]*\))*\)\s*(?::[^{}()]*)?(?:=>\s*)?$",
                f.code[max(0, m.start() - 600) : m.start()],
            )
            if head:
                name = head.group(1) or head.group(2)
                at = max(0, m.start() - 600) + head.start()
                self._action(f, name or "(inline)", at if name else f.code.rfind("\n", 0, at) + 1, name)

    def _action(self, f: JsFile, name: str, at: int, local: str | None) -> None:
        target, start, end = self._handler(f, at, local)
        parameters = re.search(r"\(", target.code[start:end])
        signature = ""
        if parameters:
            opening = start + parameters.start()
            signature = target.code[opening : target.close(opening)]
        route = self._route(f, "POST", f"Server Action {name}", at, target, start)
        if any(_OBJECT_ID_RE.search(word) for word in re.findall(NAME, signature)):
            route.notes.append("object-id argument")
        self._checks(route, f, at, target, start, end)
        self.found.add(route)

    def _add(self, f: JsFile, program: _Program, method: str, path: str, at: int, local: str | None) -> None:
        target, start, end = self._handler(f, at, local)
        route = self._route(f, method, path, at, target, start)
        self._checks(route, f, at, target, start, end)
        self._through_middleware(route, program)
        self.found.add(route)

    @staticmethod
    def _route(f: JsFile, method: str, path: str, at: int, target: JsFile, start: int) -> SourceRoute:
        line = f.line(f.trim(at, len(f.code))[0])
        module = target.line(target.trim(start, len(target.code))[0])
        return SourceRoute(method, path, "nextjs", f.rel, line, target.rel, module)

    def _exports(self, f: JsFile) -> dict[str, tuple[int, str | None]]:
        """Exported name → offset of the export and the local name it stands for."""
        found: dict[str, tuple[int, str | None]] = {}
        for m in re.finditer(rf"\bexport\s+(?:async\s+)?function\s*\*?\s*({NAME})", f.code):
            found[m.group(1)] = (m.start(), None)
        for m in re.finditer(rf"\bexport\s+(?:const|let|var)\s+({NAME})\s*(?::[^=]+)?=", f.code):
            found[m.group(1)] = (m.start(), None)
        for m in re.finditer(r"\bexport\s+(?:const|let|var)\s+\{([^{}]*)\}\s*=", f.code):
            for part in m.group(1).split(","):
                if name := re.findall(NAME, part):
                    found[name[-1]] = (m.start(), None)
        for m in re.finditer(r"\bexport\s+(?!type\b)\{([^{}]*)\}", f.code):
            for part in m.group(1).split(","):
                names = re.findall(NAME, part)
                if names and names[0] != "type":
                    found[names[-1]] = (m.start(), names[0])
        for m in re.finditer(rf"\bexport\s+default\s+(?:(async\s+)?function\b|({NAME})\s*(?=[;\n]|\Z))?", f.code):
            found["default"] = (m.start(), m.group(2) if m.group(2) not in ("async", "class") else None)
        return found

    def _handler(self, f: JsFile, at: int, local: str | None) -> tuple[JsFile, int, int]:
        """(file, start, end) of the function an export stands for, else the export itself."""
        if local is None:
            # `export const GET = handler` or `= withAuth(handler)`.
            value = re.compile(rf"export\s+(?:const|let|var)\s+{NAME}\s*(?::[^=]+)?=\s*|export\s+default\s+").match(
                f.code, at
            )
            text = f.code[value.end() :] if value else ""
            names = re.match(rf"({NAME})\s*(?:[;\n]|\Z)", text)
            if value and not names and (call := _WRAPPER_RE.match(text)) and call.group(1) not in ("async", "function"):
                opening = value.end() + call.end() - 1
                parts = [f.code[slice(*part)] for part in f.parts(opening + 1, f.close(opening))]
                named = [part for part in parts if re.fullmatch(NAME, part)]
                names = re.match(rf"({NAME})", named[-1]) if named and not any("=>" in part for part in parts) else None
            local = names.group(1) if names else None
        if local:
            own = re.search(
                rf"(?:\bexport\s+)?(?:\basync\s+)?\bfunction\s*\*?\s*{re.escape(local)}\b"
                rf"|(?:\bexport\s+)?\b(?:const|let|var)\s+{re.escape(local)}\s*(?::[^=]+)?=",
                f.code,
            )
            if own:
                return f, own.start(), declaration_end(f, own.start())
            site = self.resolver.definition_site(f.rel, local)
            if site and site[0] in self.js.texts:
                target = self.js.file(site[0])
                start = sum(len(row) + 1 for row in target.raw.split("\n")[: site[1] - 1])
                return target, start, declaration_end(target, start)
        return f, at, declaration_end(f, at)

    # -- checks for a signed-in caller ---------------------------------------
    def _checks(self, route: SourceRoute, f: JsFile, at: int, target: JsFile, start: int, end: int) -> None:
        wrappers = []
        for source, offset in {(f.rel, at): (f, at), (target.rel, start): (target, start)}.values():
            head = re.compile(rf"\s*export\s+default\s+|\s*(?:export\s+)?(?:const|let|var)\s+{NAME}[^=]*=\s*").match(
                source.code, offset
            )
            i = head.end() if head else len(source.code)
            while (call := _WRAPPER_RE.match(source.code, i)) and call.group(1) not in ("async", "function"):
                wrappers.append(call.group(1))
                i = call.end()
        around, _ = named_guards(wrappers)
        inside = _session_checks(target, start, end)
        if around.authn or inside.authn:
            route.authn = "middleware_present" if around.authn else "present"
        if around.authz or inside.authz:
            route.authz = "middleware_present" if around.authz else "present"

    def _through_middleware(self, route: SourceRoute, program: _Program) -> None:
        f = program.middleware
        if f is None or route.authn != "unknown":
            return
        checks = any(words(name) & (_IDENTITY | {"clerk"}) for name in re.findall(rf"\b({NAME})\s*\(", f.code))
        covered = self._covers(f, route.path.removeprefix(program.base.rstrip("/")) or "/")
        if not checks or covered is False:
            return
        # With a condition on the path, the source shows a check but not for which routes.
        by_path = re.search(r"\bpathname\b|\bcreateRouteMatcher\b|\bnextUrl\s*\.\s*href\b", f.code)
        if covered and not by_path:
            route.authn = "middleware_present"
        else:
            route.notes.append(f"{f.rel} may check the sign-in")

    def _covers(self, f: JsFile, path: str) -> bool | None:
        """Whether the middleware runs for a path; None when its `matcher` is not read."""
        m = re.search(r"\bmatcher\s*:\s*", f.code)
        if not m:
            return True
        end = f.parts(m.end(), expression_end(f, m.end()))
        patterns = self.js.texts_of(f, *end[0]) if end else None
        if patterns is None:
            return None
        found = [_matches(pattern, path) for pattern in patterns]
        return True if True in found else None if None in found else False


def _matches(pattern: str, path: str) -> bool | None:
    """Whether a `matcher` pattern covers a path; None for a pattern with an expression of its own."""
    without = re.fullmatch(r"/\(\(\?!([^()]*)\)\.\*\)", pattern)
    if without:
        first = path.strip("/")
        return not any(first.startswith(part.strip("/^").replace("\\", "")) for part in without.group(1).split("|"))
    if re.search(r"[()\\]", pattern):
        return None
    wanted, given = pattern.strip("/").split("/"), path.strip("/").split("/")
    for i, part in enumerate(wanted):
        if part.startswith(":") and part[-1] in "*+":
            return True if part[-1] == "*" else len(given) > i
        if i >= len(given) or (not part.startswith(":") and part != given[i]):
            return False
    return len(wanted) == len(given)


def _session_checks(f: JsFile, start: int, end: int) -> Guards:
    """A session lookup whose missing result ends the function, or a call that by its name requires one."""
    code, found = f.code[start:end], Guards()
    for m in _STATEMENT_CALL_RE.finditer(code):
        last = words(m.group("call").rsplit(".", 1)[-1])
        if (last & _REQUIRES and (last | words(m.group("call"))) & _IDENTITY) or last == {"protect"}:
            found |= Guards(True, bool(named_guards([m.group("call")])[0].authz))
        elif last & _REQUIRES and named_guards([m.group("call").rsplit(".", 1)[-1]])[0].authz:
            found |= Guards(True, True)
    for m in _SESSION_RE.finditer(code):
        call = re.sub(r"[\s()]", "", m.group("call"))
        if not words(call) & _IDENTITY or re.search(r"\b(?:prisma|db)\b", call):
            continue
        for name in re.findall(NAME, m.group("bound")):
            for check in re.finditer(rf"\bif\s*\((?=[^\n]*(?<![\w$.]){re.escape(name)}\b)", code[m.end() :]):
                opening = start + m.end() + check.end() - 1
                close = f.close(opening)
                condition = f.raw[opening + 1 : close]
                rejects = re.compile(_REJECTS).match(f.code, close + 1)
                missing = re.search(
                    rf"!\s*\(?\s*{re.escape(name)}\b|(?<![\w$.]){re.escape(name)}[\w$.?]*\s*(?:===?\s*(?:null|undefined)|!==?)",
                    condition,
                )
                if rejects and missing and "&&" not in condition:
                    found |= Guards(True, bool(_ROLE_RE.search(condition)))
    return found


def next_routes(js: JsRepository, resolver: HandlerResolver, roots: set[str]) -> SourceInventory:
    return _Next(js, resolver, roots).read()
