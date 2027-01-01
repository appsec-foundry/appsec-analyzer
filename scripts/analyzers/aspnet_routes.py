"""analyzers/aspnet_routes.py: the routes of ASP.NET Core in C# (REQ-064).

Reads controllers with attribute and conventional routes, minimal APIs with their groups, SignalR
hubs and Razor Pages, together with the access rules on the method, on the class, on the group and
for the whole application. Nothing is executed; a path the source does not state stays unknown.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field

from analyzers.source_route import (
    MAX_DEPTH,
    UNKNOWN,
    UNKNOWN_GUARD,
    Guards,
    SourceInventory,
    SourceRoute,
    join,
    named_guards,
    signals,
)

_LEX_RE = re.compile(
    r"//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)"
    r"|(?P<string>\$*\"\"\"[\s\S]*?(?:\"\"\"|\Z)|(?:\$@|@\$|@)\"(?:[^\"]|\"\")*\"?|\$?\"(?:[^\"\\\n]|\\.)*\"?"
    r"|'(?:[^'\\\n]|\\.)+')"
)
_CLASS_RE = re.compile(
    r"\b(?P<modifiers>(?:(?:public|internal|private|protected|abstract|sealed|static|partial|file)\s+){0,8})"
    r"(?:class|record)\s+(?P<name>\w+)(?P<head>[^{;]{0,2000})\{"
)
_METHOD_RE = re.compile(
    r"public\s+(?P<modifiers>(?:(?:async|virtual|override|static|new|sealed|abstract|partial)\s+){0,6})"
    r"[\w.<>\[\]?,() ]{1,200}?\s+(?P<name>\w+)\s*(?:<[^<>()]*>)?\s*\("
)
_VERBS = {f"Http{name}": name.upper() for name in ("Get", "Post", "Put", "Patch", "Delete", "Head", "Options")}
_MAP_RE = re.compile(r"(?<![\w.])(?P<obj>\w+)\s*(?:!\s*)?(?=\.\s*(?:Map[A-Z]\w*|RequireAuthorization)\s*[(<])")
_LINK_RE = re.compile(r"\s*!?\s*\.\s*(?P<name>\w+)\s*(?:<(?P<type>[^()<>]*(?:<[^<>]*>)?)>)?\s*(?P<open>\()")
_BUILDERS = {"app", "endpoints", "builder", "routes", "group", "webApplication"}
_HTTP_MAPS = {"MapGet": "GET", "MapPost": "POST", "MapPut": "PUT", "MapPatch": "PATCH", "MapDelete": "DELETE"}
_HTTP_MAPS |= {"MapMethods": "ANY", "Map": "ANY", "MapHub": "ANY"}
_PROGRAM_RE = re.compile(r"\bWebApplication\s*\.\s*Create|\bUseStartup\b|\bIApplicationBuilder\b|\bConfigureWebHost")
_PAGE_RE = re.compile(r"^(?:(?P<root>.*?)/)?(?:Areas/(?P<area>[^/]+)/)?Pages/(?P<page>.+)\.cshtml\.cs$")
_PAGE_HANDLER_RE = re.compile(r"^On(Get|Post|Put|Patch|Delete)(\w*?)(?:Async)?$")
_DEFAULT_PATTERN = "{controller=Home}/{action=Index}/{id?}"


@dataclass
class Attribute:
    name: str
    args: str
    line: int


@dataclass
class _Member:
    name: str
    line: int
    parameters: str
    modifiers: str
    attributes: list[Attribute]


@dataclass
class _Class:
    file: _File
    name: str
    modifiers: str
    bases: list[str]
    attributes: list[Attribute]
    start: int
    end: int
    members: list[_Member] = field(default_factory=list)


class _File:
    def __init__(self, rel: str, raw: str) -> None:
        self.rel = rel
        out, last = [], 0
        without = []
        for m in _LEX_RE.finditer(raw):
            blank = re.sub(r"[^\n]", " ", m.group())
            out += [raw[last : m.start()], blank]
            without += [raw[last : m.start()], m.group() if m.group("string") else blank]
            last = m.end()
        #: Same offsets as the source: without comments, and also without strings.
        self.raw = "".join(without) + raw[last:]
        self.code = "".join(out) + raw[last:]

    def line(self, offset: int) -> int:
        return self.code.count("\n", 0, offset) + 1

    def close(self, opening: int) -> int:
        depth = 0
        for m in re.compile(r"[()\[\]{}]").finditer(self.code, opening):
            depth += 1 if m.group() in "([{" else -1
            if depth == 0:
                return m.start()
        return len(self.code)

    def parts(self, start: int, end: int) -> list[str]:
        """The comma-separated arguments between two offsets, as written."""
        found, at, i = [], start, start
        pattern = re.compile(r"[,()\[\]{}]")
        while m := pattern.search(self.code, i, end):
            if m.group() == ",":
                found.append(self.raw[at : m.start()])
                at = i = m.end()
            else:
                i = min(self.close(m.start()) + 1, end) if m.group() in "([{" else m.end()
        return [part for text in [*found, self.raw[at:end]] if (part := text.strip())]

    def attributes(self, at: int, limit: int) -> tuple[list[Attribute], int]:
        """The run of `[…]` at ``at`` and the offset after it."""
        found = []
        space = re.compile(r"\s*")
        while (at := space.match(self.code, at).end()) < limit and self.code[at] == "[":
            end = self.close(at)
            for part in self.parts(at + 1, end):
                if m := re.match(r"(?:\w+\s*:\s*)?([\w.]+)\s*(?:\(([\s\S]*)\))?$", part):
                    name = m.group(1).rsplit(".", 1)[-1].removesuffix("Attribute")
                    found.append(Attribute(name, m.group(2) or "", self.line(at)))
            at = end + 1
        return found, at


def _attribute_run(f: _File, start: int, floor: int) -> list[Attribute]:
    """The attributes directly before a declaration."""
    at = start
    while True:
        before = f.code[floor:at].rstrip()
        if not before.endswith("]"):
            break
        depth, i = 0, floor + len(before) - 1
        while i >= floor:
            depth += {"]": 1, "[": -1}.get(f.code[i], 0)
            if depth == 0:
                break
            i -= 1
        if i < floor:
            break
        at = i
    return f.attributes(at, start)[0] if at < start else []


@dataclass
class _Program:
    """Settings that apply to every route of one application."""

    guards: Guards = Guards()
    controllers: Guards = Guards()
    patterns: list[str] = field(default_factory=list)
    folders: list[tuple[str, bool]] = field(default_factory=list)
    base: str = ""


@dataclass
class _Context:
    prefix: str = ""
    guards: Guards = Guards()
    public: bool = False


class _AspNet:
    def __init__(self, texts: Mapping[str, str], projects: set[str], pages: Mapping[str, str]) -> None:
        self.files = {rel: _File(rel, text) for rel, text in texts.items() if _RELEVANT_RE.search(text)}
        self.texts, self.projects, self.pages = texts, projects, pages
        self.found = SourceInventory()
        self.classes: dict[str, list[_Class]] = {}
        self._constants: dict[str, str | None] = {}
        for f in self.files.values():
            for cls in self._read_classes(f):
                self.classes.setdefault(cls.name, []).append(cls)
        self.programs = self._programs()
        self.extensions = self._extensions()

    @staticmethod
    def _read_classes(f: _File) -> Iterator[_Class]:
        for m in _CLASS_RE.finditer(f.code):
            opening = m.end() - 1
            closing = f.close(opening)
            head = m.group("head")
            head = re.sub(r"<[^<>]*(?:<[^<>]*>[^<>]*)*>|\([^()]*\)", "", head.split(" where ")[0])
            bases = [b.strip().rsplit(".", 1)[-1] for b in head.partition(":")[2].split(",") if b.strip()]
            floor = max(f.code.rfind(c, 0, m.start()) for c in ";{}") + 1
            cls = _Class(
                f, m.group("name"), m.group("modifiers"), bases, _attribute_run(f, m.start(), floor), opening, closing
            )
            i = previous = opening + 1
            step = re.compile(r"[({\[;]|\bpublic\b")
            while token := step.search(f.code, i, closing):
                if token.group() == "public":
                    member = _METHOD_RE.match(f.code, token.start(), closing)
                    i = token.end()
                    if member:
                        end = f.close(member.end() - 1)
                        cls.members.append(
                            _Member(
                                member.group("name"),
                                f.line(token.start()),
                                f.raw[member.end() : end],
                                member.group("modifiers"),
                                _attribute_run(f, token.start(), previous),
                            )
                        )
                        i = end + 1
                elif token.group() == ";":
                    i = previous = token.end()
                else:
                    i = f.close(token.start()) + 1
                    previous = i if token.group() == "{" else previous
            yield cls

    # -- application settings ------------------------------------------------
    def _project(self, rel: str) -> str:
        directory = rel.rpartition("/")[0]
        while directory and directory not in self.projects:
            directory = directory.rpartition("/")[0]
        return directory

    def _programs(self) -> dict[str, _Program]:
        found: dict[str, _Program] = {}
        starts = [f for f in self.files.values() if _PROGRAM_RE.search(f.code)]
        for f in starts:
            found.setdefault(self._project(f.rel), _Program())
        for f in self.files.values():
            program = self._program(f.rel, found)
            if program is None:
                continue
            if re.search(r"\bFallbackPolicy\s*=(?!=)\s*(?!null)|\bSetFallbackPolicy\s*\(", f.code):
                program.guards |= Guards(authn=True)
            if re.search(r"\bFilters\s*\.\s*Add\s*(?:<\s*AuthorizeFilter\s*>|\(\s*new\s+AuthorizeFilter\b)", f.code):
                program.controllers |= Guards(authn=True)
            if re.search(r"\bMapControllers\s*\(\s*\)\s*\.\s*RequireAuthorization\s*\(", f.code):
                program.controllers |= Guards(authn=True)
            if m := re.search(r"\bUsePathBase\s*\(", f.code):
                parts = f.parts(m.end(), f.close(m.end() - 1))
                program.base = (self._text(parts[0]) if parts else None) or ""
            for m in re.finditer(r"\b(?:MapControllerRoute|MapRoute|MapAreaControllerRoute|MapAreaRoute)\s*\(", f.code):
                parts = f.parts(m.end(), f.close(m.end() - 1))
                named = {k: v for p in parts if (k := p.partition(":")[0].strip()) and (v := p.partition(":")[2])}
                pattern = named.get("pattern") or named.get("template") or named.get("url")
                texts = [t for t in ([pattern] if pattern else parts) if "{controller" in t or "{action" in t]
                if texts and (value := self._text(texts[0])):
                    program.patterns.append(value)
            if re.search(r"\b(?:MapDefaultControllerRoute|UseMvcWithDefaultRoute)\s*\(", f.code):
                program.patterns.append(_DEFAULT_PATTERN)
            for m in re.finditer(r"\b(Authorize|AllowAnonymousTo)(?:Area)?(Folder|Page)\s*\(", f.code):
                parts = [self._text(p) for p in f.parts(m.end(), f.close(m.end() - 1))]
                if parts and parts[0]:
                    program.folders.append((parts[0], m.group(1) == "Authorize"))
        return found

    def _program(self, rel: str, programs: dict[str, _Program]) -> _Program | None:
        """The application a file belongs to; with only one, every project is part of it."""
        if len(programs) == 1:
            return next(iter(programs.values()))
        return programs.get(self._project(rel))

    def _text(self, expression: str) -> str | None:
        """The text of a literal or of a constant with one value in the repository."""
        expression = re.sub(r"^\w+\s*:\s*(?!:)", "", expression.strip())
        if m := re.fullmatch(r"(@?)\"((?:[^\"\\]|\\.)*)\"", expression):
            return m.group(2)
        if not re.fullmatch(r"[\w.]+", expression) or expression[0].isdigit():
            return None
        name = expression.rsplit(".", 1)[-1]
        if name not in self._constants:
            pattern = re.compile(
                rf"\b(?:const|static\s+readonly)\s+string\s+{re.escape(name)}\s*=\s*\"([^\"\\\n]*)\"\s*;"
            )
            values = {m.group(1) for text in self.texts.values() if name in text for m in pattern.finditer(text)}
            self._constants[name] = values.pop() if len(values) == 1 else None
        return self._constants[name]

    # -- access rules --------------------------------------------------------
    @staticmethod
    def _guards(attributes: list[Attribute]) -> tuple[Guards, list[str], bool]:
        """(what the attributes require, filters whose purpose is unknown, whether they allow anyone)."""
        found, unknown, public = Guards(), [], False
        for a in attributes:
            if a.name == "AllowAnonymous":
                public = True
            elif a.name == "Authorize":
                more = re.search(r"\b(?:Roles|Policy)\s*=|^\s*[\"\w]", a.args) and not re.match(
                    r"\s*AuthenticationSchemes\s*=[^,]*$", a.args
                )
                found |= Guards(True, bool(more))
            elif a.name in ("ServiceFilter", "TypeFilter"):
                names = re.findall(r"typeof\s*\(\s*([\w.]+)", a.args)
                guards, others = named_guards(names)
                found |= guards
                unknown += others
            else:
                found |= named_guards([a.name])[0]
        return found, unknown, public

    # -- controllers ---------------------------------------------------------
    def _lineage(self, cls: _Class) -> list[_Class]:
        """The parts of the class, then its base classes in the repository."""
        found, name = [], cls.name
        while len(found) < 16:
            same = [c for c in self.classes.get(name, []) if c not in found]
            if name == cls.name:
                same = [
                    cls,
                    *(c for c in same if c is not cls and "partial" in c.modifiers and "partial" in cls.modifiers),
                ]
            elif len(same) != 1:
                break
            found += same
            base = next((b for c in same for b in c.bases if not re.match(r"I[A-Z]", b)), None)
            if base is None or base == name:
                break
            name = base
        return found

    def controllers(self) -> None:
        for cls in [c for classes in self.classes.values() for c in classes]:
            if "abstract" in cls.modifiers or "static" in cls.modifiers:
                continue
            lineage = self._lineage(cls)
            names = {a.name for c in lineage for a in c.attributes}
            bases = {b for c in lineage for b in c.bases}
            mvc = cls.name.endswith("Controller") or bases & {"Controller", "ControllerBase", "ApiController"}
            if not (mvc or "ApiController" in names or "Controller" in names) or "NonController" in names:
                continue
            if not (bases or "ApiController" in names or "Route" in names):
                continue
            self._controller(cls, lineage)

    def _controller(self, cls: _Class, lineage: list[_Class]) -> None:
        program = self._program(cls.file.rel, self.programs) or _Program()
        name = cls.name.removesuffix("Controller")
        # A route on a base class applies unless the class has its own.
        routed = next((c for c in lineage if any(a.name in ("Route", "RoutePrefix") for a in c.attributes)), None)
        prefixes = [a for a in routed.attributes if a.name in ("Route", "RoutePrefix")] if routed else []
        area = next((self._text(a.args) for c in lineage for a in c.attributes if a.name == "Area"), None)
        outer, outer_unknown, outer_public = self._guards([a for c in lineage for a in c.attributes])
        outer_lines = [a.line for a in cls.attributes if self._guards([a])[0] != Guards()]
        # The Web API controllers of ASP.NET choose the action by the HTTP method.
        # A derived class replaces the actions of its base classes by name; within one class, actions of the
        # same name are separate routes, such as the GET that shows a form and the POST that receives it.
        seen: set[str] = set()
        derived: set[str] = set()
        previous = cls.name
        for owner in lineage:
            if owner.name != previous:
                derived, previous = set(seen), owner.name
            for member in owner.members:
                if (
                    member.name in derived
                    or member.name == owner.name
                    or "static" in member.modifiers
                    or any(a.name == "NonAction" for a in member.attributes)
                    or member.name in ("Dispose", "DisposeAsync", "ToString", "Equals", "GetHashCode")
                    or re.match(r"OnAction(?:Executing|Executed|Execution)", member.name)
                ):
                    continue
                verbs = self._verbs(member)
                templates = [
                    t
                    for a in member.attributes
                    if a.name in _VERBS or a.name in ("Route", "AcceptVerbs")
                    for t in [self._template(a)]
                ]
                own_templates = [t for t in templates if t is not None]
                if "override" in member.modifiers and not verbs and not own_templates and owner is cls:
                    overridden = next(
                        (m for c in lineage[1:] for m in c.members if m.name == member.name and self._verbs(m)), None
                    )
                    if overridden:
                        verbs = self._verbs(overridden)
                        own_templates = [
                            t
                            for a in overridden.attributes
                            if a.name in _VERBS or a.name == "Route"
                            for t in [self._template(a)]
                            if t is not None
                        ]
                        member = _Member(
                            member.name, member.line, member.parameters, member.modifiers,
                            [*member.attributes, *overridden.attributes],
                        )  # fmt: skip
                seen.add(member.name)
                guards, unknown, public = self._guards(member.attributes)
                public = public or outer_public
                notes = ["declared public"] if public else []
                if (unknown or outer_unknown) and not public:
                    notes.append(UNKNOWN_GUARD + ", ".join(dict.fromkeys([*unknown, *outer_unknown])))
                shared = Guards() if public else program.guards | program.controllers
                found = Guards() if public else guards | outer
                authn, authz = signals(found, "decorator_present", shared)
                lines = [a.line for a in member.attributes if self._guards([a])[0] != Guards()]
                action = next((self._text(a.args) for a in member.attributes if a.name == "ActionName"), None)
                action = action or member.name.removesuffix("Async") or member.name
                paths, more = self._paths(prefixes, own_templates, program, name, action, area, member)
                for path in paths:
                    for verb in verbs or ["ANY"]:
                        self.found.add(
                            SourceRoute(
                                method=verb,
                                path=join(program.base, path),
                                framework="aspnet-mvc",
                                file=owner.file.rel,
                                line=member.attributes[0].line if member.attributes else member.line,
                                module=owner.file.rel,
                                module_line=member.line,
                                authn=authn,
                                authz=authz,
                                notes=[*notes, *more],
                                guard_lines=sorted({*lines, *(outer_lines if owner.file is cls.file else [])}),
                            )
                        )

    def _verbs(self, member: _Member) -> list[str]:
        found = [_VERBS[a.name] for a in member.attributes if a.name in _VERBS]
        for a in member.attributes:
            if a.name == "AcceptVerbs":
                found += [v.upper() for v in re.findall(r"\"([A-Za-z]+)\"", a.args.partition("Route")[0])]
        return list(dict.fromkeys(found))

    def _template(self, a: Attribute) -> str | None:
        """The route template of an attribute, UNKNOWN when it cannot be read, None without one."""
        if a.name == "AcceptVerbs":
            m = re.search(r"\bRoute\s*=\s*(\S+)", a.args)
            return (self._text(m.group(1)) or UNKNOWN) if m else None
        first = a.args.split(",")[0].strip()
        if not first or re.match(r"(?:Name|Order)\s*=", first):
            return None
        value = self._text(re.sub(r"^(?:template\s*:|Template\s*=)\s*", "", first))
        return UNKNOWN if value is None else value

    def _paths(
        self,
        prefixes: list[Attribute],
        templates: list[str],
        program: _Program,
        controller: str,
        action: str,
        area: str | None,
        member: _Member,
    ) -> tuple[list[str], list[str]]:
        def fill(template: str) -> str:
            template = re.sub(r"(?i)\[controller\]", controller, template)
            template = re.sub(r"(?i)\[action\]", action, template)
            template = re.sub(r"(?i)\[area\]", area or UNKNOWN, template)
            return _parameters(template)

        if prefixes or templates:
            outer = [self._template(a) or "" for a in prefixes] or [""]
            found = []
            for inner in templates or [""]:
                if inner.startswith(("/", "~/")):
                    found.append(fill(inner.lstrip("~")))
                else:
                    found += [fill(f"{prefix}/{inner}") for prefix in outer]
            return found, []
        patterns = [p for p in program.patterns if ("{area" in p) == bool(area)] or (
            ["{area}/" + _DEFAULT_PATTERN] if area else [_DEFAULT_PATTERN]
        )
        found = []
        for pattern in patterns:
            pattern = re.sub(r"\{area(?:[:=][^{}]*)?\}", area or "", pattern)
            pattern = re.sub(r"\{controller(?:=[^{}]*)?\}", controller, pattern)
            pattern = re.sub(r"\{action(?:=[^{}]*)?\}", action, pattern)
            kept = [
                part
                for part in pattern.split("/")
                if not (m := re.fullmatch(r"\{(\w+)[^{}]*\}", part))
                or re.search(rf"\b{re.escape(m.group(1))}\b", member.parameters)
            ]
            found.append(_parameters("/".join(kept)))
        return list(dict.fromkeys(found)), [] if program.patterns else ["conventional route pattern not confirmed"]

    # -- minimal APIs --------------------------------------------------------
    def _extensions(self) -> dict[str, list[tuple[_File, str, int, int]]]:
        """Method → (file, name of the route builder parameter, start, end) of methods that add routes."""
        found: dict[str, list[tuple[_File, str, int, int]]] = {}
        pattern = re.compile(
            r"\b(\w+)\s*\(\s*(?:this\s+)?(?:IEndpointRouteBuilder|RouteGroupBuilder|WebApplication)\s+(\w+)\b[^()]*\)"
        )
        for f in self.files.values():
            for m in pattern.finditer(f.code):
                opening = re.compile(r"\s*(\{|=>)").match(f.code, m.end())
                if opening:
                    start = opening.start(1)
                    end = f.close(start) if f.code[start] == "{" else f.code.find(";", start)
                    found.setdefault(m.group(1), []).append((f, m.group(2), start, end))
        return found

    def minimal(self) -> None:
        self.calls: dict[str, list[tuple[_File, int, str, _Context]]] = {}
        chains = []
        for f in self.files.values():
            for m in _MAP_RE.finditer(f.code):
                chains.append((f, m.start(), m.group("obj"), *self._chain(f, m.end())))
            for m in re.finditer(r"(?<![\w.])(\w+)\s*(?=\.\s*(\w+)\s*\()", f.code):
                if m.group(2) in self.extensions and not m.group(2).startswith("Map"):
                    chains.append((f, m.start(), m.group(1), *self._chain(f, m.end())))
        for f, at, obj, routes, _whole in chains:
            for name, _offset, _arguments, context, _type in routes:
                if name in self.extensions:
                    self.calls.setdefault(name, []).append((f, at, obj, context))
        for f, at, obj, routes, _whole in chains:
            for name, offset, arguments, context, _type in routes:
                if name in _HTTP_MAPS and name not in self.extensions:
                    self._minimal_route(f, at, obj, name, offset, arguments, context)

    def _chain(self, f: _File, at: int) -> tuple[list[tuple], _Context]:
        """The calls of `app.MapGroup("/x").MapGet("/y", …).RequireAuthorization()` with what applies to each."""
        context, routes = _Context(), []
        current: _Context = context
        while m := _LINK_RE.match(f.code, at):
            end = f.close(m.start("open"))
            name, parts = m.group("name"), f.parts(m.end(), end)
            if name == "MapGroup":
                value = self._text(parts[0]) if parts else None
                current = context = _Context(
                    join(context.prefix, UNKNOWN if value is None else value), context.guards, context.public
                )
            elif name in _HTTP_MAPS or name in self.extensions:
                current = _Context(context.prefix, context.guards, context.public)
                routes.append((name, m.start("name"), parts, current, m.group("type")))
            elif name == "RequireAuthorization":
                current.guards |= Guards(True, bool(parts))
            elif name == "RequireRole":
                current.guards |= Guards(True, True)
            elif name == "AllowAnonymous":
                current.public = True
            elif name == "AddEndpointFilter" and m.group("type"):
                current.guards |= named_guards([m.group("type")])[0]
            at = end + 1
        return routes, context

    def _contexts(self, f: _File, at: int, obj: str, depth: int = 0) -> list[_Context] | None:
        """What applies to a route builder variable at an offset; None when it is no route builder."""
        if depth > MAX_DEPTH:
            return [_Context(UNKNOWN)]
        inside = [e for found in self.extensions.values() for e in found if e[0] is f and e[2] <= at <= e[3]]
        floor = max((e[2] for e in inside), default=0)
        assigned = [
            m
            for m in re.compile(rf"\b{re.escape(obj)}\s*=(?![=>])\s*(?:await\s+)?(\w+)").finditer(f.code, floor, at)
            if re.match(r"\s*!?\s*\.\s*(?:Map|RequireAuth|With|Add|New)\w*", f.code[m.end() :])
        ]
        if assigned:
            _routes, own = self._chain(f, assigned[-1].end())
            # `group.RequireAuthorization();` as a statement of its own.
            for m in re.compile(rf"(?<![\w.]){re.escape(obj)}\s*(?=\.\s*RequireAuthorization\s*\()").finditer(
                f.code, assigned[-1].end(), at
            ):
                own.guards |= self._chain(f, m.end())[1].guards
            outer = self._contexts(f, assigned[-1].start(), assigned[-1].group(1), depth + 1) or [_Context()]
            return [_Context(join(o.prefix, own.prefix), o.guards | own.guards, o.public or own.public) for o in outer]
        owner = next(
            (name for name, found in self.extensions.items() for e in found if e in inside and e[1] == obj), None
        )
        if owner is None:
            return [_Context()] if obj in _BUILDERS or inside else None
        found = []
        for file, offset, caller, own in self.calls.get(owner, [])[:16]:
            for o in self._contexts(file, offset, caller, depth + 1) or [_Context()]:
                found.append(_Context(join(o.prefix, own.prefix), o.guards | own.guards, o.public or own.public))
        return found or [_Context()]

    def _minimal_route(
        self, f: _File, at: int, obj: str, name: str, offset: int, arguments: list[str], own: _Context
    ) -> None:
        path = self._text(arguments[0]) if arguments else None
        contexts = self._contexts(f, at, obj)
        if not arguments or (contexts is None and path is None):
            return
        program = self._program(f.rel, self.programs) or _Program()
        line = f.line(offset)
        module, module_line = self._handler(f, arguments[-1]) or (f.rel, line)
        unique = {(c.prefix, c.guards, c.public): c for c in contexts or [_Context()]}
        for context in unique.values():
            public = own.public or (context.public and not own.guards.authn)
            found = Guards() if public else own.guards | context.guards
            authn, authz = signals(found, "middleware_present", Guards() if public else program.guards)
            notes = ["declared public"] if public else []
            if name == "MapHub":
                notes.append("signalr-hub")
            whole = join(program.base, context.prefix, own.prefix, _parameters(UNKNOWN if path is None else path))
            self.found.add(
                SourceRoute(
                    _HTTP_MAPS[name], whole, "aspnet-minimal", f.rel, line, module, module_line, authn, authz, notes
                )
            )

    def _handler(self, f: _File, expression: str) -> tuple[str, int] | None:
        """The method a route names instead of giving its code."""
        m = re.fullmatch(r"(?:handler\s*:\s*)?(?:([\w.]+)\.)?(\w+)", expression)
        if not m:
            return None
        owners = self.classes.get(m.group(1).rsplit(".", 1)[-1], []) if m.group(1) else []
        for file in [c.file for c in owners] or [f]:
            declared = re.search(
                rf"^[ \t]*(?:(?:public|private|internal|static|async)\s+)*[\w.<>\[\]?,() ]*[\w>\])?]\s+{re.escape(m.group(2))}\s*\(",
                file.code,
                re.MULTILINE,
            )
            if declared:
                return file.rel, file.line(re.compile(r"\s*").match(file.code, declared.start()).end())
        return None

    # -- Razor Pages ---------------------------------------------------------
    def razor(self) -> None:
        for f in self.files.values():
            place = _PAGE_RE.match(f.rel)
            if not place:
                continue
            program = self._program(f.rel, self.programs) or _Program()
            page = "/" + place.group("page")
            shown = page.removesuffix("/Index") if page != "/Index" else ""
            template = re.search(
                r"^\s*@page\s+\"([^\"\n]*)\"", self.pages.get(f.rel.removesuffix(".cs"), ""), re.MULTILINE
            )
            if template:
                absolute = template.group(1).startswith("/")
                shown = template.group(1) if absolute else f"{shown}/{template.group(1)}"
            for cls in [c for classes in self.classes.values() for c in classes if c.file is f]:
                if not any(b.endswith("PageModel") for b in cls.bases):
                    continue
                guards, _unknown, public = self._guards(cls.attributes)
                for folder, required in program.folders:
                    if page == folder or page.startswith(folder.rstrip("/") + "/"):
                        guards = guards | Guards(authn=True) if required else guards
                        public = public or not required
                authn, authz = signals(
                    Guards() if public else guards, "decorator_present", Guards() if public else program.guards
                )
                for member in cls.members:
                    if handler := _PAGE_HANDLER_RE.match(member.name):
                        query = f"?handler={handler.group(2)}" if handler.group(2) else ""
                        self.found.add(
                            SourceRoute(
                                handler.group(1).upper(),
                                join(program.base, place.group("area") or "", _parameters(shown)) + query,
                                "aspnet-mvc",
                                f.rel,
                                member.line,
                                f.rel,
                                member.line,
                                authn,
                                authz,
                                ["declared public"] if public else [],
                            )
                        )


_RELEVANT_RE = re.compile(
    r"Controller|\bMap(?:Get|Post|Put|Patch|Delete|Methods|Group|Hub|Route)\b|\bMap\(|PageModel|FallbackPolicy"
    r"|AuthorizeFilter|IEndpointRouteBuilder|RouteGroupBuilder|WebApplication|UseStartup|Mvc|UsePathBase"
    r"|Authorize(?:Area)?(?:Folder|Page)"
)


def _parameters(template: str) -> str:
    """A template with plain `{name}` parameters: without constraint, default and catch-all marks."""
    return re.sub(r"\{\*{0,2}(\w+)[^{}]*\}", r"{\1}", template)


def aspnet_routes(texts: Mapping[str, str], projects: set[str], pages: Mapping[str, str]) -> SourceInventory:
    """The routes of C# files. ``projects`` are directories with a project file, ``pages`` the Razor files."""
    aspnet = _AspNet(texts, projects, pages)
    aspnet.controllers()
    aspnet.minimal()
    aspnet.razor()
    return aspnet.found
