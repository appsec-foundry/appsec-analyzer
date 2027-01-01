"""analyzers/nest_routes.py: the routes of NestJS controllers (REQ-064).

Joins the global prefix, the version, the `RouterModule` path and the controller path with the
path on the method, and reads the guards on the method, on the class and for the whole
application. Nothing is executed; a path the source does not state stays unknown.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from analyzers.graphql_js import JsFile
from analyzers.js_source import NAME, Decorator, JsClass, JsRepository
from analyzers.source_route import (
    UNKNOWN,
    UNKNOWN_GUARD,
    Guards,
    SourceInventory,
    SourceRoute,
    join,
    named_guards,
    signals,
    words,
)

_VERBS = {name: name.upper() for name in ("Get", "Post", "Put", "Patch", "Delete", "Head", "Options", "All")}
_VERBS["Sse"] = "GET"
# Names projects give the marker that a global guard lets a request through.
_PUBLIC_RE = re.compile(
    r"^(?:Is)?Public(?:Route|Endpoint)?$|^(?:Skip|No|Without|Disable|Bypass)\w*Auth|^Allow(?:Anonymous|Unauth\w*)$"
    r"|^Unauthenticated$|^Anonymous$"
)
_GUARD_ITEM_RE = re.compile(rf"(?:new\s+)?({NAME}(?:\.{NAME})*)")
# Decorators of the framework and its packages whose names would read as a guard.
_NO_GUARD_RE = re.compile(
    r"^(?:Api[A-Z]\w*|Use(?:Interceptors|Filters|Pipes)|HttpCode|Header|Redirect|Render|Version)$"
)


@dataclass
class _Application:
    """What one `NestFactory.create` program sets for all its routes."""

    prefix: str = ""
    excluded: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    versioned: bool = False
    guards: Guards = Guards()
    unknown_guards: list[str] = field(default_factory=list)


def _project(rel: str) -> str:
    """The directory of the program a file belongs to: the part before `src`, else its own."""
    parts = rel.split("/")[:-1]
    return "/".join(parts[: parts.index("src")] if "src" in parts else parts)


class _Nest:
    def __init__(self, js: JsRepository) -> None:
        self.js = js
        self.found = SourceInventory()
        self.composed = self._composed_guards()
        self.applications = self._applications()
        self.mounted = self._router_module()

    # -- application settings ------------------------------------------------
    def _applications(self) -> dict[str, _Application]:
        found: dict[str, _Application] = {}
        settings = list(self.js.having("NestFactory", "APP_GUARD", "useGlobalGuards", "setGlobalPrefix"))
        for f in settings:
            if re.search(r"\bNestFactory\s*\.\s*create", f.code):
                found[_project(f.rel)] = _Application()
        for f in settings:
            application = self._for(f.rel, found)
            if application is None:
                continue
            for m in re.finditer(r"\.\s*setGlobalPrefix\s*\(", f.code):
                parts = f.parts(m.end(), f.close(m.end() - 1))
                value = self.js.text(f, *parts[0]) if parts else None
                if value is None:
                    application.notes.append("global route prefix not read")
                else:
                    application.prefix = value
                if len(parts) > 1:
                    application.excluded = re.findall(r"['\"`]([^'\"`\n]+)['\"`]", f.raw[slice(*parts[1])])
            if m := re.search(r"\.\s*enableVersioning\s*\(", f.code):
                options = f.code[m.end() : f.close(m.end() - 1)]
                application.versioned |= "type" not in options or "URI" in options
            names = []
            for m in re.finditer(r"\buseGlobalGuards\s*\(", f.code):
                names += self._names(f, m.end(), f.close(m.end() - 1))
            for m in re.finditer(r"\bprovide\s*:\s*APP_GUARD\s*,\s*use(?:Class|Existing)\s*:\s*", f.code):
                names += _GUARD_ITEM_RE.match(f.code, m.end()).groups() if _GUARD_ITEM_RE.match(f.code, m.end()) else []
            if re.search(r"\bprovide\s*:\s*APP_GUARD\s*,\s*use(?:Factory|Value)\s*:", f.code):
                names.append("APP_GUARD")
            guards, unknown = named_guards(names)
            application.guards |= guards
            application.unknown_guards += unknown
        return found

    @staticmethod
    def _for(rel: str, applications: dict[str, _Application]) -> _Application | None:
        """The program a file belongs to; with only one, every file does."""
        if len(applications) == 1:
            return next(iter(applications.values()))
        project = _project(rel)
        return applications.get(project)

    def _router_module(self) -> dict[str, list[str]]:
        """Controller class → paths `RouterModule` gives the module that lists it."""
        modules: dict[str, list[str]] = {}
        for f in self.js.having("RouterModule"):
            for m in re.finditer(r"\bRouterModule\s*\.\s*(?:register|forRoutes)\s*\(\s*(\[)", f.code):
                self._mounts(f, m.start(1), "", modules, 0)
        controllers: dict[str, list[str]] = {}
        if modules:
            for f in self.js.having("@Module"):
                for cls in self.js.classes(f):
                    for d in cls.decorators if cls.name in modules else ():
                        listed = re.search(r"\bcontrollers\s*:\s*\[([^\]]*)\]", f.code[d.start : d.end])
                        for name in re.findall(NAME, listed.group(1)) if listed else ():
                            controllers.setdefault(name, []).extend(modules[cls.name])
        return controllers

    def _mounts(self, f: JsFile, opening: int, prefix: str, modules: dict[str, list[str]], depth: int) -> None:
        for start, end in f.parts(opening + 1, f.close(opening)):
            if not f.code.startswith("{", start) or depth > 6:
                m = re.compile(NAME).match(f.code, start, end)
                if m:
                    modules.setdefault(m.group(), []).append(prefix)
                continue
            values = self._options(f, start)
            path = self.js.text(f, *values["path"]) if "path" in values else ""
            here = join(prefix, path if path is not None else UNKNOWN)
            if "module" in values:
                modules.setdefault(f.code[slice(*values["module"])], []).append(here)
            if "children" in values and f.code.startswith("[", values["children"][0]):
                self._mounts(f, values["children"][0], here, modules, depth + 1)

    @staticmethod
    def _options(f: JsFile, opening: int) -> dict[str, tuple[int, int]]:
        found = {}
        for start, end in f.parts(opening + 1, f.close(opening)):
            if m := re.compile(rf"['\"]?({NAME})['\"]?\s*:").match(f.raw, start, end):
                found[m.group(1)] = f.trim(m.end(), end)
        return found

    # -- guards --------------------------------------------------------------
    @staticmethod
    def _names(f: JsFile, start: int, end: int) -> list[str]:
        return [m.group(1) for a, b in f.parts(start, end) if (m := _GUARD_ITEM_RE.match(f.code, a, b))]

    def _composed_guards(self) -> dict[str, tuple[Guards, list[str]]]:
        """Decorators a project builds with `applyDecorators`, and the guards they apply."""
        found: dict[str, tuple[Guards, list[str]]] = {}
        for f in self.js.having("applyDecorators"):
            for m in re.finditer(r"\bapplyDecorators\s*\(", f.code):
                named = re.findall(rf"\b(?:const|let|function)\s+({NAME})", f.code[: m.start()])
                names: list[str] = []
                end = f.close(m.end() - 1)
                for use in re.compile(r"\bUseGuards\s*\(").finditer(f.code, m.end(), end):
                    names += self._names(f, use.end(), f.close(use.end() - 1))
                if named and names:
                    found[named[-1]] = named_guards(names)
        return found

    def _guards(self, f: JsFile, decorators: list[Decorator]) -> tuple[Guards, list[str], list[int]]:
        found, unknown, lines = Guards(), [], []
        for d in decorators:
            if d.name == "UseGuards":
                guards, names = named_guards(self._names(f, d.start, d.end))
            elif d.name in self.composed:
                guards, names = self.composed[d.name]
            elif d.name in _VERBS or _NO_GUARD_RE.match(d.name) or _PUBLIC_RE.match(d.name):
                continue
            else:
                guards, names = named_guards([d.name])[0], []
                # `@Auth(Role.Admin)`: what is required beyond the sign-in stands in the arguments.
                if guards.authn and words(d.name) <= {"auth"} and f.code[d.start : d.end].strip():
                    guards = Guards(True, True)
            if guards.authn or guards.authz or names:
                found |= guards
                unknown += names
                lines.append(d.line)
        return found, unknown, lines

    # -- routes --------------------------------------------------------------
    def read(self) -> SourceInventory:
        controllers, classes = [], {}
        for f in self.js.having("@Controller", *(f"@{verb}(" for verb in _VERBS)):
            for cls in self.js.classes(f):
                classes.setdefault(cls.name, []).append(cls)
                if decorator := next((d for d in cls.decorators if d.name == "Controller"), None):
                    controllers.append((cls, decorator))
        for cls, decorator in controllers:
            self._controller(cls, decorator, classes)
        return self.found

    def _controller(self, cls: JsClass, decorator: Decorator, classes: dict[str, list[JsClass]]) -> None:
        f, options = cls.file, {}
        parts = f.parts(decorator.start, decorator.end)
        span = parts[0] if parts else None
        if span and f.code.startswith("{", span[0]):
            options = self._options(f, span[0])
            span = options.get("path")
        paths = (self.js.texts_of(f, *span) or [UNKNOWN]) if span else [""]
        application = self._for(f.rel, self.applications) or _Application()
        if application.versioned:
            versions = self._versions(f, options.get("version"), cls.decorators)
        else:
            versions = [""]
        outer, outer_unknown, outer_lines = self._guards(f, cls.decorators)
        if any(d.name == "Crud" for d in cls.decorators) or cls.generated_base:
            # A package or a function adds routes that the source does not list.
            self.found.unread.add(f.rel)
        seen: set[str] = set()
        for owner in self._lineage(cls, classes):
            for method in owner.methods:
                verbs = [d for d in method.decorators if d.name in _VERBS]
                if not verbs or method.name in seen:
                    continue
                seen.add(method.name)
                own, unknown, lines = self._guards(owner.file, method.decorators)
                # A guard set up around a method can let the marked method through, so only its own guards count.
                marked = any(_PUBLIC_RE.match(d.name) for d in method.decorators)
                public = marked or any(_PUBLIC_RE.match(d.name) for d in cls.decorators)
                around = Guards() if marked else outer
                shared = Guards() if public else application.guards
                names = [*unknown, *([] if marked else outer_unknown), *([] if public else application.unknown_guards)]
                notes = [*application.notes, *(["declared public"] if public else [])]
                if names:
                    notes.append(UNKNOWN_GUARD + ", ".join(dict.fromkeys(names)))
                authn, authz = signals(own | around, "decorator_present", shared)
                local_versions = self._versions(owner.file, None, method.decorators) if application.versioned else [""]
                for verb in verbs:
                    arguments = owner.file.parts(verb.start, verb.end)
                    own_paths = (self.js.texts_of(owner.file, *arguments[0]) or [UNKNOWN]) if arguments else [""]
                    for module in self.mounted.get(cls.name, [""]):
                        for version in local_versions if local_versions != [""] else versions:
                            for path in (join(module, a, b) for a in paths for b in own_paths):
                                whole = join(version, path)
                                if path.strip("/") not in {e.strip("/") for e in application.excluded}:
                                    whole = join(application.prefix, whole)
                                self.found.add(
                                    SourceRoute(
                                        method="ALL" if verb.name == "All" else _VERBS[verb.name],
                                        path=whole,
                                        framework="nestjs",
                                        file=owner.file.rel,
                                        line=verb.line,
                                        module=owner.file.rel,
                                        module_line=method.line,
                                        authn=authn,
                                        authz=authz,
                                        notes=list(notes),
                                        guard_lines=sorted(
                                            {*lines, *(outer_lines if owner is cls and not marked else [])}
                                        ),
                                    )
                                )

    @staticmethod
    def _lineage(cls: JsClass, classes: dict[str, list[JsClass]]) -> list[JsClass]:
        """The class and the classes it inherits from; a name two classes share leads nowhere."""
        found = [cls]
        while (base := found[-1].base) and len(found) < 8:
            named = classes.get(base.rsplit(".", 1)[-1], [])
            if len(named) != 1 or named[0] in found:
                break
            found.append(named[0])
        return found

    def _versions(self, f: JsFile, span: tuple[int, int] | None, decorators: list[Decorator]) -> list[str]:
        if version := next((d for d in decorators if d.name == "Version"), None):
            span = (version.start, version.end)
        if span is None:
            return [""]
        if "VERSION_NEUTRAL" in f.code[slice(*span)]:
            return [""]
        values = self.js.texts_of(f, *span)
        return [f"v{value}" for value in values] if values else [UNKNOWN]


def nest_routes(js: JsRepository) -> SourceInventory:
    return _Nest(js).read()
