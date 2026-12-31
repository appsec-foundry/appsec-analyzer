"""analyzers/spring_declared.py: Spring routes declared outside a controller class (REQ-064).

Reads mappings on an interface or base class that a controller implements, functional routes
(`RouterFunction` and Kotlin's `router { }`), and the resources Spring Data REST exposes for a
repository interface. Nothing is executed; a path the source does not state stays unknown.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

from analyzers.handler_span import c_family_end
from analyzers.source_route import UNKNOWN, join
from analyzers.spring_security import (
    MAX_DECLARATIONS,
    Annotation,
    Handler,
    _classes,
    _constants,
    _mapping,
    _strip_comments,
    annotations,
    attributes,
    handlers,
    is_controller,
    mask,
    rows,
    strings,
)

EXTS = (".java", ".kt")
_REPOSITORY_RE = re.compile(r"(?:\bextends\b|:)[^{]*?\b\w*Repository\s*<\s*([\w.]+)\s*,")
_ROUTE_RE = re.compile(r"(?<![\w$])(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*\(")
_CONTRACT_RE = re.compile(r"(?:Api|Apis|Resource|Endpoint|Operations|Controller)$")
_MAX_DEPTH = 6


@dataclass
class _Type:
    file: str
    text: str
    code: str
    name: str
    supers: list[str]
    owner: tuple
    handlers: list[Handler]


class _Spring:
    def __init__(self, texts: Mapping[str, str]) -> None:
        self.texts = {rel: _strip_comments(text) for rel, text in texts.items() if rel.endswith(EXTS)}
        self.types: dict[str, list[_Type]] = {}
        self.rows: list[dict] = []
        self.unread: set[str] = set()
        self._targets: dict[tuple, tuple[str, int, str] | None] = {}
        for rel, text in self.texts.items():
            code = mask(text)
            groups = annotations(text)
            found = handlers(text, rel.endswith(".kt")) if "Mapping" in code else []
            for owner in _classes(text, groups):
                own = [h for h in found if h.owner[1] == owner[1]]
                self.types.setdefault(owner[0], []).append(
                    _Type(rel, text, code, owner[0], _supers(code, owner), owner, own)
                )

    def one(self, name: str) -> _Type | None:
        """The type of that name; a name several files use leads nowhere."""
        found = self.types.get(name, [])
        return found[0] if len(found) == 1 else None

    # -- mappings on an interface or a base class ----------------------------
    def inherited(self) -> None:
        for controller in [t for types in self.types.values() for t in types if is_controller(t.owner)]:
            seen = {h.name for h in controller.handlers}
            contracts: list[_Type] = []
            queue, visited, missing = list(controller.supers), set(), []
            while queue and len(visited) < 32:
                name = queue.pop(0)
                if name in visited:
                    continue
                visited.add(name)
                parent = self.one(name)
                if parent is None:
                    missing.append(name)
                    continue
                queue += parent.supers
                contracts.append(parent)
            # The nearest type that has a mapping of its own gives the prefix for all methods.
            prefix = next(
                (m for t in [controller, *contracts] if (m := _mapping(t.owner[3], _constants(t.text)))), None
            )
            if prefix and _mapping(controller.owner[3], _constants(controller.text)) is None:
                for handler in controller.handlers:
                    if handler.body[0] != handler.body[1]:
                        found = rows(controller.text, controller.file, handler, controller.owner, prefix)
                        self.rows += [{**row, "module": controller.file, "replaces": True} for row in found]
            for parent in contracts:
                for handler in parent.handlers:
                    if handler.name not in seen:
                        self._inherited_route(controller, parent, handler, prefix)
                seen |= {h.name for h in parent.handlers}
            if not seen and any(_CONTRACT_RE.search(n) and n != "ErrorController" for n in missing):
                # The contract is generated or lies in a library, so its paths are not in the source.
                self.unread.add(controller.file)

    def _inherited_route(self, controller: _Type, parent: _Type, handler: Handler, prefix: tuple | None) -> None:
        override = _member(controller, handler.name)
        for row in rows(parent.text, parent.file, handler, controller.owner, prefix):
            row["module"] = parent.file
            if override:
                at, end, own = override
                row |= {
                    "module": controller.file,
                    "module_line": controller.text.count("\n", 0, at) + 1,
                    "body": controller.text[at:end],
                    "annotations": [*row["annotations"], *own],
                    "method_annotations": _nearer(own, row["method_annotations"]),
                }
            elif handler.body[0] == handler.body[1]:
                continue  # Neither the contract nor the controller has code for it.
            self.rows.append(row)

    # -- functional routes ---------------------------------------------------
    def functional(self) -> None:
        for rel, text in self.texts.items():
            code = mask(text)
            if not re.search(r"\bRouterFunction\b|\b(?:coRouter|router)\s*\{", code):
                continue
            ends = _bracket_ends(code)
            scopes = _path_scopes(text, code, ends)
            for count, m in enumerate(_ROUTE_RE.finditer(code)):
                if count >= MAX_DECLARATIONS:
                    self.unread.add(rel)
                    break
                end = ends.get(m.end() - 1, len(code))
                first, _more = _first_argument(text, code, m.end(), end - 1, ends)
                if not first:
                    continue
                path = "" if "::" in first.split("(")[0] else _text(first, text)
                if path is None and not re.search(r"\w+::\w+|\{", code[m.end() : min(end, m.end() + 2000) + 40]):
                    continue
                outer = [prefix for start, stop, prefix in scopes if start < m.start() < stop]
                target = self._target(rel, text, code, m.start(), end)
                line = text.count("\n", 0, m.start()) + 1
                shown = join(*(UNKNOWN if p is None else p for p in [*outer, path]))
                module, module_line, body = target or (None, None, "")
                self.rows.append(
                    {
                        "method": m[1],
                        "path": shown,
                        "handler_file": rel,
                        "handler_line": line,
                        "module": module,
                        "module_line": module_line,
                        "body": body,
                        "annotations": [],
                        "method_annotations": [],
                        "class_annotations": [],
                        "notes": ["Spring route path could not be resolved"] if UNKNOWN in shown else [],
                    }
                )

    def _target(self, rel: str, text: str, code: str, start: int, end: int) -> tuple[str, int, str] | None:
        """(file, line, code) of the function behind `handler::method` for the route at ``start``."""
        reference = re.compile(r"(?:\b(this|\w+))?::(\w+)").search(code, start, min(len(code), end + 200))
        between = code[end : reference.start()] if reference and reference.start() > end else ""
        if not reference or _ROUTE_RE.search(between) or ";" in between:
            return None
        holder = reference[1]
        key = rel, holder, reference[2]
        if key not in self._targets:
            self._targets[key] = self._method(rel, code, holder, reference[2])
        return self._targets[key]

    def _method(self, rel: str, code: str, holder: str | None, name: str) -> tuple[str, int, str] | None:
        declared = holder and (
            re.search(rf"\b([A-Z]\w*)(?:<[^<>]*>)?\s+{re.escape(holder)}\s*[,;)=]", code)
            or re.search(rf"\b{re.escape(holder)}\s*:\s*([A-Z]\w*)", code)
        )
        if declared or (holder and holder[0].isupper()):
            owner = self.one(declared[1] if declared else holder)
        else:
            at = next((t for types in self.types.values() for t in types if t.file == rel), None)
            owner = at if holder in (None, "this") else None
        found = _member(owner, name) if owner else None
        if not owner or not found:
            return None
        return owner.file, owner.text.count("\n", 0, found[0]) + 1, owner.text[found[0] : found[1]]

    # -- Spring Data REST ----------------------------------------------------
    def repositories(self, base: str | None, active: bool) -> None:
        """The resources of repository interfaces when the application exposes them."""
        for owner in [t for types in self.types.values() for t in types]:
            head = owner.code[owner.code.rfind("interface", 0, owner.owner[1]) : owner.owner[1]]
            entity = _REPOSITORY_RE.search(head) if head.startswith("interface") else None
            settings = next(
                (a for a in owner.owner[3] if a.name in ("RepositoryRestResource", "RestResource")),
                None,
            )
            if not entity or not (active or settings) or any(a.name == "NoRepositoryBean" for a in owner.owner[3]):
                continue
            given = attributes(settings.args) if settings else {}
            if given.get("exported", "true").strip() == "false":
                continue
            paths = strings(given["path"], _constants(owner.text)) if "path" in given else None
            notes = []
            if "path" in given:
                name = paths[0] if paths else UNKNOWN
            else:
                name = _plural(entity[1].rsplit(".", 1)[-1])
                notes.append("path from Spring Data REST's naming, not confirmed")
            whole = join(UNKNOWN if base is None else base, name)
            hidden = self._hidden(owner)
            line = owner.text.count("\n", 0, owner.code.rfind("interface", 0, owner.owner[1])) + 1
            for method, path in [
                ("GET", whole),
                ("POST", whole),
                *((verb, f"{whole}/{{id}}") for verb in ("GET", "PUT", "PATCH", "DELETE")),
            ]:
                if method in hidden:
                    continue
                self.rows.append(
                    {
                        "method": method,
                        "path": path,
                        "handler_file": owner.file,
                        "handler_line": line,
                        "module": None,
                        "module_line": None,
                        "body": "",
                        "annotations": owner.owner[3],
                        "method_annotations": [],
                        "class_annotations": owner.owner[3],
                        "notes": ["Spring route path could not be resolved"] if UNKNOWN in path else [],
                        "shown_notes": ["spring-data-rest", *notes],
                    }
                )

    @staticmethod
    def _hidden(owner: _Type) -> set[str]:
        """The HTTP methods a repository takes back with `@RestResource(exported = false)`."""
        hidden: set[str] = set()
        for group in annotations(owner.text):
            if not owner.owner[1] < group[0].start < owner.owner[2]:
                continue
            if any(a.name == "RestResource" and re.search(r"exported\s*=\s*false", a.args) for a in group):
                name = re.search(r"(\w+)\s*\(", owner.code[group[-1].end : group[-1].end + 400])
                verb = name[1] if name else ""
                hidden |= {"DELETE"} if verb.startswith("delete") else set()
                hidden |= {"POST", "PUT", "PATCH"} if verb.startswith("save") else set()
        return hidden


def _supers(code: str, owner: tuple) -> list[str]:
    head = code[max(code.rfind(";", 0, owner[1]), code.rfind("}", 0, owner[1])) + 1 : owner[1]]
    if m := re.search(rf"\b(?:class|interface|record)\s+{re.escape(owner[0])}\b", head):
        head = head[m.end() :]
    clause = re.search(r"\b(?:extends|implements)\b([\s\S]*)|\)?\s*:\s*([\s\S]*)$", _without_arguments(head))
    if not clause:
        return []
    listed = re.sub(r"\b(?:extends|implements|permits)\b", ",", clause[1] or clause[2] or "")
    return [name for part in listed.split(",") if (name := part.strip().rsplit(".", 1)[-1]) and name.isidentifier()]


def _without_arguments(head: str) -> str:
    """A type header without its type arguments and constructor parameters."""
    out, depth = [], 0
    for char in head:
        depth += char in "<("
        if not depth:
            out.append(char)
        depth -= char in ">)" and depth > 0
    return "".join(out)


def _member(owner: _Type, name: str) -> tuple[int, int, list[Annotation]] | None:
    """(start, end, annotations) of the method with a body that a type declares under ``name``."""
    start, stop = owner.owner[1] + 1, owner.owner[2]
    suffix = ".kt" if owner.file.endswith(".kt") else ".java"
    for m in re.compile(rf"(?<![\w.]){re.escape(name)}\s*\(").finditer(owner.code, start, stop):
        inside = owner.code[start : m.start()]
        if inside.count("{") != inside.count("}"):
            continue
        at = max(owner.code.rfind(c, start, m.start()) for c in ";{}\n") + 1
        at = max(at, start)
        end = c_family_end(owner.code, at, suffix, masked=True)
        if end is None or end <= m.end():
            continue
        group = next(
            (
                g
                for g in reversed(annotations(owner.text[start : m.start()]))
                if not re.search(r"[;{}]", owner.code[start + g[-1].end : m.start()])
            ),
            [],
        )
        return at, end, group
    return None


def _nearer(own: list[Annotation], inherited: list[Annotation]) -> list[Annotation]:
    """Spring takes an access annotation from the method itself before the one it overrides."""
    names = {"PreAuthorize", "Secured", "RolesAllowed", "PermitAll", "DenyAll"}
    return own if any(a.name in names for a in own) else [*own, *inherited]


def _text(expression: str, text: str) -> str | None:
    found = strings(expression, _constants(text))
    return found[0] if found and len(found) == 1 else None


def _path_scopes(text: str, code: str, ends: dict[int, int]) -> list[tuple[int, int, str | None]]:
    """(start, end, prefix) of the blocks that add a path to the routes inside them."""
    found = []
    for m in list(re.finditer(r"\b(?:path|nest)\s*\(", code))[:MAX_DECLARATIONS]:
        end = ends.get(m.end() - 1, len(code))
        argument, more = _first_argument(text, code, m.end(), end - 1, ends)
        follows = re.compile(r"\s*\.\s*nest\s*\{").match(code, end)
        if follows:
            found.append((follows.end() - 1, ends.get(follows.end() - 1, len(code)), _text(argument, text)))
        elif more:
            first = re.match(r"(?:RequestPredicates\.)?path\s*\(([^()]*)\)", argument)
            if code[m.start() :].startswith("nest") and not first and not argument.startswith('"'):
                continue
            found.append((m.end(), end, _text(first[1] if first else argument, text)))
    for m in re.finditer(r"\.\s*nest\s*(\{)", code):
        if literal := re.search(r"(\"[^\"\n]*\")\s*$", text[max(0, m.start() - 300) : m.start()]):
            found.append((m.start(1), ends.get(m.start(1), len(code)), _text(literal[1], text)))
    return sorted(set(found), key=lambda scope: scope[0])


def _bracket_ends(code: str) -> dict[int, int]:
    """Offset of each opening bracket → offset after the one that closes it."""
    ends, open_at = {}, []
    for m in re.finditer(r"[()\[\]{}]", code):
        if m[0] in "([{":
            open_at.append(m.start())
        elif open_at:
            ends[open_at.pop()] = m.end()
    return ends


def _first_argument(text: str, code: str, start: int, end: int, ends: dict[int, int]) -> tuple[str, bool]:
    """The first argument of a call as written, and whether another one follows."""
    i, stop = start, re.compile(r"[,(\[{]")
    while m := stop.search(code, i, end):
        if m[0] == ",":
            return text[start : m.start()].strip(), True
        i = ends.get(m.start(), end)
    return text[start:end].strip(), False


def _plural(entity: str) -> str:
    """The path segment Spring Data REST gives an entity: its decapitalized English plural."""
    name = entity[:1].lower() + entity[1:]
    if re.search(r"[^aeiou]y$", name):
        return name[:-1] + "ies"
    return name + ("es" if re.search(r"(?:s|x|z|ch|sh)$", name) else "s")


def declared_routes(texts: Mapping[str, str], data_rest: bool, base: str | None) -> tuple[list[dict], set[str]]:
    """Rows as `spring_security.extract` returns them, and the files whose routes are not in the source."""
    spring = _Spring(texts)
    spring.inherited()
    spring.functional()
    spring.repositories(base, data_rest)
    return spring.rows, spring.unread
