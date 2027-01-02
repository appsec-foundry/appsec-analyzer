"""analyzers/django_routes.py: the routes of Django and Django REST Framework (REQ-064).

Follows `urlpatterns` through `include()`, reads the routes that a REST Framework router creates
for a view set, and the HTTP methods and access rules of functions and class-based views. Nothing
is executed; a pattern the source does not state is reported as unread.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path

from analyzers.connexion_routes import _argument, _Module, _name, _Repository
from analyzers.source_route import (
    MAX_CONTEXTS,
    MAX_DEPTH,
    UNKNOWN,
    UNKNOWN_GUARD,
    Guards,
    SourceInventory,
    SourceRoute,
    named_guards,
    signals,
)

_PATTERN_CALLS = {"path", "re_path", "url"}
_SAFE = {"GET", "HEAD", "OPTIONS"}
_VERBS = ("get", "post", "put", "patch", "delete")
_VIEW_METHODS = [
    (re.compile(r"^(?:Template|List|Detail|Redirect|Archive|\w*Archive)View$"), ("GET",)),
    (re.compile(r"^(?:Form|Create|Update|Delete)View$"), ("GET", "POST")),
]
_GENERIC_PARTS = {"List": "GET", "Retrieve": "GET", "Create": "POST", "Update": "PUT PATCH", "Destroy": "DELETE"}
_MODEL_ACTIONS = ("list", "create", "retrieve", "update", "partial_update", "destroy")
_ACTION_VERBS = {
    "list": ("GET", False),
    "create": ("POST", False),
    "retrieve": ("GET", True),
    "update": ("PUT", True),
    "partial_update": ("PATCH", True),
    "destroy": ("DELETE", True),
}
_PUBLIC_NAMES = {"AllowAny", "login_not_required", "login_exempt"}
_MAX_ROUTES = 20_000


@dataclass
class _Access:
    guards: Guards = Guards()
    #: Applies to requests that change data only, as `IsAuthenticatedOrReadOnly` does.
    writes: Guards = Guards()
    unknown: list[str] = field(default_factory=list)
    public: bool = False
    #: The code sets its own rule, so a default does not apply.
    own: bool = False
    #: File and line of the declarations.
    lines: list[tuple[str, int]] = field(default_factory=list)


@dataclass
class _View:
    """The code behind a URL: a function or class, and what wraps it at the registration."""

    module: _Module | None
    node: ast.AST | None
    actions: dict[str, str] | None = None
    wrappers: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class _Entry:
    path: str
    module: _Module
    line: int
    view: _View


def _served(module: _Module) -> bool:
    return not re.search(r"(?:^|/)(?:tests?|testing)(?:/|\.py$|_)|(?:^|/)test_[^/]*$|_tests?\.py$", module.rel)


class _Django:
    def __init__(self, root: Path, texts: dict[str, str]) -> None:
        self.repo = _Repository(root, texts)
        self.found = SourceInventory()
        self.read: set[str] = set()
        self.included: set[str] = set()
        self._routers: dict[tuple[str, str], list[tuple[_Module, ast.Call]]] = {}
        self.modules = [
            m
            for rel, text in texts.items()
            if ("urlpatterns" in text or "rest_framework" in text or "Router" in text)
            and (m := self.repo.module(rel)) is not None
        ]
        self.default = self._default_access(texts)

    # -- names -----------------------------------------------------------------
    def resolve(self, module: _Module, node: ast.AST | str | None, depth: int = 0) -> tuple[_Module, ast.AST] | None:
        """The definition or assigned value in the repository that a name or `module.name` stands for."""
        if depth > MAX_DEPTH or node is None:
            return None
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, (ast.Name, ast.Attribute)):
                holder = self._module_of(module, node.value)
                return self.resolve(holder, node.attr, depth + 1) if holder else None
            return None
        name = node.id if isinstance(node, ast.Name) else node
        if not isinstance(name, str):
            return None
        kinds = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        for statement in reversed(module.tree.body):
            if isinstance(statement, kinds) and statement.name == name:
                return module, statement
        if name in module.assigned:
            value = module.assigned[name][-1]
            if isinstance(value, ast.Name) and value.id != name:
                return self.resolve(module, value, depth + 1) or (module, value)
            return module, value
        found = self.repo.imported(module, name)
        if found and found[1]:
            return self.resolve(found[0], found[1], depth + 1)
        for statement in module.tree.body:
            if isinstance(statement, ast.ImportFrom) and any(a.name == "*" for a in statement.names):
                target = self.repo.find("." * statement.level + (statement.module or ""), module.rel)
                other = self.repo.module(target) if target and target != module.rel else None
                if other and (inner := self.resolve(other, name, depth + 1)):
                    return inner
        return None

    def _module_of(self, module: _Module, node: ast.AST) -> _Module | None:
        dotted = _dotted(node)
        if not dotted:
            return None
        found = self.repo.imported(module, dotted.split(".")[0])
        if found and found[1] is None and "." not in dotted:
            return found[0]
        source = module.imports.get(dotted.split(".")[0])
        if source and source[1] is None:
            target = self.repo.find(dotted, module.rel)
        elif source:
            prefix = source[0] + ("" if source[0].endswith(".") else ".") + (source[1] or "")
            target = self.repo.find(".".join([prefix, *dotted.split(".")[1:]]), module.rel)
        else:
            target = None
        return self.repo.module(target) if target else None

    def lineage(self, module: _Module, cls: ast.ClassDef) -> list[tuple[_Module, ast.ClassDef]]:
        """The class and its base classes in the repository, nearest first."""
        found, queue = [], [(module, cls)]
        while queue and len(found) < 32:
            current = queue.pop(0)
            if any(current[1] is c for _m, c in found):
                continue
            found.append(current)
            for base in current[1].bases:
                target = self.resolve(current[0], base)
                if target and isinstance(target[1], ast.ClassDef):
                    queue.append((target[0], target[1]))
        return found

    # -- URL patterns ------------------------------------------------------------
    def patterns(self, module: _Module) -> list[ast.AST]:
        found: list[ast.AST] = []
        for node in ast.walk(module.tree):
            if isinstance(node, ast.Assign) and any(_name(t) == "urlpatterns" for t in node.targets):
                found.append(node.value)
            elif (
                isinstance(node, (ast.AugAssign, ast.AnnAssign)) and _name(node.target) == "urlpatterns" and node.value
            ):
                found.append(node.value)
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and _name(node.func.value) == "urlpatterns"
                and node.func.attr in ("append", "extend", "insert")
                and node.args
            ):
                found.append(node.args[-1])
        return found

    def _all(self, module: _Module, prefix: str, seen: tuple) -> Iterator[_Entry]:
        """The routes of a module's `urlpatterns`, with the guard a later call puts around all of them."""
        nodes = self.patterns(module)
        around = [
            (node.lineno, [_name(a) or "" for a in node.args if _name(a) != "urlpatterns"])
            for node in nodes
            if isinstance(node, ast.Call) and any(_name(a) == "urlpatterns" for a in node.args)
        ]
        for node in nodes:
            names = [name for line, wrappers in around if line > node.lineno for name in wrappers]
            for entry in self.entries(module, node, prefix, seen):
                if names:
                    entry = replace(entry, view=replace(entry.view, wrappers=[*entry.view.wrappers, *names]))
                yield entry

    def entries(self, module: _Module, node: ast.AST, prefix: str, seen: tuple) -> Iterator[_Entry]:
        """The routes of an expression that stands for URL patterns."""
        if len(seen) > MAX_DEPTH:
            self.found.unread.add(module.rel)
            return
        if isinstance(node, (ast.List, ast.Tuple)):
            for item in node.elts:
                yield from self.entries(module, item, prefix, seen)
        elif isinstance(node, ast.Starred):
            yield from self.entries(module, node.value, prefix, seen)
        elif isinstance(node, ast.BinOp):
            yield from self.entries(module, node.left, prefix, seen)
            yield from self.entries(module, node.right, prefix, seen)
        elif isinstance(node, ast.IfExp):
            yield from self.entries(module, node.body, prefix, seen)
            yield from self.entries(module, node.orelse, prefix, seen)
        elif isinstance(node, ast.Call):
            yield from self._call(module, node, prefix, seen)
        elif isinstance(node, ast.Attribute) and node.attr in ("urls", "urlpatterns"):
            if router := self._router(module, node.value):
                yield from self._routed(router, prefix)
            elif node.attr == "urlpatterns" and (target := self._module_of(module, node.value)):
                yield from self._module_entries(target, prefix, seen)
        elif isinstance(node, (ast.Name, ast.Attribute)):
            name = _name(node)
            if name == "urlpatterns" and isinstance(node, ast.Name) and name in module.assigned:
                return  # `urlpatterns = urlpatterns + […]`: its other values are read anyway.
            target = self.resolve(module, node)
            key = (
                (target[0].rel, getattr(target[1], "lineno", 0), getattr(target[1], "col_offset", 0))
                if target
                else None
            )
            if target and key not in seen and not isinstance(target[1], (ast.FunctionDef, ast.ClassDef)):
                yield from self.entries(target[0], target[1], prefix, (*seen, key))

    def _module_entries(self, module: _Module, prefix: str, seen: tuple) -> Iterator[_Entry]:
        self.included.add(module.rel)
        if module.rel in seen:
            return
        yield from self._all(module, prefix, (*seen, module.rel))

    def _call(self, module: _Module, call: ast.Call, prefix: str, seen: tuple) -> Iterator[_Entry]:
        name = _name(call.func)
        if name in _PATTERN_CALLS and call.args or name in _PATTERN_CALLS and _argument(call, "route"):
            first = _argument(call, "route" if name == "path" else "regex", 0)
            text = self.repo.value(module, first) if not _translated(first) else self.repo.value(module, first.args[0])
            shown = UNKNOWN if text is None else text if name == "path" else _from_regex(text)
            target = _argument(call, "view", 1)
            if target is not None:
                yield from self._target(module, call, target, prefix + shown, seen, [])
        elif name in ("i18n_patterns", "format_suffix_patterns", "list", "tuple"):
            # `i18n_patterns` puts the language before the path.
            inner = prefix + ("<language>/" if name == "i18n_patterns" else "")
            for argument in call.args:
                yield from self.entries(module, argument, inner, seen)
        elif name == "include":
            yield from self._include(module, call, prefix, seen)
        elif name not in ("static", "staticfiles_urlpatterns"):
            target = self.resolve(module, call.func)
            if target and isinstance(target[1], ast.FunctionDef):
                for node in ast.walk(target[1]):
                    if isinstance(node, ast.Return) and node.value is not None:
                        yield from self.entries(target[0], node.value, prefix, (*seen, target[1].name))

    def _target(
        self, module: _Module, call: ast.Call, node: ast.AST, path: str, seen: tuple, wrappers: list[str]
    ) -> Iterator[_Entry]:
        if isinstance(node, ast.Call) and _name(node.func) in ("include", "decorator_include"):
            yield from self._include(module, node, path, seen)
            return
        if isinstance(node, ast.Attribute) and node.attr == "urls" and (router := self._router(module, node.value)):
            yield from self._routed(router, path)
            return
        yield _Entry(path, module, call.lineno, self._view(module, node, wrappers))

    def _include(self, module: _Module, call: ast.Call, prefix: str, seen: tuple) -> Iterator[_Entry]:
        target = _argument(call, "arg", len(call.args) - 1 if _name(call.func) == "decorator_include" else 0)
        if isinstance(target, ast.Tuple) and target.elts:
            target = target.elts[0]
        dotted = self.repo.value(module, target) if target is not None else None
        if dotted is not None:
            found = self.repo.find(dotted, module.rel)
            included = self.repo.module(found) if found else None
        elif isinstance(target, (ast.Name, ast.Attribute)) and not (
            isinstance(target, ast.Attribute)
            and target.attr in ("urls", "urlpatterns")
            and self._router(module, target.value)
        ):
            included = self._module_of(module, target)
        else:
            included = None
        if included:
            yield from self._module_entries(included, prefix, seen)
        elif dotted is None and target is not None:
            yield from self.entries(module, target, prefix, seen)
        else:
            # A package outside the repository serves everything below this path.
            yield _Entry(prefix, module, call.lineno, _View(None, None))

    # -- views -------------------------------------------------------------------
    def _view(self, module: _Module, node: ast.AST, wrappers: list[str]) -> _View:
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr == "as_view":
                target = self.resolve(module, node.func.value)
                actions = None
                if node.args and isinstance(node.args[0], ast.Dict):
                    pairs = zip(node.args[0].keys, node.args[0].values, strict=True)
                    actions = {str(k.value): str(v.value) for k, v in pairs if _text(k) and _text(v)}
                if target and isinstance(target[1], ast.ClassDef):
                    return _View(*target, actions, wrappers)
                return _View(module, node.func.value, actions, wrappers)
            inner = next((a for a in reversed(node.args) if isinstance(a, (ast.Call, ast.Name, ast.Attribute))), None)
            name = _dotted(node.func.func if isinstance(node.func, ast.Call) else node.func)
            return (
                self._view(module, inner, [*wrappers, name]) if inner is not None else _View(None, None, None, wrappers)
            )
        dotted = self.repo.value(module, node) if isinstance(node, ast.Constant) else None
        if dotted:
            site = self.repo.function(dotted, module.rel)
            owner = self.repo.module(site[0]) if site else None
            target = self.resolve(owner, dotted.rsplit(".", 1)[-1]) if owner else None
        else:
            target = self.resolve(module, node)
        if target and isinstance(target[1], ast.Call):
            # `orders = OrderView.as_view()` or `login_required(view)` under a name.
            return self._view(target[0], target[1], wrappers)
        if target and isinstance(target[1], (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return _View(*target, None, wrappers)
        return _View(None, None, None, wrappers)

    # -- routers -----------------------------------------------------------------
    def _router(self, module: _Module, node: ast.AST) -> tuple[_Module, str, ast.Call] | None:
        """(file, name, constructor) of a REST Framework router object."""
        name = _name(node)
        target = self.resolve(module, node) if name else None
        if not target or not isinstance(target[1], ast.Call):
            return None
        if not re.search(r"Router$", _name(target[1].func) or ""):
            return None
        own = next((n for n, values in target[0].assigned.items() if any(v is target[1] for v in values)), name)
        return target[0], own or "", target[1]

    def registrations(self) -> None:
        for module in self.modules:
            for call in module.calls:
                if isinstance(call.func, ast.Attribute) and call.func.attr in ("register", "extend") and call.args:
                    holder = call.func.value
                    if call.func.attr == "extend":
                        if not (isinstance(holder, ast.Attribute) and holder.attr == "registry"):
                            continue
                        holder = holder.value
                    if router := self._router(module, holder):
                        self._routers.setdefault((router[0].rel, router[1]), []).append((module, call))

    def _routed(self, router: tuple[_Module, str, ast.Call], prefix: str, depth: int = 0) -> Iterator[_Entry]:
        owner, name, constructor = router
        slash = _argument(constructor, "trailing_slash")
        end = "" if isinstance(slash, ast.Constant) and slash.value is False else "/"
        if re.search(r"Nested", _name(constructor.func) or "") and len(constructor.args) > 1:
            parent = self._router(owner, constructor.args[0])
            below = self.repo.value(owner, constructor.args[1])
            lookup = _text(_argument(constructor, "lookup")) or "parent"
            above = f"{UNKNOWN}/" if parent and parent[2] is constructor else self._parent_prefix(parent, depth)
            prefix += above + f"{_from_regex(below or UNKNOWN).strip('/')}/<{lookup}_pk>/"
        for module, call in self._routers.get((owner.rel, name), []):
            if isinstance(call.func, ast.Attribute) and call.func.attr == "extend":
                other = call.args[0].value if isinstance(call.args[0], ast.Attribute) else None
                inner = self._router(module, other) if other is not None else None
                if inner and depth < MAX_DEPTH and inner[:2] != router[:2]:
                    yield from self._routed(inner, prefix, depth + 1)
                continue
            text = self.repo.value(module, _argument(call, "prefix", 0))
            part = UNKNOWN if text is None else _from_regex(text)
            view = _argument(call, "viewset", 1)
            target = self.resolve(module, view) if view is not None else None
            base = prefix + (part + "/" if part else "")
            if not target or not isinstance(target[1], ast.ClassDef):
                yield _Entry(base, module, call.lineno, _View(None, None))
                continue
            lookup = self._attribute(target, "lookup_url_kwarg") or self._attribute(target, "lookup_field") or "pk"
            for action, verb, detail, url in self._actions(target):
                shown = base + (f"<{lookup}>/" if detail else "") + (f"{url}/" if url else "")
                yield _Entry(shown[:-1] + end, module, call.lineno, _View(*target, {verb.lower(): action}))

    def _parent_prefix(self, router: tuple[_Module, str, ast.Call] | None, depth: int) -> str:
        if router is None or depth >= MAX_DEPTH or not re.search(r"Nested", _name(router[2].func) or ""):
            return ""
        below = self.repo.value(router[0], router[2].args[1]) if len(router[2].args) > 1 else None
        lookup = _text(_argument(router[2], "lookup")) or "parent"
        above = self._router(router[0], router[2].args[0])
        if above and above[2] is router[2]:
            return f"{UNKNOWN}/"  # A name that a loop assigns again leads to itself.
        outer = self._parent_prefix(above, depth + 1)
        return outer + f"{_from_regex(below or UNKNOWN).strip('/')}/<{lookup}_pk>/"

    def _attribute(self, target: tuple[_Module, ast.ClassDef], name: str) -> str | None:
        for module, cls in self.lineage(*target):
            if (value := _class_value(cls, name)) is not None:
                return self.repo.value(module, value)
        return None

    def _actions(self, target: tuple[_Module, ast.ClassDef]) -> Iterator[tuple[str, str, bool, str]]:
        """(action, HTTP method, for one object, own path part) of a view set."""
        lineage = self.lineage(*target)
        named: set[str] = set()
        extra = []
        for _module, cls in lineage:
            for base in cls.bases:
                name = _name(base) or ""
                if name == "ModelViewSet":
                    named |= set(_MODEL_ACTIONS)
                elif name == "ReadOnlyModelViewSet":
                    named |= {"list", "retrieve"}
                elif name.endswith("ModelMixin"):
                    word = name.removesuffix("ModelMixin").lower()
                    named |= {"update", "partial_update"} if word == "update" else {word} & set(_MODEL_ACTIONS)
            for method in cls.body:
                if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                if method.name in _MODEL_ACTIONS:
                    named.add(method.name)
                action = next((d for d in method.decorator_list if _is_action(d)), None)
                if action is not None and method.name not in {e[0] for e in extra}:
                    extra.append((method.name, action))
        allowed = self._http_names(lineage)
        for action in _MODEL_ACTIONS:
            if action in named and (allowed is None or _ACTION_VERBS[action][0] in allowed):
                yield (action, *_ACTION_VERBS[action], "")
        for name, decorator in extra:
            detail = _argument(decorator, "detail", 1 if _name(decorator.func) == "action" else None)
            one = _name(decorator.func) == "detail_route" or bool(getattr(detail, "value", False))
            own = _argument(decorator, "url_path")
            url = _from_regex(self.repo.value(target[0], own) or UNKNOWN) if own is not None else name
            for verb in _strings(_argument(decorator, "methods", 0)) or ["GET"]:
                if allowed is None or verb.upper() in allowed:
                    yield name, verb.upper(), one, url

    def _http_names(self, lineage: list[tuple[_Module, ast.ClassDef]]) -> set[str] | None:
        for _module, cls in lineage:
            value = _class_value(cls, "http_method_names")
            if value is not None:
                names = _strings(value)
                return {n.upper() for n in names} if names else None
        return None

    # -- methods and access rules ------------------------------------------------
    def _serve(self, view: _View) -> Iterator[tuple[str, _Module, ast.AST]]:
        """(HTTP method, file, code) of a view."""
        module, node = view.module, view.node
        if module is None or node is None:
            return
        if not isinstance(node, ast.ClassDef):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for verb in _function_methods(node):
                    yield verb, module, node
            return
        lineage = self.lineage(module, node)

        def method(name: str) -> tuple[_Module, ast.AST] | None:
            return next(
                (
                    (m, f)
                    for m, cls in lineage
                    for f in cls.body
                    if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and f.name == name
                ),
                None,
            )

        if view.actions:
            for verb, action in view.actions.items():
                yield (verb.upper(), *(method(action) or (module, node)))
            return
        allowed = self._http_names(lineage)
        served: dict[str, tuple[_Module, ast.AST]] = {}
        for verb in _VERBS:
            if found := method(verb):
                served[verb.upper()] = found
        for _m, cls in lineage:
            for base in cls.bases:
                name = _name(base) or ""
                verbs = next((v for pattern, v in _VIEW_METHODS if pattern.match(name)), ())
                if name.endswith("APIView") and name != "APIView":
                    verbs = tuple(v for part, names in _GENERIC_PARTS.items() if part in name for v in names.split())
                for verb in verbs:
                    served.setdefault(verb, (module, node))
        for verb, site in served.items():
            if allowed is None or verb in allowed:
                yield verb, *site

    def _default_access(self, texts: dict[str, str]) -> _Access:
        """`DEFAULT_PERMISSION_CLASSES` of the settings, when all settings files that set it agree."""
        found = set()
        for rel, text in texts.items():
            if "DEFAULT_PERMISSION_CLASSES" not in text or not (module := self.repo.module(rel)) or not _served(module):
                continue
            for node in ast.walk(module.tree):
                if isinstance(node, ast.Dict):
                    for key, value in zip(node.keys, node.values, strict=True):
                        if _text(key) == "DEFAULT_PERMISSION_CLASSES":
                            found.add(tuple(name.rsplit(".", 1)[-1] for name in _strings(value)))
        if len(found) != 1:
            return _Access()
        access = _Access()
        for name in found.pop():
            self._permission(access, name)
        return access

    @staticmethod
    def _permission(access: _Access, name: str) -> None:
        if name in _PUBLIC_NAMES:
            access.public = True
            return
        guards, unknown = named_guards([name])
        if re.search(r"(?:Or)?ReadOnly$", name):
            access.writes |= guards
        elif re.match(r"Django(?:Model|Object)Permissions$", name):
            access.guards |= Guards(authn=True)
            access.writes |= guards
        else:
            access.guards |= guards
        access.unknown += unknown

    def _permissions(self, access: _Access, node: ast.AST | None) -> None:
        """Add the classes of a `permission_classes` list; `A | B` requires what both require."""
        if node is None:
            return
        access.own = True
        if isinstance(node, (ast.List, ast.Tuple)):
            if not node.elts:
                access.public = True
            for item in node.elts:
                self._permissions(access, item)
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            sides = _Access(), _Access()
            self._permissions(sides[0], node.left)
            self._permissions(sides[1], node.right)
            a, b = sides
            access.guards |= Guards(a.guards.authn and b.guards.authn, a.guards.authz and b.guards.authz)
            if a.unknown or b.unknown or a.guards != b.guards:
                access.unknown.append(ast.unparse(node)[:80])
        elif isinstance(node, ast.BinOp):
            self._permissions(access, node.left)
            self._permissions(access, node.right)
        elif isinstance(node, (ast.Name, ast.Attribute)):
            self._permission(access, _name(node) or "")
        elif isinstance(node, ast.Call):
            self._permission(access, _name(node.func) or "")
        else:
            access.unknown.append("permission_classes")

    def _decorators(self, access: _Access, rel: str, nodes: Iterable[ast.AST]) -> None:
        for node in nodes:
            call = node if isinstance(node, ast.Call) else None
            name = _name(call.func if call else node) or ""
            if name == "permission_classes" and call:
                self._permissions(access, call.args[0] if call.args else None)
            elif name == "method_decorator" and call and call.args:
                inner = call.args[0].elts if isinstance(call.args[0], (ast.List, ast.Tuple)) else [call.args[0]]
                self._decorators(access, rel, inner)
                continue
            elif name in ("action", "detail_route", "list_route") and call:
                given = _argument(call, "permission_classes")
                if given is None:
                    continue
                self._permissions(access, given)
            else:
                self._named(access, name)
                if name not in _PUBLIC_NAMES and named_guards([name])[0] == Guards() and name != "user_passes_test":
                    continue
            access.lines.append((rel, node.lineno))

    @staticmethod
    def _named(access: _Access, name: str) -> None:
        name = name.rsplit(".", 1)[-1]
        if name in _PUBLIC_NAMES:
            access.public = True
        elif name in ("user_passes_test", "UserPassesTestMixin"):
            access.guards |= Guards(True, True)
        else:
            access.guards |= named_guards([name])[0]

    def _access(self, view: _View, handler: ast.AST | None) -> _Access:
        access = _Access()
        for name in view.wrappers:
            self._named(access, name)
        module, node = view.module, view.node
        if module is None or node is None:
            return access
        if isinstance(node, ast.ClassDef):
            if handler is not None and handler is not node:
                self._decorators(access, module.rel, handler.decorator_list)
            for m, cls in self.lineage(module, node):
                rule = _class_value(cls, "permission_classes")
                if rule is not None and not access.own:
                    self._permissions(access, rule)
                    access.lines.append((m.rel, rule.lineno))
                if any(
                    isinstance(f, ast.FunctionDef) and f.name in ("get_permissions", "check_permissions")
                    for f in cls.body
                ):
                    access.unknown.append("get_permissions")
                self._decorators(access, m.rel, cls.decorator_list)
                for base in cls.bases:
                    # `SAMLViewMixin` names a protocol, `LoginRequiredMixin` a rule.
                    if re.search(
                        r"Required|Permission|Protected|Authenticated|Access|UserPassesTest", _name(base) or ""
                    ):
                        self._named(access, _name(base) or "")
        else:
            self._decorators(access, module.rel, getattr(node, "decorator_list", []))
        if not access.own and self._is_rest(module, node):
            default = self.default
            access = replace(
                access,
                guards=access.guards | default.guards,
                writes=access.writes | default.writes,
                unknown=[*access.unknown, *default.unknown],
                public=access.public or default.public,
            )
        return access

    def _is_rest(self, module: _Module, node: ast.AST) -> bool:
        if isinstance(node, ast.ClassDef):
            names = [_name(b) or "" for _m, c in self.lineage(module, node) for b in c.bases]
            return any(name.endswith(("APIView", "ViewSet")) for name in names)
        return any(_name(d.func) == "api_view" for d in getattr(node, "decorator_list", []) if isinstance(d, ast.Call))

    # -- output ------------------------------------------------------------------
    def routes(self) -> SourceInventory:
        self.registrations()
        listed = [m for m in self.modules if _served(m) and self.patterns(m)]
        entries = {m.rel: list(self._bounded(self._own(m))) for m in listed}
        places: dict[tuple, int] = {}
        for module in listed:
            self.read.add(module.rel)
            if module.rel in self.included:
                continue
            for entry in entries[module.rel]:
                site = (entry.module.rel, entry.line, id(entry.view.node), str(entry.view.actions), entry.path[-40:])
                places[site] = places.get(site, 0) + 1
                if places[site] <= MAX_CONTEXTS:
                    self._add(entry)
        return self.found

    def _own(self, module: _Module) -> Iterator[_Entry]:
        yield from self._all(module, "", (module.rel,))

    @staticmethod
    def _bounded(entries: Iterator[_Entry]) -> Iterator[_Entry]:
        for count, entry in enumerate(entries):
            if count >= _MAX_ROUTES:
                return
            yield entry

    def _add(self, entry: _Entry) -> None:
        served = list(self._serve(entry.view)) or [("ANY", entry.view.module, entry.view.node)]
        self.read.add(entry.module.rel)
        for verb, module, node in served:
            access = self._access(entry.view, node)
            required = access.guards | (Guards() if verb in _SAFE else access.writes)
            public = access.public
            if public:
                required = Guards()
            notes = ["declared public"] if public else []
            if access.unknown and not public:
                notes.append(UNKNOWN_GUARD + ", ".join(dict.fromkeys(access.unknown)))
            wrapped = named_guards([w for w in entry.view.wrappers if w not in _PUBLIC_NAMES])[0]
            around = Guards() if public else wrapped
            authn, authz = signals(required, "decorator_present")
            if around.authn:
                authn = "middleware_present"
            if around.authz:
                authz = "middleware_present"
            definition = isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            self.found.add(
                SourceRoute(
                    method=verb,
                    path="/" + re.sub(r"(?<!:)//+", "/", entry.path).lstrip("/"),
                    framework="django",
                    file=entry.module.rel,
                    line=entry.line,
                    module=module.rel if module and definition else None,
                    module_line=node.lineno if definition else None,
                    authn=authn,
                    authz=authz,
                    notes=notes,
                    guard_lines=sorted({line for rel, line in access.lines if rel == entry.module.rel}),
                )
            )


def _dotted(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        head = _dotted(node.value)
        return f"{head}.{node.attr}" if head else ""
    return ""


def _text(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _strings(node: ast.AST | None) -> list[str]:
    items = node.elts if isinstance(node, (ast.List, ast.Tuple, ast.Set)) else [node]
    return [text for item in items if (text := _text(item)) is not None]


def _translated(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Call) and _name(node.func) in ("_", "gettext_lazy", "pgettext_lazy") and bool(node.args)


def _class_value(cls: ast.ClassDef, name: str) -> ast.AST | None:
    for statement in reversed(cls.body):
        if isinstance(statement, ast.Assign) and any(_name(t) == name for t in statement.targets):
            return statement.value
        if isinstance(statement, ast.AnnAssign) and _name(statement.target) == name:
            return statement.value
    return None


def _is_action(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and _name(node.func) in ("action", "detail_route", "list_route")


def _function_methods(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    for decorator in node.decorator_list:
        name = _name(decorator.func if isinstance(decorator, ast.Call) else decorator)
        if name in ("api_view", "require_http_methods") and isinstance(decorator, ast.Call):
            verbs = _strings(
                _argument(decorator, "http_method_names" if name == "api_view" else "request_method_list", 0)
            )
            return [v.upper() for v in verbs if v.upper() not in ("HEAD", "OPTIONS")] or ["GET"]
        if name in ("require_GET", "require_safe"):
            return ["GET"]
        if name == "require_POST":
            return ["POST"]
    return ["ANY"]


def _from_regex(pattern: str) -> str:
    """A URL regular expression as a path: groups as `<name>`, without anchors."""
    out, i = [], 0
    while i < len(pattern):
        char = pattern[i]
        if char == "\\" and i + 1 < len(pattern):
            if pattern[i + 1] not in "AZz":
                out.append(pattern[i + 1] if not pattern[i + 1].isalnum() else "")
            i += 2
        elif char == "(":
            depth, end = 0, i
            while end < len(pattern):
                if pattern[end] == "\\":
                    end += 1
                elif pattern[end] == "(":
                    depth += 1
                elif pattern[end] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                end += 1
            named = re.match(r"\(\?P<(\w+)>", pattern[i:])
            if named:
                out.append(f"<{named.group(1)}>")
            elif not pattern.startswith("(?", i):
                out.append("<value>")
            elif pattern.startswith("(?:", i):
                inner = pattern[i + 3 : end]
                out.append(_from_regex(inner) if "|" not in inner else "<value>")
            i = end + 1
        else:
            if char not in "^$?*+":
                out.append(char)
            i += 1
    return "".join(out)


def django_routes(root: Path, texts: dict[str, str]) -> tuple[SourceInventory, set[str]]:
    """The routes of Django code, and the files whose URL patterns were read."""
    if not any("urlpatterns" in text for text in texts.values()):
        return SourceInventory(), set()
    django = _Django(root, texts)
    return django.routes(), django.read
