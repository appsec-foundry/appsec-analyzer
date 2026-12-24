"""analyzers/connexion_routes.py: routes a Connexion application registers from an OpenAPI file.

Connexion has no route decorators: ``app.add_api("openapi.yml")`` registers one
route per operation of the description, and ``operationId`` names the Python
function that serves it. This module finds those calls, resolves the file, the
base path and the handler the way Connexion does, and returns the routes.

Only a file that a call loads counts. Values are read from literals, constants
assigned once, and ``os.path`` or ``pathlib`` expressions; repository code never
runs. A call whose file cannot be resolved, and a description that cannot be
read completely, are returned as unread, so the gap stays visible.
"""

from __future__ import annotations

import ast
import posixpath
import re
import warnings
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple

from analyzers.openapi_spec import UNRESOLVED, Operation, Specification, read_specification

_APP_CLASSES = {"App", "FlaskApp", "AsyncApp", "AioHttpApp", "ConnexionMiddleware"}
_REST_RESOLVERS = {"RestyResolver", "MethodViewResolver", "MethodResolver"}
_SPEC_SUFFIXES = (".yaml", ".yml", ".json")
_MAX_DEPTH = 12
#: Stands for the repository root in evaluated paths, so that a path outside it is recognized.
_ROOT = "/__repository__"


class ConnexionRoute(NamedTuple):
    method: str
    path: str
    #: The handler function, or the operation in the description when the function is not found.
    file: str
    line: int
    handler_found: bool
    notes: list[str]


@dataclass
class ConnexionInventory:
    routes: list[ConnexionRoute] = field(default_factory=list)
    unread: set[str] = field(default_factory=set)


def _name(node: ast.AST | None) -> str | None:
    """The last identifier of `name` or `object.name`."""
    return node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else None


def _argument(call: ast.Call, keyword: str, position: int | None = None) -> ast.AST | None:
    for item in call.keywords:
        if item.arg == keyword:
            return item.value
    if position is not None and len(call.args) > position and not isinstance(call.args[position], ast.Starred):
        return call.args[position]
    return None


class _Module:
    """One parsed Python file: its imports, assignments and definitions."""

    def __init__(self, rel: str, tree: ast.Module) -> None:
        self.rel = rel
        self.tree = tree
        self.assigned: dict[str, list[ast.AST]] = {}
        # local name -> (module, attribute or None for the module itself)
        self.imports: dict[str, tuple[str, str | None]] = {}
        self.calls: list[ast.Call] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if name := _name(target):
                        self.assigned.setdefault(name, []).append(node.value)
            elif isinstance(node, ast.AnnAssign) and node.value is not None and (name := _name(node.target)):
                self.assigned.setdefault(name, []).append(node.value)
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    source = "." * node.level + (node.module or "")
                    self.imports[alias.asname or alias.name] = (source, alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    self.imports[alias.asname or alias.name.split(".")[0]] = (alias.name, None)
            elif isinstance(node, ast.Call):
                self.calls.append(node)
        self.uses_connexion = any(source.split(".")[0] == "connexion" for source, _ in self.imports.values())


class _Repository:
    def __init__(self, root: Path, texts: dict[str, str]) -> None:
        self.root = root
        self.texts = texts
        self.modules: dict[str, _Module | None] = {}

    def module(self, rel: str) -> _Module | None:
        if rel not in self.modules:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", SyntaxWarning)
                    self.modules[rel] = _Module(rel, ast.parse(self.texts[rel]))
            except (SyntaxError, ValueError, RecursionError, MemoryError, KeyError):
                self.modules[rel] = None
        return self.modules[rel]

    def find(self, dotted: str, near: str) -> str | None:
        """The file of a module as `near` or the program next to it would import it."""
        level = len(dotted) - len(dotted.lstrip("."))
        parts = [p for p in dotted.split(".") if p]
        folders = [p.as_posix() for p in Path(near).parents]
        bases = folders[level - 1 : level] if level else [*folders, "src"]
        for base in bases:
            stem = posixpath.normpath(posixpath.join(base, *parts))
            for candidate in (f"{stem}.py", posixpath.normpath(f"{stem}/__init__.py")):
                if candidate in self.texts:
                    return candidate
        return None

    def imported(self, module: _Module, name: str) -> tuple[_Module, str | None] | None:
        """The repository module a local name comes from, and the name there (None for the module itself)."""
        source, attribute = module.imports.get(name, (None, None))
        if source is None:
            return None
        if attribute is not None:
            submodule = self.find(source + ("" if source.endswith(".") else ".") + attribute, module.rel)
            if submodule and (found := self.module(submodule)):
                return found, None
        target = self.find(source, module.rel) if source.strip(".") or attribute else None
        found = self.module(target) if target else None
        return (found, attribute) if found else None

    # -- values --------------------------------------------------------------
    def value(self, module: _Module, node: ast.AST | None, depth: int = 0) -> str | None:
        """The string or path an expression evaluates to, or None. Paths in the repository start with `_ROOT`."""
        if node is None or depth > _MAX_DEPTH:
            return None

        def read(child: ast.AST | None) -> str | None:
            return self.value(module, child, depth + 1)

        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else None
        if isinstance(node, ast.JoinedStr):
            parts = [read(p.value if isinstance(p, ast.FormattedValue) else p) for p in node.values]
            return None if None in parts else "".join(parts)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
            left, right = read(node.left), read(node.right)
            if left is None or right is None:
                return None
            return left + right if isinstance(node.op, ast.Add) else posixpath.join(left, right)
        if isinstance(node, ast.Name) and node.id == "__file__":
            return f"{_ROOT}/{module.rel}"
        if isinstance(node, (ast.Name, ast.Attribute)):
            if isinstance(node, ast.Attribute) and node.attr == "parent":
                base = read(node.value)
                return posixpath.dirname(base) if base else None
            return self._constant(module, node, depth)
        if isinstance(node, ast.Subscript) and _name(node.value) == "parents" and isinstance(node.value, ast.Attribute):
            base, index = read(node.value.value), node.slice
            if base and isinstance(index, ast.Constant) and isinstance(index.value, int) and 0 <= index.value < 20:
                for _ in range(index.value + 1):
                    base = posixpath.dirname(base)
                return base
            return None
        if isinstance(node, ast.Call):
            return self._path_call(node, read)
        return None

    @staticmethod
    def _path_call(call: ast.Call, read) -> str | None:
        name = _name(call.func)
        if name in {"getcwd", "cwd"} and not call.args:
            return _ROOT
        arguments = [read(argument) for argument in call.args]
        if None in arguments:
            return None
        if name in {"resolve", "absolute", "as_posix"} and isinstance(call.func, ast.Attribute):
            return read(call.func.value)
        if name == "joinpath" and isinstance(call.func, ast.Attribute):
            base = read(call.func.value)
            return posixpath.join(base, *arguments) if base is not None else None
        if not arguments:
            return None
        if name == "dirname":
            return posixpath.dirname(arguments[0])
        if name in {"abspath", "realpath", "normpath", "str", "fspath"}:
            return arguments[0]
        if name in {"Path", "PurePath", "PosixPath"}:
            return posixpath.join(*arguments)
        if name == "join" and isinstance(call.func, ast.Attribute) and not isinstance(call.func.value, ast.Constant):
            return posixpath.join(*arguments)
        return None

    def _constant(self, module: _Module, node: ast.Name | ast.Attribute, depth: int) -> str | None:
        name = _name(node)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in module.imports:
            found = self.imported(module, node.value.id)
            if found is None or found[1] is not None:
                return None
            module = found[0]
        elif name not in module.assigned and (found := self.imported(module, name)) and found[1]:
            module, name = found
        values = module.assigned.get(name) or []
        return self.value(module, values[0], depth + 1) if len(values) == 1 else None

    # -- applications --------------------------------------------------------
    def is_app(self, module: _Module, node: ast.AST) -> bool:
        if not isinstance(node, ast.Call):
            return False
        if isinstance(node.func, ast.Attribute):
            head = node.func.value
            source = module.imports.get(head.id, ("", None))[0] if isinstance(head, ast.Name) else ""
            return node.func.attr in _APP_CLASSES and source.split(".")[0] == "connexion"
        if isinstance(node.func, ast.Name):
            source, attribute = module.imports.get(node.func.id, ("", None))
            return attribute in _APP_CLASSES and source.split(".")[0] == "connexion"
        return False

    def apps(self, module: _Module, node: ast.AST) -> list[tuple[_Module, ast.Call]]:
        """The Connexion constructor calls behind the object `add_api` is called on."""
        if self.is_app(module, node):
            return [(module, node)]
        name = _name(node)
        if name is None:
            return []
        local = [(module, v) for v in module.assigned.get(name, []) if self.is_app(module, v)]
        if local:
            return local
        head = node.value.id if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) else name
        found = self.imported(module, head)
        if found is None:
            return []
        source, attribute = found
        return [(source, v) for v in source.assigned.get(attribute or name, []) if self.is_app(source, v)]

    # -- handlers ------------------------------------------------------------
    def function(self, dotted: str, near: str) -> tuple[str, int] | None:
        """(file, line) of the function an `operationId` names: `package.module.function` or `….Class.method`."""
        parts = dotted.split(".")
        if not all(part.isidentifier() for part in parts):
            return None
        for cut in range(len(parts) - 1, 0, -1):
            rel = self.find(".".join(parts[:cut]), near)
            if rel:
                return self._definition(rel, parts[cut:])
        return None

    def _definition(self, rel: str, attributes: list[str], depth: int = 0) -> tuple[str, int] | None:
        module = self.module(rel)
        if module is None or depth > _MAX_DEPTH:
            return None
        scope: list[ast.stmt] = module.tree.body
        for index, attribute in enumerate(attributes):
            kinds = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
            # The last definition of a name is the one an import returns.
            node = next((n for n in reversed(scope) if isinstance(n, kinds) and n.name == attribute), None)
            if node is None:
                # A package often re-exports its handlers from a submodule.
                found = self.imported(module, attribute) if index == 0 else None
                rest = attributes[1:]
                if found is None or not (found[1] or rest):
                    return None
                return self._definition(found[0].rel, [found[1], *rest] if found[1] else rest, depth + 1)
            if isinstance(node, ast.ClassDef):
                scope = node.body
                continue
            return (rel, node.lineno) if index == len(attributes) - 1 else None
        return None


def _within(path: str) -> str | None:
    """The repository-relative form of an evaluated absolute path."""
    normal = posixpath.normpath(path)
    return normal[len(_ROOT) + 1 :] if normal.startswith(_ROOT + "/") else None


def _camelize(name: str) -> str:
    return "".join(part[:1].upper() + part[1:] for part in name.split("_"))


class _Resolver(NamedTuple):
    """How operations become function names; `kind` None is a resolver this module cannot follow."""

    kind: str | None = "Resolver"
    module: str = ""
    collection: str = "search"

    def dotted(self, operation: Operation) -> str | None:
        if self.kind is None:
            return None
        name = operation.operation_id
        if name:
            prefix = operation.controller or (self.module if self.kind == "RelativeResolver" else "")
            return f"{prefix}.{name}" if prefix else name
        if self.kind not in _REST_RESOLVERS:
            return None
        parts = [p for p in operation.path.split("/") if p]
        resource = ".".join(p for p in parts if not (p[0] == "{" and p[-1] == "}")).replace("-", "_")
        module = operation.controller or (f"{self.module}.{resource}" if resource else self.module)
        collection = operation.method == "GET" and resource and parts[-1][0] != "{"
        function = self.collection if collection else operation.method.lower()
        if self.kind == "RestyResolver":
            return f"{module}.{function}"
        package, _, view = module.rpartition(".")
        return f"{package}.{_camelize(view)}View.{function}" if package else None


def _resolver(repository: _Repository, module: _Module, node: ast.AST | None) -> _Resolver:
    if isinstance(node, ast.Name) and len(module.assigned.get(node.id, [])) == 1:
        node = module.assigned[node.id][0]
    if node is None or isinstance(node, ast.Constant) and node.value is None:
        return _Resolver()
    kind = _name(node.func) if isinstance(node, ast.Call) else None
    if kind == "Resolver" and not node.args and not node.keywords:
        return _Resolver()
    if kind not in _REST_RESOLVERS | {"RelativeResolver"}:
        return _Resolver(None)
    base = repository.value(
        module, _argument(node, "root_path" if kind == "RelativeResolver" else "default_module_name", 0)
    )
    named = _argument(node, "collection_endpoint_name", 1)
    collection = repository.value(module, named) if named is not None else "search"
    return _Resolver(kind, base, collection) if base and collection else _Resolver(None)


def _template_values(repository: _Repository, module: _Module, node: ast.AST | None) -> dict[str, str]:
    if not isinstance(node, ast.Dict):
        return {}
    pairs = ((repository.value(module, k), repository.value(module, v)) for k, v in zip(node.keys, node.values))
    return {key: value for key, value in pairs if key is not None and value is not None}


def _specification_file(
    repository: _Repository, module: _Module, value: str | None, apps: list
) -> tuple[str, _Module, ast.Call | None] | None:
    """The repository file the call loads, relative to the application's `specification_dir`, and that application."""
    if value is None:
        return None
    for owner, app in apps or [(module, None)]:
        folder = _argument(app, "specification_dir") if app else None
        directory = repository.value(owner, folder) if folder is not None else ""
        if directory is None:
            # Outside the repository; a file given with its full path does not depend on the folder.
            directory = "/"
        base = posixpath.join(_ROOT, posixpath.dirname(owner.rel))
        found = _within(posixpath.join(base, directory, value))
        if found and (repository.root / found).is_file():
            return found, owner, app
    return None


def _routes(
    repository: _Repository, spec: Specification, base: str | None, resolver: _Resolver, near: str
) -> Iterable[ConnexionRoute]:
    for operation in spec.operations:
        notes = []
        if base is None or UNRESOLVED in base:
            notes.append("connexion: base path unresolved")
        dotted = resolver.dotted(operation)
        found = repository.function(dotted, near) if dotted else None
        if found is None:
            notes.append("connexion: handler function unresolved")
        if operation.security_declared:
            # What the description declares is no proof that the application enforces it.
            notes.append("openapi: security declared, enforcement not shown")
        file, line = found or (operation.file, operation.line)
        prefix = base if base and UNRESOLVED not in base else ""
        yield ConnexionRoute(operation.method, prefix + operation.path, file, line, found is not None, notes)


def connexion_routes(root: Path, texts: dict[str, str]) -> ConnexionInventory:
    """Routes of every `add_api` call on a Connexion application. ``texts`` maps each Python file to its source."""
    inventory = ConnexionInventory()
    if not any("connexion" in text for text in texts.values()):
        return inventory
    repository = _Repository(root, texts)
    calling = [
        m for rel, text in sorted(texts.items()) if re.search(r"\badd_api\b", text) and (m := repository.module(rel))
    ]
    for module in calling:
        for call in module.calls:
            if not isinstance(call.func, ast.Attribute) or call.func.attr != "add_api":
                continue
            apps = repository.apps(module, call.func.value)
            literal = repository.value(module, _argument(call, "specification", 0))
            # Other libraries have an `add_api` too, such as Flask-AppBuilder, which takes a class.
            if not apps and not module.uses_connexion and not (literal or "").lower().endswith(_SPEC_SUFFIXES):
                continue
            if not apps:
                every = [
                    (m, c)
                    for rel, text in sorted(texts.items())
                    if "connexion" in text and (m := repository.module(rel))
                    for c in m.calls
                    if repository.is_app(m, c)
                ]
                apps = every if len(every) == 1 else []
            loaded = _specification_file(repository, module, literal, apps)
            if loaded is None:
                inventory.unread.add(module.rel)
                continue
            file, owner, app = loaded
            values = _template_values(repository, owner, _argument(app, "arguments")) if app else {}
            values |= _template_values(repository, module, _argument(call, "arguments", 2))
            specification = read_specification(root, file, values)
            if specification is None or specification.incomplete:
                inventory.unread.add(file)
            if specification is None:
                continue
            override = _argument(call, "base_path", 1)
            if override is None or isinstance(override, ast.Constant) and override.value is None:
                base = specification.base_path
            else:
                base = repository.value(module, override)
                base = base.rstrip("/") if base is not None else None
            chosen = _argument(call, "resolver")
            resolver = (
                _resolver(repository, module, chosen)
                if chosen is not None
                else _resolver(repository, owner, _argument(app, "resolver") if app else None)
            )
            inventory.routes.extend(_routes(repository, specification, base, resolver, owner.rel))
    return inventory
