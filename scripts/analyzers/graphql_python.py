"""analyzers/graphql_python.py: GraphQL operations in Python code (REQ-061).

Reads Graphene and Strawberry root types, schema text in strings, and the
functions bound to it with Ariadne. The code is parsed, never executed; a part
the source does not show leaves its file reported as unread.
"""

from __future__ import annotations

import ast
import re
import warnings
from collections.abc import Iterator
from dataclasses import dataclass

from analyzers.graphql_sdl import KINDS, ROOT_TYPE_RE, Handler, Operation, operations, root_types

_MAX_DEPTH = 8
#: Graphene field options that are no arguments of the operation.
_FIELD_OPTIONS = frozenset(
    {"args", "default_value", "deprecation_reason", "description", "name", "required", "resolver", "source"}
    | {"of_type", "type_", "type", "_creation_counter", "connection_field_factory", "batching"}
)
_IDENTITY_RE = re.compile(r"(?i)user|auth|session|identity|account|viewer|principal")
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


@dataclass
class _Class:
    rel: str
    node: ast.ClassDef


def _camel(name: str) -> str:
    """`read_and_burn` as Graphene and Strawberry publish it."""
    first, *rest = name.split("_")
    return first + "".join(part.capitalize() if part else "_" for part in rest)


def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return ".".join(reversed([*parts, node.id])) if isinstance(node, ast.Name) else ""


def _text(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _keyword(call: ast.Call, *names: str) -> ast.AST | None:
    return next((k.value for k in call.keywords if k.arg in names), None)


class PyGraphql:
    """GraphQL schemas and resolvers of one repository's Python files."""

    def __init__(self, texts: dict[str, str]) -> None:
        self.texts = texts
        self.trees: dict[str, ast.Module] = {}
        self.unread: set[str] = set()
        self.builders: set[str] = set()
        self.classes: dict[str, list[_Class]] = {}
        self.functions: dict[str, list[tuple[str, ast.AST]]] = {}
        for rel, text in texts.items():
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    self.trees[rel] = ast.parse(text)
            except (SyntaxError, ValueError, RecursionError):
                if re.search(r"^\s*(?:import|from)\s+(?:graphene|strawberry|ariadne)\b", text, re.MULTILINE):
                    self.unread.add(rel)
                continue
            for node in self.trees[rel].body:
                if isinstance(node, ast.ClassDef):
                    self.classes.setdefault(node.name, []).append(_Class(rel, node))
                elif isinstance(node, _FUNCTIONS):
                    self.functions.setdefault(node.name, []).append((rel, node))

    # -- names -------------------------------------------------------------
    def _nearest(self, rel: str, dotted: str, table: dict[str, list]) -> object | None:
        """The definition ``dotted`` names in ``rel``: there, in the module it is imported from, or the only one."""
        *prefix, name = dotted.split(".")
        for node in ast.walk(self.trees[rel]):
            if not isinstance(node, (ast.ImportFrom, ast.Import)):
                continue
            for alias in node.names:
                local = alias.asname or alias.name
                if prefix and local in (prefix[0], ".".join(prefix)):
                    module = alias.name.split(".") if isinstance(node, ast.Import) else [alias.name]
                    base = (getattr(node, "module", None) or "").split(".")
                    prefix = [p for p in [*base, *module, *(prefix[1:] if local == prefix[0] else [])] if p]
                    return self._in_module(table.get(name, []), prefix)
                if not prefix and local == name and isinstance(node, ast.ImportFrom):
                    return self._in_module(table.get(alias.name, []), [p for p in (node.module or "").split(".") if p])
        if prefix:
            return None
        rows = table.get(name, [])
        return next((row for row in rows if self._file(row) == rel), None)

    @staticmethod
    def _file(row) -> str:
        return row.rel if isinstance(row, _Class) else row[0]

    def _in_module(self, rows: list, module: list[str]) -> object | None:
        """The row whose file is the module; a package that hands the name on leads to its only definition below."""

        def parts(row):
            path = self._file(row).removesuffix(".py").removesuffix("/__init__").split("/")
            return path

        exact = [row for row in rows if not module or parts(row)[-len(module) :] == module]
        if len(exact) == 1:
            return exact[0]
        below = [row for row in rows if module and f"/{'/'.join(module)}/" in f"/{self._file(row)}"]
        return below[0] if len(below) == 1 and not exact else None

    # -- reading -----------------------------------------------------------
    def read(self) -> tuple[list[Operation], dict[str, str]]:
        """Every operation the code defines, and the names of the types that hold them."""
        roots: dict[str, str] = {}
        documents = list(self._schema_texts())
        for _rel, text, _line in documents:
            roots.update(root_types(text))
        found: list[Operation] = []
        for rel, text, line in documents:
            read, complete = operations(text, rel, line, roots)
            found.extend(read)
            if not complete:
                self.unread.add(rel)
        for rel, tree in self.trees.items():
            library = self._library(tree)
            if not library and not re.search(r"\bfrom graphql\b|\bimport graphql\b", self.texts[rel]):
                continue
            for call in (n for n in ast.walk(tree) if isinstance(n, ast.Call)):
                callee = _dotted(call.func).rsplit(".", 1)[-1]
                if callee in ("make_executable_schema", "build_schema", "GraphQLSchema"):
                    self.builders.add(rel)
                if callee == "GraphQLSchema":
                    # graphql-core objects are not read.
                    self.unread.add(rel)
                if callee == "Schema" or (library and callee == "FederatedSchema"):
                    found.extend(self._schema(rel, call, library))
        unique: dict[tuple, Operation] = {}
        for operation in found:
            unique.setdefault((operation.kind, operation.name, operation.file, operation.line), operation)
        return list(unique.values()), roots

    @staticmethod
    def _library(tree: ast.Module) -> str:
        for node in ast.walk(tree):
            names = (
                [a.name for a in node.names]
                if isinstance(node, ast.Import)
                else [node.module or ""]
                if isinstance(node, ast.ImportFrom)
                else []
            )
            for name in names:
                if name.split(".")[0] in ("graphene", "strawberry", "graphene_django", "graphene_sqlalchemy"):
                    return "strawberry" if name.startswith("strawberry") else "graphene"
        return ""

    def _schema_texts(self) -> Iterator[tuple[str, str, int]]:
        for rel, tree in self.trees.items():
            if "Query" not in self.texts[rel] and "Mutation" not in self.texts[rel]:
                continue
            docs = {
                id(node.body[0].value)
                for node in ast.walk(tree)
                if isinstance(node, (ast.Module, ast.ClassDef, *_FUNCTIONS))
                and node.body
                and isinstance(node.body[0], ast.Expr)
            }
            for node in ast.walk(tree):
                if (text := _text(node)) and id(node) not in docs and ROOT_TYPE_RE.search(text):
                    yield rel, text, node.lineno

    def _schema(self, rel: str, call: ast.Call, library: str) -> list[Operation]:
        """The operations of the root types a `Schema(query=…, mutation=…)` call names."""
        given = dict(zip(("query", "mutation", "subscription"), call.args, strict=False))
        given.update({k.arg: k.value for k in call.keywords if k.arg in ("query", "mutation", "subscription")})
        if not library or not given:
            return []
        self.builders.add(rel)
        plain = _keyword(call, "auto_camelcase")
        publish = str if isinstance(plain, ast.Constant) and plain.value is False else _camel
        found = []
        for kind, value in given.items():
            if isinstance(value, ast.Constant) and value.value is None:
                continue
            root = self._nearest(rel, _dotted(value), self.classes) if _dotted(value) else None
            if root is None:
                self.unread.add(rel)
                continue
            found += self._root(root, kind.capitalize(), publish, frozenset())
        return found

    def _root(self, cls: _Class, kind: str, publish, seen: frozenset) -> list[Operation]:
        """The fields of a root type and of the repository classes it inherits from."""
        if id(cls.node) in seen or len(seen) > _MAX_DEPTH:
            return []
        found = []
        for base in cls.node.bases:
            dotted = _dotted(base)
            if not dotted or dotted.rsplit(".", 1)[-1] in ("ObjectType", "object", "Generic"):
                continue
            parent = self._nearest(cls.rel, dotted, self.classes)
            if parent is None:
                self.unread.add(cls.rel)
            else:
                found += self._root(parent, kind, publish, seen | {id(cls.node)})
        methods = {n.name: n for n in cls.node.body if isinstance(n, _FUNCTIONS)}
        for node in cls.node.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                name, value = node.targets[0].id, node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                name, value = node.target.id, node.value
            elif isinstance(node, _FUNCTIONS):
                found += self._strawberry_method(cls, node, kind, publish)
                continue
            else:
                continue
            if name.startswith("_"):
                continue
            operation = self._field(cls, name, value, kind, publish, methods)
            if operation:
                operation.line = node.lineno
                found.append(operation)
        # Fields a decorator or a loop adds stay unseen, so a root type without any is a gap.
        if not found and not seen:
            self.unread.add(cls.rel)
        return found

    def _strawberry_method(self, cls: _Class, node, kind: str, publish) -> list[Operation]:
        for decorator in node.decorator_list:
            call = decorator if isinstance(decorator, ast.Call) else None
            name = _dotted(call.func if call else decorator)
            if name.split(".")[0] not in ("strawberry", "strawberry_django", "gql") or name.rsplit(".", 1)[-1] not in (
                "field",
                "mutation",
                "subscription",
                "connection",
            ):
                continue
            named = _text(_keyword(call, "name")) if call else None
            operation = Operation(
                kind,
                named or publish(node.name),
                cls.rel,
                decorator.lineno,
                args=[publish(a) for a in _parameters(node)],
                returns=_type_name(node.returns),
            )
            self._attach(operation, cls.rel, node)
            return [operation]
        return []

    def _field(self, cls: _Class, name: str, value, kind: str, publish, methods: dict) -> Operation | None:
        if not isinstance(value, ast.Call):
            return None
        callee = _dotted(value.func)
        operation = Operation(kind, _text(_keyword(value, "name")) or publish(name), cls.rel, value.lineno)
        if callee.endswith(".Field") and callee.split(".")[0] != "graphene":
            # `CreatePaste.Field()`: the mutation class holds the arguments and the code.
            target = self._nearest(cls.rel, callee.removesuffix(".Field"), self.classes)
            if target:
                self._mutation(operation, target, publish)
            return operation
        if callee.split(".")[0] in ("strawberry", "strawberry_django") or _dotted(value.func) == "strawberry":
            function = _keyword(value, "resolver") or (value.args[0] if value.args else None)
            found = (
                self._nearest(cls.rel, _dotted(function), self.functions) if function and _dotted(function) else None
            )
            if found:
                operation.args = [publish(a) for a in _parameters(found[1])]
                self._attach(operation, *found)
            return operation
        given = _keyword(value, "args")
        operation.args = [publish(k.arg) for k in value.keywords if k.arg and k.arg not in _FIELD_OPTIONS]
        if isinstance(given, ast.Dict):
            operation.args += [publish(t) for key in given.keys if (t := _text(key))]
        operation.returns = _type_name(value.args[0]) if value.args else callee.rsplit(".", 1)[-1]
        resolver = _keyword(value, "resolver")
        if resolver is not None and _dotted(resolver):
            found = self._nearest(cls.rel, _dotted(resolver), self.functions)
            if found:
                self._attach(operation, *found)
        elif f"resolve_{name}" in methods:
            self._attach(operation, cls.rel, methods[f"resolve_{name}"])
        return operation

    def _mutation(self, operation: Operation, cls: _Class, publish) -> None:
        for node in cls.node.body:
            if isinstance(node, ast.ClassDef) and node.name in ("Arguments", "Input"):
                for item in node.body:
                    target = item.targets[0] if isinstance(item, ast.Assign) else getattr(item, "target", None)
                    if isinstance(target, ast.Name):
                        operation.args.append(publish(target.id))
            elif isinstance(node, _FUNCTIONS) and node.name in ("mutate", "mutate_and_get_payload", "perform_mutation"):
                self._attach(operation, cls.rel, node)
        operation.returns = cls.node.name

    def _attach(self, operation: Operation, rel: str, node) -> None:
        handler = self._handler(rel, node)
        operation.module, operation.module_line = handler.file, handler.line
        operation.guards, operation.checks_identity = handler.guards, handler.checks_identity

    def _handler(self, rel: str, node) -> Handler:
        first = min([node.lineno, *(d.lineno for d in node.decorator_list)])
        lines = self.texts[rel].split("\n")[first - 1 : node.end_lineno]
        return Handler(rel, node.lineno, "\n".join(lines), _checks_identity(node))

    # -- functions bound to schema text ------------------------------------
    def resolvers(self, roots: dict[str, str]) -> dict[tuple[str, str], list[Handler]]:
        """(kind, operation) to the functions Ariadne and Tartiflette code binds to it."""
        found: dict[tuple[str, str], list[Handler]] = {}
        names = {**{kind: kind for kind in KINDS}, **roots}

        def add(kind, name, rel, node):
            found.setdefault((kind, name), []).append(self._handler(rel, node))

        for rel, tree in self.trees.items():
            bound = self._bound_names(tree, names)
            for node in ast.walk(tree):
                if isinstance(node, _FUNCTIONS):
                    for d in (d for d in node.decorator_list if isinstance(d, ast.Call)):
                        owner, _, verb = _dotted(d.func).rpartition(".")
                        name = _text(d.args[0]) if d.args else None
                        kind = self._bound_kind(rel, owner, bound, names)
                        if name and verb in ("field", "source") and kind:
                            add(kind, name, rel, node)
                        elif name and verb in ("Resolver", "Subscription"):
                            type_name, _, operation = name.partition(".")
                            if type_name in names and operation:
                                add(names[type_name], operation, rel, node)
                elif isinstance(node, ast.Call) and len(node.args) == 2:
                    owner, _, verb = _dotted(node.func).rpartition(".")
                    kind = self._bound_kind(rel, owner, bound, names)
                    name, target = _text(node.args[0]), _dotted(node.args[1])
                    if verb in ("set_field", "set_source") and kind and name and target:
                        function = self._nearest(rel, target, self.functions)
                        if function:
                            add(kind, name, *function)
        return found

    @staticmethod
    def _bound_names(tree: ast.Module, names: dict[str, str]) -> dict[str, str]:
        """Variables that hold an Ariadne type, such as `query = QueryType()`, with their kind."""
        bound = {}
        for node in tree.body:
            if not (isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)):
                continue
            callee = _dotted(node.value.func).rsplit(".", 1)[-1]
            kind = callee.removesuffix("Type") if callee.endswith("Type") else ""
            if callee == "ObjectType" and node.value.args:
                kind = names.get(_text(node.value.args[0]) or "", "")
            for target in node.targets:
                if kind in KINDS and isinstance(target, ast.Name):
                    bound[target.id] = kind
        return bound

    def _bound_kind(self, rel: str, owner: str, bound: dict[str, str], names: dict[str, str]) -> str | None:
        if owner in bound or not owner:
            return bound.get(owner)
        # `from .types import query`
        name = owner.rsplit(".", 1)[-1]
        for node in ast.walk(self.trees[rel]):
            if isinstance(node, ast.ImportFrom) and any(
                (a.asname or a.name) == owner.split(".")[0] for a in node.names
            ):
                kinds = {
                    kinds[name] for other in self.trees.values() if name in (kinds := self._bound_names(other, names))
                }
                return kinds.pop() if len(kinds) == 1 else None
        return None


def _parameters(node) -> list[str]:
    args = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
    return [a.arg for a in args if a.arg not in ("self", "cls", "info", "root", "parent")]


def _type_name(node: ast.AST | None) -> str:
    """The innermost type name, `Paste` for `List[Paste]` or `lambda: Paste`."""
    names = (
        [
            n.id if isinstance(n, ast.Name) else n.attr
            for n in ast.walk(node)
            if isinstance(n, (ast.Name, ast.Attribute))
        ]
        if node
        else []
    )
    names = [n for n in names if n not in ("graphene", "strawberry", "typing", "List", "list", "Optional", "NonNull")]
    return names[0] if names else ""


def _checks_identity(node) -> bool:
    """Whether the function rejects a caller for whom the GraphQL context holds no identity."""
    context = {"info.context"}
    for item in ast.walk(node):
        if isinstance(item, ast.Assign) and "info.context" in ast.unparse(item.value):
            context |= {t.id for t in item.targets if isinstance(t, ast.Name) and not isinstance(item.value, ast.Call)}
    for item in ast.walk(node):
        if not isinstance(item, ast.If) or not isinstance(item.body[0], (ast.Raise, ast.Return)):
            continue
        test = item.test
        source = ast.unparse(test)
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
            continue
        negated = isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)
        absent = source.endswith((" is None", ".is_anonymous"))
        named = any(re.search(rf"(?<![\w.]){re.escape(name)}\b", source) for name in context)
        if (negated or absent) and named and _IDENTITY_RE.search(source):
            return True
    return False
