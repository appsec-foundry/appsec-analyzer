"""analyzers/graphql_operations.py: the GraphQL operations of a repository (REQ-061).

Joins the operations of schema files, JavaScript, TypeScript and Python code
with the functions that handle them and the HTTP path of the GraphQL endpoint.
What the source does not show stays open: an operation without a handler keeps
only its place in the schema, and several possible endpoints name none.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from analyzers.graphql_js import EXTS as JS_EXTS
from analyzers.graphql_js import JsGraphql, attach, expression_end, lex
from analyzers.graphql_python import PyGraphql, _dotted, _keyword, _text
from analyzers.graphql_sdl import Handler, Operation, operations, root_types
from analyzers.handler_resolver import _TEST_PATH_RE, HandlerResolver

SCHEMA_EXTS = (".graphql", ".gql", ".graphqls")

# A repository without any of these names has no GraphQL API to read.
_MENTIONS_RE = re.compile(
    r"(?i:graphql|\bgql\b|\bapollo)|\b(?:graphene|strawberry|ariadne|tartiflette|nexus|buildSchema)\b"
    r"|makeExecutableSchema"
)
_DEFAULT_PATH = "/graphql"
_NAME = r"[A-Za-z_$][\w$]*"
# Calls that answer GraphQL requests, as an argument or in the handler of a route.
_JS_SERVES_RE = re.compile(
    r"\b(?:graphqlHTTP|expressGraphql|expressGraphQL|graphqlExpress|graphqlKoa|expressMiddleware|koaMiddleware"
    r"|createYoga|createHandler|postgraphile|graphql)\s*\("
)
_JS_ROUTE_RE = re.compile(rf"(?<![\w$.])({_NAME})\s*\.\s*(use|all|post|get|route)\s*\(")
# Integrations with a path option and `/graphql` as their default.
_JS_OPTION_RE = re.compile(
    r"\.\s*applyMiddleware\s*\(|\bcreateYoga\s*(?:<[^(]*>)?\(|\bGraphQLModule\s*\.\s*forRoot(?:Async)?\s*(?:<[^(]*>)?\("
    r"|\.\s*register\s*\(\s*mercurius\s*,"
)
_PATH_OPTION_RE = re.compile(r"\b(?:path|graphqlEndpoint)\s*:\s*(['\"`])([^'\"`$]*)\1")
_ANY_PATH_OPTION_RE = re.compile(r"\b(?:path|graphqlEndpoint)\s*[:,}]")


@dataclass
class Endpoint:
    path: str
    file: str
    #: The registration, in which a guard before the GraphQL handler can be named.
    guards: str = ""


@dataclass
class GraphqlInventory:
    operations: list[Operation] = field(default_factory=list)
    endpoint: Endpoint | None = None
    unread: set[str] = field(default_factory=set)


def graphql_operations(texts: dict[str, str], resolver: HandlerResolver) -> GraphqlInventory:
    """The operations of the given schema, JavaScript, TypeScript and Python files."""
    found = GraphqlInventory()
    if not any(rel.endswith(SCHEMA_EXTS) or _MENTIONS_RE.search(text) for rel, text in texts.items()):
        return found
    code = {rel: text for rel, text in texts.items() if not _TEST_PATH_RE.search(rel)}
    js = JsGraphql({rel: text for rel, text in code.items() if rel.endswith(JS_EXTS)}, resolver)
    py = PyGraphql({rel: text for rel, text in code.items() if rel.endswith(".py")})
    schemas = {rel: text for rel, text in texts.items() if rel.endswith(SCHEMA_EXTS)}
    in_js, js_roots = js.read()
    in_py, py_roots = py.read()
    roots = {**js_roots, **py_roots}
    for text in schemas.values():
        roots.update(root_types(text))
    in_files = []
    for rel, text in schemas.items():
        read, complete = operations(text, rel, 1, roots)
        in_files.extend(read)
        if not complete:
            found.unread.add(rel)
    handlers = js.resolvers(roots)
    for key, rows in py.resolvers(roots).items():
        handlers.setdefault(key, []).extend(rows)
    every = [*in_js, *in_py, *in_files]
    for operation in every:
        if operation.from_text:
            attach(operation, _nearest(operation, handlers.get((operation.kind, operation.name), [])))
    # A framework can write the schema of its code to a file; the code is the better place to look.
    defined = {(o.kind, o.name) for o in every if not o.from_text}
    found.operations = [o for o in every if not (o.from_text and o.module is None and (o.kind, o.name) in defined)]
    found.unread |= js.unread | py.unread
    if not found.operations:
        found.unread |= js.builders | py.builders
    paths: dict[str, Endpoint] = {}
    for endpoint in [*_js_endpoints(js), *_python_endpoints(py)]:
        paths.setdefault(endpoint.path, endpoint)
    if len(paths) == 1:
        found.endpoint = next(iter(paths.values()))
    return found


def _nearest(operation: Operation, handlers: list[Handler]) -> Handler | None:
    """The only handler, or the one whose folder is closest to the schema; a tie decides nothing."""

    def shared(handler: Handler) -> int:
        ours, theirs = PurePosixPath(operation.file).parts[:-1], PurePosixPath(handler.file).parts[:-1]
        return next(
            (i for i, (a, b) in enumerate(zip(ours, theirs, strict=False)) if a != b), min(len(ours), len(theirs))
        )

    ranked = sorted(handlers, key=shared, reverse=True)
    if len(ranked) > 1 and shared(ranked[0]) == shared(ranked[1]):
        same = [h for h in ranked if h.file == operation.file]
        return same[0] if len(same) == 1 else None
    return ranked[0] if ranked else None


def handler_end(rel: str, text: str, line: int) -> int | None:
    """The last line of the handler that starts at ``line``, or None when it does not parse."""
    if rel.endswith(".py"):
        try:
            nodes = ast.walk(ast.parse(text))
        except (SyntaxError, ValueError, RecursionError):
            return None
        return next(
            (
                n.end_lineno
                for n in nodes
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.lineno == line
            ),
            None,
        )
    f = lex(rel, text)
    start = sum(len(row) + 1 for row in text.split("\n")[: line - 1])
    start = f.trim(start, len(f.code))[0]
    return f.line(max(expression_end(f, start) - 1, start)) if f.line(start) == line else None


def _normal(path: str) -> str:
    return "/" + path.strip("/")


def _js_endpoints(js: JsGraphql) -> list[Endpoint]:
    found = []
    for f in js.files.values():
        if "graphql" not in f.raw.lower() and "applyMiddleware" not in f.raw:
            continue
        routers = set(re.findall(rf"\b({_NAME})\s*(?::[^=\n]+)?=\s*(?:new\s+)?(?:{_NAME}\s*\.\s*)?Router\s*\(", f.code))
        # `const yoga = createYoga(…)` mounted under its name.
        serving = set(re.findall(rf"\b({_NAME})\s*=\s*(?:await\s+)?(?:{_JS_SERVES_RE.pattern})", f.code))
        for m in _JS_ROUTE_RE.finditer(f.code):
            opening = m.end() - 1
            parts = f.parts(opening + 1, f.close(opening))
            if len(parts) < 2 or f.code[parts[0][0]] not in "'\"`":
                continue
            call = f.code[parts[1][0] : parts[-1][1]]
            if not _JS_SERVES_RE.search(call) and f.code[slice(*parts[-1])] not in serving:
                continue
            path = f.raw[parts[0][0] + 1 : parts[0][1] - 1]
            # The path of a router is only a part of the endpoint's.
            if path.startswith("/") and "$" not in path and m.group(1) not in routers:
                middle = " ".join(f.raw[slice(*p)] for p in parts[1:-1])
                found.append(Endpoint(_normal(path), f.rel, middle))
        for m in _JS_OPTION_RE.finditer(f.code):
            opening = f.code.index("(", m.start())
            options = f.raw[opening : f.close(opening)]
            stated = _PATH_OPTION_RE.search(options)
            if stated:
                found.append(Endpoint(_normal(stated.group(2)), f.rel))
            elif not _ANY_PATH_OPTION_RE.search(options):
                found.append(Endpoint(_DEFAULT_PATH, f.rel))
    return found


def _python_endpoints(py: PyGraphql) -> list[Endpoint]:
    found, ides = [], []
    included = {
        m.group(1) for text in py.texts.values() for m in re.finditer(r"\binclude\(\s*\(?\s*['\"]([\w.]+)['\"]", text)
    }
    for rel, tree in py.trees.items():
        text = py.texts[rel]
        if not re.search(r"graphql|strawberry|ariadne|graphene", text, re.IGNORECASE):
            continue
        module = rel.removesuffix(".py").replace("/", ".")
        nested = any(module == name or module.endswith("." + name) for name in included)
        for node in ast.walk(tree):
            path, code = None, node
            if isinstance(node, ast.Call):
                callee = _dotted(node.func).rsplit(".", 1)[-1]
                first = _text(node.args[0]) if node.args else None
                if callee in ("add_url_rule", "add_route", "mount", "add_api_route"):
                    path = first
                elif callee in ("path", "re_path", "url") and first is not None and not nested:
                    path = first.lstrip("^").rstrip("$").rstrip("?")
                elif callee == "include_router":
                    path = _text(_keyword(node, "prefix")) or ""
                    router = _dotted(node.args[0]) if node.args else ""
                    made = re.search(rf"^{re.escape(router)}\s*(?::[^=\n]+)?=\s*GraphQLRouter\(", text, re.MULTILINE)
                    if not router or not made:
                        continue
                    inner = re.search(r"\bpath\s*=\s*['\"]([^'\"]*)['\"]", text[made.end() :].split("\n\n", 1)[0])
                    found.append(Endpoint(_normal(path.rstrip("/") + (inner.group(1) if inner else "")), rel))
                    continue
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                body = "\n".join(ast.unparse(item) for item in node.body)
                if not re.search(r"\bgraphql(?:_sync)?\(|\bschema\.execute(?:_async)?\(", body):
                    continue
                for d in (d for d in node.decorator_list if isinstance(d, ast.Call) and d.args):
                    if _dotted(d.func).rsplit(".", 1)[-1] in ("route", "post", "get", "api_route"):
                        path = _text(d.args[0])
                        guards = " ".join("@" + ast.unparse(x) for x in node.decorator_list if x is not d)
                        if path and re.fullmatch(r"[\w./-]+", path):
                            found.append(Endpoint(_normal(path), rel, guards))
                continue
            if path is None or not re.fullmatch(r"[\w./-]+", path):
                continue
            source = ast.unparse(code)
            if re.search(r"GraphQL\w*(?:\.as_view)?\(|\bschema\s*=", source):
                ide = re.search(r"graphiql\s*=\s*True", source)
                (ides if ide else found).append(Endpoint(_normal(path), rel, source))
    # A path that serves the query tool as well counts only where no other answers.
    return found or ides
