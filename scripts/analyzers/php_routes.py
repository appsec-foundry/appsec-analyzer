"""analyzers/php_routes.py: routes that PHP frameworks register, read without running PHP.

Covered are Laravel (`Route::` calls, resource controllers, groups, and the
prefix and middleware under which a provider, `bootstrap/app.php` or a package
loads a route file), Symfony (attributes, `@Route` annotations, and YAML route
files with their `resource` prefixes) and Slim (`$app->get(...)`, `map`,
`group`, `add`). `analyzers/php_pages.py` adds the pages a web server runs
directly.

A route names its registration as its file and line and, when the source shows
it, the controller method as its module. A path part the source does not state
is `{unknown}`; a file with such a route, or with a registration this module
does not know, is returned as unread. Guards are signals: a recognized
middleware or access attribute counts, anything else stays unknown.
"""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass, field, replace
from typing import Any

from analyzers import php_pages
from analyzers.php_source import PhpFile, PhpRepository, close, is_op, split
from analyzers.source_route import MAX_CONTEXTS, MAX_DEPTH, UNKNOWN, Guards, SourceInventory, SourceRoute, join

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

_VERBS = {"get", "post", "put", "patch", "delete", "options", "any", "match", "map", "head"}
_RESOURCES = {"resource", "apiresource", "resources", "apiresources"}
_OTHER = {"view": "GET", "redirect": "ANY", "permanentredirect": "ANY", "fallback": "GET"}
#: Registrations whose routes a package defines, so their paths are not in the source.
_UNREAD_CALLS = {"singleton", "apisingleton", "livewire", "inertia", "auth", "macro", "controllers"}
_ROUTER_VARS = {"app", "router", "routes", "route", "group", "r", "api"}
_REGISTERS = re.compile(
    r"\bRoute::|\bAuth::routes\b|\bwithRouting\b|\bloadRoutesFrom\b|->(?:group|map|any|get|post|put|patch|delete|options)\s*\("
)
_ATTRIBUTES = re.compile(r"#\[|@(?:\w+\\)?(?:Route|Get|Post|Put|Patch|Delete)\s*\(")
_ANNOTATION = re.compile(r"/\*\*[\s\S]*?\*/")
_ANNOTATED_ROUTE = re.compile(r"@(?:[\w]+\\)?(Route|Get|Post|Put|Patch|Delete)\s*\(")
_METHODS = re.compile(r"GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS")
_ROUTING_FILE = re.compile(
    r"(?:^|/)(?:app/)?config/(?:routes|routing)\.ya?ml$|(?:^|/)config/routes/(?!(?:dev|test)/)[^/]+\.ya?ml$"
)
_FOREIGN_ROUTING = re.compile(r"(?:^|/)config/(?:routes|routing)(?:/[^/]+)?\.(?:php|xml)$")
#: `Route` classes of other packages that take other arguments.
_FOREIGN_ROUTE = re.compile(r"\buse\s+think\\|\buse\s+Tightenco\\")
_AUTHN = re.compile(
    r"^auth(?:[.:]|$)|^(?:jwt|sanctum|passport|token)\.?auth|authenticat|require_?login|logged_?in|verify_?(?:jwt|token)"
    r"|jwt_?(?:auth|middleware|verify)|^auth_?middleware$|^ensure_?(?:user|authenticated)",
    re.I,
)
_NOT_AUTHN = re.compile(r"redirect_?if|guest|optional|maybe", re.I)
_AUTHZ = re.compile(r"^can:|^(?:role|permission|abilities|ability|scopes?)s?(?:_or_permission)?:|admin|authoriz", re.I)

RESOURCE_ACTIONS = (
    ("index", "GET", ""),
    ("create", "GET", "/create"),
    ("store", "POST", ""),
    ("show", "GET", "/{id}"),
    ("edit", "GET", "/{id}/edit"),
    ("update", "PUT", "/{id}"),
    ("destroy", "DELETE", "/{id}"),
)


def guards_of(names: list[str]) -> Guards:
    """The sign-in and permission checks that middleware names or classes stand for."""
    found = Guards()
    for full in names:
        name = full.rsplit("\\", 1)[-1]
        if _NOT_AUTHN.search(name):
            continue
        authz = bool(_AUTHZ.search(name))
        # A role or permission check needs a signed-in user as well.
        found |= Guards(authz or bool(_AUTHN.search(name)), authz)
    return found


@dataclass(frozen=True)
class _Context:
    prefix: str = ""
    middleware: tuple[str, ...] = ()
    controller: str | None = None
    namespace: str = ""
    routers: frozenset[str] = frozenset()

    def inside(self, inner: _Context) -> _Context:
        """``inner`` as found in a file that this context loads."""
        return replace(
            inner,
            prefix=self.prefix + inner.prefix,
            middleware=self.middleware + inner.middleware,
            controller=inner.controller or self.controller,
            namespace=inner.namespace or self.namespace,
            routers=self.routers | inner.routers,
        )


@dataclass
class _Call:
    name: str
    line: int
    args: list[tuple[int, int]]
    #: Named arguments.
    named: dict[str, tuple[int, int]] = field(default_factory=dict)


def _call(source: PhpFile, name_at: int, open_at: int, stop: int) -> _Call:
    toks = source.toks
    call = _Call(toks[name_at].text, toks[name_at].line, [])
    for a, b in split(toks, open_at + 1, stop):
        if b - a > 2 and toks[a].kind == "name" and is_op(toks[a + 1], ":"):
            call.named[toks[a].text] = (a + 2, b)
        else:
            call.args.append((a, b))
    return call


class _Reader:
    def __init__(self, repository: PhpRepository, packages: set[str], out: SourceInventory) -> None:
        self.repo = repository
        self.packages = packages
        self.out = out
        # file loaded -> [(loading file, context of the load)]
        self.loads: dict[str, list[tuple[str, _Context]]] = {}
        self.emitting = False

    # -- Laravel and Slim ------------------------------------------------------
    def calls(self) -> None:
        files = [rel for rel, text in self.repo.texts.items() if _REGISTERS.search(text)]
        for rel in files:
            self._walk_file(rel, _Context())
        self.emitting = True
        # A file read only because a route file loads it can register routes in another file's group.
        for rel in dict.fromkeys([*files, *self.loads]):
            for context in self._contexts(rel, frozenset())[:MAX_CONTEXTS]:
                self._walk_file(rel, context)

    def _contexts(self, rel: str, seen: frozenset) -> list[_Context]:
        loads = [row for row in self.loads.get(rel, []) if row[0] not in seen and row[0] != rel]
        if not loads or len(seen) >= MAX_DEPTH:
            # Laravel mounts `routes/api.php` under a prefix set where it is loaded.
            unmounted = rel.endswith("routes/api.php") and "Route::" in self.repo.texts[rel]
            return [_Context(prefix="/" + UNKNOWN)] if unmounted else [_Context()]
        found = []
        for parent, inner in loads:
            for outer in self._contexts(parent, seen | {rel}):
                if (context := outer.inside(inner)) not in found:
                    found.append(context)
        return found

    def _framework(self, source: PhpFile, facade: bool) -> str:
        if facade:
            return "laravel"
        if "Slim\\" in source.text:
            return "slim"
        if re.search(r"\b(?:Illuminate|Laravel)\\", source.text):
            return "laravel"
        if "slim/slim" in self.packages:
            return "slim"
        return "laravel" if self.packages & {"laravel/framework", "laravel/lumen-framework"} else "unknown"

    def _walk_file(self, rel: str, context: _Context) -> None:
        source = self.repo.file(rel)
        if _FOREIGN_ROUTE.search(source.text):
            if "Route::" in source.text:
                self.out.unread.add(rel)
            return
        base = re.findall(r"\$app\s*->\s*setBasePath\s*\(\s*(?:(['\"])(/[^'\"]*)\1)?", source.text)
        if base and "Slim\\" in source.text and not context.prefix:
            context = replace(context, prefix=base[0][1].rstrip("/") if base[0][1] else "/" + UNKNOWN)
        self._walk(source, 0, len(source.toks), context, 0)

    def _walk(self, source: PhpFile, start: int, end: int, context: _Context, depth: int) -> None:
        toks, i = source.toks, start
        includes = dict(source.includes(start, end)) if depth <= MAX_DEPTH else {}
        while i < end:
            tok = toks[i]
            if i in includes:
                self._load(source.rel, includes[i], context)
            elif tok.kind == "name" and i + 2 < end and is_op(toks[i + 1], "::"):
                facade = tok.text.rsplit("\\", 1)[-1]
                if facade == "Route" and toks[i + 2].kind == "name":
                    i = self._chain(source, i + 1, end, context, depth, facade=True)
                    continue
                if facade == "Auth" and toks[i + 2].text == "routes":
                    self.out.unread.add(source.rel)
            elif tok.kind == "var" and i + 2 < end and is_op(toks[i + 1], "->"):
                bound = tok.text in context.routers
                if bound or tok.text in _ROUTER_VARS:
                    after = self._chain(source, i + 1, end, context, depth, facade=False, bound=bound)
                    if after > i + 1:
                        i = after
                        continue
            elif tok.kind == "name" and tok.text in ("withRouting", "loadRoutesFrom") and is_op(toks[i + 1], "("):
                call = _call(source, i, i + 1, close(toks, i + 1, end))
                if tok.text == "loadRoutesFrom" and call.args:
                    self._load(source.rel, source.text_of(*call.args[0], unknown="*"), context)
                self._application(source, call, context)
            i += 1

    def _application(self, source: PhpFile, call: _Call, context: _Context) -> None:
        """`->withRouting(web: ..., api: ..., apiPrefix: ...)` of a Laravel `bootstrap/app.php`."""
        for kind in ("web", "api"):
            if kind not in call.named:
                continue
            prefix = ""
            if kind == "api":
                prefix = source.text_of(*call.named["apiPrefix"]) if "apiPrefix" in call.named else "api"
            inner = replace(context, prefix=context.prefix + "/" + prefix.strip("/") if prefix else context.prefix)
            a, b = call.named[kind]
            items = split(source.toks, a + 1, b - 1) if is_op(source.toks[a], "[") else [(a, b)]
            for item in items:
                self._load(source.rel, source.text_of(*item, unknown="*"), inner)

    def _load(self, rel: str, expression: str, context: _Context) -> None:
        if self.emitting:
            return
        for target in self.repo.resolve(rel, expression):
            row = (rel, context)
            if row not in self.loads.setdefault(target, []):
                self.loads[target].append(row)
            # A loaded file may load further ones.
            if len(self.loads[target]) == 1 and not _REGISTERS.search(self.repo.texts[target]):
                if "autoload" not in target:
                    self._walk_file(target, _Context())

    def _chain(
        self, source: PhpFile, at: int, end: int, context: _Context, depth: int, *, facade: bool, bound: bool = False
    ) -> int:
        """Read the calls chained from ``toks[at]``; return the index after them, or ``at`` when they register nothing."""
        toks, calls, i = source.toks, [], at
        while i + 2 < end and is_op(toks[i], "::", "->", "?->") and toks[i + 1].kind == "name":
            if not is_op(toks[i + 2], "("):
                break
            stop = close(toks, i + 2, end)
            calls.append(_call(source, i + 1, i + 2, stop))
            i = stop + 1
        if not calls or not self._registers(source, calls, facade, bound):
            return at + 1 if facade else at
        self._register(source, calls, context, depth, facade)
        return i

    def _registers(self, source: PhpFile, calls: list[_Call], facade: bool, bound: bool) -> bool:
        if facade:
            return True
        first = calls[0]
        name = first.name.lower()
        if name in ("group", "prefix", "middleware", "controller"):
            return bool(first.args)
        if name in _RESOURCES:
            return len(first.args) >= 2
        if name not in _VERBS or len(first.args) < (3 if name in ("map", "match") else 2):
            return False
        path = first.args[1 if name in ("map", "match") else 0]
        text = source.text_of(*path)
        # `$app->get('mailer', $x)` reads a container, `$api->get($url, $options)` calls a client.
        return bound or text.startswith(("/", "[")) or self._closure(source, first.args[-1]) is not None

    def _register(self, source: PhpFile, calls: list[_Call], context: _Context, depth: int, facade: bool) -> None:
        laravel = self._framework(source, facade) == "laravel"
        terminal = None
        own: list[str] = []
        removed = False
        inner = context
        for call in calls:
            name = call.name.lower()
            if terminal is None and name in (_VERBS | _RESOURCES | set(_OTHER) | {"group"}):
                terminal = call
            elif name == "prefix" and call.args:
                part = source.text_of(*call.args[0]).strip("/")
                inner = replace(inner, prefix=inner.prefix + ("/" + part if part else ""))
            elif name in ("middleware", "add") and call.args:
                for a, b in call.args:
                    own += source.strings(a, b)
            elif name == "withoutmiddleware":
                removed = True
            elif name == "controller" and call.args:
                inner = replace(inner, controller=source.class_of(*call.args[0]))
            elif name == "namespace" and call.args:
                inner = replace(inner, namespace=source.text_of(*call.args[0]))
            elif name == "can":
                own.append("can:")
            elif terminal is None and name in _UNREAD_CALLS and self.emitting:
                self.out.unread.add(source.rel)
        # `withoutMiddleware` can take away any guard of an outer group, so nothing is proven.
        inner = replace(inner, middleware=() if removed else inner.middleware + tuple(own))
        if terminal is None:
            return
        name = terminal.name.lower()
        if name == "group":
            self._group(source, terminal, inner, depth, laravel)
        elif self.emitting:
            if name in _RESOURCES:
                self._resource(source, terminal, calls, inner)
            else:
                self._route(source, terminal, inner, facade)

    def _closure(self, source: PhpFile, span: tuple[int, int]) -> tuple[int, int, int] | None:
        """(index of the parameters, first body token, end) of a closure or arrow function argument."""
        toks = source.toks
        i, b = span
        if i < b and toks[i].text == "static":
            i += 1
        if i >= b or toks[i].kind != "name" or toks[i].text.lower() not in ("function", "fn"):
            return None
        params = next((j for j in range(i, b) if is_op(toks[j], "(")), b)
        after = close(toks, params, b)
        body = next((j for j in range(after, b) if is_op(toks[j], "{", "=>")), b)
        if body >= b:
            return None
        return params, body + 1, close(toks, body, b) if toks[body].text == "{" else b

    def _group(self, source: PhpFile, call: _Call, context: _Context, depth: int, laravel: bool) -> None:
        if depth >= MAX_DEPTH or not call.args:
            return
        toks = source.toks
        body = self._closure(source, call.args[-1])
        if len(call.args) > 1:
            a, b = call.args[0]
            if is_op(toks[a], "[") or toks[a].text.lower() == "array":
                entries = source.pairs(a, b)
                if "prefix" in entries:
                    part = source.text_of(*entries["prefix"]).strip("/")
                    context = replace(context, prefix=context.prefix + ("/" + part if part else ""))
                if "middleware" in entries:
                    names = [n for name in source.strings(*entries["middleware"]) for n in name.split("|")]
                    context = replace(context, middleware=context.middleware + tuple(names))
                if "namespace" in entries:
                    context = replace(context, namespace=source.text_of(*entries["namespace"]))
            else:
                part = source.text_of(a, b)
                context = replace(context, prefix=context.prefix + ("/" + part.strip("/") if laravel else part))
        if body is None:
            self._load(source.rel, source.text_of(*call.args[-1], unknown="*"), context)
            return
        params, first, last = body
        stop = close(toks, params, first)
        names = {t.text for t in toks[params:stop] if t.kind == "var"} or {"this"}
        self._walk(source, first, last, replace(context, routers=context.routers | names), depth + 1)

    def _path(self, source: PhpFile, context: _Context, path: str, framework: str) -> str:
        path = path.replace("\x01", "").replace("\x02", "")
        if framework == "laravel":
            return join(context.prefix, path)
        full = context.prefix + path
        return full if full.startswith("/") else "/" + full

    def _handler(
        self, source: PhpFile, span: tuple[int, int] | None, context: _Context
    ) -> tuple[str | None, str, bool]:
        """(class, method, inline) a route's action argument names."""
        if span is None:
            return None, "", False
        toks = source.toks
        a, b = span
        if self._closure(source, span):
            return None, "", True
        if is_op(toks[a], "[") or (toks[a].text.lower() == "array" and b - a > 1 and is_op(toks[a + 1], "(")):
            entries = source.pairs(a, b)
            if "uses" in entries:
                return self._handler(source, entries["uses"], context)
            values = source.strings(a, b)
            return (values[0], values[1], False) if len(values) == 2 else (None, "", False)
        if name := source.class_of(a, b):
            return name, "__invoke", False
        parts = split(toks, a, b, ".")
        if len(parts) == 2 and (name := source.class_of(*parts[0])):
            return name, source.text_of(*parts[1]).lstrip(":@"), False
        text = source.text_of(a, b)
        if m := re.fullmatch(r"([\w\\]+)(?:@|::?)(\w+)", text):
            return m.group(1), m.group(2), False
        if context.controller and re.fullmatch(r"\w+", text):
            return context.controller, text, False
        return (text, "__invoke", False) if re.fullmatch(r"\w+(?:\\\w+)+", text) else (None, "", False)

    def _site(self, name: str | None, method: str, context: _Context) -> tuple[Any, Guards]:
        """The controller method's place and the guards its constructor registers."""
        if not name or UNKNOWN in name:
            return None, Guards()
        prefixes = tuple(p for p in (context.namespace.strip("\\"), "App\\Http\\Controllers") if p and UNKNOWN not in p)
        found = self.repo.find_class(name, prefixes)
        site = self.repo.find_method(found, method)
        # An inherited `__invoke` calls the code of the class the route names.
        if found and isinstance(site, tuple) and method == "__invoke" and site[0] != found.file:
            site = found.file, found.line
        return site, self._constructor_guards(found, method) if found else Guards()

    def _constructor_guards(self, found: Any, method: str) -> Guards:
        source = self.repo.file(found.file)
        span = source.methods(found.name.rsplit("\\", 1)[-1]).get("__construct")
        result = Guards()
        if not span:
            return result
        toks = source.toks
        i = span[0]
        while i < span[1]:
            if not (toks[i].kind == "name" and toks[i].text == "middleware" and is_op(toks[i + 1], "(")):
                i += 1
                continue
            stop = close(toks, i + 1, span[1])
            call = _call(source, i, i + 1, stop)
            limits: dict[str, list[str]] = {}
            if len(call.args) > 1:
                limits = {k: source.strings(*v) for k, v in source.pairs(*call.args[1]).items()}
            while stop + 2 < span[1] and is_op(toks[stop + 1], "->") and is_op(toks[stop + 3], "("):
                after = close(toks, stop + 3, span[1])
                limits[toks[stop + 2].text] = [v for a, b in split(toks, stop + 4, after) for v in source.strings(a, b)]
                stop = after
            listed = [m.lower() for m in limits.get("only", [])], [m.lower() for m in limits.get("except", [])]
            if (not listed[0] or method.lower() in listed[0]) and method.lower() not in listed[1] and call.args:
                result |= guards_of(source.strings(*call.args[0]))
            i = stop + 1
        return result

    def _add(self, source: PhpFile, line: int, method: str, path: str, framework: str, **more: Any) -> None:
        self.out.add(SourceRoute(method=method, path=path, framework=framework, file=source.rel, line=line, **more))

    def _route(self, source: PhpFile, call: _Call, context: _Context, facade: bool) -> None:
        name = call.name.lower()
        framework = self._framework(source, facade)
        args = list(call.args)
        if name in ("match", "map") and args:
            listed = [m.rsplit("::", 1)[-1].upper() for m in source.strings(*args.pop(0))]
            methods = [m if _METHODS.fullmatch(m) else "UNKNOWN" for m in listed] or ["UNKNOWN"]
        elif name in _OTHER:
            methods = [_OTHER[name]]
        else:
            methods = ["ANY" if name == "any" else name.upper()]
        if name == "fallback":
            path, action = "/{fallback}", args[0] if args else None
        else:
            uri = call.named.get("uri") or call.named.get("pattern") or (args[0] if args else None)
            path = source.text_of(*uri) if uri else UNKNOWN
            action = call.named.get("action") or (args[1] if len(args) > 1 else None)
        if name in ("view", "redirect", "permanentredirect"):
            action = None
        target, method, _inline = self._handler(source, action, context)
        site, constructor = self._site(target, method, context)
        guards = guards_of(list(context.middleware)) | constructor
        module, line = site if isinstance(site, tuple) else (None, None)
        for verb in dict.fromkeys(methods):
            self._add(
                source,
                call.line,
                verb,
                self._path(source, context, path, framework),
                framework,
                module=module,
                module_line=line,
                **guards.signals(),
            )

    def _resource(self, source: PhpFile, call: _Call, calls: list[_Call], context: _Context) -> None:
        name = call.name.lower()
        rows: list[tuple[str, tuple[int, int] | None]] = []
        if name in ("resources", "apiresources"):
            rows = list(source.pairs(*call.args[0]).items()) if call.args else []
        elif call.args:
            rows = [(source.text_of(*call.args[0]), call.args[1] if len(call.args) > 1 else None)]
        if not rows:
            self.out.unread.add(source.rel)
        limits = {
            c.name.lower(): [v for a, b in c.args for v in source.strings(a, b)]
            for c in calls
            if c.name.lower() in ("only", "except")
        }
        options = call.args[1 if name in ("resources", "apiresources") else 2 :]
        if options:
            limits.update(
                {k: source.strings(*v) for k, v in source.pairs(*options[0]).items() if k in ("only", "except")}
            )
        shallow = any(c.name.lower() == "shallow" for c in calls)
        for resource, action in rows:
            target, _method, _inline = self._handler(source, action, context)
            *parents, last = resource.strip("/").split(".")
            above = "".join(f"/{p}/{{{_singular(p)}}}" for p in parents)
            for operation, verb, suffix in RESOURCE_ACTIONS:
                if name.startswith("api") and operation in ("create", "edit"):
                    continue
                if ("only" in limits and operation not in limits["only"]) or operation in limits.get("except", []):
                    continue
                site, constructor = self._site(target, operation, context)
                # The controller is complete and has no such method: the request ends in an error, not in code.
                if site is False:
                    continue
                item = suffix.replace("{id}", f"{{{_singular(last)}}}")
                path = ("" if shallow and "{id}" in suffix else above) + "/" + last + item
                module, line = site if isinstance(site, tuple) else (None, None)
                self._add(
                    source,
                    call.line,
                    verb,
                    self._path(source, context, path, "laravel"),
                    "laravel",
                    module=module,
                    module_line=line,
                    notes=[f"resource action {operation}", *(["also PATCH"] if operation == "update" else [])],
                    **(guards_of(list(context.middleware)) | constructor).signals(),
                )


def _singular(name: str) -> str:
    """The parameter name Laravel derives from a resource name."""
    name = name.rsplit("/", 1)[-1].replace("-", "_")
    if name.endswith("ies") and len(name) > 4:
        return name[:-3] + "y"
    if re.search(r"(?:ss|sh|ch|x)es$", name):
        return name[:-2]
    return name if name.endswith(("ss", "us", "is", "news")) or not name.endswith("s") else name[:-1]


# ---------------------------------------------------------------------------
# Symfony
# ---------------------------------------------------------------------------


@dataclass
class _Declared:
    """One `Route` attribute or annotation: ``path`` is None when it states none."""

    path: str | None
    methods: list[str]
    line: int


@dataclass
class _Target:
    kind: str  # class | function
    name: str
    line: int
    routes: list[_Declared]
    guards: Guards


class _Symfony:
    def __init__(self, repository: PhpRepository, out: SourceInventory, configs: dict[str, str]) -> None:
        self.repo = repository
        self.out = out
        self.configs = configs
        #: (folder or file loaded, prefix)
        self.mounts: list[tuple[str, str]] = []

    def read(self) -> None:
        for rel in sorted(self.configs):
            if _ROUTING_FILE.search(rel):
                self._yaml(rel, "", 0, frozenset())
        for rel, text in self.repo.texts.items():
            if _ATTRIBUTES.search(text):
                self._controllers(rel)

    # -- YAML ------------------------------------------------------------------
    def _yaml(self, rel: str, prefix: str, depth: int, seen: frozenset) -> None:
        text = self.configs[rel]
        try:
            document = yaml.safe_load(text) if yaml else None
        except yaml.YAMLError:
            document = None
        if not isinstance(document, dict):
            if re.search(r"^\s+(?:path|resource)\s*:", text, re.M):
                self.out.unread.add(rel)
            return
        for name, entry in document.items():
            # `when@dev` holds the routes of one environment; only production's are served to users.
            if str(name).startswith("when@"):
                if name == "when@prod" and isinstance(entry, dict):
                    for key, value in entry.items():
                        self._entry(rel, text, key, value, prefix, depth, seen)
                continue
            self._entry(rel, text, name, entry, prefix, depth, seen)

    def _entry(self, rel, text, name, entry, prefix, depth, seen) -> None:
        if not isinstance(entry, dict):
            return
        m = re.search(rf"^\s*['\"]?{re.escape(str(name))}['\"]?\s*:", text, re.M)
        line = text.count("\n", 0, m.end()) + 1 if m else 1
        if "resource" in entry:
            own = entry.get("prefix") or ""
            own = own if isinstance(own, str) and "%" not in own else "/" + UNKNOWN
            self._resource(
                rel, entry["resource"], prefix + "/" + own.strip("/") if own.strip("/") else prefix, depth, seen
            )
            return
        path = entry.get("path", entry.get("pattern"))
        if path is None:
            return
        path = path if isinstance(path, str) and "%" not in path else UNKNOWN
        methods = entry.get("methods") or ["ANY"]
        methods = (
            re.findall(r"[A-Z]+", methods.upper()) if isinstance(methods, str) else [str(m).upper() for m in methods]
        )
        action = entry.get("controller") or (entry.get("defaults") or {}).get("_controller") or ""
        site = None
        if m := re.fullmatch(r"\\?([\w\\]+?)(?:::?(\w+))?", str(action)):
            site = self.repo.find_method(self.repo.find_class(m.group(1)), m.group(2) or "__invoke")
        module, module_line = site if isinstance(site, tuple) else (None, None)
        for method in methods:
            self.out.add(
                SourceRoute(
                    method if _METHODS.fullmatch(method) else "ANY",
                    _symfony_path(prefix, path),
                    "symfony",
                    rel,
                    line,
                    module,
                    module_line,
                )
            )

    def _resource(self, rel: str, resource: Any, prefix: str, depth: int, seen: frozenset) -> None:
        if isinstance(resource, dict):
            resource = resource.get("path")
        if resource == "routing.controllers":
            self.mounts.append(("", prefix))
            return
        # Bundles outside the repository add no route of this application.
        if not isinstance(resource, str) or resource.startswith("@") or "\\" in resource:
            return
        target = posixpath.normpath(posixpath.join(posixpath.dirname(rel), resource.split("*")[0].split("{")[0]))
        if target in self.configs:
            if depth < MAX_DEPTH and target not in seen:
                self._yaml(target, prefix, depth + 1, seen | {rel})
        elif target.endswith((".xml", ".yml", ".yaml")):
            self.out.unread.add(rel)
        else:
            self.mounts.append((target, prefix))

    # -- attributes and annotations --------------------------------------------
    def _targets(self, source: PhpFile) -> list[_Target]:
        toks, out = source.toks, []
        annotated: dict[int, list[tuple[str, str, int]]] = {}
        for block in _ANNOTATION.finditer(source.text):
            found = [
                (m.group(1), _balanced(block.group(0), m.end() - 1), block.group(0).count("\n", 0, m.start()))
                for m in _ANNOTATED_ROUTE.finditer(block.group(0))
            ]
            if not found:
                continue
            first = source.text.count("\n", 0, block.start()) + 1
            after = source.text.count("\n", 0, block.end()) + 1
            guarded = re.search(r"@(?:IsGranted|Security)\s*\(([^)\n]*)", block.group(0))
            annotated[after] = [(kind, args, first + offset) for kind, args, offset in found]
            if guarded:
                annotated[after].append(("IsGranted", guarded.group(1), first))
        pending: list[_Declared] = []
        guards = Guards()
        i = 0
        while i < len(toks):
            tok = toks[i]
            for after in [line for line in annotated if line <= tok.line]:
                for kind, args, line in annotated.pop(after):
                    if kind == "IsGranted":
                        guards |= _granted(args)
                    else:
                        pending.append(_annotation(kind, args, line))
            if is_op(tok, "#["):
                stop = close(toks, i)
                for a, b in split(toks, i + 1, stop):
                    name = source.qualified(toks[a].text) if toks[a].kind == "name" else ""
                    base = name.rsplit("\\", 1)[-1]
                    call = _call(source, a, a + 1, b - 1) if b - a > 1 else _Call(base, toks[a].line, [])
                    if base == "Route" and "Spatie\\" not in name:
                        pending.append(self._attribute(source, call))
                    elif base in ("Get", "Post", "Put", "Patch", "Delete") and re.search(r"Spatie\\|FOS\\", name):
                        pending.append(replace(self._attribute(source, call), methods=[base.upper()]))
                    elif base in ("IsGranted", "Security"):
                        guards |= _granted(source.text_of(*call.args[0]) + _source(source, call) if call.args else "")
                    elif base == "ApiResource":
                        self.out.unread.add(source.rel)
                i = stop + 1
                continue
            if tok.kind == "name" and tok.text.lower() in ("class", "function") and i + 1 < len(toks):
                named = toks[i + 1] if toks[i + 1].kind == "name" else None
                if (
                    (pending or guards != Guards() or tok.text.lower() == "class")
                    and named
                    and not (i and is_op(toks[i - 1], "::"))
                ):
                    out.append(_Target(tok.text.lower(), named.text, tok.line, pending, guards))
                pending, guards = [], Guards()
            elif is_op(tok, "{", "}", ";"):
                pending, guards = [], Guards()
            i += 1
        return out

    def _attribute(self, source: PhpFile, call: _Call) -> _Declared:
        span = call.named.get("path") or (call.args[0] if call.args else None)
        path = None
        if span is not None:
            listed = is_op(source.toks[span[0]], "[")
            path = UNKNOWN if listed else source.text_of(*span)
        methods = []
        if "methods" in call.named:
            a, b = call.named["methods"]
            for word in " ".join(
                t.text or "".join(p[1] for p in t.parts if p[0] == "text") for t in source.toks[a:b]
            ).split():
                if m := re.fullmatch(r"(?:METHOD_)?([A-Z]+)", word):
                    methods.append(m.group(1) if _METHODS.fullmatch(m.group(1)) else "UNKNOWN")
            methods = methods or ["UNKNOWN"]
        return _Declared(path, methods, call.line)

    def _controllers(self, rel: str) -> None:
        source = self.repo.file(rel)
        targets = self._targets(source)
        if not any(t.routes for t in targets):
            return
        prefixes = [
            prefix for folder, prefix in self.mounts if not folder or rel == folder or rel.startswith(folder + "/")
        ]
        owner = _Target("class", "", 0, [], Guards())
        rows = []
        for target in targets:
            if target.kind == "class":
                owner = target
                continue
            for declared in target.routes:
                for outer in owner.routes or [_Declared("", [], 0)]:
                    path = _symfony_path(outer.path or "", declared.path or "")
                    methods = declared.methods or outer.methods or ["ANY"]
                    rows.append((path, methods, declared.line, target, owner.guards | target.guards))
        for target in targets:
            # An invokable controller carries its route on the class.
            if target.kind == "class" and target.routes and "__invoke" in (spans := source.methods(target.name)):
                line = source.toks[spans["__invoke"][0]].line
                for declared in target.routes:
                    invoked = _Target("function", "__invoke", line, [], Guards())
                    rows.append(
                        (declared.path or "", declared.methods or ["ANY"], declared.line, invoked, target.guards)
                    )
        for path, methods, line, target, guards in rows:
            for prefix in list(dict.fromkeys(prefixes))[:MAX_CONTEXTS] or [""]:
                for method in dict.fromkeys(methods):
                    self.out.add(
                        SourceRoute(
                            method,
                            _symfony_path(prefix, path),
                            "symfony",
                            rel,
                            line,
                            rel,
                            target.line,
                            notes=[] if self.mounts else ["routing configuration not found, prefix not confirmed"],
                            **guards.signals("decorator_present"),
                        )
                    )


def _symfony_path(prefix: str, path: str) -> str:
    """Symfony joins a prefix and a path literally, so `/blog` and `/` give `/blog/`."""
    if not prefix.strip("/"):
        return "/" + path.lstrip("/")
    return "/" + prefix.strip("/") + ("/" + path.lstrip("/") if path else "")


def _source(source: PhpFile, call: _Call) -> str:
    a, b = call.args[0]
    return " ".join(t.text for t in source.toks[a:b])


def _granted(expression: str) -> Guards:
    """The checks an `IsGranted` or `Security` expression states."""
    if "PUBLIC_ACCESS" in expression or "ANONYMOUSLY" in expression:
        return Guards()
    signed_in = re.sub(r"IS_AUTHENTICATED\w*|ROLE_USER\b|\{unknown\}|User|self|static|::|\W", "", expression)
    return Guards(True, bool(signed_in) and signed_in != "is_granted")


def _balanced(text: str, start: int) -> str:
    depth = 0
    for i in range(start, len(text)):
        depth += text[i] == "("
        depth -= text[i] == ")"
        if depth == 0:
            return text[start + 1 : i]
    return text[start + 1 :]


def _annotation(kind: str, args: str, line: int) -> _Declared:
    args = re.sub(r"\n\s*\*", "\n", args)
    m = re.match(r'\s*(?:path\s*=\s*)?"([^"]*)"', args) or re.search(r'\bpath\s*=\s*"([^"]*)"', args)
    localized = re.match(r"\s*(?:path\s*=\s*)?\{", args)
    methods = [] if kind == "Route" else [kind.upper()]
    if found := re.search(r'\bmethods\s*=\s*(\{[^}]*\}|"[^"]*")', args):
        methods = _METHODS.findall(found.group(1).upper()) or ["UNKNOWN"]
    return _Declared(m.group(1) if m else UNKNOWN if localized else None, methods, line)


# ---------------------------------------------------------------------------


def _packages(manifests: dict[str, str]) -> set[str]:
    out: set[str] = set()
    for text in manifests.values():
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            continue
        required = data.get("require") if isinstance(data, dict) else None
        out |= {str(name).lower() for name in required} if isinstance(required, dict) else set()
    return out


def php_routes(texts: dict[str, str], configs: dict[str, str]) -> SourceInventory:
    """Routes of the PHP files in ``texts``; ``configs`` holds `composer.json` and YAML route files."""
    out = SourceInventory()
    if not texts:
        return out
    repository = PhpRepository(texts)
    packages = _packages({rel: text for rel, text in configs.items() if rel.endswith(".json")})
    _Reader(repository, packages, out).calls()
    _Symfony(repository, out, {rel: text for rel, text in configs.items() if not rel.endswith(".json")}).read()
    foreign = [rel for rel in texts if _FOREIGN_ROUTING.search(rel) and re.search(r"->(?:add|import)\s*\(", texts[rel])]
    out.unread.update(foreign)
    php_pages.add_pages(repository, out)
    return out
