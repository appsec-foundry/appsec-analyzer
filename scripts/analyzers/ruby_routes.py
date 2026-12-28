"""analyzers/ruby_routes.py: routes that Rails and Sinatra applications register, read without running Ruby.

Rails: `routes.draw` blocks with verbs, `match`, `root`, `resources` and
`resource`, `scope`, `namespace`, `member`, `collection`, `concern`, `draw`,
and engines mounted from the repository. Resource actions count only when the
controller or one of its views serves them. The controller method is the
route's module, and `before_action` callbacks that end the request are its
guards. Sinatra: verb blocks, `namespace`, and the paths `config.ru` maps.

A path part the source does not state is `{unknown}`. A file with such a
route, or with a call that adds routes from a library, such as `devise_for`,
is returned as unread.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field, replace
from typing import Any

from analyzers.ruby_source import Stmt, Tok, arguments, parse, value
from analyzers.source_route import MAX_CONTEXTS, MAX_DEPTH, UNKNOWN, Guards, SourceInventory, SourceRoute, join

_VERBS = {"get", "post", "put", "patch", "delete", "options"}
_DRAW = re.compile(r"\broutes\.draw\b")
_SINATRA_VERB = re.compile(r"^[ \t]*(?:get|post|put|patch|delete|options)[ \t(]+(?:['\"]|%r|/)", re.M)
#: Calls in a routes file that register nothing themselves.
_SILENT = {
    "concern", "direct", "resolve", "default_url_options", "require", "require_relative", "puts", "extend", "include",
    "raise", "private", "attr_reader", "using",
}  # fmt: skip
_MEMBER_ACTIONS = {"show", "edit", "update", "destroy"}
_RESOURCES = (
    ("index", "GET", ""),
    ("new", "GET", "/new"),
    ("create", "POST", ""),
    ("show", "GET", "/:id"),
    ("edit", "GET", "/:id/edit"),
    ("update", "PATCH", "/:id"),
    ("destroy", "DELETE", "/:id"),
)
_AUTHN = re.compile(
    r"^(?:authenticat|require_(?:log|sign|user|account|authent|session|valid_user)|logged_in|signed_in|login_required"
    r"|ensure_(?:logged|signed|login|authent|user)|check_(?:login|logged|authent|signed)|doorkeeper_authorize)",
)
_AUTHZ = re.compile(
    r"admin|authoriz|permission|require_\w*(?:role|moderator|owner|staff)|check_\w*(?:role|access)|restrict"
)
_NOT_A_GUARD = re.compile(r"optional|maybe|if_present|_or_guest|^set_|^skip_")
#: What a callback does to end a request.
_REJECTS = {
    "redirect_to", "render", "head", "raise", "halt", "redirect_back", "request_http_basic_authentication",
    "request_http_token_authentication", "authenticate_or_request_with_http_basic",
    "authenticate_or_request_with_http_token", "http_basic_authenticate_or_request_with", "deny_access", "not_found",
    "throw", "error",
}  # fmt: skip


def _flat(name: str) -> str:
    """A constant or path name in the form both share: `Admin::PayRates` and `admin/pay_rates`."""
    return name.replace("::", "/").replace("_", "").strip("/").lower()


def _const(toks: list[Tok]) -> str:
    """The constant a token list starts with, such as `Admin::Base`."""
    out = []
    for tok in toks:
        if tok.kind == "const" or (tok.kind == "op" and tok.text == "::"):
            out.append(tok.text)
        else:
            break
    return "".join(out)


def _words(tokens: list[Tok]) -> set[str]:
    return {t.text for t in tokens if t.kind == "id"}


def _all_words(body: list[Stmt] | None) -> set[str]:
    out: set[str] = set()
    for stmt in body or []:
        out |= _words(stmt.toks) | _all_words(stmt.body)
    return out


# ---------------------------------------------------------------------------
# Controllers
# ---------------------------------------------------------------------------


@dataclass
class _Class:
    name: str
    file: str
    line: int
    parent: str = ""
    methods: dict[str, tuple[int, set[str]]] = field(default_factory=dict)  # name -> (line, words of the body)
    callbacks: list[tuple[str, bool, dict]] = field(default_factory=list)  # (name, added, only/except)
    includes: list[str] = field(default_factory=list)
    authorizes: bool = False


class _Controllers:
    def __init__(self, texts: dict[str, str], views: set[str]) -> None:
        self.classes: dict[str, list[_Class]] = {}
        self.views = views
        for rel, text in texts.items():
            if "/controllers/" in "/" + rel and "class" in text or "/controllers/concerns/" in "/" + rel:
                self._collect(rel, parse(text), "")

    def _collect(self, rel: str, body: list[Stmt], outer: str) -> None:
        for stmt in body:
            if stmt.keyword in ("class", "module") and stmt.toks and (name := _const(stmt.toks)):
                full = f"{outer}::{name}" if outer else name
                split = next((i for i, t in enumerate(stmt.toks) if t.text == "<"), None)
                found = _Class(full, rel, stmt.line, _const(stmt.toks[split + 1 :]) if split else "")
                self._members(found, stmt.body or [])
                self.classes.setdefault(_flat(full), []).append(found)
                self._collect(rel, stmt.body or [], full)
            elif stmt.body and not stmt.keyword:
                self._collect(rel, stmt.body, outer)

    def _members(self, found: _Class, body: list[Stmt]) -> None:
        for stmt in body:
            if stmt.keyword == "def" and stmt.toks:
                name = stmt.toks[0].text
                found.methods[name] = (stmt.line, _all_words(stmt.body))
                continue
            if stmt.keyword:
                continue
            head = stmt.head
            m = re.fullmatch(r"(?:(skip_|prepend_|append_)?)before_(?:action|filter)", head)
            if m:
                names, options, raw = arguments(stmt.toks[1:], {})
                limits = {}
                for key in ("only", "except"):
                    if key in options:
                        listed = options[key]
                        # A list the source does not state could name any action.
                        limits[key] = None if listed is None else {listed} if isinstance(listed, str) else set(listed)
                if (
                    "if" in raw
                    or "unless" in raw
                    or any(t.text in ("if", "unless") for t in stmt.toks if t.kind == "id")
                ):
                    limits["conditional"] = True
                for name in names:
                    if isinstance(name, str):
                        found.callbacks.append((name, m.group(1) != "skip_", limits))
            elif head == "include":
                found.includes += [_const([t]) for t in stmt.toks[1:] if t.kind == "const"][-1:]
            elif head in ("load_and_authorize_resource", "authorize_resource"):
                found.authorizes = True
            elif stmt.body and head == "included":
                self._members(found, stmt.body)

    def find(self, name: str) -> _Class | None:
        rows = self.classes.get(_flat(name), [])
        if not rows:
            return None
        # A class can be reopened; the first definition with methods stands for it.
        return max(rows, key=lambda c: len(c.methods))

    def chain(self, found: _Class) -> tuple[list[_Class], bool]:
        """The class, its concerns and its parents, nearest first, and whether every parent is known."""
        out, queue = [], [found]
        complete = True
        while queue and len(out) < 40:
            current = queue.pop(0)
            if current in out:
                continue
            out.append(current)
            for name in current.includes:
                if concern := self.find(name):
                    queue.append(concern)
            if current.parent:
                scope = current.name.rsplit("::", 1)[0] if "::" in current.name else ""
                parent = (self.find(f"{scope}::{current.parent}") if scope else None) or self.find(current.parent)
                if parent and parent is not current:
                    queue.append(parent)
                elif not re.match(r"(?:::)?ActionController::|ActionController", current.parent):
                    complete = False
        return out, complete

    def action(self, controller: str, action: str) -> tuple[tuple[str, int] | bool | None, Guards]:
        """The method's place (False when a complete controller has neither method nor view), and its guards."""
        found = self.find(controller + "_controller")
        if found is None:
            return None, Guards()
        chain, complete = self.chain(found)
        guards = self._guards(chain, action)
        for current in chain:
            if action in current.methods:
                return (current.file, current.methods[action][0]), guards
        if any(view.startswith(f"{controller.strip('/')}/{action}.") for view in self.views):
            return (found.file, found.line), guards
        return (False if complete else None), guards

    def _guards(self, chain: list[_Class], action: str) -> Guards:
        active: dict[str, bool] = {}
        for current in reversed(chain):
            for name, added, limits in current.callbacks:
                only, excluded = limits.get("only", ()), limits.get("except", ())
                applies = not ("only" in limits and only is not None and action not in only) and not (
                    "except" in limits and excluded is not None and action in excluded
                )
                unclear = "conditional" in limits or only is None or excluded is None
                if added and applies:
                    active[name] = not unclear
                elif not added and (applies or unclear):
                    active.pop(name, None)
        result = Guards(authz=any(c.authorizes for c in chain))
        for name, certain in active.items():
            if not certain or _NOT_A_GUARD.search(name):
                continue
            authz = bool(_AUTHZ.search(name))
            if not authz and not _AUTHN.search(name):
                continue
            body = next((c.methods[name][1] for c in chain if name in c.methods), None)
            # A callback that only loads the user and never ends the request protects nothing.
            if body is not None and not self._rejects(body, chain, 0):
                continue
            result |= Guards(True, authz)
        return result

    def _rejects(self, words: set[str], chain: list[_Class], depth: int) -> bool:
        if words & _REJECTS or any(re.match(r"authenticate_\w+!|redirect_to_|render_", w) for w in words):
            return True
        if depth > 2:
            return False
        called = [c.methods[w][1] for w in words for c in chain if w in c.methods]
        return any(self._rejects(body, chain, depth + 1) for body in called)


# ---------------------------------------------------------------------------
# Rails routes
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Scope:
    path: str = ""
    module: str = ""
    controller: str | None = None
    #: The resource whose block this is: its collection path, member path, and the path nested routes start with.
    collection: str | None = None
    member: str | None = None
    level: str = ""  # "" | resource | nested | member | collection | new
    #: The path the innermost resource was declared under.
    above: str = ""
    #: The path the outermost resource was declared under; shallow member routes start there.
    outside: str | None = None
    shallow: str | None = None
    only: tuple[str, ...] | None = None
    excluded: tuple[str, ...] = ()
    guards: Guards = Guards()
    conditional: bool = False
    names: tuple[tuple[str, str], ...] = ()


class _Rails:
    def __init__(self, texts: dict[str, str], views: set[str], out: SourceInventory) -> None:
        self.texts = texts
        self.out = out
        self.controllers = _Controllers(texts, views)
        self.concerns: dict[str, list[Stmt]] = {}
        #: Engine constant -> paths it is mounted at.
        self.mounts: dict[str, list[str]] = {}
        self.engines: set[str] = set()
        self.drawn: set[str] = set()

    def read(self) -> None:
        parsed = {rel: parse(text) for rel, text in self.texts.items() if _DRAW.search(text)}
        drawn = [(rel, *found) for rel, body in parsed.items() for found in self._draws(body)]
        self.engines = {_flat(engine) for _rel, engine, _body in drawn if engine}
        for rel, engine, body in drawn:
            if not engine:
                self._block(rel, body, _Scope(), 0)
        for rel, engine, body in drawn:
            if engine:
                # An engine's paths start where the application mounts it.
                for path in self.mounts.get(_flat(engine), ["/" + UNKNOWN])[:MAX_CONTEXTS]:
                    self._block(rel, body, _Scope(path="" if path == "/" else path), 0)

    def _draws(self, body: list[Stmt]) -> list[tuple[str, list[Stmt]]]:
        out = []
        for stmt in body:
            words = [t.text for t in stmt.toks]
            if stmt.body and words[-2:] == [".", "draw"] and "routes" in words:
                receiver = _const(stmt.toks)
                application = "application" in words or receiver in ("Rails", "") or receiver.endswith("::Application")
                out.append(("" if application else receiver, stmt.body))
            elif stmt.body:
                out += self._draws(stmt.body)
        return out

    def _block(self, rel: str, body: list[Stmt], scope: _Scope, depth: int) -> None:
        if depth > MAX_DEPTH * 2:
            self.out.unread.add(rel)
            return
        for stmt in body:
            if stmt.keyword in ("if", "unless", "case", "begin"):
                self._block(rel, stmt.body or [], replace(scope, conditional=True), depth + 1)
            elif not stmt.keyword and stmt.toks:
                self._statement(rel, stmt, scope, depth)

    def _statement(self, rel: str, stmt: Stmt, scope: _Scope, depth: int) -> None:
        head = stmt.head
        names = dict(scope.names)
        toks = stmt.toks[1:]
        if any(t.kind == "id" and t.text in ("if", "unless") for t in toks):
            scope = replace(scope, conditional=True)
        args, options, raw = arguments(toks, names)
        body = stmt.body or []

        def inside(**changes: Any) -> None:
            self._block(rel, body, replace(scope, **changes), depth + 1)

        if head in _VERBS or head == "match":
            self._verb(rel, stmt, scope, head, args, options, raw)
        elif head == "root":
            target = options.get("to") or options.get("=>") or (args[0] if args else None)
            self._emit(rel, stmt.line, scope, "GET", scope.path or "/", self._target(target, scope, None))
        elif head in ("resources", "resource"):
            for name in args:
                self._resource(rel, stmt, scope, head, name if isinstance(name, str) else UNKNOWN, options, raw, depth)
        elif head in ("namespace", "scope", "with_options"):
            self._scope(stmt, scope, head, args, options, raw, inside)
        elif head == "controller":
            inside(controller=args[0] if args and isinstance(args[0], str) else None)
        elif head in ("member", "collection", "new", "nested"):
            inside(level=head)
        elif head == "shallow":
            inside(shallow=self._outside(scope))
        elif head in ("authenticate", "authenticated"):
            # Devise matches these routes only for a signed-in user; a lambda adds a condition such as a role.
            inside(guards=scope.guards | Guards(True, any(t.text == "lambda" or t.text == "->" for t in toks)))
        elif head == "concern":
            if args and isinstance(args[0], str):
                self.concerns[args[0]] = body
        elif head == "concerns":
            for name in [n for a in args for n in (a if isinstance(a, list) else [a])]:
                self._block(rel, self.concerns.get(str(name), []), scope, depth + 1)
        elif head == "draw":
            self._draw(rel, args[0] if args else None, scope, depth)
        elif head == "mount":
            self._mount(rel, stmt, scope, options, raw)
        elif self._loop(stmt):
            items = value(stmt.toks[: self._loop(stmt)], names)
            for item in items if isinstance(items, list) else [None]:
                bound = {**names, **({stmt.params[0]: item} if item and stmt.params else {})}
                inside(names=tuple(bound.items()))
        elif body:
            inside()
        elif stmt.toks[0].kind in ("id", "const") and head not in _SILENT:
            if not any(t.kind == "op" and t.text in ("=", "||") for t in stmt.toks[:4]):
                self.out.unread.add(rel)

    @staticmethod
    def _loop(stmt: Stmt) -> int:
        """The index of `.each`, 0 for another statement."""
        for i in range(1, len(stmt.toks) - 1):
            if stmt.toks[i].text == "." and stmt.toks[i + 1].text == "each":
                return i
        return 0

    def _scope(self, stmt, scope, head, args, options, raw, inside) -> None:
        texts = [a if isinstance(a, str) else UNKNOWN for a in args]
        module = options.get("module") if "module" in raw else (texts[0] if head == "namespace" and texts else None)
        if "path" in raw:
            texts = (
                [options["path"] if isinstance(options["path"], str) else UNKNOWN]
                if raw["path"][0].text != "nil"
                else []
            )
        changes: dict[str, Any] = {"path": join(scope.path, *texts) if texts else scope.path, "level": ""}
        leaves = True
        if scope.level == "resource" and head != "namespace":
            # Rails puts the path of a plain `scope` before the resource it is written in.
            leaves = False
            parts = {f: getattr(scope, f) for f in ("path", "collection", "member")}
            size = len(scope.above.rstrip("/"))
            changes = {f: join(scope.above, *texts, (p or "")[size:]) for f, p in parts.items()} if texts else {}
        elif scope.collection is not None:
            changes["path"] = join(self._base(scope), *texts) if texts else self._base(scope)
        if isinstance(module, str) and module:
            changes["module"] = "/".join(p for p in (scope.module, module) if p)
        if isinstance(options.get("controller"), str):
            changes["controller"] = options["controller"]
        if raw.get("shallow") and raw["shallow"][0].text == "true":
            changes["shallow"] = self._outside(replace(scope, **changes))
        for key, target in (("only", "only"), ("except", "excluded")):
            if key in options and options[key] is not None:
                listed = options[key]
                changes[target] = tuple(listed) if isinstance(listed, list) else (listed,)
        inside(**({"collection": None, "member": None} if leaves else {}), **changes)

    @staticmethod
    def _outside(scope: _Scope) -> str:
        return scope.path if scope.outside is None else scope.outside

    def _base(self, scope: _Scope) -> str:
        """The path a route without `on:` starts with."""
        if scope.collection is None:
            return scope.path
        if scope.level == "member":
            return scope.member or scope.path
        if scope.level == "collection":
            return scope.collection
        if scope.level == "new":
            return scope.collection + "/new"
        return scope.path

    def _target(self, target: object, scope: _Scope, action: str | None) -> tuple[str, str] | None:
        """(controller path, action) a route runs; the module of its scopes applies to both forms."""
        controller = scope.controller
        if isinstance(target, str) and "#" in target:
            controller, action = target.split("#", 1)
        elif isinstance(target, str) and target and "/" not in target:
            action = target
        if not controller or not action or UNKNOWN in controller + action:
            return None
        full = controller[1:] if controller.startswith("/") else "/".join(p for p in (scope.module, controller) if p)
        return full, action.replace("-", "_")

    def _verb(self, rel, stmt, scope, head, args, options, raw) -> None:
        methods = [head.upper()]
        if head == "match":
            via = options.get("via")
            listed = via if isinstance(via, list) else [via]
            methods = ["ANY" if m in ("all", "any") else str(m).upper() for m in listed if m] or ["UNKNOWN"]
            methods = [m if m == "ANY" or m.lower() in _VERBS | {"head"} else "UNKNOWN" for m in methods]
        paths = [n for a in args for n in (a if isinstance(a, list) else [a])]
        if not paths and "=>" not in options:
            self.out.unread.add(rel)
        if isinstance(options.get("on"), str):
            scope = replace(scope, level=str(options["on"]))
        redirect = any(t.kind == "id" and t.text == "redirect" for t in [*raw.get("to", []), *raw.get("=>", [])])
        for given in paths:
            path = given if isinstance(given, str) else UNKNOWN
            path = re.sub(r"\(\.:format\)$", "", path)
            word = path.strip("/")
            controller = options.get("controller")
            inner = replace(scope, controller=controller) if isinstance(controller, str) else scope
            action = options.get("action") if isinstance(options.get("action"), str) else None
            target = options.get("to", options.get("=>"))
            if not action and re.fullmatch(r"[\w-]+", word):
                action = word
            if target is None and not inner.controller and (m := re.fullmatch(r"([\w/]+)/(\w+)", word)):
                target = f"{m.group(1)}#{m.group(2)}"
            notes = ["redirect"] if redirect else []
            for method in dict.fromkeys(methods):
                resolved = None if redirect else self._target(target, inner, action)
                self._emit(rel, stmt.line, scope, method, join(self._base(scope), path), resolved, notes)

    def _emit(self, rel, line, scope, method, path, target, notes=(), site=None) -> None:
        guards = scope.guards
        place = site
        if target:
            found, own = self.controllers.action(*target)
            place = place or found
            guards |= own
        module, module_line = place if isinstance(place, tuple) else (None, None)
        rows = [*notes, *(["conditional registration"] if scope.conditional else [])]
        self.out.add(SourceRoute(method, path, "rails", rel, line, module, module_line, notes=rows, **guards.signals()))

    def _resource(self, rel, stmt, scope, head, name, options, raw, depth) -> None:
        plural = head == "resources"
        path = options["path"] if isinstance(options.get("path"), str) else UNKNOWN if "path" in raw else name
        base = self._base(scope)
        collection = join(base, path)
        param = options["param"] if isinstance(options.get("param"), str) else "id"
        shallow = scope.shallow
        if raw.get("shallow") and raw["shallow"][0].text == "true":
            shallow = self._outside(scope)
        # Shallow member routes leave out the resources above them.
        root = join(shallow, path) if shallow is not None else collection
        member = f"{root}/:{param}" if plural else collection
        controller = (
            options["controller"] if isinstance(options.get("controller"), str) else name if plural else _plural(name)
        )
        module = scope.module
        if isinstance(options.get("module"), str):
            module = "/".join(p for p in (module, options["module"]) if p)
        only, excluded = scope.only, scope.excluded
        for key in ("only", "except"):
            if key in options:
                listed = options[key]
                if listed is None:
                    self.out.unread.add(rel)
                rows = tuple(listed) if isinstance(listed, list) else (listed,) if listed else None
                only, excluded = (rows, ()) if key == "only" else (only, rows or ())
        names = options.get("path_names") if "path_names" in raw else None
        inner = replace(scope, controller=controller, module=module)
        for action, method, suffix in _RESOURCES:
            if (not plural and action == "index") or (only is not None and action not in only) or action in excluded:
                continue
            target = self._target(None, inner, action)
            site = self.controllers.action(*target)[0] if target else None
            # The controller is complete and serves no such action: the request ends in an error, not in code.
            if site is False:
                continue
            on_member = action in _MEMBER_ACTIONS
            tail = suffix.replace("/:id", "")
            if "path_names" in raw and tail:
                tail = "/" + UNKNOWN if names is None and tail else tail
            notes = [f"resource action {action}", *(["also PUT"] if action == "update" else [])]
            self._emit(rel, stmt.line, scope, method, (member if on_member else collection) + tail, target, notes)
        nested = replace(
            inner,
            path=f"{root}/:{_singular(name)}_{param}" if plural else collection,
            collection=collection,
            member=member,
            level="resource",
            above=scope.path,
            outside=self._outside(scope),
            shallow=shallow,
            only=None,
            excluded=(),
        )
        listed = options.get("concerns")
        for concern in listed if isinstance(listed, list) else [listed] if listed else []:
            self._block(rel, self.concerns.get(concern, []), nested, depth + 1)
        self._block(rel, stmt.body or [], nested, depth + 1)

    def _draw(self, rel: str, name: object, scope: _Scope, depth: int) -> None:
        root = rel.rsplit("config/", 1)[0]
        target = f"{root}config/routes/{name}.rb"
        if not isinstance(name, str) or target not in self.texts:
            self.out.unread.add(rel)
        elif depth <= MAX_DEPTH:
            self._block(target, parse(self.texts[target]), scope, depth + 1)

    def _mount(self, rel, stmt, scope, options, raw) -> None:
        toks = stmt.toks[1:]
        toks = toks[1:] if toks and toks[0].text == "(" else toks
        engine = _const(toks)
        at = options.get("at") if "at" in raw else options.get("=>")
        path = join(self._base(scope), at if isinstance(at, str) else UNKNOWN)
        if _flat(engine) in self.engines:
            self.mounts.setdefault(_flat(engine), []).append(path)
            return
        self._emit(
            rel, stmt.line, scope, "ANY", path, None, [f"mounts {engine or 'an application'}, its routes are not read"]
        )


def _plural(name: str) -> str:
    if re.search(r"[^aeiou]y$", name):
        return name[:-1] + "ies"
    return name + "es" if re.search(r"(?:s|sh|ch|x)$", name) else name + "s"


def _singular(name: str) -> str:
    irregular = {
        "people": "person",
        "children": "child",
        "men": "man",
        "news": "news",
        "movies": "movie",
        "series": "series",
    }
    head, _, last = name.rpartition("_")
    if last in irregular:
        last = irregular[last]
    elif last.endswith("ies") and len(last) > 4:
        last = last[:-3] + "y"
    elif re.search(r"(?:ss|sh|ch|x|us)es$", last):
        last = last[:-2]
    elif last.endswith("s") and not last.endswith(("ss", "us", "is")):
        last = last[:-1]
    return f"{head}_{last}" if head else last


# ---------------------------------------------------------------------------
# Sinatra
# ---------------------------------------------------------------------------


class _Sinatra:
    def __init__(self, texts: dict[str, str], configs: dict[str, str], out: SourceInventory) -> None:
        self.texts = texts
        self.configs = configs
        self.out = out
        declared = re.compile(r"^\s*gem\s*\(?\s*['\"]sinatra(?:-contrib)?['\"]", re.M)
        self.folders = [posixpath.dirname(rel) for rel, text in configs.items() if declared.search(text)]
        #: Class name -> paths `config.ru` maps it to.
        self.mapped: dict[str, list[str]] = {}
        for rel, text in configs.items():
            if rel.endswith(".ru"):
                self._rack(parse(text), "")

    def _rack(self, body: list[Stmt], path: str) -> None:
        for stmt in body:
            args, _options, _raw = arguments(stmt.toks[1:], {})
            if stmt.head == "map" and stmt.body is not None:
                self._rack(stmt.body, join(path, args[0] if args and isinstance(args[0], str) else UNKNOWN))
            elif stmt.head in ("run", "use") and (name := _const(stmt.toks[1:])):
                self.mapped.setdefault(name.removeprefix("::"), []).append(path)

    def _uses(self, rel: str, text: str) -> bool:
        if re.search(r"\bSinatra\b|require\s*\(?\s*['\"]sinatra", text):
            return True
        # `Grape::API` and other routers share the verbs but not the rules for paths.
        if re.search(r"\b(?:Grape|Roda|Hanami|Cuba)\b", text):
            return False
        return any(not folder or rel.startswith(folder + "/") for folder in self.folders)

    def read(self) -> None:
        for rel, text in self.texts.items():
            if _DRAW.search(text) or "/config/" in "/" + rel or not _SINATRA_VERB.search(text):
                continue
            if self._uses(rel, text):
                self._block(rel, parse(text), "", [""], 0, Guards())
            else:
                self.out.unread.add(rel)

    def _block(self, rel: str, body: list[Stmt], path: str, mounts: list[str], depth: int, guards: Guards) -> None:
        for stmt in body if depth <= MAX_DEPTH else []:
            if stmt.keyword == "def":
                continue
            if stmt.keyword in ("class", "module"):
                name = _const(stmt.toks)
                found = [
                    p for full, rows in self.mapped.items() if full == name or full.endswith("::" + name) for p in rows
                ]
                self._block(rel, stmt.body or [], path, found or mounts, depth + 1, guards)
                continue
            if stmt.keyword:
                self._block(rel, stmt.body or [], path, mounts, depth + 1, guards)
                continue
            args, options, _raw = arguments(stmt.toks[1:], {})
            if stmt.head in _VERBS and stmt.body is not None and args:
                own = guards
                # A route condition such as `auth: :user` is a guard only by a name that says so.
                for key in options:
                    own |= Guards(bool(re.match(r"auth|login|require_", key)), bool(_AUTHZ.search(key)))
                words = _all_words(stmt.body[:2])
                own |= Guards(
                    any(_AUTHN.match(w) and w.endswith("!") or w in ("protected!", "authenticate!") for w in words)
                )
                for mount in list(dict.fromkeys(mounts))[:MAX_CONTEXTS]:
                    given = args[0] if isinstance(args[0], str) else UNKNOWN
                    self.out.add(
                        SourceRoute(
                            stmt.head.upper(), join(mount, path, given), "sinatra", rel, stmt.line, **own.signals()
                        )
                    )
            elif stmt.head == "namespace" and stmt.body is not None:
                given = args[0] if args and isinstance(args[0], str) else UNKNOWN
                self._block(rel, stmt.body, join(path, given), mounts, depth + 1, guards)
            elif stmt.body and stmt.head not in ("before", "after", "helpers", "configure", "not_found", "error"):
                self._block(rel, stmt.body, path, mounts, depth + 1, guards)


def ruby_routes(texts: dict[str, str], configs: dict[str, str], views: set[str]) -> SourceInventory:
    """Routes of the Ruby files in ``texts``.

    ``configs`` holds `Gemfile` and `config.ru`; ``views`` lists the templates
    below `app/views/`, relative to that folder.
    """
    out = SourceInventory()
    if texts:
        _Rails(texts, views, out).read()
        _Sinatra(texts, configs, out).read()
    return out
