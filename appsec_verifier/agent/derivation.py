"""Evidence-backed request derivation inside a finding (VER-005, VER-008, VER-043, VER-056).

Source declarations and recorded links/forms supply candidates, never authority. Literal browser requests in
recorded JavaScript/TypeScript also supply declarations; relative URLs need a recorded document loading the
script (client_routes). A
source declaration is recognised by its form, not its framework: a route literal as
the first argument of a call or annotation that names an HTTP method or a routing
function, joined, where the model asks for it, to a route prefix declared above it
in the same file (a class-level mapping, a prefix argument, a route group). Its
inputs are names its handler's lines contain, or placeholders of its route. A
candidate must stay on the target origin and the original resource's route family;
derived routes cannot become anchors for exploring another resource. When the
assessment names no route, a route another file registers for a handler of the
finding's file can anchor one (`registration_routes`), but only through a literal
import of that file and a handler name the agent read in it; a mount (`use`, `all`)
only for the function that holds the evidenced line, since middleware is mounted
the same way. A client-side router registers a page for a component of the
finding's file in the same sense (`_page_routes`): a route object or JSX route
that names the component, giving the browser route of that page. With a source
checkout the Verifier resolves such routes itself before the agent starts, by the
same rule applied to whole files (`source_registrations`). For a page script
without either, a page its file path names can supply it: the file itself, or a
form or link there that carries an input the file names (VER-056). Unknown
framework syntax or relationships stay unresolved. One request per finding may come from a source file outside these
relations: the POST that creates the test's own record, for a finding whose weakness shows where stored data is
rendered or evaluated, or for an access-control comparison (VER-010; `own_record_request`); it may name body fields
its declaration does not show, such as the record model's. It anchors nothing and backs no test plan, except an
injection plan with an observing GET, which may carry its controls in it (VER-011); the file that declares it may
also register the finding's handlers. A plan that names such a POST before it is derived, a write the agent sends
and a derivation whose cited step does not show it get it derived by the Verifier from a file of the checkout that
declares it (`derive_for_plan`, `derive_for_write`), by the same declaration rule, also below a prefix of that file
or a mount that another file gives it (`_declaring`). A derivation refused because the cited file shows no such
request names the file that registers it for a handler of the cited file, found by the rule of
`source_registrations`. No request is sent here.
"""

from __future__ import annotations

import posixpath
import re
from html.parser import HTMLParser
from pathlib import PurePosixPath
from urllib.parse import parse_qsl, urljoin, urlsplit

from ..tools.http import SAFE_METHODS, same_origin
from ..verification_context import planned_route, record_segments
from .experiments import EXPOSURE_CWES

MAX_DERIVED = 8
_PLACEHOLDER = re.compile(r":\w+|\{\w+\}|<\w+>|\d+|[0-9a-fA-F-]{36}")
# A registration in another file: a method call on app, router or blueprint (Express, Flask), a mount of a handler on
# app or router for every method below its path (use, all), or a Django path() in a URL configuration.
_ROUTE = re.compile(
    r"(?im)^\s*(?:@?(?:(?:app|router|blueprint)\.)?(?P<verb>get|post|put|patch|head|options)"
    r"|(?:app|router)\.(?P<mount>use|all))\(\s*['\"](?P<path>/[^'\"\s]{0,500})['\"]"
    r"|^\s*path\(\s*['\"](?P<relative>[^'\"\s]{0,500})['\"]"
)
_IMPORT = re.compile(r"(?:from\s*|require\(\s*|import\s*)['\"](\.[^'\"\s]{1,200})['\"]")
_INCLUDE = re.compile(r"(?m)^\s*(?:include|require)(?:_once)?\s*\(?\s*(?:(__DIR__)\s*\.\s*)?"
                      r"['\"]([^'\"$\s]{1,200})['\"]\s*\)?\s*;")
# A route declaration, whatever the framework: the route literal is the first argument of a call or annotation that
# names an HTTP method or a routing function, e.g. router.get('/x', …), r.GET("/x", …), Route::get('/x', …),
# get '/x' (Rails), @GetMapping("/x"), @RequestMapping(value = "/x", method = …), [HttpGet("x")],
# @app.route('/x', methods=[…]), path('x/', …) (Django), HandleFunc("/x", …) (Go).
_SEGMENT = r"(?:[A-Za-z0-9_.~-]+|:\w+|\{\w+(?::[^{}/'\"]*)?\??\}|<(?:\w+:)?\w+>)"
_ROUTE_TEXT = rf"/?{_SEGMENT}(?:/{_SEGMENT})*/?|/"
_VERBS = "get|post|put|patch|head|options"
_DECLARATION = re.compile(
    rf"""(?:(?<![\w@])(?P<verb>(?i:{_VERBS}))
          |@(?P<annotation>Get|Post|Put|Patch|Request)Mapping
          |\[Http(?P<attribute>Get|Post|Put|Patch|Head|Options)
          |(?P<routing>\.route|(?<![.\w])(?:re_)?path|HandleFunc|\.Handle))
        \s*\(?\s*(?:(?:value|path)\s*=\s*)?(?P<q>['"])(?P<route>{_ROUTE_TEXT})(?P=q)""", re.X)
# A route prefix above a declaration in the same file: a class-level @RequestMapping or [Route(…)], a prefix= or
# prefix(…) argument (url_prefix=, APIRouter(prefix=), Route::prefix(…)), a route Group("…").
_PREFIX = re.compile(rf"""(?:@(?P<mapping>RequestMapping)|\[(?P<attribute>Route)|prefix\s*[(=]|\b[Gg]roup\()
        \s*\(?\s*(?:(?:value|path)\s*=\s*)?(?P<q>['"])(?P<route>{_ROUTE_TEXT})(?P=q)""", re.X)
_METHOD_ARG = re.compile(rf"RequestMethod\.({_VERBS.upper()})\b|methods\s*=\s*[\[(]([^\])]*)[\])]")
_NAME = re.compile(r"""['"]([A-Za-z_][\w-]{0,127})['"]|\b([A-Za-z_]\w{0,127})\b""")
_PLACEHOLDER_NAME = re.compile(r":(\w+)|\{(\w+)\}|<(\w+)>")
MAX_DECLARATIONS = 64   # declarations examined per recorded source window
# VER-056: directly served scripts and pages, whose URL path is their file path below the web root, and the usual
# names of a web root inside a repository.
_PAGE_SUFFIXES = (".php", ".phtml", ".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".cfm", ".cgi", ".pl", ".html", ".htm")
_WEB_ROOTS = ("public", "public_html", "htdocs", "html", "www", "wwwroot", "web", "webroot", "WebContent", "webapp")
_INDEX = re.compile(r"(?i)(?:index|default)\.\w{2,5}")
_LITERAL = re.compile(r"""['"]([A-Za-z_][\w\[\]-]{0,127})['"]""")
# An alias bound to a module import, e.g. `import * as payment from './routes/payment'` or
# `const payment = require('./routes/payment')`, so a handler reference alias.handler can be resolved to a file.
_ALIAS_IMPORT = re.compile(
    r"""(?:import\s*\*\s*as\s+([A-Za-z_]\w*)\s+from|import\s+([A-Za-z_]\w*)\s+from|"""
    r"""(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*require\()\s*['"](\.[^'"\s]{1,200})['"]"""
)
_HANDLER_REF = re.compile(r"\b([A-Za-z_]\w*)\.([A-Za-z_]\w*)\b")
# Handlers bound by name, e.g. `import { getUserProfile } from './routes/userProfile'` or
# `const { a, b: c } = require('./routes/x')`.
_NAMED_IMPORT = re.compile(
    r"""(?:import\s*\{([^}]{1,2000})\}\s*from|(?:const|let|var)\s*\{([^}]{1,2000})\}\s*=\s*require\()"""
    r"""\s*['"](\.[^'"\s]{1,200})['"]"""
)
# Python imports: of a module, `from pkg import views [as v]`, `from . import views`, `import pkg.views as v`; or of
# names from it, `from pkg.views import detail [as d]`, `from .views import (a, b)`.
_PY_FROM = re.compile(r"(?m)^[ \t]*from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+(?:\(([^()]{1,2000})\)|([^\n#()]{1,2000}))")
_PY_IMPORT_AS = re.compile(r"(?m)^[ \t]*import[ \t]+([\w.]{1,200})[ \t]+as[ \t]+(\w+)")
# A named function definition: `function f(`, `const f = (…) =>`, `const f = async function`, `def f(`.
_FUNCTION = re.compile(r"\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
                       r"(?:async\s+)?(?:function\b|\([^()]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)|\bdef\s+([A-Za-z_]\w*)\s*\(")
_IDENT = re.compile(r"\b[A-Za-z_]\w*\b")
# Where a registration's handler list ends: the next call on app, router or blueprint, of any method, including
# those never derived (delete), so a route is not credited with the next registration's handler.
_NEXT_CALL = re.compile(r"(?im)^\s*@?(?:app|router|blueprint)\.\w+\(")
# A page a client-side router registers for a component (Angular, Vue Router, React Router): an object literal
# without a nested object that holds `path: '…'` and names the component, or a JSX <Route path="…"> element.
_FLAT_OBJECT = re.compile(r"\{[^{}]{0,2000}\}")
_PAGE_PATH = re.compile(r"""\bpath\s*:\s*(['"])([A-Za-z0-9_.~:/-]{0,200})\1""")
_PAGE_COMPONENT = re.compile(r"\b(?:component|loadComponent)\s*:")
_NEXT_KEY = re.compile(r",\s*[A-Za-z_$][\w$]*\s*:")
_JSX_ROUTE = re.compile(r"<Route\b")
_JSX_PATH = re.compile(r"""\bpath=(['"])([A-Za-z0-9_.~:/-]{0,200})\1""")
_JSX_COMPONENT = re.compile(r"\b(?:element=\{\s*<\s*|component=\{\s*)([A-Za-z_$][\w$]*)")
_DYNAMIC_IMPORT = re.compile(r"""\bimport\(\s*['"](\.[^'"\s]{1,200})['"]\s*\)""")
# What turns a client router to `#` routes: Angular's useHash and withHashLocation, Vue Router's hash history and
# mode, React Router's hash routers.
_HASH_ROUTING = re.compile(r"""\buseHash\s*:\s*true\b|\bwithHashLocation\(|\bcreateWebHashHistory\(
                               |\bmode\s*:\s*['"]hash['"]|\bHashRouter\b|\bcreateHashRouter\(""", re.X)
_HASH_MARKERS = ("useHash: true", "withHashLocation(", "createWebHashHistory(", "HashRouter", "createHashRouter(")
# Weaknesses that show where stored data is rendered or evaluated, or whose boolean proof needs a stored record
# its baseline matches (VER-008).
OWN_RECORD_CLASSES = ("xss", "injection", "access-control")
MAX_REGISTERED = 4   # routes resolved from the source before the agent starts, within MAX_DERIVED
_ROUTES_PER_TEXT = 1000   # registrations examined per text; a whole file is at most 1 MiB (source_reader)
# Files that declare no route, though their text may show one: documents, data, styles, built scripts.
_NO_CODE = (".md", ".rst", ".adoc", ".txt", ".json", ".lock", ".csv", ".log", ".css", ".svg", ".map", ".min.js")
_MOUNT_DEPTH = 3     # routers mounted in one another that _declaring follows
_MOUNT_FILES = 40    # files _declaring reads for them
# A router another file or line defines, given a route prefix: Express `app.use('/x', router)`, FastAPI
# `include_router(notes.router, prefix='/x')`, Flask `register_blueprint(bp, url_prefix='/x')`, Django
# `path('x/', include('pkg.urls'))`.
_USE_MOUNT = re.compile(rf"""\.use\(\s*(['"])(?P<route>{_ROUTE_TEXT})\1\s*,(?P<handlers>[^;\n]{{1,400}})""", re.X)
_ARG_MOUNT = re.compile(rf"""\b(?:include_router|register_blueprint)\(\s*(?P<handlers>[\w.]+)\s*,[^()]{{0,400}}?
                            prefix\s*=\s*(['"])(?P<route>{_ROUTE_TEXT})\2""", re.X)
_DJANGO_MOUNT = re.compile(rf"""(?<![.\w])(?:re_)?path\(\s*(['"])(?P<route>{_ROUTE_TEXT})\1\s*,
                               \s*include\(\s*\(?\s*(['"])(?P<module>[\w.]+)\3""", re.X)
_REQUIRE = re.compile(r"""\brequire\(\s*['"](\.[^'"\s]{1,200})['"]""")
_MODULE_SUFFIXES = ("", ".ts", ".js", ".mjs", ".cjs", ".py", "/index.ts", "/index.js", "/__init__.py")
# A POST annotation without a route of its own, which answers at its class's prefix.
_BARE_POST = re.compile(r"""@PostMapping\b(?!\s*\([^)]*['"])|\[HttpPost(?:\(\s*\))?\]""")


def resolve(ctx, path):
    return path if urlsplit(path).scheme else ctx.target_base.rstrip("/") + "/" + path.lstrip("/")


def original_routes(ctx):
    """Only assessment/operator roots, never routes suggested by target content."""
    routes = [{"method": e.method, "path": e.path} for e in ctx.plan.endpoints]
    routes += [v["request"] for v in ctx.plan.verification_context.get("variants", [])]
    routes += [{"method": e.method, "path": e.path} for e in getattr(ctx.plan, "preparation", ())]
    for key in ("test_resources", "injection_inputs", "session_checks"):
        routes += [r for r in ctx.scope.get(key, []) if r["finding_id"] == ctx.plan.id]
    routes += getattr(ctx, "inferred_route_roots", [])
    return routes


def own_record_request(ctx, method, url) -> bool:
    """VER-008: whether a request declared outside the finding's file may be derived as the one that creates the test's
    own record: a POST whose path names no record, until one was sent (Controller.before), for a class whose
    weakness shows where stored data is rendered or evaluated, or for an access-control comparison, whose owner
    sends it (VER-010, checked in Controller._creates_as_owner). Marker and write permission are checked where it is
    sent (VER-014, VER-030). After a first create that the target filtered or answered with an error, one further
    create is allowed, with an alternative representation of the payload or corrected (VER-008, `own_record_retry`)."""
    return (method == "POST" and getattr(ctx.plan, "cls", None) in OWN_RECORD_CLASSES
            and getattr(ctx.plan, "cwe", None) not in EXPOSURE_CWES
            and not record_segments(urlsplit(url).path)
            and (not getattr(ctx, "own_record_used", False) or getattr(ctx, "own_record_retry", False)))


def _parts(path):
    parsed = urlsplit(path)
    # Hash routes identify a different application view even when the HTTP path is identical.
    return tuple(p for p in (urlsplit(parsed.fragment).path if parsed.fragment else parsed.path).split("/") if p)


def related(anchor, candidate):
    """One resource: the same route or its immediate collection, record or view.

    A bare origin, API/version prefix, or placeholder cannot anchor discovery.
    The fixed prefix is never shortened beyond a record's last segment.
    """
    a, b = _parts(anchor), _parts(candidate)
    if a == b:
        return bool(a)
    if a and _PLACEHOLDER.fullmatch(a[-1]):
        a = a[:-1]
    if not a or a[-1].lower() in ("api", "rest", "graphql") or re.fullmatch(r"v\d+", a[-1], re.I):
        return False
    if any(_PLACEHOLDER.fullmatch(p) for p in a):
        return False
    return b[:len(a)] == a and len(a) <= len(b) <= len(a) + 1


class _Forms(HTMLParser):
    def __init__(self, base):
        super().__init__(convert_charrefs=True)
        self.base, self.routes, self.form = base, [], None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            method = (attrs.get("method") or "GET").upper()
            self.form = {"method": method, "path": urljoin(self.base, attrs.get("action") or self.base), "inputs": []}
            self.routes.append(self.form)
        elif tag in ("input", "textarea", "select") and self.form is not None and attrs.get("name"):
            location = "query" if self.form["method"] == "GET" else "form"
            self.form["inputs"].append({"location": location, "name": attrs["name"]})
        elif tag == "a" and attrs.get("href"):
            path = urljoin(self.base, attrs["href"])
            self.routes.append({"method": "GET", "path": path, "inputs": [
                {"location": "query", "name": k} for k, _ in parse_qsl(urlsplit(path).query)]})

    def handle_endtag(self, tag):
        if tag == "form":
            self.form = None


def _source_roots(ctx, history):
    root = (ctx.plan.instance or "").rsplit(":", 1)[0]
    paths = {root}
    # Follow literal local imports only from already related source, with a finite depth.
    for _ in range(3):
        known = set(paths)
        for h in history:
            if h.get("tool") != "read_source" or h.get("args", {}).get("path") not in known:
                continue
            text = h.get("result", {}).get("text", "")
            parent = PurePosixPath(h["args"]["path"]).parent
            for match in list(_IMPORT.finditer(text))[:12]:
                path = posixpath.normpath(str(parent / match[1]))
                # A sibling import may use ..; repository escapes cannot supply evidence.
                if path == ".." or path.startswith(("../", "/")):
                    continue
                paths.update([path, *(path + ext for ext in (".ts", ".js", ".py", "/index.ts", "/index.js"))])
    return paths


def _py_module(reg_file, module: str) -> str | None:
    """The repository path, without suffix, of the Python module `module` names in `reg_file`: `pkg.sub` from the
    repository root, `.sub` or `..sub` from the importing file's package; None where it leaves the repository."""
    dots = len(module) - len(module.lstrip("."))
    rest = module[dots:].replace(".", "/")
    if not dots:
        return rest or None
    base = PurePosixPath(reg_file).parent
    for _ in range(dots - 1):
        base = base.parent
    target = posixpath.normpath(str(base / rest) if rest else str(base))
    return None if target == ".." or target.startswith(("../", "/")) else target


def _py_names(names: str) -> list[tuple[str, str]]:
    """The (original, local) pairs of a Python import list: `a, b as c`."""
    pairs = []
    for entry in names.split(","):
        parts = re.split(r"\s+as\s+", entry.strip(), maxsplit=1)
        if _IDENT.fullmatch(parts[0]) and _IDENT.fullmatch(parts[-1]):
            pairs.append((parts[0], parts[-1]))
    return pairs


def _imports_finding_file(reg_file, text, finding_file):
    """The aliases in `reg_file` that import `finding_file`, so `alias.handler` can be tied to the finding's
    file (VER-008). Resolution is literal and repository-relative; an import that escapes the repo is ignored."""
    parent = PurePosixPath(reg_file).parent
    stem = PurePosixPath(finding_file).with_suffix("")
    aliases = set()
    for m in _ALIAS_IMPORT.finditer(text):
        alias = m.group(1) or m.group(2) or m.group(3)
        target = posixpath.normpath(str(parent / m.group(4)))
        if target == ".." or target.startswith(("../", "/")):
            continue
        if PurePosixPath(target) == stem or target == finding_file:
            aliases.add(alias)
    for m in _PY_FROM.finditer(text):           # from pkg import views [as v]
        module = _py_module(reg_file, m.group(1))
        if module is not None:
            aliases.update(local for original, local in _py_names(m.group(2) or m.group(3))
                           if PurePosixPath(posixpath.normpath(f"{module}/{original}")) == stem)
    for m in _PY_IMPORT_AS.finditer(text):      # import pkg.views as v
        if (module := _py_module(reg_file, m.group(1))) is not None and PurePosixPath(module) == stem:
            aliases.add(m.group(2))
    return aliases


def _named_handlers(reg_file, text, finding_file, finding_text) -> dict[str, str]:
    """The local names `reg_file` binds by a named import of `finding_file` to a name that appears in the
    finding's file (VER-008), each with the name it has there. Resolution is literal and repository-relative, as
    for _imports_finding_file."""
    parent = PurePosixPath(reg_file).parent
    stem = PurePosixPath(finding_file).with_suffix("")
    pairs = []
    for m in _NAMED_IMPORT.finditer(text):
        target = posixpath.normpath(str(parent / m.group(3)))
        if target == ".." or target.startswith(("../", "/")) or (PurePosixPath(target) != stem
                                                                  and target != finding_file):
            continue
        for entry in (m.group(1) or m.group(2)).split(","):
            parts = re.split(r"\s+as\s+|\s*:\s*", entry.strip(), maxsplit=1)   # `a as b` or `a: b`
            pairs.append((parts[0], parts[-1]))
    for m in _PY_FROM.finditer(text):           # from pkg.views import detail [as d]
        module = _py_module(reg_file, m.group(1))
        if module is not None and PurePosixPath(module) == stem:
            pairs += _py_names(m.group(2) or m.group(3))
    return {local: original for original, local in pairs
            if _IDENT.fullmatch(original) and _IDENT.fullmatch(local)
            and re.search(rf"\b{re.escape(original)}\b", finding_text)}


def _lazy_handlers(reg_file, text, finding_file) -> tuple[set[str], list[tuple[int, int]]]:
    """Where `reg_file` loads the finding's file with a literal dynamic import (`import('./about.component')`),
    as client routers load a page on demand: the functions that hold such an import, by name, and the spans of
    the imports themselves. Resolution is literal and repository-relative, as for _imports_finding_file."""
    parent = PurePosixPath(reg_file).parent
    stem = PurePosixPath(finding_file).with_suffix("")
    names, spans = set(), []
    for m in list(_DYNAMIC_IMPORT.finditer(text))[:_ROUTES_PER_TEXT]:
        target = posixpath.normpath(str(parent / m.group(1)))
        if target == ".." or target.startswith(("../", "/")) or (PurePosixPath(target) != stem
                                                                  and target != finding_file):
            continue
        spans.append(m.span())
        names |= _enclosing(text, 1, text[:m.start()].count("\n") + 1)
    return names, spans


def _in_children(text: str, position: int) -> bool:
    """Whether the nearest list that is still open at `position` is a router's `children: [`: such a route's path
    continues its parent's, which is not resolved here."""
    depth = 0
    for i in range(position - 1, max(-1, position - 20000), -1):
        if text[i] == "]":
            depth += 1
        elif text[i] == "[":
            if depth == 0:
                return bool(re.search(r"\bchildren\s*:\s*$", text[max(0, i - 40):i]))
            depth -= 1
    return False


def _page_routes(reg_file, text, start_line, finding_file, named) -> list[dict]:
    """The pages a client-side router in `text` registers for a component of the finding's file (VER-008): a route
    object whose `component` is a name this text imports from that file, or whose `component` or `loadComponent`
    loads that file with a literal dynamic import, directly or through a function of this text that holds one; or
    a JSX <Route> whose element is such a name. The page is a GET of the browser: below `/#` where this text turns
    the router to hash routes, else at the path itself. A child route, a route object that holds another object
    and a path with a wildcard stay unresolved."""
    lazy, spans = _lazy_handlers(reg_file, text, finding_file) if start_line == 1 else (set(), [])
    if not named and not spans:
        return []
    found = []
    for m in list(_FLAT_OBJECT.finditer(text))[:_ROUTES_PER_TEXT]:
        body = m.group(0)
        path, key = _PAGE_PATH.search(body), _PAGE_COMPONENT.search(body)
        if not path or not key or _in_children(text, m.start()):
            continue
        value = _NEXT_KEY.split(body[key.end():], maxsplit=1)[0]
        begin = m.start() + key.end()
        loads = any(begin <= a and b <= begin + len(value) for a, b in spans)
        if loads or any(name in named or name in lazy for name in _IDENT.findall(value)):
            found.append((m.start() + path.start(), path.group(2)))     # the line that names the path
    for m in list(_JSX_ROUTE.finditer(text))[:_ROUTES_PER_TEXT]:
        following = _JSX_ROUTE.search(text, m.end())
        tag = text[m.start():min(m.start() + 600, following.start() if following else len(text))]
        path, component = _JSX_PATH.search(tag), _JSX_COMPONENT.search(tag)
        if path and component and component.group(1) in named:
            found.append((m.start(), path.group(2)))
    hashed = bool(_HASH_ROUTING.search(text))
    routes = []
    for position, literal in sorted(found):
        path = _normalise(literal)
        names = dict.fromkeys(a or b or c for a, b, c in _PLACEHOLDER_NAME.findall(path))
        # A placeholder below `#` is filled in the browser route and is no path input of the request.
        routes.append({"method": "GET", "path": "/#" + path if hashed else path,
                       "inputs": [] if hashed else [{"location": "path", "name": n} for n in names],
                       "source_file": reg_file, "source_line": start_line + text[:position].count("\n"),
                       "own": True, "page": True, "hash": hashed})
    return routes


def _client_pages(ctx, routes: list[dict]) -> list[dict]:
    """Page routes as the browser requests them. Where the registering text does not turn the router to hash
    routes, another file of the checkout may (Angular's app.config.ts): one literal search per marker decides
    once per finding. Without a source checkout the routes stay as their file shows them."""
    if any(r.get("page") and not r["hash"] for r in routes):
        hashed = getattr(ctx, "hash_routing", None)
        reader = getattr(ctx, "source", None)
        if hashed is None and hasattr(reader, "search"):
            from .source_reader import SourceAccessError

            try:
                hashed = any(reader.search(marker, limit=1)["matches"] for marker in _HASH_MARKERS)
            except SourceAccessError:
                hashed = False
            try:
                ctx.hash_routing = hashed
            except AttributeError:     # a context that takes no attribute asks again
                pass
        routes = [{**r, "path": "/#" + r["path"], "inputs": []} if hashed and r.get("page") and not r["hash"] else r
                  for r in routes]
    return [{k: v for k, v in r.items() if k not in ("page", "hash")} for r in routes]


def _enclosing(text: str, start_line: int, line: int) -> set[str]:
    """The functions the finding's evidence line belongs to, in `text`, a source window starting at `start_line`: a
    named definition on that line and each one above it whose indentation encloses it, up to the outermost."""
    lines = text.split("\n")
    i = line - start_line
    if not 0 <= i < len(lines):
        return set()

    def depth(row):
        return len(row) - len(row.lstrip())

    names, indent = set(), depth(lines[i])
    for j in range(i, -1, -1):
        row = lines[j]
        if j < i and (not row.strip() or row.strip()[0] in ")]}" or depth(row) >= indent):
            continue            # inside the block, empty, or the end of an earlier one
        indent = depth(row)
        if m := _FUNCTION.search(row):
            names.add(next(g for g in m.groups() if g))
        if indent == 0:
            break
    return names


def _evidence_line(ctx) -> int | None:
    line = (ctx.plan.instance or "").rpartition(":")[2]
    return int(line) if line.isdigit() else None


def registration_routes(ctx, history):
    """Routes another file registers for a handler defined in the finding's file, when the assessment names
    none (VER-008). A route counts only when the registering line names `alias.handler`, `alias` imports the
    finding's file in that file, and `handler` appears in the finding's file as the agent read it. The route's
    provenance is recorded so the plan can show where it came from."""
    finding_file = (ctx.plan.instance or "").rsplit(":", 1)[0]
    if not finding_file:
        return []
    windows = [h.get("result", {}) for h in history
               if h.get("tool") == "read_source" and h.get("args", {}).get("path") == finding_file]
    finding_text = "".join(w.get("text", "") for w in windows)
    if not finding_text:
        return []
    line = _evidence_line(ctx)
    enclosing = set().union(*(_enclosing(w.get("text", ""), w.get("start_line", 1), line) for w in windows)) \
        if line is not None else set()
    routes, seen = [], set()
    for h in history:
        if h.get("tool") != "read_source":
            continue
        reg_file = h.get("args", {}).get("path")
        result = h.get("result", {})
        if not reg_file or reg_file == finding_file:
            continue
        for route in _client_pages(ctx, _registered(reg_file, result.get("text", ""), result.get("start_line", 1),
                                                    finding_file, finding_text, enclosing)):
            route.pop("own")
            if (route["method"], route["path"]) not in seen:
                seen.add((route["method"], route["path"]))
                routes.append(route)
    return routes


def _registered(reg_file, text, start_line, finding_file, finding_text, enclosing=frozenset()):
    """The routes `text` of `reg_file` registers for a handler of the finding's file (VER-008): the registering
    call names `alias.handler`, `alias` imports the finding's file in this text, and `handler` appears in the
    finding's file; or it names a handler this text imports by name from the finding's file. A mount (use, all)
    answers every method below its path, middleware included, so it counts only when the handler it names is one
    of `enclosing`, the functions that hold the finding's evidence line; it stands for every method (ALL). The
    route's own path string is not searched for names. `own` marks a route whose handler holds the evidence line."""
    aliases = _imports_finding_file(reg_file, text, finding_file)
    named = _named_handlers(reg_file, text, finding_file, finding_text)
    # A default import binds the component itself (`import Search from './Search.vue'`).
    routes = _page_routes(reg_file, text, start_line, finding_file, {*named, *aliases})
    if not aliases and not named:
        return routes
    for m in list(_ROUTE.finditer(text))[:_ROUTES_PER_TEXT]:
        ends = [n.start() for n in (_ROUTE.search(text, m.end()), _NEXT_CALL.search(text, m.end())) if n]
        body = text[m.start():min(ends, default=len(text))]
        handlers = text[m.end():min(ends, default=len(text))]
        referenced = [handler for a, handler in (ref.groups() for ref in _HANDLER_REF.finditer(body))
                      if a in aliases]
        referenced += [named[name] for name in _IDENT.findall(handlers) if name in named]
        own = bool(enclosing & set(referenced))
        if own if m["mount"] else any(handler in finding_text for handler in referenced):
            method = "ALL" if m["mount"] else (m["verb"] or "GET").upper()    # path(): a routing function, GET
            literal = m["path"] if m["path"] is not None else m["relative"]
            path = _normalise(literal)
            # The route literal declares its placeholders, so a request may fill them as a named route allows;
            # query and body inputs it does not show still need derive_request evidence.
            names = dict.fromkeys(a or b or c for a, b, c in _PLACEHOLDER_NAME.findall(path))
            routes.append({"method": method, "path": path,
                           "inputs": [{"location": "path", "name": n} for n in names], "source_file": reg_file,
                           "source_line": start_line + text[:m.start()].count("\n"), "own": own})
    return routes


def _importing_files(reader, file) -> list[str]:
    """The other files of the checkout whose lines end an import of `file`'s module name (`/payment'`), or for a
    Python module import it (`import views`, `views import`, `.views as`); found by the source reader's search, under
    its confinement. Raises SourceAccessError as the reader does."""
    stem = PurePosixPath(file).stem
    python = (f"import {stem}", f"{stem} import", f".{stem} as ") if file.endswith(".py") else ()
    name = PurePosixPath(file).name      # a page component may be imported with its suffix (.vue)
    needles = list(dict.fromkeys([f"/{stem}'", f'/{stem}"', f"/{name}'", f'/{name}"', *python]))
    hits = [h for needle in needles for h in reader.search(needle, limit=40)["matches"]]
    return [f for f in dict.fromkeys(h["path"].replace("\\", "/") for h in hits) if f != file]


def _registering_hint(ctx, file, method, url) -> str:
    """For a derivation refused because the cited source file shows no `method` request to `url`: where another
    file of the checkout registers that request for a handler `file` defines, by the rule of source_registrations
    without mounts, so the agent reads and cites that registration next; '' where none is found or the run has no
    source checkout. A hint only: the cited registration is checked as any other source step."""
    reader = getattr(ctx, "source", None)
    if reader is None or not file:
        return ""
    from .source_reader import SourceAccessError

    try:
        text = reader.read_all(file)
        importing = _importing_files(reader, file)
    except SourceAccessError:
        return ""
    found = []
    for reg_file in importing:
        try:
            registered = _registered(reg_file, reader.read_all(reg_file), 1, file, text)
        except SourceAccessError:
            continue
        found += [f"{reg_file}:{r['source_line']}" for r in registered if not r.get("page")
                  and r["method"] == method and planned_route(resolve(ctx, r["path"]), url)]
        if len(found) >= 2:
            break
    if not found:
        return ""
    return (f"; {' and '.join(found[:2])} registers this {method} request for a handler of {file}: read it with "
            "read_source around_line and cite that step")


def source_registrations(ctx) -> list[dict]:
    """With a source checkout and no route in the assessment, the routes other files register for a handler of
    the finding's file, resolved in code before the agent starts (VER-008): the rule of registration_routes
    applied to whole files, so an import far above its registration counts. Candidate files are those whose lines
    end an import of the finding's module name (`/payment'`), or for a Python module import it (`import views`,
    `views import`, `.views as`); reading stays under the source reader's confinement, and only the routes reach the
    model."""
    reader = getattr(ctx, "source", None)
    finding_file = (ctx.plan.instance or "").rsplit(":", 1)[0]
    if reader is None or not finding_file or original_routes(ctx):
        return []
    from .source_reader import SourceAccessError

    try:
        finding_text = reader.read_all(finding_file)
        importing = _importing_files(reader, finding_file)
    except SourceAccessError:
        return []
    line = _evidence_line(ctx)
    enclosing = _enclosing(finding_text, 1, line) if line is not None else set()
    routes, seen = [], set()
    for reg_file in importing:
        try:
            text = reader.read_all(reg_file)
        except SourceAccessError:
            continue
        registered = _registered(reg_file, text, 1, finding_file, finding_text, enclosing)
        pages = {id(r) for r in registered if r.get("page")}
        for route, shown in zip(registered, _client_pages(ctx, registered), strict=True):
            if (shown["method"], shown["path"]) not in seen:
                seen.add((shown["method"], shown["path"]))
                what = "registers this page for a component" if id(route) in pages else "registers it for a handler"
                routes.append({**shown, "evidence_step": None,
                               "reason": f"{reg_file}:{shown['source_line']} {what} of {finding_file}"})
    # The registrations of the function that holds the evidence line first, then the file's other handlers.
    routes.sort(key=lambda r: not r["own"])
    return [{k: v for k, v in r.items() if k != "own"} for r in routes[:MAX_REGISTERED]]


def _normalise(literal: str) -> str:
    """A route literal in the placeholder spellings route matching knows (`<int:pk>` → `<pk>`, `{id:int}` and
    `{id?}` → `{id}`), with a leading slash."""
    literal = re.sub(r"<\w+:(\w+)>", r"<\1>", literal)
    literal = re.sub(r"\{(\w+)(?::[^{}/]*)?\??\}", r"{\1}", literal)
    return literal if literal.startswith("/") else "/" + literal


def _join(prefix: str, route: str) -> str:
    return prefix if route == "/" else prefix.rstrip("/") + "/" + route.lstrip("/")


def _methods(m, line: str) -> list[str]:
    """The methods a declaration names; a routing function or @RequestMapping without one stands for GET."""
    if m["verb"]:
        return [m["verb"].upper()]
    if m["annotation"] and m["annotation"] != "Request":
        return [m["annotation"].upper()]
    if m["attribute"]:
        return [m["attribute"].upper()]
    named = set()
    for arg in _METHOD_ARG.finditer(line[m.end():]):
        named |= {arg[1]} if arg[1] else {v.upper() for v in re.findall(rf"(?i)\b({_VERBS})\b", arg[2])}
    return sorted(named) or ["GET"]


def _declarations(text: str, start_line: int) -> list[dict]:
    """The route declarations of a source window, one per method. A bare method call such as `x.get('…')` counts
    only with a slash in its literal, so a lookup such as config.get('key') is not taken for a route."""
    found = []
    for i, line in enumerate(text.split("\n")):
        m = _DECLARATION.search(line)
        if not m or (m["verb"] and "/" not in m["route"]):
            continue
        found += [{"method": method, "literal": m["route"], "line": start_line + i} for method in _methods(m, line)]
        if len(found) >= MAX_DECLARATIONS:
            break
    return found


def _prefixes(history, path) -> list[tuple[int, str]]:
    """(line, literal) of the route prefixes the recorded reads of `path` show. A class-level mapping counts only
    with its class declaration within the next three lines; a dotted name without a slash, such as a
    configuration prefix, is no route."""
    found = set()
    for h in history:
        result = h.get("result") or {}
        if h.get("tool") != "read_source" or h.get("args", {}).get("path") != path or result.get("error"):
            continue
        lines = str(result.get("text", "")).split("\n")
        for i, line in enumerate(lines):
            m = _PREFIX.search(line)
            if not m or ("." in m["route"] and "/" not in m["route"]):
                continue
            if (m["mapping"] or m["attribute"]) and not any(re.search(r"\bclass\b", lines[j])
                                                             for j in range(i + 1, min(len(lines), i + 4))):
                continue
            found.add((result.get("start_line", 1) + i, m["route"]))
    return sorted(found)


def _declared(history, path, text, start_line) -> list[dict]:
    """Each declaration of a recorded source window, alone and joined to every prefix declared above it in the same
    file. Its inputs are the names its handler's lines contain, up to the next declaration, and the placeholders of
    its route."""
    prefixes = _prefixes(history, path)
    lines = text.split("\n")
    declarations = _declarations(text, start_line)
    candidates = []
    for n, d in enumerate(declarations):
        following = next((e["line"] for e in declarations[n + 1:] if e["line"] > d["line"]), start_line + len(lines))
        names = {a or b for a, b in _NAME.findall("\n".join(lines[d["line"] - start_line:following - start_line]))}
        route = _normalise(d["literal"])
        for composed in dict.fromkeys([route] + [_join(_normalise(p), route) for line, p in prefixes
                                                 if line < d["line"]]):
            candidates.append({"method": d["method"], "path": composed, "inputs": [], "names": names,
                               "placeholders": {a or b or c for a, b, c in _PLACEHOLDER_NAME.findall(composed)},
                               "source_file": path, "source_line": d["line"]})
    return candidates


def _offers(candidate, item) -> bool:
    """Whether a candidate evidences an input: one it lists, a placeholder of its route for a path input, or a
    name its handler's lines contain for any other input."""
    if item in candidate.get("inputs", []):
        return True
    if item.get("location") == "path":
        return item.get("name") in candidate.get("placeholders", ())
    return item.get("name") in candidate.get("names", ())


def _own_body_field(candidate, item) -> bool:
    """VER-008: the request that creates the test's own record may name body fields its declaration does not show.
    They are usually declared by the record's model, not by the route, and a derived input only obliges the request
    to carry it (extra fields are allowed anyway), so naming one grants nothing. Query and path inputs still need
    evidence: they may steer the handler rather than fill the record."""
    return bool(candidate.get("own_record")) and item.get("location") in ("json", "form")


def page_candidates(instance) -> list[str]:
    """VER-056: for a finding in a directly served script or page, the URL paths its file path gives below the web
    root: the file itself and up to two directories above it, never the bare root. [] for any other file."""
    file = (instance or "").rsplit(":", 1)[0].replace("\\", "/")
    parts = [p for p in PurePosixPath(file).parts if p not in ("", ".", "/")]
    if not file.lower().endswith(_PAGE_SUFFIXES) or ".." in parts:
        return []
    root = next((i for i, p in enumerate(parts[:-1]) if p in _WEB_ROOTS), None)
    parts = parts[root + 1:] if root is not None else parts
    return ["/" + "/".join(parts)] + ["/" + "/".join(parts[:-depth]) + "/" for depth in (1, 2)
                                      if len(parts) > depth]


def page_source(ctx) -> str | None:
    """VER-056: the evidence file's text where its file path may give the finding's request: a page script, read
    from the source checkout, with no route declaration up to 80 lines before its evidence location; else None."""
    reader, instance = getattr(ctx, "source", None), getattr(ctx.plan, "instance", None)
    file, _, line = (instance or "").rpartition(":")
    if reader is None or not line.isdigit() or not page_candidates(instance):
        return None
    from .source_reader import SourceAccessError

    try:
        text = reader.read_all(file)
    except SourceAccessError:
        return None
    if any(0 <= int(line) - d["line"] <= 80 for d in _declarations(text, 1)):
        return None
    return text


def request_hint(ctx, history) -> str | None:
    """For a refusal of a finding that names no request (VER-008, VER-056), the next step it names: a page its file
    path gives that no answered request of this finding read yet, or, once none is left or no source checkout can
    supply a request, that the missing request is reported as a prerequisite; for an exposure finding, whose page
    reads are refused, that the missing test resource is. None while the source may supply one, or once the finding
    has a request."""
    if original_routes(ctx) or getattr(ctx, "derived_requests", None):
        return None
    if page_source(ctx) is not None:
        if getattr(ctx.plan, "cwe", None) in EXPOSURE_CWES:
            # The agent's own requests reach only a declared test resource here, a page read included (AgentTools).
            return ("for this finding's CWE your own requests, page reads included, reach only an operator-declared "
                    "test_resources entry, so its file path supplies no request; report the missing test resource "
                    "as a prerequisite")
        read = {urlsplit(resolve(ctx, (h.get("args") or {}).get("path") or "/")).path for h in history
                if h.get("tool") == "http_request" and isinstance((h.get("result") or {}).get("status"), int)}
        left = [p for p in page_candidates(ctx.plan.instance) if urlsplit(resolve(ctx, p)).path not in read]
        if left:
            return ("read a page its file path names that this finding has not read yet, " + ", ".join(left)
                    + ", with http_request as an identity, then derive_request citing that step")
        return ("the pages its file path names supply no request of this finding; report the missing request as a "
                "prerequisite instead of trying other routes")
    if getattr(ctx, "source", None) is None:
        return ("this finding names no request, and without a source checkout none can be derived; report the "
                "missing request as a prerequisite")
    return None


_NOT_SERVED = (404, 405, 410)


def served_evidence_file(ctx, args: dict, status) -> bool:
    """VER-056: whether a recorded GET of a page script's evidence file itself shows that the file is served: any
    answer but 404, 405 or 410, such as the 500 of a script that rejects a request lacking its input. Only the
    file itself; a page above it supplies a request only through a successful answer's forms and links."""
    if type(status) is not int or status in _NOT_SERVED or page_source(ctx) is None:
        return False
    if (args.get("method") or "GET").upper() != "GET":
        return False
    pages = page_candidates(getattr(ctx.plan, "instance", None))
    sent = urlsplit(resolve(ctx, args.get("path") or "/")).path
    return bool(pages) and sent == urlsplit(resolve(ctx, pages[0])).path


def refused_write(ctx, method: str, path: str) -> str:
    """VER-052: keep a write this run refused for its mode, nobody could allow or the operator declined, for the
    finding's result, where --allow-intrusive would send it; returns what the agent can do next."""
    if (getattr(ctx, "scope", None) or {}).get("allow_state_change") is not False:
        refused = getattr(ctx, "refused_writes", None)
        if not isinstance(refused, list):
            refused = []
            ctx.refused_writes = refused
        if f"{method} {path}" not in refused:
            refused.append(f"{method} {path}")
    return ("if the finding can be tested only with this write, submit_verdict not-attempted; the report names the "
            "write and how to allow it")


def _hinted(message: str, ctx, history) -> str:
    hint = request_hint(ctx, history)
    return f"{message}; {hint}" if hint else message


def _page_roots(ctx, h, forms) -> tuple[list[dict], list[dict]]:
    """VER-056: (roots, extra candidates) a recorded GET of one of the finding's page candidates supplies: the
    evidence file itself, with the names it contains as its inputs; or the forms and links of a page above it that
    point into the page's own directory and carry an input the evidence file names as a literal."""
    text = page_source(ctx)
    if text is None or (h.get("args", {}).get("method") or "GET").upper() != "GET":
        return [], []
    pages = page_candidates(ctx.plan.instance)
    sent = urlsplit(resolve(ctx, h.get("args", {}).get("path") or "/")).path

    def requested(page):
        path = urlsplit(resolve(ctx, page)).path
        return sent == path or (page.endswith("/") and posixpath.dirname(sent) + "/" == path
                                and bool(_INDEX.fullmatch(posixpath.basename(sent))))

    page = next((p for p in pages if requested(p)), None)
    if page is None:
        return [], []
    literals = set(_LITERAL.findall(text))
    if page == pages[0]:
        own = {"method": "GET", "path": page, "inputs": [], "names": literals, "placeholders": set()}
        return [own], [own]
    directory = urlsplit(resolve(ctx, page)).path
    # Such a form or link names the request; it may carry further inputs the evidence file names as literals.
    named = [{**r, "names": literals} for r in forms if same_origin(r["path"], ctx.target_base)
             and urlsplit(r["path"]).path.startswith(directory)
             and any(i["name"] in literals for i in r.get("inputs", []))]
    return named, named


def _source_candidates(ctx, history, h, method=None, url=None):
    from .client_routes import candidates as client_candidates

    path = h.get("args", {}).get("path")
    result = h.get("result", {})
    text, start = result.get("text", ""), result.get("start_line", 1)
    registrations = [r for r in registration_routes(ctx, history) if r["source_file"] == path]
    if path not in _source_roots(ctx, history) and not registrations and not _included_pages(ctx, history, path):
        if url is not None and own_record_request(ctx, method, url):
            # VER-008: any recorded source file may declare the request that creates the test's own record.
            return [{**c, "own_record": True} for c in _declared(history, path, text, start)
                    if c["method"] == "POST" and not c["placeholders"]]
        raise ValueError("the source is not the finding's evidence or a recorded local import from it"
                         + ("; another file supplies only the one POST that creates this finding's own test record, "
                            "with no record in its path (VER-008)"
                            if getattr(ctx.plan, "cls", None) in OWN_RECORD_CLASSES else ""))
    clients = client_candidates(ctx, history, path, text, start, _WEB_ROOTS)
    file, _, line = (ctx.plan.instance or "").rpartition(":")
    enclosing = _enclosing(text, start, int(line)) if file == path and line.isdigit() else set()
    for candidate in clients:
        # Two requests in the function containing the evidenced sink belong to its workflow even when their
        # URLs differ. No transitive expansion through other source functions or application links.
        if enclosing & _enclosing(text, start, candidate["source_line"]):
            candidate["workflow_source"] = True
    declared = _declared(history, path, text, start)
    # VER-008: a file outside the finding's that also registers its handlers may still declare the own-record POST,
    # whichever of the two files the agent read first; derive prefers the plain candidate where both match.
    own = ([{**c, "own_record": True} for c in declared if c["method"] == "POST" and not c["placeholders"]]
           if url is not None and path != file and own_record_request(ctx, method, url) else [])
    return list(registrations) + declared + own + clients + _included_pages(ctx, history, path)


def _included_pages(ctx, history, path):
    """A recorded, served page literally including the evidence file can supply its entry point."""
    root = (ctx.plan.instance or "").rsplit(":", 1)[0]
    if path == root:
        return []
    reads = [h for h in history if h.get("tool") == "read_source" and h.get("args", {}).get("path") == path
             and not h.get("result", {}).get("error")]
    evidence = "\n".join(h.get("result", {}).get("text", "") for h in history
                         if h.get("tool") == "read_source" and h.get("args", {}).get("path") == root)
    if not evidence or not path.endswith(_PAGE_SUFFIXES):
        return []
    for read in reads:
        result = read.get("result", {})
        text = result.get("text", "")[:64000]
        for match in list(_INCLUDE.finditer(text))[:12]:
            name = match[2].lstrip("/") if match[1] else match[2]
            target = posixpath.normpath(str(PurePosixPath(path).parent / name))
            if target != root or target.startswith(("../", "/")):
                continue
            pages = page_candidates(path + ":1")
            if not pages:
                continue
            url = resolve(ctx, pages[0])
            for n, step in enumerate(history, 1):
                if (step.get("tool") == "http_request" and resolve(ctx, step.get("args", {}).get("path", "")) == url
                        and 200 <= (step.get("result", {}).get("status") or 0) < 300
                        and getattr(ctx, "responses", {}).get(n, {}).get("complete")):
                    parser = _Forms(url)
                    parser.feed(ctx.responses[n].get("body", "")[:64000])
                    names = set(_LITERAL.findall(evidence))
                    candidates = [r for r in parser.routes if r["path"] == url
                                  and any(i["name"] in names for i in r["inputs"])]
                    return [{**r, "source_file": path, "source_line": result.get("start_line", 1)
                             + text[:match.start()].count("\n"), "workflow_source": True} for r in candidates]
    return []


def _admissible(ctx, method, url):
    """The checks every derived request passes, whatever its evidence: the finding's allowance, the authorised
    target, and write permission (VER-008, VER-052). Raises ValueError with the reason."""
    if len(getattr(ctx, "derived_requests", [])) >= MAX_DERIVED:
        raise ValueError("the finding's derived-request allowance is exhausted")
    if not same_origin(url, ctx.target_base) or not ctx.guard.authorize(url, "target").allowed:
        raise ValueError("derived request is outside the authorised target")
    if method not in SAFE_METHODS and (ctx.safe or ctx.read_only or ctx.scope.get("allow_state_change") is False):
        # VER-052: where the operator can be asked, a write is derived as in intrusive mode; sending it still needs
        # the operator's yes (AgentTools._may_write). Otherwise the refused write is kept for the report.
        if getattr(ctx, "ask_writes", None) is None or ctx.scope.get("allow_state_change") is False:
            raise ValueError("derived writes need intrusive mode and state-change permission; "
                             + refused_write(ctx, method, urlsplit(url).path or "/"))


def _imported_module(file, text, name) -> str | None:
    """The repository path, usually without suffix, of the module `text` of `file` imports as `name`; None where no
    literal import inside the repository binds it."""
    parent = PurePosixPath(file).parent
    specs = [m[4] for m in _ALIAS_IMPORT.finditer(text) if name in (m[1], m[2], m[3])]
    specs += [m[3] for m in _NAMED_IMPORT.finditer(text)
              if name in (re.split(r"\s+as\s+|\s*:\s*", e.strip())[-1] for e in (m[1] or m[2]).split(","))]
    for spec in specs:
        target = posixpath.normpath(str(parent / spec))
        if target != ".." and not target.startswith(("../", "/")):
            return target
    return None


def _python_modules(file, text, name) -> list[str]:
    """The same for a Python import: the module `name` is, or the one it is taken from."""
    found = [module for m in _PY_IMPORT_AS.finditer(text) if m[2] == name
             and (module := _py_module(file, m[1])) is not None]
    for m in _PY_FROM.finditer(text):
        module = _py_module(file, m[1])
        for original, local in _py_names(m[2] or m[3]) if module is not None else []:
            if local == name:
                found += [posixpath.normpath(f"{module}/{original}"), module]
    return found


def _mounts(file, text) -> list[tuple[str, list[str]]]:
    """(prefix, modules) of the routers `text` of `file` mounts below a literal prefix: the repository paths, without
    suffix, that may define the router; `file` itself where no import binds its name."""
    found = []
    for m in [*_USE_MOUNT.finditer(text), *_ARG_MOUNT.finditer(text)][:_ROUTES_PER_TEXT]:
        parent = PurePosixPath(file).parent
        modules = [target for spec in _REQUIRE.findall(m["handlers"])
                   if not (target := posixpath.normpath(str(parent / spec))).startswith(("..", "/"))]
        for name in dict.fromkeys(part.split(".")[0] for part in re.findall(r"[A-Za-z_][\w.]*", m["handlers"])):
            imported = _imported_module(file, text, name)
            modules += [imported] if imported else _python_modules(file, text, name)
        found.append((m["route"], modules or [file]))
    found += [(m["route"], [m["module"].replace(".", "/")]) for m in _DJANGO_MOUNT.finditer(text)]
    return found


def _posts(line, number) -> list[str]:
    """The route literals a source line declares for POST: a declaration that names it, a routing function that
    names no method and so answers any (Django path(), Go HandleFunc), or a POST annotation without a route."""
    m = _DECLARATION.search(line)
    if m and m["routing"] and m["routing"] != ".route" \
            and not _METHOD_ARG.search(line[m.end():]) and "include(" not in line:
        return [m["route"]]
    if _BARE_POST.search(line):
        return ["/"]
    return [d["literal"] for d in _declarations(line, number) if d["method"] == "POST"]


def _declaring(ctx, method, url) -> dict | None:
    """The declaration of the checkout, by file and line, of a POST to `url` with no placeholder, by the declaration
    rule of derive(). First a line that holds the path literally; then, for a path below a prefix, a declaration
    joined to a prefix above it in its file (_prefixes) or to the mounts through which other files reach its file
    (_mounts), followed from the files that hold a leading part of the path as a literal. Files come from the source
    reader, under its confinement and bounds; None where none declares it. The answer for a URL is kept for the
    finding."""
    reader = getattr(ctx, "source", None)
    base = urlsplit(ctx.target_base).path.rstrip("/")
    path = urlsplit(url).path
    literal = path.removeprefix(base).rstrip("/") or "/"
    if reader is None or method != "POST" or len(literal) < 3:
        return None
    known = getattr(ctx, "declaring", None)
    if known is None:
        known = ctx.declaring = {}
    if literal not in known:
        known[literal] = _search_declaration(ctx, reader, literal, url)
    return known[literal]


def _search_declaration(ctx, reader, literal, url) -> dict | None:
    from .source_reader import SourceAccessError

    texts: dict[str, str | None] = {}

    def read(file):
        if file not in texts:
            if len(texts) >= _MOUNT_FILES:
                return None
            try:
                texts[file] = reader.read_all(file)
            except SourceAccessError:
                texts[file] = None
        return texts[file]

    def hit(route):
        # A trailing slash is the framework's own spelling of the same route.
        route = _normalise(route)
        return not _PLACEHOLDER_NAME.search(route) and any(
            planned_route(resolve(ctx, r), url) for r in (route, route.rstrip("/") or "/", route.rstrip("/") + "/"))

    segments = [s for s in literal.split("/") if s]
    # Where a leading part of the path stands as a whole literal: a prefix or a mount. The longest counts first.
    leads = ["/".join(segments[:count]).lower() for count in range(len(segments), 0, -1)]
    found, starts, declares = [], {lead: [] for lead in leads}, {}
    for file, text in reader.texts():
        file, lower = file.replace("\\", "/"), text.lower()
        if leads[-1] not in lower or file.lower().endswith(_NO_CODE):
            continue
        if leads[0] in lower:
            for number, line in enumerate(text.split("\n"), 1):
                if leads[0] in line.lower() and any(hit(route) for route in _posts(line, number)):
                    found.append({"source_file": file, "source_line": number})
                    declares.setdefault(file, len(_DECLARATION.findall(text)))
        for lead in leads:
            if any(f"{lead}{end}" in lower for end in ("'", '"', "/'", '/"')):
                starts[lead].append(file)
                break
    if found:
        # A copy, an example or a client call shows the route too: the file that declares most routes registers it.
        return min(found, key=lambda f: (-declares[f["source_file"]], f["source_file"], f["source_line"]))

    seen = set()

    def below(file, mounted, depth):
        """Declarations of `file`, whose routes answer below `mounted`."""
        text = read(file)
        if text is None or (file, mounted) in seen:
            return
        seen.add((file, mounted))
        window = {"tool": "read_source", "args": {"path": file}, "result": {"text": text, "start_line": 1}}
        prefixes = _prefixes([window], file)
        for number, line in enumerate(text.split("\n"), 1):
            for route in _posts(line, number):
                inner = [route, *(_join(_normalise(p), _normalise(route)) for at, p in prefixes if at < number)]
                if any(hit(_join(mounted, _normalise(r)) if mounted else r) for r in inner):
                    found.append({"source_file": file, "source_line": number})
                    return
        if depth >= _MOUNT_DEPTH:
            return
        for prefix, modules in _mounts(file, text):
            joined = _join(mounted, _normalise(prefix)) if mounted else _normalise(prefix)
            parts = [s for s in joined.split("/") if s]
            if parts != segments[:len(parts)]:
                continue
            for module in modules:
                target = module if module == file else next(
                    (module + suffix for suffix in _MODULE_SUFFIXES if read(module + suffix) is not None), None)
                if target and not found:
                    below(target, joined, depth + 1)

    for lead in leads:
        for file in starts[lead]:
            below(file, "", 0)
            if found:
                return found[0]
    return None


def _derive_declared(ctx, *, method, path, inputs, purpose, **mark) -> dict | None:
    url = resolve(ctx, path)
    if (getattr(ctx, "source", None) is None or not own_record_request(ctx, method, url)
            or any(i.get("location") not in ("json", "form") for i in inputs)):
        return None
    _admissible(ctx, method, url)
    origin = _declaring(ctx, method, url)
    if origin is None:
        return None
    request = {"method": method, "path": path, "inputs": inputs, "evidence_step": None, "resolved_for": purpose,
               "reason": f"{origin['source_file']}:{origin['source_line']} declares it; derived by the Verifier for "
                         f"the {purpose} (VER-008)", **mark, **origin, "own_record": True}
    if not hasattr(ctx, "derived_requests"):
        ctx.derived_requests = []
    ctx.derived_requests.append(request)
    return request


def derive_for_plan(ctx, *, method, path, inputs) -> dict | None:
    """VER-008: the write a plan names that the finding has not derived yet, derived by the Verifier where the
    source checkout declares it and it is the request that creates the test's own record or stores a value in the
    test identity's own account (own_record_request): what derive() accepts when the agent cites that file, without
    the steps of reading and citing it. Only body fields, which the own-record request may name without evidence
    (_own_body_field). Returns the derived request, or None where the plan's write is no such request or no file
    declares it, so the plan is refused as before; raises ValueError where the request itself is refused
    (allowance, scope, write permission). A plan's write may change the test identity's account, so none is derived
    for a plan once any own-record request is derived."""
    if any(r.get("own_record") for r in getattr(ctx, "derived_requests", [])):
        return None
    return _derive_declared(ctx, method=method, path=path, inputs=inputs, purpose="plan that names it",
                            for_plan=True) if inputs else None


def derive_for_write(ctx, *, method, path, inputs=()) -> dict | None:
    """VER-008: the same for a write the agent sends, or names in a derivation whose cited step does not show it."""
    return _derive_declared(ctx, method=method, path=path.split("?", 1)[0], inputs=list(inputs),
                            purpose="write the agent sends or names")


def finding_resource(ctx, path) -> bool:
    """Whether `path` belongs to the resource a request of the finding names (related)."""
    return any(related(resolve(ctx, r["path"]), resolve(ctx, path)) for r in original_routes(ctx))


def derive(ctx, *, evidence_step, method, path, inputs, reason):
    """Validate a proposal against recorded evidence, not model-provided quotes."""
    history = getattr(ctx, "agent_history", [])
    if type(evidence_step) is not int or not 1 <= evidence_step <= len(history):
        raise ValueError("cite a recorded source or HTTP step of this finding")
    url = resolve(ctx, path)
    _admissible(ctx, method, url)
    h = history[evidence_step - 1]
    if h.get("result", {}).get("error"):
        raise ValueError("a failed action supplies no request evidence")
    source = h.get("tool") == "read_source"
    if source:
        candidates = _source_candidates(ctx, history, h, method, url)
    elif h.get("tool") == "http_request":
        response = ctx.responses.get(evidence_step, {})
        status = h.get("result", {}).get("status", 0)
        successful = bool(response.get("complete")) and type(status) is int and 200 <= status < 300
        if not successful and not served_evidence_file(ctx, h.get("args") or {}, status):
            raise ValueError(_hinted("request derivation needs a complete successful recorded response, or an answer "
                                     "of the evidence file itself other than 404, 405 or 410", ctx, history))
        parser = _Forms(resolve(ctx, h["args"].get("path", "/")))
        parser.feed(response.get("body", "") if successful else "")     # forms and links: a successful page only
        candidates = parser.routes
    else:
        raise ValueError("only recorded source declarations and application links or forms supply requests"
                         + ("; a source search is not evidence: read the declaring file with read_source and cite "
                            "that step" if h.get("tool") in ("search_source", "find_source") else ""))
    roots = original_routes(ctx)
    # Bootstrap only at the evidenced source location when the assessment has no route.
    if not roots and source:
        file, _, line = (ctx.plan.instance or "").rpartition(":")
        near = [r for r in candidates if r.get("source_file") == file and line.isdigit()
                and 0 <= int(line) - r["source_line"] <= 80]
        # The nearest declaration, with each method it names and each prefix it may carry.
        roots = [r for r in near if r["source_line"] == max(n["source_line"] for n in near)]
        # Or a route another file registers for a handler of the finding's file (VER-008).
        if not roots:
            roots = [r for r in registration_routes(ctx, history)
                     if r["method"] in (method, "ALL") and planned_route(resolve(ctx, r["path"]), url)]
    elif not roots:
        # Or, for a page script, a recorded answer of a page its file path gives (VER-056).
        roots, extra = _page_roots(ctx, h, candidates)
        candidates = [*candidates, *extra]
    workflow = [r for r in candidates if r.get("workflow_source")]
    # The relationship is the recorded source function/include, not an expanding URL prefix.
    matching = [r for r in candidates if r["method"] in (method, "ALL")
                and planned_route(resolve(ctx, r["path"]), url)
                and all(_offers(r, i) or _own_body_field(r, i) for i in inputs)]
    own = bool(matching) and all(r.get("own_record") for r in matching)
    if not matching or not (own or any(related(resolve(ctx, r["path"]), url) for r in roots)
                            or any(r in workflow for r in matching)):
        # Say what the cited step does not show, so the next proposal can drop or evidence it.
        routed = [r for r in candidates if r["method"] in (method, "ALL")
                  and planned_route(resolve(ctx, r["path"]), url)]
        unshown = [str(i.get("name"))[:40] for i in inputs
                   if not any(_offers(r, i) or _own_body_field(r, i) for r in routed)]
        # Without those inputs the request itself would be accepted: say so, since it may carry them anyway.
        droppable = bool(routed) and (all(r.get("own_record") for r in routed)
                                      or any(related(resolve(ctx, r["path"]), url) for r in roots)
                                      or any(r in workflow for r in routed))
        detail = (f": the cited step shows no {method} request to this path" if not routed
                  else ": the cited step shows no input named " + ", ".join(repr(n) for n in unshown[:3])
                  + " for this request"
                  + ("; derive it without those inputs unless a plan tests one of them: a request may also carry "
                     "fields its derivation does not name" if droppable else "") if unshown
                  else ": no single form, link or declaration of the cited step carries these inputs together"
                  if not matching else "")      # a matching request that is not related to the finding's own
        if not routed and source:
            # A handler file declares no route; the file that registers its handler does (VER-008).
            detail += _registering_hint(ctx, h["args"].get("path"), method, url)
        raise ValueError(_hinted("request or inputs lack recorded evidence for the finding's original resource"
                                 + detail, ctx, history))
    if source:
        # Source paths are relative to the operator's base URL; browser links are already absolute.
        origin = {k: v for k, v in matching[0].items() if k.startswith("source_")}
        if own:
            origin["own_record"] = True
    else:
        origin = {"response_step": evidence_step}
    request = {"method": method, "path": path, "inputs": inputs, "evidence_step": evidence_step,
               "reason": reason, **origin}
    if not hasattr(ctx, "derived_requests"):
        ctx.derived_requests = []
    if not original_routes(ctx) and not own:
        ctx.inferred_route_roots = [{"method": r["method"], "path": r["path"]} for r in roots]
    ctx.derived_requests.append(request)
    return {"accepted": True, "request": request}


def covers(ctx, plan):
    """Whether independently checked derivation covers this plan's route and input. The request that creates the
    test's own record (VER-008) covers none, except an injection plan with an observing GET, which may carry its
    controls in it (VER-011)."""
    location = {"params": "query"}.get(plan.get("input_location"), plan.get("input_location"))
    return any(r["method"] == plan.get("method", "GET")
               and planned_route(resolve(ctx, r["path"]), resolve(ctx, plan["path"]))
               and (not location or {"location": location, "name": plan.get("input_name")} in r["inputs"])
               for r in getattr(ctx, "derived_requests", [])
               if not r.get("own_record") or plan.get("observe_path") and getattr(ctx.plan, "cls", None) == "injection")
