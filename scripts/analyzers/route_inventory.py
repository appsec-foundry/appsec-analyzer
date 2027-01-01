#!/usr/bin/env python3
"""
analyzers/route_inventory.py — deterministic route extractor.

Writes $OUTPUT_DIR/.route-inventory.json conforming to
schemas/route-inventory.schema.json. Consumed by Phase 6
(attack_surface[]), scripts/analyzers/architecture_coverage_checks.py and
scripts/analyzers/authz_confirm.py.

Route extractors:
  * Express / Koa / Hapi: app.METHOD(...)
  * Fastify with plugins, prefixes and hooks (`analyzers/fastify_routes.py`),
    NestJS (`analyzers/nest_routes.py`), Next.js (`analyzers/next_routes.py`)
  * Python FastAPI / Flask: @app.METHOD / @router.METHOD
  * Django and Django REST Framework (`analyzers/django_routes.py`)
  * Spring / JAX-RS: @GetMapping / @RequestMapping / @Path; mappings of
    interfaces, functional routes and Spring Data REST
    (`analyzers/spring_declared.py`)
  * ASP.NET Core controllers, minimal APIs, Razor Pages and hubs
    (`analyzers/aspnet_routes.py`)
  * GraphQL operations of schema files and of JavaScript, TypeScript and Python
    code with their resolvers (`analyzers/graphql_operations.py`)
  * Connexion: the operations of an OpenAPI file the code loads with `add_api`
    (`analyzers/connexion_routes.py`); `handler_file` names the function an
    `operationId` points to, or the operation in the file when none is found
  * Laravel, Symfony, Slim and PHP pages the web server runs directly
    (`analyzers/php_routes.py`, `analyzers/php_pages.py`)
  * Rails and Sinatra (`analyzers/ruby_routes.py`)
Go files have no route extractor. A Go file that registers routes in a common
way is listed under `coverage.unsupported_route_files`, so the gap stays
visible. So is a PHP, Ruby, GraphQL or other file whose routes could not be read completely,
and an OpenAPI file that a Connexion call loads but that cannot be read. Test,
mock and example code is not listed. When no route and no such file is found,
`coverage.frameworks_without_routes` names the web frameworks the dependency
manifests declare.

Express and Koa routers mounted with `use` (in the same file or imported from
another one, over several levels) take the joined mount prefix as their path,
and a guard at any mount lifts their authn/authz signal (`_compose_js_routers`).

Out of scope:
  * Router composition of other stacks and through package or path-alias imports
  * Dynamic path construction
  * Object-level authorization, tenant scope
  * Full control-flow analysis

AuthN / AuthZ are SIGNALS, never verdicts. The default is `unknown`.
A guard counts only for the registration it belongs to (FE-10); a guard
mounted earlier on the same application object lifts matching routes to
`middleware_present`. `analyzers/handler_resolver.py` then classifies the
resolved handler chain (FE-14): `verified` sets `present`, and `absent` is
emitted only when the resolver returns `none` or `decode_only` for a route
still `unknown`. The `unknown-is-not-absent` gate is downstream policy
(handled in analyzers/architecture_coverage_checks.py).

CLI:
    python3 scripts/analyzers/route_inventory.py --repo-root <repo> --output-dir <dir>
    python3 scripts/analyzers/route_inventory.py --repo-root <repo> --stdout
"""

from __future__ import annotations

# Direct CLI execution must resolve the same packages as imports from scripts/.
import sys as _sys
from pathlib import Path as _Path

if not __package__:
    _sys.path.insert(0, str(_Path(__file__).resolve().parents[1]))


import argparse
import ast
import copy
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from shared._path_guard import is_safe_to_read

from analyzers import tech_stack
from analyzers.aspnet_routes import aspnet_routes
from analyzers.connexion_routes import connexion_routes
from analyzers.django_routes import django_routes
from analyzers.fastify_routes import fastify_routes
from analyzers.graphql_operations import SCHEMA_EXTS as GRAPHQL_SCHEMA_EXTS
from analyzers.graphql_operations import GraphqlInventory, graphql_operations
from analyzers.handler_resolver import HandlerResolver
from analyzers.handler_span import FRAMEWORKS as HANDLER_FRAMEWORKS
from analyzers.handler_span import handler_end
from analyzers.js_source import EXTS as JS_EXTS
from analyzers.js_source import JsRepository
from analyzers.nest_routes import nest_routes
from analyzers.next_routes import next_routes
from analyzers.php_routes import php_routes
from analyzers.rest_generators import _call_routes, generator_app, resource_calls
from analyzers.ruby_routes import ruby_routes
from analyzers.source_route import UNKNOWN as UNKNOWN_PATH_PART
from analyzers.source_route import UNKNOWN_GUARD, SourceInventory
from analyzers.source_usage import METADATA_EXTS, NOT_EXECUTED, classify_paths
from analyzers.spring_declared import declared_routes

try:
    import yaml  # noqa: F401  (kept for parity with sibling scripts; not used here yet)
except ImportError:  # pragma: no cover
    pass


_HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_HERE))
try:
    from analyzers.scan_excludes import is_excluded as _scan_is_excluded  # type: ignore
    from analyzers.scan_excludes import is_oversize as _scan_is_oversize  # type: ignore
except Exception:  # pragma: no cover
    _scan_is_excluded = None
    _scan_is_oversize = None


_JS_EXTS = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}

_SOURCE_EXTS = {
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".py",
    ".java",
    ".kt",
    ".scala",
    ".cs",
    ".vb",
    ".go",
    ".rb",
    ".php",
    ".graphql",
    ".gql",
    ".graphqls",
}

# Languages whose frameworks declare routes on classes or by file name.
_DECLARED_EXTS = _JS_EXTS | {".java", ".kt", ".cs", ".py"}

_MANAGEMENT_PATH_PATTERN = re.compile(
    r"(?i)("
    r"actuator|/admin\b|/internal\b|/debug\b|/dev\b|/test\b|/metrics\b|/health\b|"
    r"/env\b|/heapdump|/threaddump|/logfile|swagger|graphiql|h2-console|"
    r"openapi(?:\.|/)|/_status|/private"
    r")"
)

_HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options", "all", "any")

# Route registrations in languages without an extractor. A match lists the file
# under coverage.unsupported_route_files; it never produces a route. The
# patterns require a literal path or a routing DSL entry point so that ordinary
# method calls such as `client.Get(url)` do not count.
_UNSUPPORTED_ROUTE_PATTERNS: dict[str, re.Pattern[str]] = {
    ".go": re.compile(
        r"\.(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Any|Get|Post|Put|Patch|Delete|Head|Options"
        r"|Handle|HandleFunc|Group|Route|Mount|Static)\(\s*\"/",
    ),
}
_LINE_COMMENT = re.compile(r"^[ \t]*//.*$", re.MULTILINE)
# Test, mock and example code registers routes that production never serves.
_NOT_SERVED_PARTS = frozenset(
    {"test", "tests", "testdata", "testing", "unittest", "spec", "mock", "mocks", "fixtures", "example", "examples"}
)
_NOT_SERVED_SUFFIXES = ("_test.go", "_spec.rb", "_test.rb", "Test.php")


def _is_served(rel: str) -> bool:
    """Whether the path is none of test, mock or example code."""
    return not (_NOT_SERVED_PARTS.intersection(rel.lower().split("/")[:-1]) or rel.endswith(_NOT_SERVED_SUFFIXES))


def _registers_unsupported_routes(rel: str, suffix: str, text: str) -> bool:
    """Return whether a served file without an extractor registers routes in a common way."""
    if not _is_served(rel):
        return False
    pattern = _UNSUPPORTED_ROUTE_PATTERNS.get(suffix)
    return bool(pattern and pattern.search(_LINE_COMMENT.sub("", text)))


# ---------------------------------------------------------------------------
# Walking
# ---------------------------------------------------------------------------


def _is_excluded(rel: str) -> bool:
    if _scan_is_excluded is not None:
        try:
            return bool(_scan_is_excluded(rel))
        except Exception:  # pragma: no cover
            pass
    parts = rel.split("/")
    return any(
        p in {"node_modules", ".git", "dist", "build", "vendor", "target", "out", ".venv", "venv"} for p in parts
    )


def _walk_sources(repo_root: Path, *, usage_evidence: bool = False) -> Iterable[Path]:
    """Include metadata for use classification, without extracting routes from it."""
    for dirpath, dirnames, filenames in os.walk(repo_root):
        rel_dir = str(Path(dirpath).relative_to(repo_root)).replace("\\", "/")
        dirnames[:] = [d for d in dirnames if not _is_excluded(f"{rel_dir}/{d}" if rel_dir != "." else d)]
        for name in filenames:
            rel = str((Path(dirpath) / name).relative_to(repo_root)).replace("\\", "/")
            if _is_excluded(rel):
                continue
            p = Path(dirpath) / name
            if p.suffix.lower() not in _SOURCE_EXTS and not (usage_evidence and p.suffix.lower() in METADATA_EXTS):
                continue
            # Central per-file byte cap: skip oversize blobs (not real source).
            # Use evidence has its own bounded reads: omitted evidence must
            # produce an incomplete classification rather than remove routes.
            if not usage_evidence and _scan_is_oversize is not None and _scan_is_oversize(p):
                continue
            if is_safe_to_read(p, repo_root):
                yield p


def _read_lines(path: Path) -> list[str]:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            return f.readlines()
    except OSError:
        return []


# ---------------------------------------------------------------------------
# Per-framework extractors. Each returns list[dict] with raw fields:
#   {method, path, framework, handler_file, handler_line}
# ---------------------------------------------------------------------------


_JS_ROUTE_RE = re.compile(
    r"""(?ix)
    # Match named router/app variable followed by HTTP-method call and a path literal.
    # The path literal may appear on the same line or the next few lines (multiline
    # route definitions like router.get(\n  '/path',\n  middleware,\n  handler)).
    \b(?P<obj>app|router|api|server|fastify|hapi|route|r)\b
    \s*\.\s*
    (?P<method>get|post|put|patch|delete|head|options|all|any)
    \s*(?P<open>\()\s*
    (?P<quote>['"`])
    (?P<path>[^'"`]+)
    (?P=quote)
    """,
    re.DOTALL,
)

# A registration whose path is a constant or a configuration value, such as an
# OIDC callback: `router.get(config.oidc.callbackPath, handler)`. At least one
# further argument must follow, so a setting read (`app.get(name)`) never counts.
_JS_DYNAMIC_ROUTE_RE = re.compile(
    r"""\b(?P<obj>app|router|api|server|route|r)\s*\.\s*"""
    r"""(?P<method>get|post|put|patch|delete|head|options|all)\s*(?P<open>\()\s*"""
    r"""(?P<expr>[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*,"""
)
# Only a file that builds a server router registers routes this way; elsewhere
# `api.get(url, options)` is an HTTP client call.
_JS_SERVER_ROUTER_RE = re.compile(r"\b(?:Router|express)\s*\(|from\s+['\"](?:express|koa-router|@koa/router)['\"]")


class _DynamicRegistration:
    """A dynamic-path registration in the shape of a route match: its path is a
    same-file string constant, or the source expression in braces."""

    re = _JS_ROUTE_RE

    def __init__(self, match: re.Match, path: str) -> None:
        self._match, self._path = match, path

    def group(self, name: str):
        return self._path if name == "path" else self._match.group(name)

    def start(self, name: str = 0) -> int:
        return self._match.start(name)


def _dynamic_registrations(text: str) -> list[_DynamicRegistration]:
    if not _JS_SERVER_ROUTER_RE.search(text):
        return []
    out = []
    for m in _JS_DYNAMIC_ROUTE_RE.finditer(text):
        expr = re.sub(r"\s+", "", m.group("expr"))
        constant = re.search(rf"\b(?:const|let|var)\s+{re.escape(expr)}\s*(?::[^=;]+)?=\s*(['\"`])(/[^'\"`]*)\1", text)
        out.append(_DynamicRegistration(m, constant.group(2) if constant else "/{" + expr + "}"))
    return out


# `router.route('/items/:id').get(read).patch(update)`: one path, one
# registration per chained method.
_JS_ROUTE_CHAIN_RE = re.compile(
    r"""\b(?P<obj>app|router|api|server|route|r)\s*\.\s*route\s*\(\s*(?P<quote>['"`])(?P<path>[^'"`]+)(?P=quote)\s*\)"""
)
_JS_CHAIN_LINK_RE = re.compile(r"\s*\.\s*(?P<method>get|post|put|patch|delete|head|options|all)\s*(?P<open>\()", re.I)


class _ChainedRegistration:
    """One method of a `route(path)` chain in the shape of a route match."""

    re = _JS_ROUTE_RE

    def __init__(self, head: re.Match, link: re.Match) -> None:
        self._head, self._link = head, link

    def group(self, name: str):
        return self._link.group("method") if name == "method" else self._head.group(name)

    def start(self, name: str = 0) -> int:
        return self._link.start("open") if name == "open" else self._link.start("method")


def _closing_paren(text: str, open_paren: int) -> int:
    """The index after the bracket that closes ``text[open_paren]``; string literals do not count."""
    depth, i = 0, open_paren
    while i < len(text):
        ch = text[i]
        if ch in "'\"`":
            end = i + 1
            while end < len(text) and text[end] != ch:
                end += 2 if text[end] == "\\" else 1
            i = end + 1
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(text)


def _chained_registrations(text: str) -> list[_ChainedRegistration]:
    out = []
    for head in _JS_ROUTE_CHAIN_RE.finditer(text):
        position = head.end()
        while link := _JS_CHAIN_LINK_RE.match(text, position):
            out.append(_ChainedRegistration(head, link))
            position = _closing_paren(text, link.start("open"))
    return out


_PY_DECORATOR_RE = re.compile(
    r"""(?ix)
    @(?P<obj>[A-Za-z_]\w*)
    \s*\.\s*
    (?P<method>get|post|put|patch|delete|head|options|route|api_route|add_api_route)
    \s*(?P<open>\()\s*
    (?P<quote>['"])
    (?P<path>[^'"\n]+)
    (?P=quote)
    """
)
# Objects that register Python routes: these conventional names, and any name the
# file assigns from a FastAPI, APIRouter, Flask or Blueprint constructor.
_PY_ROUTER_NAMES = {"app", "router", "blueprint", "bp"}
_PY_ROUTER_DEF_RE = re.compile(
    r"^[ \t]*(?P<obj>[A-Za-z_]\w*)\s*(?::[^=\n]+)?=\s*(?:[A-Za-z_]\w*\.)?"
    r"(?P<kind>FastAPI|APIRouter|Flask|Blueprint)\s*(?P<open>\()",
    re.MULTILINE,
)

_PY_DJANGO_ROUTE_RE = re.compile(
    r"""(?ix)
    \b(path|re_path|url)\s*(?P<open>\()\s*
    (?P<quote>['"])
    (?P<path>[^'"]+)
    (?P=quote)
    """
)

_JAVA_MAPPING_RE = re.compile(
    r"""(?ix)
    @(?P<kind>Get|Post|Put|Delete|Patch|Request)Mapping
    \s*\(
    (?:\s*(?:value\s*|path\s*)?=?\s*)?
    \{?\s*
    (?P<quote>")
    (?P<path>[^"]+)
    (?P=quote)
    """
)

_JAVA_PATH_RE = re.compile(
    r"""(?ix)
    @Path\s*\(\s*
    (?P<quote>")
    (?P<path>[^"]+)
    (?P=quote)
    """
)

_JAVA_HTTP_METHOD_RE = re.compile(r"(?i)@(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b")

_ASPNET_MAP_RE = re.compile(
    r"""(?ix)
    \b(?:app|endpoints|builder)\s*\.\s*
    Map(?P<method>Get|Post|Put|Patch|Delete|Methods)
    \s*\(\s*
    (?P<quote>")
    (?P<path>[^"]+)
    (?P=quote)
    """
)

_GRAPHQL_AUTHN_RE = re.compile(
    r"(?i)@(?:auth|authenticated|requires?Auth|loginRequired|isAuthenticated|guard|aws_auth|aws_cognito_user_pools)\b"
)

_GRAPHQL_AUTHZ_RE = re.compile(
    r"(?i)(@(?:hasRole|hasPermission|requires?Role|requires?Scope|authz|authorization|policy|role|roles|scope|scopes|allow)\b|"
    r"\b(?:roles?|permissions?|scopes?|policy|requires)\s*:)"
)

#: Argument names an operation's row keeps.
_MAX_GRAPHQL_ARGUMENTS = 16

_GRAPHQL_OBJECT_ARG_RE = re.compile(r"(?i)(^id$|_id$|Id$|ID$|uuid|slug|key$)")

_GRAPHQL_SENSITIVE_RE = re.compile(
    r"(?i)(user|account|tenant|org|order|invoice|payment|card|wallet|address|email|"
    r"password|secret|token|key|role|permission|admin|profile|session)"
)


# ---------------------------------------------------------------------------
# Auth signals
# ---------------------------------------------------------------------------

_AUTHN_PATTERNS = re.compile(
    r"(?i)\b("
    r"authenticate|requireAuth|requireUser|isAuthenticated|ensureAuthenticated|"
    r"passport\.authenticate|verifyToken|"
    r"@?login_required|IsAuthenticated|AuthenticationFilter|"
    r"requires_auth|auth_required|jwt_required|token_required|"
    r"(?:authenticate|validate|verify|check|require)(?:Token|Jwt)(?!\s*\(\s*[^\s)])|"
    # Common Express/Juice-Shop-style gate names (the gate is named for the
    # authZ check but is the de-facto authN boundary — without a session it
    # rejects). Including these fixes the "every route auth=unknown" miss.
    r"isAuthorized|isLoggedIn|ensureLoggedIn|requireLogin|restrictToLoggedIn|denyAll|"
    # An administrator gate rejects a request without a session as well.
    r"requireAdmin|ensureAdmin|isAdmin|adminOnly"
    r")\b"
    # Annotations and attributes start with a non-word character, so they
    # cannot sit behind the `\b` above. Any `[Authorize]` form requires a user.
    r"|(?<![\w@])@(?:Secured|PreAuthorize|RolesAllowed)\b|\[Authorize\b"
    # jwt{Auth,Verify,Middleware} only when invoked as a function call or
    # passed as a middleware argument — not when it appears as a TypeScript
    # parameter declaration (e.g. `jwtMiddleware: ExpressMiddleware`).
    r"|\bjwt(?:Auth|Verify|Middleware)\s*\("
)

# Guard registrations away from the handler, e.g.
#   app.use('/rest/basket', security.isAuthorized())   # every method below the prefix
#   app.get('/api/Users', security.isAuthorized())      # this method on this exact path
# Many Express apps protect routes this way, separately from where the handler
# is defined. The JavaScript extractor binds each guard to its object and order: `use` (and a wildcard
# `all`) guards a prefix, any other verb guards only its own method and path.
# The guard is searched in the call's middleware arguments (`_mount_middleware`),
# so a guard with nested parentheses such as `rateLimit({..}), requireAuth` counts.
_MOUNT_HEAD_RE = re.compile(
    r"""\b(?P<obj>\w+)\.(?P<verb>use|all|get|post|put|delete|patch|head|options)(?P<open>\()\s*"""
    r"""['"](?P<path>/[^'"]*)['"]\s*,"""
)
_GUARD_NAME_RE = re.compile(
    r"""\b(?:isAuthorized|isAuthenticated|authenticate|requireAuth|requireLogin|"""
    r"""ensureLoggedIn|isLoggedIn|restrictToLoggedIn|denyAll|passport\.authenticate|"""
    r"""requireAdmin|ensureAdmin|isAdmin|adminOnly)\b"""
)
#: A registration call is short; the cap only bounds an unbalanced one.
_MOUNT_SCOPE_CAP = 4000
#: Earlier guard registrations recorded per route (MR-19); the closest-preceding few suffice.
MAX_GUARD_LINES = 8


def _mount_middleware(text: str, head: re.Match) -> str:
    """The middleware arguments of one guard registration, literals emptied.

    The scan stops at an inline handler (`=>` or a `{` body at argument level),
    because a check inside the handler body is not a mount guard.
    """
    open_paren = head.start("open")
    scope = _strip_literals(
        _call_scope(text, open_paren, open_paren, min(len(text), open_paren + _MOUNT_SCOPE_CAP), "//")
    )
    depth = 0
    for i, ch in enumerate(scope):
        if ch in "([{":
            if ch == "{" and depth == 1:
                return scope[:i]
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 1 and scope.startswith("=>", i):
            return scope[:i]
    return scope


_PATH_PARAM_RE = re.compile(r"/:\w")
_JS_LOCAL_IMPORT_RE = re.compile(
    r"""\bimport\s+(?:(?P<default>[\w$]+)\s*,?\s*)?(?:\{(?P<named>[^}]*)\})?\s*from\s*['"]\.\.?/"""
    r"""|\b(?:const|let|var)\s+(?:(?P<name>[\w$]+)|\{(?P<destructured>[^}]*)\})\s*=\s*require\(\s*['"]\.\.?/"""
)


def _local_imports(text: str) -> set[str]:
    """Names this file binds from a relative module import or require."""
    names: set[str] = set()
    for m in _JS_LOCAL_IMPORT_RE.finditer(text):
        names.update(n for n in (m.group("default"), m.group("name")) if n)
        for part in (m.group("named") or m.group("destructured") or "").split(","):
            local = re.split(r"\s+as\s+|:", part.strip())[-1].strip()
            if local:
                names.add(local)
    return names


def _terminal_mounts(text: str, verbs: list[re.Match]) -> list[re.Match]:
    """`use` mounts that end the request at a repository handler, such as
    `app.use('/files/:name', serveFiles())`, so the inventory lists them as routes.

    A mount counts only when its path addresses an object (a path parameter),
    its last argument calls or names a function imported from a relative
    module, that function is no guard, and no other registration in the file
    lies below its path. Prefix mounts, guards and package middleware such as
    `express.static` stay guard-only (`_record_mount`).
    """
    mounts = [m for m in _MOUNT_HEAD_RE.finditer(text) if m.group("verb") == "use"]
    paths = [m.group("path") for m in (*verbs, *mounts)]
    local = _local_imports(text)
    found = []
    for m in mounts:
        path = m.group("path")
        if not _PATH_PARAM_RE.search(path):
            continue
        base = path.rstrip("/")
        if any(other != path and other.startswith(base + "/") for other in paths):
            continue
        scope = _strip_literals(
            _call_scope(
                text, m.start("open"), m.start("open"), min(len(text), m.start("open") + _MOUNT_SCOPE_CAP), "//"
            )
        )
        args, depth, start = [], 0, 1
        for i, ch in enumerate(scope):
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
                if depth == 0:
                    args.append(scope[start:i])
                    break
            elif ch == "," and depth == 1:
                args.append(scope[start:i])
                start = i + 1
        last = args[-1].strip() if len(args) >= 2 else ""
        callee = last.split("(", 1)[0].strip()
        if callee in local and not (_GUARD_NAME_RE.search(callee) or _AUTHZ_GUARD_NAME_RE.search(callee)):
            found.append(m)
    return found


# HTTP verbs that change state — an unauthenticated one is a missing-auth
# suspect worth a review warning (not an assertion).
_STATE_CHANGING = {"POST", "PUT", "DELETE", "PATCH"}

# Paths that are unauthenticated BY DESIGN (the auth-flow entry points and
# common public probes). Excluded from the missing-auth advisory so the
# warning stays low-noise — flagging the login endpoint as "missing auth"
# is a false positive.
_PUBLIC_BY_DESIGN_RE = re.compile(
    r"(?i)(?:^|/)(?:login|logout|register|signup|sign-up|reset-password|"
    r"forgot-password|forgot|recover|2fa|mfa|otp|captcha|token|"
    r"oauth|openid|sso|saml|health|healthz|readyz|livez|ping|version|"
    r"webhook|webhooks)\b"
    # `refresh` and `status` also name application operations (`/backoffice/refresh`,
    # `/jobs/:id/status`); they are public by design only as a token refresh or a
    # top-level probe.
    r"|(?:^|/)(?:auth|token|tokens|session|sessions|oauth|jwt)/refresh\b|(?:^|/)refresh[-_]?tokens?\b"
    r"|^(?:/api)?(?:/v\d+)?/(?:refresh|status)/?$"
    # A sign-in callback (`/auth/callback`, `{config.oidc.callbackPath}`) runs before a session exists.
    r"|(?:^|[/.{])callback"
)

_PUBLIC_OPERATION_NAME_RE = re.compile(
    r"(?i)\b(?:login|logout|register|signup|sign-up|reset-password|"
    r"forgot-password|forgot|recover|token|refresh|oauth|openid|sso|saml)\b"
)


def _is_public_by_design(path: str | None) -> bool:
    value = path or ""
    if _PUBLIC_BY_DESIGN_RE.search(value):
        return True
    # GraphQL logical operation names are not URL segments (`Mutation login`),
    # so the path-oriented regex above cannot see their public auth-flow names.
    # Keep this branch off normal HTTP paths to avoid broadening the URL rule.
    return "/" not in value and bool(_PUBLIC_OPERATION_NAME_RE.search(value))


# Positive security-relevance patterns — INTENTIONALLY NARROWER than
# _PUBLIC_BY_DESIGN_RE, which also matches health/ping/version/webhook noise we
# do NOT want to surface. A finding-free route whose path matches one of these
# still earns an individual row in §5 Attack Surface because it sits on the
# account-lifecycle / identity surface an attacker probes first. These drive the
# per-route `relevance_tags` advisory — display signal only, never a finding.
_REGISTRATION_PATH_RE = re.compile(r"(?i)(?:^|/)(?:register|signup|sign-up)\b")
_AUTHFLOW_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:login|logout|signin|sign-in|password|passwd|"
    r"reset-password|forgot-password|forgot|recover|token|jwt|oauth|openid|"
    r"sso|saml|2fa|mfa|otp|session|credential)\b"
    r"|(?i:(?:^|[/.{])callback)"
)

# An endpoint that carries user text into a model prompt is its own attack
# surface (OWASP LLM01/LLM06), but its path alone proves nothing — plenty of
# applications have a `/chat` that never reaches a model. The tag therefore
# requires both halves: an LLM-shaped path AND a declared LLM SDK dependency in
# the repository. A chat route in a project with no such dependency stays
# untagged, and an LLM dependency alone tags nothing.
_LLM_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:chat|chatbot|completion|completions|prompt|prompts|"
    r"assistant|copilot|ask|llm|ai|agent|generate|summarize|embed|embedding|embeddings)\b"
)

#: Package names that establish a model-inference dependency. Matched against
#: declared dependencies only, never against arbitrary source text, so a
#: mention in a comment or a test fixture cannot trigger the tag.
_LLM_SDK_NAMES = (
    "openai",
    "anthropic",
    "@ai-sdk/",
    "@anthropic-ai/",
    "@google/generative-ai",
    "@langchain/",
    "langchain",
    "llamaindex",
    "llama-index",
    "cohere",
    "mistralai",
    "ollama",
    "replicate",
    "google-generativeai",
    "vertexai",
    "semantic-kernel",
    "transformers",
    "litellm",
    "huggingface_hub",
    "huggingface-hub",
    "@huggingface/inference",
    "groq",
    "together-ai",
    "togetherai",
    "fireworks-ai",
    "dashscope",
    "haystack-ai",
    "bedrock-runtime",
    "amazon-bedrock",
    "langchain-aws",
)

#: Manifests whose declared dependencies are read for the SDK signal.
_LLM_MANIFESTS = (
    "package.json",
    "requirements.txt",
    "pyproject.toml",
    "Pipfile",
    "go.mod",
    "Gemfile",
    "composer.json",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "Cargo.toml",
)


def _declares_llm_sdk(repo_root: Path) -> bool:
    """True when a top-level manifest declares a model-inference dependency."""
    for name in _LLM_MANIFESTS:
        manifest = repo_root / name
        try:
            if not manifest.is_file():
                continue
            text = manifest.read_text(encoding="utf-8", errors="replace")[:_MAX_MANIFEST_BYTES]
        except OSError:
            continue
        lowered = text.lower()
        if any(sdk in lowered for sdk in _LLM_SDK_NAMES):
            return True
    return False


#: Manifests are small; the cap only bounds a pathological file.
_MAX_MANIFEST_BYTES = 512_000


_AUTHZ_PATTERNS = re.compile(
    r"(?i)\b("
    r"requireRole|hasPermission|hasRole|checkPermission|(?<!\[)authorize|"
    r"requireAdmin|ensureAdmin|isAdmin|adminOnly|"
    r"@?permission_required|@?has_role|"
    r"policy|RoleBasedAccess|Casbin|Oso|"
    r"can\?|ability\.can|enforce\("
    r")\b"
    # A bare `[Authorize]` only authenticates; roles or a policy authorize.
    r"|(?<![\w@])@(?:PreAuthorize|Secured|RolesAllowed)\b"
    r"|\[Authorize\s*\(\s*(?:Roles|Policy)\b"
)

# The same check in Python and as an exception.
_PERMISSION_CALL_RE = re.compile(
    r"\b(?:has_perms?|has_(?:object_)?permissions?|check_object_permissions|PermissionDenied)\b"
)

# Path-prefix middleware mounting that carries an authoriZation guard (role /
# permission / policy), e.g.
#   app.use('/api/admin', requireRole('admin'))
#   router.use('/billing', authorize('billing:write'))
# Mirrors _GUARD_NAME_RE (which only resolves authN) so a centralised authZ
# layer mounted away from the handler is not mis-read as "no authz". Without
# this lift, every route under a central RBAC mount stays authz=unknown and
# floods the BOLA hypothesis with false positives.
_AUTHZ_GUARD_NAME_RE = re.compile(
    r"""\b(?:requireRole|hasPermission|hasRole|checkPermission|authorize|RolesAllowed|"""
    r"""requirePermission|requireAdmin|ensureAdmin|isAdmin|adminOnly|enforce|casbin|oso|opa|can|ability)\b"""
)

# A route path that addresses a specific object by id — the BOLA/IDOR surface.
# Matches Express/Rails ':id', FastAPI/Spring/.NET '{id}'/'{id:int}', and
# Flask/Django '<id>'/'<int:id>'.
_PATH_PARAM_RE = re.compile(r":[A-Za-z_][\w-]*|\{[A-Za-z_][\w:-]*\}|<[A-Za-z_][\w:-]*>")

# Signal values that mean "a guard WAS detected" (authN or authZ). A route is a
# missing-authz suspect only when it is authenticated (authN present) AND no
# authZ gate was detected.
_AUTHN_PRESENT = {"present", "middleware_present", "decorator_present"}
_AUTHZ_PRESENT = {"present", "middleware_present", "decorator_present"}


def route_authenticated(route: dict) -> bool:
    """Whether the inventory proves a route authenticated: a registration guard or a verified handler check."""
    return route.get("authn_signal") in _AUTHN_PRESENT


@dataclass
class RouteCandidate:
    method: str
    path: str
    framework: str
    handler_file: str
    handler_line: int
    authn_signal: str = "unknown"
    authz_signal: str = "unknown"
    management_surface: bool = False
    missing_auth_suspect: bool = False
    missing_authz_suspect: bool = False
    relevance_tags: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    confidence: str = "medium"
    authn_handler_signal: str | None = None
    authn_handler_scheme: str | None = None
    authn_handler_scope: str | None = None
    authn_handler_evidence: list[dict] = field(default_factory=list)
    handler_module: str | None = None
    handler_module_line: int | None = None
    operation_permission_present: bool = False
    guard_lines: list[int] = field(default_factory=list)
    #: The endpoint, when the source shows it, and the arguments of a GraphQL operation.
    graphql: dict | None = None
    # Not serialized: the registering object, the path as written there, and
    # the router mounts (outermost first) that `_compose_js_routers` joined.
    router_obj: str | None = None
    local_path: str | None = None
    mounts: list[dict] = field(default_factory=list)
    spring_details: dict | None = None
    authentication_methods: list[str] = field(default_factory=list)


def _detect_management_surface(path: str) -> bool:
    return bool(_MANAGEMENT_PATH_PATTERN.search(path))


_STRING_LITERAL_RE = re.compile(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|`(?:[^`\\]|\\.)*`')


def _strip_literals(text: str) -> str:
    """Empty every string literal: a guard is code, never a path such as `/privacy-policy`."""
    return _STRING_LITERAL_RE.sub('""', text)


# String literals are matched as a unit so a `//` or `#` inside one is no comment;
# an unterminated quote ends at its line, an unterminated block at the file end.
_STRINGS = r'"(?:[^"\\\n]|\\[\s\S])*"?|\'(?:[^\'\\\n]|\\[\s\S])*\'?|`(?:[^`\\]|\\[\s\S])*`?'
_COMMENT_RES = {
    "//": re.compile(_STRINGS + r"|//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)"),
    "#": re.compile(_STRINGS + r"|#[^\n]*"),
}
_NOT_NEWLINE_RE = re.compile(r"[^\n]")


def _mask_comments(text: str, line_comment: str) -> str:
    """Blank comments with spaces, keeping offsets and newlines, so a commented-out
    registration or guard is not code."""

    def blank(m: re.Match) -> str:
        token = m.group(0)
        return token if token[0] in "'\"`" else _NOT_NEWLINE_RE.sub(" ", token)

    return _COMMENT_RES[line_comment].sub(blank, text)


def _javascript_syntax(text: str) -> str:
    """Offsets of JS code, excluding literal examples while retaining uncertain execution.

    Keep interpolated templates and files mentioning string execution for
    review. This is lexical classification, never an import-reachability test
    or a reason to discard a source file from the assessment.
    """
    text = _mask_comments(text, "//")
    if (
        "${" in text
        or re.search(r"(?:^|[=(:,;!?&|{}])\s*/(?![/*])", text)
        or re.search(
            r"\b(?:eval|Function|execScript|compileFunction|runInContext|runInNewContext|runInThisContext)\b", text
        )
    ):
        return text

    def blank(match):
        token = match.group(0)
        return token if token.startswith("`") and "${" in token else _NOT_NEWLINE_RE.sub(" ", token)

    return _COMMENT_RES["//"].sub(blank, text)


def _scan_auth_text(text: str) -> tuple[str, str]:
    text = _strip_literals(text)
    authn = "middleware_present" if _AUTHN_PATTERNS.search(text) else "unknown"
    authz = "unknown"
    if _AUTHZ_PATTERNS.search(text):
        authz = "decorator_present" if "@" in text else "middleware_present"
    return authn, authz


def _scan_auth_signals(lines: list[str], handler_line: int) -> tuple[str, str]:
    """Inspect this declaration's decorators and body, never a neighbouring handler."""
    start = max(0, handler_line - 2)
    while start and lines[start - 1].lstrip().startswith(("@", "[")):
        start -= 1
    selected = []
    depth = 0
    started = False
    base = None
    for line in lines[start:]:
        syntax = _strip_literals(line)
        if base is not None and line.strip() and len(line) - len(line.lstrip()) <= base:
            break
        selected.append(line)
        if re.match(r"\s*(?:async\s+)?def\s", line):
            base = len(line) - len(line.lstrip())
        if base is None:
            depth += syntax.count("{") - syntax.count("}")
            started = started or "{" in syntax
            if started and depth <= 0:
                break
    return _scan_auth_text("".join(selected))


def _call_scope(text: str, start: int, open_paren: int, limit: int, line_comment: str) -> str:
    """The registration call alone: a guard in a neighbouring call never protects this route.

    Scans from `open_paren` to its closing bracket; brackets inside string
    literals do not count and comments are left out of the returned code.
    `limit` (the next registration) bounds an unbalanced call.
    """
    code, depth, i = [text[start:open_paren]], 0, open_paren
    while i < limit:
        ch = text[i]
        if ch in "'\"`":
            end = i + 1
            while end < limit and text[end] != ch:
                end += 2 if text[end] == "\\" else 1
            code.append(text[i : end + 1])
            i = end + 1
            continue
        if text.startswith(line_comment, i):
            newline = text.find("\n", i)
            i = limit if newline < 0 else newline
            continue
        if line_comment == "//" and text.startswith("/*", i):
            close = text.find("*/", i + 2)
            i = limit if close < 0 else close + 2
            continue
        code.append(ch)
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                break
        i += 1
    return "".join(code)


_JS_PATHLESS_USE_RE = re.compile(r"""\b(?P<obj>\w+)\s*\.\s*use\s*(?P<open>\()\s*(?!['"`])""")
_JS_SPREAD_RE = re.compile(r"\.\.\.\s*(?P<name>[A-Za-z_$][\w$]*)\b")


def _with_spread_guards(scope: str, text: str) -> str:
    """The call followed by the literal of each spread array, such as `router.use(...adminGuards)`.

    Only an array literal declared in the same file counts; any other spread
    stays opaque and proves no guard.
    """
    parts = [scope]
    for name in dict.fromkeys(m.group("name") for m in _JS_SPREAD_RE.finditer(scope)):
        declaration = re.search(rf"\b(?:const|let|var)\s+{re.escape(name)}\s*(?::[^=;]+)?=\s*(?P<open>\[)", text)
        if declaration:
            parts.append(_call_scope(text, declaration.start("open"), declaration.start("open"), len(text), "//"))
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Extractor dispatch
# ---------------------------------------------------------------------------


#: Bounds on the ``resource`` calls of one file and the routes they add.
MAX_GENERATOR_CALLS = 200
MAX_GENERATED_ROUTES = 500


def _js_guards(
    text: str,
    syntax: str,
    pathless_guards: list,
    candidate: RouteCandidate,
    position: int,
    owner: str,
    authn: str,
    authz: str,
) -> tuple[str, str, list[int]]:
    """Signals and guard lines a route registered at ``position`` on ``owner`` gains from earlier ``use`` calls."""
    guard_lines: list[int] = []
    # Prefix and exact guards belong only to this object and earlier registrations.
    for mount in _MOUNT_HEAD_RE.finditer(text, 0, position):
        if syntax[mount.start()].isspace():
            continue
        if mount.group("obj") != owner:
            continue
        prefixes, exact = set(), set()
        _record_mount(mount, prefixes, exact)
        if not _guarded(candidate, prefixes, exact):
            continue
        middleware = _mount_middleware(text, mount)
        if _GUARD_NAME_RE.search(middleware) or _AUTHZ_GUARD_NAME_RE.search(middleware):
            guard_lines.append(text.count("\n", 0, mount.start()) + 1)
        if authn == "unknown" and _GUARD_NAME_RE.search(middleware):
            authn = "middleware_present"
        if authz == "unknown" and _AUTHZ_GUARD_NAME_RE.search(middleware):
            authz = "middleware_present"
    # A path-less `use` guards every later registration on the same router.
    for use_position, use_owner, (use_authn, use_authz) in pathless_guards:
        if use_position < position and use_owner == owner:
            authn = use_authn if authn == "unknown" else authn
            authz = use_authz if authz == "unknown" else authz
    return authn, authz, guard_lines


def _generated_routes(
    path: Path, text: str, syntax: str, pathless_guards: list, known: set[tuple[str, str]]
) -> list[RouteCandidate]:
    """Routes that finale-rest or epilogue ``resource`` calls register, anchored at the call.

    A route the file also registers explicitly keeps only that registration's row."""
    out: list[RouteCandidate] = []
    owner = None
    for calls, (start, _close, options) in enumerate(resource_calls(text, syntax), start=1):
        if calls > MAX_GENERATOR_CALLS:
            break
        if options is None:
            continue
        owner = owner or generator_app(text)
        n = text.count("\n", 0, start) + 1
        for method, route in _call_routes(text, start, options):
            if (method, route) in known or len(out) >= MAX_GENERATED_ROUTES:
                continue
            known.add((method, route))
            authn, authz, guard_lines = _js_guards(
                text,
                syntax,
                pathless_guards,
                RouteCandidate(method, route, "express", str(path), n),
                start,
                owner,
                "unknown",
                "unknown",
            )
            out.append(
                RouteCandidate(
                    method=method,
                    path=route,
                    framework="express",
                    handler_file=str(path).replace("\\", "/"),
                    handler_line=n,
                    authn_signal=authn,
                    authz_signal=authz,
                    management_surface=_detect_management_surface(route),
                    guard_lines=guard_lines[:MAX_GUARD_LINES],
                    router_obj=owner,
                    notes=["rest-generator"],
                )
            )
    return out


def _extract_javascript(path: Path, lines: list[str]) -> list[RouteCandidate]:
    out: list[RouteCandidate] = []
    text = _mask_comments("".join(lines), "//")
    syntax = _javascript_syntax(text)
    lines = text.splitlines(keepends=True)

    fastify = "fastify" in text.lower()
    koa = "@koa" in text.lower() or "koa-router" in text.lower()
    hapi = "@hapi" in text.lower()

    if fastify:
        framework = "fastify"
    elif koa:
        framework = "koa"
    elif hapi:
        framework = "hapi"
    else:
        framework = "express"

    pathless_guards = []
    for use in _JS_PATHLESS_USE_RE.finditer(text):
        if syntax[use.start()].isspace():
            continue
        scope = _call_scope(text, use.start(), use.start("open"), len(text), "//")
        signals = _scan_auth_text(_with_spread_guards(scope, text))
        if signals != ("unknown", "unknown"):
            pathless_guards.append((use.start(), use.group("obj"), signals))

    verbs = [match for match in _JS_ROUTE_RE.finditer(text) if not syntax[match.start()].isspace()]
    registrations = sorted(
        verbs + _terminal_mounts(text, verbs) + _dynamic_registrations(text) + _chained_registrations(text),
        key=lambda match: match.start(),
    )
    registrations = [match for match in registrations if not syntax[match.start()].isspace()]
    for index, m in enumerate(registrations):
        method = (m.group("method") if "method" in m.re.groupindex else "all").upper()
        route = m.group("path")
        n = text.count("\n", 0, m.start()) + 1
        limit = registrations[index + 1].start() if index + 1 < len(registrations) else len(text)
        authn, authz = _scan_auth_text(
            _with_spread_guards(_call_scope(text, m.start(), m.start("open"), limit, "//"), text)
        )
        authn, authz, guard_lines = _js_guards(
            text,
            syntax,
            pathless_guards,
            RouteCandidate(method, route, framework, str(path), n),
            m.start(),
            m.group("obj"),
            authn,
            authz,
        )
        out.append(
            RouteCandidate(
                method=method,
                path=route,
                framework=framework,
                handler_file=str(path).replace("\\", "/"),
                handler_line=n,
                authn_signal=authn,
                authz_signal=authz,
                management_surface=_detect_management_surface(route),
                guard_lines=guard_lines[:MAX_GUARD_LINES],
                router_obj=m.group("obj"),
            )
        )
        if isinstance(m, _DynamicRegistration) and route.startswith("/{"):
            out[-1].notes.append("path-from-configuration")

    out.extend(_generated_routes(path, text, syntax, pathless_guards, {(r.method, r.path) for r in out}))

    return out


def _extract_python(path: Path, lines: list[str]) -> list[RouteCandidate]:
    out: list[RouteCandidate] = []
    text = _mask_comments("".join(lines), "#")
    lines = text.splitlines(keepends=True)

    if "fastapi" in text.lower() or "APIRouter" in text:
        framework = "fastapi"
    elif "from flask" in text.lower() or "flask.Flask" in text:
        framework = "flask"
    elif "django.urls" in text or "urlpatterns" in text:
        framework = "django"
    else:
        framework = "flask"

    routers = _PY_ROUTER_NAMES | {m.group("obj") for m in _PY_ROUTER_DEF_RE.finditer(text)}
    for m in _PY_DECORATOR_RE.finditer(text):
        if m.group("obj") not in routers:
            continue
        n = text.count("\n", 0, m.start()) + 1
        method_token = m.group("method").lower()
        if method_token in ("route", "api_route", "add_api_route"):
            rest = text[m.end() : _closing_paren(text, m.start("open"))]
            methods_match = re.search(r"methods\s*=\s*\[([^\]]+)\]", rest)
            methods = []
            if methods_match:
                methods = [t.strip().strip("'\"").upper() for t in methods_match.group(1).split(",") if t.strip()]
            if not methods:
                methods = ["GET"]
        else:
            methods = [method_token.upper()]
        route = m.group("path")
        authn, authz = _scan_auth_signals(lines, n + 1)
        for meth in methods:
            out.append(
                RouteCandidate(
                    method=meth,
                    path=route,
                    framework=framework,
                    handler_file=str(path).replace("\\", "/"),
                    handler_line=n,
                    authn_signal=authn,
                    authz_signal=authz,
                    management_surface=_detect_management_surface(route),
                    router_obj=m.group("obj"),
                )
            )

    if framework == "django":
        registrations = list(_PY_DJANGO_ROUTE_RE.finditer(text))
        for index, m in enumerate(registrations):
            route = m.group("path")
            if not route or route == "":
                continue
            n = text.count("\n", 0, m.start()) + 1
            limit = registrations[index + 1].start() if index + 1 < len(registrations) else len(text)
            authn, authz = _scan_auth_text(_call_scope(text, m.start(), m.start("open"), limit, "#"))
            out.append(
                RouteCandidate(
                    method="ANY",
                    path=route,
                    framework="django",
                    handler_file=str(path).replace("\\", "/"),
                    handler_line=n,
                    authn_signal=authn,
                    authz_signal=authz,
                    management_surface=_detect_management_surface(route),
                    confidence="low",
                )
            )

    return out


def _extract_java(path: Path, lines: list[str]) -> list[RouteCandidate]:
    from analyzers.spring_security import extract
    from analyzers.spring_security import mask as mask_java

    out: list[RouteCandidate] = []
    text = "".join(lines)
    code = mask_java(text)

    if re.search(r"\borg\.springframework\b|@RestController|@SpringBootApplication", code):
        framework = "spring"
    elif re.search(r"\bjavax\.ws\.rs\b|\bjakarta\.ws\.rs\b", code):
        framework = "jaxrs"
    else:
        framework = "spring"

    if framework == "spring":
        return [
            RouteCandidate(
                method=row["method"],
                path=row["path"],
                framework="spring",
                handler_file=str(path).replace("\\", "/"),
                handler_line=row["handler_line"],
                management_surface=_detect_management_surface(row["path"]),
                notes=list(row["notes"]),
                spring_details=row,
                handler_module=str(path).replace("\\", "/"),
                handler_module_line=row["module_line"],
            )
            for row in extract(text, str(path).replace("\\", "/"))
        ]

    text = _mask_comments(text, "//")
    lines = text.splitlines(keepends=True)
    for n, line in enumerate(lines, start=1):
        for m in _JAVA_MAPPING_RE.finditer(line):
            kind = m.group("kind")
            method = {
                "Get": "GET",
                "Post": "POST",
                "Put": "PUT",
                "Delete": "DELETE",
                "Patch": "PATCH",
            }.get(kind, "ANY")
            route = m.group("path")
            authn, authz = _scan_auth_signals(lines, n + 1)
            out.append(
                RouteCandidate(
                    method=method,
                    path=route,
                    framework=framework,
                    handler_file=str(path).replace("\\", "/"),
                    handler_line=n,
                    authn_signal=authn,
                    authz_signal=authz,
                    management_surface=_detect_management_surface(route),
                )
            )

    if framework == "jaxrs":
        for n, line in enumerate(lines, start=1):
            for m in _JAVA_PATH_RE.finditer(line):
                route = m.group("path")
                method = "ANY"
                lookahead = "".join(lines[n : n + 5])
                meth_match = _JAVA_HTTP_METHOD_RE.search(lookahead)
                if meth_match:
                    method = meth_match.group(1).upper()
                authn, authz = _scan_auth_signals(lines, n + 2)
                out.append(
                    RouteCandidate(
                        method=method,
                        path=route,
                        framework="jaxrs",
                        handler_file=str(path).replace("\\", "/"),
                        handler_line=n,
                        authn_signal=authn,
                        authz_signal=authz,
                        management_surface=_detect_management_surface(route),
                    )
                )

    return out


# Spring Boot Actuator: the framework registers these endpoints itself, so no
# controller declares them. Which ones are reachable over HTTP follows from the
# build (actuator dependency) and from `management.*` keys in application
# configuration. Only endpoints every servlet application with Actuator has are
# assumed for `*`; others count only when the configuration names them.
_ACTUATOR_DEPENDENCY_RE = re.compile(r"spring-boot-(?:starter-)?actuator\b")
_DATA_REST_RE = re.compile(r"spring-(?:boot-starter-data-rest|data-rest-\w+)\b")
_ACTUATOR_BUILD_FILES = {"pom.xml", "build.gradle", "build.gradle.kts"}
_ACTUATOR_CONFIG_RE = re.compile(r"^application(?:-(?P<profile>[\w.-]+))?\.(?:properties|ya?ml)$")
_ACTUATOR_CORE = (
    "health",
    "info",
    "beans",
    "caches",
    "conditions",
    "configprops",
    "env",
    "loggers",
    "heapdump",
    "threaddump",
    "metrics",
    "scheduledtasks",
    "mappings",
)
_ACTUATOR_ID_RE = re.compile(r"^[a-z][a-z0-9-]*$")
_ACTUATOR_MAX_CONFIG_FILES = 200
_ACTUATOR_MAX_CONFIG_BYTES = 1_000_000


def _actuator_files(repo_root: Path) -> tuple[bool, list[str]]:
    """Whether a build file declares Actuator, and the readable application configuration files."""
    declared, configs = False, []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        rel_dir = Path(dirpath).relative_to(repo_root).as_posix()
        dirnames[:] = sorted(
            d for d in dirnames if not _is_excluded(f"{rel_dir}/{d}" if rel_dir != "." else d) and d != "test"
        )
        for name in sorted(filenames):
            rel = f"{rel_dir}/{name}" if rel_dir != "." else name
            path = Path(dirpath) / name
            if _is_excluded(rel) or not is_safe_to_read(path, repo_root):
                continue
            if name in _ACTUATOR_BUILD_FILES and not declared:
                declared = bool(_ACTUATOR_DEPENDENCY_RE.search("".join(_read_lines(path))))
            elif _ACTUATOR_CONFIG_RE.match(name) and len(configs) < _ACTUATOR_MAX_CONFIG_FILES:
                configs.append(rel)
    return declared, configs


def _flatten(node: object, prefix: str, out: dict[str, object]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            _flatten(value, f"{prefix}.{key}" if prefix else str(key), out)
    else:
        out[prefix] = node


def _spring_documents(lines: list[str], yaml_file: bool) -> list[tuple[str | None, dict[str, object], int, list[str]]]:
    """Return (profile, flat settings, first line, lines) per configuration document; profile None applies always."""
    if not yaml_file:
        settings: dict[str, object] = {}
        for raw in lines:
            line = raw.strip()
            if not line or line[0] in "#!":
                continue
            match = re.match(r"([^=:\s]+)\s*[=:]\s*(.*)$", line)
            if match:
                settings[match.group(1)] = match.group(2).strip()
        return [(None, settings, 1, lines)]
    import yaml

    chunks: list[tuple[int, list[str]]] = [(1, [])]
    for number, line in enumerate(lines, start=1):
        if re.match(r"---(?:\s|$)", line):
            chunks.append((number + 1, []))
        else:
            chunks[-1][1].append(line)
    out = []
    for first, chunk in chunks:
        try:
            document = yaml.safe_load("".join(chunk))
        except yaml.YAMLError:
            continue
        flat: dict[str, object] = {}
        _flatten(document if isinstance(document, dict) else {}, "", flat)
        profile = flat.get("spring.config.activate.on-profile", flat.get("spring.profiles"))
        out.append((str(profile) if profile is not None else None, flat, first, chunk))
    return out


def _actuator_ids(value: object) -> list[str]:
    items = value if isinstance(value, list) else str(value or "").split(",")
    return [str(item).strip().lower() for item in items if str(item).strip()]


def _actuator_active(endpoint: str, settings: dict[str, object]) -> bool:
    """Apply enabled/access switches; shutdown is off unless explicitly enabled."""

    def flag(key: str) -> str:
        return str(settings.get(key, "")).strip().lower()

    own = flag(f"management.endpoint.{endpoint}.enabled") or {
        "none": "false",
        "read-only": "true",
        "unrestricted": "true",
    }.get(flag(f"management.endpoint.{endpoint}.access"), "")
    if own:
        return own == "true"
    if endpoint == "shutdown":
        return False
    default = flag("management.endpoints.enabled-by-default") or (
        "false" if flag("management.endpoints.access.default") == "none" else ""
    )
    return default != "false"


def _exposure_site(docs: list, profile: str | None) -> tuple[str, int]:
    """The configuration line that sets the exposure in effect, else the first file."""
    site = (docs[0][2], 1)
    for doc_profile, _settings, rel, first, lines in docs:
        if doc_profile not in (None, profile):
            continue
        exposure_indent = None
        for number, line in enumerate(lines, start=first):
            if "management.endpoints.web.exposure.include" in line and not line.lstrip().startswith("#"):
                site = (rel, number)
                continue
            match = re.match(r"(\s*)(exposure|include)\s*:", line)
            if match and match.group(2) == "exposure":
                exposure_indent = len(match.group(1))
            elif match and exposure_indent is not None and len(match.group(1)) > exposure_indent:
                site = (rel, number)
            elif line.strip() and exposure_indent is not None and len(line) - len(line.lstrip()) <= exposure_indent:
                exposure_indent = None
    return site


def _actuator_routes(repo_root: Path) -> list[RouteCandidate]:
    """Actuator endpoints the application configuration exposes over HTTP."""
    declared, configs = _actuator_files(repo_root)
    if not declared or not configs:
        return []
    # Configuration files in one directory belong together: the base file applies
    # to every profile, a profile file or document only when that profile is active.
    by_dir: dict[str, list[tuple[str | None, dict[str, object], str, int, list[str]]]] = {}
    for rel in configs:
        path = repo_root / rel
        try:
            if path.stat().st_size > _ACTUATOR_MAX_CONFIG_BYTES:
                continue
        except OSError:
            continue
        name = Path(rel).name
        file_profile = _ACTUATOR_CONFIG_RE.match(name).group("profile")
        for profile, settings, first, lines in _spring_documents(_read_lines(path), not name.endswith(".properties")):
            by_dir.setdefault(Path(rel).parent.as_posix(), []).append(
                (file_profile or profile, settings, rel, first, lines)
            )
    routes: dict[tuple[str, str], RouteCandidate] = {}
    for docs in by_dir.values():
        base: dict[str, object] = {}
        for profile, settings, *_doc in docs:
            if profile is None:
                base.update(settings)
        for profile in [None, *sorted({p for p, *_ in docs if p is not None})]:
            settings = dict(base)
            for doc_profile, doc_settings, *_doc in docs:
                if profile is not None and doc_profile == profile:
                    settings.update(doc_settings)
            include_key = "management.endpoints.web.exposure.include"
            include = _actuator_ids(settings.get(include_key, "health"))
            exclude = set(_actuator_ids(settings.get("management.endpoints.web.exposure.exclude")))
            ids = list(_ACTUATOR_CORE) if "*" in include else []
            ids += [i for i in include if i != "*" and i not in ids]
            ids = [i for i in ids if _ACTUATOR_ID_RE.match(i) and i not in exclude and _actuator_active(i, settings)]
            if not ids:
                continue
            base_path = "/" + str(settings.get("management.endpoints.web.base-path", "/actuator")).strip().strip("/")
            site = _exposure_site(docs, profile)
            note = "spring-actuator" + (f": active in profile {profile}" if profile else "")
            # The discovery page lists the exposed endpoints under the base path.
            discovery = (
                base_path != "/"
                and str(settings.get("management.endpoints.web.discovery.enabled", "true")).strip().lower() != "false"
            )
            for endpoint in ([""] if discovery else []) + ids:
                mapped = str(settings.get(f"management.endpoints.web.path-mapping.{endpoint}", endpoint)).strip("/")
                path = (base_path.rstrip("/") + "/" + mapped) if mapped else base_path
                method = "POST" if endpoint == "shutdown" else "GET"
                key = (method, path)
                if key in routes:  # the default configuration or an earlier profile already exposes it
                    continue
                routes[key] = RouteCandidate(
                    method=method,
                    path=path,
                    framework="spring",
                    handler_file=site[0],
                    handler_line=site[1],
                    management_surface=True,
                    notes=[note],
                    spring_details={
                        "method": method,
                        "path": path,
                        "notes": [],
                        "method_annotations": [],
                        "class_annotations": [],
                        "body": "",
                    },
                )
    return list(routes.values())


def _resolve_spring_security(repo_root: Path, routes: list[RouteCandidate]) -> None:
    from itertools import islice

    from analyzers.spring_security import (
        Chain,
        bearer_filters,
        chains,
        mask,
        matches,
        method_policy,
        method_security,
        policy,
    )

    spring = [r for r in routes if r.framework == "spring" and r.spring_details]
    if not spring:
        return
    sources, used, incomplete = {}, 0, False
    for index, path in enumerate(islice((p for p in _walk_sources(repo_root) if p.suffix in (".java", ".kt")), 5001)):
        if index == 5000:
            incomplete = True
            break
        text = "".join(_read_lines(path))
        if not re.search(
            r"Security(?:Web)?FilterChain|WebSecurityCustomizer|WebSecurityConfigurerAdapter|Enable(?:Global)?MethodSecurity|OncePerRequestFilter|parseClaimsJws",
            mask(text),
        ):
            continue
        used += len(text.encode("utf-8"))
        if used > 8_000_000:
            incomplete = True
            break
        sources[path.relative_to(repo_root).as_posix()] = text
    filters = bearer_filters(sources)
    configured = [c for file, text in sources.items() for c in chains(text, file, filters)]
    for file, text in sources.items():
        if re.search(r"\b(?:WebSecurityCustomizer|WebSecurityConfigurerAdapter)\b", mask(text)):
            configured.insert(0, Chain(file, 1, -(2**31), None, [], [], True, [{"file": file, "line": 1}]))
    if incomplete:
        configured.insert(0, Chain("", 1, -(2**31), None, [], [], True))
    enabled = method_security(sources)
    for route in spring:
        details = route.spring_details
        effect, methods, evidence, scope = policy(details, configured)
        method_effect, method_evidence = method_policy(details, enabled)
        custom_checks = sorted(
            {
                a.name
                for a in details["method_annotations"]
                if a.name in {"PostAuthorize", "PostFilter", "PreFilter"}
                or (a.name == "PreAuthorize" and method_effect == "unresolved")
            }
        )
        if custom_checks:
            route.notes.append(UNKNOWN_GUARD + ", ".join(custom_checks))
        if method_effect == "role":
            route.authn_signal = "middleware_present"
            route.authz_signal = "decorator_present"
            evidence = [*method_evidence, *evidence][:8]
        elif effect in {
            "authenticated",
            "fullyAuthenticated",
            "rememberMe",
            "hasRole",
            "hasAnyRole",
            "hasAuthority",
            "hasAnyAuthority",
        }:
            route.authn_signal = "middleware_present"
            if effect.startswith("has"):
                route.authz_signal = "middleware_present"
        elif effect == "permitAll" and method_effect not in {"denyAll", "unresolved"}:
            # A public filter-chain rule does not resolve custom token or credential checks.
            custom = re.search(
                r"(?i)\b\w*(?:token|password|credential|authorization|cookie|session|authenticate)\w*\b",
                mask(details["body"]),
            )
            if not custom:
                route.authn_signal = "absent"
        if route.authn_signal in _AUTHN_PRESENT:
            route.authn_handler_signal = "verified"
            route.authentication_methods = methods
            route.authn_handler_scheme = methods[0] if len(methods) == 1 else "other"
            route.authn_handler_scope = scope + (
                "; accepts " + ", ".join(methods) if methods else "; credential mechanism unresolved"
            )
        elif route.authn_signal == "absent":
            route.authn_handler_signal = "none"
            route.authn_handler_scheme = "none"
            route.authn_handler_scope = (
                "The Spring request rule permits anonymous access; no credential handling was detected in this handler"
            )
        else:
            route.authn_handler_signal = "unresolved"
            route.authn_handler_scope = scope
        route.authn_handler_evidence = evidence[:8]
        route.notes.append("spring-security: " + scope)

    # The servlet authentication filter supplies this endpoint before MVC dispatch.
    for chain in configured:
        if not chain.login or chain.uncertain:
            continue
        path, line = chain.login
        selected = []
        for candidate in sorted(configured, key=lambda c: c.order):
            selections = [matches(p, path) for p in candidate.selector or []]
            if selections and all(v is False for v in selections):
                continue
            selected.append(candidate)
            break
        peers = [
            c
            for c in configured
            if c is not chain
            and c.order == chain.order
            and (c.selector is None or any(matches(p, path) is not False for p in c.selector))
        ]
        if selected != [chain] or peers or not any(matches(p, path) is True for p in chain.selector or []):
            continue
        routes[:] = [r for r in routes if not (r.framework == "spring" and r.method == "POST" and r.path == path)]
        routes.append(
            RouteCandidate(
                method="POST",
                path=path,
                framework="spring",
                handler_file=chain.file,
                handler_line=line,
                authn_signal="middleware_present",
                authn_handler_signal="verified",
                authn_handler_scheme="password",
                authentication_methods=["password"],
                authn_handler_scope="Spring Security's form-login filter checks submitted credentials",
                authn_handler_evidence=chain.evidence,
                notes=["spring-security: Framework-provided form-login processing endpoint"],
            )
        )


def _extract_aspnet(path: Path, lines: list[str]) -> list[RouteCandidate]:
    out: list[RouteCandidate] = []
    lines = _mask_comments("".join(lines), "//").splitlines(keepends=True)

    for n, line in enumerate(lines, start=1):
        for m in _ASPNET_MAP_RE.finditer(line):
            method = m.group("method").upper()
            if method == "METHODS":
                method = "ANY"
            route = m.group("path")
            authn, authz = _scan_auth_signals(lines, n)
            out.append(
                RouteCandidate(
                    method=method,
                    path=route,
                    framework="aspnet-minimal",
                    handler_file=str(path).replace("\\", "/"),
                    handler_line=n,
                    authn_signal=authn,
                    authz_signal=authz,
                    management_surface=_detect_management_surface(route),
                )
            )

    return out


def _graphql_has_object_arg(arg_names: list[str]) -> bool:
    return any(_GRAPHQL_OBJECT_ARG_RE.search(name or "") for name in arg_names)


def _graphql_is_sensitive(operation: str, field_name: str, return_name: str, arg_names: list[str]) -> bool:
    haystack = " ".join([operation, field_name, return_name, *arg_names])
    return bool(_GRAPHQL_SENSITIVE_RE.search(haystack))


def _graphql_routes(found: GraphqlInventory) -> list[RouteCandidate]:
    """GraphQL operations as logical entry points.

    A GraphQL API normally exposes one HTTP mount (often `/graphql`), but the
    security-relevant entry points are the Query/Mutation/Subscription fields:
    `Mutation updateUser` is materially different from `Query products`. The
    inventory records those operations so §5 and architecture coverage can
    reason about authn/authz hypotheses per operation.
    """
    out: list[RouteCandidate] = []
    mounted = _scan_auth_text(found.endpoint.guards) if found.endpoint else ("unknown", "unknown")
    for op in found.operations:
        authz = bool(_GRAPHQL_AUTHZ_RE.search(op.guards))
        authn = bool(authz or _GRAPHQL_AUTHN_RE.search(op.guards))
        code_authn, code_authz = _scan_auth_text(op.guards)
        if op.checks_identity:
            code_authn = "middleware_present"
        signals = [
            "decorator_present" if declared else in_code if in_code != "unknown" else around
            for declared, in_code, around in ((authn, code_authn, mounted[0]), (authz, code_authz, mounted[1]))
        ]
        object_access = _graphql_has_object_arg(op.args)
        notes = [f"GraphQL {op.kind}"]
        if found.endpoint:
            notes.append(f"endpoint: {found.endpoint.path}")
        if op.args:
            notes.append("args: " + ",".join(op.args[:5]))
        if op.returns:
            notes.append(f"returns: {op.returns}")
        if object_access:
            notes.append("object-id argument")
        if _graphql_is_sensitive(op.kind, op.name, op.returns, op.args):
            notes.append("sensitive-name signal")
        out.append(
            RouteCandidate(
                method="GRAPHQL",
                path=f"{op.kind} {op.name}",
                framework="graphql",
                handler_file=op.file,
                handler_line=op.line,
                authn_signal=signals[0],
                authz_signal=signals[1],
                notes=notes,
                handler_module=op.module,
                handler_module_line=op.module_line,
                graphql={
                    **({"endpoint": found.endpoint.path} if found.endpoint else {}),
                    "arguments": op.args[:_MAX_GRAPHQL_ARGUMENTS],
                },
            )
        )
    return out


def _collect_graphql_operations(
    repo_root: Path,
    all_routes: list[RouteCandidate],
    frameworks_seen: set[str],
    usage: dict,
    unsupported: list[str],
    resolver: HandlerResolver,
) -> None:
    """Add the operations of GraphQL schemas in files and code, and list the files that could not be read completely."""
    texts = {
        rel: "".join(_read_lines(path))
        for path in _walk_sources(repo_root)
        if path.suffix.lower() in {*_JS_EXTS, *GRAPHQL_SCHEMA_EXTS, ".py"}
        and usage.get(rel := path.relative_to(repo_root).as_posix(), {}).get("kind") not in NOT_EXECUTED
    }
    found = graphql_operations(texts, resolver)
    if found.operations:
        frameworks_seen.add("graphql")
    all_routes.extend(_graphql_routes(found))
    unsupported.extend(sorted(rel for rel in found.unread if _is_served(rel)))


def _extract_file(repo_root: Path, path: Path) -> list[RouteCandidate]:
    rel = path.relative_to(repo_root)
    lines = _read_lines(path)
    if not lines:
        return []
    suffix = path.suffix.lower()

    routes: list[RouteCandidate] = []

    if suffix in _JS_EXTS:
        routes = _extract_javascript(rel, lines)
    elif suffix == ".py":
        routes = _extract_python(rel, lines)
    elif suffix in {".java", ".kt", ".scala"}:
        routes = _extract_java(rel, lines)
    elif suffix == ".vb":
        routes = _extract_aspnet(rel, lines)
    else:
        routes = []

    return routes


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def _record_mount(match: re.Match, prefixes: set[str], exact: set[tuple[str, str]]) -> None:
    """Record a guarded mount as a path prefix or an exact (verb, path) pair."""
    verb, path = match.group("verb").lower(), match.group("path")
    wildcard = path.endswith("*")
    path = path.rstrip("*").rstrip("/") or "/"
    if verb == "use" or wildcard:
        prefixes.add(path)
    else:
        exact.add(("ANY" if verb == "all" else verb.upper(), path))


def _guarded(route: RouteCandidate, prefixes: set[str], exact: set[tuple[str, str]]) -> bool:
    """Return whether a recorded mount guard covers the route."""
    p = (route.path or "").rstrip("/") or "/"
    if (route.method.upper(), p) in exact or ("ANY", p) in exact:
        return True
    return any(p == g or p.startswith(g.rstrip("/") + "/") for g in prefixes)


def _collect_routes(
    repo_root: Path,
    all_routes: list[RouteCandidate],
    frameworks_seen: set[str],
    usage: dict | None = None,
    unsupported: list[str] | None = None,
) -> None:
    """Extract routes from every source file and list route files no extractor reads."""
    sources = list(_walk_sources(repo_root))
    if usage is None:
        usage = classify_paths(repo_root, _walk_sources(repo_root, usage_evidence=True))
    for src in sources:
        if usage.get(src.relative_to(repo_root).as_posix(), {}).get("kind") in NOT_EXECUTED:
            continue
        suffix = src.suffix.lower()
        if suffix in {".php", ".rb"}:
            continue
        if suffix in _UNSUPPORTED_ROUTE_PATTERNS:
            rel = src.relative_to(repo_root).as_posix()
            if unsupported is not None and _registers_unsupported_routes(rel, suffix, "".join(_read_lines(src))):
                unsupported.append(rel)
            continue
        try:
            extracted = _extract_file(repo_root, src)
        except Exception:  # pragma: no cover
            extracted = []
        for r in extracted:
            frameworks_seen.add(r.framework)
            all_routes.append(r)


def _collect_connexion_routes(
    repo_root: Path, all_routes: list[RouteCandidate], frameworks_seen: set[str], usage: dict, unsupported: list[str]
) -> None:
    """Add the routes of OpenAPI files that Connexion loads, and list the files that could not be read."""
    texts = {
        rel: "".join(_read_lines(path))
        for path in _walk_sources(repo_root)
        if path.suffix.lower() == ".py"
        and usage.get(rel := path.relative_to(repo_root).as_posix(), {}).get("kind") not in NOT_EXECUTED
    }
    found = connexion_routes(repo_root, texts)
    unsupported.extend(rel for rel in found.unread if _is_served(rel))
    masked: dict[str, list[str]] = {}
    for route in found.routes:
        authn, authz = "unknown", "unknown"
        if route.handler_found:
            if route.file not in masked:
                masked[route.file] = _mask_comments(texts[route.file], "#").splitlines(keepends=True)
            authn, authz = _scan_auth_signals(masked[route.file], route.line + 1)
        frameworks_seen.add("connexion")
        all_routes.append(
            RouteCandidate(
                method=route.method,
                path=route.path,
                framework="connexion",
                handler_file=route.file,
                handler_line=route.line,
                authn_signal=authn,
                authz_signal=authz,
                management_surface=_detect_management_surface(route.path),
                notes=list(route.notes),
                confidence="low" if any("unresolved" in note for note in route.notes) else "medium",
            )
        )


#: Files beside the sources that say where PHP and Ruby routes are mounted.
_ROUTE_CONFIG_RE = re.compile(
    r"(?:^|/)(?:composer\.json|Gemfile|config\.ru)$|(?:^|/)[Cc]onfig/(?:[^/]+/)*rout[^/]*\.ya?ml$"
    r"|(?:^|/)config/routes/[^/]+\.ya?ml$"
)
_VIEWS = "app/views/"


def _route_configuration(repo_root: Path) -> tuple[dict[str, str], set[str]]:
    """Route configuration files with their text, and the server-side templates below `app/views/`."""
    configs: dict[str, str] = {}
    views: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(repo_root):
        folder = Path(dirpath).relative_to(repo_root).as_posix()
        prefix = "" if folder == "." else folder + "/"
        dirnames[:] = [d for d in dirnames if not _is_excluded(prefix + d)]
        for name in filenames:
            rel = prefix + name
            if _VIEWS in rel:
                views.add(rel.split(_VIEWS, 1)[1])
            elif _ROUTE_CONFIG_RE.search(rel) and _is_served(rel) and is_safe_to_read(repo_root / rel, repo_root):
                if (repo_root / rel).stat().st_size <= _MAX_MANIFEST_BYTES:
                    configs[rel] = "".join(_read_lines(repo_root / rel))
    return configs, views


def _collect_php_and_ruby_routes(
    repo_root: Path, all_routes: list[RouteCandidate], frameworks_seen: set[str], unsupported: list[str]
) -> None:
    """Add the routes of PHP and Ruby files, and list the files whose routes could not be read completely."""
    texts: dict[str, dict[str, str]] = {".php": {}, ".rb": {}}
    for path in _walk_sources(repo_root):
        rel = path.relative_to(repo_root).as_posix()
        if path.suffix.lower() in texts and _is_served(rel):
            texts[path.suffix.lower()][rel] = "".join(_read_lines(path))
    if not any(texts.values()):
        return
    configs, views = _route_configuration(repo_root)
    for found in (php_routes(texts[".php"], configs), ruby_routes(texts[".rb"], configs, views)):
        _add_source_routes(found, all_routes, frameworks_seen, unsupported)


def _add_source_routes(
    found: SourceInventory, all_routes: list[RouteCandidate], frameworks_seen: set[str], unsupported: list[str]
) -> None:
    unsupported.extend(found.unread)
    for route in found.routes:
        frameworks_seen.add(route.framework)
        uncertain = UNKNOWN_PATH_PART in route.path or any("not confirmed" in note for note in route.notes)
        all_routes.append(
            RouteCandidate(
                method=route.method,
                path=route.path,
                framework=route.framework,
                handler_file=route.file,
                handler_line=route.line,
                authn_signal=route.authn,
                authz_signal=route.authz,
                management_surface=_detect_management_surface(route.path),
                notes=list(route.notes),
                confidence="low" if uncertain else "medium",
                handler_module=route.module,
                handler_module_line=route.module_line,
                guard_lines=route.guard_lines[:MAX_GUARD_LINES],
            )
        )


def _collect_fastify_routes(
    js: JsRepository,
    resolver: HandlerResolver,
    all_routes: list[RouteCandidate],
    frameworks_seen: set[str],
    unsupported: list[str],
) -> None:
    """Replace the routes read line by line with those that know their plugin's prefix and hooks."""
    found, written = fastify_routes(js, resolver)
    found.unread = {rel for rel in found.unread if _is_served(rel)}
    known = {(r.handler_file, r.handler_line, r.method): r for r in all_routes if r.handler_file.endswith(JS_EXTS)}
    first = len(all_routes)
    _add_source_routes(found, all_routes, frameworks_seen, unsupported)
    replaced = set()
    for route, added in zip(found.routes, all_routes[first:], strict=True):
        added.local_path = written[id(route)]
        single = known.get((route.file, route.line, route.method))
        if single is None:
            continue
        replaced.add(id(single))
        if added.authn_signal == "unknown":
            added.authn_signal = single.authn_signal
        if added.authz_signal == "unknown":
            added.authz_signal = single.authz_signal
        added.guard_lines = sorted({*added.guard_lines, *single.guard_lines})[:MAX_GUARD_LINES]
        added.router_obj = single.router_obj
    all_routes[:] = [r for r in all_routes if id(r) not in replaced]


def _aspnet(repo_root: Path, texts: dict[str, str]) -> SourceInventory:
    """The ASP.NET Core routes, with the project files and Razor pages that decide their paths."""
    sources = {rel: text for rel, text in texts.items() if rel.endswith(".cs") and _is_served(rel)}
    if not sources:
        return SourceInventory()
    projects, pages = set(), {}
    for directory in {parent for rel in sources for parent in Path(rel).parents}:
        if any((repo_root / directory).glob("*.csproj")):
            projects.add("" if directory == Path(".") else directory.as_posix())
    for rel in sources:
        page = repo_root / rel.removesuffix(".cs")
        if rel.endswith(".cshtml.cs") and page.is_file() and is_safe_to_read(page, repo_root):
            pages[rel.removesuffix(".cs")] = "".join(_read_lines(page)[:50])
    return aspnet_routes(sources, projects, pages)


def _data_rest(repo_root: Path) -> tuple[bool, str | None]:
    """Whether a build file adds Spring Data REST, and its base path; None when the setting cannot be read."""
    active, base = False, ""
    for dirpath, dirnames, filenames in os.walk(repo_root):
        rel_dir = str(Path(dirpath).relative_to(repo_root)).replace("\\", "/")
        dirnames[:] = [d for d in dirnames if not _is_excluded(f"{rel_dir}/{d}" if rel_dir != "." else d)]
        for name in filenames:
            path = Path(dirpath) / name
            build, config = name in _ACTUATOR_BUILD_FILES, _ACTUATOR_CONFIG_RE.match(name)
            if not (build or config) or not is_safe_to_read(path, repo_root):
                continue
            if path.stat().st_size > _ACTUATOR_MAX_CONFIG_BYTES:
                continue
            lines = _read_lines(path)
            if build:
                active |= bool(_DATA_REST_RE.search("".join(lines)))
                continue
            for _profile, settings, _first, _lines in _spring_documents(lines, not name.endswith(".properties")):
                value = settings.get("spring.data.rest.base-path", settings.get("spring.data.rest.basePath"))
                if value is not None:
                    base = None if "${" in str(value) else str(value)
    return active, base


def _collect_spring_declared(
    repo_root: Path, texts: dict[str, str], all_routes: list[RouteCandidate], unsupported: list[str]
) -> None:
    """Add Spring routes from interfaces, router functions and Spring Data REST."""
    sources = {rel: text for rel, text in texts.items() if rel.endswith((".java", ".kt")) and _is_served(rel)}
    if not any("springframework" in text for text in sources.values()):
        return
    rows, unread = declared_routes(sources, *_data_rest(repo_root))
    unsupported.extend(unread)
    replaced = {(row["handler_file"], row["handler_line"]) for row in rows if row.get("replaces")}
    all_routes[:] = [
        r for r in all_routes if r.framework != "spring" or (r.handler_file, r.handler_line) not in replaced
    ]
    for row in rows:
        all_routes.append(
            RouteCandidate(
                method=row["method"],
                path=row["path"].replace("<unresolved>", UNKNOWN_PATH_PART),
                framework="spring",
                handler_file=row["handler_file"],
                handler_line=row["handler_line"],
                management_surface=_detect_management_surface(row["path"]),
                notes=[*row["notes"], *row.get("shown_notes", [])],
                confidence="low" if row["notes"] or len(row.get("shown_notes", [])) > 1 else "medium",
                handler_module=row["module"],
                handler_module_line=row["module_line"],
                spring_details=row,
            )
        )


def _collect_declared_routes(
    repo_root: Path,
    all_routes: list[RouteCandidate],
    frameworks_seen: set[str],
    usage: dict,
    unsupported: list[str],
    resolver: HandlerResolver,
) -> None:
    """Add the routes that a class, a file name or the framework declares (REQ-064)."""
    texts = {
        rel: "".join(_read_lines(path))
        for path in _walk_sources(repo_root)
        if path.suffix.lower() in _DECLARED_EXTS
        and usage.get(rel := path.relative_to(repo_root).as_posix(), {}).get("kind") not in NOT_EXECUTED
    }
    roots = {rel.rpartition("/")[0] for rel in usage if rel.rpartition("/")[2] == "package.json"}
    js = JsRepository(texts)
    django, read = django_routes(repo_root, {rel: text for rel, text in texts.items() if rel.endswith(".py")})
    # The pattern list is read as a whole; a file that does not parse keeps its single patterns.
    all_routes[:] = [r for r in all_routes if r.framework != "django" or r.handler_file not in read]
    for found in (django, nest_routes(js), next_routes(js, resolver, roots), _aspnet(repo_root, texts)):
        found.unread = {rel for rel in found.unread if _is_served(rel)}
        _add_source_routes(found, all_routes, frameworks_seen, unsupported)
    _collect_fastify_routes(js, resolver, all_routes, frameworks_seen, unsupported)
    _collect_spring_declared(repo_root, texts, all_routes, unsupported)
    _note_permission_checks(texts, all_routes)


def _note_permission_checks(texts: dict[str, str], routes: list[RouteCandidate]) -> None:
    """Record a permission check in the handler's own code, for handlers a reader named."""
    checked: dict[tuple[str, int], bool] = {}
    for route in routes:
        site = (route.handler_module or "", route.handler_module_line or 0)
        if route.authz_signal != "unknown" or route.framework not in HANDLER_FRAMEWORKS or site[0] not in texts:
            continue
        if site not in checked:
            text = texts[site[0]]
            last = handler_end(site[0], text, site[1])
            body = "\n".join(text.split("\n")[site[1] - 1 : last]) if last else ""
            body = _strip_literals(_mask_comments(body, "#" if site[0].endswith(".py") else "//"))
            checked[site] = bool(_AUTHZ_PATTERNS.search(body) or _PERMISSION_CALL_RE.search(body))
        if checked[site]:
            route.authz_signal = "present"


def _frameworks_without_routes(repo_root: Path) -> list[str]:
    """Web frameworks the manifests declare, for a repository in which no route was found."""
    components = tech_stack.detect(repo_root)["components"]
    return sorted({row["name"] for c in components if c["side"] == "backend" for row in c["technologies"]})


def _scope_permission_present(body: str) -> bool:
    """Recognize a literal scope membership rejection on locally verified Python claims.

    This proves an operation permission only, never ownership of an object.
    Dynamic policies and unknown helpers remain open review candidates.
    """
    try:
        tree = ast.parse(body)
    except (SyntaxError, ValueError):
        return False
    for function in tree.body:
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        verified = set()
        for statement in function.body:
            if isinstance(statement, ast.If) and isinstance(statement.test, ast.Compare):
                test = statement.test
                if len(test.ops) != 1 or not isinstance(test.ops[0], ast.NotIn):
                    continue
                if (
                    not isinstance(test.left, ast.Constant)
                    or not isinstance(test.left.value, str)
                    or not test.left.value
                ):
                    continue
                expression = ast.unparse(test.comparators[0])
                if not any(
                    re.fullmatch(
                        rf"{re.escape(name)}\.get\(['\"](?:scope|scp)['\"], ['\"]['\"]\)\.split\(\)", expression
                    )
                    for name in verified
                ):
                    continue
                for branch in statement.body:
                    if isinstance(branch, ast.Return) and isinstance(branch.value, ast.Tuple):
                        if any(isinstance(x, ast.Constant) and x.value == 403 for x in branch.value.elts):
                            return True
                    if isinstance(branch, ast.Raise) and isinstance(branch.exc, ast.Call):
                        if any(isinstance(x, ast.Constant) and x.value == 403 for x in branch.exc.args):
                            return True
            # Only straight-line credential setup may precede the rejecting guard.
            # A try may contain a decoder and its rejecting exception handler.
            nodes = statement.body if isinstance(statement, ast.Try) else [statement]
            for node in nodes:
                if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Call):
                    return False
                callee = ast.unparse(node.value.func)
                if callee == "jwt.decode":
                    verified.update(t.id for t in node.targets if isinstance(t, ast.Name))
                elif not re.fullmatch(r"request\.headers\.get(?:\(.*\)\.removeprefix)?", callee):
                    return False
    return False


def _lift_auth_signals(
    r: RouteCandidate,
    resolver: HandlerResolver,
) -> None:
    """Lift authn/authz signals from mount guards and the resolved handler chain."""
    # The handler chain itself: a verified credential check proves authentication;
    # `absent` needs a fully resolved chain that never checks a credential.
    route_ref = {
        "framework": r.framework,
        "handler_file": r.handler_file,
        "handler_line": r.handler_line,
        "path": r.local_path or r.path,
        "mounts": r.mounts,
    }
    handler = resolver.route_signal(route_ref)
    # The PHP, Ruby and GraphQL readers have resolved the handler already.
    if r.handler_module is None:
        r.handler_module, r.handler_module_line = resolver.handler_site(route_ref) or (None, None)
    if r.framework in {"flask", "fastapi", "connexion"}:
        r.operation_permission_present = _scope_permission_present(resolver.handler_code(route_ref) or "")
    if handler is not None:
        r.authn_handler_signal = handler.signal
        r.authn_handler_scheme = handler.scheme
        r.authn_handler_scope = handler.description
        r.authn_handler_evidence = handler.evidence
        if r.authn_signal == "unknown" and handler.signal == "verified":
            r.authn_signal = "present"
        elif r.authn_signal == "unknown" and handler.signal in ("none", "decode_only"):
            r.authn_signal = "absent"


def _flag_route(r: RouteCandidate, llm_sdk_declared: bool) -> None:
    """Set the suspect flags and relevance tags from the lifted signals."""
    is_graphql = r.framework == "graphql"
    gql_notes = set(r.notes or [])
    gql_object_access = "object-id argument" in gql_notes
    gql_sensitive = "sensitive-name signal" in gql_notes
    gql_mutation = (r.path or "").startswith("Mutation ")
    gql_subscription = (r.path or "").startswith("Subscription ")
    # Warning (not a finding): a state-changing or management route with no
    # detected auth guard looks like it SHOULD require authentication —
    # unless it is an auth-flow / public-probe endpoint (login, register,
    # captcha, health…) which is unauthenticated by design.
    if (
        r.authn_signal in ("unknown", "absent")
        and (r.method.upper() in _STATE_CHANGING or r.management_surface)
        and not _is_public_by_design(r.path)
    ):
        r.missing_auth_suspect = True
    # GraphQL SDL has no HTTP verb per operation. Treat unauthenticated
    # mutations/subscriptions and sensitive object lookups as review
    # candidates so the existing ARCH-AUTHN hypothesis covers GraphQL too.
    if (
        is_graphql
        and r.authn_signal == "unknown"
        and (
            (gql_mutation and not _is_public_by_design(r.path))
            or gql_subscription
            or (gql_object_access and gql_sensitive)
        )
    ):
        r.missing_auth_suspect = True
    # Advisory (not a finding): an AUTHENTICATED, object-addressing route
    # (path carries a resource id) with no detected role/ownership gate is
    # the canonical BOLA/IDOR primitive — a logged-in user swaps the id for
    # another tenant's record. Hypothesis, not assertion: the scan cannot
    # prove a gate is absent (unknown != absent), so this seeds an
    # investigate-class hypothesis, never a hard finding.
    if (
        r.authn_signal in _AUTHN_PRESENT
        and r.authz_signal not in _AUTHZ_PRESENT
        and (
            bool(_PATH_PARAM_RE.search((r.path or "").replace(UNKNOWN_PATH_PART, "")))
            or (is_graphql and gql_object_access and gql_sensitive)
        )
        and not _is_public_by_design(r.path)
    ):
        r.missing_authz_suspect = True
    # A detected guard outweighs the path name: a protected route is not public.
    if _is_public_by_design(r.path) and r.authn_signal not in _AUTHN_PRESENT:
        r.notes.append("public-by-design")
    elif (
        r.authn_signal in _AUTHN_PRESENT
        and r.authz_signal not in _AUTHZ_PRESENT
        and not r.operation_permission_present
        and (r.method.upper() in _STATE_CHANGING or r.management_surface)
    ):
        # Authentication alone says nothing about the permission for an operation.
        r.notes.append("authorization-review-required")
    # Display relevance (NOT a finding): reasons a route still merits an
    # individual §5 row even with zero linked findings. The renderer keeps
    # these out of the "N further entry points" collapse and shows the
    # reason as a review chip. Order is deterministic.
    tags: list[str] = []
    if _REGISTRATION_PATH_RE.search(r.path or "") or (
        is_graphql and re.search(r"(?i)\b(?:register|signup|sign-up)\b", r.path or "")
    ):
        tags.append("registration")
    if _AUTHFLOW_PATH_RE.search(r.path or "") or (is_graphql and _PUBLIC_OPERATION_NAME_RE.search(r.path or "")):
        tags.append("authentication")
    if r.management_surface:
        tags.append("management")
    if is_graphql and (gql_mutation or gql_subscription):
        tags.append("graphql-mutation")
    if is_graphql and gql_object_access and gql_sensitive:
        tags.append("graphql-object-access")
    if r.missing_auth_suspect:
        tags.append("missing-auth")
    if r.missing_authz_suspect:
        tags.append("missing-authz")
    if llm_sdk_declared and _LLM_PATH_RE.search(r.path or ""):
        tags.append("llm")
    r.relevance_tags = tags


_COMPOSED_FRAMEWORKS = {"express", "koa"}
#: Mount levels followed from a router to the application; deeper chains stay as written.
MAX_MOUNT_DEPTH = 8
#: Mount paths kept per route, so a router mounted at many levels cannot multiply without bound.
MAX_MOUNT_CONTEXTS = 16


def _join_paths(prefix: str, path: str) -> str:
    joined = "/".join(part.strip("/") for part in (prefix, path) if part.strip("/"))
    return "/" + joined


def _compose_js_routers(
    repo_root: Path, routes: list[RouteCandidate], resolver: HandlerResolver, *, text_files: set[str] | None = None
) -> list[RouteCandidate]:
    """Give routes of mounted Express/Koa routers their full path and their mounts' guards.

    `resolver.js_router_mounts` lists every `use` call that mounts a router and every
    call that hands one to a function registering routes on it (`users(router)`).
    A route's router is reached through mounts of its own object in the same
    file, else through mounts of its module from importing files; each path
    from the application object to the route yields one route with the joined
    prefix. A guard name in a mount's middlewares, or in an earlier covering
    `use` of the mounting object, lifts the signal as a same-file guard does.
    A router mounted nowhere keeps its path; a cycle or a chain deeper than
    `MAX_MOUNT_DEPTH` stops at the last mount followed.
    """
    incoming: dict[tuple[str, str | None], list[tuple[tuple[str, str], dict]]] = {}
    for src in _walk_sources(repo_root):
        if src.suffix.lower() not in _JS_EXTS:
            continue
        rel = src.relative_to(repo_root).as_posix()
        if rel in (text_files or ()):
            continue
        for mount in resolver.js_router_mounts(rel):
            target = (mount["target_file"], mount["target_obj"])
            incoming.setdefault(target, []).append(((rel, mount["obj"]), mount))

    def contexts(node: tuple[str, str], line: int, seen: frozenset) -> list[list[tuple[str, dict]]]:
        # A router handed to a function is known there by the parameter's name, only inside that function.
        own = [
            (parent, mount)
            for parent, mount in incoming.get(node) or []
            if not (lines := mount.get("target_lines")) or lines[0] <= line <= lines[1]
        ]
        edges = own or incoming.get((node[0], None)) or []
        if not edges or len(seen) >= MAX_MOUNT_DEPTH:
            return [[]]
        found = []
        for parent, mount in edges:
            if parent in seen:
                continue
            found.extend([*chain, (parent[0], mount)] for chain in contexts(parent, mount["line"], seen | {node}))
        return found or [[]]

    out: list[RouteCandidate] = []
    for route in routes:
        if route.framework not in _COMPOSED_FRAMEWORKS or not route.router_obj:
            out.append(route)
            continue
        found = contexts((route.handler_file, route.router_obj), route.handler_line, frozenset())
        chains = [c for c in found if c][:MAX_MOUNT_CONTEXTS]
        if not chains:
            out.append(route)
            continue
        for chain in chains:
            composed = copy.deepcopy(route)
            composed.local_path = route.path
            below = route.path
            hops = []
            # Innermost first: each hop's path is its own prefix joined to everything below it.
            for rel, mount in reversed(chain):
                below = _join_paths(mount["prefix"], below) if mount["prefix"] else below
                hops.append(
                    {"file": rel, "line": mount["line"], "offset": mount["offset"], "obj": mount["obj"], "path": below}
                )
            composed.mounts = list(reversed(hops))
            composed.path = below
            composed.management_surface = _detect_management_surface(below)
            for hop in composed.mounts:
                middleware = [*resolver.covering_use_middleware(hop), *_mount_record(resolver, hop)["middleware"]]
                authn, authz = _scan_auth_text(" , ".join(middleware))
                if composed.authn_signal == "unknown" and authn != "unknown":
                    composed.authn_signal = authn
                if composed.authz_signal == "unknown" and authz != "unknown":
                    composed.authz_signal = authz
            out.append(composed)
    return out


_PY_INCLUDE_RE = re.compile(r"\b(?P<obj>[A-Za-z_]\w*)\s*\.\s*include_router\s*(?P<open>\()")
_PY_PREFIX_ARG_RE = re.compile(r"\bprefix\s*=\s*(?P<expr>[^,)\n]+)")
_PY_FROM_IMPORT_RE = re.compile(
    r"^[ \t]*from\s+(?P<mod>\.*[\w.]*)\s+import\s+(?P<names>\([^)]*\)|[^\n]+)", re.MULTILINE
)
#: Python files read to resolve a prefix constant such as `settings.API_V1_STR`.
MAX_PREFIX_CONSTANT_FILES = 5000


class _FastAPIRouters:
    """FastAPI router objects, their own prefixes and the `include_router` calls between them."""

    def __init__(self, repo_root: Path, text_files: set[str]):
        self.root = repo_root
        self.texts: dict[str, str] = {}
        self.files = [
            p.relative_to(repo_root).as_posix()
            for p in _walk_sources(repo_root)
            if p.suffix.lower() == ".py" and p.relative_to(repo_root).as_posix() not in text_files
        ]
        self.known = set(self.files)
        self.constants: dict[str, str | None] = {}
        # (file, router object) -> (own prefix expression, router arguments, definition line)
        self.defined: dict[tuple[str, str], tuple[str | None, str, int]] = {}
        # child (file, object) -> [(parent (file, object), include prefix expression, include arguments, line)]
        self.incoming: dict[tuple[str, str], list[tuple[tuple[str, str], str | None, str, int]]] = {}
        for rel in self.files:
            text = self._text(rel)
            if "APIRouter" not in text and "FastAPI" not in text and "include_router" not in text:
                continue
            for m in _PY_ROUTER_DEF_RE.finditer(text):
                if m.group("kind") in {"FastAPI", "APIRouter"}:
                    args = text[m.end() : _closing_paren(text, m.start("open")) - 1]
                    prefix = _PY_PREFIX_ARG_RE.search(args) if m.group("kind") == "APIRouter" else None
                    line = text.count("\n", 0, m.start()) + 1
                    self.defined[(rel, m.group("obj"))] = (prefix.group("expr").strip() if prefix else None, args, line)
            for m in _PY_INCLUDE_RE.finditer(text):
                args = text[m.end() : _closing_paren(text, m.start("open")) - 1]
                child_expr = args.split(",", 1)[0].strip()
                child = self._target(rel, child_expr)
                if child is None:
                    continue
                prefix = _PY_PREFIX_ARG_RE.search(args)
                line = text.count("\n", 0, m.start()) + 1
                self.incoming.setdefault(child, []).append(
                    ((rel, m.group("obj")), prefix.group("expr").strip() if prefix else None, args, line)
                )

    def _text(self, rel: str) -> str:
        if rel not in self.texts:
            self.texts[rel] = _mask_comments("".join(_read_lines(self.root / rel)), "#")
        return self.texts[rel]

    def _module(self, rel: str, dotted: str) -> str | None:
        """The repository file of a module imported from `rel`, relative or absolute."""
        dots = len(dotted) - len(dotted.lstrip("."))
        parts = [p for p in dotted.lstrip(".").split(".") if p]
        here = Path(rel).parent
        if dots:
            for _ in range(dots - 1):
                here = here.parent
            bases = [here]
        else:
            bases = [Path(), Path("src"), *Path(rel).parents]
        for base in bases:
            for candidate in (base.joinpath(*parts).with_suffix(".py"), base.joinpath(*parts, "__init__.py")):
                if parts and candidate.as_posix() in self.known:
                    return candidate.as_posix()
        return None

    def _imported(self, rel: str, local: str) -> tuple[str, str | None] | None:
        """(file, attribute) a local name refers to: a submodule (attribute None) or a name in a module."""
        for m in _PY_FROM_IMPORT_RE.finditer(self._text(rel)):
            for item in m.group("names").strip("()").split(","):
                original, _, alias = item.strip().partition(" as ")
                if (alias.strip() or original.strip()) != local or not original.strip():
                    continue
                mod = m.group("mod")
                submodule = self._module(rel, f"{mod}.{original.strip()}" if mod.strip(".") else mod + original.strip())
                if submodule:
                    return submodule, None
                module = self._module(rel, mod)
                if module:
                    return module, original.strip()
        return None

    def _target(self, rel: str, expr: str) -> tuple[str, str] | None:
        """The router object an `include_router` argument names: `router`, `alias` or `module.router`."""
        if not re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?", expr):
            return None
        head, _, attr = expr.partition(".")
        if attr:
            found = self._imported(rel, head)
            return (found[0], attr) if found and found[1] is None else None
        if (rel, head) in self.defined:
            return rel, head
        found = self._imported(rel, head)
        return (found[0], found[1]) if found and found[1] else None

    def value(self, expr: str | None) -> str | None:
        """A literal prefix, or the single string literal the repository assigns to a constant name."""
        if expr is None:
            return ""
        literal = re.fullmatch(r"""[fbr]?(['"])([^'"{}]*)\1""", expr.strip())
        if literal:
            return literal.group(2)
        name = re.fullmatch(r"(?:[A-Za-z_]\w*\.)*(?P<name>[A-Za-z_]\w*)", expr.strip())
        if not name:
            return None
        key = name.group("name")
        if key not in self.constants:
            pattern = re.compile(rf"^[ \t]*{re.escape(key)}\s*(?::[^=\n]+)?=\s*(['\"])([^'\"{{}}\n]*)\1", re.MULTILINE)
            values = {
                m.group(2) for rel in self.files[:MAX_PREFIX_CONSTANT_FILES] for m in pattern.finditer(self._text(rel))
            }
            self.constants[key] = values.pop() if len(values) == 1 else None
        return self.constants[key]

    def contexts(self, node: tuple[str, str], seen: frozenset) -> list[list[tuple[str | None, str, tuple[str, str]]]]:
        """Each include chain from an application down to `node`, outermost first: (prefix, args, parent)."""
        edges = self.incoming.get(node) or []
        if not edges or len(seen) >= MAX_MOUNT_DEPTH:
            return [[]]
        found = []
        for parent, prefix, args, _line in edges:
            if parent in seen:
                continue
            found.extend([*chain, (prefix, args, parent)] for chain in self.contexts(parent, seen | {node}))
        return found or [[]]


def _fastapi_join(prefix: str, path: str) -> str:
    """FastAPI concatenates prefixes literally, so `/items` and `/` give `/items/`."""
    if not prefix.strip("/"):
        return path or prefix
    return prefix.rstrip("/") + "/" + path.lstrip("/") if path else prefix.rstrip("/")


def _compose_fastapi_routers(
    repo_root: Path, routes: list[RouteCandidate], *, text_files: set[str] | None = None
) -> list[RouteCandidate]:
    """Give routes of FastAPI routers the prefixes of their router and of every `include_router` above it.

    A router included at several places yields one route per place. A prefix that
    is neither a literal nor a constant the repository assigns exactly once leaves
    a note and lowers confidence instead of guessing.
    """
    fastapi = [r for r in routes if r.framework == "fastapi" and r.router_obj]
    if not fastapi:
        return routes
    graph = _FastAPIRouters(repo_root, text_files or set())
    out: list[RouteCandidate] = []
    for route in routes:
        node = (route.handler_file, route.router_obj or "")
        if route.framework != "fastapi" or node not in graph.defined:
            out.append(route)
            continue
        own_prefix = graph.defined[node][0]
        for chain in graph.contexts(node, frozenset())[:MAX_MOUNT_CONTEXTS]:
            composed = copy.deepcopy(route)
            # Each parent's own prefix sits above its include, the router's own prefix below them all.
            hops = [(graph.defined.get(parent, (None, "", 0))[0], prefix) for prefix, _args, parent in chain]
            path, unresolved = "", []
            for hop in hops:
                for expr in hop:
                    resolved = graph.value(expr)
                    if resolved is None:
                        unresolved.append(expr)
                    else:
                        path = _fastapi_join(path, resolved)
            resolved = graph.value(own_prefix)
            if resolved is None:
                unresolved.append(own_prefix)
            else:
                path = _fastapi_join(path, resolved)
            composed.path = _fastapi_join(path, route.path)
            composed.management_surface = _detect_management_surface(composed.path)
            if unresolved:
                composed.confidence = "low"
                composed.notes.append(("fastapi: router prefix unresolved: " + ", ".join(map(str, unresolved)))[:200])
            out.append(composed)
    return out


def _mount_record(resolver: HandlerResolver, hop: dict) -> dict:
    return next(m for m in resolver.js_router_mounts(hop["file"]) if m["offset"] == hop["offset"])


def _dedupe_routes(all_routes: list[RouteCandidate]) -> list[RouteCandidate]:
    """Drop repeated (method, path, handler_file, handler_line) routes, keeping the first."""
    seen_keys: set[tuple] = set()
    deduped: list[RouteCandidate] = []
    for r in all_routes:
        key = (r.method, r.path, r.handler_file, r.handler_line)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        deduped.append(r)
    return deduped


def _serialize_route(i: int, r: RouteCandidate) -> dict:
    """Emit one route dict with its `R-NNN` id in the contracted key order."""
    d = asdict(r)
    d["route_id"] = f"R-{i:03d}"
    ordered = {
        "route_id": d["route_id"],
        "method": d["method"],
        "path": d["path"],
        "framework": d["framework"],
        "handler_file": d["handler_file"],
        "handler_line": d["handler_line"],
        "authn_signal": d["authn_signal"],
        "authz_signal": d["authz_signal"],
        "management_surface": d["management_surface"],
        "missing_auth_suspect": d["missing_auth_suspect"],
        "missing_authz_suspect": d["missing_authz_suspect"],
        "relevance_tags": d["relevance_tags"],
        "notes": d["notes"],
        "confidence": d["confidence"],
    }
    if d["authn_handler_signal"]:
        ordered["authn_handler_signal"] = d["authn_handler_signal"]
        if d["authn_handler_scheme"]:
            ordered["authn_handler_scheme"] = d["authn_handler_scheme"]
        if d["authn_handler_scope"]:
            ordered["authn_handler_scope"] = d["authn_handler_scope"]
        if d["authn_handler_evidence"]:
            ordered["authn_handler_evidence"] = d["authn_handler_evidence"]
    if d["handler_module"]:
        ordered["handler_module"] = d["handler_module"]
        if d["handler_module_line"]:
            ordered["handler_module_line"] = d["handler_module_line"]
    if d["graphql"]:
        ordered["graphql"] = d["graphql"]
    if d["guard_lines"]:
        ordered["guard_lines"] = d["guard_lines"]
    if d["authentication_methods"]:
        ordered["authentication_methods"] = d["authentication_methods"]
    return ordered


def _coverage(
    routes_out: list[dict], frameworks_seen: set[str], unsupported: list[str], without_routes: Iterable[str] = ()
) -> dict:
    """Count frameworks, suspects, and authentication states over the emitted routes."""
    mgmt_count = sum(1 for r in routes_out if r["management_surface"])
    missing_auth_count = sum(1 for r in routes_out if r["missing_auth_suspect"])
    missing_authz_count = sum(1 for r in routes_out if r["missing_authz_suspect"])
    authenticated_count = sum(1 for r in routes_out if route_authenticated(r))
    authn_absent_count = sum(1 for r in routes_out if r["authn_signal"] == "absent")
    return {
        "frameworks_detected": sorted(frameworks_seen),
        "unsupported_route_files": unsupported,
        **({"frameworks_without_routes": sorted(without_routes)} if without_routes else {}),
        "route_count": len(routes_out),
        "management_surface_count": mgmt_count,
        "missing_auth_suspect_count": missing_auth_count,
        "missing_authz_suspect_count": missing_authz_count,
        # FE-14: only `absent` is proven unauthenticated; the rest is unknown.
        "authenticated_count": authenticated_count,
        "authn_absent_count": authn_absent_count,
        "authn_unknown_count": len(routes_out) - authenticated_count - authn_absent_count,
    }


def build_inventory(repo_root: Path) -> dict:
    """Extract routes, lift their auth signals from mounted guards and resolved handlers, and
    return the `.route-inventory.json` document with `R-NNN` ids and coverage counts.

    `missing_auth_suspect` and `missing_authz_suspect` are review flags, never findings.
    """
    llm_sdk_declared = _declares_llm_sdk(repo_root)
    all_routes: list[RouteCandidate] = []
    frameworks_seen: set[str] = set()
    unsupported: list[str] = []
    usage = classify_paths(repo_root, _walk_sources(repo_root, usage_evidence=True))

    _collect_routes(
        repo_root,
        all_routes,
        frameworks_seen,
        usage,
        unsupported,
    )
    _collect_connexion_routes(repo_root, all_routes, frameworks_seen, usage, unsupported)
    _collect_php_and_ruby_routes(repo_root, all_routes, frameworks_seen, unsupported)
    resolver = HandlerResolver(repo_root)
    _collect_declared_routes(repo_root, all_routes, frameworks_seen, usage, unsupported, resolver)
    _collect_graphql_operations(repo_root, all_routes, frameworks_seen, usage, unsupported, resolver)
    actuator = _actuator_routes(repo_root)
    if actuator:
        frameworks_seen.add("spring")
        all_routes.extend(actuator)

    # Apply prefix guards + compute the missing-auth advisory flag.
    all_routes = _compose_js_routers(
        repo_root,
        all_routes,
        resolver,
        text_files={file for file, role in usage.items() if role["kind"] in NOT_EXECUTED},
    )
    all_routes = _compose_fastapi_routers(
        repo_root,
        all_routes,
        text_files={file for file, role in usage.items() if role["kind"] in NOT_EXECUTED},
    )
    _resolve_spring_security(repo_root, all_routes)
    for r in all_routes:
        _lift_auth_signals(r, resolver)
        _flag_route(r, llm_sdk_declared)

    deduped = _dedupe_routes(all_routes)

    routes_out = []
    for i, r in enumerate(deduped, start=1):
        routes_out.append(_serialize_route(i, r))

    not_built = sorted(file for file, role in usage.items() if role["kind"] == "not-built")
    # A listed route file already names the gap.
    without_routes = [] if routes_out or unsupported else _frameworks_without_routes(repo_root)
    return {
        "version": 1,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repo_root": str(repo_root),
        "routes": routes_out,
        "coverage": _coverage(routes_out, frameworks_seen, sorted(set(unsupported)), without_routes),
        **({"not_built_files": not_built} if not_built else {}),
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="route_inventory.py", description=__doc__)
    p.add_argument("--repo-root", required=True, help="Repository root to scan.")
    p.add_argument("--output-dir", help="If provided, writes .route-inventory.json there.")
    p.add_argument("--stdout", action="store_true", help="Emit JSON to stdout.")
    args = p.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    if not repo_root.is_dir():
        print(f"analyzers/route_inventory.py: repo-root not found: {repo_root}", file=sys.stderr)
        return 1

    inventory = build_inventory(repo_root)

    if args.output_dir:
        out_dir = Path(args.output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / ".route-inventory.json"
        out_path.write_text(json.dumps(inventory, indent=2, sort_keys=False) + "\n", encoding="utf-8")
        if not args.stdout:
            print(str(out_path))

    if args.stdout or not args.output_dir:
        json.dump(inventory, sys.stdout, indent=2)
        sys.stdout.write("\n")

    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
