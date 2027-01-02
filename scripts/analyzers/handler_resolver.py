"""Resolve a route's handler chain to code and classify its authentication.

A route inventory sees where a route is registered; a handler usually proves
authentication inside its own body (a session-store lookup keyed by a cookie, a
token verification, a rejecting branch). This module follows every element that
runs for a route - the registration's arguments and, for call-registered
routes, the middlewares mounted on the same application object before it - to
its definition and classifies the resolved code:

- ``verified``    a credential is read, checked against a verifier or session
                  store, and a rejecting branch follows within a few lines,
                  or a supported bounded password, API-key or OTP check rejects
                  a mismatch;
- ``decode_only`` a token is decoded without signature verification;
- ``none``        every element resolved, none reads a credential (or only as a
                  pass-through loader, below), and the application object is
                  created in the registration file, so no unseen global
                  middleware can authenticate the route;
- ``unresolved``  anything else: an element that cannot be followed (unknown
                  package, dynamic dispatch, a conditional guard, a missing
                  definition), a credential read without a check, or a router
                  whose mounting context lies in another file and was not
                  composed (``js_router_mounts``; route_inventory passes the
                  composed mounts, whose middlewares then run first).

A JavaScript middleware that reads or decodes a credential but can never stop
the request is a pass-through loader (an identity cache, a challenge or audit
hook) and authenticates nothing: it calls only an argument-less ``next()``,
writes no response, throws nothing, and verifies only through a callback, so a
failed verification cannot reject. Any response call, ``throw``, ``next(arg)``
or synchronous verify keeps the element unresolved, because the request may
end there.

Resolution covers JavaScript/TypeScript call registrations (same-file
definitions, ES imports and ``require`` of repository modules, factory calls,
objects created by a package call, one level of same-file helpers) and
decorated Python handlers including FastAPI ``Depends(...)``/``Security(...)``
targets. For Connexion, the inventory already names the function, and the chain
is never complete, because its security handlers and middlewares run before it.
A call of a known authentication middleware package
(``_AUTHENTICATING_PACKAGES``), or of a guard method of an object its class
creates, counts as ``verified`` when its inline options keep rejection on;
``passport.authenticate(name)`` does so through the one strategy registered
under that name (``_PASSPORT_STRATEGIES``). NestJS handlers report ``verified``/``decode_only`` only, because
class and global guards stay invisible. Other stacks return no signal. Comments
never count, only a function's own body counts, and test files are never used
as definitions. ``analyzers/route_inventory.py`` records the signal and
``analyzers/authz_confirm.py`` reads handler bodies through the same resolver.
"""

from __future__ import annotations

# Direct CLI execution must resolve the same packages as imports from scripts/.
import sys as _sys
from pathlib import Path as _Path

if not __package__:
    _sys.path.insert(0, str(_Path(__file__).resolve().parents[1]))


import ast
import re
import warnings
from dataclasses import dataclass, field, replace
from pathlib import Path

from shared._path_guard import is_safe_to_read

from analyzers.source_route import FRAMEWORKS as SOURCE_FRAMEWORKS

SIGNALS = ("verified", "decode_only", "none", "unresolved")
DECODE_ONLY_SCOPE = "token decoded without signature verification"

_JS_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
_CALL_FRAMEWORKS = {"express", "koa", "fastify", "hapi"}
_PY_FRAMEWORKS = {"fastapi", "flask", "connexion"}
_JS_INLINE_RE = re.compile(r"=>|\bfunction\b")
RESOLVED_FRAMEWORKS = frozenset(_CALL_FRAMEWORKS | _PY_FRAMEWORKS | {"nestjs"})
_MAX_FILE_BYTES = 1_000_000
_MAX_EVIDENCE = 8
_REJECT_WINDOW = 8

# Middleware packages that never read a credential: body parsing, uploads,
# compression, CORS, security headers, logging, metrics, rate limiting,
# localisation, static files, robots and error pages. Any other package that
# _AUTHENTICATING_PACKAGES does not list is unresolved, because it may authenticate.
_NON_CREDENTIAL_PACKAGES = frozenset(
    {
        "body-parser",
        "compression",
        "connect-timeout",
        "cookie-parser",
        "cors",
        "errorhandler",
        "express",
        "express-prom-bundle",
        "express-rate-limit",
        "express-robots-txt",
        "express-validator",
        "feature-policy",
        "helmet",
        "hpp",
        "i18n",
        "method-override",
        "morgan",
        "multer",
        "pino-http",
        "prom-client",
        "response-time",
        "serve-favicon",
        "serve-index",
        "serve-static",
    }
)


@dataclass(frozen=True)
class _PackageGuard:
    """A call of an authentication middleware package that rejects requests without a valid credential.

    ``evidence`` is the repository line that calls the package, set once the
    call's options are seen to keep rejection on; until then the guard only
    names the package's scheme and the option that would turn rejection off.
    """

    scheme: str
    members: frozenset[str] | None
    disabled: re.Pattern | None
    evidence: tuple[str, int] | None = None


# Middleware packages whose call rejects a request without a valid credential
# by default: (scheme, exported members that do so or None for any, option that
# turns rejection off). Members of an object the package's class creates
# (`new Keycloak(...).protect()`) count like exported members. Session loaders
# such as express-session are absent: they do not reject on their own. Passport
# rejects through the strategy a route names (`_PASSPORT_STRATEGIES`).
_AUTHENTICATING_PACKAGES = {
    "express-jwt": (_PackageGuard("bearer", None, re.compile(r"\bcredentialsRequired\s*:\s*false\b")),),
    "koa-jwt": (_PackageGuard("bearer", None, re.compile(r"\bpassthrough\s*:\s*true\b")),),
    "express-oauth2-jwt-bearer": (
        _PackageGuard("bearer", frozenset({"auth"}), re.compile(r"\bauthRequired\s*:\s*false\b")),
    ),
    "express-basic-auth": (_PackageGuard("basic", None, None),),
    # An OpenID Connect relying party keeps the signed-in user in its session cookie.
    "express-openid-connect": (
        _PackageGuard("cookie", frozenset({"auth"}), re.compile(r"\bauthRequired\s*:\s*false\b")),
        _PackageGuard("cookie", frozenset({"requiresAuth"}), None),
    ),
    # The adapter accepts the provider's access token from its session or the Authorization header.
    "keycloak-connect": (_PackageGuard("bearer", frozenset({"protect", "enforcer"}), None),),
}

# Passport strategy classes: package -> {exported class, or None for the module itself: (default name, scheme)}.
# `passport.authenticate(name)` rejects a request its strategy does not authenticate. A sign-in strategy
# (OAuth 2.0, OpenID Connect, SAML) answers by running the provider's sign-in instead.
_PASSPORT_STRATEGIES = {
    "passport-jwt": {"Strategy": ("jwt", "bearer")},
    "passport-http-bearer": {None: ("bearer", "bearer"), "Strategy": ("bearer", "bearer")},
    "passport-azure-ad": {
        "BearerStrategy": ("oauth-bearer", "bearer"),
        "OIDCStrategy": ("azuread-openidconnect", "oidc"),
    },
    "passport-headerapikey": {None: ("headerapikey", "api-key"), "HeaderAPIKeyStrategy": ("headerapikey", "api-key")},
    "passport-http": {"BasicStrategy": ("basic", "basic"), "DigestStrategy": ("digest", "other")},
    "passport-local": {None: ("local", "password"), "Strategy": ("local", "password")},
    "passport-openidconnect": {None: ("openidconnect", "oidc"), "Strategy": ("openidconnect", "oidc")},
    "openid-client": {"Strategy": ("oidc", "oidc")},
    "openid-client/passport": {"Strategy": (None, "oidc")},
    "passport-oauth2": {None: ("oauth2", "oauth2"), "Strategy": ("oauth2", "oauth2")},
    "passport-saml": {"Strategy": ("saml", "saml"), "MultiSamlStrategy": ("saml", "saml")},
    "@node-saml/passport-saml": {"Strategy": ("saml", "saml"), "MultiSamlStrategy": ("saml", "saml")},
}
# Provider-specific OAuth 2.0 strategies (`passport-google-oauth20`) default to the provider's name.
_PASSPORT_OAUTH_PACKAGE_RE = re.compile(r"passport-([a-z0-9]+)-oauth\d*")
_PASSPORT_USE_RE = re.compile(
    r"(?<![\w$.])(?P<obj>[\w$]+)\s*\.\s*use\s*\(\s*(?:(?P<q>['\"`])(?P<name>[\w.-]+)(?P=q)\s*,\s*)?"
    r"new\s+(?P<ctor>[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)\s*\("
)
_MAX_STRATEGY_FILES = 5000
# What a sign-in or password check proves, in place of the generic credential wording.
_SCHEME_SCOPES = {
    "oidc": "the route signs the user in through the identity provider's OpenID Connect flow",
    "oauth2": "the route signs the user in through the identity provider's OAuth 2.0 flow",
    "saml": "the route signs the user in through the identity provider's SAML flow",
    "password": "the handler checks the supplied password and rejects the request without a valid one",
}
_JS_NEW_RE = re.compile(r"=\s*new\s+([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\(")


def _package_name(source: str) -> str:
    """The package an import specifier names (`@scope/name/sub` -> `@scope/name`)."""
    return "/".join(source.split("/")[:2]) if source.startswith("@") else source.split("/")[0]


def _package_guard(package: str, member: str, *, instance: bool = False) -> _PackageGuard | None:
    """The guard a package member's call is; an instance method needs an explicitly listed member."""
    return next(
        (
            g
            for g in _AUTHENTICATING_PACKAGES.get(package, ())
            if (g.members is None and not instance) or (g.members is not None and member in g.members)
        ),
        None,
    )


_JS_INLINE_OPTIONS_RE = re.compile(r"[\s(]*\{.*\}[\s)]*(?:as\s+[\w$.<>]+\s*)?", re.DOTALL)
_JS_APP_FACTORY_RE = re.compile(
    r"=\s*(?:express|fastify|restify\.createServer)\s*\(|=\s*new\s+Koa\s*\(|Hapi\.server\s*\("
)
_PY_APP_FACTORY_RE = re.compile(r"=\s*(?:FastAPI|Flask)\s*\(")
_JS_USE_CALL_RE = re.compile(r"\b(?P<obj>[\w$]+)\s*\.\s*use\s*\(")
#: A router a module exports or a factory returns names itself as one.
_JS_ROUTER_NAME_RE = re.compile(r"(?i)router|routes")
_PY_GLOBAL_HOOK_RE = re.compile(r"\bbefore_request\b|\badd_middleware\s*\(|\bmiddleware\s*\(\s*['\"]http")

_TEST_PATH_RE = re.compile(r"(?:^|/)(?:tests?|__tests__|spec)(?:/|$)|(?:^|/)test_[^/]*\.py$|\.(?:spec|test)\.[jt]sx?$")

# --- JavaScript / TypeScript signals -----------------------------------------
# `?.` (optional chaining) reads a member exactly like `.`.
_JS_CREDENTIAL_RE = re.compile(
    r"\breq(?:uest)?\s*\??\.\s*(?:signed)?[cC]ookies\s*(?:\??\.\s*|(?:\?\.)?\[\s*['\"`])"
    r"(?:token|jwt|session\w*|sid|auth\w*|access\w*|id_?token|connect\.sid)\b"
    r"|\bheaders\s*(?:\??\.\s*authorization\b|(?:\?\.)?\[\s*['\"`]authorization['\"`])"
    r"|\??\.get\(\s*['\"`]authorization['\"`]"
    r"|\b[\w$]*(?:jwt|Jwt|JWT|[tT]oken)[\w$]*\s*\(\s*req(?:uest)?\b"
    r"|\breq(?:uest)?\s*\??\.\s*(?:user|session|auth)\b"
    r"|\bisAuthenticated\s*\("
    # A token field read from the body or query (`req.body.tmpToken`,
    # `const { tmpToken } = req.body`). CSRF and captcha tokens are not credentials.
    r"|\breq(?:uest)?\s*\??\.\s*(?:body|query)\s*\??\.\s*(?![\w$]*(?i:csrf|xsrf|captcha))[\w$]*[tT]oken\b"
    r"|\{[^{}]*\b(?![\w$]*(?i:csrf|xsrf|captcha))[\w$]*[tT]oken\b[^{}]*\}\s*=\s*req(?:uest)?\s*\??\.\s*(?:body|query)\b"
    r"|\breq(?:uest)?\.(?:headers\s*\[\s*['\"]x-api-key['\"]\s*\]|(?:get|header)\(\s*['\"]x-api-key['\"]\s*\))"
)
# Password input alone cannot qualify the generic token-verifier heuristic.
_JS_PASSWORD_INPUT_RE = re.compile(r"\breq\.body\.password\b|\{[^{}]*\bpassword\b[^{}]*\}\s*=\s*req\.body\b")
_JS_VERIFY_RE = re.compile(
    r"(?:\.|\b)verify(?:Token|Jwt|JWT|IdToken|AccessToken|Signature|Session|Credentials)?\s*\("
    r"|\bjwtVerify\s*\("
    r"|\.get\(\s*req(?:uest)?\s*\??\.\s*(?:signed)?(?:[cC]ookies|headers)\b"
    r"|\bisAuthenticated\s*\(\s*\)"
    r"|\bgetServerSession\s*\("
    r"|\bif\s*\(\s*!\s*req(?:uest)?\s*\??\.\s*(?:user|session)\b"
)
_JS_DECODE_RE = re.compile(
    r"\b(?:jwt|jws|jose)\s*\.\s*decode\w*\s*\(|\bjwt_?[dD]ecode\s*\(|\.decode\w*\s*\(\s*[\w$.]*(?:[tT]oken|jwt|JWT)"
)
_JS_REJECT_RE = re.compile(
    r"\.status\(\s*40[13]\s*\)|\bsendStatus\(\s*40[13]\s*\)|\bnext\(\s*new\s+\w*Error\b"
    r"|\bthrow\s+new\s+\w*(?:Unauthori[sz]ed|Forbidden|Auth\w*)\w*|\bUnauthori[sz]ed\w*\s*\("
    r"|\.redirect\(\s*['\"`][^'\"`]*login"
)
# What lets a middleware end or reject the request; its absence makes a credential read pass-through.
_JS_REQUEST_END_RE = re.compile(
    r"\b(?:res|response|reply|ctx)\s*\.\s*(?:status|sendStatus|send|json|end|redirect|render|sendFile|code|body)\b"
    r"|\bthrow\b|\bnext\s*\(\s*[^)\s]"
)
_JS_BARE_NEXT_RE = re.compile(r"\bnext\s*\(\s*\)")
# One method call of a route chain, `app.route(path).get(...)`, after comments or line breaks. Each character has
# one way to match, so a long run of blanks before something other than a call cannot backtrack exponentially.
_JS_CHAIN_CALL_RE = re.compile(
    r"(?:\s|//[^\n]*|/\*(?:[^*]|\*(?!/))*\*/)*\.\s*(?P<verb>get|post|put|patch|delete|head|options|all)\s*\(",
    re.IGNORECASE,
)
_JS_CALLBACK_RE = re.compile(r"=>|\bfunction\b")
_JS_IMPORT_RE = re.compile(
    r"\bimport\s+(?:type\s+)?(?:(?P<default>[\w$]+)\s*,?\s*)?"
    r"(?:\{(?P<named>[^}]*)\}|\*\s+as\s+(?P<ns>[\w$]+))?\s*from\s*['\"](?P<src>[^'\"]+)['\"]"
)
_JS_REQUIRE_RE = re.compile(
    r"\b(?:const|let|var)\s+(?:(?P<name>[\w$]+)|\{(?P<named>[^}]*)\})\s*=\s*"
    r"require\(\s*['\"](?P<src>[^'\"]+)['\"]\s*\)"
)
_JS_CALLEE_RE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\(")
_JS_REQUEST_CALL_RE = re.compile(
    r"(?<![\w$.])([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\(\s*req(?:uest)?\s*[,)]"
)
_JS_PATH_RE = re.compile(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$")
_JS_FUNCTION_START_RE = re.compile(r"^(?:async\s+)?(?:function\b|\(|[\w$]+\s*=>)")
_JS_STRING_RE = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|`(?:[^`\\]|\\.)*`")

# --- Python signals ----------------------------------------------------------
_PY_CREDENTIAL_RE = re.compile(
    r"(?i)\bauthorization\b|\bOAuth2PasswordBearer\b|\bHTTPBearer\b|\bAPIKey\w*\b|\brequest\.cookies\b"
    r"|\btoken\b|\bsession\b|\bcurrent_user\b|\brequest\.user\b"
)
_PY_VERIFY_RE = re.compile(
    r"\bjwt\.decode\s*\((?![^)]*(?:verify_signature['\"]?\s*:\s*False|verify\s*=\s*False))"
    r"|\bverify\w*\s*\(|\brequest\.user\.is_authenticated\b|\bsession(?:\.get\(|\[)\s*['\"]user"
)
_PY_DECODE_RE = re.compile(r"\bjwt\.decode\s*\(|\bget_unverified_\w+\s*\(")
_PY_REJECT_RE = re.compile(
    r"\bHTTPException\([^)]*40[13]|\bstatus\.HTTP_40[13]\w*|\babort\(\s*40[13]"
    r"|\braise\s+\w*(?:Unauthori[sz]ed|Forbidden|Authentication|Permission)\w*|\breturn\b[^\n]*\b40[13]\b"
)
_PY_DEPENDS_RE = re.compile(r"\b(?:Depends|Security)\(\s*([A-Za-z_][\w.]*)")
_PY_ROUTE_DECORATOR_RE = re.compile(
    r"^\s*@\w+(?:\.\w+)*\.(?:get|post|put|patch|delete|head|options|route|api_route)\s*\("
)
_PY_IMPORT_RE = re.compile(r"^\s*from\s+(?P<mod>[\w.]+)\s+import\s+(?P<names>[^\n#]+)", re.MULTILINE)

Body = tuple[str, int, str]


@dataclass
class HandlerSignal:
    signal: str
    scheme: str | None = None
    evidence: list[dict] = field(default_factory=list)
    bodies: list[Body] = field(default_factory=list)
    description: str | None = None

    def scope(self) -> str:
        if self.signal == "verified":
            if self.description:
                return self.description
            return _SCHEME_SCOPES.get(
                self.scheme, f"the handler checks a {self.scheme} credential and rejects the request without it"
            )
        if self.signal == "decode_only":
            return DECODE_ONLY_SCOPE
        return "no credential check in the resolved handler chain"


def _skip_string(text: str, i: int) -> int:
    quote, i = text[i], i + 1
    while i < len(text) and text[i] != quote:
        i += 2 if text[i] == "\\" else 1
    return i + 1


#: Handler factories nest a few arrows at most; the cap bounds a pathological chain.
_MAX_CURRIED_ARROWS = 4


def _is_arrow(text: str, start: int) -> bool:
    """Whether an arrow function starts at `start`."""
    rest = text[start:]
    params = start + len(re.match(r"(?:async\s+)?", rest).group(0))
    return bool(_JS_FUNCTION_START_RE.match(rest)) and "=>" in rest.split("\n", 1)[0] + (
        text[params : _matching(text, params)] if text.startswith("(", params) else ""
    )


def _strip_js_comments(text: str) -> str:
    """Blank comments while keeping offsets and line numbers."""
    out, i = list(text), 0
    while i < len(text):
        if text[i] in "'\"`":
            i = _skip_string(text, i)
        elif text.startswith("//", i):
            end = text.find("\n", i)
            end = len(text) if end < 0 else end
            out[i:end] = " " * (end - i)
            i = end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = len(text) if end < 0 else end + 2
            out[i:end] = [c if c == "\n" else " " for c in text[i:end]]
            i = end
        else:
            i += 1
    return "".join(out)


def _matching(text: str, i: int) -> int:
    """Index just past the bracket that closes the one at `i`; strings do not count."""
    depth = 0
    while i < len(text):
        if text[i] in "'\"`":
            i = _skip_string(text, i)
            continue
        if text[i] in "([{":
            depth += 1
        elif text[i] in ")]}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(text)


def _split_args(text: str) -> list[str]:
    args, depth, start, i = [], 0, 0, 0
    while i < len(text):
        if text[i] in "'\"`":
            i = _skip_string(text, i)
            continue
        if text[i] in "([{":
            depth += 1
        elif text[i] in ")]}":
            depth -= 1
        elif text[i] == "," and depth == 0:
            args.append(text[start:i].strip())
            start = i + 1
        i += 1
    return [a for a in [*args, text[start:].strip()] if a]


#: A member at the start of an object literal or class body entry: `show(`, `show:`, `show =`, quoted or with modifiers.
_JS_MEMBER_RE = re.compile(
    r"(?:(?:static|async|public|private|protected|readonly|override)\s+(?=[\w$'\"*]))*\*?\s*"
    r"(?P<quote>['\"]?)(?P<name>[A-Za-z_$][\w$]*)(?P=quote)\s*(?:<[^<>()]*>\s*)?(?P<kind>\(|:|=(?![=>]))"
)
_JS_FIELD_TYPE_RE = re.compile(r"\s*[\w$.<>\[\], |]+=(?![=>])")


def _js_members(text: str, opening: int, *, in_class: bool):
    """The members written directly in the object literal or class body whose bracket is at `opening`.

    Each is a match of ``_JS_MEMBER_RE``, or for a class field with a type the match that ends at its value.
    """
    end, i, fresh = _matching(text, opening) - 1, opening + 1, True
    while i < end:
        if text[i].isspace() or text[i] in ",;":
            # An object separates its members by commas; in a class a line or a body ends one.
            fresh = fresh or text[i] in ",;" or (in_class and text[i] == "\n")
            i += 1
            continue
        m = _JS_MEMBER_RE.match(text, i, end) if fresh else None
        if m:
            fresh = False
            i = m.end()
            if m.group("kind") == "(":
                yield m
                i = _matching(text, m.end() - 1)
            elif not in_class or m.group("kind") == "=":
                yield m
            elif typed := _JS_FIELD_TYPE_RE.match(text, m.end(), end):
                yield _TypedField(m, typed.end())
                i = typed.end()
            continue
        fresh = False
        if text[i] in "'\"`":
            i = _skip_string(text, i)
        elif text[i] in "([{":
            closed = text[i] == "{"
            i = _matching(text, i)
            fresh = in_class and closed
        else:
            i += 1


class _TypedField:
    """A class field with a type (`show: Handler = async …`) in the shape of a member match."""

    def __init__(self, match: re.Match, value: int) -> None:
        self._match, self._value = match, value

    def group(self, name: str):
        return "=" if name == "kind" else self._match.group(name)

    def start(self) -> int:
        return self._match.start()

    def end(self) -> int:
        return self._value


def _js_chain_calls(text: str):
    """The method calls of each `router.route(path)` chain."""
    for call in re.finditer(r"\b[\w$]+\s*\.\s*route\s*\(", text):
        at = _matching(text, call.end() - 1)
        while step := _JS_CHAIN_CALL_RE.match(text, at):
            yield step
            at = _matching(text, step.end() - 1)


#: Calls that receive the application object without adding middleware to it.
_JS_SERVER_CALL_RE = re.compile(r"(?:createServer|createSecureServer|listen|serverless)$")


def _hands_out(text: str, obj: str, followed: frozenset[int] = frozenset()) -> bool:
    """Whether `obj` is passed to a call that could install middleware unseen (`installSecurity(app)`).

    `followed` holds the opening brackets of calls whose function was read instead.
    """
    for m in re.finditer(rf"([\w$.]+|\))\s*\((?=[^()]*\b{re.escape(obj)}\b)([^()]*)\)", text):
        callee, args = m.group(1), m.group(2)
        # A parameter list (`function users(router)`) declares the name, it passes nothing on.
        if m.start(2) - 1 in followed or re.search(r"\bfunction\s*\*?\s*(?:[\w$]+\s*)?$", text[: m.start(2) - 1][-80:]):
            continue
        if re.search(rf"(?:^|,)\s*{re.escape(obj)}\s*(?:,|$)", args) and not _JS_SERVER_CALL_RE.search(callee):
            return True
    return False


#: A call that may hand a router to a function of the repository: `users(router)`,
#: `routes.register(app)` or `require('./users')(app)`.
_JS_HANDOVER_RE = re.compile(
    r"(?<![\w$.])(?:require\s*\(\s*['\"](?P<src>\.[^'\"]*)['\"]\s*\)|(?P<name>[A-Za-z_$][\w$]*))"
    r"(?:\s*\.\s*(?P<member>[A-Za-z_$][\w$]*))?\s*(?P<open>\()"
)
_JS_IDENTIFIER_RE = re.compile(r"[A-Za-z_$][\w$]*")
_JS_FUNCTION_HEAD_RE = re.compile(r"(?:async\s+)?(?:function\s*\*?\s*[\w$]*\s*(?=\()|(?=\()|(?P<bare>[\w$]+)\s*=>)")


#: TypeScript resolves a `.js` specifier to the `.ts` source it compiles from (ESM/NodeNext).
_TS_SOURCE_OF = {".js": (".ts", ".tsx"), ".jsx": (".tsx",), ".mjs": (".mts",), ".cjs": (".cts",)}


def js_module_candidates(base: str) -> list[str]:
    """Repository paths a relative specifier joined to its folder may name, most specific first."""
    stem, dot, ext = base.rpartition(".")
    sources = [f"{stem}{alt}" for alt in _TS_SOURCE_OF.get(f".{ext}", ())] if dot and "/" not in ext else []
    return [
        base,
        *sources,
        *(base + suffix for suffix in _JS_EXTS),
        *(f"{base}/index{suffix}" for suffix in _JS_EXTS),
    ]


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _line_offset(text: str, line: int) -> int:
    return sum(len(row) + 1 for row in text.split("\n")[: line - 1])


def _indented_block(lines: list[str], start: int) -> int:
    base = len(lines[start]) - len(lines[start].lstrip())
    end = start + 1
    while end < len(lines) and (not lines[end].strip() or len(lines[end]) - len(lines[end].lstrip()) > base):
        end += 1
    return end


def _returned_package_call(code: str, imports: dict[str, tuple[str, str]]) -> str | None:
    """Callee of a factory that only returns a package call (`() => pkg(...)`); its result is that package's code."""
    arrow = code.find("=>")
    if 0 <= arrow < (code.find("{") if "{" in code else len(code)):
        m = re.match(r"\s*(?:await\s+)?([A-Za-z_$][\w$.]*)\s*\(", code[arrow + 2 :])
    else:
        m = re.match(r"\s*return\s+(?:await\s+)?([A-Za-z_$][\w$.]*)\s*\(", code[code.find("{") + 1 :])
    root = m.group(1).split(".")[0] if m else ""
    return m.group(1) if m and root in imports and not imports[root][0].startswith(".") else None


def _rejecting_call(code: str, callee: str, guard: _PackageGuard) -> bool:
    """`code` calls `callee` with inline options that keep the package's rejection on.

    Options passed by name could hold the disabling option unseen, so only an
    inline object literal counts. A guard without such an option rejects
    whatever its arguments are.
    """
    m = re.search(rf"(?<![\w$]){re.escape(callee)}\s*\(", code)
    if not m:
        return False
    if guard.disabled is None:
        return True
    args = code[m.end() : _matching(code, m.end() - 1) - 1]
    return bool(_JS_INLINE_OPTIONS_RE.fullmatch(args)) and not guard.disabled.search(args)


def direct_imports(path: str, text: str, exists) -> list[str]:
    """Repository files `path` imports directly, resolved against a file set (MR-19).

    `exists(candidate)` tells whether a repository-relative file is admitted.
    JavaScript/TypeScript relative ``import``/``require`` and Python relative
    or root-anchored ``from … import`` resolve; packages and unresolved
    specifiers are dropped. The importing file never names itself.
    """
    import posixpath

    found: list[str] = []
    folder = posixpath.dirname(path)
    if path.endswith(_JS_EXTS):
        stripped = _strip_js_comments(text)
        sources = [m.group("src") for m in _JS_IMPORT_RE.finditer(stripped)]
        sources += [m.group("src") for m in _JS_REQUIRE_RE.finditer(stripped)]
        for src in sources:
            if not src.startswith("."):
                continue
            base = posixpath.normpath(posixpath.join(folder, src))
            hit = next((c for c in js_module_candidates(base) if exists(c)), None)
            if hit and hit != path and hit not in found:
                found.append(hit)
    elif path.endswith(".py"):
        for m in _PY_IMPORT_RE.finditer(text):
            module = m.group("mod")
            dots = len(module) - len(module.lstrip("."))
            parts = [p for p in module.lstrip(".").split(".") if p]
            if dots:
                base = folder
                for _ in range(dots - 1):
                    base = posixpath.dirname(base)
                roots = [base]
            else:
                roots = ["", "src"]
            for root in roots:
                stem = posixpath.join(root, *parts) if parts else root
                hit = next(
                    (c for c in (stem + ".py", posixpath.join(stem, "__init__.py")) if parts and exists(c)), None
                )
                if hit and hit != path and hit not in found:
                    found.append(hit)
                    break
    return found


def _scheme(text: str) -> str:
    # A server-side session (express-session and alike) is keyed by its cookie.
    if re.search(r"(?i)cookies|\breq(?:uest)?\s*\??\.\s*session\b", text):
        return "cookie"
    if re.search(r"(?i)x-api-key", text):
        return "api-key"
    if re.search(r"(?i)authorization|bearer|jwt|token|verify", text):
        return "bearer"
    return "other"


class HandlerResolver:
    """Per-repository resolver with file and import caches."""

    def __init__(self, repo_root: Path) -> None:
        self.root = Path(repo_root).resolve()
        self._texts: dict[str, str | None] = {}
        self._imports: dict[str, dict[str, tuple[str, str]]] = {}
        self._mounts: dict[str, list[dict]] = {}
        self._functions: dict[str, dict[int, ast.FunctionDef | ast.AsyncFunctionDef]] = {}
        self._strategies: dict[str, set[tuple[str, tuple[str, int]]]] | None = None

    def _text(self, rel: str) -> str | None:
        if rel not in self._texts:
            path = self.root / rel
            text = None
            try:
                readable = path.is_file() and is_safe_to_read(path, self.root)
                if readable and path.stat().st_size <= _MAX_FILE_BYTES:
                    raw = path.read_text(encoding="utf-8", errors="replace")
                    text = _strip_js_comments(raw) if path.suffix.lower() in _JS_EXTS else raw
            except OSError:
                text = None
            self._texts[rel] = text
        return self._texts[rel]

    def _repo_file(self, candidate: Path) -> str | None:
        try:
            rel = candidate.resolve().relative_to(self.root).as_posix()
        except (OSError, ValueError):
            return None
        return rel if candidate.is_file() and not _TEST_PATH_RE.search(rel) else None

    # -- JavaScript / TypeScript --------------------------------------------
    def _module(self, from_rel: str, src: str) -> str | None:
        base = (self.root / from_rel).parent / src
        for candidate in js_module_candidates(base.as_posix()):
            found = self._repo_file(Path(candidate))
            if found:
                return found
        return None

    def _js_imports(self, rel: str) -> dict[str, tuple[str, str]]:
        """Local name → (source, exported name, or '*' for a namespace or default binding)."""
        if rel not in self._imports:
            table: dict[str, tuple[str, str]] = {}
            text = self._text(rel) or ""
            for m in _JS_IMPORT_RE.finditer(text):
                for local in (m.group("default"), m.group("ns")):
                    if local:
                        table[local] = (m.group("src"), "*")
                for part in (m.group("named") or "").split(","):
                    names = part.replace("type ", "").split(" as ")
                    if names[0].strip():
                        table[names[-1].strip()] = (m.group("src"), names[0].strip())
            for m in _JS_REQUIRE_RE.finditer(text):
                if m.group("name"):
                    table[m.group("name")] = (m.group("src"), "*")
                for part in (m.group("named") or "").split(","):
                    names = part.split(":")
                    if names[0].strip():
                        table[names[-1].strip()] = (m.group("src"), names[0].strip())
            self._imports[rel] = table
        return self._imports[rel]

    def _js_definition(self, rel: str, name: str) -> tuple[int, str, str | None] | None:
        """(line, code, initializer callee) of a top-level JS definition of `name`."""
        text = self._text(rel)
        if text is None:
            return None
        anonymous = ""
        if name == "default":
            m = re.search(r"^[ \t]*export\s+default\s+(?:async\s+)?(?:function\s*\*?\s*)?([\w$]+)", text, re.MULTILINE)
            if m and m.group(1) != "function" and not _is_arrow(text, m.start(1)):
                return self._js_definition(rel, m.group(1))
            # `export default () => handler` and `export default function (req, res) {…}`
            # define the export in place; the bodies below read them like a const initializer.
            anonymous = r"|^[ \t]*export\s+default(?P<anon>)(?=\s+(?:async\s+)?(?:function\s*\*?\s*\(|\(|[\w$]+\s*=>))"
        n = re.escape(name)
        m = re.search(
            rf"^[ \t]*(?:export\s+)?(?:async\s+)?function\s*\*?\s*{n}\s*(?P<params>\()"
            rf"|^[ \t]*(?:export\s+)?(?:const|let|var)\s+{n}\s*(?::[^=\n]+)?=(?P<init>)"
            rf"|^[ \t]*(?:module\.)?exports\.{n}\s*=(?P<exp>)" + anonymous,
            text,
            re.MULTILINE,
        )
        if not m:
            return None
        line = _line_of(text, m.start())
        if m.group("params") is not None:
            brace = text.find("{", _matching(text, m.start("params")))
            return (line, text[m.start() : _matching(text, brace)], None) if brace >= 0 else None
        return self._js_value(rel, text, m.start(), m.end())

    def _js_value(self, rel: str, text: str, head: int, start: int) -> tuple[int, str, str | None]:
        """(line, code, initializer callee) of the value at `start` that the declaration at `head` names."""
        line = _line_of(text, head)
        while start < len(text) and text[start] in " \t\n":
            start += 1
        rest = text[start:]
        if _is_arrow(text, start):
            # A factory returns the handler (`() => async (req, res) => {…}`): follow
            # each returned arrow to the block body instead of stopping at the first.
            for _ in range(_MAX_CURRIED_ARROWS):
                params = start + len(re.match(r"(?:async\s+)?", text[start:]).group(0))
                arrow = text.find("=>", _matching(text, params) if text.startswith("(", params) else params)
                body_start = arrow + 2
                while body_start < len(text) and text[body_start] in " \t\n":
                    body_start += 1
                if text.startswith("{", body_start):
                    return line, text[head : _matching(text, body_start)], None
                if not _is_arrow(text, body_start):
                    break
                start = body_start
            if re.match(r"(?:async\s+)?function\b", text[body_start:]):
                brace = text.find("{", _matching(text, text.find("(", body_start)))
                return line, text[head : _matching(text, brace)], None
            end = text.find("\n", body_start)
            # A factory that returns a named function (`() => loadMembers`) leads to it.
            # Only a name defined or imported here is followed; _resolve_js bounds the depth.
            returned = re.match(r"([\w$]+)\s*;?\s*$", text[body_start : len(text) if end < 0 else end])
            follow = returned and (
                returned.group(1) in self._js_imports(rel)
                or re.search(
                    rf"^[ \t]*(?:export\s+)?(?:(?:async\s+)?function\s*\*?|const|let|var)\s+{re.escape(returned.group(1))}\b",
                    text,
                    re.MULTILINE,
                )
            )
            return line, text[head : len(text) if end < 0 else end], returned.group(1) if follow else None
        if re.match(r"(?:async\s+)?function\b", rest):
            params = text.find("(", start)
            brace = text.find("{", _matching(text, params))
            return line, text[head : _matching(text, brace)], None
        callee = _JS_CALLEE_RE.match(rest)
        end = _matching(text, start + callee.end() - 1) if callee else text.find("\n", start)
        return (
            line,
            text[head : len(text) if end < 0 else end],
            re.sub(r"\s+", "", callee.group(1)) if callee else None,
        )

    def _js_member(self, rel: str, owner: str, member: str, depth: int = 0) -> tuple[str, int, str, str | None] | None:
        """(file, line, code, initializer callee) of `member` of the object or class instance `owner` names.

        "default" stands for what the module exports: `module.exports = {…}`, `export default {…}`, or an
        instance of a class. None for a member the object does not define in place, such as a shorthand.
        """
        text = self._text(rel)
        if text is None or depth > 3:
            return None
        n = re.escape(owner)
        head = re.search(
            r"^[ \t]*(?:exports\s*=\s*)?module\.exports\s*=(?!=)\s*(?:exports\s*=(?!=)\s*)?|^[ \t]*export\s+default\s+"
            if owner == "default"
            else rf"^[ \t]*(?:export\s+)?(?:const|let|var)\s+{n}\s*(?::[^=\n]+)?=(?!=)\s*"
            rf"|^[ \t]*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?(?=class\s+{n}\b)",
            text,
            re.MULTILINE,
        )
        if not head:
            return None
        in_class = False
        if text.startswith("{", head.end()):
            opening = head.end()
        elif re.compile(r"class\b").match(text, head.end()):
            opening, in_class = text.find("{", head.end()), True
        else:
            named = re.compile(r"(?P<new>new\s+)?(?P<name>[A-Za-z_$][\w$]*)\s*(?P<call>\()?").match(text, head.end())
            if not named or named.group("name") == owner or (named.group("call") and not named.group("new")):
                return None
            source, target = rel, named.group("name")
            if imported := self._js_imports(rel).get(target):
                source, target = self._module(rel, imported[0]) if imported[0].startswith(".") else None, imported[1]
                target = "default" if target == "*" else target
            return self._js_member(source, target, member, depth + 1) if source else None
        for key in _js_members(text, opening, in_class=in_class):
            if key.group("name") != member:
                continue
            if key.group("kind") == "(":
                brace = text.find("{", _matching(text, key.end() - 1))
                if brace < 0:
                    return None
                return rel, _line_of(text, key.start()), text[key.start() : _matching(text, brace)], None
            alias = re.compile(r"\s*([A-Za-z_$][\w$]*)\s*(?=[,;}])").match(text, key.end())
            if alias:
                found = self._js_definition(rel, alias.group(1))
                return (rel, *found) if found else None
            value = re.compile(r"\s*").match(text, key.end()).end()
            called = _JS_CALLEE_RE.match(text, value)
            if (
                not called
                and not _is_arrow(text, value)
                and not re.compile(r"(?:async\s+)?function\b").match(text, value)
            ):
                return None
            return rel, *self._js_value(rel, text, key.start(), value)
        return None

    def _js_exported_member(
        self, module: str, exported: str, parts: list[str]
    ) -> tuple[str, int, str, str | None] | None:
        """``_js_member`` of `controller.show`, where `controller` is the module or one of its exports."""
        if len(parts) < 2 or (exported != "*" and len(parts) != 2):
            return None
        return self._js_member(module, "default" if exported == "*" else exported, parts[1])

    def _js_wrapped_site(self, rel: str, dotted: str, depth: int = 0) -> tuple[str, int] | None:
        """(file, line) of a definition that hands a function written in place to a wrapper outside the repository.

        `show: asyncHandler(async (req, res) => {…})` runs that function whatever the wrapper does. The
        wrapper stays unresolved for the question who may call it.
        """
        parts = [p.strip() for p in dotted.split(".")]
        imported = self._js_imports(rel).get(parts[0])
        if imported:
            module = self._module(rel, imported[0]) if imported[0].startswith(".") and depth < 4 else None
            if module is None:
                return None
            found = self._js_exported_member(module, imported[1], parts)
            if found is None:
                name = imported[1] if imported[1] != "*" else (parts[1] if len(parts) > 1 else "default")
                return self._js_wrapped_site(module, name, depth + 1)
        elif len(parts) == 2:
            found = self._js_member(rel, parts[0], parts[1])
        else:
            found = (rel, *definition) if (definition := self._js_definition(rel, parts[0])) else None
        return found[:2] if found and found[3] and _JS_INLINE_RE.search(_JS_STRING_RE.sub("''", found[2])) else None

    def _resolve_js(self, rel: str, dotted: str, depth: int = 0) -> list[Body] | str | _PackageGuard | None:
        """Code behind a callee path; 'external' for a non-credential package; a guard for an
        authentication package; None when unresolved."""
        if depth > 4:
            return None
        parts = [p.strip() for p in dotted.split(".")]
        imported = self._js_imports(rel).get(parts[0])
        if imported:
            src, exported = imported
            member = exported if exported != "*" else (parts[1] if len(parts) > 1 else "default")
            if not src.startswith("."):
                package = _package_name(src)
                if package in _NON_CREDENTIAL_PACKAGES:
                    return "external"
                return _package_guard(package, member)
            module = self._module(rel, src)
            if module is None:
                return None
            found = self._js_exported_member(module, exported, parts)
            if found is None:
                return self._resolve_js(module, member, depth + 1)
        else:
            found = self._js_member(rel, parts[0], parts[1]) if len(parts) == 2 else None
        if found:
            rel, line, code, initializer = found
            parts = parts[-1:]
        else:
            definition = self._js_definition(rel, parts[0])
            if definition is None:
                return None
            line, code, initializer = definition
        if len(parts) > 1 and (created := _JS_NEW_RE.search(code.split("\n", 1)[0])):
            # A method of an object an authentication package's class creates (`keycloak.protect()`).
            ctor = self._js_imports(rel).get(re.sub(r"\s+", "", created.group(1)).split(".")[0])
            if ctor and not ctor[0].startswith(".") and _package_name(ctor[0]) in _AUTHENTICATING_PACKAGES:
                return _package_guard(_package_name(ctor[0]), parts[-1], instance=True)
        if not initializer:
            initializer = _returned_package_call(code, self._js_imports(rel))
        if not initializer:
            return [(rel, line, code)]
        resolved = self._resolve_js(rel, initializer, depth + 1)
        if isinstance(resolved, _PackageGuard) and resolved.evidence is None:
            # A definition calling the package (`() => jwtGuard({...})`) is the guard's evidence.
            return replace(resolved, evidence=(rel, line)) if _rejecting_call(code, initializer, resolved) else None
        if resolved is None or isinstance(resolved, _PackageGuard):
            return resolved
        return [(rel, line, code), *([] if resolved == "external" else resolved)]

    def _js_element(self, rel: str, line: int, expr: str, depth: int = 0) -> tuple[bool, list[Body] | _PackageGuard]:
        """(resolved, code or authentication guard) of one middleware or handler expression.

        Only the outer callee counts. Its arguments are followed only when it
        resolves to repository code (a wrapper such as `asyncHandler(handler())`);
        a package middleware's arguments are configuration. A guard passed into
        a wrapper stays unresolved, since the wrapper decides whether it runs.
        """
        expr = expr.strip()
        bare = _JS_STRING_RE.sub("''", expr)
        if _JS_FUNCTION_START_RE.match(expr) and "=>" in bare or expr.startswith(("function", "async function")):
            return True, [(rel, line, expr)]
        head = bare.split("(", 1)[0]
        if depth > 2 or re.search(r"\?|\|\||&&|\[", head):
            return False, []
        outer = _JS_CALLEE_RE.match(expr)
        callee = re.sub(r"\s+", "", outer.group(1)) if outer else (expr if _JS_PATH_RE.match(expr) else None)
        if callee is None:
            return False, []
        if outer and (strategy := self._passport_scheme(rel, callee, expr[outer.end() :])):
            # The strategy's registration configures the check (its token keys or provider).
            return True, _PackageGuard(strategy[0], None, None, evidence=strategy[1])
        resolved = self._resolve_js(rel, callee)
        if resolved is None:
            return False, []
        if isinstance(resolved, _PackageGuard):
            if resolved.evidence is None:
                # The registration calls the package itself.
                if not (outer and _rejecting_call(expr, callee, resolved)):
                    return False, []
                resolved = replace(resolved, evidence=(rel, line))
            return True, resolved
        if resolved == "external":
            return True, []
        code = list(resolved)
        if outer:
            open_paren = outer.end() - 1
            for arg in _split_args(expr[open_paren + 1 : _matching(expr, open_paren) - 1]):
                literal = arg.startswith(("function", "async function")) or (
                    _JS_FUNCTION_START_RE.match(arg) and "=>" in _JS_STRING_RE.sub("''", arg)
                )
                if arg in {"true", "false", "null", "undefined"}:
                    continue
                if literal or _JS_CALLEE_RE.match(arg) or _JS_PATH_RE.match(arg):
                    ok, inner = self._js_element(rel, line, arg, depth + 1)
                    if not ok or isinstance(inner, _PackageGuard):
                        return False, []
                    code.extend(inner)
        return True, code

    def _passport_scheme(self, rel: str, callee: str, args: str) -> tuple[str, tuple[str, int]] | None:
        """(scheme, registration) of `passport.authenticate('name', ...)` when exactly one strategy has that name.

        A list of strategies, a computed name or a custom callback stays unresolved:
        `anonymous` or the callback may let the request through.
        """
        parts = callee.split(".")
        imported = self._js_imports(rel).get(parts[0])
        if len(parts) != 2 or parts[1] != "authenticate" or not imported or imported[0] != "passport":
            return None
        m = re.match(r"\s*(['\"`])([\w.-]+)\1\s*(?:,\s*(?P<rest>.*))?\)", args, re.DOTALL)
        if not m or (m.group("rest") and _JS_CALLBACK_RE.search(_JS_STRING_RE.sub("''", m.group("rest")))):
            return None
        registrations = self._passport_registry().get(m.group(2), set())
        if len({scheme for scheme, _where in registrations}) != 1:
            return None
        return min(registrations)

    def _passport_registry(self) -> dict[str, set[tuple[str, tuple[str, int]]]]:
        """Strategy name -> (scheme, registration file and line) of the `passport.use(...)` calls in the repository."""
        if self._strategies is not None:
            return self._strategies
        from analyzers.recon_patterns import _walk_repo

        self._strategies = {}
        for count, path in enumerate(_walk_repo(self.root)):
            if count >= _MAX_STRATEGY_FILES:
                break
            rel = path.relative_to(self.root).as_posix()
            if path.suffix.lower() not in _JS_EXTS or _TEST_PATH_RE.search(rel):
                continue
            text = self._text(rel) or ""
            for use in _PASSPORT_USE_RE.finditer(text):
                if self._js_imports(rel).get(use.group("obj"), ("",))[0] != "passport":
                    continue
                strategy = self._strategy(rel, text, re.sub(r"\s+", "", use.group("ctor")))
                name = use.group("name") or (strategy[0] if strategy else None)
                if strategy and name:
                    self._strategies.setdefault(name, set()).add((strategy[1], (rel, _line_of(text, use.start()))))
        return self._strategies

    def _strategy(self, rel: str, text: str, ctor: str) -> tuple[str | None, str] | None:
        """(default name, scheme) of a strategy class, from the package the constructor comes from."""
        root, _, member = ctor.partition(".")
        imported = self._js_imports(rel).get(root)
        if not imported or imported[0].startswith("."):
            return None
        source, exported = imported
        if member:
            exported = member
        elif exported == "*":
            # `const JwtStrategy = require('passport-jwt').Strategy`
            m = re.search(rf"\b{re.escape(root)}\s*=\s*require\(\s*['\"][^'\"]+['\"]\s*\)\s*\.\s*([\w$]+)", text)
            exported = m.group(1) if m else None
        table = _PASSPORT_STRATEGIES.get(source) or _PASSPORT_STRATEGIES.get(_package_name(source))
        if table is not None:
            return table.get(exported)
        oauth = _PASSPORT_OAUTH_PACKAGE_RE.fullmatch(_package_name(source))
        return (oauth.group(1), "oauth2") if oauth and exported in {None, "Strategy"} else None

    def _js_helpers(self, rel: str, body: str) -> list[Body]:
        """Repository functions a body calls, one level deep: same-file functions, and
        imported members the body hands the request to (`auth.users.from(req)`), whose
        credential reads and rejections count for the caller."""
        out = []
        for name in sorted({m.group(1) for m in _JS_CALLEE_RE.finditer(body) if "." not in m.group(1)}):
            definition = self._js_definition(rel, name)
            if definition and definition[1] not in body:
                out.append((rel, definition[0], definition[1]))
        for name in sorted({re.sub(r"\s+", "", m.group(1)) for m in _JS_REQUEST_CALL_RE.finditer(body)}):
            if "." not in name and self._js_definition(rel, name):
                continue
            resolved = self._resolve_js(rel, name)
            if not isinstance(resolved, list):
                continue
            # `ns.users.from(req)` resolves to the object `users`; only its `from` method runs.
            member = self._object_member(resolved[-1], name.split(".")[-1]) if resolved else None
            resolved = [*resolved[:-1], member] if member else resolved
            out.extend(code for code in resolved if code not in out and code[2] not in body)
        return out

    def _object_member(self, definition: Body, member: str) -> Body | None:
        """The method `member` of an object literal whose definition starts at `definition`."""
        rel, line, _code = definition
        text = self._text(rel)
        if text is None:
            return None
        start = _line_offset(text, line)
        head = re.match(r"[^\n=]*=\s*\{", text[start:])
        if not head:
            return None
        opening = start + head.end() - 1
        literal = text[opening : _matching(text, opening)]
        m = re.search(
            rf"(?:^|[\s,{{])(?:async\s+)?{re.escape(member)}\s*(?P<params>\()"
            rf"|(?:^|[\s,{{]){re.escape(member)}\s*:\s*(?:async\s+)?(?:function\s*)?(?P<fparams>\()",
            literal,
        )
        if not m:
            return None
        params = m.start("params") if m.group("params") is not None else m.start("fparams")
        brace = literal.find("{", _matching(literal, params))
        if brace < 0:
            return None
        return rel, _line_of(text, opening + m.start()), literal[m.start() : _matching(literal, brace)]

    def _js_registration(self, route: dict) -> tuple[str, int, str, re.Match, list[str]] | None:
        """(file, line, text, registration call, its arguments) of a call-registered route."""
        rel, line = route.get("handler_file") or "", route.get("handler_line")
        text = self._text(rel)
        if text is None or not isinstance(line, int):
            return None
        call = re.compile(
            # `use` covers the terminal mounts route_inventory lists as routes.
            r"\b(?P<obj>[\w$]+)\s*\.\s*(?:get|post|put|patch|delete|head|options|all|any|route|use)\s*\(",
            re.IGNORECASE,
        ).search(text, _line_offset(text, line))
        if not call or _line_of(text, call.start()) != line:
            return None
        args = _split_args(text[call.end() : _matching(text, call.end() - 1) - 1])
        return (rel, line, text, call, args) if len(args) >= 2 else None

    def _js_handler_argument(self, route: dict) -> tuple[str, str, int] | None:
        """(file, last registration argument, its offset): the handler of a call-registered route.

        Reads `app.get(path, guard, handler)` and a method of a `router.route(path).get(guard, handler)` chain.
        """
        if found := self._js_registration(route):
            rel, _line, text, call, args = found
            opening = call.end() - 1
        else:
            rel, line = route.get("handler_file") or "", route.get("handler_line")
            text = self._text(rel)
            if text is None or not isinstance(line, int):
                return None
            method = (route.get("method") or "").lower()
            opening = next(
                (
                    step.end() - 1
                    for step in _js_chain_calls(text)
                    if step["verb"].lower() == method and _line_of(text, step.start("verb")) == line
                ),
                None,
            )
            if opening is None:
                return None
            args = _split_args(text[opening + 1 : _matching(text, opening) - 1])
            if not args:
                return None
        start = text.rfind(args[-1], opening, _matching(text, opening))
        # A method passed on with its object (`controller.show.bind(controller)`) is that method.
        return rel, re.sub(r"\s*\.\s*bind\s*\([^()]*\)$", "", args[-1]), start

    def _js_handler_site(self, rel: str, expr: str) -> tuple[str, int] | None:
        """(file, line) defining the handler expression, looking through repository wrappers such as `wrap(handler())`."""
        for _ in range(3):
            outer = _JS_CALLEE_RE.match(expr)
            callee = re.sub(r"\s+", "", outer.group(1)) if outer else (expr if _JS_PATH_RE.match(expr) else None)
            if callee is None:
                return None
            resolved = self._resolve_js(rel, callee)
            if not isinstance(resolved, list) or not resolved:
                return self._js_wrapped_site(rel, callee) if resolved is None and not outer else None
            open_paren = outer.end() - 1 if outer else -1
            inner = (
                [
                    a
                    for a in _split_args(expr[open_paren + 1 : _matching(expr, open_paren) - 1])
                    if _JS_CALLEE_RE.match(a) or _JS_PATH_RE.match(a)
                ]
                if outer
                else []
            )
            if not inner or not isinstance(self._resolve_js(rel, re.sub(r"\s+", "", inner[-1].split("(", 1)[0])), list):
                return resolved[0][0], resolved[0][1]
            expr = inner[-1]
        return None

    def _js_chain(
        self, route: dict
    ) -> tuple[list[tuple[bool, list[Body]]], list[tuple[bool, list[Body]]], bool] | None:
        """(mounted middlewares, registration arguments, application object created here)."""
        found = self._js_registration(route)
        if found is None:
            return None
        rel, line, text, call, args = found
        obj, path = call.group("obj"), (route.get("path") or "").rstrip("/") or "/"
        # A router mounted from another file (route_inventory composes `mounts`,
        # outermost first) runs the middlewares of each mount before its own.
        chain = []
        for mount in route.get("mounts") or []:
            outer = self._mount_chain(mount)
            if outer is None:
                return [(False, [])], [self._js_element(rel, line, arg) for arg in args[1:]], False
            chain.extend(outer)
        chain.extend(self._covering_uses(rel, text, obj, path, call.start()))
        handler = [self._js_element(rel, line, arg) for arg in args[1:]]
        root = (route.get("mounts") or [{"file": rel, "obj": obj}])[0]
        root_text = text if root["file"] == rel else self._text(root["file"]) or ""
        app = re.search(
            rf"\b(?:const|let|var)\s+{re.escape(root['obj'])}\b[^=\n]*(?:{_JS_APP_FACTORY_RE.pattern})", root_text
        )
        return chain, handler, bool(app) and not self._guarded_unseen(route, rel, obj, root_text, root["obj"])

    def _guarded_unseen(self, route: dict, rel: str, obj: str, root_text: str, root_obj: str) -> bool:
        """Whether a function that was not read may add a guard to the application or a router on the way.

        A router handed to a function is shared by every function it is handed to, so each
        object on such a path is checked; a router mounted with `use` has its own middleware.
        """
        hops = route.get("mounts") or []
        records = [self._mount_at(hop.get("file") or "", hop) for hop in hops]
        taken = {(hop["file"], r["open"]) for hop, r in zip(hops, records, strict=True) if r and r.get("open")}
        owners = {(hops[0]["file"] if hops else rel, root_obj)}
        if taken:
            owners |= {(hop["file"], hop["obj"]) for hop in hops} | {(rel, obj)}
        for file, owner in owners:
            text = (self._text(file) or "") if hops else root_text
            followed = {at for name, at in taken if name == file} | {
                m["open"] for m in self.js_router_mounts(file) if m.get("open") and m["only_routes"]
            }
            if taken:
                followed |= {m.end() - 1 for m in re.finditer(r"\.\s*use\s*\(", text)}
            if _hands_out(text, owner, frozenset(followed)):
                return True
        return False

    def _covering_uses(self, rel: str, text: str, obj: str, path: str, end: int) -> list:
        """Elements of the `obj.use(...)` calls before `end` that run for `path`: path-less ones and covering prefixes."""
        chain = []
        for use in _JS_USE_CALL_RE.finditer(text, 0, end):
            if use.group("obj") != obj:
                continue
            mounted = _split_args(text[use.end() : _matching(text, use.end() - 1) - 1])
            prefixes = (
                re.findall(r"['\"`](/[^'\"`]*)['\"`]", mounted[0]) if mounted and mounted[0][:1] in "'\"`[" else []
            )
            if mounted and mounted[0][:1] in "'\"`[":
                covered = any(path == p.rstrip("/*") or path.startswith(p.rstrip("/*") + "/") for p in prefixes)
                mounted = mounted[1:] if covered else []
            chain.extend(self._js_element(rel, _line_of(text, use.start()), m) for m in mounted)
        return chain

    def covering_use_middleware(self, mount: dict) -> list[str]:
        """Middleware expressions of earlier `use` calls that run before one router mount."""
        rel, line = mount.get("file") or "", mount.get("line")
        text = self._text(rel) or ""
        record = self._mount_at(rel, mount)
        if record is None:
            return []
        path = (mount.get("path") or "").rstrip("/") or "/"
        found = []
        for use in _JS_USE_CALL_RE.finditer(text, 0, record["offset"]):
            if use.group("obj") != record["obj"]:
                continue
            mounted = _split_args(text[use.end() : _matching(text, use.end() - 1) - 1])
            if mounted and mounted[0][:1] in "'\"`[":
                prefixes = re.findall(r"['\"`](/[^'\"`]*)['\"`]", mounted[0])
                covered = any(path == p.rstrip("/*") or path.startswith(p.rstrip("/*") + "/") for p in prefixes)
                mounted = mounted[1:] if covered else []
            found.extend(mounted)
        return found

    def _mount_chain(self, mount: dict) -> list | None:
        """Elements that run at one router mount: earlier covering uses, then the mount's own middlewares."""
        rel, line = mount.get("file") or "", mount.get("line")
        text = self._text(rel)
        record = self._mount_at(rel, mount) if text else None
        if record is None:
            return None
        path = (mount.get("path") or "").rstrip("/") or "/"
        chain = self._covering_uses(rel, text, record["obj"], path, record["offset"])
        chain.extend(self._js_element(rel, line, m) for m in record["middleware"])
        return chain

    def _mount_at(self, rel: str, mount: dict) -> dict | None:
        """The mount record a composed hop names, by offset when known (two mounts can share a line)."""
        rows = self.js_router_mounts(rel)
        if isinstance(mount.get("offset"), int):
            return next((m for m in rows if m["offset"] == mount["offset"]), None)
        return next((m for m in rows if m["line"] == mount.get("line")), None)

    def _js_function(self, rel: str, name: str, depth: int = 0) -> tuple[list[str], int, int] | None:
        """(parameter names, start, end) of the function a module exports or defines as `name`.

        "default" also stands for `module.exports = ...`. None for anything but a function.
        """
        text = self._text(rel)
        if text is None or depth > 3:
            return None
        if name == "default":
            head = re.search(r"^[ \t]*(?:module\.exports\s*=(?!=)|export\s+default\b)\s*", text, re.MULTILINE)
        else:
            n = re.escape(name)
            head = re.search(
                rf"^[ \t]*(?:export\s+)?(?=(?:async\s+)?function\s*\*?\s*{n}\s*\()"
                rf"|^[ \t]*(?:export\s+)?(?:const|let|var)\s+{n}\s*(?::[^=\n]+)?=\s*"
                rf"|^[ \t]*(?:module\.)?exports\.{n}\s*=\s*",
                text,
                re.MULTILINE,
            )
        if not head:
            return None
        start = head.end()
        named = re.compile(r"([A-Za-z_$][\w$]*)[ \t]*(?:;|$)", re.MULTILINE).match(text, start)
        if named:
            return self._js_function(rel, named.group(1), depth + 1) if named.group(1) != name else None
        function = _JS_FUNCTION_HEAD_RE.match(text, start)
        if not function:
            return None
        if function.group("bare"):
            params, after = [function.group("bare")], function.end()
        else:
            after = _matching(text, function.end())
            # `router: Router = make()` and `router?: Router` name the parameter `router`.
            found = (_JS_IDENTIFIER_RE.match(p) for p in _split_args(text[function.end() + 1 : after - 1]))
            params = [m.group(0) if m else "" for m in found]
            if "function" not in function.group(0):
                arrow = re.compile(r"\s*(?::[^={]+)?=>").match(text, after)
                if not arrow:
                    return None
                after = arrow.end()
        body = re.compile(r"\s*(?::[^{]+)?").match(text, after).end()
        if text.startswith("{", body):
            return params, start, _matching(text, body)
        end = text.find("\n", body)
        return params, start, len(text) if end < 0 else end

    def _js_handovers(self, rel: str) -> list[dict]:
        """Calls that hand an object of this file to a repository function, one record per object.

        `given` is the object here and `target_obj` the parameter that receives it; `returns`
        says whether the function returns it, so that mounting the call mounts that object.
        """
        text, imports = self._text(rel) or "", self._js_imports(rel)
        created = set(
            re.findall(
                r"\b(?:const|let|var)\s+([\w$]+)\b[^=\n]*=\s*(?:new\s+)?(?:express|Koa|(?:[\w$]+\s*\.\s*)?Router)\s*\(",
                text,
            )
        )
        found = []
        for call in _JS_HANDOVER_RE.finditer(text):
            name, member, at = call.group("name"), call.group("member"), call.start("open")
            local = name is not None and name not in imports
            if local and (member or not created) or re.search(r"\bfunction\s*\*?\s*$", text[: call.start()][-20:]):
                continue
            source, exported = (call.group("src"), "*") if name is None else imports.get(name, ("", name))
            if not local and not source.startswith("."):
                continue
            args = _split_args(text[at + 1 : _matching(text, at) - 1])
            given = [
                (i, a) for i, a in enumerate(args) if _JS_IDENTIFIER_RE.fullmatch(a) and (not local or a in created)
            ]
            module = (rel if local else self._module(rel, source)) if given else None
            if module is None or exported != "*" and member:
                continue
            function = self._js_function(module, (member or "default") if exported == "*" else exported)
            if function is None:
                continue
            params, start, end = function
            code = self._text(module) or ""
            for index, obj in given:
                param = params[index] if index < len(params) else ""
                if not param or (module, param) == (rel, obj):
                    continue
                body, p = code[start:end], re.escape(param)
                found.append(
                    {
                        "line": _line_of(text, call.start()),
                        "offset": call.start(),
                        "open": at,
                        "obj": obj,
                        "prefix": None,
                        "middleware": [],
                        "target_file": module,
                        "target_obj": param,
                        "target_lines": (_line_of(code, start), _line_of(code, end)),
                        "returns": bool(re.search(rf"(?:\breturn|=>)\s*{p}\s*(?:[;}}\n]|$)", body)),
                        "only_routes": bool(re.search(rf"(?<![\w$.]){p}\s*\.\s*(?:route|get|post|put)\s*\(", body))
                        and not re.search(rf"(?<![\w$.]){p}\s*\.\s*use\s*\(", body)
                        and not _hands_out(body[body.find("{") + 1 :], param),
                    }
                )
        return found

    def js_router_mounts(self, rel: str) -> list[dict]:
        """Calls in one file that mount a router or hand one to a function that fills it.

        `obj.use([prefix,] ...middleware, router)` mounts a router.

        The router is the last argument: a default or `require` import of a
        repository module, an imported name or factory call naming a router
        (`ordersRouter`, `createRoutes(deps)`), or an object the file creates
        with `Router()`. `users(obj)` hands a router to a repository function that
        registers routes on it, so it counts as a mount without prefix, with
        `target_lines` for that function (`_js_handovers`); a handed router that the
        function returns is what `obj.use('/api', users(router))` mounts. Each record carries `line`, `offset`, `obj`, `prefix`
        (None when path-less), `middleware` (the expressions between prefix and
        router), `target_file` and `target_obj` (None for a whole module).
        Package middleware and other calls mount no router.
        """
        if rel in self._mounts:
            return self._mounts[rel]
        text = self._text(rel)
        if not text or not rel.endswith(_JS_EXTS):
            return []
        imports = self._js_imports(rel)
        handovers = self._js_handovers(rel)
        mounts = self._mounts[rel] = list(handovers)
        for use in _JS_USE_CALL_RE.finditer(text):
            args = _split_args(text[use.end() : _matching(text, use.end() - 1) - 1])
            prefix = None
            if args and args[0][:1] in "'\"`":
                literal = _JS_STRING_RE.fullmatch(args[0])
                if not literal or not args[0][1:-1].startswith("/"):
                    continue
                prefix, args = args[0][1:-1], args[1:]
            if not args:
                continue
            last = args[-1].strip()
            # koa-router nests a router as `router.routes()` (or `.middleware()`).
            nested = re.fullmatch(r"([A-Za-z_$][\w$]*)\s*\.\s*(?:routes|middleware)\s*\(\s*\)", last)
            last = nested.group(1) if nested else last
            call = re.fullmatch(r"([A-Za-z_$][\w$]*)\s*\(.*\)", last, re.DOTALL)
            name = call.group(1) if call else last if re.fullmatch(r"[A-Za-z_$][\w$]*", last) else None
            within = (use.end(), _matching(text, use.end() - 1))
            returned = {h["obj"] for h in handovers if h["returns"] and within[0] <= h["offset"] < within[1]}
            # Only the call in the router's place counts, not one in a middleware.
            returned = {o for o in returned if re.search(rf"\(\s*(?:[^()]*,)?\s*{re.escape(o)}\s*[,)]", last)}
            if name is None and not returned:
                continue
            target_file = target_obj = None
            # `use('/api', require('./users'))` mounts like an import of that module.
            inline = re.fullmatch(r"require\s*\(\s*['\"](\.[^'\"]*)['\"]\s*\)\s*(\(.*\))?", last, re.DOTALL)
            if len(returned) == 1 and use.group("obj") not in returned:
                target_file, target_obj = rel, returned.pop()
            elif inline:
                module = self._module(rel, inline.group(1))
                if module and (not inline.group(2) or _JS_ROUTER_NAME_RE.search(inline.group(1))):
                    target_file = module
            elif name in imports:
                source, exported = imports[name]
                module = self._module(rel, source) if source.startswith(".") else None
                named_router = _JS_ROUTER_NAME_RE.search(name) or _JS_ROUTER_NAME_RE.search(exported)
                if module and (named_router or (exported == "*" and not call)):
                    target_file = module
            elif not call and re.search(
                rf"\b(?:const|let|var)\s+{re.escape(name)}\b[^=\n]*=\s*(?:new\s+)?(?:[\w$]+\s*\.\s*)?Router\s*\(", text
            ):
                target_file, target_obj = rel, name
            if target_file is None:
                continue
            mounts.append(
                {
                    "line": _line_of(text, use.start()),
                    "offset": use.start(),
                    "obj": use.group("obj"),
                    "prefix": prefix,
                    "middleware": args[:-1],
                    "target_file": target_file,
                    "target_obj": target_obj,
                }
            )
        return mounts

    # -- Python and NestJS decorated handlers -------------------------------
    def _py_modules(self, rel: str, local: str) -> list[str]:
        for m in _PY_IMPORT_RE.finditer(self._text(rel) or ""):
            names = [n.strip().strip("() ").split(" as ")[-1].strip() for n in m.group("names").split(",")]
            if local not in names:
                continue
            mod = m.group("mod")
            dots = len(mod) - len(mod.lstrip("."))
            parts = [p for p in mod.lstrip(".").split(".") if p]
            base = (self.root / rel).parent
            for _ in range(max(dots - 1, 0)):
                base = base.parent
            roots = [base] if dots else [self.root, self.root / "src", *(self.root / rel).parents]
            for root in roots:
                for candidate in (root.joinpath(*parts).with_suffix(".py"), root.joinpath(*parts, "__init__.py")):
                    found = self._repo_file(candidate) if parts else None
                    if found:
                        return [found]
        return []

    def _resolve_py(self, rel: str, dotted: str) -> list[Body] | None:
        name = dotted.split(".")[-1]
        for module in [rel, *self._py_modules(rel, dotted.split(".")[0])]:
            text = self._text(module) or ""
            m = re.search(rf"^[ \t]*(?:async\s+)?def\s+{re.escape(name)}\s*\(", text, re.MULTILINE)
            if m:
                lines = text.split("\n")
                start = _line_of(text, m.start()) - 1
                return [(module, start + 1, "\n".join(lines[start : _indented_block(lines, start)]))]
        return None

    def _decorated_chain(
        self, route: dict, python: bool
    ) -> tuple[list[tuple[bool, list[Body]]], list[tuple[bool, list[Body]]], bool] | None:
        """([], handler function and its dependencies, application object created here)."""
        rel, line = route.get("handler_file") or "", route.get("handler_line")
        text = self._text(rel)
        if text is None or not isinstance(line, int):
            return None
        lines = text.split("\n")
        extra_decorator = False
        for index in range(line, min(len(lines), line + 8)):
            row = lines[index]
            if row.strip().startswith("@"):
                if not (
                    _PY_ROUTE_DECORATOR_RE.match(row)
                    if python
                    else re.match(r"\s*@(?:Get|Post|Put|Patch|Delete|Head|Options|All|HttpCode|Header|Redirect)\b", row)
                ):
                    extra_decorator = True
                continue
            if python and re.match(r"\s*(?:async\s+)?def\s", row):
                end = _indented_block(lines, index)
                body = "\n".join(lines[index:end])
                chain = [(not extra_decorator, [(rel, index + 1, body)])]
                decorator_block = "\n".join(lines[line - 1 : index])
                for target in _PY_DEPENDS_RE.findall(decorator_block + "\n" + body):
                    resolved = self._resolve_py(rel, target)
                    chain.append((resolved is not None, resolved or []))
                app = _PY_APP_FACTORY_RE.search(text) and not _PY_GLOBAL_HOOK_RE.search(text)
                return [], chain, bool(app)
            if not python and re.match(r"\s*(?:public\s+|private\s+|protected\s+|async\s+|static\s+)*[\w$]+\s*\(", row):
                start = _line_offset(text, index + 1)
                brace = text.find("{", _matching(text, text.find("(", start)))
                if brace < 0:
                    return None
                return [], [(not extra_decorator, [(rel, index + 1, text[start : _matching(text, brace)])])], False
        return None

    def _function_chain(self, route: dict) -> tuple[list, list[tuple[bool, list[Body]]], bool] | None:
        """The function at the route's own location; a decorator around it stays unresolved."""
        rel, line = route.get("handler_file") or "", route.get("handler_line")
        text = self._text(rel) if rel.endswith(".py") else None
        if text is None:
            return None
        if rel not in self._functions:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", SyntaxWarning)
                    nodes = list(ast.walk(ast.parse(text)))
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                nodes = []
            self._functions[rel] = {n.lineno: n for n in nodes if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)}
        node = self._functions[rel].get(line)
        if node is None:
            return None
        body = "\n".join(text.split("\n")[line - 1 : node.end_lineno])
        return [], [(not node.decorator_list, [(rel, line, body)])], False

    # -- classification ------------------------------------------------------
    def _classify(self, bodies: list[Body], python: bool) -> HandlerSignal:
        """Authentication one chain link's code proves, judged line by line.

        JS bodies are expanded with the repository helpers they call. Bounded
        checks retain password, API-key, session-cache and OTP methods first.
        Otherwise the first match wins: ``verified`` (with its scheme) when a verify
        call sits in a body that reads a credential and a rejection follows
        within ``_REJECT_WINDOW`` lines, or after a later test of the verify
        result; ``decode_only`` when a token is decoded without verification;
        ``unresolved`` when a credential is read but neither is shown; else ``none``.
        A JS pass-through loader (module docstring) is ``none`` instead of
        ``decode_only`` or ``unresolved``.
        """
        credential, verify, decode, reject = (
            (_PY_CREDENTIAL_RE, _PY_VERIFY_RE, _PY_DECODE_RE, _PY_REJECT_RE)
            if python
            else (_JS_CREDENTIAL_RE, _JS_VERIFY_RE, _JS_DECODE_RE, _JS_REJECT_RE)
        )
        expanded = list(bodies)
        if not python:
            for rel, _line, body in bodies:
                expanded.extend(h for h in self._js_helpers(rel, body) if h not in expanded)
        reads = decoded = None
        for rel, line, body in expanded:
            if not python and (login := self._js_credential_check(rel, line, body)):
                return login
            rows = body.split("\n")
            for index, row in enumerate(rows):
                if credential.search(row) or not python and _JS_PASSWORD_INPUT_RE.search(row):
                    reads = reads or {"file": rel, "line": line + index}
                if verify.search(row) and credential.search(body):
                    window = "\n".join(rows[index : index + _REJECT_WINDOW])
                    assigned = re.search(r"\b(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*=[^=]", row)
                    later = "\n".join(rows[index + 1 :])
                    tested = assigned and re.search(
                        rf"\bif\s*\(?\s*(?:!|not\s+)?\s*{re.escape(assigned.group(1))}\b", later
                    )
                    if reject.search(window) or (tested and reject.search(later)):
                        return HandlerSignal("verified", _scheme(row), [{"file": rel, "line": line + index}])
                if decode.search(row) and not verify.search(row):
                    decoded = decoded or {"file": rel, "line": line + index}
        if (reads or decoded) and not python and self._passes_through(expanded):
            return HandlerSignal("none", "none")
        if decoded:
            return HandlerSignal("decode_only", "none", [decoded])
        if reads:
            return HandlerSignal("unresolved", evidence=[reads])
        return HandlerSignal("none", "none")

    def _js_credential_check(self, rel: str, line: int, body: str) -> HandlerSignal | None:
        """Recognize bounded API-key comparisons, password checks and OTP results.

        These are method signals, not a proof that the implementation is safe
        (a password query may itself be injectable). A returned token, a
        password field, or an OTP dependency alone establishes no check.
        """
        if len(body) > 16000:
            return None
        code = _JS_STRING_RE.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), body)
        imports = self._js_imports(rel)
        # A cache miss must throw at the property access and reach a rejecting
        # catch. Optional access or a nearby unrelated 401 proves no check.
        cache = re.search(r"\b[\w$.]+\.tokenMap\s*\[(?P<key>[^\n;]+)\]\s*\.\s*data\b", code)
        if cache and _JS_CREDENTIAL_RE.search(body[cache.start("key") : cache.end("key")]):
            for attempt in re.finditer(r"\btry\s*\{", code[: cache.start()]):
                closing = _matching(body, attempt.end() - 1)
                if closing <= cache.end():
                    continue
                caught = re.match(
                    r"\s*catch\s*\([^)]*\)\s*\{\s*(?:return\s+)?res\.status\(\s*40[13]\s*\)\.(?:send|json|end)\(",
                    code[closing:],
                )
                if caught:
                    return HandlerSignal(
                        "verified",
                        _scheme(body[cache.start("key") : cache.end("key")]),
                        [{"file": rel, "line": line + body[: cache.start()].count("\n")}],
                    )
        header = r"req\.(?:headers\s*\[\s*['\"]x-api-key['\"]\s*\]|(?:get|header)\(\s*['\"]x-api-key['\"]\s*\))"
        reads = list(re.finditer(header, body))
        for read in reads:
            if code[read.start() : read.start() + 3] != "req":
                continue
            assigned = re.search(r"\bconst\s+(\w+)\s*=\s*$", code[: read.start()])
            value = re.escape(assigned[1]) if assigned else "__credential__"
            checked = code[read.end() :] if assigned else code[: read.start()] + value + code[read.end() :]
            rejection = re.search(
                rf"\bif\s*\(\s*{value}\s*!==\s*process\.env\.[\w$]+\s*\)\s*\{{?\s*return\s+res\.status\(\s*40[13]\s*\)\.(?:send|json|end)\(",
                checked,
            )
            if rejection:
                return HandlerSignal(
                    "verified", "api-key", [{"file": rel, "line": line + body[: read.start()].count("\n")}]
                )
        # Resolve the actual import, including aliases. Only boolean results of
        # synchronous or awaited comparisons followed by a rejecting branch
        # qualify; a Promise, hash creation or an ignored result does not.
        for name, (package, member) in imports.items():
            methods = (
                {"compare": True, "compareSync": False}
                if package in {"bcrypt", "bcryptjs"}
                else {"verify": True}
                if package == "argon2"
                else {}
            )
            for method, asynchronous in methods.items():
                callee = name + "." + method if member == "*" else name if member == method else None
                if not callee:
                    continue
                call = re.search(
                    rf"\bconst\s+(\w+)\s*=\s*{'await' if asynchronous else ''}\s*{re.escape(callee)}\s*\(", code
                )
                if not call:
                    continue
                opening = call.end() - 1
                end = _matching(body, opening)
                args = _split_args(body[opening + 1 : end - 1])
                if len(args) != 2:
                    continue
                password, stored = args if package in {"bcrypt", "bcryptjs"} else args[::-1]
                supplied = (
                    password == "req.body.password"
                    or re.fullmatch(r"\w+", password)
                    and re.search(
                        rf"\bconst\s+(?:\{{\s*{re.escape(password)}\s*\}}\s*=\s*req\.body\b|{re.escape(password)}\s*=\s*req\.body\.password\b)",
                        code[: call.start()],
                    )
                )
                rejected = re.match(
                    rf"\s*;?\s*if\s*\(\s*!\s*{re.escape(call[1])}\s*\)\s*\{{?\s*return\s+res\.status\(\s*40[13]\s*\)\.(?:send|json|end)\(",
                    code[end:],
                )
                if supplied and re.fullmatch(r"(?!req\b|request\b)[\w$]+\.[\w$]+", stored) and rejected:
                    return HandlerSignal(
                        "verified", "password", [{"file": rel, "line": line + body[: call.start()].count("\n")}]
                    )
        # Legacy SQL logins constrain both the account and its password, then
        # inspect the returned account before admitting or rejecting the caller.
        query = re.search(
            r"\.query\s*\(\s*`(?P<sql>[^`]+)`[^;]*?\.then\s*\(\s*\(?\s*(?P<account>\w+)\s*\)?\s*=>\s*\{", body
        )
        if query and code[query.start() : query.start() + 6] == ".query":
            sql = query["sql"]
            account = re.escape(query["account"])
            callback_start = query.end() - 1
            callback = code[callback_start : _matching(body, callback_start)]
            alias = re.search(rf"\bconst\s+(\w+)\s*=\s*[\w$.]+\(\s*{account}\s*\)", callback)
            subject = re.escape(alias[1]) if alias else account
            if (
                re.search(r"\bWHERE\b", sql, re.I)
                and re.search(r"\b(?:email|username)\s*=\s*'\$\{req\.body\.(?:email|username)\b[^}]*\}'", sql, re.I)
                and re.search(r"\bAND\s+password\s*=\s*'\$\{[^{}]*req\.body\.password\b[^{}]*\}'", sql, re.I)
                and not re.search(r"\bOR\b|--|/\*", sql, re.I)
                and re.search(rf"\bif\s*\(\s*{subject}(?:\?\.|\.)+(?:data(?:\?\.|\.))?id\b", callback)
                and re.search(r"\belse\s*\{\s*res\.status\(\s*401\s*\)\.(?:send|json|end)\(", callback)
            ):
                return HandlerSignal(
                    "verified", "password", [{"file": rel, "line": line + body[: query.start()].count("\n")}]
                )
        # An OTP check remains a distinct custom method: an interim token and
        # a TOTP in this request do not prove two independent login factors.
        for name, (package, member) in imports.items():
            if package != "otplib" or member != "verifySync":
                continue
            check = re.search(rf"\bconst\s+(\w+)\s*=\s*{re.escape(name)}\s*\(\s*\{{", code)
            if not check:
                continue
            opening = check.end() - 1
            end = _matching(body, opening)
            options = code[opening:end]
            token = re.search(r"\btoken\s*:\s*(\w+)\b", options)
            if not token or not re.search(r"\bsecret\s*:\s*(?!req\b|request\b)[\w$]+\.[\w$]+", options):
                continue
            supplied = re.search(
                rf"\{{[^{{}}]*\b{re.escape(token[1])}\b[^{{}}]*\}}\s*=\s*req\.body\b", code[: check.start()]
            )
            rejected = re.match(r"\s*\)\s*\.valid\s*;?", code[end:]) and re.search(
                rf"\bif\s*\(\s*!\s*{re.escape(check[1])}\s*\)\s*\{{\s*return\s+res\.status\(\s*401\s*\)\.(?:send|json|end)\(",
                code[end:],
            )
            if supplied and rejected:
                return HandlerSignal(
                    "verified",
                    "other",
                    [{"file": rel, "line": line + body[: check.start()].count("\n")}],
                    description="the handler checks the supplied TOTP code against the account secret and rejects an invalid code",
                )
        return None

    @staticmethod
    def _passes_through(bodies: list[Body]) -> bool:
        """Whether a chain link always hands the request on and cannot reject it."""
        if not any(_JS_BARE_NEXT_RE.search(body) for _rel, _line, body in bodies):
            return False
        for _rel, _line, body in bodies:
            if _JS_REQUEST_END_RE.search(body):
                return False
            # A synchronous verify can throw and so reject; only a callback form cannot.
            for match in _JS_VERIFY_RE.finditer(body):
                opening = match.end() - 1
                if body[opening] != "(" or not _JS_CALLBACK_RE.search(body[opening : _matching(body, opening)]):
                    return False
        return True

    def _chain(self, route: dict):
        framework = route.get("framework")
        if framework in _CALL_FRAMEWORKS:
            return self._js_chain(route)
        if framework == "connexion":
            return self._function_chain(route)
        if framework in _PY_FRAMEWORKS or framework == "nestjs":
            return self._decorated_chain(route, framework in _PY_FRAMEWORKS)
        return None

    def route_signal(self, route: dict) -> HandlerSignal | None:
        """Authentication the resolved chain proves, or None for a stack this module does not cover."""
        framework = route.get("framework")
        python = framework in _PY_FRAMEWORKS
        if framework not in _CALL_FRAMEWORKS and not python and framework != "nestjs":
            return None
        found = self._chain(route)
        if found is None or not found[1]:
            return HandlerSignal("unresolved")
        mounted, handler, complete = found
        chain = [*mounted, *handler]
        results = [
            HandlerSignal("unresolved")
            if not ok
            else HandlerSignal("verified", code.scheme, [{"file": code.evidence[0], "line": code.evidence[1]}])
            if isinstance(code, _PackageGuard)
            else self._classify(code, python)
            for ok, code in chain
        ]
        bodies = [body for _ok, code in [*handler, *mounted] if isinstance(code, list) for body in code]
        verified = next((r for r in results if r.signal == "verified"), None)
        if verified:
            return HandlerSignal("verified", verified.scheme, verified.evidence, bodies, verified.description)
        if not complete or any(r.signal == "unresolved" for r in results):
            return HandlerSignal("unresolved", bodies=bodies)
        decoded = next((r for r in results if r.signal == "decode_only"), None)
        if decoded:
            return HandlerSignal("decode_only", "none", decoded.evidence, bodies)
        evidence = [{"file": rel, "line": line} for rel, line, _body in bodies][:_MAX_EVIDENCE]
        return HandlerSignal("none", "none", evidence, bodies)

    def handler_code(self, route: dict) -> str | None:
        """The route's own handler code (registration arguments or decorated function), or None."""
        found = self._chain(route)
        if not found or not found[1] or not all(ok for ok, _code in found[1]):
            return None
        return "\n".join(body for _ok, code in found[1] if isinstance(code, list) for _rel, _line, body in code) or None

    def handler_module(self, route: dict) -> str | None:
        """Repository file that defines the route's own handler, or None when unresolved.

        That is the last registration argument, looked at through repository
        wrappers, or the decorated function. Guards, wrappers, mounted
        middlewares and injected dependencies do not count: a flaw in code many
        routes share is no flaw of each route using it.
        """
        site = self.handler_site(route)
        return site[0] if site else None

    def handler_site(self, route: dict) -> tuple[str, int] | None:
        """(file, line) defining the route's own handler, or None; ``handler_module`` names its file."""
        if route.get("framework") in SOURCE_FRAMEWORKS or route.get("framework") == "graphql":
            # The PHP, Ruby and GraphQL readers record the handler in the inventory.
            module, line = route.get("handler_module"), route.get("handler_module_line")
            return (module, line) if module and line else None
        if route.get("framework") in _CALL_FRAMEWORKS:
            found = self._js_handler_argument(route)
            return self._js_handler_site(found[0], found[1]) if found else None
        if route.get("framework") == "connexion":
            return (route["handler_file"], route["handler_line"]) if self._function_chain(route) else None
        found = self._chain(route)
        if not found or not found[1] or not found[1][0][0] or not found[1][0][1]:
            return None
        return found[1][0][1][0][0], found[1][0][1][0][1]

    def handler_lines(self, route: dict) -> tuple[str, int, int] | None:
        """(file, first line, last line) of the function that handles the route, or None when unresolved.

        A decorator or wrapper around the function does not matter here: the
        lines say which code runs, not who may call it.
        """
        from analyzers.handler_span import handler_end

        framework = route.get("framework")
        if framework in _CALL_FRAMEWORKS:
            found = self._js_handler_argument(route)
            if found is None:
                return None
            rel, handler, start = found
            if _JS_INLINE_RE.search(handler):
                text = self._text(rel) or ""
                return (rel, _line_of(text, start), _line_of(text, start + len(handler))) if start >= 0 else None
            site = self._js_handler_site(rel, handler)
            text = self._text(site[0]) if site else None
            last = handler_end(site[0], text, site[1]) if site and text is not None else None
            return (*site, last) if site and last else None
        if framework not in _PY_FRAMEWORKS:
            return None
        found = self._chain(route)
        if not found or not found[1] or not found[1][0][1]:
            return None
        rel, line, body = found[1][0][1][0]
        return rel, line, line + body.rstrip().count("\n")

    def definition_site(self, rel: str, name: str) -> tuple[str, int] | None:
        """(file, line) defining the JavaScript name ``name`` as ``rel`` uses it, or None.

        An imported name leads to its module: to its top-level definition there,
        else to the module's first line, since a class or an export alias defines
        it in a way this module does not parse. A name of ``rel`` itself needs a
        top-level definition. A module outside the repository or under test
        paths is no site.
        """
        imported = self._js_imports(rel).get(name)
        if imported is None:
            found = self._js_definition(rel, name)
            return (rel, found[0]) if found else None
        module = self._module(rel, imported[0])
        if module is None:
            return None
        found = self._js_definition(module, name if imported[1] == "*" else imported[1])
        return module, found[0] if found else 1

    def middleware_definitions(self, route: dict) -> list[tuple[str, int, int]]:
        """(file, first line, last line) of each repository middleware a call-registered route runs.

        Every registration argument before the handler, then the middlewares
        mounted on a path prefix of the route, resolved to their repository
        definitions; an authentication package guard yields the line that
        configures it. Middlewares mounted without a path run on every route
        and say nothing about this one. A guard such as an identity-overwriting
        middleware decides an access claim about the handler, yet lies in
        neither the handler's nor the registration's file.
        """
        if route.get("framework") not in _CALL_FRAMEWORKS:
            return []
        return self.registration_middleware(
            route.get("handler_file") or "", route.get("handler_line"), route.get("path"), route.get("method")
        )

    def registration_middleware(
        self, rel: str, line: int, path: str | None, method: str | None = None
    ) -> list[tuple[str, int, int]]:
        """``middleware_definitions`` of the call registration at ``rel:line`` for ``path``.

        A last argument that hands the request on, an authentication package
        guard or code that calls ``next()``, is a guard registered for the path,
        not its handler: a later registration or a REST resource generator
        handles the request, as after ``app.get('/api/Users', isAuthorized())``.
        A route chain, ``app.route(path).get(a).put(b)``, registers its guards
        per method, so only its calls for ``method`` and ``all`` count.
        """
        found = self._js_registration({"handler_file": rel, "handler_line": line})
        groups = None
        if found is None:
            found = self._js_route_chain(rel, line, method)
            if found is None:
                return []
            rel, line, text, call, groups = found
        else:
            rel, line, text, call, args = found
            # The path is the registration's first argument; the arguments after it run in order.
            groups = [args[1:]]
        obj, path = call.group("obj"), (path or "").rstrip("/") or "/"
        elements = []
        for args in groups:
            elements += [self._js_element(rel, line, arg) for arg in args[:-1]]
            ok, last = self._js_element(rel, line, args[-1])
            if ok and (
                isinstance(last, _PackageGuard) or any(_JS_BARE_NEXT_RE.search(body) for _rel, _line, body in last)
            ):
                elements.append((ok, last))
        for use in re.finditer(rf"\b{re.escape(obj)}\s*\.\s*use\s*\(", text[: call.start()]):
            mounted = _split_args(text[use.end() : _matching(text, use.end() - 1) - 1])
            if not mounted or mounted[0][:1] not in "'\"`[":
                continue
            prefixes = re.findall(r"['\"`](/[^'\"`]*)['\"`]", mounted[0])
            if any(path == p.rstrip("/*") or path.startswith(p.rstrip("/*") + "/") for p in prefixes):
                elements.extend(self._js_element(rel, _line_of(text, use.start()), m) for m in mounted[1:])
        spans = []
        for ok, code in elements:
            if not ok:
                continue
            if isinstance(code, _PackageGuard):
                if code.evidence is not None:
                    spans.append((code.evidence[0], code.evidence[1], code.evidence[1]))
            elif code:
                rel, line, body = code[0]
                spans.append((rel, line, line + body.count("\n")))
        return list(dict.fromkeys(spans))

    def _js_route_chain(self, rel: str, line: int, method: str | None) -> tuple[str, int, str, re.Match, list] | None:
        """(file, line, text, ``route`` call, argument lists of its chained calls for ``method``) at ``rel:line``.

        Without a method no chained call can be chosen, so a chain yields nothing.
        """
        text = self._text(rel)
        if text is None or not isinstance(line, int) or not method:
            return None
        call = re.compile(r"\b(?P<obj>[\w$]+)\s*\.\s*route\s*\(").search(text, _line_offset(text, line))
        if not call or _line_of(text, call.start()) != line:
            return None
        groups, at = [], _matching(text, call.end() - 1)
        while step := _JS_CHAIN_CALL_RE.match(text, at):
            at = _matching(text, step.end() - 1)
            args = _split_args(text[step.end() : at - 1])
            if args and step["verb"].lower() in (method.lower(), "all"):
                groups.append(args)
        return rel, line, text, call, groups
