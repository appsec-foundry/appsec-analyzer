"""analyzers/source_route.py: the route record and helpers the route readers share."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

#: Stands in a path for every part the source does not state, so that a path is never guessed.
UNKNOWN = "{unknown}"
#: Frameworks whose routes `php_routes` and `ruby_routes` return with the handler resolved.
FRAMEWORKS = frozenset({"laravel", "symfony", "slim", "php", "rails", "sinatra"})
#: What the route readers write for a route that answers every method: the word each framework uses.
ANY_METHOD = frozenset({"ANY", "ALL"})
#: Include, group and scope levels followed before a chain is cut.
MAX_DEPTH = 8
#: Places one route file is loaded from that are kept.
MAX_CONTEXTS = 16


@dataclass
class SourceRoute:
    """One HTTP entry point: where it is registered and, when found, the code that handles it."""

    method: str
    path: str
    framework: str
    file: str
    line: int
    module: str | None = None
    module_line: int | None = None
    authn: str = "unknown"
    authz: str = "unknown"
    notes: list[str] = field(default_factory=list)
    #: Lines of ``file`` that declare a guard for this route.
    guard_lines: list[int] = field(default_factory=list)


@dataclass
class SourceInventory:
    """Routes found, and the files that register routes this package could not read completely."""

    routes: list[SourceRoute] = field(default_factory=list)
    unread: set[str] = field(default_factory=set)

    def add(self, route: SourceRoute) -> None:
        self.routes.append(route)
        if UNKNOWN in route.path or route.method == "UNKNOWN":
            self.unread.add(route.file)


def join(*parts: str) -> str:
    """Join path parts with single slashes and one leading slash."""
    return "/" + "/".join(p for part in parts if (p := part.strip("/")))


@dataclass(frozen=True)
class Guards:
    """What the guards registered around a route say about sign-in and permission."""

    authn: bool = False
    authz: bool = False

    def __or__(self, other: Guards) -> Guards:
        return Guards(self.authn or other.authn, self.authz or other.authz)

    def signals(self, value: str = "middleware_present") -> dict[str, str]:
        return {"authn": value if self.authn else "unknown", "authz": value if self.authz else "unknown"}


_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_NO_ACCESS_GUARD = {
    "csrf",
    "xsrf",
    "throttle",
    "throttler",
    "throttling",
    "rate",
    "limit",
    "limiter",
    "captcha",
    "forgery",
}
_NO_ACCESS_GUARD |= {"optional", "recaptcha", "feature", "flag"}
# These let in or turn away by the opposite condition, as `RedirectAuthenticatedUserMixin` does.
_NO_ACCESS_GUARD |= {"redirect", "unauthenticated", "anonymous", "guest", "not"}
_SIGN_IN = set(
    "jwt bearer passport session sessions login logged local auth authn authenticate authenticated authentication token "
    "oauth oidc saml sso basic unauthorized clerk cognito firebase keycloak".split()
)
_PERMISSION = set(
    "role roles permission permissions policy policies ability abilities acl rbac owner ownership admin admins "
    "administrator superuser superadmin staff scope scopes authorize authorized authorization authz tenant member "
    "membership privilege privileges casl claims".split()
)
#: Starts the note on a guard whose name says neither; what it checks needs a review.
UNKNOWN_GUARD = "guard with unknown purpose: "


def words(name: str) -> set[str]:
    """The lower-case words of a camel-case or snake-case name."""
    return {word.lower() for word in _WORD_RE.findall(name)}


def named_guards(names: Iterable[str]) -> tuple[Guards, list[str]]:
    """What the names of access guards say, and the names that say nothing.

    A name is a signal, never proof. A guard that checks a permission needs a signed-in caller,
    so it counts for both.
    """
    found, unknown = Guards(), []
    for name in names:
        parts = words(name)
        if parts & _NO_ACCESS_GUARD:
            continue
        if parts & _PERMISSION:
            found |= Guards(True, True)
        elif parts & _SIGN_IN or {"api", "key"} <= parts or {"o", "auth"} <= parts:
            found |= Guards(authn=True)
        elif name not in unknown:
            unknown.append(name)
    return found, unknown


def signals(found: Guards, value: str, inherited: Guards = Guards(), inherited_value: str = "middleware_present"):
    """``(authn, authz)`` of a route from its own guards and those set up around it."""
    return tuple(
        value if own else inherited_value if outer else "unknown"
        for own, outer in ((found.authn, inherited.authn), (found.authz, inherited.authz))
    )
