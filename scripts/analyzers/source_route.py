"""analyzers/source_route.py: the route record and helpers the PHP and Ruby route readers share."""

from __future__ import annotations

from dataclasses import dataclass, field

#: Stands in a path for every part the source does not state, so that a path is never guessed.
UNKNOWN = "{unknown}"
#: Frameworks whose routes `php_routes` and `ruby_routes` return with the handler resolved.
FRAMEWORKS = frozenset({"laravel", "symfony", "slim", "php", "rails", "sinatra"})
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
