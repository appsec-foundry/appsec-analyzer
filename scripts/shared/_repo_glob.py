"""One rule for brackets in repository path patterns.

Component inventories match files with ``*``, ``**`` and ``?`` only. Brackets,
parentheses and braces are literal, because frameworks use them in real folder
and file names: Next.js ``app/api/[id]/route.ts`` and ``(shop)``, SvelteKit
``[[lang]]``, Nuxt ``[...slug].vue``. Python's ``Path.glob``, ``glob`` and
``fnmatch`` read ``[id]`` as a one-character class instead, so an existing
file is not found and a sibling such as ``app/api/i/route.ts`` matches in its
place.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Callable, Iterable

WILDCARDS = "*?"
# Compiled globs kept for reuse. Component inventories hold up to 20,000 source
# references; a smaller cache that each ownership check cycles through would miss
# every time, and a large repository would compile the same patterns again and again.
GLOB_CACHE_SIZE = 65536


def is_pattern(path: str) -> bool:
    """Whether a component path has a wildcard; a path without one names a file or a folder."""
    return any(token in path for token in WILDCARDS)


def literal_prefix(pattern: str) -> str:
    """The part of a pattern before its first wildcard."""
    return re.split(r"[*?]", pattern, maxsplit=1)[0]


def stdlib_pattern(pattern: str) -> str:
    """The pattern for ``Path.glob``, ``glob`` or ``fnmatch``, with brackets literal.

    Their wildcards keep their meaning; only ``[`` is escaped as ``[[]``.
    """
    return pattern.replace("[", "[[]")


@functools.lru_cache(maxsize=GLOB_CACHE_SIZE)
def glob_to_regex(glob: str) -> re.Pattern[str]:
    """Convert a gitignore-style glob to a regex. ``**`` matches any depth.

    A path without a wildcard becomes a regex that matches only that exact string.
    """
    parts: list[str] = []
    i = 0
    while i < len(glob):
        ch = glob[i]
        if ch == "*":
            if i + 1 < len(glob) and glob[i + 1] == "*":
                parts.append(".*")
                i += 2
                # Skip a trailing slash so `routes/**` matches `routes/foo`.
                if i < len(glob) and glob[i] == "/":
                    i += 1
            else:
                parts.append("[^/]*")
                i += 1
        elif ch == "?":
            parts.append("[^/]")
            i += 1
        elif ch in r".+()[]{}|^$\\":
            parts.append(re.escape(ch))
            i += 1
        else:
            parts.append(ch)
            i += 1
    return re.compile(r"\A" + "".join(parts) + r"\Z")


def owns(pattern: str, file: str) -> bool:
    """Whether a component path covers a file: a glob match, or the file below a folder without wildcards."""
    return bool(glob_to_regex(pattern).fullmatch(file)) or (
        not is_pattern(pattern) and file.startswith(pattern.rstrip("/") + "/")
    )


def _canonical(path: str) -> bool:
    """A repository-relative path without backslash, leading slash, colon, or empty, `.` or `..` part."""
    return (
        bool(path)
        and "\\" not in path
        and not path.startswith("/")
        and ":" not in path
        and not any(part in {"", ".", ".."} for part in path.split("/"))
    )


class PathIndex:
    """The paths of one component, prepared for many ownership checks.

    `owns(file)` answers as a scan of every path with `glob_to_regex` would: a
    path covers the file when it matches as a glob, or, without a wildcard, when
    the file lies below it. A path without a wildcard is looked up in a set, so a
    check costs the same however many literal files a component lists; only real
    globs are matched one by one. A path that is not a canonical repository path
    covers nothing, and a file that is not one is covered by nothing.
    `listed` holds every path as given.
    """

    def __init__(self, paths: Iterable[object] | None = ()):
        self.listed: set[str] = set()
        self._literal: set[str] = set()
        self._globs: dict[str, re.Pattern[str]] = {}
        for path in paths or ():
            self.add(path)

    def add(self, path: object) -> None:
        if not isinstance(path, str):
            return
        self.listed.add(path)
        pattern = path.rstrip("/")
        if not _canonical(pattern):
            return
        if is_pattern(pattern):
            self._globs.setdefault(pattern, glob_to_regex(pattern))
        else:
            self._literal.add(pattern)

    def owns(self, file: object) -> bool:
        if not isinstance(file, str) or not _canonical(file):
            return False
        if file in self._literal:
            return True
        if self._literal:
            slash = file.find("/")
            while slash != -1:
                if file[:slash] in self._literal:
                    return True
                slash = file.find("/", slash + 1)
        return any(regex.fullmatch(file) for regex in self._globs.values())


def glob_matcher(globs: Iterable[object]) -> Callable[[str], bool]:
    """Whether a path matches one of the globs as a whole; a folder does not cover the files below it.

    Equal to `any(glob_to_regex(g).search(path) for g in globs)` over the
    non-empty string globs, with globs without a wildcard compared as strings.
    """
    literal: set[str] = set()
    regexes: list[re.Pattern[str]] = []
    for glob in globs:
        if not isinstance(glob, str) or not glob:
            continue
        if is_pattern(glob):
            regexes.append(glob_to_regex(glob))
        else:
            literal.add(glob)
    return lambda path: path in literal or any(regex.search(path) for regex in regexes)
