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

import re

WILDCARDS = "*?"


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


def glob_to_regex(glob: str) -> re.Pattern[str]:
    """Convert a gitignore-style glob to a regex. ``**`` matches any depth."""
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
