"""Compare what lockfiles and manifests record about dependencies (REQ-058).

Offline and without a package manager. A lockfile whose entry points to another package or another content than its
name says is a known way to slip in code, and nobody notices it in a review of thousands of lines.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit

OTHER_PACKAGE, OTHER_CONTENT, UNENCRYPTED = "other-package", "other-checksum", "unencrypted-download"
DIRECT, NO_CHECKSUM = "direct-source", "missing-checksum"

_NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json")
_PYTHON_LOCKS = ("poetry.lock", "uv.lock")
LOCKS = (*_NPM_LOCKS, "yarn.lock", "pnpm-lock.yaml", *_PYTHON_LOCKS)
_REQUIREMENTS = re.compile(r"(?:.*[-_.])?requirements(?:[-_.].*)?\.(?:txt|in)")
_SCHEME = re.compile(r"(?:git\+)?(http|git)://", re.IGNORECASE)
_URL = re.compile(r"(?:git\+)?(?:https?|git|ssh|git\+ssh)://[^\s\"',;}\]]+", re.IGNORECASE)
_LOOPBACK = re.compile(r"(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?)")
_GIT = re.compile(r"(?:git(?:\+\w+)?|ssh)://|git@|(?:github|gitlab|bitbucket|gist):", re.IGNORECASE)
_SHORTHAND = re.compile(r"[\w.-]+/[\w.-]+(?:#.*)?")
_SPEC = re.compile(r'"?((?:@[^/@\s"]+/)?[^@\s"]+)@([^"]*)"?')
_CHECKSUM = re.compile(r"\b(sha\d+)-([A-Za-z0-9+/=]+)")
_ALIAS = re.compile(r"npm:((?:@[^/@\s\"]+/)?[^@\s\"]+)")
_GROUPS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


@dataclass(frozen=True)
class Entry:
    """One locked package: every name it may be loaded from, and where it comes from."""

    names: frozenset[str]
    version: str
    url: str
    checksums: frozenset[tuple[str, str]]
    line: int
    # An entry without a checksum counts only where the format records one.
    needs_checksum: bool = True

    @property
    def name(self) -> str:
        return min(self.names, default="")


def is_lock(path: str) -> bool:
    return PurePosixPath(path).name in LOCKS


def _checksums(text: str) -> frozenset[tuple[str, str]]:
    return frozenset(_CHECKSUM.findall(text or ""))


def _npm_entries(text: str) -> Iterator[Entry]:
    document = json.loads(text)
    aliases = frozenset(_ALIAS.findall(text))
    position = 0

    def line(key: str) -> int:
        # Entries come in file order, so the search continues where the last one ended.
        nonlocal position
        found = text.find(json.dumps(key, ensure_ascii=False) + ":", position)
        if found < 0:
            found = max(0, text.find(json.dumps(key, ensure_ascii=False) + ":"))
        position = found
        return text.count("\n", 0, found) + 1

    packages = document.get("packages")
    if isinstance(packages, dict):
        rows = [
            (key, key.rpartition("node_modules/")[2], row) for key, row in packages.items() if "node_modules/" in key
        ]
    else:
        rows, stack = [], [document.get("dependencies")]
        while stack:
            level = stack.pop()
            for name, row in level.items() if isinstance(level, dict) else ():
                if isinstance(row, dict):
                    rows.append((name, name, row))
                    stack.append(row.get("dependencies"))
    for key, name, row in rows:
        if not isinstance(row, dict) or row.get("link") or row.get("inBundle") or row.get("bundled"):
            continue
        version, url = str(row.get("version") or ""), str(row.get("resolved") or "")
        names = {name}
        if (declared := row.get("name")) in aliases:
            names.add(str(declared))
        if version.startswith("npm:"):  # The alias form of lockfile version 1.
            names.update(_ALIAS.findall(version))
        elif not url and _URL.match(version):
            url = version
        yield Entry(frozenset(names), version, url, _checksums(str(row.get("integrity") or "")), line(key))


def _yarn_entries(text: str) -> Iterator[Entry]:
    berry = "__metadata:" in text
    lines = text.splitlines()
    starts = [
        i for i, line in enumerate(lines) if line and not line[0].isspace() and line.endswith(":") and line[0] != "#"
    ]
    for start, end in zip(starts, [*starts[1:], len(lines)], strict=False):
        if lines[start] == "__metadata:":
            continue
        fields = {}
        for line in lines[start + 1 : end]:
            if line.startswith("  ") and not line.startswith("   "):
                key, _, value = line.strip().partition(" ")
                fields[key.rstrip(":")] = value.strip().strip('"')
        names, header = set(), lines[start][:-1]
        for spec in header.strip('"').split(", "):
            if match := _SPEC.fullmatch(spec.strip().strip('"')):
                names.add(match[1])
                # A berry range is always "npm:^1"; only an alias names a package behind it.
                names.update(n for n in _ALIAS.findall(match[2]) if not berry or "@" in match[2][5:])
        url, checksums = fields.get("resolved", ""), _checksums(fields.get("integrity", ""))
        version, plain = fields.get("version", ""), True
        if berry:
            target = _SPEC.fullmatch(fields.get("resolution", ""))
            source = target[2] if target else ""
            if source.startswith("npm:"):
                archive = re.search(r"__archiveUrl=([^&\s]+)", source)
                url = unquote(archive[1]) if archive else f"https://registry/{target[1]}/-/x.tgz"
            else:
                plain = bool(_GIT.match(source) or _URL.match(source))
                url = source if plain else ""
                version = ""  # A patched or local copy has a checksum of its own.
            family, _, digest = fields.get("checksum", "").rpartition("/")
            checksums = frozenset({(f"yarn-{family}", digest)} if digest else ())
            # Packages for other platforms have no checksum until they are installed.
            plain = plain and "conditions" not in fields
        yield Entry(frozenset(names), version, url, checksums, start + 1, plain)


def _pnpm_entries(text: str) -> Iterator[Entry]:
    lines = text.splitlines()
    section, key, at = "", "", 0
    for number, line in enumerate(lines, 1):
        if line and not line[0].isspace():
            section = line.partition(":")[0]
        elif section == "packages" and re.match(r"  \S", line) and line.rstrip().endswith(":"):
            key, at = line.strip()[:-1].strip("'\"").lstrip("/"), number
        elif section == "packages" and key and line.startswith("    resolution:"):
            block = [line, *(row for row in lines[number : number + 6] if row.startswith("      "))]
            value = " ".join(block)
            bare = key.partition("(")[0]
            match = re.fullmatch(r"((?:@[^/@]+/)?[^/@]+)[/@]([^_]+).*", bare)
            url = next(iter(_URL.findall(value)), "")
            if _URL.match(bare) or not match:
                yield Entry(frozenset(), "", url or bare, _checksums(value), at, False)
            else:
                named = _URL.search(match[2])
                source = url or (named[0] if named else f"https://registry/{match[1]}/-/x.tgz")
                yield Entry(frozenset({match[1]}), match[2], source, _checksums(value), at)
            key = ""


def _python_entries(text: str) -> Iterator[Entry]:
    position = 0
    for row in tomllib.loads(text).get("package") or []:
        name, source = str(row.get("name") or ""), row.get("source") or {}
        position = max(0, text.find(f'name = "{name}"', position))
        line = text.count("\n", 0, position) + 1
        position += 1
        kind = source.get("type")
        # A registry index is no direct source; only its connection matters.
        url = str(source.get("git") or source.get("url") or source.get("registry") or "")
        if "git" in source or kind == "git":
            url = url if url.startswith("git") else f"git+{url}"
        direct = "git" in source or "url" in source and kind in (None, "url", "git")
        yield Entry(frozenset(), name if direct else "", url, frozenset(), line, False)


def _tarball_name(url: str) -> str | None:
    """The package a registry address delivers, or None for any other address."""
    before, separator, _ = unquote(urlsplit(url).path).partition("/-/")
    if not separator:
        return None
    parts = before.strip("/").split("/")
    return "/".join(parts[-2:]) if len(parts) > 1 and parts[-2].startswith("@") else parts[-1]


def _unencrypted(url: str) -> bool:
    if not (match := _SCHEME.match(url)):
        return False
    host = url[match.end() :].partition("/")[0].rpartition("@")[2]
    return not _LOOPBACK.match(host)


def _direct(url: str) -> bool:
    """Whether npm loads this address from Git or the web instead of a registry."""
    if _GIT.match(url):
        return True
    # GitHub's registry serves packages under /download/ instead of /-/.
    return bool(_URL.match(url)) and _tarball_name(url) is None and urlsplit(url).hostname != "npm.pkg.github.com"


def _manifest(path: str, text: str) -> Iterator[tuple[str, int, str]]:
    """Sources that a package.json or requirements file names itself."""
    if PurePosixPath(path).name == "package.json":
        document = json.loads(text)
        for group in _GROUPS:
            rows = document.get(group) if isinstance(document, dict) else None
            for name, spec in rows.items() if isinstance(rows, dict) else ():
                if not isinstance(spec, str):
                    continue
                line = text.count("\n", 0, max(0, text.find(json.dumps(name, ensure_ascii=False)))) + 1
                if _unencrypted(spec):
                    yield UNENCRYPTED, line, name
                elif _GIT.match(spec) or _URL.match(spec) or _SHORTHAND.fullmatch(spec):
                    yield DIRECT, line, name
        return
    for number, raw in enumerate(text.splitlines(), 1):
        line = re.split(r"(?:^|\s)#", raw)[0].strip()
        if match := _URL.search(line):
            name = re.split(r"[\s@\[;]", line)[0] if "@" in line.partition("://")[0] else ""
            if _unencrypted(match[0]):
                yield UNENCRYPTED, number, name
            elif not re.match(r"-(?:i|f)\b|--(?:extra-)?index-url|--find-links", line):
                yield DIRECT, number, name


_READERS = {
    **dict.fromkeys(_NPM_LOCKS, _npm_entries),
    "yarn.lock": _yarn_entries,
    "pnpm-lock.yaml": _pnpm_entries,
    **dict.fromkeys(_PYTHON_LOCKS, _python_entries),
}


def _lock_signs(name: str, entries: list[Entry]) -> Iterator[tuple[str, int, str]]:
    python = name in _PYTHON_LOCKS
    recorded = any(entry.checksums for entry in entries)
    for entry in entries:
        label = entry.version if python else entry.name
        if _unencrypted(entry.url):
            yield UNENCRYPTED, entry.line, label
        elif python and label or not python and _direct(entry.url):
            yield DIRECT, entry.line, label
        delivered = None if python else _tarball_name(entry.url)
        if delivered and entry.names and delivered.lower() not in {n.lower() for n in entry.names}:
            yield OTHER_PACKAGE, entry.line, label
        if recorded and entry.needs_checksum and entry.url and not entry.checksums and not _direct(entry.url):
            yield NO_CHECKSUM, entry.line, label


def compare(files: Mapping[str, bytes]) -> tuple[list[dict], list[dict], list[dict]]:
    """Signs, notes and unreadable files; one row per file and kind with the first package and their number."""
    found: dict[tuple[str, str], list[tuple[int, str]]] = {}
    unread: list[dict] = []
    # Checksums of one version differ between algorithms, so only the same algorithm is compared.
    known: dict[tuple[str, str, str], dict[str, tuple[str, int]]] = {}
    for path, data in sorted(files.items()):
        name = PurePosixPath(path).name
        text = data.decode("utf-8", "replace")
        try:
            if reader := _READERS.get(name):
                entries = list(reader(text))
                rows = list(_lock_signs(name, entries))
                for entry in entries:
                    if entry.name and entry.version and not _direct(entry.url):
                        package = _tarball_name(entry.url) or entry.name
                        version = _ALIAS.sub("", entry.version).lstrip("@")
                        for kind, digest in entry.checksums:
                            known.setdefault((package, version, kind), {}).setdefault(digest, (path, entry.line))
            elif name == "package.json" or _REQUIREMENTS.fullmatch(name):
                beside = {str(PurePosixPath(path).parent / lock) for lock in LOCKS}
                # The lockfile beside a package.json already names the same sources.
                rows = [] if name == "package.json" and beside & files.keys() else list(_manifest(path, text))
            else:
                continue
        except (ValueError, AttributeError, TypeError, RecursionError):
            unread.append({"path": path, "reason": "not readable as a dependency file"})
            continue
        for sign, line, package in rows:
            found.setdefault((path, sign), []).append((line, package))
    for (package, _, _), digests in known.items():
        if len(digests) > 1:
            for path, line in digests.values():
                found.setdefault((path, OTHER_CONTENT), []).append((line, package))
    rows = [
        {"sign": sign, "file": path, "line": hits[0][0], "package": hits[0][1][:214], "packages": len(hits)}
        for (path, sign), hits in found.items()
    ]
    notes = [row for row in rows if row["sign"] in (DIRECT, NO_CHECKSUM)]
    return [row for row in rows if row not in notes], notes, unread
