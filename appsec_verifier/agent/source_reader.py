"""Read-only, repository-confined source access for the agent (VER-016, VER-017, VER-050).

The agent may read the evidenced code to work out the concrete request, but
only inside the target checkout: a path that resolves outside the repository
root — including via ``..`` or a symlink — is refused, and reads are bounded in
lines and bytes. Files that hold secrets rather than code (``.env``, private
keys, credential stores) and VCS internals (``.git/``) are refused too, judged
on the resolved path, so their content never reaches the model. A path the
file system cannot use, or a file it cannot read, is a SourceAccessError, which
the agent sees as a tool error. This tool never writes.
"""

from __future__ import annotations

import os
import re
from collections import Counter
from pathlib import Path

from ..auth.model_data import _MASK, model_data

# Matched case-insensitively against every part of the resolved path below the repository root.
_SECRET_DIRS = frozenset({".git", ".hg", ".svn", ".ssh", ".aws", ".gnupg", ".docker", ".kube"})
_SECRET_PATHS = {(".claude", ".credentials.json"), (".codex", "auth.json"), ("gh", "hosts.yml"), ("gh", "hosts.yaml"),
                 (".config", "gcloud", "application_default_credentials.json")}
_SECRET_NAMES = frozenset({".envrc", ".netrc", ".npmrc", ".pypirc", ".pgpass", ".htpasswd", ".git-credentials",
                           "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
                           ".yarnrc.yml", ".dockercfg", ".dockerconfigjson", ".vault-token",
                           "credentials.json", "service-account.json", "service_account.json",
                           "secrets.yml", "secrets.yaml", "secrets.json", "secrets.toml"})
_SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".tfstate", ".tfstate.backup")
MAX_SOURCE_BYTES = 1_048_576  # total read cap, before decoding or splitting (VER-036)
# A dotenv file is `.env`, `.env.local`, `.env-prod` or `prod.env`; one named as a template holds no values.
_ENV_FILE = re.compile(r"\.env(?:[._-].*)?|.+\.env")
_ENV_TEMPLATE = re.compile(r"(?:^|[._-])(?:example|sample|template|dist)(?:\.env)?$")
# Walked over but never descended: VCS internals and heavy vendor trees that hold no finding's own source.
_PRUNE_DIRS = frozenset({".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", ".venv", "venv",
                         "dist", "build", ".next", ".nuxt", "__pycache__", ".tox", ".cache", ".idea", "target"})
_FIND_SCAN_CAP = 200_000  # bounded traversal, so a pathological tree cannot stall a finding (VER-036)
_SEARCH_READ_CAP = 64 * 1_048_576  # total bytes one content search reads (VER-036)
_SEARCH_LINE_CAP = 200  # characters of a matching line returned to the model
_SEARCH_TEXT = (3, 200)  # length bounds of a content-search string
_SEARCH_DIR_FILES = 3  # further matching files a directory lists one by one before it becomes one entry


class SourceAccessError(Exception):
    pass


def _holds_secrets(rel: Path) -> bool:
    parts = [p.lower() for p in rel.parts]
    name = parts[-1]
    if any(tuple(parts[-len(suffix):]) == suffix for suffix in _SECRET_PATHS):
        return True
    if any(p in _SECRET_DIRS for p in parts) or name in _SECRET_NAMES or name.endswith(_SECRET_SUFFIXES):
        return True
    return bool(_ENV_FILE.fullmatch(name)) and not _ENV_TEMPLATE.search(name)


class SourceReader:
    def __init__(self, repo_root, *, max_bytes: int = 20000, context_lines: int = 40,
                 max_lines: int = 400, sessions=None):
        self.sessions = sessions
        self.root = Path(repo_root).resolve()
        self.max_bytes = max_bytes
        self.context_lines = context_lines
        self.max_lines = max_lines

    def _resolve(self, relpath: str) -> Path:
        if "\x00" in str(relpath):
            raise SourceAccessError(f"not a file path: {relpath!r}")
        path = self.root / relpath
        p = path.resolve()
        try:
            rel = p.relative_to(self.root)
        except ValueError as exc:
            raise SourceAccessError(f"path escapes the repository: {relpath!r}") from exc
        if (path.is_relative_to(self.root) and path != self.root and _holds_secrets(path.relative_to(self.root))) or (
                rel.parts and _holds_secrets(rel)):
            raise SourceAccessError(f"{relpath!r} holds credentials or VCS data and is not read (VER-016)")
        try:
            is_file = p.is_file()
        except OSError:                   # e.g. a name too long for the file system
            is_file = False
        if not is_file:
            raise SourceAccessError(f"not a readable file: {relpath!r}")
        return p

    def find(self, query: str, *, limit: int = 40) -> dict:
        """Repo-confined file search (VER-016, VER-017): relative paths whose name or path contains `query`,
        case-insensitive, excluding credential, key and VCS files and heavy vendor directories, bounded in
        traversal and count. Read-only; returns names only, never any file content."""
        if not query or "\x00" in query:
            raise SourceAccessError(f"not a search query: {query!r}")
        needle = query.lower().replace("\\", "/")
        matches, scanned = [], 0
        for dirpath, dirnames, filenames in os.walk(self.root):   # followlinks=False: a symlinked dir is not entered
            dirnames[:] = [d for d in dirnames if d.lower() not in _PRUNE_DIRS]
            for name in filenames:
                scanned += 1
                if scanned > _FIND_SCAN_CAP:
                    return {"query": query, "matches": sorted(matches), "truncated": True}
                path = Path(dirpath) / name
                if _holds_secrets(path.relative_to(self.root)):
                    continue
                try:
                    rel = path.resolve().relative_to(self.root)
                except (OSError, ValueError):
                    continue
                if not rel.parts or _holds_secrets(rel):
                    continue
                if needle in str(rel).replace("\\", "/").lower():
                    matches.append(str(rel))
                    if len(matches) >= limit:
                        return {"query": query, "matches": sorted(matches), "truncated": True}
        matches.sort(key=lambda r: (needle not in Path(r).name.lower(), r))   # name matches before path-only matches
        return {"query": query, "matches": matches, "truncated": False}

    def search(self, text: str, *, limit: int = 40, file_limit: int = 40) -> dict:
        """Repo-confined content search (VER-050): the lines that contain `text` as a literal, case-insensitive
        string, as path, line number and the line cut to a fixed length. Past `limit` lines the search goes on
        within the same bounds and names, in up to `file_limit` entries, the further files with the number of
        their matching lines not shown, so a file the walk reaches late, such as a definition behind many usages,
        is not hidden. A directory with more than `_SEARCH_DIR_FILES` such files is one entry with their count,
        so fixtures, generated code or copies in one directory do not crowd out the rest.
        The same exclusions as `find` apply (credential, key and VCS files, heavy vendor directories, symlinks
        that leave the repository); files above the read limit and binary files are skipped, and the traversal
        and the bytes read are bounded. Read-only; the model supplies no pattern, only a string.
        Only the files whose text holds the string are masked, since masking cannot add it there, unless the
        string reaches into what masking inserts (`_masking_may_add`); the answer is the same either way."""
        if not isinstance(text, str) or "\x00" in text or not _SEARCH_TEXT[0] <= len(text.strip()) <= _SEARCH_TEXT[1]:
            raise SourceAccessError(f"a content search needs {_SEARCH_TEXT[0]} to {_SEARCH_TEXT[1]} characters")
        needle = text.lower()
        every_file = self._masking_may_add(needle)
        matches, more = [], {}

        def done(stopped):
            out = {"text": text, "matches": matches, "truncated": stopped or bool(more)}
            if more:
                files, lines = Counter(), Counter()
                for path, n in more.items():
                    files[os.path.dirname(path)] += 1
                    lines[os.path.dirname(path)] += n
                entries, collapsed = [], set()
                for path, n in more.items():
                    folder = os.path.dirname(path)
                    if files[folder] <= _SEARCH_DIR_FILES:
                        entries.append({"path": path, "lines": n})
                    elif folder not in collapsed:
                        collapsed.add(folder)
                        entries.append({"path": (folder or ".") + "/", "files": files[folder], "lines": lines[folder]})
                out["more_files"] = entries[:file_limit]
            return out

        stopped: list[bool] = []
        for rel, decoded in self.texts(stopped):
            unshown = 0
            if not every_file and needle not in decoded.lower():
                continue        # masking every file is most of a search's time
            clean = model_data(decoded, self.sessions)
            for number, line in enumerate(clean.splitlines(), 1):
                if needle in line.lower():
                    if len(matches) < limit:
                        matches.append({"path": rel, "line": number, "text": line.strip()[:_SEARCH_LINE_CAP]})
                    else:
                        unshown += 1
            if unshown:
                more[rel] = unshown
        return done(bool(stopped))

    def texts(self, stopped: list | None = None):
        """(path, text) of every file a content search reads, in its order and under its exclusions and bounds;
        `stopped` gets an entry where a bound ended the walk. The texts are not masked: they are for checks in code
        (VER-008), and the caller sends none of them to the model."""
        scanned = read = 0
        stopped = [] if stopped is None else stopped
        for dirpath, dirnames, filenames in os.walk(self.root):   # followlinks=False: a symlinked dir is not entered
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in _PRUNE_DIRS)
            for name in sorted(filenames):
                scanned += 1
                if scanned > _FIND_SCAN_CAP:
                    stopped.append(True)
                    return
                path = Path(dirpath) / name
                if _holds_secrets(path.relative_to(self.root)):
                    continue
                try:
                    resolved = path.resolve()
                    rel = resolved.relative_to(self.root)
                    if not rel.parts or _holds_secrets(rel) or not resolved.is_file():
                        continue
                    if resolved.stat().st_size > MAX_SOURCE_BYTES:
                        continue
                    if read + resolved.stat().st_size > _SEARCH_READ_CAP:
                        stopped.append(True)
                        return
                    with resolved.open("rb") as stream:
                        data = stream.read(MAX_SOURCE_BYTES + 1)
                except (OSError, ValueError):
                    continue
                read += len(data)
                if len(data) > MAX_SOURCE_BYTES or b"\x00" in data[:8192]:   # grown since stat, or binary
                    continue
                yield str(rel), data.decode("utf-8", errors="replace")

    def _masking_may_add(self, needle: str) -> bool:
        """Whether masking could put `needle` (lower case) into a file whose own text lacks it. Masking replaces a
        value with a bracketed placeholder, quoted where it replaces a number, so only a needle with a bracket or a
        quote, or one inside a placeholder, can. Placeholders that cannot be listed count as reachable."""
        if any(c in needle for c in '[]"'):
            return True
        labels = {_MASK}
        if self.sessions is not None:
            listed = getattr(self.sessions, "placeholder_labels", None)
            if listed is None:
                return True
            labels |= set(listed())
        return any(needle in label.lower() for label in labels)

    def read_all(self, relpath: str) -> str:
        """A whole file under the same confinement and 1 MiB limit as read_window, for checks in code (VER-008);
        the caller sends none of it to the model."""
        p = self._resolve(relpath)
        try:
            with p.open("rb") as stream:
                data = stream.read(MAX_SOURCE_BYTES + 1)
        except OSError as exc:
            raise SourceAccessError(f"cannot read {relpath!r}: {type(exc).__name__}") from exc
        if len(data) > MAX_SOURCE_BYTES:
            raise SourceAccessError("source exceeds the 1 MiB read limit")
        return data.decode("utf-8", errors="replace")

    def read_window(self, relpath: str, around_line: int | None = None, context: int | None = None) -> dict:
        lines = model_data(self.read_all(relpath), self.sessions).splitlines()
        ctx = self.context_lines if context is None else context
        if around_line:
            lo = max(0, around_line - 1 - ctx)
            hi = min(len(lines), around_line - 1 + ctx + 1)
            window, start = lines[lo:hi], lo + 1
        else:
            window, start = lines[: self.max_lines], 1
        text = "\n".join(window)[: self.max_bytes]
        return {"path": relpath, "start_line": start, "text": text}
