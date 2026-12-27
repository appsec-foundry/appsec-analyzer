"""analyzers/php_pages.py: PHP files a web server runs for their own URL.

A plain PHP application has no route table: each file below the document root
answers the request for its path. A file counts as a page when its top-level
code reads request input, starts a session, or builds its answer from other
files. Not counted are files that another file includes, files that refuse to
run on their own, files that only define functions, classes or settings,
plug-in files that register hooks, command-line scripts, and files outside
the document root.

The document root is the topmost folder with an `index.php`. The path is
therefore the one a server with that root would serve, and every page says so
in a note. A page that takes its request path apart serves further routes this
module cannot read, so its file is returned as unread as well.
"""

from __future__ import annotations

import posixpath
import re

from analyzers.php_flow import Tok
from analyzers.php_source import PhpRepository, close, is_op
from analyzers.source_route import MAX_DEPTH, SourceInventory, SourceRoute

FRAMEWORK = "php"
_INPUT = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|php://input|\bfilter_input\s*\(")
_ACTIVE = re.compile(
    r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SESSION|SERVER)\b|php://input|\b(?:session_start|phpinfo|filter_input|include|require)"
)
_HOOKS = re.compile(r"\b(?:add_action|add_filter|add_shortcode|register_activation_hook)\s*\(")
_COMMAND_LINE = re.compile(r"^#!|\$argv\b|\bSTDIN\b|\bphp_sapi_name\s*\(|\bPHP_SAPI\b")
_WEB_ROOTS = {"public", "public_html", "web", "webroot", "htdocs", "html", "www", "docroot"}
#: Folders whose files other files include, by convention.
_PARTS = {"includes", "include", "inc", "lib", "libs", "library", "templates", "template", "views", "view", "partials"}
_INCLUDES = {"include", "include_once", "require", "require_once"}
_METHOD_OF = {"_POST": {"POST"}, "_FILES": {"POST"}, "_GET": {"GET"}, "_REQUEST": {"GET", "POST"}}
_PATH_PARSER = {"explode", "parse_url", "preg_match", "strtok", "preg_split", "dispatch"}


def _top_level(toks: list[Tok]) -> list[Tok]:
    """The tokens that run when the file does, without function and class bodies."""
    out, i = [], 0
    while i < len(toks):
        tok = toks[i]
        named = i + 1 < len(toks) and (toks[i + 1].kind == "name" or is_op(toks[i + 1], "&"))
        word = tok.text.lower() if tok.kind == "name" else ""
        if (
            word in ("function", "class", "interface", "trait", "enum")
            and named
            and not (i and is_op(toks[i - 1], "::"))
        ):
            brace = next((j for j in range(i, len(toks)) if is_op(toks[j], "{", ";")), len(toks))
            i = close(toks, brace) + 1 if brace < len(toks) and is_op(toks[brace], "{") else brace + 1
            continue
        out.append(tok)
        i += 1
    return out


def _reads_input(tok: Tok) -> bool:
    if tok.kind == "var":
        return "$" + tok.text in ("$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES")
    if tok.kind == "name":
        return tok.text.lower() == "filter_input"
    # `"... $_GET[id] ..."` reads input inside a literal.
    return tok.kind in ("str", "shell") and any(
        value == "php://input" if kind == "text" else any(_reads_input(t) for t in value) for kind, value in tok.parts
    )


def _guarded(toks: list[Tok]) -> bool:
    """Whether the file ends itself unless another file defined a constant first."""
    for i, tok in enumerate(toks[:80]):
        if tok.kind != "name" or tok.text.lower() != "defined":
            continue
        after = {t.text.lower() for t in toks[i : i + 14] if t.kind == "name"}
        # `defined('X') or die;`, `defined('X') || exit;`, `if (!defined('X')) { return; }`
        negated = bool(i and is_op(toks[i - 1], "!")) or "or" in after or any(is_op(t, "||") for t in toks[i : i + 6])
        if negated and after & {"die", "exit", "return"}:
            return True
    return False


class _Pages:
    def __init__(self, repository: PhpRepository) -> None:
        self.repo = repository
        self._tops: dict[str, list[Tok]] = {}
        self.included: dict[str, set[str]] = {}
        self.includes: dict[str, list[str]] = {}
        for rel, text in repository.texts.items():
            if not re.search(r"\b(?:include|require)(?:_once)?\b", text, re.I):
                continue
            source = repository.file(rel)
            targets: list[str] = []
            for _at, expression in source.includes(0, len(source.toks)):
                targets += [t for t in repository.resolve(rel, expression) if t != rel and t not in targets]
            self.includes[rel] = targets
            for target in targets:
                self.included.setdefault(target, set()).add(rel)

    def top(self, rel: str) -> list[Tok]:
        if rel not in self._tops:
            self._tops[rel] = _top_level(self.repo.file(rel).toks)
        return self._tops[rel]

    def root_of(self, rel: str) -> str | None:
        """The document root that serves ``rel``: "" for the repository root, None for a file outside any."""
        folders = [""]
        for part in rel.split("/")[:-1]:
            folders.append(posixpath.join(folders[-1], part))
        for folder in folders:
            if posixpath.join(folder, "index.php") in self.repo.texts:
                return self._shared(folder)
        return "" if not self._roots() else None

    def _roots(self) -> list[str]:
        if not hasattr(self, "_found"):
            with_index = sorted(posixpath.dirname(r) for r in self.repo.texts if r.rsplit("/", 1)[-1] == "index.php")
            self._found = [
                f for f in with_index if not any(f != g and (not g or f.startswith(g + "/")) for g in with_index)
            ]
        return self._found

    def _shared(self, folder: str) -> str:
        """Sibling folders with their own `index.php` are folders of one site, unless a name says web root."""
        roots = self._roots()
        parent = posixpath.dirname(folder)
        if folder.rsplit("/", 1)[-1].lower() in _WEB_ROOTS or not folder:
            return folder
        return parent if sum(posixpath.dirname(r) == parent for r in roots) > 1 else folder

    def closure(self, rel: str) -> list[str]:
        """The page and the files it includes, over several levels."""
        found, level = [rel], [rel]
        for _ in range(MAX_DEPTH):
            level = [t for r in level for t in self.includes.get(r, []) if t not in found]
            found += dict.fromkeys(level)
            if not level:
                break
        return found

    def is_page(self, rel: str) -> bool:
        text = self.repo.texts[rel]
        if not _ACTIVE.search(text) or _HOOKS.search(text) or _COMMAND_LINE.search(text):
            return False
        if rel in self.included or rel.lower().endswith((".inc.php", ".class.php", ".tpl.php", ".blade.php")):
            return False
        top = self.top(rel)
        if _guarded(top) or not top:
            return False
        if any(
            _reads_input(t)
            or (t.kind == "var" and t.text == "_SESSION")
            or (t.kind == "name" and t.text.lower() in ("session_start", "phpinfo"))
            for t in top
        ):
            return True
        if _PARTS & set(rel.lower().split("/")[:-1]) or self.repo.file(rel).namespace:
            return False
        loaded = [e for _i, e in self.repo.file(rel).includes(0, len(self.repo.file(rel).toks))]
        # A front controller only starts its framework, whose routes stand for it.
        return (
            any(is_op(t, "{", "=") or t.kind == "str" for t in top)
            and bool(loaded)
            and not any("autoload" in e or "bootstrap" in e for e in loaded)
        )

    def methods(self, rel: str) -> list[str]:
        """The methods whose input the page reads; GET when none names one.

        A file only this page includes is part of it. What a shared file reads
        belongs to no single page.
        """
        found: set[str] = set()
        for part in self.closure(rel):
            if part != rel and len(self.included[part]) > 1:
                continue
            toks = self.repo.file(rel).toks if part == rel else self.top(part)
            for i, tok in enumerate(toks):
                if tok.kind == "var":
                    found |= _METHOD_OF.get(tok.text, set())
                elif tok.kind == "str":
                    value = "".join(p[1] for p in tok.parts if p[0] == "text")
                    if value == "php://input":
                        found.add("POST")
                    elif value in ("PUT", "PATCH", "DELETE", "POST", "GET") and self._compared(toks, i):
                        found.add(value)
        return sorted(found, key=("GET", "POST", "PUT", "PATCH", "DELETE").index) or ["GET"]

    @staticmethod
    def _compared(toks: list[Tok], i: int) -> bool:
        near = toks[max(0, i - 8) : i + 9]
        named = any(t.kind == "str" and any("REQUEST_METHOD" in str(p[1]) for p in t.parts) for t in near)
        return named and any(is_op(t, "==", "===", "!=", "!==") for t in near)

    def parses_path(self, rel: str) -> bool:
        """Whether the page takes the request path apart to choose what it runs."""
        statement: list[Tok] = []
        for tok in self.top(rel):
            if is_op(tok, ";", "{", "}"):
                names = {t.text.lower() for t in statement if t.kind == "name"}
                keys = {p[1] for t in statement if t.kind == "str" for p in t.parts if p[0] == "text"}
                if keys & {"REQUEST_URI", "PATH_INFO", "REDIRECT_URL"} and names & _PATH_PARSER:
                    return True
                statement = []
            else:
                statement.append(tok)
        return False


def add_pages(repository: PhpRepository, out: SourceInventory) -> None:
    """Add the pages of ``repository`` and name files whose request input no found entry point explains."""
    if not any(_ACTIVE.search(text) for text in repository.texts.values()):
        return
    framework_routes = bool(out.routes)
    pages = _Pages(repository)
    explained: set[str] = set()
    for rel in sorted(repository.texts):
        root = pages.root_of(rel)
        if root is None:
            continue
        if rel not in pages.included and pages.parses_path(rel) and not framework_routes:
            out.unread.add(rel)
        if not pages.is_page(rel):
            continue
        shown = posixpath.relpath(rel, root) if root else rel
        path = "/" + (shown[: -len("index.php")] if shown.rsplit("/", 1)[-1] == "index.php" else shown)
        explained.update(pages.closure(rel))
        for method in pages.methods(rel):
            out.routes.append(
                SourceRoute(method, path, FRAMEWORK, rel, 1, notes=[f"PHP page, document root {root or '.'} assumed"])
            )
    if framework_routes:
        return
    for rel, text in repository.texts.items():
        # Input read by code no page includes in a way this module can follow, such as a class loaded by name.
        if rel in explained or rel in pages.included or not _INPUT.search(text):
            continue
        if _COMMAND_LINE.search(text) or _guarded(pages.top(rel)):
            continue
        if any(_reads_input(tok) for tok in repository.file(rel).toks):
            out.unread.add(rel)


def page_files(repository: PhpRepository) -> dict[str, list[str]]:
    """Per page the files only it includes: their code runs for its request."""
    pages = _Pages(repository)
    return {
        rel: [part for part in pages.closure(rel)[1:] if len(pages.included[part]) == 1]
        for rel in pages.includes
        if rel not in pages.included
    }
