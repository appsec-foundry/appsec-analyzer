"""analyzers/source_handlers.py: the code that runs for a route whose reader names its function.

`route_inventory` names the registration and the controller method of a route,
or the resolver of a GraphQL operation. This module gives the lines of that
code, of an inline handler, or of a PHP page with the files only it includes, so that checks can tell which route
reaches a line. It proves nothing about authentication.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from shared._path_guard import is_safe_to_read

from analyzers import handler_span, php_pages, ruby_source
from analyzers.graphql_operations import handler_end
from analyzers.php_source import PhpFile, PhpRepository, close, is_op
from analyzers.ruby_source import Stmt
from analyzers.source_route import FRAMEWORKS

_MAX_FILE_BYTES = 1_000_000

Span = tuple[str, int, int]


class SourceHandlers:
    def __init__(self, root: Path, files: list[str]) -> None:
        self.root = root
        self.files = files
        self._texts: dict[str, str | None] = {}
        self._php: dict[str, PhpFile] = {}
        self._ruby: dict[str, list[Stmt]] = {}
        self._pages: dict[str, list[str]] | None = None

    def _text(self, rel: str) -> str | None:
        if rel not in self._texts:
            path = self.root / rel
            try:
                usable = path.is_file() and is_safe_to_read(path, self.root) and path.stat().st_size <= _MAX_FILE_BYTES
                self._texts[rel] = path.read_text(encoding="utf-8", errors="replace") if usable else None
            except OSError:
                self._texts[rel] = None
        return self._texts[rel]

    def spans(self, route: Mapping[str, Any]) -> list[Span]:
        """(file, first line, last line) of the route's own code, empty when the source does not show it."""
        framework = route.get("framework")
        if framework == "graphql":
            rel, line = route.get("handler_module"), route.get("handler_module_line")
            text = self._text(rel) if rel and line else None
            last = handler_end(rel, text, line) if text is not None else None
            return [(rel, line, last)] if last else []
        if framework in handler_span.FRAMEWORKS:
            rel, line = route.get("handler_module"), route.get("handler_module_line")
            text = self._text(rel) if rel and line else None
            last = handler_span.handler_end(rel, text, line) if text is not None else None
            return [(rel, line, last)] if last else []
        if framework not in FRAMEWORKS:
            return []
        if framework == php_pages.FRAMEWORK:
            return self._page(route["handler_file"])
        if route.get("handler_module") and route.get("handler_module_line"):
            rel, line = route["handler_module"], route["handler_module_line"]
        else:
            rel, line = route["handler_file"], route["handler_line"]
        text = self._text(rel)
        if text is None:
            return []
        last = self._ruby_end(rel, text, line) if rel.endswith(".rb") else self._php_end(rel, text, line)
        return [(rel, line, last)] if last else []

    def _page(self, rel: str) -> list[Span]:
        if self._pages is None:
            texts = {f: text for f in self.files if f.endswith(".php") and (text := self._text(f)) is not None}
            self._pages = php_pages.page_files(PhpRepository(texts))
        out = []
        for part in [rel, *self._pages.get(rel, [])]:
            if (text := self._text(part)) is not None:
                out.append((part, 1, text.count("\n") + 1))
        return out

    def _php_end(self, rel: str, text: str, line: int) -> int | None:
        """The end of the function, or of the statement with a closure, that starts at ``line``."""
        source = self._php.setdefault(rel, PhpFile(rel, text))
        toks = source.toks
        first = next((i for i, t in enumerate(toks) if t.line >= line), None)
        if first is None or toks[first].line != line:
            return None
        for i in range(first, len(toks)):
            if is_op(toks[i], "{"):
                end = close(toks, i)
                return toks[end].line if end < len(toks) else None
            if is_op(toks[i], ";", "}"):
                return None
        return None

    def _ruby_end(self, rel: str, text: str, line: int) -> int | None:
        body = self._ruby.setdefault(rel, ruby_source.parse(text))

        def find(statements: list[Stmt]) -> int | None:
            for stmt in statements:
                if stmt.line == line and stmt.body is not None and stmt.keyword in ("def", ""):
                    return stmt.end
                if stmt.body and stmt.line <= line <= stmt.end and (found := find(stmt.body)):
                    return found
            return None

        return find(body)
