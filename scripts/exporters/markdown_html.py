"""exporters/markdown_html.py — convert report Markdown to one standalone HTML page in Python.

The HTML report and the HTML step of the PDF use this converter (decision RE-1). It
parses GitHub-flavoured Markdown with markdown-it-py, gives headings the anchors that
GitHub renders, colours fenced code with Pygments, and embeds the stylesheet and every
local image, so the page loads nothing from other hosts.

The export check (`appsec_analyzer.export_assets`) reads the tokens of the same parser,
so what it accepts is what this module writes.
"""

from __future__ import annotations

import base64
import html
import re
from pathlib import Path

from markdown_it import MarkdownIt
from markdown_it.token import Token
from mdit_py_plugins.anchors import anchors_plugin
from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import get_lexer_by_name
from pygments.util import ClassNotFound

try:
    from shared._slug import github_render_slug
except ImportError:  # pragma: no cover - direct execution from scripts/exporters
    import sys

    sys.path.insert(0, str(Path(__file__).parents[1]))
    from shared._slug import github_render_slug  # noqa: E402

_FORMATTER = HtmlFormatter(style="default", nowrap=True)
_LANGUAGE_RE = re.compile(r"[\w+#.-]+")

# A code element keeps its line breaks and wraps long lines, as Pandoc's page did.
_BASE_CSS = "code{white-space: pre-wrap;}\n"

_IMAGE_TYPES = {".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg"}
_SOURCE_ATTR_RE = re.compile(r'\b(src|srcset)="([^"]*)"')
_EMPTY_HEADER_RE = re.compile(r"<thead>\s*<tr>(?:\s*<th[^>]*>\s*</th>)+\s*</tr>\s*</thead>\s*")


class ConversionError(RuntimeError):
    """The Markdown cannot become a complete standalone page, such as when an image is missing."""


def _highlight(code: str, language: str, _attrs: str) -> str:
    """Colour a fenced code block with Pygments, in the markup Pandoc wrote.

    A known language becomes ``<pre class="sourceCode LANG">``; an unknown one, such as a
    Mermaid diagram left as text, stays ``<pre class="LANG">`` with plain code, which the
    run counts as a diagram it could not draw.
    """
    language = (_LANGUAGE_RE.match(language or "") or [""])[0]
    if not language:
        return f"<pre><code>{html.escape(code)}</code></pre>\n"
    try:
        lexer = get_lexer_by_name(language)
    except ClassNotFound:
        return f'<pre class="{language}"><code>{html.escape(code)}</code></pre>\n'
    return f'<pre class="sourceCode {language}"><code class="sourceCode">{highlight(code, lexer, _FORMATTER)}</code></pre>\n'


def parser() -> MarkdownIt:
    """The report's Markdown dialect: GitHub tables and strikethrough, raw HTML, GitHub heading anchors.

    Bare URLs stay text; the report writes its links explicitly.
    """
    md = MarkdownIt("gfm-like", {"html": True, "linkify": False, "typographer": False, "highlight": _highlight})
    return md.use(anchors_plugin, max_level=6, slug_func=github_render_slug)


def tokens(markdown: str) -> list[Token]:
    """The parsed document, for checks that must see what the page will contain.

    The page drops links the parser considers unsafe, such as ``javascript:``. The check
    sees them anyway, so it can refuse the report instead of passing it silently.
    """
    md = parser()
    md.validateLink = lambda _url: True
    return md.parse(markdown)


def highlight_css() -> str:
    """The colours of highlighted code, scoped to code blocks."""
    return "\n".join(_FORMATTER.get_token_style_defs("code.sourceCode")) + "\n"


def _data_uri(reference: str, base_dir: Path) -> str:
    target = html.unescape(reference).strip()
    if not target or target.startswith(("data:", "#")):
        return reference
    if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.IGNORECASE) or target.startswith(("/", "\\")):
        raise ConversionError(f"report image is not a local file: {target}")
    path = base_dir / target
    kind = _IMAGE_TYPES.get(path.suffix.lower())
    if kind is None:
        raise ConversionError(f"report image has an unsupported type: {target}")
    if ".." in Path(target).parts or not path.is_file():
        raise ConversionError(f"report image not found: {target}")
    return f"data:{kind};base64,{base64.b64encode(path.read_bytes()).decode('ascii')}"


def embed_images(page: str, base_dir: Path) -> str:
    """Replace each local image reference with its content, so the page stands alone.

    A missing, remote, or unsupported image stops the conversion: a report without one
    of its figures looks complete but is not.
    """
    return _SOURCE_ATTR_RE.sub(lambda m: f'{m[1]}="{_data_uri(m[2], base_dir)}"', page)


def markdown_to_page(markdown: str, *, title: str, css: str, base_dir: Path) -> str:
    """One standalone HTML5 page with the stylesheet and images embedded."""
    body = parser().render(markdown)
    # A pipe table whose header cells are all empty has no header row.
    body = _EMPTY_HEADER_RE.sub("", body)
    body = embed_images(body, base_dir)
    style = _BASE_CSS + highlight_css() + css
    return (
        "<!DOCTYPE html>\n"
        '<html xmlns="http://www.w3.org/1999/xhtml" lang="" xml:lang="">\n'
        "<head>\n"
        '<meta charset="utf-8" />\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1.0, user-scalable=yes" />\n'
        f"<title>{html.escape(title)}</title>\n"
        f"<style>\n{style}\n</style>\n"
        "</head>\n"
        f"<body>\n{body}</body>\n"
        "</html>\n"
    )
