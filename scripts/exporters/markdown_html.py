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
from html.parser import HTMLParser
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


def image_references(markdown: str) -> list[str]:
    """The images the page will show, in document order. An image written in code is text, not an image."""
    references = []
    for block in tokens(markdown):
        pending = list(block.children or ())
        while pending:
            token = pending.pop(0)
            if token.type == "image":
                references.append(str(token.attrGet("src") or ""))
            pending[:0] = token.children or ()
    return references


def highlight_css() -> str:
    """The colours of highlighted code, scoped to code blocks."""
    return "\n".join(_FORMATTER.get_token_style_defs("code.sourceCode")) + "\n"


def _data_uri(reference: str, base_dir: Path) -> str:
    target = reference.strip()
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


class _ImageTags(HTMLParser):
    """Find the tags that load an image, with the embedded form of each.

    Reports quote code and attack examples such as ``src="javascript:..."``. Only a real tag
    loads something, so the page is read as HTML instead of searched for text like an attribute.
    """

    def __init__(self, page: str, base_dir: Path) -> None:
        super().__init__(convert_charrefs=False)
        self.base_dir = base_dir
        self.edits: list[tuple[int, int, str]] = []
        self._lines = [0, *(match.end() for match in re.finditer("\n", page))]
        self.feed(page)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        embedded = [
            (name, _data_uri(value, self.base_dir) if value and name in ("src", "srcset") else value)
            for name, value in attrs
        ]
        if embedded == attrs:
            return
        line, column = self.getpos()
        start, source = self._lines[line - 1] + column, self.get_starttag_text() or ""
        written = "".join(f" {n}" if v is None else f' {n}="{html.escape(v)}"' for n, v in embedded)
        self.edits.append((start, start + len(source), f"<{tag}{written}{' />' if source.endswith('/>') else '>'}"))


def embed_images(page: str, base_dir: Path) -> str:
    """Replace each local image reference with its content, so the page stands alone.

    A missing, remote, or unsupported image stops the conversion: a report without one
    of its figures looks complete but is not.
    """
    parts, last = [], 0
    for start, end, tag in _ImageTags(page, base_dir).edits:
        parts += page[last:start], tag
        last = end
    return "".join(parts) + page[last:]


def _flow_card(rows: list[list[Token]], status: str, md: MarkdownIt) -> str:
    """Group alternative entries before the input, affected code and safeguard."""

    def inline(parts: list[Token]) -> str:
        return md.renderer.renderInline(parts, md.options, {})

    entry, source, sink, safeguard = [], [], [], []
    footer = ""
    single_route = sum(row[0].content.startswith("Entry: ") for row in rows) == 1
    for parts in rows:
        label = parts[0].content
        if parts[0].type != "text":
            return ""
        if label.startswith("Entry: "):
            # Keep each access condition next to its route when there are alternatives.
            if (
                single_route
                and label == "Entry: "
                and len(parts) in (3, 5)
                and parts[1].type == "code_inline"
                and parts[2].content.startswith(" · ")
            ):
                route = f"<strong>{inline(parts[1:2])}</strong>"
                note = inline(parts[2:]).removeprefix(" · ")
                if len(parts) == 5 and parts[2].content.endswith(" (route at ") and parts[4].content == ")":
                    route += f'<span class="flow-site">{inline(parts[3:4])}</span>'
                    note = html.escape(parts[2].content.removeprefix(" · ").removesuffix(" (route at "))
                entry.append(route)
                footer = f'<div class="flow-access">{note}</div>'
            else:
                entry.append(inline(parts))
        elif label.startswith("Parameter: "):
            entry.append(inline(parts).removeprefix("Parameter: "))
        elif label == "Input read and used at " and len(parts) >= 2 and parts[1].type == "code_inline":
            source.append(f"<strong>Input read</strong> at {inline(parts[1:2])}")
            shared = "on the same line" if re.search(r":\d+$", parts[1].content) else "at the same location"
            sink.append(f"<strong>Affected code</strong> {shared}{inline(parts[2:])}")
        elif label == "Input read at ":
            source.append(f"<strong>Input read</strong> at {inline(parts[1:])}")
        elif label.startswith("Affected code"):
            sink.append(inline(parts).replace("Affected code", "<strong>Affected code</strong>", 1))
        elif label.startswith("Safeguard: "):
            text = inline(parts)
            if text.startswith("Safeguard: none"):
                text = text.replace("Safeguard: none", "<strong>Missing safeguard</strong>", 1)
            else:
                text = text.replace("Safeguard:", "<strong>Safeguard:</strong>", 1)
            safeguard.append(text)
        else:
            return ""

    if not entry or not (source or sink):
        return ""
    if safeguard:
        target = sink or source
        target[-1] += f'<div class="flow-control">{"<br>".join(safeguard)}</div>'
    steps = []
    for kind, icon, lines in (("entry", "↦", entry), ("input", "&lt;/&gt;", source), ("sink", "!", sink)):
        if lines:
            steps.append(f'<li class="flow-{kind}"><span aria-hidden="true">{icon}</span>{"<br>".join(lines)}</li>')
    return (
        '<section class="data-flow"><div class="flow-head"><strong>Data flow</strong>'
        f"<span>{html.escape(status)}</span></div><ol>{''.join(steps)}</ol>{footer}</section>\n"
    )


def _render_flows(doc: list[Token], md: MarkdownIt) -> list[Token]:
    """Recognize only the composer's flat data-flow list. Keep other Markdown intact."""
    result = []
    start = 0
    prefix = "**Data flow:** "
    for i, token in enumerate(doc):
        if token.type != "inline" or token.level != 1 or not token.content.startswith(prefix):
            continue
        if i + 2 >= len(doc) or doc[i - 1].type != "paragraph_open" or doc[i + 2].type != "bullet_list_open":
            continue
        rows = []
        j = i + 3
        # Each list item wraps one paragraph containing one inline token.
        while j + 4 < len(doc) and doc[j].type == "list_item_open" and doc[j + 4].type == "list_item_close":
            parts = doc[j + 2].children
            if not parts or any(
                p.type not in {"text", "code_inline", "em_open", "em_close", "strong_open", "strong_close"}
                for p in parts
            ):
                break
            rows.append(parts)
            j += 5
        if j >= len(doc) or doc[j].type != "bullet_list_close":
            continue
        if card := _flow_card(rows, token.content.removeprefix(prefix), md):
            result.extend(doc[start : i - 1])
            result.append(Token("html_block", "", 0, content=card))
            start = j + 1
    return result + doc[start:]


def markdown_to_page(markdown: str, *, title: str, css: str, base_dir: Path) -> str:
    """One standalone HTML5 page with the stylesheet and images embedded."""
    md = parser()
    body = md.renderer.render(_render_flows(md.parse(markdown), md), md.options, {})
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
