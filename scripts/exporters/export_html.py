#!/usr/bin/env python3
"""exporters/export_html.py — convert threat-model.md to a standalone HTML file.

Standalone tool. Companion to exporters/export_pdf.py — same Mermaid pre-pass and
Markdown conversion, but stops at HTML (no weasyprint step). The output is a
single self-contained HTML5 file with the CSS and images embedded, suitable for
direct browser viewing, internal wiki attachments, or hand-off to a styling
pipeline. The conversion runs in Python (exporters/markdown_html.py), so the
HTML report needs no external program.

Pipeline:
  1. Pre-process Mermaid blocks (same logic as exporters/export_pdf.py). When mmdc is
     available, each ```mermaid``` block is rendered to an inline SVG. The
     built-in renderer (renderers/mermaid_svg.py) draws the blocks mmdc did not,
     or all of them without mmdc; a block that neither can draw stays as code.
  2. Markdown → standalone HTML5 with print.css and images embedded.

Optional dependency:
  - mmdc            (npm install -g @mermaid-js/mermaid-cli)
                    Without it, the built-in renderer draws the Mermaid blocks.

Exit codes:
  0  success
  1  --require-mermaid without a working mmdc, or no diagram could be drawn
  2  input file not found / bad arguments
  3  conversion error (a missing or remote image, or an mmdc failure)
"""

from __future__ import annotations

# Direct CLI execution must resolve the same packages as imports from scripts/.
import sys as _sys
from pathlib import Path as _Path

if not __package__:
    _sys.path.insert(0, str(_Path(__file__).resolve().parents[1]))


import argparse
import base64
import html
import re
import sys
import tempfile
from pathlib import Path

try:
    from shared._atomic_io import atomic_write_text
except ImportError:
    sys.path.insert(0, str(Path(__file__).parents[1]))
    from shared._atomic_io import atomic_write_text  # noqa: E402

# Re-use the helpers from exporters/export_pdf.py so the Mermaid handling, vscode://
# rewrite, and Markdown conversion stay byte-identical between PDF and HTML.
try:
    from exporters.export_pdf import (  # noqa: E402
        DETAIL_LINK_RE,
        INSTALL_HINTS,
        MERMAID_FENCE_RE,
        _inject_table_colgroups,
        check_tool,
        keep_known_markup,
        light_images,
        md_to_html,
        mmdc_failure_hints,
        probe_mmdc,
        read_architecture_detail,
        render_mermaid_blocks,
        rewrite_vscode_links,
        stage_relative_images,
    )
except ImportError:
    sys.path.insert(0, str(Path(__file__).parents[1]))
    from exporters.export_pdf import (  # noqa: E402
        DETAIL_LINK_RE,
        INSTALL_HINTS,
        MERMAID_FENCE_RE,
        _inject_table_colgroups,
        check_tool,
        keep_known_markup,
        light_images,
        md_to_html,
        mmdc_failure_hints,
        probe_mmdc,
        read_architecture_detail,
        render_mermaid_blocks,
        rewrite_vscode_links,
        stage_relative_images,
    )


from renderers.mermaid_svg import render_svg  # noqa: E402

# REQ-014: the page requests nothing from other hosts and runs no script. The converter
# embeds the stylesheet and images, so only inline styles and data: images remain.
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; base-uri 'none'; form-action 'none'"
)

# A numbered code line from the report: "→ 23 │ code" marks the flagged line; in a proposed change
# "- 23 │ code" is removed and "+    │ code" added (REQ-012).
_EXCERPT_LINE_RE = re.compile(r"^(?P<mark>[→ +-]) *(?P<number>\d*) │ ?(?P<code>.*)$")
_EXCERPT_KINDS = {"→": "vuln", " ": "ctx", "-": "del", "+": "add"}
# A fence may be longer than three backticks, so that model-written code cannot end it.
_FENCE_RE = re.compile(r"^(?P<fence>`{3,})(?P<lang>[\w+#.-]*)\n(?P<body>.*?)\n(?P=fence)$", re.MULTILINE | re.DOTALL)
_CARD_START_RE = re.compile(r"^#### F-\d+ ")
_ANCHOR_LINE_RE = re.compile(r'^(?:<a id="[\w-]+"></a>)+$')
_SEVERITY_RE = re.compile(r"^\*\*Severity:\*\* \S+ (?P<severity>\w+)")
_SYMBOLS = {"ctx": "", "vuln": "→", "del": "−", "add": "+", "gap": ""}
# Headings the contents panel lists, and the severity groups of the findings register ("🔴 Critical (4)").
_HEADING_RE = re.compile(
    r'<h(?P<level>[1-4]) id="(?P<id>[^"]+)"(?P<attrs>[^>]*)>(?P<inner>.*?)</h(?P=level)>', re.DOTALL
)
_SEVERITY_GROUP_RE = re.compile(r"^(?P<mark>\W*)(?P<label>Critical|High|Medium|Low|Info\w*) \((?P<count>\d+)\)$")
_TOC_ID = "table-of-contents"


def _code_table(rows: list[tuple[str, str, str]], caption: str = "") -> str:
    """One code block as rows of symbol, line number, and code; all text is encoded."""
    out = ['<div class="codeblock">']
    if caption:
        out.append(f'<div class="codecap">{html.escape(caption)}</div>')
    # Own column widths, so the report's table-width pass leaves this table alone.
    out.append('<table><colgroup><col class="sym" /><col class="ln" /><col /></colgroup>')
    for kind, number, code in rows:
        text = "⋯" if kind == "gap" else (html.escape(code) or "&nbsp;")
        out.append(
            f'<tr class="{kind}"><td class="sym">{_SYMBOLS[kind]}</td>'
            f'<td class="ln">{html.escape(number)}</td><td class="code">{text}</td></tr>'
        )
    out.append("</table></div>")
    # No blank line inside: Markdown would end the raw HTML block there.
    return "\n".join(out)


def _excerpt_table(lang: str, body: str) -> str | None:
    lines = body.split("\n")
    caption = ""
    if lines and not _EXCERPT_LINE_RE.match(lines[0]):
        caption, lines = lines[0], lines[1:]
    rows = []
    for line in lines:
        match = _EXCERPT_LINE_RE.match(line)
        if not match:
            return None
        rows.append((_EXCERPT_KINDS[match["mark"]], match["number"], match["code"]))
    return _code_table(rows, caption) if rows else None


def _diff_table(body: str) -> str:
    rows = []
    caption = ""
    for line in body.split("\n"):
        if line.startswith(("--- ", "+++ ")):
            caption = caption or line[4:].strip()
        elif line.startswith("@@"):
            rows.append(("gap", "", ""))
        elif line.startswith("+"):
            rows.append(("add", "", line[1:]))
        elif line.startswith("-"):
            rows.append(("del", "", line[1:]))
        else:
            rows.append(("ctx", "", line[1:] if line.startswith(" ") else line))
    return _code_table(rows, caption)


def colour_code_blocks(md_text: str) -> str:
    """Show code excerpts and diffs as coloured rows (REQ-014 presentation only).

    The flagged line of an excerpt and the removed and added lines of a diff
    get their own colour and symbol. Other code blocks stay as they are.
    """

    def replace(match: re.Match[str]) -> str:
        lang, body = match["lang"], match["body"]
        if lang == "diff":
            # A proposed change numbers its lines; another diff is a plain unified diff.
            return _excerpt_table(lang, body) or _diff_table(body)
        return _excerpt_table(lang, body) or match[0]

    return _FENCE_RE.sub(replace, md_text)


def fold_minor_findings(md_text: str) -> str:
    """Make Medium and lower finding cards foldable; Critical and High get a fixed frame of their colour.

    Foldable cards start open: a link to a finding then shows its text, and the browser's page search
    finds it, without a script. The card's anchors stay outside the fold and the frame, so a link lands
    on its title.
    """
    lines = md_text.split("\n")
    out: list[str] = []
    i = 0
    while i < len(lines):
        if not _CARD_START_RE.match(lines[i]):
            out.append(lines[i])
            i += 1
            continue
        end = i + 1
        while end < len(lines):
            line = lines[end]
            if line.startswith(("#### ", "### ", "## ", "_**Reliability** says")) or (
                _ANCHOR_LINE_RE.match(line) and end + 1 < len(lines) and _CARD_START_RE.match(lines[end + 1])
            ):
                break
            end += 1
        card = lines[i:end]
        severity = next((m["severity"].lower() for m in map(_SEVERITY_RE.match, card) if m), "")
        if severity == "":
            out.extend(card)
        elif severity in ("critical", "high"):
            while card and not card[-1].strip():
                card.pop()
            out += [f'<section class="card {severity}">', "", *card, "", "</section>", ""]
        else:
            body = card[1:]
            while body and not body[-1].strip():
                body.pop()
            title = card[0]
            if any(line.startswith("**Check first:**") for line in body):
                title += " · Check first"
            out += [f'<details class="card {severity}" open>', "<summary>", "", title, "", "</summary>", *body]
            out += ["", "</details>", ""]
        i = end
    return "\n".join(out)


def _heading_text(inner: str) -> str:
    """The visible text of a heading, decoded; the caller encodes it again where it writes it."""
    return " ".join(html.unescape(re.sub(r"<[^>]+>", "", inner)).split())


def _with_heading_link(match: re.Match[str]) -> str:
    if match["level"] == "1":
        return match[0]
    link = f'<a class="heading-link" href="#{match["id"]}" aria-label="Link to this section">#</a>'
    return f'<h{match["level"]} id="{match["id"]}"{match["attrs"]}>{match["inner"]}{link}</h{match["level"]}>'


def add_navigation(page: str) -> str:
    """Keep every section within reach on screen (REQ-014 presentation only).

    A contents panel lists the sections with their subsections and jumps to the severity groups
    of the findings register; narrow windows get a button back to the table of contents instead.
    Each heading links to itself for sharing. All of it is plain links, so the page still runs no
    script, and heading text is encoded again wherever it is copied.
    """
    headings = [
        (int(m["level"]), html.unescape(m["id"]), _heading_text(m["inner"])) for m in _HEADING_RE.finditer(page)
    ]
    page = _HEADING_RE.sub(_with_heading_link, page)
    title = next(((ident, text) for level, ident, text in headings if level == 1), None)
    sections: list[tuple[str, str, list[tuple[str, str]]]] = []
    groups: list[tuple[str, str]] = []
    for level, ident, text in headings:
        if ident == _TOC_ID:
            continue
        if level == 2:
            sections.append((ident, text, []))
        elif level == 3 and sections:
            sections[-1][2].append((ident, text))
            if group := _SEVERITY_GROUP_RE.match(text):
                groups.append((ident, f"{group['mark']}{group['label']} {group['count']}"))
    if not sections:
        return page

    def link(ident: str, text: str, css_class: str = "") -> str:
        attribute = f' class="{css_class}"' if css_class else ""
        return f'<a{attribute} href="#{html.escape(ident)}">{html.escape(text)}</a>'

    items = []
    for ident, text, subsections in sections:
        if subsections:
            nested = "".join(f"<li>{link(sub_ident, sub_text)}</li>" for sub_ident, sub_text in subsections)
            items.append(f"<li><details><summary>{link(ident, text)}</summary><ul>{nested}</ul></details></li>")
        else:
            items.append(f"<li>{link(ident, text, 'leaf')}</li>")
    panel = '<nav class="report-nav" aria-label="Report contents">'
    if title:
        panel += f'<div class="report-nav-title">{link(*title)}</div>'
    if groups:
        panel += '<div class="report-nav-groups">' + "".join(link(*group) for group in groups) + "</div>"
    panel += f"<ul>{''.join(items)}</ul></nav>"
    if any(ident == _TOC_ID for _, ident, _ in headings):
        panel += f'<a class="to-contents" href="#{_TOC_ID}">&#9776; Contents</a>'
    return re.sub(r"<body[^>]*>", lambda m: m[0] + "\n" + panel, page, count=1)


_FIGURE_RE = re.compile(r"<p>(\s*<img\b[^>]*>\s*)</p>")


def frame_figures(page: str) -> str:
    """Mark each paragraph that holds only an image, so all diagrams get the same frame (REQ-014 presentation only)."""
    return _FIGURE_RE.sub(r'<p class="figure">\1</p>', page)


_TABLE_RE = re.compile(r"(?P<open><table\b[^>]*)>(?P<inner>.*?)</table>", re.DOTALL | re.IGNORECASE)
_ROW_RE = re.compile(r"<tr\b(?P<attrs>[^>]*)>(?P<cells>.*?)</tr>", re.DOTALL | re.IGNORECASE)
_HEADER_CELL_RE = re.compile(r"<th\b[^>]*>(.*?)</th>", re.DOTALL | re.IGNORECASE)
_DATA_CELL_RE = re.compile(r"<td\b(?P<attrs>[^>]*)>", re.IGNORECASE)
_ROWSPAN_RE = re.compile(r'\browspan="(\d+)"', re.IGNORECASE)


def label_table_cells(page: str) -> str:
    """Name the column in each cell of a table with three or more columns (REQ-014 presentation only).

    On a phone these tables show each row as a block, and the stylesheet writes the column's name before
    the value. A row that shares a cell of the row above it is marked "joined", so both stay one block.
    Wider windows show no difference. A table whose rows do not match its header stays as it is.
    """

    def label(match: re.Match[str]) -> str:
        inner = match["inner"]
        header = _ROW_RE.search(inner)
        names = [_heading_text(cell) for cell in _HEADER_CELL_RE.findall(header[0])] if header else []
        if len(names) < 3 or "<table" in inner.lower() or "colspan" in inner.lower() or "class=" in match["open"]:
            return match[0]
        spanned = [0] * len(names)  # how many further rows the cell above covers, per column
        complete = True

        def row(match: re.Match[str]) -> str:
            nonlocal complete
            cells = _DATA_CELL_RE.findall(match["cells"])
            if not cells:
                return match[0]
            free = [column for column, rows in enumerate(spanned) if not rows]
            joined = len(free) < len(names)
            if len(cells) != len(free) or (joined and "class=" in match["attrs"]):
                complete = False
                return match[0]
            for column, rows in enumerate(spanned):
                spanned[column] = max(0, rows - 1)
            columns = iter(free)

            def cell(match: re.Match[str]) -> str:
                column = next(columns)
                if span := _ROWSPAN_RE.search(match["attrs"]):
                    spanned[column] = int(span[1]) - 1
                return f'<td{match["attrs"]} data-label="{html.escape(names[column])}">'

            mark = ' class="joined"' if joined else ""
            return f"<tr{match['attrs']}{mark}>{_DATA_CELL_RE.sub(cell, match['cells'])}</tr>"

        labelled = _ROW_RE.sub(row, inner)
        return f'{match["open"]} class="stack">{labelled}</table>' if complete else match[0]

    return _TABLE_RE.sub(label, page)


def _add_page_policy(html_text: str, extra_css: str) -> str:
    """Add the content security policy and the report's extra styles to the head."""
    head = f'<meta http-equiv="Content-Security-Policy" content="{CONTENT_SECURITY_POLICY}" />'
    style = f"<style>\n{extra_css}\n</style>" if extra_css else ""
    return re.sub(r"(<head[^>]*>)", lambda m: m[1] + "\n" + head, html_text, count=1).replace(
        "</head>", style + "\n</head>", 1
    )


def _expand_architecture_detail(md_text: str, base_dir: Path | None = None) -> str:
    """Keep the generated detail accessible inside the standalone HTML export.

    A normal hyperlink is not embedded by the converter. Convert only the generated
    sibling asset (or its embedded form) into collapsed image sections. Paged
    SVGs are read only from contained siblings and retain inert image semantics.
    """

    def expand(match):
        ref = match[1]
        svg = read_architecture_detail(ref, base_dir)
        try:
            if 'data-paged-detail="true"' in svg:
                from renderers.figure1_detail import image_views

                pages = image_views(svg)
                if pages:
                    parts = ["<details>\n<summary>Detailed architecture diagram</summary>\n"]
                    for title, page in pages:
                        encoded = base64.b64encode(page.encode()).decode("ascii")
                        parts.append(
                            f"<details>\n<summary>{html.escape(title)}</summary>\n\n"
                            f"![Architecture detail](data:image/svg+xml;base64,{encoded})\n\n</details>"
                        )
                    return "\n\n".join(parts) + "\n\n</details>"
        except (OSError, ValueError):
            pass  # Preserve the existing image path; its staging reports missing assets.
        return (
            "<details>\n<summary>Detailed architecture diagram</summary>\n\n"
            f"![Detailed architecture diagram]({ref})\n\n</details>"
        )

    return DETAIL_LINK_RE.sub(expand, md_text)


def draw_mermaid_blocks(md_text: str, work_dir: Path) -> tuple[str, int, int]:
    """Draw the Mermaid blocks that are still text with the built-in renderer (REQ-014).

    Returns (rewritten_md, drawn_count, kept_count). A block the renderer does
    not support stays as code, as it would without any renderer.
    """
    drawn = kept = 0

    def replace(match: re.Match[str]) -> str:
        nonlocal drawn, kept
        svg = render_svg(match.group(1))
        if svg is None:
            kept += 1
            return match.group(0)
        drawn += 1
        name = f"diagram-drawn-{drawn}.svg"
        (work_dir / name).write_text(svg, encoding="utf-8")
        return f"\n![Diagram {drawn}]({name})\n"

    return MERMAID_FENCE_RE.sub(replace, md_text), drawn, kept


def preflight(require_mermaid: bool) -> tuple[bool, list[str]]:
    """Probe optional tools. Returns (ok, messages).

    The conversion itself runs in Python, so only --require-mermaid can fail here.
    """
    messages: list[str] = []
    ok = True

    mmdc_path = check_tool("mmdc")
    if not mmdc_path:
        if require_mermaid:
            ok = False
            messages.append("  [miss] mmdc        not found (required by --require-mermaid)")
            messages.append(f"           install: {INSTALL_HINTS['mmdc']}")
        else:
            messages.append("  [skip] mmdc        not found — the built-in renderer draws the Mermaid blocks")
    elif require_mermaid:
        # `which mmdc` is insufficient: mmdc shells out to Puppeteer/Chrome,
        # and a missing or blocked browser would leave every diagram as raw
        # code even though the binary exists. Match the PDF exporter's hard
        # preflight when the caller explicitly requires Mermaid graphics.
        can_render, info = probe_mmdc()
        if can_render:
            messages.append(f"  [ok]   mmdc        {mmdc_path}  ({info})")
        else:
            ok = False
            messages.append(f"  [bad]  mmdc        {mmdc_path}  — {info}")
            messages.extend(mmdc_failure_hints(info))
    else:
        messages.append(f"  [ok]   mmdc        {mmdc_path}")

    return ok, messages


def export_html(
    input_md: Path,
    output_html: Path,
    *,
    use_mermaid: bool,
    css_path: Path,
    require_mermaid: bool = False,
) -> int:
    md_text = input_md.read_text(encoding="utf-8")
    # The standalone page embeds the light figures, matching its light stylesheet.
    md_text = light_images(rewrite_vscode_links(md_text))
    # The browser runs what reaches it, so a report composed before the filter gets it here.
    md_text = keep_known_markup(md_text)
    md_text = _expand_architecture_detail(md_text, input_md.parent)
    # After the markup filter: these passes write their own encoded HTML.
    md_text = fold_minor_findings(colour_code_blocks(md_text))

    with tempfile.TemporaryDirectory(prefix="export-html-") as tmp:
        work = Path(tmp)

        rendered = failed = 0
        if use_mermaid and check_tool("mmdc"):
            # SVG, not PNG: HTML is rendered by a browser (no WeasyPrint), which
            # handles mermaid SVG faithfully, and the embedded vector asset is a
            # fraction of the 2× PNG's size. The shared PDF renderer defaults to
            # PNG for WeasyPrint's sake — this path opts into SVG explicitly.
            md_text, rendered, failed = render_mermaid_blocks(md_text, work, fmt="svg")
            sys.stderr.write(f"[export_html] mermaid: {rendered} rendered, {failed} failed\n")
        # The built-in renderer draws what mmdc did not, or everything without it.
        md_text, drawn, kept = draw_mermaid_blocks(md_text, work)
        if drawn or kept:
            sys.stderr.write(f"[export_html] built-in renderer: {drawn} drawn, {kept} kept as text\n")
        # Preflight only proves mmdc is *present*; rendering can still die
        # per-diagram (under a sandbox, Chrome's process_singleton socket()
        # is blocked, so every block fails while `which mmdc` succeeds).
        # Writing anyway ships a diagram-less document that looks complete —
        # the 2026-08-18 juice-shop HTML carried 0/18 diagrams and exit 0.
        # When the caller asked for diagrams and no renderer drew any, refuse instead.
        if require_mermaid and failed and not rendered and not drawn:
            sys.stderr.write(
                "[export_html] Mermaid renderer cannot run (mmdc present but every diagram "
                "failed — under a sandbox Chrome's process_singleton socket() syscall is "
                "blocked).\n"
                "[export_html] Refusing to ship a diagram-less HTML. Do one of:\n"
                "[export_html]   - re-run the export with the sandbox disabled, or\n"
                "[export_html]   - pass --no-mermaid to deliberately export with diagrams "
                "kept as code blocks.\n"
            )
            return 1

        # Stage relative image assets (e.g. the hand-built figure1.svg) from the
        # document's own directory into the work dir, where the converter
        # resolves and embeds them next to the drawn diagrams.
        staged = stage_relative_images(md_text, input_md.parent, work)
        if staged:
            sys.stderr.write(f"[export_html] staged {staged} relative image asset(s)\n")

        pre_md = work / "pre.md"
        pre_md.write_text(md_text, encoding="utf-8")

        html_tmp = work / "out.html"
        title = input_md.stem.replace("-", " ").title()
        md_to_html(pre_md, html_tmp, css_path, title)

        # Content-aware table column widths. print.css sets `table-layout:
        # fixed`, but GFM drops the pipe-table dash hints, so WITHOUT an
        # explicit <colgroup> the browser distributes every column EQUALLY — a
        # 1-char "#" / "Code" column ends up as wide as a prose Description
        # column, wasting horizontal space and cramping the long cells. The PDF
        # export already injects these widths (exporters/export_pdf.py); reuse the exact
        # same helper here so the standalone HTML gets the same sensible,
        # content-proportional distribution. Idempotent: the helper skips any
        # <table> that already carries a <colgroup>.
        html_out = _inject_table_colgroups(html_tmp.read_text(encoding="utf-8"))
        html_out = add_navigation(frame_figures(label_table_cells(html_out)))
        report_css = css_path.with_name("report-html.css")
        extra_css = report_css.read_text(encoding="utf-8") if report_css.is_file() else ""
        html_out = _add_page_policy(html_out, extra_css)

        # Atomic copy from the work dir to the final destination.
        atomic_write_text(output_html, html_out)

    size = output_html.stat().st_size
    sys.stderr.write(f"[export_html] wrote {output_html} ({size} bytes)\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="export_html.py",
        description="Convert threat-model.md to a standalone threat-model.html",
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Input Markdown file (default: the report of the current repository's assessment)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output HTML file (default: same dir as input, .html extension)",
    )
    parser.add_argument(
        "--no-mermaid",
        action="store_true",
        help="Do not use mmdc even if it is installed; the built-in renderer still draws the diagrams it supports",
    )
    parser.add_argument(
        "--require-mermaid",
        action="store_true",
        help="Fail preflight if mmdc is not installed (default: warn and skip)",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Run preflight only, do not convert",
    )
    args = parser.parse_args(argv)

    ok, messages = preflight(require_mermaid=args.require_mermaid)
    sys.stderr.write("[export_html] preflight:\n")
    for m in messages:
        sys.stderr.write(m + "\n")
    if not ok:
        sys.stderr.write("[export_html] missing hard dependency — aborting.\n")
        return 1
    if args.check_only:
        sys.stderr.write("[export_html] preflight ok (check-only).\n")
        return 0

    if args.input is None:
        from shared.assessment_location import default_report

        input_md = default_report(Path.cwd())
    else:
        input_md = args.input
    if not input_md.is_file():
        sys.stderr.write(
            f"[export_html] input file not found: {input_md}\n"
            f"             run /appsec-advisor:appsec-analyzer first, or pass --input.\n"
        )
        return 2

    output_html = args.output or input_md.with_suffix(".html")
    output_html.parent.mkdir(parents=True, exist_ok=True)

    css_path = Path(__file__).parents[1] / "assets" / "print.css"
    if not css_path.is_file():
        sys.stderr.write(f"[export_html] print.css missing at {css_path}\n")
        return 3

    try:
        return export_html(
            input_md=input_md,
            output_html=output_html,
            use_mermaid=not args.no_mermaid,
            css_path=css_path,
            require_mermaid=args.require_mermaid,
        )
    except RuntimeError as exc:
        sys.stderr.write(f"[export_html] conversion failed: {exc}\n")
        return 3


if __name__ == "__main__":
    sys.exit(main())
