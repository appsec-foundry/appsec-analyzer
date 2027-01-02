"""verification.html (VER-020): the report of verification.md as a page of its own, the run's report for reading.

The page looks like AppSec Analyzer's HTML report (scripts/exporters/export_html.py with scripts/assets/print.css and
report-html.css in AppSec Analyzer): the page as a card on a grey background, the title block set apart, a contents
panel beside the page on wide windows, and a link symbol on each heading. On a phone the page fills the screen, the
contents follow the title block with a button back to them, and tables with three or more columns show a block per row.
Its styles are those of the Analyzer's stylesheets for the screen, kept here, so the Verifier reads nothing of the
Analyzer's installation.

The page is converted from the Markdown of verification.md by the converter of the annotated HTML copy
(annotated_report._md_html): every text is escaped, and only anchors, the appendix's folds, links within the run's
directory and to the Analyzer's report, and the run's own PNG or JPEG screenshots become markup. Screenshots are
embedded as data: URIs and linked to their files in evidence/. As in the Analyzer's report, a content security policy
admits no scripts, no requests and images only as data: URIs; the page shows target data (VER-022).
"""

from __future__ import annotations

import html
import re
from pathlib import Path

from .annotated_report import PHONE, PHONE_TABLES, _md_html

# The Analyzer's policy (export_html.CONTENT_SECURITY_POLICY), with object-src for older browsers.
_CSP = ("default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; base-uri 'none'; "
        "form-action 'none'; object-src 'none'")
# print.css and report-html.css of AppSec Analyzer as a browser shows them (their @media screen rules applied),
# without what only the PDF or the Analyzer's own blocks use; tables size by content, since this page has no
# column widths of its own.
_STYLE = """<style>
html{font-size:16px;background:#f5f6f8}
body{font-family:-apple-system,"Segoe UI","Helvetica Neue",system-ui,sans-serif;line-height:1.45;color:#1a1a1a;
max-width:1240px;margin:2.5rem auto;padding:3rem 3.5rem;background:#fff;border:1px solid #e3e6ea;border-radius:8px;
box-shadow:0 1px 4px rgba(0,0,0,.06)}
h1,h2,h3,h4,h5,h6{font-weight:600;line-height:1.25;margin-top:1.2em;margin-bottom:.5em}
h1{font-size:1.9em;border-bottom:2px solid #d0d7de;padding-bottom:4px}
h2{font-size:1.5em;border-bottom:1px solid #d0d7de;padding-bottom:3px}
h3{font-size:1.2em}h4{font-size:1.05em}
p,li,h1,h2,h3,h4{max-width:860px}
td p,td li,th p{max-width:none}
a{color:#0969da;text-decoration:none}a:hover{text-decoration:underline}
code{font-family:"JetBrains Mono","SF Mono",Consolas,"Liberation Mono",monospace;font-size:.88em;background:#f3f4f6;
padding:1px 4px;border-radius:3px;overflow-wrap:anywhere}
pre{font-family:"JetBrains Mono","SF Mono",Consolas,"Liberation Mono",monospace;font-size:.82em;background:#f6f8fa;
padding:10px 12px;border-radius:5px;overflow-x:auto;white-space:pre-wrap;word-wrap:break-word}
pre code{background:transparent;padding:0}
table{border-collapse:collapse;width:100%;table-layout:auto;margin:.6em 0;font-size:.95rem}
th,td{border:1px solid #d0d7de;padding:5px 8px;text-align:left;vertical-align:top;overflow-wrap:break-word;hyphens:none}
th{background:#f6f8fa;font-weight:600;word-break:keep-all;overflow-wrap:normal}
tr:nth-child(even) td{background:#fafbfc}
td code{overflow-wrap:anywhere}
a[href^="#t-"]{white-space:nowrap}
img{max-width:100%;height:auto}
img.ver-shot{border:1px solid #d0d7de}
ul,ol{padding-left:1.6em}li{margin:.15em 0}
details{border:1px solid #e5e7eb;border-left:5px solid #6b7280;border-radius:8px;padding:2px 14px;margin:0 0 12px}
details>summary{cursor:pointer;color:#555}
details[open]>summary{margin-bottom:6px}
.cover-page{padding:0 0 1.5rem;margin-bottom:1.5rem;border-bottom:2px solid #d0d7de}
.cover-page h1{font-size:2.1em;border:0;padding:0;margin:0 0 .5em}
.cover-page ul{list-style:none;padding:0}
nav.report-nav,a.to-contents{display:none}
nav.report-nav a{color:#374151}
nav.report-nav a:hover{text-decoration:none;background:#f3f4f6}
nav.report-nav .report-nav-title a{display:block;font-weight:600;color:#1a1a1a;padding:2px 8px 8px}
nav.report-nav ul{list-style:none;margin:0;padding:0}
nav.report-nav li{max-width:none;margin:0}
nav.report-nav li ul{padding-left:22px}
nav.report-nav li a{display:block;padding:3px 8px}
nav.report-nav a.leaf{padding-left:16px}
nav.report-nav details{border:0;padding:0;margin:0}
nav.report-nav details>summary{list-style:none;display:flex;align-items:baseline;color:inherit;margin:0}
nav.report-nav details>summary::-webkit-details-marker{display:none}
nav.report-nav details>summary::before{content:"\\25B8";width:14px;flex:none;color:#8c959f;font-size:11px}
nav.report-nav details[open]>summary::before{content:"\\25BE"}
nav.report-nav details>summary>a{flex:1;padding-left:2px}
h2,h3,h4{scroll-margin-top:16px}
a.heading-link{visibility:hidden;margin-left:.35em;color:#8c959f;font-weight:400}
h2:hover a.heading-link,h3:hover a.heading-link,h4:hover a.heading-link,a.heading-link:focus{visibility:visible}
@media screen and (min-width:1200px){
body{box-sizing:border-box;max-width:min(1354px,calc(100vw - 352px));margin-left:max(24px,calc((100vw - 1658px) / 2));
margin-right:auto}
nav.report-nav{display:block;position:fixed;top:2.5rem;right:max(24px,calc((100vw - 1658px) / 2));width:280px;
box-sizing:border-box;max-height:calc(100vh - 5rem);overflow-y:auto;background:#fff;border:1px solid #e3e6ea;
border-radius:8px;box-shadow:0 1px 4px rgba(0,0,0,.06);padding:12px 8px 12px 6px;font-size:13.5px;line-height:1.35}
}
@media print{html{background:none}body{border:0;box-shadow:none;margin:0;padding:0;max-width:none}
nav.report-nav,a.to-contents,a.heading-link{display:none!important}}
""" + PHONE + "{\n" + PHONE_TABLES + """html{background:#fff;-webkit-text-size-adjust:100%;text-size-adjust:100%}
body{margin:0;padding:1rem 1rem 4.5rem;border:0;border-radius:0;box-shadow:none;overflow-wrap:break-word}
h1,.cover-page h1{font-size:1.6em}
h2{font-size:1.35em}
h3{font-size:1.15em}
a[href^="#t-"]{white-space:normal}
ul,ol{padding-left:1.3em}
th{word-break:normal;overflow-wrap:anywhere}
details{padding:2px 10px}
nav.report-nav{display:block;background:#fbfcfd;border:1px solid #e3e6ea;border-radius:6px;padding:.5rem;
margin-bottom:1.5rem}
nav.report-nav .report-nav-title{display:none}
nav.report-nav li a{padding:6px 8px}
a.to-contents{display:block;position:fixed;right:16px;bottom:16px;z-index:10;background:#fff;border:1px solid #d0d7de;
border-radius:20px;padding:6px 14px;font-size:14px;color:#24292f;box-shadow:0 2px 8px rgba(0,0,0,.12)}
}
</style>
"""
_HEADING = re.compile(r"<h([1-4])>(.*?)</h\1>", re.S)
_CONTENTS_ID = "report-contents"
_ID = re.compile(r'\bid="([^"]*)"')


def to_html(markdown: str, out_dir: Path, analyzer_report: str | None = None) -> str:
    """The page for the Markdown of verification.md; `out_dir` holds its evidence, `analyzer_report` is the link
    to the Analyzer's report that the Markdown carries."""
    body = _md_html(markdown.split("\n"), out_dir, frozenset({analyzer_report} if analyzer_report else ()))
    body, headings = _heading_ids(body)
    cover, body = _cover(body)
    return ("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
            f'<meta http-equiv="Content-Security-Policy" content="{_CSP}" />\n'
            '<meta charset="utf-8" />\n<meta name="referrer" content="no-referrer" />\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1" />\n'
            "<title>Verification report</title>\n" + _STYLE + "</head>\n<body>\n" + cover + _navigation(headings)
            + body + "\n</body>\n</html>\n")


def _text(inner: str) -> str:
    """The visible text of a heading, decoded."""
    return " ".join(html.unescape(re.sub(r"<[^>]+>", "", inner)).split())


def _heading_ids(body: str) -> tuple[str, list[tuple[int, str, str]]]:
    """Each heading of level 1 to 4 with an id as pandoc gives it, unique on the page, and from level 2 a link to
    itself, as in the Analyzer's report; with the list of (level, id, text)."""
    taken = {_CONTENTS_ID, *_ID.findall(body)}
    headings: list[tuple[int, str, str]] = []

    def add(match: re.Match) -> str:
        level, inner = int(match.group(1)), match.group(2)
        text = _text(inner)
        base = re.sub(r"[^a-z0-9_ -]", "", text.lower()).strip().replace(" ", "-") or "section"
        ident, n = base, 1
        while ident in taken:
            ident, n = f"{base}-{n}", n + 1
        taken.add(ident)
        headings.append((level, ident, text))
        link = ("" if level == 1 else
                f'<a class="heading-link" href="#{ident}" aria-label="Link to this section">#</a>')
        return f'<h{level} id="{ident}">{inner}{link}</h{level}>'

    return _HEADING.sub(add, body), headings


def _cover(body: str) -> tuple[str, str]:
    """The title and the run's facts under it as the title block of the Analyzer's report, and the rest."""
    end = body.find("</ul>")
    if not body.startswith("<h1 ") or end < 0 or body.find("<h2 ") in range(0, end):
        return "", body
    end += len("</ul>")
    return f'<div class="cover-page">\n{body[:end]}\n</div>\n', body[end:].lstrip("\n")


def _navigation(headings: list[tuple[int, str, str]]) -> str:
    """The contents panel of the Analyzer's report (export_html.add_navigation): the sections with their
    subsections, plain links, no script; all text encoded. With the button that leads back to it on a phone."""
    def link(ident: str, text: str, css: str = "") -> str:
        attribute = f' class="{css}"' if css else ""
        return f'<a{attribute} href="#{html.escape(ident)}">{html.escape(text)}</a>'

    title = next(((ident, text) for level, ident, text in headings if level == 1), None)
    sections: list[tuple[str, str, list[tuple[str, str]]]] = []
    for level, ident, text in headings:
        if level == 2:
            sections.append((ident, text, []))
        elif level == 3 and sections:
            sections[-1][2].append((ident, text))
    if not sections:
        return ""
    items = []
    for ident, text, subsections in sections:
        if subsections:
            nested = "".join(f"<li>{link(*sub)}</li>" for sub in subsections)
            items.append(f"<li><details><summary>{link(ident, text)}</summary><ul>{nested}</ul></details></li>")
        else:
            items.append(f"<li>{link(ident, text, 'leaf')}</li>")
    panel = f'<nav class="report-nav" id="{_CONTENTS_ID}" aria-label="Report contents">'
    if title:
        panel += f'<div class="report-nav-title">{link(*title)}</div>'
    return (panel + f"<ul>{''.join(items)}</ul></nav>\n"
            f'<a class="to-contents" href="#{_CONTENTS_ID}">&#9776; Contents</a>\n')
