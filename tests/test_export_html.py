"""Unit tests for scripts/exporters/export_html.py.

Covers preflight (no converter program, mmdc present/missing/
require-mermaid render-ok/render-bad/skip), export_html (with and without
mermaid), and main() dispatch (check-only, missing input, missing css,
conversion error, success, abort).

Most tests replace the external tools. The conversion runs in Python, so the
smoke tests always run.
"""

from __future__ import annotations

import base64
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import exporters.export_html as export_html
import exporters.export_pdf as export_pdf  # noqa: E402
import pytest


@pytest.mark.parametrize("embedded", [True, False])
def test_paged_architecture_expands_into_inert_self_contained_views(tmp_path, embedded):
    import renderers.figure1_dfd as figure1_dfd

    from tests.test_figure1_detail import model

    svg, errors = figure1_dfd.check_diagram(model(9), {}, {})
    assert errors == []
    ref = "custom.figure1-detail.svg"
    (tmp_path / ref).write_text(svg)
    if embedded:
        ref = "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()
    markdown = export_html._expand_architecture_detail(f"[Detailed architecture diagram]({ref})", tmp_path)
    assert "<object" not in markdown and "<iframe" not in markdown and "<script" not in markdown
    assert markdown.count("<details>") > 2
    import re

    seen = set()
    for encoded in re.findall(r"data:image/svg\+xml;base64,([A-Za-z0-9+/=]+)", markdown):
        page = ET.fromstring(base64.b64decode(encoded))
        seen.update(g.get("data-component-id") for g in page.iter() if g.get("data-component-id"))
        assert page.findall(".//{*}a[@data-detail-nav]") == []
    assert seen == {f"dispatch-{i}" for i in range(9)}


def test_detail_expansion_does_not_read_a_sibling_symlink_escape(tmp_path):
    outside = tmp_path / "outside.svg"
    outside.write_text('data-paged-detail="true"')
    inside = tmp_path / "report"
    inside.mkdir()
    (inside / "figure1-detail.svg").symlink_to(outside)
    md = export_html._expand_architecture_detail("[Detailed architecture diagram](figure1-detail.svg)", inside)
    assert "![Detailed architecture diagram](figure1-detail.svg)" in md


@pytest.mark.parametrize("stem", ["figure1", "service-review.figure1"])
def test_architecture_detail_is_an_embeddable_collapsed_image(stem):
    ref = f"{stem}-detail.svg"
    result = export_html._expand_architecture_detail(f"[Detailed architecture diagram]({ref})")
    assert "<details>" in result
    assert f"![Detailed architecture diagram]({ref})" in result


@pytest.mark.parametrize("ref", ["../figure1-detail.svg", "https://example.test/figure1-detail.svg", "notes.svg"])
def test_architecture_detail_does_not_expand_other_links(ref):
    text = f"[Detailed architecture diagram]({ref})"
    assert export_html._expand_architecture_detail(text) == text


def test_architecture_detail_embedded_form_stays_self_contained():
    ref = "data:image/svg+xml;base64,PHN2Zy8+"
    result = export_html._expand_architecture_detail(f"[Detailed architecture diagram]({ref})")
    assert f"![Detailed architecture diagram]({ref})" in result


def test_architecture_detail_standalone_html_smoke(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    detail = "neutral-review.figure1-detail.svg"
    (source / detail).write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" width="100" height="40"><text y="20">Detail</text></svg>'
    )
    report = source / "report.md"
    report.write_text(f"# Review\n\n[Detailed architecture diagram]({detail})\n")
    css = tmp_path / "print.css"
    css.write_text("body { color: black; }")
    output = tmp_path / "standalone.html"
    assert export_html.export_html(report, output, use_mermaid=False, css_path=css) == 0
    html = output.read_text()
    assert "<details>" in html
    assert '<img src="data:image/svg+xml;base64,' in html or "<svg" in html
    assert f'href="{detail}"' not in html
    assert f'src="{detail}"' not in html


# --------------------------------------------------------------------------
# REQ-014 presentation: coloured code, folded minor findings, no other hosts
# --------------------------------------------------------------------------

_EXCERPT = "¤¤¤ts\nroutes/a.ts\n  22 │ const q = req.query.q\n→ 23 │ db.query('SELECT ' + q) </td><script>x</script>\n  24 │ \n¤¤¤".replace(
    "¤", "`"
)


def test_an_excerpt_becomes_rows_with_the_flagged_line_marked_and_all_text_encoded():
    out = export_html.colour_code_blocks("before\n\n" + _EXCERPT + "\n\nafter")
    assert '<div class="codecap">routes/a.ts</div>' in out
    assert '<tr class="vuln"><td class="sym">→</td><td class="ln">23</td>' in out
    assert out.count('<tr class="ctx">') == 2
    assert "<script>" not in out and "&lt;/td&gt;&lt;script&gt;x&lt;/script&gt;" in out
    # One raw HTML block: a blank line inside would end it in Markdown.
    block = out.split("before\n\n", 1)[1].split("\n\nafter", 1)[0]
    assert "\n\n" not in block


def test_a_diff_shows_removed_and_added_lines():
    fence = "`" * 3
    diff = f"{fence}diff\n--- a.ts\n+++ a.ts\n@@ -1 +1 @@\n-old()\n+new()\n keep()\n{fence}"
    out = export_html.colour_code_blocks(diff)
    assert '<div class="codecap">a.ts</div>' in out
    assert '<tr class="del"><td class="sym">−</td><td class="ln"></td><td class="code">old()</td></tr>' in out
    assert '<tr class="add"><td class="sym">+</td><td class="ln"></td><td class="code">new()</td></tr>' in out
    assert '<td class="code">keep()</td>' in out and '<tr class="gap">' in out


def test_other_code_blocks_stay_as_they_are():
    fence = "`" * 3
    for block in (f"{fence}mermaid\ngraph TD\n  A-->B\n{fence}", f"{fence}python\nprint(1)\n{fence}"):
        assert export_html.colour_code_blocks(block) == block


def test_a_proposed_change_becomes_rows_by_line_kind_even_inside_a_long_fence():
    """REQ-012: the composer's change format, with a fence longer than any backtick run in the code."""
    from renderers import compose_threat_model as compose

    change = {
        "file": "routes/a.ts",
        "line": 9,
        "lines": [
            {"op": "context", "text": "const q = req.query.q"},
            {"op": "remove", "text": "db.query('SELECT ' + q)"},
            {"op": "add", "text": "db.query('SELECT ?', [q]) // ``` </td><script>x</script>"},
            {"op": "vulnerable", "text": "res.send(q)"},
        ],
    }
    block = compose._proposed_change_block(change)
    assert block.startswith("````diff\n")
    out = export_html.colour_code_blocks("before\n\n" + block + "\n\nafter")
    assert '<div class="codecap">routes/a.ts</div>' in out
    rows = re.findall(r'<tr class="(\w+)"><td class="sym">[^<]*</td><td class="ln">(\d*)</td>', out)
    assert rows == [("ctx", "9"), ("del", "10"), ("add", ""), ("vuln", "11")]
    assert "<script>" not in out and "&lt;/td&gt;&lt;script&gt;x&lt;/script&gt;" in out
    assert "````" not in out and out.endswith("\n\nafter")


def _card(number: int, severity: str) -> str:
    return (
        f'<a id="t-{number:03d}"></a><a id="f-{number:03d}"></a>\n#### F-{number:03d} · Finding {number}\n\n'
        f"**Severity:** 🟡 {severity}  ·  **Component:** C-01\n\n**Issue:** Text {number}.\n"
    )


def test_medium_and_low_cards_can_be_folded_but_start_open():
    md = "## 8. Findings Register\n\n" + "\n".join(
        _card(n, s) for n, s in ((1, "Critical"), (2, "High"), (3, "Medium"), (4, "Low"))
    )
    md += "\n_**Reliability** says how sure this report is._\n\n## 9. Abuse Cases\n"
    out = export_html.fold_minor_findings(md)
    assert out.count("<details") == 2
    assert '<details class="card medium" open>\n<summary>\n\n#### F-003 · Finding 3\n\n</summary>' in out
    assert '<details class="card low" open>' in out
    # Anchors stay outside the fold so links land on the card's title.
    assert out.index('<a id="f-003"></a>') < out.index('<details class="card medium" open>')
    for kept in ("#### F-001", "#### F-002"):
        assert "<summary>\n\n" + kept not in out
    # The register's closing note and the next chapter stay outside every card.
    assert out.rindex("</details>") < out.index("_**Reliability** says") < out.index("## 9. Abuse Cases")


def test_the_page_policy_allows_no_script_and_no_other_host():
    page = export_html._add_page_policy("<html><head><title>x</title></head><body></body></html>", "td{}")
    policy = page.split('content="', 1)[1].split('"', 1)[0]
    assert "default-src 'none'" in policy and "img-src data:" in policy and "script-src" not in policy
    assert page.index("Content-Security-Policy") < page.index("<title>") and "<style>\ntd{}\n</style>" in page


def test_critical_and_high_cards_stay_open_in_a_frame_of_their_colour():
    md = "## 8. Findings Register\n\n" + "\n".join(
        _card(n, s) for n, s in ((1, "Critical"), (2, "High"), (3, "Medium"))
    )
    out = export_html.fold_minor_findings(md)
    assert out.count("<section") == 2 and out.count("</section>") == 2
    for number, severity in ((1, "critical"), (2, "high")):
        start = out.index(f'<section class="card {severity}">')
        # Anchors stay outside the frame so links land on the card's title.
        assert (
            out.index(f'<a id="f-00{number}"></a>')
            < start
            < out.index(f"#### F-00{number}")
            < out.index("</section>", start)
        )


_PAGE = (
    '<html><head></head><body>\n<h1 id="report">Report</h1>\n'
    '<nav class="toc">\n<h2 id="table-of-contents">Table of Contents</h2>\n'
    '<ul><li><a href="#summary">Summary</a></li></ul>\n</nav>\n'
    '<h2 id="summary">Summary</h2>\n<h3 id="verdict">Verdict</h3>\n'
    '<h2 id="8-findings-register">8. Findings Register</h2>\n'
    '<h3 id="-critical-1">🔴 Critical (1)</h3>\n<h4 id="f-001--x">F-001 · X</h4>\n'
    '<h3 id="-medium-2">🟡 Medium (2)</h3>\n'
    '<h2 id="9-abuse-cases">9. Abuse Cases</h2>\n</body></html>'
)


def _panel(page: str) -> str:
    return page.split('<nav class="report-nav"', 1)[1].split("</nav>", 1)[0]


def test_the_contents_panel_lists_the_sections_and_jumps_to_the_severity_groups():
    page = export_html.add_navigation(_PAGE)
    panel = _panel(page)
    assert page.index("<body>") < page.index('<nav class="report-nav"') < page.index('<h1 id="report">')
    assert '<div class="report-nav-title"><a href="#report">Report</a></div>' in panel
    assert '<a href="#-critical-1">🔴 Critical 1</a><a href="#-medium-2">🟡 Medium 2</a></div>' in panel
    assert (
        '<li><details><summary><a href="#summary">Summary</a></summary>'
        '<ul><li><a href="#verdict">Verdict</a></li></ul></details></li>'
    ) in panel
    assert '<li><a class="leaf" href="#9-abuse-cases">9. Abuse Cases</a></li>' in panel
    # The table of contents is no entry of its own; the button for narrow windows leads to it.
    assert "#table-of-contents" not in panel and '<a class="to-contents" href="#table-of-contents">' in page
    # Every heading below the title links to itself, finding cards included.
    assert '<h4 id="f-001--x">F-001 · X<a class="heading-link" href="#f-001--x"' in page
    assert '<h1 id="report">Report</h1>' in page and "<script" not in page


def test_heading_text_reaches_the_panel_only_as_encoded_text():
    page = export_html.add_navigation(
        '<html><body><h1 id="r">R</h1>'
        '<h2 id="a&amp;b">Use &lt;img src=x onerror=alert(1)&gt; &amp; <code>&quot;q&quot;</code></h2></body></html>'
    )
    panel = _panel(page)
    assert '<a class="leaf" href="#a&amp;b">Use &lt;img src=x onerror=alert(1)&gt; &amp; &quot;q&quot;</a>' in panel
    assert "<img" not in page and "<code>" not in panel
    # Without a table of contents there is no button that would lead nowhere.
    assert "to-contents" not in page


def test_a_page_without_sections_stays_as_it_is():
    page = '<html><body><h1 id="r">R</h1><p>Text</p></body></html>'
    assert export_html.add_navigation(page) == page


def test_standalone_report_embeds_its_figures_and_requests_nothing(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "appsec-assessment.figure2.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" width="100" height="40"><text y="20">Figure 2</text></svg>'
    )
    report = source / "report.md"
    report.write_text(
        '# Review\n\n<picture><source media="(prefers-color-scheme: dark)" '
        'srcset="appsec-assessment.figure2-dark.svg"><img src="appsec-assessment.figure2.svg" '
        'alt="Figure 2 - Actors"></picture>\n\n'
        + "## 8. Findings Register\n\n"
        + _card(3, "Medium")
        + "\n"
        + _EXCERPT
        + "\n"
    )
    css = tmp_path / "print.css"
    css.write_text("body { color: black; }")
    (tmp_path / "report-html.css").write_text(".codeblock{}")
    output = tmp_path / "standalone.html"
    assert export_html.export_html(report, output, use_mermaid=False, css_path=css) == 0
    html = output.read_text()
    assert 'http-equiv="Content-Security-Policy"' in html and ".codeblock{}" in html
    assert '<img src="data:image/svg+xml;base64,' in html and 'alt="Figure 2 - Actors"' in html
    assert "<script" not in html.lower()
    assert not re.search(r"""(?:src|href)=["'](?:https?:)?//""", html.split("<body", 1)[0])
    assert not re.search(r"""src=["'](?:https?:)?//""", html)
    assert '<details class="card medium" open>' in html and '<tr class="vuln">' in html
    assert '<nav class="report-nav"' in html and 'class="heading-link"' in html


# --------------------------------------------------------------------------
# preflight()
# --------------------------------------------------------------------------


def test_preflight_needs_no_converter_program(monkeypatch):
    """Decision RE-1: the conversion runs in Python, so no program is a hard dependency."""
    monkeypatch.setattr(export_html, "check_tool", lambda name: None)
    ok, messages = export_html.preflight(require_mermaid=False)
    assert ok is True
    joined = "\n".join(messages)
    assert "[skip] mmdc" in joined
    assert "pandoc" not in joined


def test_preflight_mmdc_missing_required_fails(monkeypatch):
    monkeypatch.setattr(
        export_html,
        "check_tool",
        lambda name: None,
    )
    ok, messages = export_html.preflight(require_mermaid=True)
    assert ok is False
    joined = "\n".join(messages)
    assert "required by --require-mermaid" in joined


def test_preflight_mmdc_present_require_render_ok(monkeypatch):
    monkeypatch.setattr(
        export_html,
        "check_tool",
        lambda name: "/usr/bin/mmdc",
    )
    monkeypatch.setattr(export_html, "probe_mmdc", lambda: (True, "chrome ok"))
    ok, messages = export_html.preflight(require_mermaid=True)
    assert ok is True
    joined = "\n".join(messages)
    assert "[ok]   mmdc" in joined
    assert "chrome ok" in joined


def test_preflight_mmdc_present_require_render_bad(monkeypatch):
    monkeypatch.setattr(
        export_html,
        "check_tool",
        lambda name: "/usr/bin/mmdc",
    )
    monkeypatch.setattr(export_html, "probe_mmdc", lambda: (False, "no chrome"))
    ok, messages = export_html.preflight(require_mermaid=True)
    assert ok is False
    joined = "\n".join(messages)
    assert "[bad]  mmdc" in joined
    assert "--no-mermaid" in joined


def test_preflight_sandbox_blocked_render_asks_for_unsandboxed_rerun(monkeypatch):
    monkeypatch.setattr(
        export_html,
        "check_tool",
        lambda name: "/usr/bin/mmdc",
    )
    monkeypatch.setattr(export_html, "probe_mmdc", lambda: (False, export_pdf.MMDC_SANDBOX_BLOCKED))
    ok, messages = export_html.preflight(require_mermaid=True)
    assert ok is False
    joined = "\n".join(messages)
    assert "unsandboxed" in joined
    assert "install:" not in joined
    assert "--no-mermaid" not in joined


def test_preflight_mmdc_present_not_required(monkeypatch):
    monkeypatch.setattr(
        export_html,
        "check_tool",
        lambda name: "/usr/bin/mmdc",
    )
    ok, messages = export_html.preflight(require_mermaid=False)
    assert ok is True
    joined = "\n".join(messages)
    assert "[ok]   mmdc        /usr/bin/mmdc" in joined


# --------------------------------------------------------------------------
# export_html()
# --------------------------------------------------------------------------


def _stub_md_to_html(pre_md, html_tmp, css_path, title):
    html_tmp.write_text("<html><body>ok</body></html>", encoding="utf-8")


def test_export_html_without_mermaid(tmp_path, monkeypatch):
    inp = tmp_path / "threat-model.md"
    inp.write_text("# Title\n\nbody\n", encoding="utf-8")
    out = tmp_path / "threat-model.html"

    # mmdc not available -> render branch skipped
    monkeypatch.setattr(export_html, "check_tool", lambda name: None)
    monkeypatch.setattr(export_html, "md_to_html", _stub_md_to_html)

    rc = export_html.export_html(
        input_md=inp,
        output_html=out,
        use_mermaid=False,
        css_path=tmp_path / "print.css",
    )
    assert rc == 0
    assert out.is_file()
    assert "ok" in out.read_text(encoding="utf-8")


def test_export_html_with_mermaid(tmp_path, monkeypatch, capsys):
    inp = tmp_path / "diagram.md"
    inp.write_text("# Title\n\n```mermaid\ngraph TD\n```\n", encoding="utf-8")
    out = tmp_path / "diagram.html"

    monkeypatch.setattr(export_html, "check_tool", lambda name: "/usr/bin/mmdc")

    def _render(md_text, work, fmt="png"):
        assert fmt == "svg"  # HTML path must request SVG, not the PDF PNG
        return (md_text, 1, 0)

    monkeypatch.setattr(export_html, "render_mermaid_blocks", _render)
    monkeypatch.setattr(export_html, "md_to_html", _stub_md_to_html)

    rc = export_html.export_html(
        input_md=inp,
        output_html=out,
        use_mermaid=True,
        css_path=tmp_path / "print.css",
    )
    assert rc == 0
    assert out.is_file()
    err = capsys.readouterr().err
    assert "1 rendered, 0 failed" in err
    assert "wrote" in err


def test_export_html_draws_mermaid_without_mmdc(tmp_path, monkeypatch, capsys):
    """REQ-014: without the Mermaid CLI the built-in renderer draws; other diagrams stay as code."""
    inp = tmp_path / "diagram.md"
    inp.write_text(
        "# Title\n\n```mermaid\nsequenceDiagram\n    A->>B: hello\n```\n\n```mermaid\ngantt\n    title Plan\n```\n",
        encoding="utf-8",
    )
    seen = {}

    def _md_to_html(pre_md, html_tmp, css_path, title):
        seen["md"] = pre_md.read_text(encoding="utf-8")
        seen["svg"] = (pre_md.parent / "diagram-drawn-1.svg").read_text(encoding="utf-8")
        html_tmp.write_text("<html><body>ok</body></html>", encoding="utf-8")

    monkeypatch.setattr(export_html, "check_tool", lambda name: None)
    monkeypatch.setattr(export_html, "md_to_html", _md_to_html)
    rc = export_html.export_html(
        input_md=inp, output_html=tmp_path / "out.html", use_mermaid=True, css_path=tmp_path / "print.css"
    )
    assert rc == 0
    assert "![Diagram 1](diagram-drawn-1.svg)" in seen["md"] and "```mermaid\ngantt" in seen["md"]
    assert ">hello</text>" in seen["svg"]
    assert "built-in renderer: 1 drawn, 1 kept as text" in capsys.readouterr().err


@pytest.mark.parametrize(("diagram", "code"), [("sequenceDiagram\n    A->>B: hello", 0), ("gantt\n    title Plan", 1)])
def test_a_failing_mermaid_cli_refuses_only_when_no_diagram_is_drawn(tmp_path, monkeypatch, diagram, code):
    """REQ-014: --require-mermaid refuses a diagram-less report, not one the built-in renderer drew."""
    inp = tmp_path / "diagram.md"
    inp.write_text(f"# Title\n\n```mermaid\n{diagram}\n```\n", encoding="utf-8")
    monkeypatch.setattr(export_html, "check_tool", lambda name: "/usr/bin/mmdc")
    monkeypatch.setattr(export_html, "render_mermaid_blocks", lambda md_text, work, fmt="png": (md_text, 0, 1))
    monkeypatch.setattr(export_html, "md_to_html", _stub_md_to_html)
    rc = export_html.export_html(
        input_md=inp,
        output_html=tmp_path / "out.html",
        use_mermaid=True,
        css_path=tmp_path / "print.css",
        require_mermaid=True,
    )
    assert rc == code


def test_standalone_report_embeds_drawn_diagrams_and_keeps_its_page_policy(tmp_path):
    report = tmp_path / "report.md"
    report.write_text(
        '# Review\n\n```mermaid\nflowchart LR\n    a["<script>x</script>"] --> b\n```\n', encoding="utf-8"
    )
    css = tmp_path / "print.css"
    css.write_text("body { color: black; }")
    output = tmp_path / "standalone.html"
    assert export_html.export_html(report, output, use_mermaid=False, css_path=css) == 0
    html = output.read_text()
    assert '<pre class="mermaid"' not in html
    assert '<img src="data:image/svg+xml;base64,' in html or "<svg" in html
    assert "<script" not in html.lower()
    assert 'http-equiv="Content-Security-Policy"' in html


def _convert(tmp_path, markdown: str) -> tuple[int, str]:
    report = tmp_path / "report.md"
    report.write_text(markdown, encoding="utf-8")
    css = tmp_path / "print.css"
    css.write_text("body { color: black; }")
    output = tmp_path / "report.html"
    code = export_html.export_html(report, output, use_mermaid=False, css_path=css)
    return code, output.read_text(encoding="utf-8") if output.is_file() else ""


@pytest.mark.parametrize(
    "reference",
    ["appsec-assessment.figure2.svg", "../outside.svg", "figure.gif"],
)
def test_a_missing_remote_or_unsupported_image_stops_the_conversion(tmp_path, reference):
    """Decision RE-1: a report without one of its figures looks complete but is not, so nothing is written."""
    (tmp_path / "figure.gif").write_bytes(b"GIF89a")
    (tmp_path.parent / "outside.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg"/>')
    with pytest.raises(RuntimeError, match="report image"):
        _convert(tmp_path, f"# Review\n\n![Figure 2]({reference})\n")
    assert not (tmp_path / "report.html").exists()


@pytest.mark.parametrize("reference", ["https://example.com/figure.svg", "/etc/figure.svg", "file:///x.svg"])
def test_the_converter_embeds_no_remote_or_absolute_image(tmp_path, reference):
    """The markup filter already turns such images into links; the converter refuses them on its own as well."""
    from exporters import markdown_html

    with pytest.raises(markdown_html.ConversionError, match="not a local file"):
        markdown_html.markdown_to_page(f'<img src="{reference}">\n', title="t", css="", base_dir=tmp_path)


@pytest.mark.parametrize(
    "tag",
    ["<img src='https://example.com/x.png'>", "<IMG alt=a SRC=https://example.com/x.png>", '<img srcset="/x.png">'],
)
def test_the_converter_reads_image_tags_as_a_browser_does(tmp_path, tag):
    from exporters import markdown_html

    with pytest.raises(markdown_html.ConversionError, match="not a local file"):
        markdown_html.markdown_to_page(f"{tag}\n", title="t", css="", base_dir=tmp_path)


def test_main_reports_a_missing_image_as_a_conversion_error(tmp_path, capsys):
    report = tmp_path / "report.md"
    report.write_text("# Review\n\n![Figure 1](appsec-assessment.figure1.svg)\n", encoding="utf-8")
    assert export_html.main(["--input", str(report), "--output", str(tmp_path / "out.html"), "--no-mermaid"]) == 3
    assert "report image not found: appsec-assessment.figure1.svg" in capsys.readouterr().err


def test_fenced_code_is_highlighted_and_stays_inert(tmp_path):
    """Pygments colours a fence with a language; its content stays text, also for an unknown language."""
    code, html = _convert(
        tmp_path,
        '# Review\n\n```python\ndef f():\n    return "<script>"\n```\n\n```nosuchlang\n<b>x</b>\n```\n',
    )
    assert code == 0
    assert '<pre class="sourceCode python"><code class="sourceCode"><span class="k">def</span>' in html
    assert "code.sourceCode .k {" in html
    assert "&lt;script&gt;" in html and "<script" not in html.lower()
    assert '<pre class="nosuchlang"><code>&lt;b&gt;x&lt;/b&gt;' in html


def test_links_and_headings_follow_the_report_dialect(tmp_path):
    """GitHub heading anchors, no script links, and bare URLs stay text."""
    code, html = _convert(
        tmp_path,
        "# Review\n\n## Dup & `code` 🔴 (3)\n\n## Dup & `code` 🔴 (3)\n\n"
        "[run](javascript:alert(1)) [ok](#dup--code--3) req.user.id https://example.com/x\n",
    )
    assert code == 0
    assert '<h2 id="dup--code--3">' in html and '<h2 id="dup--code--3-1">' in html
    assert "javascript:" not in html.replace("[run](javascript:alert(1))", "")
    assert '<a href="#dup--code--3">ok</a>' in html
    assert 'href="http://req.user.id"' not in html and 'href="https://example.com/x"' not in html


# --------------------------------------------------------------------------
# main()
# --------------------------------------------------------------------------


def test_main_preflight_abort(monkeypatch):
    monkeypatch.setattr(export_html, "preflight", lambda require_mermaid: (False, ["  [miss] mmdc"]))
    rc = export_html.main(["--check-only"])
    assert rc == 1


def test_main_check_only_ok(monkeypatch, capsys):
    monkeypatch.setattr(export_html, "preflight", lambda require_mermaid: (True, ["  [ok] mmdc"]))
    rc = export_html.main(["--check-only"])
    assert rc == 0
    assert "check-only" in capsys.readouterr().err


def test_main_input_not_found(monkeypatch, tmp_path):
    monkeypatch.setattr(export_html, "preflight", lambda require_mermaid: (True, []))
    rc = export_html.main(["--input", str(tmp_path / "nope.md")])
    assert rc == 2


def test_main_css_missing(monkeypatch, tmp_path):
    inp = tmp_path / "tm.md"
    inp.write_text("# t\n", encoding="utf-8")
    monkeypatch.setattr(export_html, "preflight", lambda require_mermaid: (True, []))
    # Point __file__-derived css lookup at a dir with no assets/print.css
    monkeypatch.setattr(export_html, "__file__", str(tmp_path / "exporters/export_html.py"))
    rc = export_html.main(["--input", str(inp), "--output", str(tmp_path / "o.html")])
    assert rc == 3


def test_main_conversion_runtime_error(monkeypatch, tmp_path):
    inp = tmp_path / "tm.md"
    inp.write_text("# t\n", encoding="utf-8")
    out = tmp_path / "o.html"
    monkeypatch.setattr(export_html, "preflight", lambda require_mermaid: (True, []))

    def _boom(**kwargs):
        raise RuntimeError("conversion exploded")

    monkeypatch.setattr(export_html, "export_html", _boom)
    rc = export_html.main(["--input", str(inp), "--output", str(out)])
    assert rc == 3


def test_main_success_end_to_end(monkeypatch, tmp_path, capsys):
    inp = tmp_path / "tm.md"
    inp.write_text("# t\n\nbody\n", encoding="utf-8")
    out = tmp_path / "sub" / "o.html"  # parent dir must be created
    monkeypatch.setattr(export_html, "preflight", lambda require_mermaid: (True, []))
    monkeypatch.setattr(export_html, "check_tool", lambda name: None)
    monkeypatch.setattr(export_html, "md_to_html", _stub_md_to_html)

    rc = export_html.main(["--input", str(inp), "--output", str(out), "--no-mermaid"])
    assert rc == 0
    assert out.is_file()
    assert "wrote" in capsys.readouterr().err


def test_main_default_output_derives_from_input(monkeypatch, tmp_path):
    inp = tmp_path / "tm.md"
    inp.write_text("# t\n", encoding="utf-8")
    monkeypatch.setattr(export_html, "preflight", lambda require_mermaid: (True, []))
    monkeypatch.setattr(export_html, "check_tool", lambda name: None)
    monkeypatch.setattr(export_html, "md_to_html", _stub_md_to_html)

    rc = export_html.main(["--input", str(inp), "--no-mermaid"])
    assert rc == 0
    assert (tmp_path / "tm.html").is_file()


# --------------------------------------------------------------------------
# __main__ dispatch via subprocess (real CLI, exercises argparse + exit code)
# --------------------------------------------------------------------------


def test_cli_input_not_found_exit_2(tmp_path):
    # The conversion needs no program, so a missing input is exit 2; the
    # __main__ wrapper + argparse path is exercised.
    result = subprocess.run(
        [sys.executable, str(Path(export_html.__file__)), "--input", str(tmp_path / "does-not-exist.md")],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 2


def test_cli_help_exit_0():
    result = subprocess.run(
        [sys.executable, str(Path(export_html.__file__)), "--help"],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0
    assert "export_html.py" in result.stdout


def test_the_golden_report_converts_completely_without_pandoc(tmp_path):
    """Decision RE-1: the full Juice Shop report keeps every heading anchor, table and figure.

    The Pandoc output for this report had the same structure and text; this guard keeps the
    counts that comparison established.
    """
    golden = Path(__file__).parent / "fixtures/golden/juice-shop/golden/threat-model.md"
    report = tmp_path / "appsec-assessment.md"
    report.write_text(golden.read_text(encoding="utf-8"), encoding="utf-8")
    for name in ("figure1", "figure1b", "figure2", "figure1-dark", "figure1b-dark", "figure2-dark"):
        (tmp_path / f"appsec-assessment.{name}.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg"/>')
    css = Path(export_html.__file__).parents[1] / "assets" / "print.css"
    output = tmp_path / "appsec-assessment.html"
    assert export_html.export_html(report, output, use_mermaid=False, css_path=css) == 0
    page = output.read_text(encoding="utf-8")
    body = page[page.index("<body") :]
    headings = re.findall(r'<h([1-6]) id="([^"]+)"', body)
    assert len(headings) == 215
    ids = set(re.findall(r'\bid="([^"]+)"', body))
    internal = re.findall(r'<a [^>]*href="#([^"]+)"', body)
    assert len(internal) >= 1747
    # One reference in the frozen report names a mitigation it does not render; Pandoc kept it as well.
    assert sorted({target for target in internal if target not in ids}) == ["m-102"]
    assert body.count("<table") == 27 and body.count("<thead>") == 26 and body.count('class="cover-page"') == 1
    assert body.count('src="data:image/svg+xml;base64,') >= 14 + 3
    assert '<pre class="mermaid"' not in body and "<script" not in body.lower()


def test_every_diagram_gets_the_same_frame():
    figure = '<p><img src="data:image/svg+xml;base64,AA" alt="Diagram 1" /></p>'
    inline = '<p>See <img src="data:image/svg+xml;base64,AA" alt="icon" /> here</p>'
    page = export_html.frame_figures(figure + "\n" + inline + "\n" + figure)
    assert page.count('<p class="figure"><img ') == 2
    assert inline in page


def test_wide_tables_name_their_columns_for_phones():
    page = export_html.label_table_cells(
        '<table>\n<thead><tr><th>ID</th><th>Fix "now" &lt;b&gt;</th><th><em>Effort</em></th></tr></thead>'
        '<tbody><tr><td style="x">F-001</td><td>Bind</td><td>Low</td></tr></tbody></table>'
    )
    assert page.startswith('<table class="stack">')
    assert (
        '<td style="x" data-label="ID">F-001</td><td data-label="Fix &quot;now&quot; &lt;b&gt;">Bind</td>'
        '<td data-label="Effort">Low</td>'
    ) in page


def test_a_row_under_a_shared_cell_keeps_its_column_names():
    header = "<tr><th>Cause</th><th>Fix</th><th>Effort</th></tr>"
    page = export_html.label_table_cells(
        f'<table>{header}<tr><td rowspan="2">W-001</td><td>M-001</td><td>Low</td></tr>'
        "<tr><td>M-002</td><td>High</td></tr><tr><td>W-002</td><td>M-003</td><td>Low</td></tr></table>"
    )
    assert '<tr class="joined"><td data-label="Fix">M-002</td><td data-label="Effort">High</td></tr>' in page
    assert '<tr><td data-label="Cause">W-002</td>' in page and page.count("joined") == 1


@pytest.mark.parametrize(
    "table",
    [
        "<table><tr><th>A</th><th>B</th></tr><tr><td>1</td><td>2</td></tr></table>",
        "<table><tr><td>1</td><td>2</td><td>3</td></tr></table>",
        "<table><tr><th>A</th><th>B</th><th>C</th></tr><tr><td>1</td><td>2</td></tr></table>",
        '<table><tr><th>A</th><th>B</th><th>C</th></tr><tr><td colspan="3">1</td></tr></table>',
    ],
    ids=["two columns", "no header", "missing cell", "spanning cell"],
)
def test_a_table_without_clear_columns_stays_as_it_is(table):
    assert export_html.label_table_cells(table) == table


def test_phone_rules_leave_wider_windows_and_print_alone():
    css = (Path(export_html.__file__).parents[1] / "assets" / "report-html.css").read_text(encoding="utf-8")
    phone = css.index("@media screen and (max-width:760px){")
    assert "table.stack" in css[phone:] and "table.stack" not in css[:phone]


def test_data_flow_in_html_and_print(tmp_path):
    from renderers.compose_threat_model import _data_flow_card

    place = {"file": "routes/login.ts", "line": 34}
    finding = {
        "evidence_basis": "llm-verified",
        "route_ids": ["R-1"],
        "affected_parameter": "email<script>",
        "mechanism_trace": {
            "input": place,
            "sink": place,
            "connection": "The field reaches the query.",
            "control": {"status": "absent-at-sink", "location": place, "explanation": "No <bind> parameters."},
        },
    }
    route = {
        "entry_point": "POST /login",
        "route_ids": ["R-1"],
        "auth_required": False,
        "notes": "registered: server.ts:633",
    }
    md = tmp_path / "report.md"
    md.write_text(_data_flow_card(finding, [route]))
    css = Path(export_html.__file__).parents[1] / "assets" / "print.css"
    screen, paper = tmp_path / "report.html", tmp_path / "print.html"
    assert export_html.export_html(md, screen, use_mermaid=False, css_path=css) == 0
    export_pdf.md_to_html(md, paper, css, "Report")
    for path in (screen, paper):
        page = path.read_text()
        flow = page.split('<section class="data-flow">')[1].split("</section>")[0]
        assert flow.index("POST /login") < flow.index("Input read") < flow.index("Affected code")
        assert "server.ts:633" in flow and flow.count("routes/login.ts:34") == 1
        assert "on the same line" in flow and "Missing safeguard" in flow
        assert "email&lt;script&gt;" in flow and "No &lt;bind&gt; parameters" in flow
        assert "checked in the code" in flow and "not tested against a running system" in flow
        assert "no login required" in flow and "if the application is exposed" in flow
        assert ".data-flow li" in page


def test_flow_alternatives_and_incomplete_evidence(tmp_path):
    from exporters.markdown_html import markdown_to_page
    from renderers.compose_threat_model import _data_flow_card

    routes = [
        {"entry_point": "GET /one", "route_ids": ["one"], "auth_required": True},
        {"entry_point": "GET /two", "route_ids": ["two"], "auth_required": False},
    ]
    finding = {
        "route_ids": ["one", "two"],
        "mechanism_trace": {
            "input": {"file": "first.py", "line": 3},
            "sink": {"file": "last.py", "line": 4},
            "control": {"status": "ineffective", "explanation": "Only checks length."},
        },
    }
    first = _data_flow_card(finding, routes)
    second = _data_flow_card({"mechanism_trace": {"sink": {"file": "other.py"}}})
    page = markdown_to_page(first + "\n\n" + second, title="Report", css="", base_dir=tmp_path)
    _, one, two = page.split('<section class="data-flow">')
    assert one.count('class="flow-entry"') == 1
    assert one.index("GET /one") < one.index("login required") < one.index("GET /two") < one.index("no login required")
    assert one.index("first.py:3") < one.index("last.py:4") < one.index("ineffective")
    assert "not checked by the evidence review" in two and "not identified" in two
    assert "other.py" in two and "Input read" not in two and "Missing safeguard" not in two


def test_ordinary_or_unrecognized_lists_keep_their_contents(tmp_path):
    from exporters.markdown_html import markdown_to_page

    md = """**Data flow:** unchecked

- Entry: unknown
- Input read at `one.py`
- Additional detail

**How it could be exploited:**

- Entry: unknown
- Affected code at `two.py`
"""
    page = markdown_to_page(md, title="Report", css="", base_dir=tmp_path)
    assert '<section class="data-flow">' not in page
    assert page.count("<ul>") == 2 and "Additional detail" in page
