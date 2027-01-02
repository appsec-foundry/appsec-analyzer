"""verification.html (VER-020): the report of verification.md as a page in the style of the Analyzer's report."""

from __future__ import annotations

import re

from appsec_verifier.verify.html_report import to_html

MD = """# Verification report

- **Target:** http://x · build unknown
- **Assessment:** a.yaml · [the Analyzer's report](../in/a.html)

## Summary

| Result | Finding |
| --- | --- |
| 🟥 **Confirmed** | [T-001](#t-001) · XSS <script>alert(1)</script> |

## Tested findings

### Injection

<a id="t-001"></a>
#### 🟥 T-001 · XSS in search

**What the test showed:** <img src=x onerror=alert(1)> [x](javascript:alert(1)) [y](../../etc/passwd)

- **Application screenshot:**

![Application screenshot evidence/T-001-xss.png](evidence/T-001-xss.png)

```http
GET /?q=<script>alert(2)</script> HTTP/1.1
```

## Appendix: test details

<a id="details-t-001"></a>
<details>
<summary>T-001: test plan, the test agent&#x27;s explanation, evidence review</summary>

The agent said </details><script>alert(3)</script>

</details>
"""


def test_the_page_has_the_analyzer_reports_policy_and_layout(tmp_path):
    page = to_html(MD, tmp_path, "../in/a.html")
    assert "default-src 'none'; img-src data:" in page and "<script" not in page.replace("&lt;script", "")
    assert '<div class="cover-page">\n<h1 id="verification-report">Verification report</h1>' in page
    assert '<nav class="report-nav" id="report-contents" aria-label="Report contents">' in page
    assert '<a href="#tested-findings">Tested findings</a></summary><ul><li><a href="#injection">' in page
    assert '<a class="heading-link" href="#summary"' in page
    assert '<a id="t-001"></a>' in page and '<a href="#t-001">T-001</a>' in page
    assert "<details>\n<summary>T-001: test plan" in page


def test_text_from_the_target_and_the_model_never_becomes_markup(tmp_path):
    page = to_html(MD, tmp_path, "../in/a.html")
    body = page[page.index("<body>"):]
    assert not re.search(r"<(script|img src=x)", body)
    assert "said &lt;/details&gt;&lt;script&gt;" in body                   # the model's fold end stays text
    assert "javascript:" not in re.findall(r'href="([^"]*)"', body).__str__()
    assert 'href="../../etc/passwd"' not in body
    assert '<a href="../in/a.html">the Analyzer&#x27;s report</a>' in body      # the code's own link
    assert 'href="../in/a.html"' not in to_html(MD, tmp_path)                    # only the code's own link


def test_screenshots_are_embedded_and_linked(tmp_path):
    (tmp_path / "evidence").mkdir()
    (tmp_path / "evidence" / "T-001-xss.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"x" * 10)
    page = to_html(MD, tmp_path)
    assert '<a href="evidence/T-001-xss.png"><img class="ver-shot" src="data:image/png;base64,' in page


def test_table_anchor_only_for_its_own_finding_and_only_at_the_start(tmp_path):
    from test_report import _report

    page = to_html(_report(), tmp_path)
    assert '<td data-label="Finding"><a id="t-038"></a>T-038 · Path | traversal &lt;b&gt;x&lt;/b&gt;</td>' in page
    assert '&lt;a id=' not in page
    hostile = """| Finding | Reason |
| --- | --- |
| <a id="t-099"></a>T-001 · title | <a id="t-002"></a>T-002 · title |
| <a id="t-003" onclick="alert(1)"></a>T-003 · title | <script>bad</script> |
| &lt;a id="t-004"&gt;&lt;/a&gt;T-004 · title | text |"""
    body = to_html(hostile, tmp_path).split("<tbody>")[1]
    assert '<a id=' not in body and '<script>' not in body and body.count('&lt;a id=') == 4


def test_on_a_phone_the_contents_follow_the_title_and_wide_tables_name_their_columns(tmp_path):
    page = to_html(MD + """
| Step | Request "x" <b> | Answer |
| --- | --- | --- |
| 1 | GET / | 200 |
""", tmp_path)
    assert page.index('<div class="cover-page">') < page.index('<nav class="report-nav"') < page.index('id="summary"')
    assert '<a class="to-contents" href="#report-contents">' in page
    assert ('<tr><td data-label="Step">1</td><td data-label="Request &quot;x&quot; &lt;b&gt;">GET /</td>'
            '<td data-label="Answer">200</td></tr>') in page
    assert page.count('<table class="stack">') == 1 and "<table><thead><tr><th>Result</th><th>Finding</th>" in page
    style = page[page.index("<style>"):page.index("</style>")]
    phone = style.index("@media screen and (max-width:760px){")
    assert "table.stack" in style[phone:] and "table.stack" not in style[:phone]      # wider windows stay as they are


def test_a_heading_cannot_take_the_id_of_the_contents(tmp_path):
    page = to_html(MD.replace("### Injection", "### Report-contents"), tmp_path)
    assert page.count('id="report-contents"') == 1 and '<h3 id="report-contents-1">' in page
