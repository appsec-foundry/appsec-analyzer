"""The Analyzer's reports with the verification results (VER-035, VER-038, VER-076, VER-081).

`verify --annotate` also writes `<assessment>.annotated.md` and `<assessment>.annotated.html`: copies of the
Markdown and the HTML report that AppSec Analyzer saved next to the assessment, each written when its report is
there. A summary separates findings from result records. All cards carry a runtime status. A tested
finding has a linked, expandable evidence section, and the overview of findings names the runtime status
below the code check. The Analyzer's original conclusions stay visible.

The Markdown copy relies on the Analyzer's Markdown layout (scripts/renderers/compose_threat_model.py in AppSec
Analyzer): one `<a id="t-…"></a>` anchor line per finding of the findings register, and the line of labels that
`_run_labels` writes under the title, the last one `not tested at runtime`. Figures the report references by a
plain file name are copied next to the copy so that it renders; nothing else of the Analyzer's directory is read.

The HTML copy relies on what scripts/exporters/export_html.py makes of that layout: the same anchors, each
in a paragraph before its finding's heading or before the `<details class="card …">` that folds a less severe
finding, the labels as a paragraph of code spans, the contents in a `<nav>`, and a content security policy that
allows images only as data: URIs and no scripts. The copy opens a folded finding that was tested, sets its
sections apart in boxes styled in a `<style>` element of its own, and embeds available screenshots.
Its sections come from the Markdown the other copy holds, converted by a small converter for exactly the
Markdown this module writes: every text is escaped, and only anchors, links within the run's directory and the
run's own PNG or JPEG screenshots become markup.

In both copies a finding without exactly one anchor is listed at the end, never left out. The reports are untrusted
input (VER-005): their size is capped, code fences are respected when the Markdown copy looks for anchors and
headings, and nothing from them is executed. Proofs of concept and screenshots can show target data (VER-022);
the summary says so.
"""

from __future__ import annotations

import base64
import contextlib
import html
import os
import re
import secrets
from pathlib import Path
from urllib.parse import unquote

from ..locations import part
from ..static_evidence import (
    ATTRIBUTION,
    CODE_STANDS,
    CONTRADICTED_IN_CODE,
    IN_CODE,
    NO_RESULT,
    WEAKNESS_IN_CODE,
    code_no_result,
)
from .annotation_view import NO_SCREENSHOT, context_note, findings, image_note, rating_change, summary
from .poc import TARGET_DATA_NOTE
from .report import (
    _RESULT_BADGE,
    _VERDICT_LABEL,
    HOW_TESTED,
    VERIFIED_VERDICTS,
    _application,
    _display_id,
    _evidence_images,
    _evidence_reviews,
    _fenced,
    _lead,
    _poc_markdown,
    _proof_limits,
    _shown,
    _supporting_lines,
    _variant_names,
    _when,
    write_text_atomically,
)
from .report import _anchor as _slug
from .supporting import LABEL, SUPPORTING

MAX_REPORT_BYTES = 32 * 1024 * 1024
MAX_FIGURE_BYTES = 16 * 1024 * 1024

_FINDING_ANCHOR = re.compile(r'^<a id="t-\d+"></a>')
_HEADING = re.compile(r"^(#{1,6}) ")
_FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
_FIGURE_REF = re.compile(r'(?:src|srcset)="([^"]+)"|!\[[^\]]*\]\(([^)\s]+)\)')
_FIGURE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.(?:svg|png|jpe?g)", re.IGNORECASE)
_LABELS = re.compile(r"`[^`]+`(?: · `[^`]+`)*")
NOT_TESTED = "`not tested at runtime`"


def annotated_name(assessment: Path, suffix: str) -> str:
    """The name of an annotated copy: the assessment's name with `.annotated`, so `appsec-assessment.yaml` gives
    `appsec-assessment.annotated.yaml` and an assessment under an older name keeps that name (VER-027, VER-038)."""
    return f"{Path(assessment).stem}.annotated{suffix}"


def write_annotated_report(assessment: Path, annotated: dict, doc: dict, out_dir: Path) -> str:
    """Write a copy into out_dir of each report of the Analyzer, Markdown and HTML, that lies next to the assessment.
    Returns the line the run prints: the paths written, and why a copy was not written."""
    written, problems = [], []
    for suffix in (".html", ".md"):           # the HTML report is the Analyzer's report for reading
        source = Path(assessment).with_suffix(suffix)
        if source.is_symlink() or not source.is_file():
            continue
        body = _read_bounded(source, MAX_REPORT_BYTES)
        if len(body) > MAX_REPORT_BYTES:
            problems.append(f"{source.name} is larger than {MAX_REPORT_BYTES // (1024 * 1024)} MiB")
            continue
        text = body.decode("utf-8", errors="replace")
        dest = Path(out_dir) / annotated_name(assessment, suffix)
        if suffix == ".md":
            write_text_atomically(dest, annotate_report(text, annotated, doc))
            copy_figures(text, source.parent, Path(out_dir))
        else:
            write_text_atomically(dest, annotate_html(text, annotated, doc, Path(out_dir)))
        written.append(str(dest))
    if not written and not problems:
        md, page = (Path(assessment).with_suffix(s).name for s in (".md", ".html"))
        return f"not written: no file {md} or {page} next to the assessment"
    line = f"{', '.join(written)} ({TARGET_DATA_NOTE})" if written else ""
    return "; ".join(p for p in (line, "not written: " + "; ".join(problems) if problems else "") if p)


def annotate_report(markdown: str, annotated: dict, doc: dict) -> str:
    """The report with the verification results; `annotated` is the output of annotate_assessment."""
    lines = markdown.splitlines()
    fenced = _fenced_lines(lines)
    results, entries, tested = findings(annotated, doc)

    labels = _register_labels(entries)
    for i, line in enumerate(lines):
        if not fenced[i] and "<tr" in line:
            lines[i] = _register_rows(line, labels)
    plain = [i for i in range(len(lines)) if not fenced[i]]
    for i, line in zip(plain, _overview_rows([lines[i] for i in plain], labels), strict=True):
        lines[i] = line
    inserts: list[tuple[int, list[str]]] = []
    placed, unplaced = set(), []
    for t in entries:
        anchor = _anchor(lines, fenced, str(t.get("id") or ""))
        if anchor is None:
            if t["dynamic_verification"]["tested"]:
                unplaced.append(t)
            continue
        placed.add(t.get("id"))
        # The section first: at the same index the mark, inserted later, comes before it.
        if t["dynamic_verification"]["tested"]:
            inserts.append((_section_end(lines, fenced, anchor), ["", *_section(t, results)]))
        inserts.append((_after_heading(lines, fenced, anchor), ["", _mark(t)]))

    label = _runtime_label(doc, tested)
    at, labels = _labels(lines, fenced, label)
    if labels is None:
        inserts.append((at, ["", label]))
    else:
        lines[at] = labels                              # same line count: the other positions stay valid
    summary = _summary(annotated, doc, tested, placed, entries)
    summary_at = _summary_insert(lines, fenced)
    inserts.append((summary_at, [*summary, ""]))
    toc = _toc_entry(lines, fenced, summary_at)
    if toc is not None:
        inserts.append((toc[0], [f"{toc[1]}- [Dynamic verification](#dynamic-verification)"]))

    for index, block in sorted(inserts, key=lambda item: item[0], reverse=True):
        lines[index:index] = block
    if unplaced:
        lines += ["", "## Dynamic verification: findings not placed", "",
                  "These tested findings have no unique anchor in the Analyzer's report, so their results stand here.",
                  ""]
        for t in unplaced:
            lines += [f"#### {_md_text(_display_id(t.get('id')))} · {_md_text(t.get('title'))}", "",
                      *_section(t, results, placed=False), ""]
    return "\n".join(lines) + "\n"


def copy_figures(markdown: str, source_dir: Path, out_dir: Path) -> list[str]:
    """Copy the figures the report names by a plain file name (svg, png, jpg) next to the copy.
    A path, a link, a missing or an oversized file is skipped; nothing outside source_dir is read."""
    copied: list[str] = []
    for match in _FIGURE_REF.finditer(markdown):
        name = match.group(1) or match.group(2)
        if not _FIGURE_NAME.fullmatch(name) or name in copied:
            continue
        src, dest = source_dir / name, out_dir / name
        if src.is_symlink() or not src.is_file() or src.stat().st_size > MAX_FIGURE_BYTES:
            continue
        if dest.resolve() == src.resolve():
            continue
        data = _read_bounded(src, MAX_FIGURE_BYTES)
        if len(data) > MAX_FIGURE_BYTES:
            continue
        _write_bytes_atomically(dest, data)
        copied.append(name)
    return copied


def _read_bounded(path: Path, limit: int) -> bytes:
    """At most limit + 1 bytes of a regular file; a link put in its place after the check is not followed."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as fh:
        return fh.read(limit + 1)


def _write_bytes_atomically(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)       # replaces a link at `path` itself, never the file it points to
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


# ── where things go ─────────────────────────────────────────────────────────

def _fenced_lines(lines: list[str]) -> list[bool]:
    """Per line, whether it belongs to a fenced code block (fence lines included)."""
    out, fence = [], None
    for line in lines:
        m = _FENCE.match(line)
        if fence is None:
            if m:
                fence = m.group(1)
            out.append(fence is not None)
        else:
            out.append(True)
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and not line.strip(fence[0] + " "):
                fence = None
    return out


def _anchor(lines: list[str], fenced: list[bool], threat_id: str) -> int | None:
    """The line of the finding's anchor, when there is exactly one."""
    if not threat_id:
        return None
    needle = f'<a id="{threat_id.lower()}"></a>'
    hits = [i for i, line in enumerate(lines) if not fenced[i] and needle in line]
    return hits[0] if len(hits) == 1 else None


def _after_heading(lines: list[str], fenced: list[bool], anchor: int) -> int:
    """The index after the heading that follows the finding's anchor, or after the anchor when no heading does."""
    i = anchor + 1
    while i < len(lines) and not lines[i].strip():
        i += 1
    return i + 1 if i < len(lines) and not fenced[i] and _HEADING.match(lines[i]) else anchor + 1


def _toc_entry(lines: list[str], fenced: list[bool], summary_at: int) -> tuple[int, str] | None:
    """Where the contents get the summary's entry: before the entry of the section the summary precedes, with its
    indentation. None when the report lists no such entry."""
    if summary_at >= len(lines) or not lines[summary_at].startswith("## "):
        return None
    slug = re.sub(r"[^\w\- ]", "", lines[summary_at][3:].strip().lower()).replace(" ", "-")
    entry = re.compile(rf"(\s*)(?:[-*+]|\d+\.) \[[^\]]*\]\(#{re.escape(slug)}\)\s*")
    for i in range(summary_at):
        m = entry.fullmatch(lines[i])
        if m and not fenced[i]:
            return i, m.group(1)
    return None


def _section_end(lines: list[str], fenced: list[bool], anchor: int) -> int:
    """The index after the last line of the finding that starts at `anchor`: before the next finding's
    anchor or the next heading of level 1 to 4, trailing blank lines left out."""
    i = anchor + 1
    while i < len(lines) and not lines[i].strip():
        i += 1
    if i < len(lines) and not fenced[i] and _HEADING.match(lines[i]):
        i += 1                                              # the finding's own heading
    while i < len(lines):
        heading = _HEADING.match(lines[i])
        if not fenced[i] and (_FINDING_ANCHOR.match(lines[i]) or (heading and len(heading.group(1)) <= 4)):
            break
        i += 1
    while i > anchor + 1 and not lines[i - 1].strip():
        i -= 1
    return i


def _summary_insert(lines: list[str], fenced: list[bool]) -> int:
    """Before the section after the Management Summary, so the overall result comes first. A report without one gets
    it before the first second-level section that is neither the changelog nor the table of contents."""
    sections = [i for i, line in enumerate(lines) if not fenced[i] and line.startswith("## ")
                and line[3:].strip() not in ("Changelog", "Table of Contents")]
    for i, following in zip(sections, sections[1:], strict=False):
        if lines[i][3:].strip() == "Management Summary":
            return following
    if sections:
        return sections[0]
    for i, line in enumerate(lines):
        if not fenced[i] and line.startswith("# "):
            return i + 1
    return 0


def _labels(lines: list[str], fenced: list[bool], label: str) -> tuple[int, str | None]:
    """Where the run's label goes under the title.

    The Analyzer writes one line of labels there, `not tested at runtime` last: the run's label takes that one's
    place, or joins a line without it, and the result is (index of that line, the new line). A report without labels
    gets a line of its own after the generator line or the title: (index to insert at, None)."""
    end = next((i for i, line in enumerate(lines) if not fenced[i] and line.startswith("## ")), len(lines))
    for i in range(end):
        line = lines[i].strip()
        if not fenced[i] and _LABELS.fullmatch(line):
            return i, line.replace(NOT_TESTED, label) if NOT_TESTED in line else f"{line} · {label}"
    for prefix in ("_Generated by ", "# "):
        at = next((i for i in range(end) if not fenced[i] and lines[i].startswith(prefix)), None)
        if at is not None:
            return at + 1, None
    return 0, None


# ── what goes there ─────────────────────────────────────────────────────────

def _one_line(value) -> str:
    return " ".join(str(value or "").split())[:300]


def _md_text(value) -> str:
    """Keep inline values from assessment titles and notes out of links, HTML and code spans."""
    return re.sub(r"([\\`*\[\]])", r"\\\1", html.escape(_one_line(value), quote=False))


def _cell(value) -> str:
    return _md_text(value).replace("|", "\\|") or "–"


def _code_label(verdict: str) -> str:
    """The name of the code result that leads when the runtime test gave no result (VER-081)."""
    return _VERDICT_LABEL[verdict]


def _label(block: dict, *, compact: bool = False) -> str:
    """The result's name; `compact` names the runtime test alone, beside the static statement."""
    if compact and block["verdict"] in CODE_STANDS:
        return NO_RESULT
    if block.get("unsupported"):
        return "unsupported or incomplete"
    if block.get("partial"):
        return "partially verified (variants)"
    verdict = block["verdict"]
    if verdict == "unmatched":
        return "outside this run"
    if verdict == "not-attempted":
        return "not tested"
    if verdict == "confirmed" and block.get("mechanism_only"):
        return "verified injection only"
    labels = _BADGE_TEXT if compact else _VERDICT_LABEL
    return labels.get(verdict, verdict)


def _verdict(block: dict) -> str:
    label = _label(block)
    if block["verdict"] in CODE_STANDS:     # VER-081: confidence and review concern the runtime test, not the code
        return label
    result = f"{label} ({block['confidence']})" if block.get("confidence") and block.get("tested", True) else label
    return " · ".join([result, *block.get("review_flags", [])])


# The Analyzer emits the same raw HTML table in Markdown and HTML, each row on one line. Match only a finding's
# own row, never arbitrary mentions of an id in a recommendation or a code example. The overview of findings has
# a column for the code check, found by its heading; older reports state the exploitation below the title.
_OVERVIEW = re.compile(
    r'<thead\b[^>]{0,256}>(?P<head>.{0,8192}?)</thead>|'
    r'(?P<first><tr><td[^>]{0,256}><a href="#f-(?P<number>\d+)">F-(?P=number)</a></td>)(?P<cells>.{0,16384}?)</tr>')
_OVERVIEW_HEADING = re.compile(r"<th\b[^>]{0,256}>(.{0,256}?)</th>")
_OVERVIEW_COLUMN = "Code check"
_REGISTER_ROW = re.compile(
    r'(<tr><td[^>]*><a href="#f-(\d+)">F-\2</a></td><td[^>]*>(?:[^<]|</?code>){0,2048}<br>)'
    r'(Exploitation (?:not )?confirmed[^<]*)(?=</td>)'
)


def _register_labels(entries: list[dict]) -> dict[str, str]:
    return {_display_id(t["id"]).lower(): html.escape(_label(t["dynamic_verification"], compact=True))
            for t in entries}


def _overview_rows(lines: list[str], labels: dict[str, str]) -> list[str]:
    """Each finding's runtime status below its code check in the overview of findings."""
    column = None

    def marked(m):
        nonlocal column
        if m["head"] is not None:
            heads = _OVERVIEW_HEADING.findall(m["head"])
            column = heads.index(_OVERVIEW_COLUMN) if _OVERVIEW_COLUMN in heads else None
            return m.group()
        cells = m["cells"].split("</td>")
        # The heading counts the finding's own first cell, which `cells` leaves out; the last part is empty.
        anchor = f"f-{m['number']}"
        if not column or column >= len(cells) or anchor not in labels:
            return m.group()
        cells[column - 1] += f"<br>Runtime · {labels[anchor]}"
        return f"{m['first']}{'</td>'.join(cells)}</tr>"

    return [_OVERVIEW.sub(marked, line) if "<t" in line else line for line in lines]


def _register_rows(text: str, labels: dict[str, str]) -> str:
    def marked(m):
        prefix, number, original = m.groups()
        anchor = f"f-{number}"
        if anchor not in labels:
            return m.group()
        return f"{prefix}Static · {original}<br>Runtime · {labels[anchor]}"

    return _REGISTER_ROW.sub(marked, text)


def _rating_line(rating: dict) -> str:
    if not rating["changed"]:
        return f"**Rating after verification:** unchanged ({rating['reason']})."
    return (f"**Rating after verification:** {rating['reason']}; impact unchanged. "
            "The Analyzer's rating above stays as it is.")


def _section_id(t: dict) -> str:
    return f"{_slug(t.get('id'))}-verification"


def _no_result(block: dict) -> str:
    """VER-081. The runtime test's plain note on a finding the static analysis confirmed."""
    note = "Runtime test: " + NO_RESULT + (f" ({block['reason']})" if block["reason"] else "")
    said = [f"Code review: {block['review_reason']}"] if block.get("review_reason") else []
    return " · ".join([*said, note, *block.get("review_flags", [])])


def _images(block: dict) -> list[str]:
    """The recorded kinds of image. That a page screenshot is missing matters only beside a verified result."""
    kinds = image_note(block).split(" · ")
    if block["verdict"] not in VERIFIED_VERDICTS:
        kinds = [k for k in kinds if k != NO_SCREENSHOT]
    return kinds


def _mark(t: dict) -> str:
    """Keep runtime conclusions and changed severity next to the original heading."""
    block = t["dynamic_verification"]
    if block["verdict"] in CODE_STANDS:
        return (f"**{_code_label(block['verdict']).capitalize()}** ({ATTRIBUTION})\n\n{_md_text(_no_result(block))} · "
                f"{''.join(f'{k} · ' for k in _images(block))}[details below](#{_section_id(t)})\n\n"
                "**Static assessment**")
    badge = _RESULT_BADGE.get(block["verdict"], "▫")
    parts = [f"{badge} **Runtime test: {_md_text(_verdict(block))}**"]
    if block["contradiction"]:
        parts.append(f"**{_CONTRADICTS}**")
    if change := rating_change(block):
        parts.append(f"**{_md_text(change)}**")
    if block["reason"] and not block["unsupported"]:
        parts.append(_md_text(block["reason"]))
    if block["tested"]:
        parts.extend([*_images(block), f"[result below](#{_section_id(t)})"])
    # The details of a tested finding name the sources of its requests; an untested one has no details.
    context = "" if block["tested"] else f"\n\n{context_note(block)}"
    return " · ".join(parts) + f"{context}\n\n**Static assessment**"


def _leading_image(rows: list[dict]) -> dict | None:
    """The HTTP image shown unfolded for a confirmed finding without an application screenshot (VER-035): the
    Verifier's comparison of the steps the proof rests on, else the first other HTTP image."""
    if any(_application(r) for r in rows):
        return None
    images = [e for r in rows if r.get("verdict") == "confirmed" for e in _evidence_images(r)
              if not e.get("presentation_review")]
    return next((e for e in images if e.get("overview")), images[0] if images else None)


def _section(t: dict, results: dict, *, head: bool = True, placed: bool = True) -> list[str]:
    """A tested finding's section; without `head`, for the HTML copy that draws its own, no anchor, heading or
    result square. The mark at the top of the finding's entry names the result, so the section repeats it only for a
    finding the report has no entry for (`placed` false)."""
    block = t["dynamic_verification"]
    square = f"{_RESULT_BADGE.get(block['verdict'], '')} " if head else ""
    out = [f'<a id="{_section_id(t)}"></a>', "##### Dynamic verification", ""] if head else []
    at = block.get("verified_at")
    when = f"tested {_md_text(_when(at))}" if at else "no single test time"
    if placed:
        said = when[:1].upper() + when[1:]
    elif block["verdict"] in CODE_STANDS:
        said = f"{_md_text(_no_result(block))} · {when}"
    else:
        said = f"**Verdict:** {square}{_md_text(_verdict(block))} · {when}"
    out += [f"{said} by AppSec Verifier {_md_text(block.get('verifier_version'))}",
            "", "**Rating after verification:** unchanged, a test without a result does not change it."
            if block["verdict"] in CODE_STANDS else _rating_line(block["rating"])]
    if block["contradiction"]:
        out += ["", f"**Contradiction:** {block['contradiction']}"]
    if block.get("coverage") == "partial":
        unit = "location" if any(v.get("location") for v in block.get("variants") or []) else "declared variant"
        out += ["", f"Not every {unit} has a checked result; the verdict covers the tested "
                    f"{unit.removeprefix('declared ')}s only."]
    refs = [v.get("result_ref") for v in block.get("variants") or []] or [block.get("result_ref")]
    rows = [results[ref] for ref in refs if ref in results]
    if rows:
        lead = _lead(rows)
        if lead and (shown := _shown(lead, detail=False)):
            out += ["", "**What the test showed:** " + shown]
        if limits := _proof_limits(rows):
            out += ["", "**Limits:** " + limits]
    # Keep application observations visible. The more verbose exchanges and reviews start folded.
    details = ["", context_note(block)]
    leading = None if head else _leading_image(rows)      # only the HTML copy embeds images
    if leading:
        out += ["", "###### Exploit in the HTTP exchange", "",
                f"![Evidence image {leading['path']}]({leading['path']})"]
    for r in rows:
        ref = r["result_id"]
        if block.get("variants"):
            result = NO_RESULT if code_no_result(r) else _verdict(r)
            details += ["", f"**{'Location' if r['finding_ref'].get('location') else 'Variant'} "
                            f"{_md_text(part(r['finding_ref']))}:** {result}"]
        if code_no_result(r):
            said = f", {_md_text(r['confidence'])} confidence" if r.get("confidence") else ""
            details += ["", "**Saved runtime verdict:** `inconclusive`" + said]
        out += _supporting_lines(r)
        if r.get("retained"):
            build = r.get("tested_build") or {}
            out += ["", "Retained from a previous run. Tested build: "
                    + _md_text(build.get("detected_build") or build.get("build_match") or "unknown") + "."]
        if r.get("rationale"):            # the model's words as text, as in verification.md: no section, no markup
            details += ["", "**Test agent's explanation** (not proof)", "", _fenced(_explanation(r), "text")]
        rest = {**r, "evidence": [e for e in r["evidence"] if e is not leading]} if leading else r    # shown once
        proof = _poc_markdown(rest, level=6, links=f"{_slug(t.get('id'))}-{_slug(ref)}", portable=True)
        destination = details
        for line in proof:
            if line.startswith("###### "):
                destination = out if line == "###### Exploit in the application" else details
            # The HTML converter embeds images. A Markdown copy can travel without the private evidence folder.
            if head and (image := _MD_IMAGE.fullmatch(line)):
                line = f"Run file · {_md_text(image.group(1))}"
            destination.append(line)
    details += _open_issues(rows)
    if any(details):
        out += ["", "<details>", "<summary>Evidence, test steps and review</summary>", "", *details, "", "</details>"]
    return out


def _explanation(r: dict) -> str:
    """The test agent's explanation without the instructions a refused proof gave it: they address the agent, and
    verification.md keeps them."""
    text = str(r["rationale"])
    missing = [str(m) for m in (r.get("proof") or {}).get("missing") or []]
    text = text.removesuffix(" Earlier proof attempt was not accepted: " + "; ".join(missing)) if missing else text
    for reason in missing:
        text = text.replace(f": {reason}. Agent's claim: ", ". Agent's claim: ", 1)
    return text


def _open_issues(rows: list[dict]) -> list[str]:
    """What the reviews left open (VER-042, VER-046); verification.md has their full record. Model text, so fenced."""
    names, out = _variant_names(rows), []
    for title, reviews in (("Open technical questions", [r.get("technical_review") or {} for r in rows]),
                           ("Open issues with the evidence", _evidence_reviews(rows))):
        text = []
        for review in reviews:
            issues = review.get("issues") or []
            if not issues and review.get("status") in ("needs-attention", "stopped"):
                text.append(review.get("reason"))
            for issue in issues:
                variant = issue.get("variant")
                said = " ".join(filter(None, (issue.get("detail"), issue.get("question"))))
                text.append(f"{names.get(variant, variant)}: {said}" if variant else said)
        if text := list(dict.fromkeys(filter(None, text))):
            out += ["", f"###### {title}", "", _fenced("\n".join(f"- {line}" for line in text), "text")]
    return out


def _generator(run: dict) -> str:
    """Version, commit and time of the run. The commit identifies the build, so its date is left out."""
    version = re.sub(r"(\([0-9a-f]+), \d{4}-\d\d-\d\d\)", r"\1)", _one_line(run.get("verifier_version")))
    return f"AppSec Verifier {version} · {_when(run.get('generated'))}"


def _runtime_label(doc: dict, tested: list[dict]) -> str:
    """The label that says when the run tested findings in the running application and how many it verified."""
    when = _when(doc["meta"].get("generated"))
    if not tested:
        return f"`runtime test {when}: no finding tested`"
    verified = sum(1 for t in tested if t["dynamic_verification"]["verdict"] in VERIFIED_VERDICTS)
    return f"`runtime-tested {when}: {verified} of {len(tested)} verified`"


def _summary(annotated: dict, doc: dict, tested: list[dict], placed: set, entries: list[dict]) -> list[str]:
    text = summary(doc, entries)
    target = (doc["meta"].get("target") or {}).get("base_url")
    out = ["## Dynamic verification", "", HOW_TESTED, ""]
    if text.stopped:
        out += [f"**{text.stopped}**", ""]
    out += [f"**{text.coverage}** against {_md_text(target)}", "",
            *[f"- **{lead}**{_md_text(rest)}" for lead, rest in text.outcomes]]
    for lead, rest in text.totals:
        out += ["", f"**{lead}**{_md_text(rest)}"]
    out += ["", text.limits, "", f"_{_md_text(_generator(annotated.get('dynamic_verification') or {}))}_"]
    if not tested:
        return out
    out += ["", "| Finding | Verdict | Severity (Analyzer) | After verification |", "| --- | --- | --- | --- |"]
    for t in tested:
        block, rating = t["dynamic_verification"], t["dynamic_verification"]["rating"]
        tid = _cell(_display_id(t.get("id")))          # the id the Analyzer's report shows, F-NNN for T-NNN
        link = f"[{tid}](#{_slug(t.get('id'))})" if t.get("id") in placed else tid
        after = _cell(rating["after_verification"]["severity"]) + (" (changed)" if rating["changed"] else "")
        verdict = f"[{_RESULT_BADGE.get(block['verdict'], '')} {_cell(_verdict(block))}](#{_section_id(t)})"
        if block["contradiction"]:
            verdict += " · " + _CONTRADICTS
        if block["verdict"] in CODE_STANDS:
            verdict += " · " + _md_text(_no_result(block))
        elif block["reason"]:
            verdict += " · " + _md_text(block["reason"])
        out.append(f"| {link} {_cell(t.get('title'))} | {verdict} | "
                   f"{_cell(rating['analyzer']['severity'])} | {after} |")
    return out


# ── the HTML copy ───────────────────────────────────────────────────────────

_BADGE_TEXT = {"confirmed": "verified", "shown-without-exploit": "verified without exploit",
               "not-reproducible": "not reproduced", "blocked-by-control": "blocked by a control",
               SUPPORTING: LABEL, "inconclusive": "undecided"}
_CONTRADICTS = "Contradicts the static analysis"      # the sentence is in the result section (VER-081)
# On a phone, a row of a table with three or more columns is a block that names its columns (data-label); as in
# report-html.css of AppSec Analyzer (export_html.label_table_cells), so both kinds of table look the same.
PHONE = "@media screen and (max-width:760px)"
PHONE_TABLES = """table.stack,table.stack tbody,table.stack tfoot,table.stack tr,table.stack td{display:block;
width:auto}
table.stack{border:0}
table.stack thead,table.stack td:empty{display:none}
table.stack tr{border:1px solid #d0d7de;border-radius:6px;margin:0 0 .6rem;overflow:hidden}
table.stack td,table.stack tr:nth-child(n) td{border:0;padding:4px 10px;background:#fff}
table.stack tr:not(.joined) td:first-child{padding:6px 10px;background:#f6f8fa;border-bottom:1px solid #d0d7de}
table.stack td:last-child{padding-bottom:8px}
table.stack td[data-label]::before{content:attr(data-label) ": ";font-weight:600;color:#57606a}
table.stack td[data-label=""]::before{content:none}
"""
_STYLE = """<style>
/* AppSec Verifier: the results of the runtime test (VER-038) */
.ver-badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:.78em;font-weight:700;
letter-spacing:.04em;text-transform:uppercase;white-space:nowrap;vertical-align:middle;background:#6e7781;color:#fff}
.ver-badge.is-verified{background:#cf222e}
.ver-badge.is-supporting{background:#ff983d;color:#1a1a1a}
.ver-badge.is-in-code{background:#0969da}
.ver-badge.is-weakness{background:#6e7781}
.ver-badge.is-contradicted{background:#8250df}
.ver-badge.is-undecided{background:#d4a72c;color:#1a1a1a}
.ver-box,.ver-summary{border:1px solid #d0d7de;border-left:5px solid #6e7781;border-radius:6px;
background:#f6f8fa;padding:2px 14px 8px;margin:12px 0 16px}
.ver-box.is-verified{border-left-color:#cf222e;background:#fff8f8}
.ver-box.is-supporting{border-left-color:#ed7917;background:#fff5e8}
.ver-box.is-in-code{border-left-color:#0969da}
.ver-box.is-weakness{border-left-color:#6e7781}
.ver-box.is-contradicted{border-left-color:#8250df}
.ver-box.is-undecided{border-left-color:#d4a72c;background:#fffbeb}
.ver-summary{border-left-color:#0969da}
.ver-head{margin:8px 0}
.ver-box table,.ver-summary table{table-layout:auto}
.ver-box h5,.ver-box h6{font-size:1em;margin:14px 0 6px}
.ver-mark{margin:4px 0 10px}
.ver-context{display:block;color:#495c70;font-size:.9em;margin:.25rem 0 .5rem}
img.ver-shot{max-width:100%;border:1px solid #d0d7de}
.ver-summary,.ver-box{color:#202b38;overflow-wrap:anywhere}
.ver-summary a,.ver-box a{color:#075ca9}
.ver-summary .ver-grid{overflow:auto;max-height:34rem}
.ver-summary .ver-grid table{width:100%;min-width:36rem;margin:0;color:#202b38;counter-reset:ver-visible}
.ver-summary .ver-grid tbody tr{counter-increment:ver-visible}
.ver-summary .ver-grid tfoot td:before{content:counter(ver-visible) " findings shown"}
.ver-summary>p{margin:.5rem 0}
.ver-summary .ver-grid th{position:sticky;top:0;background:#e8eef5;color:#182a43;z-index:1}
.ver-summary .ver-grid td{background:white;color:#202b38;vertical-align:top}
.ver-summary .ver-grid th,.ver-summary .ver-grid td{padding:.55rem .65rem;text-align:left}
.ver-summary .ver-grid td:first-child{width:38%}
.ver-summary .ver-filters{display:flex;flex-wrap:wrap;gap:.45rem 1rem;margin:1rem 0}
.ver-filters fieldset{display:flex;flex-wrap:wrap;gap:.25rem .8rem;border:1px solid #becbd9;
border-radius:.5rem;padding:.4rem .8rem .65rem;min-width:0}
.ver-filters legend,.ver-box summary{font-weight:600}
.ver-filters label,.ver-box summary{cursor:pointer}
.ver-filters label{display:inline-flex;gap:.3rem;align-items:center}
.ver-filters input{accent-color:#0969da;margin:0}
.ver-mark,.ver-badge,.ver-box,.ver-summary{white-space:normal}
.ver-rating{font-weight:700}
@media screen{
.ver-summary:has(#ver-tested:checked) .ver-grid tbody tr:not(.ver-tested),
.ver-summary:has(#ver-verified:checked) .ver-grid tbody tr:not(.is-verified),
.ver-summary:has(#ver-partial:checked) .ver-grid tbody tr:not(.ver-partial),
.ver-summary:has(#ver-negative:checked) .ver-grid tbody tr:not(.ver-negative),
.ver-summary:has(#ver-supporting:checked) .ver-grid tbody tr:not(.is-supporting),
.ver-summary:has(#ver-in-code:checked) .ver-grid tbody tr:not(.is-in-code),
.ver-summary:has(#ver-weakness:checked) .ver-grid tbody tr:not(.is-weakness),
.ver-summary:has(#ver-contradicted:checked) .ver-grid tbody tr:not(.is-contradicted),
.ver-summary:has(#ver-open:checked) .ver-grid tbody tr:not(.is-undecided),
.ver-summary:has(#ver-skipped:checked) .ver-grid tbody tr.ver-tested,
.ver-summary:has(#ver-unsupported:checked) .ver-grid tbody tr:not(.ver-unsupported),
.ver-summary:has(#ver-variants:checked) .ver-grid tbody tr:not([data-context="variants"]),
.ver-summary:has(#ver-no-variant:checked) .ver-grid tbody tr:not([data-context="no-variant"]),
.ver-summary:has(#ver-none:checked) .ver-grid tbody tr:not([data-context="none"]),
.ver-summary:has(#ver-changed:checked) .ver-grid tbody tr:not(.ver-changed),
.ver-summary:has(#ver-shot:checked) .ver-grid tbody tr:not(.ver-has-shot),
.ver-summary:has(#ver-before:checked) .ver-grid tr>:nth-child(4),
.ver-summary:has(#ver-after:checked) .ver-grid tr>:nth-child(3){display:none}
}
@media print{.ver-summary .ver-filters{display:none}.ver-summary .ver-grid{max-height:none;overflow:visible}}
""" + PHONE + "{\n" + PHONE_TABLES + """.ver-box,.ver-summary{padding:2px 10px 8px}
.ver-summary .ver-grid table{min-width:0}
.ver-summary .ver-grid table.stack td,.ver-summary .ver-grid td:first-child{width:auto}
.ver-summary .ver-grid table.stack td{padding:4px 10px}
.ver-summary .ver-grid table.stack td:first-child{padding:6px 10px;background:#f6f8fa}
.ver-summary .ver-grid table.stack tfoot td:empty{display:block}
.ver-filters fieldset{width:100%;box-sizing:border-box}
.ver-filters label{padding:.2rem 0}
}
</style>
"""
_HTML_AFTER_ANCHOR = re.compile(r'(?:<a id="[^"<>]*"></a>|\s)*(?:</p>)?\s*', re.I)
_HTML_CARD = re.compile(r'<(details|section)\b[^>]*\bclass="[^"]*\bcard\b[^"]*"[^>]*>', re.I)
_HTML_OPEN = re.compile(r"\sopen\b", re.I)
_HTML_NESTED = {"details": re.compile(r"</?details\b[^>]*>", re.I), "section": re.compile(r"</?section\b[^>]*>", re.I)}
_HTML_HEADING = re.compile(r"\s*<h[1-6]\b[^>]*>.*?</h[1-6]>", re.I | re.S)
_HTML_NAV = re.compile(r"<nav\b.*?</nav>", re.I | re.S)
_HTML_STOP = re.compile(r'<p>\s*<a id="t-\d+"></a>|<h[1-4][\s>]|</?(?:details|div|section)\b[^>]*>|</body>', re.I)
_HTML_H2 = re.compile(r"<h2\b([^>]*)>", re.I)
_HTML_ID = re.compile(r'\bid="([^"]*)"')
_HTML_LABELS = re.compile(r"<p><code>[^<]*</code>(?: · <code>[^<]*</code>)*</p>")
_HTML_NOT_TESTED = "<code>not tested at runtime</code>"
_MD_ANCHOR = re.compile(r'<a id="[a-z0-9_-]{1,200}"></a>')
_MD_SUMMARY = re.compile(r"<summary>([^<>]*)</summary>")
_MD_FENCE = re.compile(r"(`{3,})([A-Za-z0-9_-]*)")
_MD_HEADING = re.compile(r"(#{1,6}) (.+)")
_MD_IMAGE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)\)")
_MD_LINK = re.compile(r"(!?)\[([^\]]*)\]\(([^)\s]+)\)")
_MD_CELL = re.compile(r"(?<!\\)\|")
_HREF = re.compile(r"#[A-Za-z0-9_-]{1,200}|(?!/)[A-Za-z0-9._~%/-]{1,400}(?:#[A-Za-z0-9_-]{1,200})?")
_SHOT = re.compile(r"evidence/[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.(?:png|jpe?g)", re.I)


def annotate_html(page: str, annotated: dict, doc: dict, out_dir: Path) -> str:
    """The HTML report with the verification results; `annotated` is the output of annotate_assessment and
    `out_dir` the run's directory, whose screenshots are embedded."""
    results, entries, tested = findings(annotated, doc)
    labels = _register_labels(entries)
    page = "\n".join(_overview_rows(_register_rows(page, labels).split("\n"), labels))
    edits: list[tuple[int, int, str]] = []
    placed, unplaced = set(), []
    for t in entries:
        card = _html_card(page, str(t.get("id") or ""))
        if card is None:
            if t["dynamic_verification"]["tested"]:
                unplaced.append(t)
            continue
        placed.add(t.get("id"))
        mark_at, end_at, open_at = card
        # The section first: at the same position the mark, applied later, comes before it.
        if t["dynamic_verification"]["tested"]:
            edits.append((end_at, end_at, "\n" + _html_section(t, results, out_dir) + "\n"))
        edits.append((mark_at, mark_at, "\n" + _html_mark(t) + "\n"))
        if open_at is not None and t["dynamic_verification"]["tested"]:
            edits.append((open_at, open_at, " open"))
    edits += _html_label(page, _runtime_label(doc, tested).strip("`"))
    summary_at, target = _html_summary_insert(page)
    summary = _html_summary(annotated, doc, tested, placed, entries)
    edits.append((summary_at, summary_at, summary + "\n"))
    for at in _html_contents_entries(page, target, summary_at) if target else []:
        edits.append((at, at, '<li><a href="#dynamic-verification">Dynamic verification</a></li>\n'))
    head = page.lower().find("</head>")
    edits.append((head, head, _STYLE) if head >= 0 else (summary_at, summary_at, _STYLE))
    if unplaced:
        end = page.lower().rfind("</body>")
        end = end if end >= 0 else len(page)
        edits.append((end, end, _html_unplaced(unplaced, results, out_dir)))
    # Assemble once. Repeated slicing otherwise copies every embedded image for every skipped finding.
    chunks, last = [], 0
    for start, stop, text in sorted(reversed(edits), key=lambda edit: edit[0]):
        chunks.extend((page[last:start], text))
        last = stop
    chunks.append(page[last:])
    return "".join(chunks)


def _html_card(page: str, threat_id: str) -> tuple[int, int, int | None] | None:
    """Where a finding's mark and section go, and where ` open` unfolds it: (after its heading, the end of its
    entry, the position before the `>` of a folded card's tag or None). None without exactly one anchor.
    A finding's card is a `<section>`, or a `<details>` that folds it; mark and section go inside."""
    if not threat_id:
        return None
    needle = f'<a id="{threat_id.lower()}"></a>'
    at = page.find(needle)
    if at < 0 or page.find(needle, at + 1) >= 0:
        return None
    pos = _HTML_AFTER_ANCHOR.match(page, at + len(needle)).end()
    card = _HTML_CARD.match(page, pos)
    if card:
        tag, depth = card.group(1).lower(), 1
        for m in _HTML_NESTED[tag].finditer(page, card.end()):
            depth += -1 if m.group().startswith("</") else 1
            if depth == 0:
                break
        else:
            return None
        if tag == "section":
            heading = _HTML_HEADING.match(page, card.end())
            return (heading.end() if heading else card.end()), m.start(), None
        summary = page.find("</summary>", card.end(), m.start())
        mark_at = summary + len("</summary>") if summary >= 0 else card.end()
        return mark_at, m.start(), None if _HTML_OPEN.search(card.group()) else card.end() - 1
    heading = _HTML_HEADING.match(page, pos)
    mark_at = heading.end() if heading else pos
    depth = 0
    for m in _HTML_STOP.finditer(page, mark_at):
        token = m.group().lower()
        if token.startswith(("<details", "<div", "<section")):
            depth += 1
        elif token.startswith("</") and token != "</body>":
            if depth == 0:                      # the end of a container the finding stands in
                return mark_at, m.start(), None
            depth -= 1
        elif depth == 0:                        # the next finding, a heading of level 1 to 4, or the end
            return mark_at, m.start(), None
    return mark_at, len(page), None


def _html_label(page: str, label: str) -> list[tuple[int, int, str]]:
    """The run's label under the title, as for the Markdown copy (_labels): in place of `not tested at runtime`,
    added to the labels without it, or in a paragraph of its own after the generator line or the title."""
    h2 = _HTML_H2.search(page)
    end = h2.start() if h2 else len(page)
    code = f"<code>{html.escape(label)}</code>"
    at = page.find(_HTML_NOT_TESTED, 0, end)
    if at >= 0:
        return [(at, at + len(_HTML_NOT_TESTED), code)]
    labels = _HTML_LABELS.search(page, 0, end)
    if labels:
        return [(labels.end() - 4, labels.end() - 4, f" · {code}")]
    for pattern in (r"<p><em>Generated by [^<]*</em></p>", r"</h1>"):
        m = re.compile(pattern, re.I).search(page, 0, end)
        if m:
            return [(m.end(), m.end(), f"\n<p>{code}</p>")]
    return []


def _html_summary_insert(page: str) -> tuple[int, str | None]:
    """Where _summary_insert puts it, with the id of the section it precedes; without a section after the title, else
    at the start of the body."""
    navs = [m.span() for m in _HTML_NAV.finditer(page)]
    sections = []
    for m in _HTML_H2.finditer(page):
        found = _HTML_ID.search(m.group(1))
        target = found.group(1) if found else None
        if target not in ("changelog", "table-of-contents") and not any(a <= m.start() < b for a, b in navs):
            sections.append((m.start(), target))
    for (_, target), following in zip(sections, sections[1:], strict=False):
        if target == "management-summary":
            return following
    if sections:
        return sections[0]
    for pattern in (r"</h1>", r"<body\b[^>]*>"):
        m = re.compile(pattern, re.I).search(page)
        if m:
            return m.end(), None
    return 0, None


def _html_contents_entries(page: str, target: str, before: int) -> list[int]:
    """Where the lists of contents ahead of the summary list the section it precedes, folded or not; the summary's
    entry goes before each."""
    entry = re.compile(rf'<li>\s*(?:<details>\s*<summary>\s*)?<a href="#{re.escape(target)}"', re.I)
    return [m.start() for m in entry.finditer(page, 0, before)]


def _kind(verdict: str) -> str:
    """The colour of a result, by what it asks of the reader, as in verification.md (VER-013)."""
    if verdict in (SUPPORTING, IN_CODE):
        return "is-supporting" if verdict == SUPPORTING else "is-in-code"
    if verdict == WEAKNESS_IN_CODE:
        return "is-weakness"
    if verdict == CONTRADICTED_IN_CODE:
        return "is-contradicted"
    return ("is-verified" if verdict in VERIFIED_VERDICTS else "is-undecided" if verdict == "inconclusive"
            else "is-not-verified")


def _html_badge(block: dict) -> str:
    verdict = block["verdict"]
    if verdict in CODE_STANDS:
        return f'<span class="ver-badge {_kind(verdict)}">{_code_label(verdict)}</span>'
    label = _label(block, compact=True)
    text = " · ".join([label, *block.get("review_flags", [])])
    return f'<span class="ver-badge {_kind(verdict)}">Runtime · {html.escape(text)}</span>'


def _html_mark(t: dict) -> str:
    block = t["dynamic_verification"]
    parts = [_html_badge(block)]
    if block["verdict"] in CODE_STANDS:
        parts = [f"{parts[0]} {ATTRIBUTION}</p>\n<p class=\"ver-mark\">{html.escape(_no_result(block))}"]
    elif block["tested"] and block.get("confidence"):
        parts[0] += f" {html.escape(_one_line(block['confidence']))} confidence"
    if change := rating_change(block):
        parts.append(f'<strong class="ver-rating">{html.escape(change)}</strong>')
    if block["contradiction"]:
        parts.append(f"<strong>{_CONTRADICTS}</strong>")
    if block["reason"] and not block["unsupported"] and block["verdict"] not in CODE_STANDS:
        parts.append(html.escape(block["reason"]))
    if block["tested"]:
        parts.extend([*_images(block), f'<a href="#{_section_id(t)}">Runtime details</a>'])
    return ('<p class="ver-mark">' + " · ".join(parts) + "</p>\n"
            "<strong>Static assessment</strong>")


def _html_section(t: dict, results: dict, out_dir: Path, *, placed: bool = True) -> str:
    block = t["dynamic_verification"]
    badge = "" if placed else f"{_html_badge(block)} "
    return (f'<div class="ver-box {_kind(block["verdict"])}" id="{_section_id(t)}">\n'
            f'<p class="ver-head">{badge}<strong>Dynamic verification</strong></p>\n'
            f"{_md_html(_section(t, results, head=False, placed=placed), out_dir, portable=True)}\n</div>")


def _filters(has_tests: bool, in_code: bool = False, weakness: bool = False,
             contradicted: bool = False) -> str:
    """Native controls filter only the summary. No new scripts or policy changes (VER-038)."""
    def radios(group: str, options: dict, selected: str) -> str:
        items = []
        for key, label in options.items():
            checked = " checked" if key == selected else ""
            items.append(f'<label><input id="ver-{key}" type="radio" name="ver-{group}"{checked}>{label}</label>')
        return "".join(items)

    results = radios("result", {"tested": "Tested", "all": "All", "verified": "Verified",
                                **({"in-code": "Confirmed in code"} if in_code else {}),
                                **({"weakness": "Weakness only"} if weakness else {}),
                                **({"contradicted": "Contradicted in code"} if contradicted else {}),
                                "partial": "Partial coverage", "negative": "Not verified",
                                "supporting": "Supporting evidence", "open": "Undecided",
                                "skipped": "Untested", "unsupported": "Unsupported or incomplete"},
                     "tested" if has_tests else "all")
    contexts = radios("context", {"any-context": "All", "variants": "With variants",
                                  "no-variant": "Without a variant", "none": "Without details"}, "any-context")
    ratings = radios("rating", {"both": "Compare", "before": "Analyzer", "after": "After verification"}, "both")
    return ('<div class="ver-filters">'
            f'<fieldset><legend>Runtime status</legend>{results}</fieldset>'
            f'<fieldset><legend>Analyzer context</legend>{contexts}</fieldset>'
            f'<fieldset><legend>Severity</legend>{ratings}</fieldset>'
            '<fieldset><legend>Only show</legend>'
            '<label><input type="checkbox" id="ver-changed">Rating changed</label>'
            '<label><input type="checkbox" id="ver-shot">Application screenshot recorded</label></fieldset></div>')


def _html_row(t: dict, placed: set) -> str:
    block = t["dynamic_verification"]
    rating = block["rating"]
    finding = html.escape(_one_line(_display_id(t.get("id"))))
    if t.get("id") in placed:
        finding = f'<a href="#{_slug(t.get("id"))}">{finding}</a>'
    verdict = block["verdict"]
    classes = [_kind(verdict)]
    badge, after = _html_badge(block), "—"
    if block["tested"]:
        classes.append("ver-tested")
        if verdict in ("not-reproducible", "blocked-by-control"):
            classes.append("ver-negative")
        badge = f'<a href="#{_section_id(t)}">{badge}</a>'
        if block.get("confidence") and verdict not in CODE_STANDS:
            badge += " · " + html.escape(_one_line(block["confidence"])) + " confidence"
        after = html.escape(_one_line(rating["after_verification"]["severity"])) or "—"
        if rating["changed"]:
            after = f"<strong>{after} (changed)</strong>"
            classes.append("ver-changed")
        if block["images"]["application"]:
            classes.append("ver-has-shot")
        if block["partial"]:
            classes.append("ver-partial")
    if block["unsupported"]:
        classes.append("ver-unsupported")
    elif verdict in CODE_STANDS:
        badge += "<br>" + html.escape(_no_result(block))
    elif block["reason"]:
        badge += "<br>" + html.escape(block["reason"])
    if block["contradiction"]:
        badge += f"<br>{_CONTRADICTS}"
    before = html.escape(_one_line(rating["analyzer"]["severity"])) or "—"
    # Where a test's requests came from stands with its test steps.
    note = "" if block["tested"] else f'<small class="ver-context">{context_note(block)}</small>'
    return (f'<tr class="{" ".join(classes)}" data-context="{block["context"]["status"]}">'
            f'<td>{finding} {html.escape(_one_line(t.get("title")))}'
            f'{note}</td>'
            f'<td data-label="Result">{badge}</td><td data-label="Severity (Analyzer)">{before}</td>'
            f'<td data-label="After verification">{after}</td></tr>')


def _html_summary(annotated: dict, doc: dict, tested: list[dict], placed: set, entries: list[dict]) -> str:
    """Render the finding counts once and keep filters local to this summary."""
    e = html.escape
    text = summary(doc, entries)
    target = (doc["meta"].get("target") or {}).get("base_url")
    out = ['<h2 id="dynamic-verification">Dynamic verification</h2>', '<div class="ver-summary">',
           f"<p>{e(HOW_TESTED)}</p>"]
    if text.stopped:
        out.append(f"<p><strong>{e(text.stopped)}</strong></p>")
    out.append(f"<p><strong>{text.coverage}</strong> against <code>{e(_one_line(target))}</code></p>")
    if text.outcomes:
        out += ["<ul>", *[f"<li><strong>{lead}</strong>{e(rest)}</li>" for lead, rest in text.outcomes], "</ul>"]
    out += [*[f"<p><strong>{lead}</strong>{e(rest)}</p>" for lead, rest in text.totals],
            f"<p>{e(text.limits)}</p>",
            f"<p><em>{e(_generator(annotated.get('dynamic_verification') or {}))}</em></p>"]
    if entries:
        out += [_filters(bool(tested), any(t["dynamic_verification"]["verdict"] == IN_CODE for t in tested),
                         any(t["dynamic_verification"]["verdict"] == WEAKNESS_IN_CODE for t in tested),
                         any(t["dynamic_verification"]["verdict"] == CONTRADICTED_IN_CODE for t in tested)),
                '<div class="ver-grid"><table class="stack">',
                "<thead><tr><th>Finding</th><th>Result</th><th>Severity (Analyzer)</th>"
                "<th>After verification</th></tr></thead>", "<tbody>",
                *[_html_row(t, placed) for t in entries],
                '</tbody><tfoot><tr><td colspan="4"></td></tr></tfoot></table></div>']
    return "\n".join([*out, "</div>"])


def _html_unplaced(unplaced: list[dict], results: dict, out_dir: Path) -> str:
    out = ['<h2 id="dynamic-verification-findings-not-placed">Dynamic verification: findings not placed</h2>',
           "<p>These tested findings have no unique anchor in the Analyzer's report, so their results stand here.</p>"]
    for t in unplaced:
        out += [f"<h4>{html.escape(_one_line(_display_id(t.get('id'))))} · {html.escape(_one_line(t.get('title')))}"
                "</h4>", _html_section(t, results, out_dir, placed=False)]
    return "\n".join(out) + "\n"


# ── Markdown of this module as HTML ─────────────────────────────────────────

def _md_html(lines: list[str], out_dir: Path, hrefs: frozenset = frozenset(), *, portable: bool = False) -> str:
    """The Markdown this module and verification.md write as HTML: headings, paragraphs, lists, tables, code fences,
    anchor lines, the appendix's folds and screenshots. Every text is escaped; nothing else becomes markup. `hrefs`
    are links the code wrote that may leave the run's directory, such as the one to the Analyzer's report."""
    lines = "\n".join(lines).split("\n")           # a fenced block (_fenced) comes as one item
    out: list[str] = []
    para: list[str] = []
    items: list[str] = []

    def flush() -> None:
        if para:
            out.append(f"<p>{_md_inline(' '.join(para), hrefs)}</p>")
            para.clear()
        if items:
            out.append("<ul>" + "".join(f"<li>{_md_inline(item, hrefs)}</li>" for item in items) + "</ul>")
            items.clear()

    i = 0
    while i < len(lines):
        line = lines[i]
        fence = _MD_FENCE.fullmatch(line)
        if fence:                                   # until a line of at least as many backticks (_fenced)
            flush()
            ticks, body = fence.group(1), []
            i += 1
            while i < len(lines) and not (lines[i].startswith(ticks) and not lines[i].strip("`")):
                body.append(lines[i])
                i += 1
            lang = f' class="language-{fence.group(2)}"' if fence.group(2) else ""
            out.append(f"<pre><code{lang}>{html.escape(chr(10).join(body))}</code></pre>")
        elif _MD_ANCHOR.fullmatch(line) or line in ("<details>", "</details>"):
            flush()
            out.append(line)
        elif summary := _MD_SUMMARY.fullmatch(line):
            flush()
            out.append(f"<summary>{_md_plain(summary.group(1))}</summary>")
        elif heading := _MD_HEADING.fullmatch(line):
            flush()
            level = len(heading.group(1))
            out.append(f"<h{level}>{_md_inline(heading.group(2), hrefs)}</h{level}>")
        elif line.startswith("|") and i + 1 < len(lines) and re.fullmatch(r"\|[\s:|-]*-[\s:|-]*", lines[i + 1]):
            flush()
            rows = [_md_cells(line)]
            i += 2
            while i < len(lines) and lines[i].startswith("|"):
                rows.append(_md_cells(lines[i]))
                i += 1
            head = "".join(f"<th>{_md_inline(c, hrefs)}</th>" for c in rows[0])
            stacked = len(rows[0]) > 2                  # a block per row on a phone (PHONE_TABLES)
            names = [_md_column_name(c) for c in rows[0]] if stacked else []
            body = "".join("<tr>" + "".join(_md_cell(c, n, hrefs, names) for n, c in enumerate(row)) + "</tr>"
                           for row in rows[1:])
            table = '<table class="stack">' if stacked else "<table>"
            out.append(f"{table}<thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>")
            continue
        elif image := _MD_IMAGE.fullmatch(line.strip()):
            flush()
            out.append(_md_figure(image.group(1), image.group(2), out_dir, portable=portable))
        elif not line.strip():
            flush()
        elif line.startswith("- "):
            if para:
                flush()
            items.append(line[2:].strip())
        elif items and line.startswith("  "):       # a list item continued on the next line
            items[-1] += " " + line.strip()
        else:
            if items:
                flush()
            para.append(line.strip())
        i += 1
    flush()
    return "\n".join(out)


def _md_column_name(text: str) -> str:
    """The visible text of a column's header, for its data-label."""
    return html.unescape(re.sub(r"<[^>]+>", "", _md_inline(text)))


def _md_cell(text: str, column: int, hrefs: frozenset, names: list[str]) -> str:
    """Only the generated anchor immediately before its own finding id can be markup in a table. `names` are the
    columns' names a phone shows before the values."""
    anchor = ""
    if column == 0 and (match := _MD_ANCHOR.match(text)):
        name, sep, _ = text[match.end():].partition(" · ")
        if sep and match.group() == f'<a id="{_slug(name)}"></a>':
            anchor, text = match.group(), text[match.end():]
    label = f' data-label="{html.escape(names[column])}"' if column < len(names) else ""
    return f"<td{label}>{anchor}{_md_inline(text, hrefs)}</td>"


def _md_cells(row: str) -> list[str]:
    cells = row.strip().removeprefix("|")
    cells = cells[:-1] if cells.endswith("|") and not cells.endswith("\\|") else cells
    return [c.strip().replace("\\|", "|") for c in _MD_CELL.split(cells)]


def _md_inline(text: str, hrefs: frozenset = frozenset()) -> str:
    """Code spans, links to anchors and files of the run, and bold; all text escaped."""
    out = []
    for piece in re.split(r"(`[^`]+`)", text):
        if len(piece) > 1 and piece.startswith("`") and piece.endswith("`"):
            out.append(f"<code>{html.escape(piece[1:-1])}</code>")
            continue
        last = 0
        for m in _MD_LINK.finditer(piece):
            out.append(_md_plain(piece[last:m.start()]))
            bang, label, href = m.groups()
            if bang or not (_safe_href(href) or href in hrefs):
                out.append(_md_plain(m.group(0) if bang else label))
            else:
                out.append(f'<a href="{html.escape(href)}">{_md_plain(label)}</a>')
            last = m.end()
        out.append(_md_plain(piece[last:]))
    return "".join(out)


def _md_plain(text: str) -> str:
    """Text as a Markdown renderer shows it (_inline writes < as &lt;), escaped, with **bold**."""
    return re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", html.escape(html.unescape(text)))


def _safe_href(href: str) -> bool:
    """An anchor, or a relative path below the run's directory: no scheme, no absolute path, no way up."""
    return bool(_HREF.fullmatch(href)) and ".." not in unquote(href.split("#")[0]).split("/")


def _md_figure(alt: str, src: str, out_dir: Path, *, portable: bool = False) -> str:
    """A screenshot of the run, embedded since the report's content security policy allows images only as data:
    URIs, and linked to its file; any other image is named, not shown."""
    uri = _data_uri(out_dir, src)
    if uri is None:
        return f"<p>Screenshot not embedded: <code>{html.escape(src)}</code></p>"
    image = f'<img class="ver-shot" src="{uri}" alt="{html.escape(html.unescape(alt))}" />'
    if portable:
        return f"<p>{image}</p>"
    return f'<p><a href="{html.escape(src)}">{image}</a></p>'


def _data_uri(out_dir: Path, src: str) -> str | None:
    """A PNG or JPEG file in the run's evidence directory as a data: URI; None for any other path or content."""
    if not _SHOT.fullmatch(src):
        return None
    path = Path(out_dir) / src
    if path.parent.is_symlink() or path.is_symlink() or not path.is_file():
        return None
    data = _read_bounded(path, MAX_FIGURE_BYTES)
    if len(data) > MAX_FIGURE_BYTES:
        return None
    kind = ("image/png" if data.startswith(b"\x89PNG\r\n\x1a\n") else
            "image/jpeg" if data.startswith(b"\xff\xd8\xff") else None)
    return f"data:{kind};base64,{base64.b64encode(data).decode('ascii')}" if kind else None
