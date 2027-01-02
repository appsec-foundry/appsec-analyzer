"""Model-free exports of completed, integrity-checked assessment artifacts."""

from __future__ import annotations

import hashlib
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

from appsec_analyzer import INTERFACE_VERSION, resource_root
from appsec_analyzer.artifacts import MAX_DELIVERABLE_BYTES, publish_exclusive, read_bounded
from appsec_analyzer.saved_assessment import SavedAssessmentError as ExportError
from appsec_analyzer.saved_assessment import load_assessment as _load
from appsec_analyzer.saved_assessment import validate_directory as _directory

MAX_CONVERSION_BYTES = 32 * 1024 * 1024
FORMATS = ("markdown", "yaml", "html", "pdf", "sarif", "threatdragon", "pentest-tasks", "pentest-guide", "svg")
# REQ-014: the separate SVG diagrams go into this folder of the export, apart from the reports.
DIAGRAM_DIR = "diagrams"


def _run(arguments: list[str], work: Path) -> None:
    # Converter diagnostics can contain source text. Keep them private and never echo them.
    with tempfile.TemporaryFile(dir=work) as diagnostics:
        process = subprocess.Popen(arguments, cwd=work, stdout=diagnostics, stderr=diagnostics, start_new_session=True)
        try:
            if process.wait(timeout=120):
                raise ExportError("export conversion failed; check the selected format and installed converter tools")
        except subprocess.TimeoutExpired:
            raise ExportError("export conversion exceeded its time limit") from None
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()


def _documents(work: Path, stem: str, files: dict[str, bytes], formats: tuple[str, ...]) -> None:
    from exporters.export_pdf import light_images, rewrite_vscode_links

    from appsec_analyzer.export_assets import validate_document

    # The HTML conversion runs in Python; only the PDF needs an external program.
    if "pdf" in formats and not shutil.which("weasyprint"):
        raise ExportError("weasyprint is required for the PDF export; install it and retry")
    # Validate the same image/link normalization used by the converters.
    markdown = light_images(rewrite_vscode_links(files[stem + ".md"].decode("utf-8")))
    (work / (stem + ".md")).write_text(markdown, encoding="utf-8")
    validate_document(files, markdown)


def export_assessment(assessment: str, output: str, formats: tuple[str, ...]) -> dict:
    try:
        return _export_assessment(assessment, output, formats)
    except ExportError:
        raise
    except Exception:
        raise ExportError(
            "export input or conversion is invalid; check the saved assessment, paths and selected formats"
        ) from None


def _export_assessment(assessment: str, output: str, formats: tuple[str, ...]) -> dict:
    from appsec_analyzer.engine import initialize

    initialize()
    from runtime.assessment_state import STATE_NAME
    from validators.secret_scan import scan_text

    if not formats or len(set(formats)) != len(formats) or set(formats) - set(FORMATS):
        raise ExportError("select distinct supported export formats")
    source, destination = Path(assessment).absolute(), Path(output).absolute()
    if ".." in source.parts or ".." in destination.parts:
        raise ExportError("export paths cannot contain parent traversal")
    original, state, files, stem = _load(source)
    if destination == source or source in destination.parents or destination in source.parents:
        raise ExportError("export destination must be separate from the saved assessment")
    git_markers = [parent / ".git" for parent in (destination, *destination.parents)]
    if any(
        marker.is_symlink() or marker.is_file() or (marker.is_dir() and any(marker.iterdir())) for marker in git_markers
    ):
        raise ExportError("export destination must be outside Git checkouts")
    if any(f in formats for f in ("markdown", "html", "pdf")) and stem + ".md" not in files:
        raise ExportError(
            "Markdown, HTML, and PDF need the Markdown report, which this assessment did not keep; select other formats"
        )
    # A fresh destination is the exclusive claim; another run cannot take it over.
    _directory(destination.parent, private=False)
    try:
        destination.mkdir(mode=0o700)
    except FileExistsError:
        raise ExportError("export destination already exists; select a new directory") from None
    selected = {}
    warnings = []
    case_findings = {}
    with tempfile.TemporaryDirectory(prefix=".export-", dir=destination) as temporary:
        work = Path(temporary)
        for name, body in files.items():
            with (work / name).open("xb") as handle:
                os.chmod(work / name, 0o600)
                handle.write(body)
        if "markdown" in formats:
            selected[stem + ".md"] = files[stem + ".md"]
            selected.update(
                {name: body for name, body in files.items() if name.endswith((".svg", ".png", ".jpg", ".jpeg"))}
            )
        if "yaml" in formats:
            selected[stem + ".yaml"] = files[stem + ".yaml"]
        if "svg" in formats:
            from exporters.export_svg import abuse_case_findings, diagrams

            total = 0
            model = yaml.safe_load(files[stem + ".yaml"])
            for name, body in diagrams(model):
                if name in files or f"{DIAGRAM_DIR}/{name}" in selected:
                    raise ExportError("ambiguous SVG diagram name; no export was published")
                total += len(body)
                if total > MAX_CONVERSION_BYTES:
                    raise ExportError("SVG diagrams exceed the conversion limit; no export was published")
                selected[f"{DIAGRAM_DIR}/{name}"] = body
            # REQ-014: the file name may count left-out finding IDs; the result lists them all.
            case_findings = {
                f"{DIAGRAM_DIR}/{name}": ids
                for name, ids in abuse_case_findings(model).items()
                if f"{DIAGRAM_DIR}/{name}" in selected
            }
            if not total:
                warnings.append("No injection findings, traced data flows or recorded abuse cases to export as SVG.")
        if "html" in formats or "pdf" in formats:
            _documents(work, stem, files, formats)
            if "pdf" in formats:
                warnings.append("The PDF keeps Mermaid source blocks as text; recorded SVG figures are embedded.")
        # A format maps to its script, its input flag and the files the script writes, one per call.
        exporters = {
            "sarif": ("exporters/export_sarif.py", "--threat-model", stem + ".sarif.json"),
            "threatdragon": ("exporters/export_threat_dragon.py", "--threat-model", stem + ".threatdragon.json"),
            "pentest-tasks": ("renderers/render_pentest_tasks.py", "--threat-model", "pentest-tasks.yaml"),
            "pentest-guide": (
                "renderers/render_pentest_guide.py",
                "--threat-model",
                "pentest-guide.html",
                "pentest-guide.yaml",
            ),
            "html": ("exporters/export_html.py", "--input", stem + ".html"),
            "pdf": ("exporters/export_pdf.py", "--input", stem + ".pdf"),
        }
        for format_ in formats:
            if format_ not in exporters:
                continue
            script, flag, *names = exporters[format_]
            for name in names:
                target = work / ("new-" + name)
                args = [
                    sys.executable,
                    str(resource_root() / "scripts" / script),
                    flag,
                    stem + (".md" if flag == "--input" else ".yaml"),
                    "--output",
                    str(target),
                ]
                if format_ in ("html", "pdf"):
                    args.append("--no-mermaid")
                _run(args, work)
                selected[name] = read_bounded(target, MAX_CONVERSION_BYTES)
            # REQ-014: the HTML export draws Mermaid diagrams with the built-in renderer.
            if format_ == "html" and (kept := selected[names[0]].count(b'<pre class="mermaid"')):
                warnings.append(
                    f"The HTML export shows {kept} Mermaid diagram(s) as text; the built-in renderer cannot draw them."
                )
        if set(formats) & {"sarif", "pentest-tasks"}:
            warnings.append(
                "SARIF and pentest tasks use their existing evidence/CWE filters; YAML retains the complete model."
            )
        if "threatdragon" in formats:
            warnings.append(
                "Threat Dragon is a lossy diagram projection; YAML retains the complete findings and evidence."
            )
        for name, body in selected.items():
            if name.endswith(".svg"):
                from appsec_analyzer.export_assets import validate_svg

                validate_svg(body)
            if name.endswith((".md", ".yaml", ".json", ".html", ".svg")) and scan_text(body.decode("utf-8")):
                raise ExportError("generated export contains an unmasked secret; no export was published")
        # Recheck the exact snapshot after conversion; neither state nor assets may drift.
        if read_bounded(source / STATE_NAME, len(original)) != original:
            raise ExportError("assessment changed during export; no export was published")
        for name, body in files.items():
            if read_bounded(source / name, MAX_DELIVERABLE_BYTES) != body:
                raise ExportError("assessment changed during export; no export was published")
        if any(name.startswith(DIAGRAM_DIR + "/") for name in selected):
            # The destination is this run's fresh private directory, so the folder is new as well.
            (destination / DIAGRAM_DIR).mkdir(mode=0o700)
        for name, body in selected.items():
            publish_exclusive(destination / name, body)
    return {
        "interface_version": INTERFACE_VERSION,
        "kind": "assessment-export",
        "export_status": "complete",
        "run_id": state["run_id"],
        "model_calls": 0,
        "output": str(destination),
        "deliverables": {name: hashlib.sha256(body).hexdigest() for name, body in selected.items()},
        **({"abuse_case_findings": case_findings} if case_findings else {}),
        "warnings": warnings,
    }
