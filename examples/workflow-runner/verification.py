"""Import outcomes from an existing Verifier export for a single review."""

import json
import os
import re
import stat
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from actions import Analyzer, ReviewEvidence, assessment_digest
from runner import Outcome, WorkflowError, confirm, show

MAX_REPORT = 4 * 1024 * 1024
VERDICTS = (
    "confirmed",
    "shown-without-exploit",
    "not-reproducible",
    "blocked-by-control",
    "inconclusive",
    "not-attempted",
)
BUILD_NOTES = {
    "match": "The Verifier tested the build that was assessed.",
    "mismatch": "The Verifier tested a different build than the assessed source. Check each verdict against the assessed code.",
    "unknown": "The Verifier could not confirm that it tested the assessed build.",
}


def unique_object(items: list[tuple[str, object]]) -> dict:
    data = dict(items)
    if len(data) != len(items):
        raise ValueError("Duplicate JSON key")
    return data


def read_export(path: Path) -> dict:
    try:
        fd = os.open(path.expanduser(), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as file:
            if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
                raise WorkflowError("Select a regular Verifier JSON export file.")
            raw = file.read(MAX_REPORT + 1)
    except OSError:
        raise WorkflowError(
            f"Cannot open the Verifier export {path}. Use a readable file, not a symbolic link."
        ) from None
    if len(raw) > MAX_REPORT:
        raise WorkflowError("The Verifier export exceeds the 4 MiB limit.")
    try:
        document = json.loads(raw, object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        raise WorkflowError("The Verifier export must contain unambiguous JSON.") from None
    if not isinstance(document, dict):
        raise WorkflowError("Expected an AppSec Verifier annotations export.")
    return document


def finding_key(value: object) -> int:
    match = re.fullmatch(r"[TFtf]-([0-9]{1,9})", value) if isinstance(value, str) else None
    if match is None:
        raise WorkflowError("An invalid finding ID was found.")
    return int(match[1])


def build_match(value: object) -> str:
    return value if isinstance(value, str) and value in ("match", "mismatch") else "unknown"


def target_summary(target: dict) -> dict:
    result = {"build_match": build_match(target.get("build_match"))}
    environment = target.get("environment")
    if isinstance(environment, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ /-]{0,63}", environment):
        result["environment"] = environment
    base_url = target.get("base_url")
    try:
        parts = urlsplit(base_url) if isinstance(base_url, str) else None
        port = parts.port if parts else None
    except ValueError:
        parts = None
    # Only the origin is kept, so a path, query, fragment or user name in the URL never blocks the import.
    if (
        parts
        and parts.scheme in ("http", "https")
        and parts.hostname
        and re.fullmatch(r"[a-z0-9._:-]+", parts.hostname)
    ):
        host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
        result["origin"] = f"{parts.scheme}://{host}{f':{port}' if port is not None else ''}"
    return result


def summarize(analyzer: Analyzer, path: Path, digest: str) -> dict:
    document = read_export(path)
    metadata = document.get("meta")
    rows = document.get("annotations")
    if (
        not isinstance(metadata, dict)
        or type(metadata.get("schema_version")) is not int
        or metadata["schema_version"] != 1
        or not isinstance(rows, list)
        or len(rows) > 4000
    ):
        raise WorkflowError("Expected an AppSec Verifier annotations export with at most 4000 rows.")
    if metadata.get("source_assessment_sha256") != digest:
        raise WorkflowError("The Verifier export checksum does not match this assessment.")
    target = metadata.get("target")
    if target is not None and not isinstance(target, dict):
        raise WorkflowError("The Verifier export has invalid target metadata.")
    target = target_summary(target or {})

    findings = {}
    for finding in analyzer.findings():
        identifier = finding.get("id")
        key = finding_key(identifier)
        if key in findings:
            raise WorkflowError("The assessment contains ambiguous finding IDs.")
        findings[key] = identifier

    annotations = []
    for row in rows:
        if not isinstance(row, dict) or row.get("verdict") not in VERDICTS:
            raise WorkflowError("A Verifier row contains an unsupported verdict.")
        identifier = findings.get(finding_key(row.get("finding_id")))
        if identifier is None:
            raise WorkflowError("A Verifier row refers to a finding outside this assessment.")
        retained = row.get("retained", False)
        tested_build = row.get("tested_build")
        if type(retained) is not bool or (tested_build is not None and not isinstance(tested_build, dict)):
            raise WorkflowError("A Verifier row has invalid build metadata.")
        # A retained row can come from an older run and must not inherit the latest build match.
        match = tested_build.get("build_match") if tested_build else None
        if match is None and not retained:
            match = target["build_match"]
        annotations.append(
            {
                "finding_id": identifier,
                "verdict": row["verdict"],
                "tested_build_match": build_match(match),
                "retained": retained,
            }
        )
    return {"schema_version": 1, "assessment_sha256": digest, "target": target, "annotations": annotations}


class VerifierReport:
    """Keep the report selection local to the current workflow invocation."""

    def __init__(self, analyzer: Analyzer, path: Path) -> None:
        self.analyzer = analyzer
        self.path = path
        self.evidence: ReviewEvidence | None = None

    def import_report(self) -> Outcome:
        self.evidence = None
        digest = assessment_digest(self.analyzer.results())
        if digest is None:
            show("Verifier import is waiting for verified assessment results.")
            return Outcome.WAITING
        summary = summarize(self.analyzer, self.path, digest)
        if assessment_digest(self.analyzer.results()) != digest:
            raise WorkflowError("The published assessment changed during Verifier import.")
        # Create a private, separate snapshot per import so a second session cannot overwrite it.
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix="review-evidence-",
            suffix=".json",
            dir=self.analyzer.run.directory,
            delete=False,
        ) as file:
            json.dump(summary, file, indent=2)
            file.write("\n")
        self.evidence = ReviewEvidence(Path(file.name), digest)
        show(f"Imported {len(summary['annotations'])} Verifier outcomes. Review context: {self.evidence.path}")
        show(BUILD_NOTES[summary["target"]["build_match"]])
        return Outcome.DONE

    def review(self, skill: str) -> Outcome:
        if self.evidence is None:
            show("Import the selected Verifier report first to use its results in review.")
            if not confirm("Continue to review without Verifier results?"):
                return Outcome.WAITING
        return self.analyzer.review(skill, self.evidence)
