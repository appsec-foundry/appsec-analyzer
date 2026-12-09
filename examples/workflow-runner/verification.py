"""Import outcomes from an existing Verifier export for a single review."""

import contextlib
import json
import os
import re
import shlex
import signal
import ssl
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

import runner
from actions import Analyzer, ReviewEvidence, assessment_digest, find_command
from runner import Outcome, WorkflowError, confirm, show

MAX_REPORT = 4 * 1024 * 1024
# Seconds the application may take to answer after its start command; a first image download can take longer.
TARGET_WAIT = 300
MODEL_FILES = ("appsec-assessment.yaml", "threat-model.yaml")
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

    def __init__(self, analyzer: Analyzer, path: Path | None) -> None:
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
        if self.evidence is None and self.path is not None:
            show("Import the selected Verifier report first to use its results in review.")
            if not confirm("Continue to review without Verifier results?"):
                return Outcome.WAITING
        return self.analyzer.review(skill, self.evidence)


def responds(url: str) -> bool:
    """Return whether the application answers at url, without proxies or redirects."""

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(url, timeout=2):
            return True
    except urllib.error.HTTPError:
        return True
    except urllib.error.URLError as error:
        # A TLS error still means a server is listening, for example with a self-signed certificate.
        return isinstance(error.reason, ssl.SSLError)
    except (OSError, ValueError):
        return False


class TargetApplication:
    """Start the application for one Verifier run and stop it afterwards."""

    def __init__(self, command: str | None, url: str, directory: Path) -> None:
        self.command = command
        self.url = url
        self.log = directory / "target.log"
        self.process: subprocess.Popen | None = None

    def __enter__(self) -> "TargetApplication":
        if responds(self.url):
            show(f"The application already answers at {self.url}; the workflow uses it as it is.")
            return self
        if self.command is None:
            return self
        show(f"Starting the application; its output goes to {self.log}")
        fd = os.open(self.log, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as log:
            # Without a shell, and in its own session, so Ctrl-C reaches the workflow and not the application.
            self.process = subprocess.Popen(
                shlex.split(self.command),
                cwd=self.log.parent,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        show(f"Waiting up to {TARGET_WAIT} seconds for {self.url} ...")
        deadline = time.monotonic() + TARGET_WAIT
        while not responds(self.url):
            if self.process.poll() is not None:
                self.stop()
                raise WorkflowError(f"The application stopped before it answered. See {self.log}")
            if time.monotonic() > deadline:
                self.stop()
                raise WorkflowError(f"The application did not answer at {self.url}. See {self.log}")
            time.sleep(1)
        show("The application answers.")
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()

    def stop(self) -> None:
        if self.process is None:
            return
        process, self.process = self.process, None
        if process.poll() is not None:
            return
        show("Stopping the application ...")
        for sig, wait in ((signal.SIGTERM, 20), (signal.SIGKILL, 5)):
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, sig)
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=wait)
                return
        show("The application's start command did not stop. Check whether the application still runs.")


class VerifierRun:
    """Test the published findings with AppSec Verifier and import the results for review."""

    def __init__(self, analyzer: Analyzer, report: VerifierReport) -> None:
        self.analyzer = analyzer
        self.report = report
        self.output = analyzer.run.directory / "verification"
        self.export = analyzer.run.directory / "analyzer-verification.json"

    def status(self) -> str:
        if self.analyzer.status() != "complete":
            return "Waiting for results"
        if not self.analyzer.run.settings.base_url:
            return "Needs --base-url"
        return "Verified" if (self.output / "verification.yaml").is_file() else "Ready"

    def verify(self) -> Outcome:
        results = self.analyzer.results()
        digest = assessment_digest(results)
        if digest is None:
            show("Verification is waiting for verified assessment results.")
            return Outcome.WAITING
        settings = self.analyzer.run.settings
        if not settings.base_url:
            raise WorkflowError("The Verifier needs the application URL. Start a new run with --base-url.")
        if settings.source and not Path(settings.source).is_dir():
            raise WorkflowError(f"The source checkout {settings.source} is missing.")
        (name,) = (name for name in MODEL_FILES if name in results["deliverables"])
        assessment = self.analyzer.run.output / name
        if assessment.is_symlink() or not assessment.is_file():
            raise WorkflowError(f"The published assessment {assessment} is missing.")
        executable = find_command("appsec-verifier", self.analyzer.run)

        resume = (self.output / "verification.yaml").exists()
        arguments = [str(assessment), "--url", settings.base_url, "--output", str(self.output)]
        for account in settings.accounts:
            arguments.extend(("--account", account))
        if settings.source:
            arguments.extend(("--source", settings.source))
        arguments.extend(("--annotate", "--console-log"))
        if runner.ASSUME_YES:
            # The Verifier then asks nothing: it keeps to reading requests and its default limits,
            # and an account without a password variable stops it.
            arguments.extend(("--non-interactive", "--yes", "--profile", "claude"))
        if resume:
            arguments.append("--resume")
        show(f"Application: {settings.base_url}")
        if settings.start_target:
            show(f"Start command: {settings.start_target}")
        if settings.accounts:
            show(f"Test accounts: {', '.join(settings.accounts)}")
        show("The Verifier lists the findings it can test and asks before it starts and before larger model costs.")
        if resume:
            question = "Continue the earlier Verifier run?"
        else:
            question = "Start the application and the Verifier?" if settings.start_target else "Start the Verifier?"
        if not confirm(question):
            return Outcome.SKIPPED

        try:
            with TargetApplication(settings.start_target, settings.base_url, self.analyzer.run.directory):
                process = subprocess.Popen([executable, *arguments], cwd=self.analyzer.run.directory)
                try:
                    returncode = process.wait()
                except KeyboardInterrupt:
                    # Ctrl-C also reaches the Verifier, which stops and still writes its report.
                    returncode = process.wait()
        except KeyboardInterrupt:
            returncode = 130
        if returncode == 130:
            show(
                f"The verification was interrupted. Continue it with --run {self.analyzer.run.directory} --step verify"
            )
            return Outcome.INTERRUPTED
        verification = self.output / "verification.yaml"
        if returncode not in (0, 3) or verification.is_symlink() or not verification.is_file():
            show(f"The Verifier finished without results to import (exit {returncode}).")
            return Outcome.FAILED
        if returncode == 3:
            show("A Verifier limit stopped at least one finding; the report names them.")

        with contextlib.suppress(FileNotFoundError):
            self.export.unlink()
        exported = subprocess.run(
            [executable, "export", "--verification", str(verification), "--output", str(self.export)],
            cwd=self.analyzer.run.directory,
            stdin=subprocess.DEVNULL,
            check=False,
            timeout=60,
        )
        if exported.returncode != 0:
            show(f"The Verifier could not export its results (exit {exported.returncode}).")
            return Outcome.FAILED
        show(f"Verifier report: {self.output}")
        self.report.path = self.export
        return self.report.import_report()
