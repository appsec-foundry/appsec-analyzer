"""Run the public Analyzer CLI and keep the wrapper's settings beside its results."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from urllib.parse import urlsplit

from runner import Outcome, WorkflowError, confirm, show

DEPTHS = ("quick", "standard", "thorough")
MAX_METADATA = 64 * 1024


def validate_name(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", value):
        raise WorkflowError("Use a test name containing letters, digits, hyphens or underscores.")
    return value


def budget_value(value: str) -> str:
    try:
        amount = Decimal(value)
        # Analyzer parses budgets as floats. Reject values that overflow or underflow.
        supported = 0 < float(amount) < float("inf")
    except (InvalidOperation, OverflowError, TypeError, ValueError):
        supported = False
    if not supported:
        raise WorkflowError("Enter a positive, finite USD budget.")
    return str(amount)


def url_value(value: str, *, repository: bool) -> str:
    try:
        parts = urlsplit(value)
        if parts.port == 0:
            raise ValueError
    except ValueError:
        raise WorkflowError("Invalid URL.") from None
    schemes = ("https", "ssh") if repository else ("http", "https")
    if (
        parts.scheme not in schemes
        or not parts.hostname
        or parts.password is not None
        or (parts.username is not None and parts.scheme != "ssh")
        or parts.query
        or parts.fragment
        or any(char.isspace() for char in value)
    ):
        raise WorkflowError("Use a supported URL without embedded credentials, a query or a fragment.")
    return value


def repository_value(value: str) -> str:
    if not isinstance(value, str) or not value.strip() or not value.isprintable():
        raise WorkflowError("Enter a repository URL or a local directory.")
    path = Path(value).expanduser()
    if not path.is_absolute() and not value.startswith(("./", "../")) and ":" in value:
        if "://" in value:
            return url_value(value, repository=True)
        if re.fullmatch(r"(?:[\w.-]+@)?[A-Za-z0-9.-]+:[A-Za-z0-9._~/-]+", value):
            return value
        raise WorkflowError("Use an HTTPS or SSH Git URL, or an explicit local path.")
    return str(path.resolve())


def account_value(value: str) -> str:
    # The Verifier's form USER[=VAR]: VAR names the environment variable holding the password.
    if not isinstance(value, str) or not re.fullmatch(r"[^\s=]{1,254}(=[A-Za-z_][A-Za-z0-9_]{0,63})?", value):
        raise WorkflowError("Use a test account as USER or USER=VARIABLE, without spaces.")
    return value


def start_command(value: str) -> str:
    try:
        words = shlex.split(value) if isinstance(value, str) and value.isprintable() and len(value) <= 1024 else []
    except ValueError:
        words = []
    if not words:
        raise WorkflowError("Enter the command that starts the application, at most 1024 characters.")
    return value


@dataclass(frozen=True)
class Settings:
    name: str
    repositories: tuple[str, ...]
    depth: str
    budget: str
    base_url: str | None
    profile: str
    accounts: tuple[str, ...] = ()
    source: str | None = None
    start_target: str | None = None

    def __post_init__(self) -> None:
        validate_name(self.name)
        if not isinstance(self.repositories, (list, tuple)) or not self.repositories:
            raise WorkflowError("Supply at least one --repo for a new run.")
        object.__setattr__(self, "repositories", tuple(repository_value(repo) for repo in self.repositories))
        if self.depth not in DEPTHS:
            raise WorkflowError("Choose quick, standard or thorough assessment depth.")
        if not isinstance(self.profile, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_ -]{0,63}", self.profile):
            raise WorkflowError("Use a named Analyzer profile.")
        if not isinstance(self.budget, str):
            raise WorkflowError("The USD budget must be a decimal value.")
        object.__setattr__(self, "budget", budget_value(self.budget))
        if self.base_url is not None:
            if not isinstance(self.base_url, str) or not self.base_url.isprintable():
                raise WorkflowError("Enter a valid application base URL.")
            url_value(self.base_url, repository=False)
        if not isinstance(self.accounts, (list, tuple)):
            raise WorkflowError("Use a list of test accounts.")
        object.__setattr__(self, "accounts", tuple(account_value(account) for account in self.accounts))
        if self.source is not None:
            if not isinstance(self.source, str) or not self.source.strip() or not self.source.isprintable():
                raise WorkflowError("Enter the application's source checkout as a local directory.")
            object.__setattr__(self, "source", str(Path(self.source).expanduser().resolve()))
        if self.start_target is not None:
            start_command(self.start_target)


def check_output_location(path: Path, settings: Settings) -> None:
    local_sources = (Path(repo) for repo in settings.repositories if Path(repo).is_absolute())
    if any(path.is_relative_to(source) for source in local_sources):
        raise WorkflowError("Place workflow output outside the selected source directories.")
    if any(os.path.lexists(parent / ".git") for parent in (path, *path.parents)):
        raise WorkflowError("Place workflow output outside Git checkouts.")


def private_directory(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise WorkflowError("The run directory must belong to you and have mode 0700.")


@dataclass(frozen=True)
class Run:
    directory: Path
    settings: Settings

    @property
    def output(self) -> Path:
        return self.directory / "assessment"

    @classmethod
    def create(cls, root: Path, settings: Settings) -> Run:
        parent = root.expanduser().resolve() / settings.name
        if parent.is_symlink():
            raise WorkflowError("Choose an output root with a real directory for this test name.")
        check_output_location(parent, settings)
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        private_directory(parent)
        directory = Path(tempfile.mkdtemp(prefix=datetime.now().strftime("%Y%m%d-%H%M%S-"), dir=parent))
        fd = os.open(directory / "run.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(asdict(settings), file, indent=2)
            file.write("\n")
        return cls(directory, settings)

    @classmethod
    def open(cls, directory: Path, name: str) -> Run:
        directory = directory.expanduser().absolute()
        private_directory(directory)
        directory = directory.resolve()
        fd = os.open(directory / "run.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise WorkflowError("Run settings must be a private regular file owned by you.")
            raw = file.read(MAX_METADATA + 1)
        if len(raw) > MAX_METADATA:
            raise WorkflowError("Run settings exceed the size limit.")
        try:
            settings = Settings(**json.loads(raw))
        except (ValueError, TypeError) as error:
            raise WorkflowError("The saved run settings are invalid.") from error
        if settings.name != name:
            raise WorkflowError("The selected run belongs to a different test name.")
        check_output_location(directory, settings)
        return cls(directory, settings)


@dataclass(frozen=True)
class ReviewEvidence:
    path: Path
    assessment_sha256: str


def assessment_digest(results: dict) -> str | None:
    deliverables = results.get("deliverables")
    if not isinstance(deliverables, dict):
        return None
    models = [deliverables[name] for name in ("appsec-assessment.yaml", "threat-model.yaml") if name in deliverables]
    if len(models) != 1 or not isinstance(models[0], str) or not re.fullmatch(r"[0-9a-f]{64}", models[0]):
        return None
    return models[0]


def find_command(name: str, run: Run) -> str:
    """Find an installed command outside the analyzed sources and the run directory."""
    search_path = os.pathsep.join(path for path in os.get_exec_path() if Path(path).is_absolute())
    path = shutil.which(name, path=search_path)
    if path is None:
        raise WorkflowError(f"Install {name} and make it available on PATH.")
    executable = Path(path).resolve()
    sources = [Path(repo) for repo in run.settings.repositories if Path(repo).is_absolute()]
    if run.settings.source:
        sources.append(Path(run.settings.source))
    if executable.is_relative_to(run.directory) or any(executable.is_relative_to(source) for source in sources):
        raise WorkflowError(f"Use a {name} installation outside the sources and run directory.")
    return str(executable)


class Analyzer:
    def __init__(self, run: Run) -> None:
        self.run = run
        self.executable = find_command("appsec-analyzer", run)

    def _query(self, command: str, *, max_bytes: int = MAX_METADATA) -> dict:
        try:
            with tempfile.TemporaryFile() as output:
                result = subprocess.run(
                    [self.executable, command, "--output", str(self.run.output)],
                    cwd=self.run.directory,
                    stdin=subprocess.DEVNULL,
                    stdout=output,
                    stderr=subprocess.DEVNULL,
                    check=False,
                    timeout=30,
                )
                output.seek(0)
                raw = output.read(max_bytes + 1)
            data = json.loads(raw) if result.returncode == 0 and len(raw) <= max_bytes else {}
        except (OSError, ValueError, RecursionError, subprocess.TimeoutExpired):
            return {}
        return data if isinstance(data, dict) else {}

    def status(self) -> str:
        if self.run.output.is_symlink():
            return "unavailable"
        if not self.run.output.exists() or (self.run.output.is_dir() and not any(self.run.output.iterdir())):
            return "new"
        state = self._query("status").get("assessment_status")
        return state if state in ("complete", "running", "interrupted", "failed") else "unavailable"

    def results(self) -> dict:
        data = {} if self.run.output.is_symlink() else self._query("results")
        return data if data.get("assessment_status") == "complete" else {}

    def findings(self) -> list[dict]:
        findings = self._query("query", max_bytes=16 * 1024 * 1024).get("findings")
        if not isinstance(findings, list) or not all(isinstance(item, dict) for item in findings):
            raise WorkflowError("Analyzer could not verify the finding IDs for this assessment.")
        return findings

    def assess(self) -> Outcome:
        state = self.status()
        if state == "complete" and self.results():
            show(f"The assessment is already complete. Results: {self.run.output}")
            return Outcome.DONE
        if state not in ("new", "interrupted", "failed"):
            show(f"Assessment status: {state}. Check the saved run at {self.run.output}.")
            return Outcome.WAITING

        settings = self.run.settings
        resume = state != "new"
        arguments = ["assess", "--output", str(self.run.output), "--profile", settings.profile, "--console-log"]
        for repo in settings.repositories:
            arguments.extend(("--repo", repo))
        # No --resume: the Analyzer asks how to go on and offers to continue only a run whose
        # limits allow it; otherwise a new run reuses the finished steps.
        arguments.extend(("--assessment-depth", settings.depth, "--budget", settings.budget))
        show(f"Profile: {settings.profile} | Depth: {settings.depth} | Budget limit: USD {settings.budget}")
        question = "Continue this assessment with its saved settings?" if resume else "Start this assessment?"
        if not confirm(question):
            return Outcome.SKIPPED
        try:
            result = subprocess.run([self.executable, *arguments], cwd=self.run.directory, check=False)
        except KeyboardInterrupt:
            show(f"The assessment was interrupted. Open this run again with --run {self.run.directory}.")
            return Outcome.INTERRUPTED
        if self.results():
            show(f"Published results: {self.run.output} (Analyzer exit {result.returncode})")
            return Outcome.DONE
        state = self.status()
        show(f"Assessment status: {state} (Analyzer exit {result.returncode}).")
        show(f"Run directory: {self.run.directory}")
        console_log = self.run.output / "console.log"
        if console_log.is_file() and not console_log.is_symlink():
            show(f"Analyzer console log: {console_log}")
        if state in ("interrupted", "failed"):
            show("Fix the cause the Analyzer reported, then run the assess step again to continue.")
        if result.returncode == 130:
            return Outcome.INTERRUPTED
        return Outcome.PAUSED if state == "interrupted" else Outcome.FAILED

    def review(self, skill: str, evidence: ReviewEvidence | None = None) -> Outcome:
        results = self.results()
        if not results:
            show("Review is waiting for verified assessment results.")
            return Outcome.WAITING
        if evidence and assessment_digest(results) != evidence.assessment_sha256:
            raise WorkflowError("The published assessment changed. Import its matching Verifier export before review.")
        show(f"Results: {self.run.output}")
        if evidence:
            show(f"Verifier context: {evidence.path}")
            show(f"In Claude, enter {skill} and give it the Verifier context path above.")
        else:
            show(f"In Claude, enter {skill} to run your review skill.")
        if self.run.settings.base_url:
            show(f"Application URL for your reference: {self.run.settings.base_url}")
        if not confirm("Open Claude review using its own account and usage limits?"):
            return Outcome.SKIPPED
        result = subprocess.run(
            [self.executable, "review", str(self.run.output), "--with", "claude"],
            cwd=self.run.directory,
            check=False,
        )
        show(f"Review session closed (exit {result.returncode}).")
        return Outcome.DONE if result.returncode == 0 else Outcome.FAILED
