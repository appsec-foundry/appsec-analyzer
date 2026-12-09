"""Define the steps and defaults for an interactive assessment workflow."""

import argparse
import contextlib
import re
import shlex
import sys
from pathlib import Path

import runner
from actions import DEPTHS, Analyzer, Run, Settings, validate_name
from runner import Step, WorkflowError, run, show
from verification import VerifierReport, VerifierRun, read_export

OUTPUT_ROOT = Path.home() / "assessments"
DEFAULT_DEPTH = "quick"
DEFAULT_BUDGET = "8"
DEFAULT_PROFILE = "claude"
REVIEW_SKILL = "/ticket-entwuerfe"
LATEST_RUNS = 5
# Run directories start with their creation time, see Run.create.
RUN_DIRECTORY = re.compile(r"\d{8}-\d{6}-")

USAGE = """
  New run:    %(prog)s NAME --repo SOURCE [options]
  Saved run:  %(prog)s NAME --run RUN_DIRECTORY [options]"""
STEPS = """\
Repeat --step to run several steps in the given order. Without --step, a menu opens.
Steps with model use ask before they start.
  assess           runs the assessment; model calls up to the budget
  verify           starts the application if needed and tests the findings in it with AppSec Verifier;
                   requests to --base-url and model calls, the Verifier asks before it starts
  verifier-report  imports a Verifier export for the review of a saved run; local only
  review           opens Claude with the results; uses your Claude account"""
EXAMPLES = """\
examples:
  Assess a new repository and review the results:
    python3 workflow.py service-api --repo https://git.example.org/team/service-api.git --step assess --step review
  Assess OWASP Juice Shop, test the findings in a local container, and review:
    python3 workflow.py juice-shop --repo https://github.com/juice-shop/juice-shop.git \\
      --base-url http://localhost:3000 \\
      --start-target "docker run --rm --init -p 127.0.0.1:3000:3000 bkimminich/juice-shop" \\
      --account jim@juice-sh.op --account bender@juice-sh.op \\
      --step assess --step verify --step review
  Assess two local sources together at standard depth:
    python3 workflow.py shop --repo ~/src/shop-web --repo ~/src/shop-api --depth standard --budget 20
  Continue an interrupted assessment:
    python3 workflow.py service-api --run RUN_DIRECTORY --step assess
  Review a finished run with a Verifier report:
    python3 workflow.py service-api --run RUN_DIRECTORY --verification-report report.json \\
      --step verifier-report --step review"""


def steps_for(analyzer: Analyzer, verification_report: Path | None) -> list[Step]:
    def assessment_status() -> str:
        status = analyzer.status()
        return "Ready" if status == "new" else status.title()

    def review_status() -> str:
        return "Ready" if analyzer.status() == "complete" else "Waiting for results"

    report = VerifierReport(analyzer, verification_report)
    verifier = VerifierRun(analyzer, report)
    steps = [
        Step("assess", "Run assessment", analyzer.assess, assessment_status),
        Step("verify", "Verify findings", verifier.verify, verifier.status),
    ]
    if verification_report is not None:

        def import_status() -> str:
            return "Imported" if report.evidence else review_status()

        steps.append(Step("verifier-report", "Import Verifier report", report.import_report, import_status))
    steps.append(Step("review", "Open Claude review", lambda: report.review(REVIEW_SKILL), review_status))
    return steps


def latest_runs(root: Path) -> list[Run]:
    """Return the newest saved workflow runs below root and skip all other content."""
    candidates = []
    with contextlib.suppress(OSError):
        for parent in root.iterdir():
            with contextlib.suppress(OSError):
                if parent.is_dir() and not parent.is_symlink():
                    candidates += [path for path in parent.iterdir() if RUN_DIRECTORY.match(path.name)]
    runs = []
    for directory in sorted(candidates, key=lambda path: path.name, reverse=True):
        with contextlib.suppress(OSError, WorkflowError):
            runs.append(Run.open(directory, directory.parent.name))
        if len(runs) == LATEST_RUNS:
            break
    return runs


def overview(parser: argparse.ArgumentParser) -> int:
    """Explain the calls and list the newest saved runs as commands to copy."""
    show(parser.format_help().rstrip())
    runs = latest_runs(OUTPUT_ROOT)
    if runs:
        show("\nlatest runs (add --step, or leave it out to choose in the menu):")
        for saved in runs:
            show(f"  {parser.prog} {saved.settings.name} --run {shlex.quote(str(saved.directory))}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 workflow.py",
        usage=USAGE,
        description="Run an AppSec Analyzer assessment and open its results in a Claude review.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("name", metavar="NAME", help=f"Test name; new runs are saved under {OUTPUT_ROOT}/NAME/")
    new = parser.add_argument_group("new run")
    new.add_argument(
        "--repo", action="append", metavar="SOURCE", help="Local checkout or Git URL (HTTPS or SSH), repeatable"
    )
    new.add_argument("--base-url", metavar="URL", help="Application URL; the verify step tests the findings there")
    new.add_argument(
        "--start-target",
        metavar="COMMAND",
        help="Command that starts the application for the verify step, unless --base-url already answers",
    )
    new.add_argument(
        "--account",
        action="append",
        metavar="USER[=VAR]",
        help="Test account for the verify step, repeatable; the Verifier asks for its password",
    )
    new.add_argument("--source", metavar="DIRECTORY", help="Source checkout the Verifier reads to plan its tests")
    new.add_argument(
        "--depth",
        choices=DEPTHS,
        metavar="DEPTH",
        help=f"Assessment depth: quick, standard or thorough (default: {DEFAULT_DEPTH})",
    )
    new.add_argument(
        "--budget", metavar="USD", help=f"Cost limit for the assessment's model calls (default: USD {DEFAULT_BUDGET})"
    )
    new.add_argument(
        "--output-root", type=Path, metavar="DIRECTORY", help=f"Parent of all new runs (default: {OUTPUT_ROOT})"
    )
    saved = parser.add_argument_group("saved run")
    saved.add_argument("--run", type=Path, metavar="RUN_DIRECTORY", help="Open a saved workflow run directory")
    saved.add_argument(
        "--verification-report",
        type=Path,
        metavar="FILE",
        help="Existing AppSec Verifier annotations JSON export, requires --run",
    )
    steps = parser.add_argument_group("steps", STEPS)
    steps.add_argument(
        "--step",
        action="append",
        choices=("assess", "verify", "verifier-report", "review"),
        metavar="STEP",
        help="Step to run",
    )
    steps.add_argument(
        "--yes",
        action="store_true",
        help="Answer the workflow's questions with yes and run the Verifier without questions "
        "(reading requests and its default limits; passwords only from USER=VAR)",
    )
    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        return overview(parser)
    options = parser.parse_args(argv)
    if "verifier-report" in (options.step or ()) and options.verification_report is None:
        parser.error("--step verifier-report requires --verification-report.")
    if options.verification_report is not None and options.run is None:
        parser.error("--verification-report requires --run, because an export only matches an existing assessment.")
    runner.ASSUME_YES = options.yes
    try:
        validate_name(options.name)
        if options.verification_report is not None:
            # Find an unreadable or invalid export before any step runs.
            read_export(options.verification_report)
        if options.run:
            new_run_options = (
                options.repo,
                options.base_url,
                options.output_root,
                options.depth,
                options.budget,
                options.start_target,
                options.account,
                options.source,
            )
            if any(value is not None for value in new_run_options):
                parser.error("--run uses the repository, output, assessment and Verifier settings saved with the run.")
            current = Run.open(options.run, options.name)
        else:
            settings = Settings(
                options.name,
                options.repo or (),
                options.depth or DEFAULT_DEPTH,
                options.budget if options.budget is not None else DEFAULT_BUDGET,
                options.base_url,
                DEFAULT_PROFILE,
                accounts=options.account or (),
                source=options.source,
                start_target=options.start_target,
            )
            current = Run.create(options.output_root or OUTPUT_ROOT, settings)
        analyzer = Analyzer(current)
        rows = [("Test", current.settings.name)]
        rows += [("Repository", repo) for repo in current.settings.repositories]
        if current.settings.base_url:
            rows.append(("Application URL", current.settings.base_url))
        rows += [("Run directory", current.directory), ("Assessment output", current.output)]
        for label, value in rows:
            show(f"{label:<19}{value}")
        return run(steps_for(analyzer, options.verification_report), options.step or ())
    except WorkflowError as error:
        parser.error(str(error))
    except OSError:
        parser.error("The workflow could not access its output directory or saved settings.")
    except KeyboardInterrupt:
        show("Workflow interrupted.")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
