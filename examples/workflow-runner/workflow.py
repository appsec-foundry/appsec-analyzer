"""Define the steps and defaults for an interactive assessment workflow."""

import argparse
from pathlib import Path

from actions import DEPTHS, Analyzer, Run, Settings, validate_name
from runner import Step, WorkflowError, run, show
from verification import VerifierReport, read_export

OUTPUT_ROOT = Path.home() / "assessments"
DEFAULT_DEPTH = "quick"
DEFAULT_BUDGET = "8"
DEFAULT_PROFILE = "claude"
REVIEW_SKILL = "/ticket-entwuerfe"


def steps_for(analyzer: Analyzer, verification_report: Path | None) -> list[Step]:
    def assessment_status() -> str:
        status = analyzer.status()
        return "Ready" if status == "new" else status.title()

    def review_status() -> str:
        return "Ready" if analyzer.status() == "complete" else "Waiting for results"

    steps = [Step("assess", "Run assessment", analyzer.assess, assessment_status)]
    review = analyzer.review
    if verification_report is not None:
        verifier = VerifierReport(analyzer, verification_report)

        def import_status() -> str:
            return "Imported" if verifier.evidence else review_status()

        steps.append(Step("verifier-report", "Import Verifier report", verifier.import_report, import_status))
        review = verifier.review
    steps.append(Step("review", "Open Claude review", lambda: review(REVIEW_SKILL), review_status))
    return steps


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run an AppSec Analyzer assessment and open its results in a Claude review."
    )
    parser.add_argument("name", help="Test name used to group runs")
    parser.add_argument("--repo", action="append", help="Local source or Git URL, repeatable")
    parser.add_argument("--base-url", help="Optional application URL shown during review")
    parser.add_argument("--output-root", type=Path, help=f"Parent of all new runs (default: {OUTPUT_ROOT})")
    parser.add_argument("--depth", choices=DEPTHS, help=f"Assessment depth (default: {DEFAULT_DEPTH})")
    parser.add_argument("--budget", help=f"Assessment budget in USD (default: {DEFAULT_BUDGET})")
    parser.add_argument("--run", type=Path, help="Open a saved workflow run directory")
    parser.add_argument(
        "--verification-report", type=Path, help="Existing AppSec Verifier annotations JSON export, requires --run"
    )
    parser.add_argument(
        "--step",
        action="append",
        choices=("assess", "verifier-report", "review"),
        help="Step to run, repeatable in execution order (default: choose in a menu)",
    )
    options = parser.parse_args(argv)
    if "verifier-report" in (options.step or ()) and options.verification_report is None:
        parser.error("--step verifier-report requires --verification-report.")
    if options.verification_report is not None and options.run is None:
        parser.error("--verification-report requires --run, because an export only matches an existing assessment.")
    try:
        validate_name(options.name)
        if options.verification_report is not None:
            # Find an unreadable or invalid export before any step runs.
            read_export(options.verification_report)
        if options.run:
            if any(
                value is not None
                for value in (options.repo, options.base_url, options.output_root, options.depth, options.budget)
            ):
                parser.error("--run uses the repository, output and assessment settings saved with the run.")
            current = Run.open(options.run, options.name)
        else:
            settings = Settings(
                options.name,
                options.repo or (),
                options.depth or DEFAULT_DEPTH,
                options.budget if options.budget is not None else DEFAULT_BUDGET,
                options.base_url,
                DEFAULT_PROFILE,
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
