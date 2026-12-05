"""Define the steps and defaults for an interactive assessment workflow."""

import argparse
from pathlib import Path

from actions import DEPTHS, Analyzer, Run, Settings, validate_name
from runner import Step, WorkflowError, run, show

OUTPUT_ROOT = Path.home() / "assessments"
DEFAULT_DEPTH = "quick"
DEFAULT_BUDGET = "8"
DEFAULT_PROFILE = "claude"
REVIEW_SKILL = "/ticket-entwuerfe"


def steps_for(analyzer: Analyzer) -> tuple[Step, ...]:
    def assessment_status() -> str:
        status = analyzer.status()
        return "Ready" if status == "new" else status.title()

    def review_status() -> str:
        return "Ready" if analyzer.status() == "complete" else "Waiting for results"

    return (
        Step("assess", "Run assessment", analyzer.assess, assessment_status),
        Step("review", "Open Claude review", lambda: analyzer.review(REVIEW_SKILL), review_status),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name", help="Test name used to group runs")
    parser.add_argument("--repo", action="append", help="Local source or Git URL, repeatable")
    parser.add_argument("--base-url", help="Optional application URL shown during review")
    parser.add_argument("--output-root", type=Path, help=f"Parent of all new runs (default: {OUTPUT_ROOT})")
    parser.add_argument("--depth", choices=DEPTHS, help=f"Assessment depth (default: {DEFAULT_DEPTH})")
    parser.add_argument("--budget", help=f"Assessment budget in USD (default: {DEFAULT_BUDGET})")
    parser.add_argument("--run", type=Path, help="Open a saved workflow run directory")
    parser.add_argument("--step", action="append", help="Step name, repeatable in execution order")
    options = parser.parse_args(argv)
    try:
        validate_name(options.name)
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
        show(f"Test: {current.settings.name}")
        for repo in current.settings.repositories:
            show(f"Repository: {repo}")
        if current.settings.base_url:
            show(f"Application URL: {current.settings.base_url}")
        show(f"Run directory: {current.directory}\nAssessment output: {current.output}")
        return run(steps_for(analyzer), options.step or ())
    except WorkflowError as error:
        parser.error(str(error))
    except OSError:
        parser.error("The workflow could not access its output directory or saved settings.")
    except KeyboardInterrupt:
        show("Workflow interrupted.")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
