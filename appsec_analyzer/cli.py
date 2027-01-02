"""Versioned public command boundary for deterministic scans and assessments."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import runpy
import shutil
import stat
import sys
from contextlib import contextmanager
from pathlib import Path

import yaml

from appsec_analyzer import ENGINE_VERSION, INTERFACE_VERSION, resource_root
from appsec_analyzer.artifacts import read_bounded as _bounded_file
from appsec_analyzer.assessment.request import PAUSE_PHASES
from appsec_analyzer.execution_limits import DEFAULT_MAX_PARALLEL, MAX_PARALLEL
from appsec_analyzer.exports import FORMATS as EXPORT_FORMATS
from appsec_analyzer.hosts import CLAUDE_TOKEN_VARIABLES
from appsec_analyzer.targets import base_url as _base_url
from appsec_analyzer.targets import pentest_target as _pentest_target
from appsec_analyzer.terminal import field as _terminal_field

# Operator-selected built-ins only; repository content cannot select a provider.
_PROFILE_HOSTS = {
    "claude": "claude-cli",
    "codex": "openai",
    "codex-cli": "codex-cli",
    "copilot-cli": "copilot-cli",
    "lite": "lite",
    "bedrock": "bedrock",
}
_LEGACY_CODEX_PROFILES = ("codex-quick", "codex-standard", "codex-thorough")


class _Explicit(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        setattr(namespace, self.dest, values)
        namespace.explicit = {*getattr(namespace, "explicit", ()), self.dest}


class _Depth(_Explicit):
    """`--assessment-depth LEVEL` and its `--quick`, `--standard` and `--thorough` shortcuts; two different depths conflict."""

    def __init__(self, option_strings, dest, const=None, **kwargs):
        if const is not None:
            kwargs.pop("choices", None)
            kwargs["nargs"] = 0
        super().__init__(option_strings, dest, const=const, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        depth = self.const or values
        if self.dest in getattr(namespace, "explicit", ()) and getattr(namespace, self.dest) != depth:
            parser.error(f"{option_string} conflicts with the depth already given ({getattr(namespace, self.dest)})")
        super().__call__(parser, namespace, depth, option_string)


def _engine_imports() -> None:
    """Compatibility entry for callers predating the engine boundary."""
    from appsec_analyzer.engine import initialize

    initialize()


# Top-level help groups the commands by purpose; a test keeps it in step with the registered commands.
_COMMAND_GROUPS = (
    (
        "Start here",
        (
            ("assess", "Full security assessment (model calls, default limit USD 12, 20, or 40 by depth)"),
            ("verify", "Test the findings in the running application with AppSec Verifier (model calls)"),
            ("review", "Discuss a finished assessment with Claude Code or Codex"),
        ),
    ),
    (
        "Quick checks without model calls",
        (
            ("score", "Security score from 0 to 100"),
            ("scan-sources", "Raw scanner observations without a score"),
            ("repo-profile", "Size, languages, and build manifests of a repository"),
            ("check-https", "TLS, certificate, and security headers of a deployed HTTPS URL"),
        ),
    ),
    (
        "Focused analysis (model calls)",
        (
            ("analyze-threats", "Answer one security question about code, a design, or a change"),
            ("authnz-review", "Authentication and authorization review only"),
            ("audit-requirements", "Check a repository against a security requirements catalog"),
        ),
    ),
    (
        "Work with an assessment",
        (
            ("status", "Inspect the state of an assessment"),
            ("progress", "Read the progress feed of a running assessment"),
            ("stop", "Request cancellation of a running assessment"),
            ("results", "List the published deliverables and check them for changes"),
            ("query", "Read saved assessment facts"),
            ("export", "Convert a finished assessment to SARIF, HTML, PDF, and other formats"),
            ("abuse-cases", "List the defined abuse cases or show one"),
        ),
    ),
    (
        "Setup and integration",
        (
            ("preflight", "Check Git access and provider setup before an assessment"),
            ("profiles", "List, inspect, or validate scan and model profiles"),
            ("platform-settings", "Security settings of a GitHub or GitLab repository"),
            ("update", "Update the installed Analyzer with pipx, after your yes"),
            ("distribution", "Create your organization's own command"),
            ("organization", "Inspect or validate the bundled organization defaults"),
            ("organization-config", "Validate, inspect, or run an engine-only organization projection"),
            ("assessment-entry", "Prepare an existing host assessment"),
            ("analyst", "Focused design, change, and hypothesis analysis"),
            ("capabilities", "List available commands and provider qualification as JSON"),
            ("version", "Show engine and public interface versions"),
        ),
    ),
)


_EXAMPLES = (
    "/path/to/project",
    "assess --repo /path/to/project --output ~/assessments/project",
    "verify ~/assessments/project/appsec-assessment.yaml --url http://localhost:3000",
    "review ~/assessments/project",
    "score /path/to/project",
)


def _command_overview(registered) -> str:
    lines = []
    for title, entries in _COMMAND_GROUPS:
        rows = [f"  {name:<21}{summary}" for name, summary in entries if name in registered]
        if rows:
            lines += [f"{title}:", *rows, ""]
    lines += [
        "Examples:",
        *(f"  %(prog)s {example}" for example in _EXAMPLES),
        "",
        "A directory or Git URL without a command starts 'assess' for it, with the same options.",
        "Run '%(prog)s <command> --help' for the options of a command.",
    ]
    return "\n".join(lines)


class _Version(argparse.Action):
    """Print the release version, or the commit and its date, and exit; read only when the option is used."""

    def __init__(self, option_strings, dest=argparse.SUPPRESS, default=argparse.SUPPRESS, help=None):
        super().__init__(
            option_strings, dest=dest, default=default, nargs=0, help="Show the installed version and exit"
        )

    def __call__(self, parser, namespace, values, option_string=None):
        from appsec_analyzer.version_info import describe

        print(f"{parser.prog} {describe()}")
        parser.exit()


class _CommandParser(argparse.ArgumentParser):
    """Answer an unknown command with the described overview; argparse would list bare names."""

    def _check_value(self, action, value):
        if action.dest == "command" and value not in action.choices:
            # The error comes last so that it stays visible below the long overview.
            self.exit(
                2,
                f"{self.format_help()}\n{self.prog}: error: unknown command: {value!r} "
                "(also not an existing directory or Git URL)\n",
            )
        super()._check_value(action, value)


def _parser(*, organization=None) -> argparse.ArgumentParser:
    parser = _CommandParser(
        prog=organization.command if organization else "appsec-analyzer",
        usage="%(prog)s [-h] <command> [options]\n       %(prog)s PATH_OR_URL [assess options]",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action=_Version)
    # The grouped overview in the description replaces the flat command list. An explicit prog keeps the
    # custom usage line out of the subcommands' own usage. main() answers a missing command with examples.
    commands = parser.add_subparsers(
        dest="command", required=False, metavar="<command>", help=argparse.SUPPRESS, prog=parser.prog
    )
    if organization is not None:
        org = commands.add_parser("organization", help="Inspect or validate the bundled defaults without model calls")
        org.add_argument("action", choices=("show", "validate"))
    config = commands.add_parser(
        "organization-config",
        allow_abbrev=False,
        help="Validate, inspect or run an engine-only organization projection",
    )
    config_actions = config.add_subparsers(dest="config_action", required=True)
    for action in ("show", "validate", "run"):
        operation = config_actions.add_parser(action, allow_abbrev=False)
        operation.add_argument("--config", required=True, metavar="FILE")
        operation.add_argument("--preset", dest="config_preset")
        operation.add_argument(
            "--profile-source", metavar="FILE", help="Original operator profile before host projection"
        )
        operation.add_argument("--assessment-depth", dest="config_depth", choices=("quick", "standard", "thorough"))
        operation.add_argument("arguments", nargs=argparse.REMAINDER)
    if organization is None:
        distribution = commands.add_parser(
            "distribution",
            help="Create an organization distribution or align its engine pins, without model calls",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            description=(
                "Prepare your organization's own command on top of this engine. Both actions only read and write\n"
                "files in the directory you name; no model calls, no network, no build, no publication.\n"
                "Building and releasing stay manual: see docs/organization-distributions.md."
            ),
            epilog=(
                "Examples:\n"
                "  appsec-analyzer distribution init northstar ./northstar-appsec\n"
                "  appsec-analyzer distribution update-engine ./northstar-appsec"
            ),
        )
        distribution_actions = distribution.add_subparsers(dest="distribution_action", required=True)
        init = distribution_actions.add_parser(
            "init", help="Create the organization repository files; nothing existing is overwritten"
        )
        init.add_argument("name", metavar="NAME", help="Organization name: 2-30 lowercase letters and digits")
        init.add_argument("target", nargs="?", metavar="DIR", help="New or empty directory (default: ./NAME-appsec)")
        update = distribution_actions.add_parser(
            "update-engine", help="Set every engine pin to the installed engine version"
        )
        update.add_argument("repo", nargs="?", default=".", metavar="DIR", help="Organization repository (default: .)")
    if organization is None:
        commands.add_parser("update", help="Update the installed Analyzer with pipx, after your yes")
    commands.add_parser("version", help="Show engine and public interface versions")
    commands.add_parser("capabilities", help="List available commands and provider qualification as JSON")
    from appsec_analyzer.assessment_entry import add_arguments as entry_arguments

    entry_arguments(commands)
    query = commands.add_parser("query", help="Read validated saved assessment facts without model calls")
    query.add_argument("--output", required=True)
    query.add_argument("--id", dest="identifier")
    query.add_argument("--grep")
    query.add_argument("--severity")
    query.add_argument("--component")
    query.add_argument("--summary", action="store_true")
    profiles = commands.add_parser("profiles", help="List, inspect, or validate profiles without model calls")
    actions = profiles.add_subparsers(dest="profile_action", required=True)
    actions.add_parser("list", help="List built-in and user scan/model profiles")
    for action in ("show", "validate"):
        command = actions.add_parser(action, help=f"{action.capitalize()} a scan profile and its models")
        command.add_argument("selection", metavar="NAME_OR_FILE")
        command.add_argument("--assessment-depth", choices=("quick", "standard", "thorough"))
        command.add_argument("--budget", type=_positive_budget)
        command.add_argument("--max-calls", type=int, metavar="N")
        command.add_argument("--max-parallel", type=int, choices=range(1, MAX_PARALLEL + 1), metavar="N")
        command.add_argument("--model", help="Provider selection, for example 'lite claude' or 'bedrock claude'")
        command.add_argument(
            "--outputs",
            nargs="+",
            choices=("markdown", "yaml", "html", "pdf", "sarif", "threatdragon", "pentest-tasks", "pentest-guide"),
        )
    assess = commands.add_parser(
        "assess",
        help="Run the full headless security assessment with live progress",
        description="Assess the selected repository with live progress and publish security reports.\n"
        f"'assess --repo' can be left out: {parser.prog} /path/to/project",
        usage="%(prog)s --repo PATH [--output DIR] [--budget USD] [options]",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  # Local checkout; --output chooses where the results go\n"
            "  %(prog)s --repo /path/to/project --output ~/assessments/project\n"
            "\n"
            "  # Current directory; results go to the default private user-data directory\n"
            "  %(prog)s --repo .\n"
            "\n"
            "  # Remote repository, cloned into a temporary directory; results go where a local clone's would\n"
            "  %(prog)s --repo https://github.com/your-org/your-project.git\n"
            "\n"
            "  # Backend and frontend as one system\n"
            "  %(prog)s --repo /path/to/backend --repo /path/to/frontend\n"
            "\n"
            "  # Quicker and cheaper: quick depth with a USD 5 limit\n"
            "  %(prog)s --repo . --assessment-depth quick --budget 5\n"
            "\n"
            "  # Also write SARIF; skip the HTML report that is written by default\n"
            "  %(prog)s --repo . --sarif --no-html\n"
            "\n"
            "  # Continue an interrupted run in its --output directory, or start over\n"
            "  %(prog)s --repo . --output ~/assessments/project --resume\n"
            "  %(prog)s --repo . --output ~/assessments/project --rebuild\n"
            "\n"
            "  # Cheap check that a repository gets through the first phases; stops before the survey\n"
            "  %(prog)s --repo . --output ~/assessments/project --pause-after controls\n"
            "\n"
            "  # CI: fixed provider profile, no questions\n"
            "  %(prog)s --repo . --profile claude --non-interactive\n"
            "\n"
            + (
                "Bundled organization and scan profiles are selected automatically; explicit options override defaults."
                if organization
                else "The default model-cost limit is USD 12, 20, or 40 for quick, standard, or thorough; override it with --budget USD. "
                "With a Claude subscription, the limit counts usage at API prices."
            )
        ),
    )
    _add_assessment_arguments(assess, default_repo=True, organization=organization)
    # main() passes everything after `verify` on unread, so the Verifier answers --help and its own options.
    commands.add_parser("verify", help="Test the findings in the running application with AppSec Verifier")
    preflight = commands.add_parser(
        "preflight",
        help="Check Git read access and provider setup without starting an assessment",
        description="Check local/remote repositories and provider setup. No generation unless --test-model is selected.",
    )
    preflight.add_argument("--repo", action="append", metavar="PATH_OR_URL")
    _add_git_token_argument(preflight)
    preflight.add_argument("--profile", metavar="NAME_OR_FILE")
    preflight.add_argument("--host", choices=("claude-cli", "codex-cli", "copilot-cli", "openai", "lite", "bedrock"))
    _add_claude_token_argument(preflight)
    preflight.add_argument("--model", metavar="MODEL")
    preflight.add_argument("--assessment-depth", choices=("quick", "standard", "thorough"), action=_Explicit)
    preflight.add_argument(
        "--budget",
        dest="hard_budget",
        type=_positive_budget,
        action=_Explicit,
        metavar="USD",
        help="Explicit separate spending limit required with --test-model (except CLI subscription profiles)",
    )
    preflight.add_argument(
        "--max-calls", type=int, help="Explicit plan-use limit required with --test-model for CLI subscriptions"
    )
    preflight.add_argument(
        "--test-model",
        action="store_true",
        help="Authorize one primary-model call using a synthetic prompt; may consume money or plan allowance",
    )
    preflight.add_argument("--quiet", action="store_true")
    preflight.add_argument("--json", action="store_true")
    sources = commands.add_parser("scan-sources", help="Run deterministic source scanners without a model")
    sources.add_argument("--repo", action="append", required=True, metavar="PATH")
    _add_git_token_argument(sources)
    sources.add_argument("--output", metavar="DIR", help="Existing directory outside every selected checkout")
    sources.add_argument("--assessment-depth", choices=("quick", "standard", "thorough"), default="standard")
    sources.add_argument(
        "--trust-mode",
        choices=("untrusted", "trusted"),
        default="untrusted",
        help="untrusted (default) stops on links that point outside the repository and on unsafe URLs in "
        "docs/related-repos.yaml; trusted skips that check. Use trusted only after reviewing the repository",
    )
    sources.add_argument("--json", action="store_true", help="Print the complete machine-readable result")
    score = commands.add_parser(
        "score",
        help="Get a quick deterministic security score without model calls",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Get a quick security score (0-100) for one local Git checkout or HTTPS/SSH Git URL.\n"
            "Reuses the existing Analyzer analysis engine without model calls or model charges.\n"
            "Text output highlights the score, findings, coverage, and limitations.\n"
            "Progress and errors appear on stderr; results appear on stdout."
        ),
        epilog=(
            "Examples:\n"
            "  appsec-analyzer score /path/to/project\n"
            "  appsec-analyzer score https://github.com/your-org/your-project.git --json\n"
            "\n"
            "Runtime depends on repository size, scanner work, and any Git download.\n"
            "This is a limited quick check, not a full assessment or security approval.\n"
            "Text colors follow terminal settings (NO_COLOR/FORCE_COLOR).\n"
            "Exit codes: 0 scored; 2 undetermined or invalid arguments;\n"
            "            1 incomplete scan or operational error; 130 cancelled.\n"
            "Guide: docs/security-score.md"
        ),
    )
    score.add_argument(
        "repo", metavar="REPO", help="Top-level local Git checkout, directory without Git, or HTTPS/SSH Git URL"
    )
    _add_git_token_argument(score)
    formats = score.add_mutually_exclusive_group()
    formats.add_argument("--json", action="store_true", help="Print the complete machine-readable JSON result")
    formats.add_argument("--yaml", action="store_true", help="Print the same result as YAML")
    profile = commands.add_parser(
        "repo-profile",
        help="Show a repository's size, languages, and build manifests without model calls",
        description=(
            "Profile a local directory before scanning it: working-tree size, language split by bytes,\n"
            "build manifests and their roots, and tracked versus untracked content.\n"
            "Reads directory entries only, never file contents. It is not a security check."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    profile.add_argument("repo", nargs="?", default=".", metavar="REPO", help="Local directory (default: current)")
    profile.add_argument("--json", action="store_true", help="Print the profile as machine-readable JSON")
    platform = commands.add_parser(
        "platform-settings",
        help="Check security settings of a GitHub or GitLab repository without model calls",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Check security settings of a repository on github.com, gitlab.com, or a self-hosted GitLab,\n"
            "such as branch protection, secret scanning, and workflow permissions.\n"
            "The host comes from the URL. Without GITLAB_HOST, identify GitLab through its project API first.\n"
            "Sends read requests to the platform API only;\n"
            "no model calls, no source code, and no writes to the repository or the platform.\n"
            "Each setting is reported as set, not set, or not checkable, with the reason."
        ),
        epilog=(
            "Without --token-env only public data is checked, so most results are usually not checkable.\n"
            "The token is read from the named environment variable, sent only to the platform host,\n"
            "and should be read-only. Results describe the settings at check time only.\n"
            "Examples:\n"
            "  appsec-analyzer platform-settings https://github.com/your-org/your-project\n"
            "  GITHUB_READ_TOKEN=... appsec-analyzer platform-settings URL --token-env GITHUB_READ_TOKEN --json\n"
            "  appsec-analyzer platform-settings https://gitlab.example.com/group/project"
        ),
    )
    platform.add_argument(
        "url", metavar="URL", help="HTTPS or SSH URL of a GitHub or GitLab repository, including self-hosted GitLab"
    )
    platform.add_argument("--token-env", metavar="NAME", help="Environment variable holding a read-only platform token")
    platform_formats = platform.add_mutually_exclusive_group()
    platform_formats.add_argument("--json", action="store_true", help="Print the result as JSON")
    platform_formats.add_argument("--yaml", action="store_true", help="Print the result as YAML")
    https = commands.add_parser(
        "check-https",
        help="Check TLS, certificate, and security headers of one deployed HTTPS URL without model calls",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Check one HTTPS address of a deployment: the negotiated TLS version and cipher suite,\n"
            "certificate validation against the local trust store, renewal timing, and security headers.\n"
            "Identifies the response type and explains when the result is limited.\n"
            "Checks Content-Type and Cache-Control for JSON and suggests fixes for weak protections.\n"
            "Checks HSTS duration, CSP rules for HTML and CORS without sending an Origin header.\n"
            "Also describes Permissions-Policy, COOP, COEP and CORP where applicable.\n"
            "Sends one anonymous GET to the given path; follows no redirect and reads no response body.\n"
            "An http:// address without query shows whether it leads to HTTPS.\n"
            "No repository, model account, or assessment budget is needed."
        ),
        epilog=(
            "The result describes this one request from this machine at check time. It does not show\n"
            "whether the address is reachable from other networks or which TLS versions the server\n"
            "also accepts. HTTPS_PROXY is used like for Git retrieval; only http:// proxies work.\n"
            "Exit codes: 0 response received (even 404 or 5xx), 1 target not checkable, 2 input error.\n"
            "Examples:\n"
            "  appsec-analyzer check-https --base-url https://app.example.com/login\n"
            "  appsec-analyzer check-https --base-url https://intranet.example/ --expected-exposure internal --json"
        ),
    )
    https.add_argument(
        "--base-url",
        required=True,
        metavar="URL",
        help="HTTPS address of the deployment, for example its login page; an http:// address shows whether it leads to HTTPS",
    )
    https.add_argument(
        "--expected-exposure",
        choices=("public", "internal", "unknown"),
        default="unknown",
        help="Who should reach the address, by your statement (default: unknown); shown next to the observation",
    )
    https.add_argument("--json", action="store_true", help="Print the result as JSON")
    cases = commands.add_parser(
        "abuse-cases",
        help="List the defined abuse cases, or show one with its recorded result, without model calls",
        description=(
            "List the technical and business abuse cases a run in this repository would load, each with\n"
            "origin, kind, and title. With an ID, show that case's definition and what the saved assessment\n"
            "records for it. Read-only; it does not check a case against the code."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    cases.add_argument("case_id", nargs="?", metavar="ID", help="Show this case instead of listing all")
    cases.add_argument("--repo", default=".", metavar="PATH", help="Repository whose own cases to include")
    profile_choice = cases.add_mutually_exclusive_group()
    profile_choice.add_argument("--org-profile", metavar="PATH", help="Use this organization profile")
    profile_choice.add_argument("--no-org-profile", action="store_true", help="Ignore the active organization profile")

    for name, help_text in (
        ("status", "Inspect a versioned assessment state"),
        ("progress", "Read the bounded assessment progress feed"),
        ("stop", "Request bounded cancellation of a running assessment"),
        ("results", "List the published deliverables and check them for changes"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("--output", required=True, metavar="DIR")
        if name == "progress":
            command.add_argument("--after", type=int, default=0, help="Public event cursor from the preceding response")
    export = commands.add_parser("export", help="Export a saved completed assessment without model calls")
    export.add_argument(
        "--assessment",
        required=True,
        metavar="DIR",
        help="Private saved assessment directory with its completion state",
    )
    export.add_argument(
        "--output", required=True, metavar="NEW_DIR", help="New private destination outside Git checkouts"
    )
    export.add_argument(
        "--formats",
        nargs="+",
        choices=EXPORT_FORMATS,
        default=["html", "yaml"],
        help="Replace the default selection (html yaml). For finding data flow and abuse case diagrams alone, use --formats svg.",
    )
    export.add_argument("--svg", action="store_true", help="Add separate finding data flow and abuse case diagrams")
    export.add_argument("--html", action="store_true", help="Add the HTML report (included by default)")
    export.add_argument("--pdf", action="store_true", help="Add the PDF report (requires WeasyPrint)")
    export.add_argument(
        "--pentest-guide",
        action="store_true",
        help="Add a test guide for penetration testers about what the code left open (HTML and YAML)",
    )
    review = commands.add_parser(
        "review",
        help="Work on a saved assessment with Claude Code or Codex",
        description="Start an interactive coding assistant with the existing assessment and bundled review skill.",
        epilog=(
            "Defaults to the recorded Claude Code or Codex CLI adapter; otherwise choose with --with. "
            "Launch needs an interactive terminal and an installed, signed-in assistant. "
            "Claude Code starts with the same command as assess: APPSEC_CLAUDE_EXECUTABLE if set, "
            "otherwise claude; shell aliases do not apply. "
            "Uses the assistant's own account and usage limits, not the assessment budget. "
            "No export or new scan. Example: appsec-analyzer review /path/to/assessment --with codex"
        ),
    )
    review.add_argument("assessment", metavar="RESULT_DIR", help="Completed scan result directory")
    review.add_argument(
        "--with",
        dest="assistant",
        choices=("claude", "codex"),
        help="Override the coding assistant recorded in the assessment",
    )
    review.add_argument("--preview", action="store_true", help="Inspect the handoff without starting an assistant")
    analyst = commands.add_parser("analyst", help="Focused design, change, and hypothesis analysis", add_help=False)
    analyst.add_argument("-h", "--help", action="store_true", dest="analyst_help")
    analyst.add_argument("args", nargs=argparse.REMAINDER)
    from appsec_analyzer.analyze_threats.cli import add_arguments as threat_arguments

    focused = commands.add_parser(
        "analyze-threats",
        help="Ask a focused security question or review changes, an MR or a PR",
        description="Analyze a question, design or selected change with existing project context. Uses Claude CLI; USD 1 per model call by default.",
    )
    threat_arguments(focused)
    _add_git_token_argument(focused)
    _add_claude_token_argument(focused)
    audit = commands.add_parser("audit-requirements", help="Run a separate, bounded requirements audit")
    audit.add_argument("--repo", required=True, metavar="PATH")
    _add_git_token_argument(audit)
    audit.add_argument("--output", required=True, metavar="DIR")
    audit.add_argument("--host", choices=("claude-cli",), required=True)
    _add_claude_token_argument(audit)
    source = audit.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--requirements",
        action="append",
        metavar="FILE",
        help="Catalog file: Analyzer YAML or OSCAL catalog (JSON or YAML); repeat for up to 8 catalogs checked as one set",
    )
    source.add_argument("--demo", action="store_true")
    audit.add_argument(
        "--budget",
        "--hard-budget",
        dest="hard_budget",
        type=_positive_budget,
        default=5.0,
        metavar="USD",
        help="Maximum model cost in USD (default: %(default)g); with a Claude subscription, usage at API prices",
    )
    audit.add_argument("--model", default="sonnet", metavar="MODEL")
    audit.add_argument("--category", metavar="FILTER")
    audit.add_argument("--md", action="store_true")
    audit.add_argument("--gate", action="store_true")
    audit.add_argument("--gate-on", choices=("fail", "partial"), default="fail")
    audit.add_argument("--priority-floor", choices=("MUST", "SHOULD", "MAY"), default="MUST")
    authnz = commands.add_parser(
        "authnz-review",
        help="Run a standalone model-backed authentication and authorization review",
        description="Review AuthN/AuthZ signals without a prior assessment. Model calls use Claude CLI.",
        epilog="Exit codes: 0 complete; 1 selected gate failed; 2 incomplete or invalid; 130 cancelled.",
    )
    authnz.add_argument(
        "--repo", default=".", metavar="PATH", help="One local Git checkout (default: current directory)"
    )
    authnz.add_argument("--host", choices=("claude-cli",), default="claude-cli")
    _add_claude_token_argument(authnz)
    authnz.add_argument("--model", default="sonnet", metavar="MODEL")
    authnz.add_argument(
        "--budget",
        "--hard-budget",
        dest="hard_budget",
        type=_positive_budget,
        default=5.0,
        metavar="USD",
        help="Maximum model cost in USD (default: %(default)g); with a Claude subscription, usage at API prices",
    )
    authnz.add_argument(
        "--requirements", metavar="FILE", help="Optional local catalog: Analyzer YAML or OSCAL catalog (JSON or YAML)"
    )
    authnz.add_argument("--output", metavar="DIR", help="Existing empty private directory outside the checkout")
    authnz.add_argument("--save", action="store_true", help="Save reports to a fresh private application directory")
    authnz.add_argument(
        "--outputs",
        nargs="+",
        choices=("markdown", "json", "yaml", "pentest-tasks"),
        help="Select saved outputs; implies --save (default: markdown json yaml)",
    )
    formats = authnz.add_mutually_exclusive_group()
    formats.add_argument("--json", action="store_true", help="Print the complete result as JSON")
    formats.add_argument("--yaml", action="store_true", help="Print the same result as YAML")
    authnz.add_argument("--pentest-tasks", action="store_true", help="Export the legacy endpoint catalog and test plan")
    authnz.add_argument(
        "--pentest-format", choices=("generic", "strix"), default="generic", help="Pentest plan dialect"
    )
    authnz.add_argument(
        "--pentest-output-format",
        choices=("json", "yaml", "both"),
        default="yaml",
        help="Pentest plan serialization (default: yaml)",
    )
    authnz.add_argument(
        "--pentest-target", type=_pentest_target, metavar="URL", help="Target metadata only; never contacted"
    )
    authnz.add_argument("--gate", action="store_true", help="Fail on Critical/High findings or an incomplete review")
    parser.description = _command_overview(commands.choices)
    return parser


def _positive_seconds(value: str) -> int:
    seconds = int(value)
    if seconds < 1:
        raise argparse.ArgumentTypeError("must be a positive number of seconds")
    return seconds


def _positive_budget(value: str) -> float:
    try:
        amount = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive finite USD amount") from exc
    if not math.isfinite(amount) or amount <= 0:
        raise argparse.ArgumentTypeError("must be a positive finite USD amount")
    return amount


def _slug(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", value):
        raise argparse.ArgumentTypeError("must contain 1-64 letters, digits, dots, underscores, or hyphens")
    return value


def _add_git_token_argument(parser) -> None:
    parser.add_argument(
        "--git-token-env",
        metavar="NAME",
        help=(
            "Environment variable holding the HTTPS Git token for private URLs (the name, never the token); "
            "default: APPSEC_GIT_TOKEN, then GIT_TOKEN, then GITLAB_TOKEN for GitLab hosts"
        ),
    )


def _use_git_token_variable(ns: argparse.Namespace) -> None:
    name = getattr(ns, "git_token_env", None)
    if name:
        _engine_imports()
        from runtime.remote_repositories import TOKEN_NAME_ENV

        os.environ[TOKEN_NAME_ENV] = name


# Claude CLI reads its token from CLAUDE_TOKEN_VARIABLES; a named variable replaces all of them for the run.
_OAUTH_TOKEN_PREFIX = "sk-ant-oat"


def _variable_name(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", value):
        raise argparse.ArgumentTypeError("must be an environment variable name, not a token")
    return value


def _add_claude_token_argument(parser) -> None:
    parser.add_argument(
        "--claude-token-env",
        metavar="NAME",
        type=_variable_name,
        help=(
            "Environment variable holding the Claude API key or OAuth token for the Claude CLI host "
            "(the name, never the token); replaces ANTHROPIC_API_KEY and CLAUDE_CODE_OAUTH_TOKEN for this run"
        ),
    )


def _use_claude_token_variable(ns: argparse.Namespace) -> None:
    name = getattr(ns, "claude_token_env", None)
    if not name:
        return
    token = os.environ.get(name, "").strip()
    if not token:
        raise ValueError(f"--claude-token-env {name} names an unset or empty environment variable")
    for variable in CLAUDE_TOKEN_VARIABLES:
        os.environ.pop(variable, None)
    # Claude CLI treats OAuth tokens and API keys differently, so each goes to its own variable.
    os.environ["CLAUDE_CODE_OAUTH_TOKEN" if token.startswith(_OAUTH_TOKEN_PREFIX) else "ANTHROPIC_API_KEY"] = token


def _add_assessment_arguments(parser: argparse.ArgumentParser, *, default_repo: bool, organization=None) -> None:
    scope_group = parser.add_argument_group("Scope")
    output_group = parser.add_argument_group("Output and exports")
    cost_group = parser.add_argument_group("Cost and limits")
    provider_group = parser.add_argument_group("Provider and models")
    control_group = parser.add_argument_group("Run control")
    scope_group.add_argument(
        "--repo",
        action="append",
        required=not default_repo,
        metavar="PATH",
        help="Repository to assess: a local path (. for the current directory; Git is optional) or a Git URL; required for assess",
    )
    _add_git_token_argument(scope_group)
    scope_group.add_argument(
        "--platform-token-env",
        metavar="NAME",
        help=(
            "Environment variable holding a read-only GitHub or GitLab token for the Platform Security Settings "
            "phase; without it the --git-token-env token is used when all repositories are on one host, "
            "otherwise only public data is checked"
        ),
    )
    scope_group.add_argument(
        "--base-url",
        type=_base_url,
        metavar="URL",
        help=(
            "Check one deployment URL with an anonymous GET. Report TLS, certificate renewal and header advice "
            "for the response type. A failed check warns and the assessment continues. "
            "The check makes no model calls and follows no redirects"
        ),
    )
    scope_group.add_argument(
        "--expected-exposure",
        choices=("public", "internal", "unknown"),
        help="Who should reach --base-url, by your statement (default: unknown)",
    )
    scope_group.add_argument(
        "--sca",
        action="store_true",
        help=(
            "Check the dependency versions in the source for known vulnerabilities and malware, and write an SBOM. "
            "Downloads OSV-Scanner and its database on first use (about 300 MB for npm) and compares on this "
            "machine. Adds at most two findings and makes no model calls"
        ),
    )
    provider_group.add_argument(
        "--host",
        choices=("claude-cli", "openai", "gateway", "codex-cli", "copilot-cli", "lite", "bedrock"),
        help="Legacy provider selection; --profile selects the host automatically",
    )
    _add_claude_token_argument(provider_group)
    provider_group.add_argument(
        "--profile",
        metavar="NAME_OR_FILE",
        help=(
            "Override the bundled scan profile with NAME_OR_FILE"
            if organization
            else "Scan profile name or external YAML file (default: your profile 'default' if it exists, otherwise claude; built-ins: claude, codex, codex-cli, copilot-cli, lite, bedrock; also 'lite MODEL')"
        ),
    )
    output_group.add_argument(
        "--output",
        metavar="DIR",
        help="Result directory outside the sources. Required for a directory without Git; local checkouts and Git URLs default to the private user-data directory",
    )
    cost_group.add_argument(
        "--budget",
        "--hard-budget",
        "--max-budget",
        dest="hard_budget",
        type=_positive_budget,
        action=_Explicit,
        default=20.0,
        metavar="USD",
        help="Maximum model cost in USD (default: 12, 20, or 40 for quick, standard, or thorough; user profile may override; unavailable with codex-cli and copilot-cli); with a Claude subscription, usage at API prices",
    )
    cost_group.add_argument(
        "--assessment-depth",
        choices=("quick", "standard", "thorough"),
        default="standard",
        action=_Depth,
        help="How much to verify (default: standard; an interactive terminal asks when you give none)",
    )
    for depth in ("quick", "standard", "thorough"):
        cost_group.add_argument(
            f"--{depth}",
            dest="assessment_depth",
            const=depth,
            default=argparse.SUPPRESS,
            action=_Depth,
            help=f"Same as --assessment-depth {depth}",
        )
    cost_group.add_argument(
        "--max-parallel",
        type=int,
        choices=range(1, MAX_PARALLEL + 1),
        metavar="N",
        help=f"Assess at most N components at once (1–{MAX_PARALLEL}; default: {DEFAULT_MAX_PARALLEL}; overrides profile)",
    )
    output_group.add_argument(
        "--outputs",
        nargs="+",
        choices=("markdown", "yaml", "html", "pdf", "sarif", "threatdragon", "pentest-tasks", "pentest-guide"),
        help="Replace profile export selection; Markdown and YAML remain the base result",
    )
    provider_group.add_argument(
        "--launch-defaults", choices=("advisor",), help="Apply Advisor depth budgets and component concurrency defaults"
    )
    provider_group.add_argument(
        "--interactive-launch",
        action="store_true",
        help="Compatibility alias for Advisor defaults, Claude CLI, width 72 and unattended execution",
    )
    cost_group.add_argument(
        "--soft-budget", "--max-cost", type=_positive_budget, help="Deprecated: a hard limit of 1.25 times this amount"
    )
    cost_group.add_argument(
        "--component-workers",
        dest="max_parallel",
        type=int,
        choices=range(1, 5),
        metavar="N",
        default=argparse.SUPPRESS,
    )
    scope_group.add_argument(
        "--trust-mode",
        choices=("untrusted", "trusted"),
        default="untrusted",
        help="untrusted (default) stops on links that point outside the repository and on unsafe URLs in "
        "docs/related-repos.yaml; trusted skips that check. Use trusted only after reviewing the repository",
    )
    control_group.add_argument("--resume", action="store_true", help="Continue the unfinished assessment in --output")
    control_group.add_argument(
        "--pause-after",
        choices=PAUSE_PHASES,
        metavar="PHASE",
        help="Stop before the phase after PHASE and exit with code 4, for example to check cheaply that a repository "
        "gets through the first phases; --resume continues the run. PHASE is one of: " + ", ".join(PAUSE_PHASES),
    )
    control_group.add_argument(
        "--rebuild", action="store_true", help="Start over, discarding earlier accepted steps and history in --output"
    )
    control_group.add_argument("--quiet", action="store_true")
    output_group.add_argument(
        "--show-costs",
        action="store_true",
        help="Show monetary costs even with subscription billing (default: API billing only; unavailable costs stay unknown)",
    )
    output_group.add_argument(
        "--console-log",
        nargs="?",
        const="plain",
        choices=("plain", "color", "html"),
        help="Also save the console output as console.log in the output directory, without the status line; "
        "plain leaves out the colour codes (default), color keeps the console's colour, "
        "html writes console.html with that colour for a browser",
    )
    control_group.add_argument(
        "--non-interactive",
        action="store_true",
        help="Never prompt for the depth, a higher budget, or how to start beside an unfinished assessment (use in CI)",
    )
    control_group.add_argument(
        "--skip-verify",
        action="store_true",
        help="Do not check for AppSec Verifier at the start or offer to start it after the assessment",
    )
    control_group.add_argument(
        "--verbose",
        action="store_true",
        help="Show full startup details, correlated model calls and sanitized correction details",
    )
    control_group.add_argument("--progress-file", metavar="PATH")
    control_group.add_argument(
        "--skip-preflight",
        action="store_true",
        help="Skip the repository access, provider and model test checks before the run; such errors show up later",
    )
    provider_group.add_argument(
        "--model",
        metavar="MODEL",
        help="Model selection; 'lite NAME' or 'bedrock NAME' selects a configured provider model",
    )
    provider_group.add_argument(
        "--reasoning-model", choices=("sonnet", "opus-cheap", "opus", "sonnet-economy", "haiku-economy")
    )
    scope_group.add_argument("--project", metavar="NAME")
    output_group.add_argument("--width", type=int, metavar="COLUMNS")
    output_group.add_argument(
        "--slug",
        nargs="?",
        const="__auto__",
        type=_slug,
        metavar="NAME",
        help="Also publish copies with this filename suffix; bare flag chooses one",
    )
    output_group.add_argument(
        "--pentest-format",
        choices=("generic", "strix"),
        default="generic",
        help="Format for --pentest-tasks (default: generic)",
    )
    output_group.add_argument(
        "--pentest-target",
        type=_pentest_target,
        metavar="URL",
        help="HTTP(S) target URL to include in exported pentest tasks",
    )
    provider_group.add_argument("--org-profile", metavar="FILE")
    provider_group.add_argument("--preset", metavar="NAME")
    provider_group.add_argument("--no-org-profile", action="store_true")
    for role in ("stride", "triage", "merger"):
        provider_group.add_argument(f"--{role}-model", metavar="MODEL")
    cost_group.add_argument(
        "--max-calls",
        type=int,
        metavar="N",
        help="Maximum CLI model exchanges including retries (default: 1000; subscription profiles only)",
    )
    cost_group.add_argument("--max-duration", type=_positive_seconds, metavar="SECONDS")
    output_group.add_argument("--fail-on", choices=("critical", "high", "medium"))
    cost_group.add_argument("--evidence-verifier-cap", type=int, metavar="N")
    scope_group.add_argument(
        "--requirements",
        action="append",
        nargs="?",
        const="",
        metavar="SOURCE",
        help="Check against a catalog: file or HTTPS URL, Analyzer YAML or OSCAL catalog (JSON or YAML); "
        "repeat for up to 8 catalogs, such as guidelines and blueprints, mapped as one set",
    )
    scope_group.add_argument("--context", metavar="SOURCE")
    scope_group.add_argument(
        "--abuse-case-file",
        action="append",
        metavar="PATH",
        help="Repository-relative YAML case file; repeat for several files (replaces profile selection)",
    )
    scope_group.add_argument(
        "--abuse-cases",
        action="store_true",
        help="Check technical and business abuse cases at any depth, including quick; adds model calls",
    )
    control_group.add_argument(
        "--keep-runtime-files", action="store_true", help="Retain private intermediate assessment files for debugging"
    )
    for flag in ("sarif", "threatdragon", "pdf", "pentest-tasks"):
        output_group.add_argument("--" + flag, action="store_true")
    output_group.add_argument(
        "--pentest-guide",
        action="store_true",
        help="Also write a test guide for penetration testers about what the code left open (HTML and YAML)",
    )
    # REQ-014: the HTML report is written by default; --html stays accepted for existing commands.
    html_choice = output_group.add_mutually_exclusive_group()
    html_choice.add_argument("--html", action="store_true", help="Write the HTML report (the default)")
    html_choice.add_argument(
        "--no-html", action="store_true", help="Skip the HTML report for this run; Markdown and YAML are still written"
    )
    output_group.add_argument(
        "--no-markdown",
        action="store_true",
        help="Leave out the Markdown report and its figure files for this run; the HTML report contains them",
    )
    for flag in ("no-requirements", "skip-context", "no-qa", "ignore-legacy", "migrate-legacy"):
        control_group.add_argument("--" + flag, action="store_true")


def _capabilities() -> dict:
    from appsec_analyzer.organization import CONFIG_CAPABILITY

    return {
        "interface_version": INTERFACE_VERSION,
        "engine_version": ENGINE_VERSION,
        "assess": {"available": True, "model_calls": True},
        "assessment_entry": {"available": True, "schema_version": 1, "model_calls": False},
        "query": {"available": True, "model_calls": False},
        **{name: {"available": True} for name in ("status", "progress", "stop", "results")},
        "preflight": {"available": True, "default_model_calls": False, "optional_primary_model_test": True},
        "scan_sources": {"available": True, "model_calls": False},
        "score": {"available": True, "model_calls": False, "scoring_version": 2},
        "repo_profile": {"available": True, "model_calls": False},
        "abuse_cases": {"available": True, "model_calls": False},
        "export": {"available": True, "model_calls": False, "requires_completed_assessment": True},
        "verify": {"available": True, "model_calls": True, "separate_installation": "appsec-verifier"},
        "review": {
            "available": True,
            "model_calls": True,
            "assistants": ["claude", "codex"],
            "interactive": True,
            "requires_completed_assessment": True,
            "preview_model_calls": False,
            "external_session": True,
            "qualified": False,
        },
        "analyze_threats": {
            "available": True,
            "model_calls": True,
            "hosts": ["claude-cli"],
            "scopes": ["design", "staged", "worktree", "commits", "hypothesis", "abuse-case", "mr", "pr"],
            "document_context": True,
            "preview_model_calls": False,
            "remote_preview_network": True,
            "qualified": False,
        },
        "authnz_review": {
            "available": True,
            "model_calls": True,
            "hosts": ["claude-cli"],
            "outputs": ["markdown", "json", "yaml", "pentest-tasks"],
            "qualified": False,
        },
        "profiles": {"schema_version": 1, "user_defined": True, "inspection_model_calls": False},
        "organization_config": CONFIG_CAPABILITY,
        "organization_distributions": {
            "available": True,
            "manifest_schema_version": 1,
            "inspection_model_calls": False,
        },
        "assessment": {
            "providers": {
                "claude-cli": {"adapter": "compatibility", "qualified": False, "profiles": ["claude"]},
                "openai": {"adapter": "responses", "qualified": False, "profiles": ["codex", *_LEGACY_CODEX_PROFILES]},
                "gateway": {"adapter": "offline-only", "qualified": False},
                "lite": {"adapter": "responses", "qualified": False, "profiles": ["lite"], "model_prefix": "lite "},
                "bedrock": {
                    "adapter": "converse",
                    "qualified": False,
                    "profiles": ["bedrock"],
                    "model_prefix": "bedrock ",
                },
                "codex-cli": {
                    "adapter": "cli",
                    "billing": "chatgpt-subscription",
                    "qualified": False,
                    "profiles": ["codex-cli"],
                },
                "copilot-cli": {
                    "adapter": "cli",
                    "billing": "github-copilot-subscription",
                    "qualified": False,
                    "profiles": ["copilot-cli"],
                },
            }
        },
        "requirements_audit": {"available": True, "host": "claude-cli", "qualified": False},
    }


def _scan(ns: argparse.Namespace) -> int:
    _engine_imports()
    from runtime.model_secrets import ModelSecretError
    from runtime.remote_repositories import checkout_arguments

    selected = [part for repo in ns.repo for part in ("--repo", repo)]
    if ns.output:
        selected += ["--output", ns.output]
    try:
        with checkout_arguments(selected) as local_args:
            local = argparse.Namespace(**vars(ns))
            local.repo = [local_args[i + 1] for i, item in enumerate(local_args[:-1]) if item == "--repo"]
            return _scan_local(local)
    except ModelSecretError:
        # The scan makes no model call; its scanners read only masked source.
        raise ValueError(
            "source scan stopped: a source file could not be checked for secrets, and Analyzer scans no source "
            "it cannot mask. Update Analyzer and retry; if it persists, report it as a defect."
        ) from None


@contextmanager
def _sigterm_as_interrupt():
    """Let SIGTERM unwind like Ctrl-C, so temporary checkouts and directories are removed."""
    import signal
    import threading

    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def interrupt(signum, frame):
        raise KeyboardInterrupt

    previous = signal.signal(signal.SIGTERM, interrupt)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


def _score(ns: argparse.Namespace) -> int:
    try:
        return _run_score(ns)
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        # Prevent a second error when Python flushes a closed output pipe at exit.
        with open(os.devnull, "w") as sink:
            os.dup2(sink.fileno(), sys.stdout.fileno())
        return 1
    except Exception:  # noqa: BLE001 — public CLI boundary; never expose raw internal exceptions
        from appsec_analyzer.terminal import report_hint

        print(
            "appsec-analyzer: error: Security score could not finish. "
            "Retry the command; if it persists, check the Analyzer installation and report the failing stage.\n"
            f"Report bug: {report_hint()}",
            file=sys.stderr,
        )
        return 1


def _run_score(ns: argparse.Namespace) -> int:
    from appsec_analyzer.score.progress import ScoreProgress

    with ScoreProgress(repository=ns.repo) as progress:
        try:
            _engine_imports()
            from renderers.term_style import Style

            from appsec_analyzer.score.render import render_text
            from appsec_analyzer.score.service import ScoreError, score_repository
        except (ImportError, OSError, RuntimeError):
            progress.finish("failed")
            print(
                "appsec-analyzer: error: Security score runtime resources are unavailable. "
                "Check or reinstall Analyzer in the active Python environment.",
                file=sys.stderr,
            )
            return 1

        try:
            result = score_repository(ns.repo, progress=progress)
        except ScoreError as exc:
            progress.finish("failed")
            print(f"appsec-analyzer: error: {exc}", file=sys.stderr)
            return 1
        if ns.json:
            output = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        elif ns.yaml:
            output = yaml.safe_dump(result, sort_keys=False, allow_unicode=False)
        else:
            output = (
                render_text(
                    result,
                    style=Style.for_stream(sys.stdout),
                    width=shutil.get_terminal_size(fallback=(88, 24)).columns,
                )
                + "\n"
            )
        progress.finish(result["verdict"])
    print(output, end="", flush=True)
    return {"scored": 0, "undetermined": 2, "incomplete": 1}[result["verdict"]]


def _distribution(ns: argparse.Namespace) -> int:
    from appsec_analyzer.distribution import diverged, init, update_engine

    if ns.distribution_action == "init":
        created = init(ns.name, ns.target or f"{ns.name}-appsec")
        print(f"Created {created}. Replace the sample content, then build and test it as described in the guide.")
        return 0
    changes = update_engine(ns.repo)
    for change in changes:
        print(f"{change['file']}: {change['pin']} {change['old']} -> {change['new']}")
    if diverged(changes):
        print("The files named different engine versions before this update; they now agree.", file=sys.stderr)
    print("Rebuild both wheels and test them before approving the release.")
    return 0


def _require_report_tools(ns: argparse.Namespace) -> None:
    """Stop before any model call when a report this run writes cannot be converted (REQ-014).

    The HTML report is converted in Python and needs no program (decision RE-1). The PDF needs
    WeasyPrint; one that is found but does not start stops the run too. The Mermaid CLI stays
    optional: the built-in renderer draws without it.
    """
    if not getattr(ns, "pdf", False):
        return
    from exporters.export_pdf import INSTALL_HINTS, check_tool, probe_runs

    if not check_tool("weasyprint"):
        state = "is not installed"
    elif not (runs := probe_runs("weasyprint"))[0]:
        state = f"is installed but does not start ({runs[1]})"
    else:
        return
    advice = "To run without it, drop --pdf."
    if getattr(ns, "resume", None):
        advice += " A report left out now can be created later with appsec-analyzer export, without model calls."
    raise ValueError(
        "\n".join(
            [
                "the run stopped before any model call.",
                f"The PDF report needs weasyprint, which {state}.",
                f"  Install: {INSTALL_HINTS['weasyprint']}",
                advice,
            ]
        )
    )


def _validate_deployment(ns: argparse.Namespace) -> None:
    """REQ-053: --expected-exposure needs --base-url, and --base-url names a URL the check may contact."""
    from appsec_analyzer.https_check.target import validate_options

    validate_options(getattr(ns, "base_url", None), getattr(ns, "expected_exposure", None))


def _check_https(ns: argparse.Namespace) -> int:
    from appsec_analyzer.https_check.service import check, render_text, route_text
    from appsec_analyzer.https_check.target import TargetError, parse_target
    from appsec_analyzer.https_check.transport import plan_route

    try:
        target = parse_target(ns.base_url)
    except TargetError as exc:
        raise ValueError(f"--base-url: {exc}") from None
    print(
        f"Sending one anonymous GET to {target.display} {route_text(plan_route(target).public())}. "
        "No model is used, and no source code or credentials are sent.",
        file=sys.stderr,
    )
    document = check(ns.base_url, ns.expected_exposure)
    if ns.json:
        print(json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True))
    else:
        print(render_text(document, width=shutil.get_terminal_size(fallback=(88, 24)).columns))
    return 0 if document["outcome"] == "completed" else 1


def _platform_settings(ns: argparse.Namespace) -> int:
    from appsec_analyzer.platform_settings.render import render_text
    from appsec_analyzer.platform_settings.service import PlatformSettingsError, check_platform_settings
    from appsec_analyzer.platform_settings.source import SourceError, parse_repository

    token = None
    if ns.token_env:
        token = os.environ.get(ns.token_env, "").strip()
        if not token:
            raise ValueError(f"--token-env {ns.token_env} names an unset or empty environment variable")
    try:
        repo = parse_repository(ns.url)
    except SourceError as exc:
        raise ValueError(str(exc)) from None
    access = "with your read-only token" if token else "anonymously (public data only)"
    print(
        f"Sending read requests to {repo.host} {access}. No model is used and no source code is sent.",
        file=sys.stderr,
    )
    try:
        result = check_platform_settings(ns.url, token)
    except PlatformSettingsError as exc:
        print(f"appsec-analyzer: error: {exc}", file=sys.stderr)
        return 1
    if ns.json:
        print(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=True))
    elif ns.yaml:
        print(yaml.safe_dump(result, sort_keys=False, allow_unicode=False), end="")
    else:
        print(render_text(result))
    return 0


def _scan_local(ns: argparse.Namespace) -> int:
    from appsec_analyzer.scanners.service import scan_local

    result = scan_local(ns.repo, output=ns.output, depth=ns.assessment_depth, trust_mode=ns.trust_mode)
    payload = json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
    if ns.output:
        _write_result(Path(ns.output), payload)
    if ns.json:
        sys.stdout.write(payload)
    else:
        sys.stdout.write(_scan_summary(result, output=ns.output))
    return 0


def _scan_summary(result: dict, *, output: str | None) -> str:
    lines = ["Deterministic scan completed."]
    for repository in result["repositories"]:
        findings = repository["findings"]
        lines.extend(
            [
                f"\nRepository: {_terminal_field(repository['label'])}",
                f"Files scanned: {repository['captured_files']}; excluded: {len(repository['excluded_files'])}",
                f"Scanner findings: {len(findings)} (unverified)",
            ]
        )
        unparsed = repository.get("unparsed_config_files")
        if unparsed:
            shown = ", ".join(_terminal_field(path) for path in unparsed["files"])
            lines.append(
                f"Configuration files not parsed, so their resource checks did not run: {unparsed['file_count']} ({shown})"
            )
        for record in findings:
            finding = record["finding"]
            severity = _terminal_field(finding.get("severity", "Unknown"))
            path = _terminal_field(finding.get("file", ""))
            line = finding.get("line")
            location = f"{path}:{line}" if type(line) is int else path
            title = _terminal_field(finding.get("title", finding.get("check_id", "Finding")))
            lines.append(f"  {severity}: {location}: {title}")
        lines.extend(_compromise_lines(repository.get("compromise_signs"), repository.get("compromise_notes") or []))
    if output:
        lines.append(f"\nComplete JSON result: {_terminal_field(Path(output) / 'scan-result.json')}")
    lines.extend(
        [
            "\nFull assessment was not run.",
            "For the full assessment: appsec-analyzer assess --repo PATH --budget USD",
        ]
    )
    return "\n".join(lines) + "\n"


def _compromise_lines(signs: list[dict] | None, notes: list[dict]) -> list[str]:
    """The signs of a compromised repository (REQ-058); a result without a hit names what was searched for."""
    if signs is None:
        return []
    names = {
        "hidden-text": "Invisible characters that can carry hidden code",
        "decoded-code": "Encoded text is decoded and executed",
        "workflow-secrets": "Workflow hands over all secrets at once",
        "automatic-start": "Command starts when the project is opened (note; often legitimate)",
        "other-package": "Lockfile loads another package under this name",
        "other-checksum": "Lockfiles record different checksums for the same version",
        "unencrypted-download": "Dependency is loaded over an unencrypted connection",
        "direct-source": "Dependency comes from Git or a web address (note; often intended)",
        "missing-checksum": "Lockfile entry has no checksum (note)",
    }
    heading = (
        f"Signs of a compromise: {len(signs)} to check; each can have a legitimate reason"
        if signs
        else "Signs of a compromise: none found (hidden characters, encoded code that is executed, workflows that hand "
        "over all secrets, automatic start commands, altered lockfile entries). This does not show that the repository "
        "is clean."
    )
    lines = [heading]
    for row in [*signs, *notes]:
        package = f" ({_terminal_field(row['package'])})" if row.get("package") else ""
        more = f" and {row['packages'] - 1} more" if row.get("packages", 1) > 1 else ""
        lines.append(f"  {_terminal_field(row['file'])}:{row['line']}: {names[row['sign']]}{package}{more}")
    return lines


def _write_result(directory: Path, payload: str) -> None:
    """Claim the result name atomically; never overwrite another run or user file."""
    from appsec_analyzer.artifacts import publish_exclusive

    try:
        publish_exclusive(directory / "scan-result.json", payload.encode("utf-8"))
    except FileExistsError:
        raise ValueError("scan result already exists or is being written; select a fresh --output directory") from None


def _assessment_host(ns: argparse.Namespace) -> str:
    """Resolve operator options before host preflight or source retrieval."""
    if getattr(ns, "run_profile", None):
        host = ns.run_profile["adapter"]
        if ns.host is not None and ns.host != host:
            raise ValueError("selected profile conflicts with --host")
        return host
    if ns.profile in _PROFILE_HOSTS:
        host = _PROFILE_HOSTS[ns.profile]
        if ns.host is not None and ns.host != host:
            raise ValueError(f"--profile {ns.profile} conflicts with --host {ns.host}")
        return host
    if ns.profile:
        if ns.host != "openai":
            raise ValueError("legacy --profile codex-<depth> requires --host openai; use --profile codex")
        if ns.profile != f"codex-{ns.assessment_depth}":
            raise ValueError("legacy --profile must match --assessment-depth; use --profile codex")
    if ns.host is not None:
        return ns.host
    return _PROFILE_HOSTS["claude"]


def _asks_for_depth(ns: argparse.Namespace, profile: dict, explicit) -> bool:
    """REQ-002: ask only a person at a terminal, and only when no command-line option, profile, or run chose a depth."""
    if ns.command != "assess" or "assessment_depth" in explicit or ns.profile in _LEGACY_CODEX_PROFILES:
        return False
    origin = profile["origins"]["settings"]["assessment_depth"]
    if origin != "analyzer default" and not origin.startswith("builtin:"):
        return False
    if ns.resume or ns.interactive_launch or ns.launch_defaults or ns.non_interactive or ns.quiet:
        return False
    _engine_imports()
    from runtime.interactive_budget import can_prompt

    return can_prompt(non_interactive=ns.non_interactive, quiet=ns.quiet)


def _prepare_profile(ns: argparse.Namespace, default: str = "claude") -> None:
    if getattr(ns, "run_profile", None):
        return
    from appsec_analyzer.profiles import OUTPUTS, resolve_scan
    from appsec_analyzer.providers import selection as provider_selection

    selection = ns.profile
    model_prefix = provider_selection(ns.model) if ns.model else None
    if selection is None and ns.host is None and model_prefix:
        selection = model_prefix[0]
    if selection in _LEGACY_CODEX_PROFILES or (selection is None and ns.host):
        host = _assessment_host(ns)
        selection = {
            "openai": "codex",
            "claude-cli": "claude",
            "codex-cli": "codex-cli",
            "copilot-cli": "copilot-cli",
            "lite": "lite",
            "bedrock": "bedrock",
        }.get(host)
        if not selection:
            raise ValueError(f"{host} has no configured model/depth profile")
    if not selection:
        selection = default
    explicit = getattr(ns, "explicit", ())

    def resolve(depth):
        return resolve_scan(
            selection,
            depth=depth,
            budget=ns.hard_budget if "hard_budget" in explicit else None,
            max_parallel=ns.max_parallel,
            max_calls=ns.max_calls,
            outputs=ns.outputs,
            abuse_case_files=ns.abuse_case_file,
            repositories=ns.repo or [str(Path.cwd())],
            model_override=ns.model if model_prefix or selection in ("lite", "bedrock") else None,
        )

    profile = resolve(ns.assessment_depth if "assessment_depth" in explicit else None)
    if ns.command == "assess" and ns.resume and "assessment_depth" not in explicit:
        # REQ-016: a resumed run keeps its depth unless the command names another one.
        from appsec_analyzer.profiles import DEPTHS, saved_depth

        _engine_imports()
        from orchestrator.orchestration_controller import _default_output, _private_destination

        output = Path(ns.output).expanduser() if ns.output else Path(_default_output(ns.repo or [str(Path.cwd())]))
        if output.exists():
            output = Path(_private_destination(str(output)))
        depth = saved_depth({depth: resolve(depth) for depth in DEPTHS}, output)
        if depth is not None:
            profile = resolve(depth)
    if _asks_for_depth(ns, profile, explicit):
        from appsec_analyzer.depth_prompt import choose
        from appsec_analyzer.profiles import DEPTHS

        profile = resolve(choose({depth: resolve(depth) for depth in DEPTHS}))
    from appsec_analyzer.assessment_entry import apply_launch_defaults

    apply_launch_defaults(ns, profile, explicit)
    selected = set(profile["settings"]["outputs"]) | {"markdown", "yaml"}
    for output in OUTPUTS[2:]:
        if getattr(ns, output.replace("-", "_"), False):
            selected.add(output)
            profile["origins"]["settings"]["outputs"] = "CLI export flags"
    # REQ-014: the run writes the HTML report unless it is switched off for this run. Without html in
    # the profile, --no-html leaves the settings as they were, so an earlier run still resumes with it.
    if getattr(ns, "no_html", False):
        if "html" in selected:
            selected.discard("html")
            profile["origins"]["settings"]["outputs"] = "CLI export flags"
    else:
        selected.add("html")
    profile["settings"]["outputs"] = [item for item in OUTPUTS if item in selected]
    ns.assessment_depth = profile["settings"]["assessment_depth"]
    ns.hard_budget = profile["settings"]["budget"]
    ns.max_parallel = profile["settings"]["max_parallel"]
    test_cases = profile["settings"]["test_cases"]
    ns.test_cases = bool(test_cases)
    ns.test_case_aspects = tuple(test_cases["aspects"]) if isinstance(test_cases, dict) else ()
    ns.abuse_case_file = profile["settings"]["abuse_case_files"]
    for output in OUTPUTS[2:]:
        setattr(ns, output.replace("-", "_"), output in selected)
    ns.run_profile = profile


def _assess(ns: argparse.Namespace, *, verifiable: list[Path] | None = None, command: str = "appsec-analyzer") -> int:
    check_catalog_files(requirements_sources(ns.requirements), urls=True)
    _prepare_profile(ns)
    host = _assessment_host(ns)
    _engine_imports()
    api_profile = None
    if host == "openai":
        from appsec_analyzer.codex_profiles import CODEX_PROFILES
        from appsec_analyzer.profiles import api_profile as make_api_profile

        api_profile = (
            CODEX_PROFILES[ns.assessment_depth]
            if not ns.run_profile["files"]
            else make_api_profile(ns.run_profile["models"]["stride_analyzer"])
        )
        if ns.model and ns.model not in (
            api_profile.model,
            ns.run_profile["models"]["stride_analyzer"]["requested_model"],
        ):
            raise ValueError("--model differs from the selected OpenAI profile")
        if ns.reasoning_model or any(getattr(ns, f"{role}_model") for role in ("stride", "triage", "merger")):
            raise ValueError("Claude reasoning and role-model overrides cannot be used with the OpenAI profile")
        if ns.model:
            ns.model = api_profile.model
    elif host in ("codex-cli", "copilot-cli"):
        if ns.reasoning_model or any(getattr(ns, f"{role}_model") for role in ("stride", "triage", "merger")):
            raise ValueError("use a model profile for CLI subscription role overrides")
        selected = ns.run_profile["models"]["stride_analyzer"]
        if ns.model and ns.model not in (selected["model"], selected["requested_model"]):
            raise ValueError("--model differs from the selected CLI subscription profile")
        ns.model = selected["model"]
    elif host in ("lite", "bedrock"):
        from appsec_analyzer.api_hosts import ApiTransportError, credential
        from appsec_analyzer.profiles import api_profile as make_api_profile

        if ns.reasoning_model or any(getattr(ns, f"{role}_model") for role in ("stride", "triage", "merger")):
            raise ValueError("use a model profile for provider role and reasoning overrides")
        selected = ns.run_profile["models"]["stride_analyzer"]
        if ns.model and ns.model not in (selected["model"], selected["requested_model"]):
            raise ValueError("--model differs from the selected provider profile; use a provider-prefixed model")
        api_profile = make_api_profile(selected)
        ns.model = selected["model"]
        try:
            credential(api_profile)
        except ApiTransportError:
            raise ValueError(
                f"{api_profile.key_env} is required and must contain a valid external credential"
            ) from None
    elif host != "claude-cli":
        raise ValueError(f"{host} has no configured model/depth profile")
    if ns.keep_runtime_files and ns.output:
        output = Path(ns.output).absolute()
        # Claim a missing destination exclusively; one that exists, even if just
        # planted by another user, still has to pass the check below. A path
        # through a link or into a checkout is left to fail, not created.
        if output.resolve() == output and not any(
            os.path.lexists(parent / ".git") for parent in (output, *output.parents)
        ):
            try:
                output.mkdir(mode=0o700, parents=True)
            except OSError:
                pass
        try:
            info = output.stat()
            private = (
                output.resolve(strict=True) == output
                and stat.S_ISDIR(info.st_mode)
                and info.st_mode & 0o077 == 0
                and (not hasattr(os, "getuid") or info.st_uid == os.getuid())
            )
        except OSError:
            private = False
        if not private:
            raise ValueError(
                "--keep-runtime-files requires a private --output directory (mode 0700); "
                "a missing one is created only outside source checkouts"
            )
    if getattr(ns, "platform_token_env", None) and not os.environ.get(ns.platform_token_env, "").strip():
        raise ValueError(f"--platform-token-env {ns.platform_token_env} names an unset or empty environment variable")
    _validate_deployment(ns)
    _require_report_tools(ns)
    # The host-specific preflight runs only after resolving the selected profile.
    from orchestrator.orchestration_controller import assess_main
    from runtime.remote_repositories import checkout_arguments

    runtime = None
    if host == "claude-cli":
        from appsec_analyzer.hosts import claude_preflight

        claude_preflight()
    elif host == "codex-cli":
        from appsec_analyzer.codex_cli import preflight

        runtime = preflight(repositories=ns.repo or [str(Path.cwd())])
        ns.run_profile["cli_version"] = runtime["version"]
    elif host == "copilot-cli":
        from appsec_analyzer.copilot_cli import preflight

        runtime = preflight(repositories=ns.repo or [str(Path.cwd())])
        ns.run_profile["cli_version"] = runtime["version"]
    if ns.launch_defaults and ns.output and ns.progress_file is None:
        from appsec_analyzer.assessment_entry import progress_path

        ns.progress_file = progress_path(ns.output)
    repositories = ns.repo or [str(Path.cwd())]
    if getattr(ns, "platform_token_env", None):
        from appsec_analyzer.platform_settings.source import platform_hosts

        if len(hosts := platform_hosts(repositories)) > 1:
            raise ValueError(
                f"--platform-token-env sends one token to one host, but this run selects {', '.join(hosts)}"
            )
    args = ["--repo", repositories[0]]
    for repo in repositories[1:]:
        args += ["--repo", repo]
    if host in ("codex-cli", "copilot-cli"):
        args += ["--max-calls", str(ns.run_profile["settings"]["max_calls"])]
    else:
        args += ["--hard-budget", str(ns.hard_budget)]
    args += [
        "--max-parallel",
        str(ns.max_parallel),
        "--assessment-depth",
        ns.assessment_depth,
        "--trust-mode",
        ns.trust_mode,
    ]
    for flag in (
        "output",
        "progress_file",
        "model",
        "reasoning_model",
        "project",
        "width",
        "pentest_format",
        "pentest_target",
        "org_profile",
        "preset",
        "stride_model",
        "triage_model",
        "merger_model",
        "max_duration",
        "fail_on",
        "evidence_verifier_cap",
        "context",
        "pause_after",
    ):
        if value := getattr(ns, flag):
            args += ["--" + flag.replace("_", "-"), str(value)]
    for source in requirements_sources(ns.requirements):
        args.append("--requirements")
        if source:
            args.append(source)
    if aspects := getattr(ns, "test_case_aspects", ()):
        args += ["--test-case-aspects", ",".join(aspects)]
    for path in ns.abuse_case_file:
        args.append(f"--abuse-case-file={path}")
    if ns.slug is not None:
        args.append("--slug")
        if ns.slug != "__auto__":
            args.append(ns.slug)
    for flag in (
        "resume",
        "rebuild",
        "quiet",
        "non_interactive",
        "verbose",
        "show_costs",
        "abuse_cases",
        "sarif",
        "threatdragon",
        "pdf",
        "html",
        "no_markdown",
        "pentest_tasks",
        "pentest_guide",
        "keep_runtime_files",
        "no_requirements",
        "skip_context",
        "no_qa",
        "ignore_legacy",
        "migrate_legacy",
        "no_org_profile",
        "test_cases",
    ):
        if getattr(ns, flag):
            args.append("--" + flag.replace("_", "-"))
    from appsec_analyzer.preflight import print_result
    from appsec_analyzer.preflight import run as run_preflight

    if ns.command == "preflight" and getattr(ns, "test_model", False):
        if host == "copilot-cli":
            if ns.max_calls != 1:
                raise ValueError("preflight --test-model with copilot-cli requires --max-calls 1")
        elif host == "codex-cli":
            if ns.max_calls is None:
                raise ValueError(
                    "preflight --test-model with a CLI subscription requires explicit --max-calls (one exchange)"
                )
        elif "hard_budget" not in getattr(ns, "explicit", ()) or ns.hard_budget < 0.01:
            raise ValueError("preflight --test-model requires an explicit --budget of at least USD 0.01")
    if getattr(ns, "skip_preflight", False):
        # Source admission, clone controls and the host CLI checks above still apply.
        result = None
        ns.preflight_checks = (
            ("⚠", "Checks", "skipped (--skip-preflight); access, provider and model errors show up later"),
        )
    else:
        result = run_preflight(ns, api_profile=api_profile, runtime=runtime)
    if ns.command == "preflight":
        print_result(result, as_json=ns.json)
        return 0

    if verifiable is not None:
        from appsec_analyzer.verify import start_check

        # Named at the start, so that a missing Verifier can be installed while the assessment runs.
        ns.preflight_checks = (*getattr(ns, "preflight_checks", ()), start_check(command=command))

    def report_clone(number, total, remote, commit):
        # Shown with the other start checks, after the repository rows.
        checks = tuple(getattr(ns, "preflight_checks", ()))
        at = sum(label.startswith(("Repo", "Checkout")) for _, label, _ in checks)
        label = "Checkout" if total == 1 else f"Checkout {number}/{total}"
        row = (
            "✓",
            label,
            f"commit {commit[:9]}, latest on the default branch; temporary {remote.scheme.upper()} clone",
        )
        ns.preflight_checks = (*checks[:at], row, *checks[at:])

    with checkout_arguments(args, on_clone=report_clone, default_output=True) as local_args:
        from appsec_analyzer.profiles import reject_source_paths

        if not ns.output and "--output" in local_args:
            # A Git URL without --output uses the directory of its remote (decision AS-1).
            ns.output = local_args[local_args.index("--output") + 1]

        reject_source_paths(
            ns.run_profile["files"], [local_args[i + 1] for i, arg in enumerate(local_args[:-1]) if arg == "--repo"]
        )
        from appsec_analyzer.assessment.request import AssessmentRequest

        request = AssessmentRequest.from_cli(ns, local_args)
        options = {"run_profile": ns.run_profile}
        if api_profile is not None:
            options["api_profile"] = api_profile
        if verifiable is not None:
            options["verifiable"] = verifiable
        return assess_main(request, **options)


# The most of the progress feed a `progress` call reads; the bound keeps the read finite.
PROGRESS_FEED_BYTES = 16 * 1024 * 1024


def _state(ns: argparse.Namespace) -> tuple[Path, dict]:
    _engine_imports()
    from runtime.assessment_state import STATE_NAME, _read_state, _real_directory

    output = Path(ns.output).absolute()
    _real_directory(output)
    if not os.path.lexists(output / STATE_NAME):
        raise ValueError("no assessment was found in this directory; select the output directory of an assessment")
    state = _read_state(output / STATE_NAME)
    if state["status"] == "running":
        from runtime import acquire_lock

        # A run that was killed cannot record its end; without a live lock it is no longer running.
        if acquire_lock._classify_lock(output / ".appsec-lock")[0] not in ("fresh", "hung"):
            state["status"] = "interrupted"
    return output, state


def _inspect(ns: argparse.Namespace) -> int:
    output, state = _state(ns)
    if ns.command == "status":
        document = {
            "interface_version": INTERFACE_VERSION,
            "kind": "assessment-status",
            "run_id": state["run_id"],
            "assessment_status": state["status"],
            "started_at": state["started_at"],
            "expires_at": state["expires_at"],
            "accounting": state["accounting"],
            "deliverables": sorted(state["deliverables"]),
        }
    elif ns.command == "progress":
        from runtime.assessment_state import PROGRESS_NAME

        feed = output / PROGRESS_NAME
        data = _bounded_file(feed, PROGRESS_FEED_BYTES) if os.path.lexists(feed) else b""
        if ns.after < 0:
            raise ValueError("progress cursor must be nonnegative")
        # Only complete lines count: the run may be writing the last one, or it ended while
        # writing it. The cursor then still points at that event for the next read.
        lines = data[: data.rfind(b"\n") + 1].splitlines()
        start = max(min(ns.after, len(lines)), len(lines) - 100)
        try:
            entries = [json.loads(line) for line in lines[start:]]
        except ValueError:
            raise ValueError("assessment progress contains an unreadable event") from None
        if any(not isinstance(row, dict) for row in entries):
            raise ValueError("assessment progress contains a non-object event")
        document = {
            "interface_version": INTERFACE_VERSION,
            "kind": "assessment-progress",
            "run_id": state["run_id"],
            "assessment_status": state["status"],
            "feed_available": bool(data),
            "events": entries,
            "next_offset": len(lines),
            "events_omitted": start > ns.after,
        }
    elif ns.command == "stop":
        from orchestrator.orchestration_controller import assess_stop

        action = assess_stop(output)
        document = {"interface_version": INTERFACE_VERSION, "kind": "assessment-stop", **action}
    else:
        from runtime.assessment_state import _deliverable

        if state["status"] != "complete":
            raise ValueError("assessment results are available only after completion")
        for name, expected in state["deliverables"].items():
            if _deliverable(output, name) != expected:
                raise ValueError("assessment deliverable no longer matches its recorded digest")
        document = {
            "interface_version": INTERFACE_VERSION,
            "kind": "assessment-results",
            "run_id": state["run_id"],
            "assessment_status": "complete",
            "deliverables": state["deliverables"],
        }
    print(json.dumps(document, sort_keys=True))
    return 0


def _analyst(ns: argparse.Namespace) -> int:
    _engine_imports()
    script = resource_root() / "scripts" / "appsec-analyst-cli"
    return runpy.run_path(str(script), run_name="appsec_analyzer.analyst")["main"](ns.args)


def _claude_budget_line(usd: float) -> str:
    """The USD limit of a Claude CLI command; a subscription counts usage at API prices."""
    from appsec_analyzer.assessment.console import usd_at_api_prices

    unit = " of subscription usage at API prices" if usd_at_api_prices("claude-cli") else ""
    return f"Model budget limit: USD {usd:g}{unit}"


MAX_REQUIREMENTS_SOURCES = 8


def requirements_sources(values: list[str] | None) -> list[str]:
    """The ``--requirements`` sources in the order given; refuse a combination the engine cannot read.

    A bare ``--requirements`` selects the configured source and stands alone.
    """
    sources = list(values or [])
    if len(sources) > 1 and "" in sources:
        raise ValueError("--requirements without a source selects the configured catalog and cannot be combined")
    if len(sources) > MAX_REQUIREMENTS_SOURCES:
        raise ValueError(f"--requirements accepts at most {MAX_REQUIREMENTS_SOURCES} catalogs, not {len(sources)}")
    return sources


def check_catalog_files(sources: list[str], *, urls: bool) -> None:
    """Name a catalog file that cannot be read before the run starts; the loader checks it again."""
    for source in sources:
        if not source:
            continue
        if re.match(r"^https?://", source, re.IGNORECASE):
            if urls:
                continue
            raise ValueError(f"--requirements {source}: this command reads local catalog files only")
        local = source[7:] if source.lower().startswith("file://") else source
        path = Path(local).expanduser()
        if not path.is_file() or not os.access(path, os.R_OK):
            reason = "is not a file" if path.exists() else "does not exist"
            raise ValueError(f"--requirements {source}: the catalog {reason} or cannot be read")


def _audit(ns: argparse.Namespace) -> int:
    _engine_imports()
    from runtime.analyst_host import HostCancelled, TransportError
    from runtime.remote_repositories import checkout_arguments

    from appsec_analyzer.hosts import claude_preflight
    from appsec_analyzer.requirements_audit import audit_repository

    if not ns.demo:
        check_catalog_files(requirements_sources(ns.requirements), urls=False)
    claude_preflight()
    catalog = (
        [resource_root() / "examples/appsec-requirements-example.yaml"]
        if ns.demo
        else [Path(source) for source in requirements_sources(ns.requirements)]
    )
    print(
        "Requirements audit sends selected masked source excerpts, the file inventory and selected catalog "
        "requirements to Claude CLI. Git retrieval is separate. Provider retention is not verified.",
        file=sys.stderr,
    )
    try:
        with checkout_arguments(["--repo", ns.repo, "--output", ns.output]) as local:
            code, result = audit_repository(
                repo=local[1],
                output=ns.output,
                catalog_path=catalog,
                model=ns.model,
                hard_budget=ns.hard_budget,
                category_filter=ns.category,
                demo=ns.demo,
                gate=ns.gate,
                gate_on=ns.gate_on,
                priority_floor=ns.priority_floor,
                write_md=ns.md,
            )
    except (HostCancelled, TransportError) as exc:
        raise ValueError(f"requirements audit stopped: {getattr(exc, 'reason', 'interrupted')}") from None
    print(json.dumps(result, sort_keys=True))
    return code


def _authnz(ns: argparse.Namespace) -> int:
    _engine_imports()
    from runtime.analyst_host import HostCancelled, TransportError

    from appsec_analyzer.authnz_review import ReviewError, markdown, review_repository
    from appsec_analyzer.hosts import claude_preflight

    print(_claude_budget_line(ns.hard_budget), file=sys.stderr)
    print(
        "AuthNZ review sends masked scanner evidence and optional catalog context to Claude CLI. "
        "It performs no dynamic penetration test.",
        file=sys.stderr,
    )
    try:
        claude_preflight()
        code, result = review_repository(
            repo=ns.repo,
            output=ns.output,
            save=ns.save or ns.outputs is not None,
            model=ns.model,
            hard_budget=ns.hard_budget,
            requirements_path=Path(ns.requirements) if ns.requirements else None,
            outputs=tuple(ns.outputs) if ns.outputs else ("markdown", "json", "yaml"),
            pentest_tasks=ns.pentest_tasks,
            pentest_format=ns.pentest_format,
            pentest_output_format=ns.pentest_output_format,
            pentest_target=ns.pentest_target,
            gate=ns.gate,
            progress=lambda message: print(f"authnz-review: {message}", file=sys.stderr),
        )
        body = (
            json.dumps(result, indent=2) + "\n"
            if ns.json
            else (yaml.safe_dump(result, sort_keys=False, allow_unicode=True) if ns.yaml else markdown(result))
        )
        print(body, end="")
        return code
    except KeyboardInterrupt:
        print("authnz-review: cancelled; no completed review was reported", file=sys.stderr)
        return 130
    except (HostCancelled, TransportError) as exc:
        reason = getattr(exc, "reason", "time_limit")
        if reason not in ("time_limit", "authentication_failed", "rate_limit", "billing_error", "host_arguments"):
            reason = "host_failure"
        print(
            f"authnz-review: stopped ({reason}); select a fresh output and retry",
            file=sys.stderr,
        )
        return 2
    except ReviewError as exc:
        print(f"authnz-review: {exc}", file=sys.stderr)
        return 2
    except (OSError, RuntimeError, ValueError):
        print(
            "authnz-review: review or export failed; check source admission, private empty output, "
            "catalog, host and budget; select a fresh output and retry",
            file=sys.stderr,
        )
        return 2


def _is_git_url(value: str) -> bool:
    """Whether the first argument is meant as a Git URL; `assess` then checks it and explains what is wrong."""
    host, separator, _ = value.partition(":")
    return "://" in value or bool(separator and re.fullmatch(r"[\w.-]+@[\w.-]+|[\w-]+(\.[\w-]+)+", host))


def _with_command(argv: list[str], parser: argparse.ArgumentParser) -> list[str]:
    """A repository in place of the command starts `assess` for it (REQ-068)."""
    commands = next(action for action in parser._actions if action.dest == "command").choices
    if not argv or argv[0].startswith("-") or argv[0] in commands:
        return argv
    return ["assess", "--repo", *argv] if _is_git_url(argv[0]) or Path(argv[0]).is_dir() else argv


def main(argv: list[str] | None = None, *, organization=None) -> int:
    parser = _parser(organization=organization)
    argv = _with_command(sys.argv[1:] if argv is None else list(argv), parser)
    if argv[:1] == ["verify"]:
        ns = argparse.Namespace(command="verify", arguments=argv[1:])
    else:
        ns = parser.parse_args(argv)
    if ns.command == "preflight":
        # Share assessment defaults and profile resolution without accepting assessment-only options.
        supplied = {key: value for key, value in vars(ns).items() if value is not None}
        ns = _parser(organization=organization).parse_args(["assess"])
        vars(ns).update(supplied)
    _use_git_token_variable(ns)
    try:
        _use_claude_token_variable(ns)
        if ns.command is None:
            # Same layout as an unknown command: the overview first, the error last so it stays visible.
            print(f"{parser.format_help()}\n{parser.prog}: error: no command given", file=sys.stderr)
            return 2
        if ns.command == "verify":
            from appsec_analyzer.verify import run as verify

            return verify(ns.arguments, command=parser.prog)
        if ns.command == "assessment-entry":
            from appsec_analyzer.assessment_entry import run

            try:
                return run(ns)
            except (OSError, RuntimeError, ValueError):
                raise ValueError(
                    "assessment preparation refused: check source, private output and live ownership"
                ) from None
        if ns.command == "query":
            from appsec_analyzer.review_context import read_context

            if ns.identifier and any((ns.grep, ns.severity, ns.component, ns.summary)):
                raise ValueError("--id cannot be combined with filters or --summary")
            if ns.summary:
                if any((ns.grep, ns.severity, ns.component)):
                    raise ValueError("--summary cannot be combined with filters")
                _engine_imports()
                from renderers.summarize_threat_model import build_summary, render_text
                from shared.assessment_sources import is_portable_model, labelled_model

                from appsec_analyzer.saved_assessment import load_assessment

                path = Path(ns.output).absolute()
                _, _, files, stem = load_assessment(path)
                model = yaml.safe_load(files[stem + ".yaml"])
                if is_portable_model(model):
                    model = labelled_model(model)
                print(
                    render_text(
                        build_summary(model, path),
                        None,
                        False,
                        next_steps=[
                            "Questions: use query --output <assessment-directory> with the relevant finding or filter.",
                            "Re-export: use export --assessment <assessment-directory> --output <new-directory> --formats <formats>.",
                        ],
                    )
                )
            else:
                print(
                    json.dumps(
                        read_context(
                            ns.output,
                            identifier=ns.identifier,
                            grep=ns.grep,
                            severity=ns.severity,
                            component=ns.component,
                        ),
                        ensure_ascii=True,
                    )
                )
            return 0
        if ns.command == "organization-config":
            from appsec_analyzer.organization import config_command

            return config_command(ns)
        if ns.command == "distribution":
            return _distribution(ns)
        if organization is not None:
            if ns.command == "organization":
                document = organization.describe()
                if ns.action == "validate":
                    document["valid"] = True
                print(json.dumps(document, indent=2, sort_keys=True))
                return 0
            if ns.command in ("assess", "preflight"):
                organization.apply(ns)
        if ns.command == "profiles":
            from appsec_analyzer.profiles import DEPTHS, list_profiles, resolve_scan

            if ns.profile_action == "list":
                document = {"profiles": list_profiles()}
            else:
                document = resolve_scan(
                    ns.selection,
                    depth=ns.assessment_depth,
                    budget=ns.budget,
                    max_calls=ns.max_calls,
                    outputs=ns.outputs,
                    max_parallel=ns.max_parallel,
                    model_override=ns.model,
                )
                if ns.profile_action == "validate":
                    depths = [ns.assessment_depth] if ns.assessment_depth else list(DEPTHS)
                    for depth in depths:
                        resolve_scan(
                            ns.selection,
                            depth=depth,
                            budget=ns.budget,
                            max_calls=ns.max_calls,
                            outputs=ns.outputs,
                            max_parallel=ns.max_parallel,
                            model_override=ns.model,
                        )
                    document = {
                        "valid": True,
                        "name": document["name"],
                        "assessment_depths": depths,
                    }
            print(json.dumps(document, indent=2, sort_keys=True))
            return 0
        if ns.command == "assess" and ns.no_markdown and ns.no_html:
            # REQ-014: every run keeps a readable report.
            raise ValueError("--no-markdown needs the HTML report; drop --no-html or --no-markdown")
        if ns.command == "assess" and ns.non_interactive and not (ns.repo and (ns.profile or ns.host)):
            raise ValueError("assess --non-interactive requires --repo and an explicit --profile (or legacy --host)")
        if ns.command == "assess" and not ns.repo:
            # An assessment makes model calls; it never falls back to the current directory silently.
            command = organization.command if organization else "appsec-analyzer"
            raise ValueError(
                "assess needs --repo: name the repository to assess.\n"
                f"  Local checkout:     {command} assess --repo /path/to/project\n"
                f"  Current directory:  {command} assess --repo .\n"
                f"  Remote repository:  {command} assess --repo https://github.com/your-org/your-project.git\n"
                f"  Own results folder: {command} assess --repo . --output ~/assessments/project\n"
                "Local Git checkouts and Git URLs default to the application's private user-data directory.\n"
                f"All options: {command} assess --help"
            )
        if ns.command in ("assess", "preflight"):
            from appsec_analyzer.profiles import default_scan

            # Preflight checks the profile the assessment would use.
            _prepare_profile(ns, default_scan())
        if ns.command == "audit-requirements":
            print(_claude_budget_line(ns.hard_budget), file=sys.stderr)
        if ns.command == "update":
            from appsec_analyzer.update import update_installation

            return update_installation()
        if ns.command == "version":
            version = {"engine_version": ENGINE_VERSION, "interface_version": INTERFACE_VERSION}
            if organization is not None:
                version["organization"] = organization.identity
            print(json.dumps(version))
            return 0
        if ns.command == "capabilities":
            print(json.dumps(_capabilities(), sort_keys=True))
            return 0
        if ns.command == "scan-sources":
            with _sigterm_as_interrupt():
                return _scan(ns)
        if ns.command == "score":
            with _sigterm_as_interrupt():
                return _score(ns)
        if ns.command == "abuse-cases":
            _engine_imports()
            from model.resolve_abuse_cases import main as abuse_cases

            selection = ["--show", ns.case_id] if ns.case_id else ["--list"]
            profile = ["--org-profile", ns.org_profile] if ns.org_profile else []
            return abuse_cases(
                [*selection, "--repo-root", str(Path(ns.repo).resolve()), *profile]
                + (["--no-org-profile"] if ns.no_org_profile else [])
            )
        if ns.command == "platform-settings":
            return _platform_settings(ns)
        if ns.command == "check-https":
            return _check_https(ns)
        if ns.command == "repo-profile":
            _engine_imports()
            from analyzers.repo_profile import main as repo_profile

            return repo_profile(["--repo", ns.repo, *(["--json"] if ns.json else [])])
        if ns.command in ("assess", "preflight"):
            if ns.command == "assess":
                from appsec_analyzer.verify import can_offer, offer

                asks = not ns.skip_verify and can_offer(non_interactive=ns.non_interactive, quiet=ns.quiet)
                verifiable = [] if asks else None
            else:
                verifiable = None
            # The controller takes SIGTERM over while it runs; before and after, it unwinds like Ctrl-C.
            with _sigterm_as_interrupt():
                if not getattr(ns, "console_log", None):
                    code = _assess(ns, verifiable=verifiable, command=parser.prog)
                else:
                    from appsec_analyzer.assessment.console import console_log

                    with console_log(mode=ns.console_log):
                        code = _assess(ns, verifiable=verifiable, command=parser.prog)
            if verifiable:
                # After the run has released its lock, signals and console log.
                offer(verifiable[0], command=parser.prog)
            return code
        if ns.command in ("status", "progress", "stop", "results"):
            return _inspect(ns)
        if ns.command == "export":
            from appsec_analyzer.exports import export_assessment

            formats = list(ns.formats)
            for name in ("svg", "html", "pdf", "pentest-guide"):
                if getattr(ns, name.replace("-", "_")) and name not in formats:
                    formats.append(name)
            print(json.dumps(export_assessment(ns.assessment, ns.output, tuple(formats)), sort_keys=True))
            return 0
        if ns.command == "review":
            from appsec_analyzer.review import review_assessment

            return review_assessment(ns.assessment, assistant=ns.assistant, preview=ns.preview)
        if ns.command == "analyst":
            if ns.analyst_help:
                ns.args = ["--help"]
            return _analyst(ns)
        if ns.command == "analyze-threats":
            _engine_imports()
            from appsec_analyzer.analyze_threats.cli import run

            return run(ns)
        if ns.command == "audit-requirements":
            return _audit(ns)
        if ns.command == "authnz-review":
            return _authnz(ns)
        raise ValueError(f"{ns.command} is not implemented")
    except KeyboardInterrupt:
        print("appsec-analyzer: cancelled", file=sys.stderr)
        return 130
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"appsec-analyzer: error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - a defect ends the command with a message, not a traceback
        import traceback

        from appsec_analyzer.terminal import error_summary, report_hint

        print(
            f"appsec-analyzer: internal error: {error_summary(exc)}; this is a defect in appsec-analyzer\n"
            f"Report bug: {report_hint()}",
            file=sys.stderr,
        )
        if os.environ.get("APPSEC_PLUGIN_DEV") == "1":
            traceback.print_exception(exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
