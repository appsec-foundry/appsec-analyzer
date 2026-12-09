"""Offline checks with a stand-in for the public Analyzer CLI."""

import contextlib
import io
import json
import os
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from actions import Analyzer, Run
from runner import Outcome, WorkflowError
from verification import VerifierReport

EXAMPLE = Path(__file__).with_name("workflow.py")

FAKE_ANALYZER = """
import json
import os
import sys
from pathlib import Path

args = sys.argv[1:]
with open(os.environ['TRACE'], 'a', encoding='utf-8') as trace:
    trace.write(json.dumps(args) + '\\n')
command = args[0]
if command == 'review':
    assert args[2:] == ['--with', 'claude']
    sys.exit(0)
output = Path(args[args.index('--output') + 1])
marker = output / 'fake-assessment-state'
if command == 'assess':
    output.mkdir(mode=0o700, exist_ok=True)
    if os.environ.get('PAUSE') and not marker.exists():
        marker.write_text('interrupted')
        (output / 'console.log').write_text('Provider temporarily unavailable')
        sys.exit(3)
    marker.write_text('complete')
    (output / 'appsec-assessment.yaml').write_text('findings: []')
    sys.exit(int(os.environ.get('ASSESS_EXIT', '0')))
if not marker.exists():
    sys.exit(2)
state = marker.read_text()
if command == 'query':
    print(json.dumps({'findings': [{'id': 'F-001', 'raw_id': 'T-001'}]}))
    sys.exit(0)
if command == 'results' and (state != 'complete' or os.environ.get('CORRUPT')):
    sys.exit(2)
changed = output / 'fake-digest'
digest = changed.read_text() if changed.exists() else 'a' * 64
print(json.dumps({'assessment_status': state, 'deliverables': {'appsec-assessment.yaml': digest}}))
"""

FAKE_VERIFIER = """
import json
import os
import sys
import urllib.request
from pathlib import Path

args = sys.argv[1:]
url = args[args.index('--url') + 1] if '--url' in args else None
answered = False
if url:
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        opener.open(url, timeout=2).close()
        answered = True
    except OSError:
        pass
with open(os.environ['TRACE'], 'a', encoding='utf-8') as trace:
    trace.write(json.dumps(['verifier', *args, f'answered={answered}']) + '\\n')
if args[0] == 'export':
    Path(args[args.index('--output') + 1]).write_text(json.dumps({
        'meta': {'schema_version': 1, 'source_assessment_sha256': 'a' * 64,
                 'target': {'base_url': url or 'http://127.0.0.1', 'build_match': 'match'}},
        'annotations': [{'finding_id': 'T-001', 'verdict': 'confirmed'}],
    }))
    sys.exit(0)
if os.environ.get('VERIFY_EXIT') == '2':
    sys.exit(2)
output = Path(args[args.index('--output') + 1])
output.mkdir(mode=0o700, exist_ok=True)
(output / 'verification.yaml').write_text('results: []')
sys.exit(int(os.environ.get('VERIFY_EXIT', '0')))
"""


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def answers(port):
    with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), timeout=1):
        return True
    return False


class WorkflowTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        analyzer = self.root / "appsec-analyzer"
        analyzer.write_text(f"#!{sys.executable}\n{FAKE_ANALYZER}", encoding="utf-8")
        analyzer.chmod(0o700)
        verifier = self.root / "appsec-verifier"
        verifier.write_text(f"#!{sys.executable}\n{FAKE_VERIFIER}", encoding="utf-8")
        verifier.chmod(0o700)
        self.trace = self.root / "trace.jsonl"
        self.output = self.root / "runs"
        self.environment = dict(os.environ, PATH=str(self.root), TRACE=str(self.trace))

    def launch(self, *args, answers="", **environment):
        return subprocess.run(
            [sys.executable, str(EXAMPLE), *args],
            input=answers,
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
            env=self.environment | environment,
        )

    def new(self, *args, **kwargs):
        return self.launch(
            "service-api",
            "--output-root",
            str(self.output),
            "--repo",
            "https://example.org/team/api.git",
            *args,
            **kwargs,
        )

    def calls(self, command):
        if not self.trace.exists():
            return []
        return [call for line in self.trace.read_text().splitlines() if (call := json.loads(line))[0] == command]

    def run_dir(self):
        (directory,) = (self.output / "service-api").iterdir()
        return directory

    def verifier_export(
        self, *, digest="a" * 64, finding_id="T-001", base_url="https://staging.example.org/private-path"
    ):
        path = self.root / "analyzer-verification.json"
        path.write_text(
            json.dumps(
                {
                    "meta": {
                        "schema_version": 1,
                        "source_assessment_sha256": digest,
                        "target": {
                            "base_url": base_url,
                            "environment": "staging",
                            "build_match": "match",
                        },
                    },
                    "annotations": [
                        {"finding_id": finding_id, "verdict": "confirmed", "rationale": "omit-this-text"},
                        {"finding_id": "F-001", "verdict": "inconclusive", "retained": True},
                    ],
                }
            )
        )
        return path

    def test_import_passes_private_verifier_context_to_the_review_handoff(self):
        completed = self.new("--step", "assess", answers="y\n")
        self.assertEqual(completed.returncode, 0, (completed.stdout, completed.stderr))
        directory = self.run_dir()
        result = self.launch(
            "service-api",
            "--run",
            str(directory),
            "--verification-report",
            str(self.verifier_export()),
            "--step",
            "verifier-report",
            "--step",
            "review",
            answers="y\n",
        )
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        (context,) = directory.glob("review-evidence-*.json")
        self.assertEqual(stat.S_IMODE(context.stat().st_mode), 0o600)
        self.assertIn(f"Verifier context: {context}", result.stdout)
        self.assertIn("In Claude, enter /ticket-entwuerfe", result.stdout)
        self.assertEqual(self.calls("review"), [["review", str(directory / "assessment"), "--with", "claude"]])
        data = json.loads(context.read_text())
        self.assertEqual(
            data,
            {
                "schema_version": 1,
                "assessment_sha256": "a" * 64,
                "target": {"origin": "https://staging.example.org", "environment": "staging", "build_match": "match"},
                "annotations": [
                    {"finding_id": "F-001", "verdict": "confirmed", "tested_build_match": "match", "retained": False},
                    {
                        "finding_id": "F-001",
                        "verdict": "inconclusive",
                        "tested_build_match": "unknown",
                        "retained": True,
                    },
                ],
            },
        )
        self.assertEqual(list((directory / "assessment").glob("review-evidence-*.json")), [])
        skipped = self.launch("service-api", "--run", str(directory), "--step", "review", answers="y\n")
        self.assertEqual(skipped.returncode, 0)
        self.assertNotIn("Verifier context:", skipped.stdout)

    def test_foreign_unbound_or_invalid_reports_stop_before_review(self):
        result = self.new("--step", "assess", answers="y\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        directory = self.run_dir()
        for kwargs, message in (
            ({"digest": "b" * 64}, "checksum does not match"),
            ({"digest": None}, "checksum does not match"),
            ({"finding_id": "T-999"}, "finding outside this assessment"),
        ):
            with self.subTest(kwargs=kwargs):
                blocked = self.launch(
                    "service-api",
                    "--run",
                    str(directory),
                    "--verification-report",
                    str(self.verifier_export(**kwargs)),
                    "--step",
                    "verifier-report",
                    "--step",
                    "review",
                    answers="y\n",
                )
                self.assertEqual(blocked.returncode, 1, (blocked.stdout, blocked.stderr))
                self.assertIn(message, blocked.stdout)
        self.assertEqual(self.calls("review"), [])
        self.assertEqual(list(directory.glob("review-evidence-*.json")), [])

    def test_review_rechecks_the_publication_after_import(self):
        completed = self.new("--step", "assess", answers="y\n")
        self.assertEqual(completed.returncode, 0, (completed.stdout, completed.stderr))
        directory = self.run_dir()
        with mock.patch.dict(os.environ, self.environment), contextlib.redirect_stdout(io.StringIO()):
            report = VerifierReport(Analyzer(Run.open(directory, "service-api")), self.verifier_export())
            self.assertIs(report.import_report(), Outcome.DONE)
            (directory / "assessment" / "fake-digest").write_text("b" * 64)
            with self.assertRaisesRegex(WorkflowError, "Import its matching Verifier export"):
                report.review("/ticket-entwuerfe")
        self.assertEqual(self.calls("review"), [])

    def test_import_keeps_only_the_origin_of_the_tested_url(self):
        completed = self.new("--step", "assess", answers="y\n")
        self.assertEqual(completed.returncode, 0, (completed.stdout, completed.stderr))
        for base_url, origin in (
            ("http://localhost:3000/#/", "http://localhost:3000"),
            ("https://tester:fixture-secret@staging.example.org:8443/app?lang=de", "https://staging.example.org:8443"),
            ("http://[::1]:3000/", "http://[::1]:3000"),
            ("ftp://staging.example.org/", None),
            ("http://staging.example.org:99999/", None),
        ):
            with self.subTest(base_url=base_url):
                result = self.launch(
                    "service-api",
                    "--run",
                    str(self.run_dir()),
                    "--verification-report",
                    str(self.verifier_export(base_url=base_url)),
                    "--step",
                    "verifier-report",
                )
                self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
                context = Path(result.stdout.split("Review context: ", 1)[1].splitlines()[0]).read_text()
                self.assertEqual(json.loads(context)["target"].get("origin"), origin)
                self.assertNotIn("fixture-secret", context + result.stdout)

    def test_report_and_step_errors_stop_before_a_run_or_step_starts(self):
        export = self.verifier_export()
        for arguments, message in (
            (("--verification-report", str(export), "--step", "assess"), "--verification-report requires --run"),
            (("--step", "asses"), "invalid choice: 'asses'"),
        ):
            with self.subTest(arguments=arguments):
                result = self.new(*arguments, answers="y\n")
                self.assertEqual(result.returncode, 2)
                self.assertIn(message, result.stderr)
        self.assertFalse(self.output.exists())
        self.assertFalse(self.trace.exists())
        completed = self.new("--step", "assess", answers="y\n")
        self.assertEqual(completed.returncode, 0, (completed.stdout, completed.stderr))
        link = self.root / "linked-export.json"
        link.symlink_to(export)
        for report in (self.root / "missing.json", link):
            with self.subTest(report=report.name):
                result = self.launch(
                    "service-api",
                    "--run",
                    str(self.run_dir()),
                    "--verification-report",
                    str(report),
                    "--step",
                    "verifier-report",
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("Cannot open the Verifier export", result.stderr)
        self.assertEqual(self.calls("query"), [])

    def test_selected_but_unimported_report_can_be_skipped_explicitly(self):
        completed = self.new("--step", "assess", answers="y\n")
        self.assertEqual(completed.returncode, 0, (completed.stdout, completed.stderr))
        arguments = (
            "service-api",
            "--run",
            str(self.run_dir()),
            "--verification-report",
            str(self.verifier_export()),
            "--step",
            "review",
        )
        declined = self.launch(*arguments, answers="n\n")
        self.assertEqual(declined.returncode, 1)
        self.assertEqual(self.calls("review"), [])
        skipped = self.launch(*arguments, answers="y\ny\n")
        self.assertEqual(skipped.returncode, 0)
        self.assertIn("Continue to review without Verifier results?", skipped.stdout)
        self.assertNotIn("Verifier context:", skipped.stdout)
        self.assertEqual(len(self.calls("review")), 1)

    def test_orders_steps_and_reviews_the_exact_published_result_even_after_a_failing_gate(self):
        local_repo = self.root / "checkout with spaces"
        result = self.new(
            "--repo",
            str(local_repo),
            "--base-url",
            "https://staging.example.org",
            "--step",
            "assess",
            "--step",
            "review",
            answers="y\ny\n",
            ASSESS_EXIT="7",
        )
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        directory = self.run_dir()
        assessment = str(directory / "assessment")
        self.assertEqual(
            self.calls("assess"),
            [
                [
                    "assess",
                    "--output",
                    assessment,
                    "--profile",
                    "claude",
                    "--console-log",
                    "--repo",
                    "https://example.org/team/api.git",
                    "--repo",
                    str(local_repo),
                    "--assessment-depth",
                    "quick",
                    "--budget",
                    "8",
                ]
            ],
        )
        self.assertEqual(self.calls("review"), [["review", assessment, "--with", "claude"]])
        self.assertIn("Analyzer exit 7", result.stdout)
        self.assertIn("/ticket-entwuerfe", result.stdout)
        self.assertIn("Application URL for your reference", result.stdout)
        self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((directory / "run.json").stat().st_mode), 0o600)
        self.assertFalse((directory / "assessment" / "run.json").exists())

    def test_interrupted_chain_stops_and_resume_restores_saved_budget_and_directory(self):
        stopped = self.new(
            "--depth",
            "standard",
            "--budget",
            "10.5",
            "--step",
            "assess",
            "--step",
            "review",
            answers="y\n",
            PAUSE="yes",
        )
        self.assertEqual(stopped.returncode, 3, (stopped.stdout, stopped.stderr))
        self.assertIn("Analyzer console log", stopped.stdout)
        self.assertIn("Run assessment: Interrupted", stopped.stdout)
        self.assertEqual(self.calls("review"), [])
        directory = self.run_dir()
        resumed = self.launch(
            "service-api",
            "--run",
            str(directory),
            "--step",
            "assess",
            "--step",
            "review",
            answers="y\ny\n",
            PAUSE="yes",
        )
        self.assertEqual(resumed.returncode, 0, (resumed.stdout, resumed.stderr))
        before, after = self.calls("assess")
        # The Analyzer decides how an unfinished run goes on; a forced --resume fails once its time is used up.
        self.assertEqual(after, before)
        self.assertNotIn("--resume", after)
        self.assertEqual(after[-1], "10.5")
        self.assertEqual(self.calls("review"), [["review", str(directory / "assessment"), "--with", "claude"]])

    def test_declined_assessment_leaves_the_result_directory_unused(self):
        result = self.new("--step", "assess", "--step", "review", answers="n\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn("Run assessment: Skipped", result.stdout)
        self.assertEqual(self.calls("assess"), [])
        self.assertEqual(self.calls("review"), [])
        self.assertFalse((self.run_dir() / "assessment").exists())

    def test_corrupt_results_do_not_open_claude(self):
        finished = self.new("--step", "assess", answers="y\n")
        self.assertEqual(finished.returncode, 0)
        result = self.launch("service-api", "--run", str(self.run_dir()), "--step", "review", CORRUPT="yes")
        self.assertEqual(result.returncode, 1)
        self.assertIn("waiting for verified assessment results", result.stdout)
        self.assertEqual(self.calls("review"), [])

    def test_menu_updates_when_assessment_becomes_available(self):
        result = self.new(answers="1\ny\n0\n")
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        review_rows = [line for line in result.stdout.splitlines() if line.strip().startswith("3  Open Claude review")]
        self.assertEqual(len(review_rows), 2)
        verify_rows = [line for line in result.stdout.splitlines() if line.strip().startswith("2  Verify findings")]
        self.assertEqual(len(verify_rows), 2)
        self.assertIn("Waiting for results", verify_rows[0])
        self.assertIn("Needs --base-url", verify_rows[1])
        assess_rows = [line for line in result.stdout.splitlines() if line.strip().startswith("1  Run assessment")]
        self.assertEqual([row.split()[3] for row in assess_rows], ["Ready", "Complete"])
        self.assertIn("Waiting for results", review_rows[0])
        self.assertIn("Ready", review_rows[1])

    def test_unsafe_input_cannot_create_a_run_or_expose_url_credentials(self):
        for name, repo, extra in (
            ("../elsewhere", "./source", ()),
            ("service-api", "https://user:fixture-secret@example.org/team/api.git", ()),
            ("service-api", "./source", ("--base-url", "https://example.org/?token=fixture-secret")),
        ):
            with self.subTest(name=name, extra=len(extra)):
                result = self.launch(name, "--output-root", str(self.output), "--repo", repo, *extra)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn("fixture-secret", result.stdout + result.stderr)
                self.assertFalse(self.output.exists())
        self.assertFalse(self.trace.exists())

    def test_symbolic_link_to_saved_settings_is_rejected(self):
        result = self.new(answers="0\n")
        self.assertEqual(result.returncode, 0)
        directory = self.run_dir()
        real = directory / "original.json"
        (directory / "run.json").rename(real)
        (directory / "run.json").symlink_to(real)
        result = self.launch("service-api", "--run", str(directory), "--step", "assess", answers="y\n")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.calls("assess"), [])

    def verifier_calls(self):
        return [call[1:] for call in self.calls("verifier")]

    def test_one_call_assesses_starts_the_application_verifies_and_reviews(self):
        port = free_port()
        url = f"http://127.0.0.1:{port}"
        source = self.root / "shop-source"
        source.mkdir()
        result = self.new(
            "--base-url",
            url,
            "--start-target",
            f"{shlex.quote(sys.executable)} -m http.server {port} --bind 127.0.0.1",
            "--account",
            "jim@juice-sh.op",
            "--account",
            "bender@juice-sh.op=BENDER_PASS",
            "--source",
            str(source),
            "--step",
            "assess",
            "--step",
            "verify",
            "--step",
            "review",
            answers="y\ny\ny\n",
        )
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        directory = self.run_dir()
        run_check, export = self.verifier_calls()
        self.assertEqual(
            run_check,
            [
                str(directory / "assessment" / "appsec-assessment.yaml"),
                "--url",
                url,
                "--output",
                str(directory / "verification"),
                "--account",
                "jim@juice-sh.op",
                "--account",
                "bender@juice-sh.op=BENDER_PASS",
                "--source",
                str(source),
                "--annotate",
                "--console-log",
                "answered=True",
            ],
        )
        self.assertEqual(
            export[:5],
            [
                "export",
                "--verification",
                str(directory / "verification" / "verification.yaml"),
                "--output",
                str(directory / "analyzer-verification.json"),
            ],
        )
        # The application runs only for the Verifier and is stopped before the review.
        self.assertEqual(export[-1], "answered=False")
        self.assertFalse(answers(port))
        self.assertEqual(stat.S_IMODE((directory / "target.log").stat().st_mode), 0o600)
        (context,) = directory.glob("review-evidence-*.json")
        self.assertIn(f"Verifier context: {context}", result.stdout)
        self.assertEqual(json.loads(context.read_text())["annotations"][0]["verdict"], "confirmed")
        self.assertEqual(len(self.calls("review")), 1)

        again = self.launch("service-api", "--run", str(directory), "--step", "verify", answers="y\n")
        self.assertEqual(again.returncode, 0, (again.stdout, again.stderr))
        self.assertIn("Continue the earlier Verifier run?", again.stdout)
        self.assertEqual(self.verifier_calls()[2][-2], "--resume")

    def test_yes_answers_every_workflow_question_and_runs_the_verifier_without_questions(self):
        port = free_port()
        result = self.new(
            "--base-url",
            f"http://127.0.0.1:{port}",
            "--start-target",
            f"{shlex.quote(sys.executable)} -m http.server {port} --bind 127.0.0.1",
            "--account",
            "bender@juice-sh.op=BENDER_PASS",
            "--step",
            "assess",
            "--step",
            "verify",
            "--step",
            "review",
            "--yes",
        )
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertIn("Start this assessment? [y/N] y (--yes)", result.stdout)
        run_check = self.verifier_calls()[0]
        self.assertEqual(run_check[-5:-1], ["--non-interactive", "--yes", "--profile", "claude"])
        self.assertEqual(len(self.calls("review")), 1)

    def test_verify_uses_an_application_that_already_answers(self):
        port = free_port()
        server = subprocess.Popen(
            [sys.executable, "-m", "http.server", str(port), "--bind", "127.0.0.1"],
            cwd=self.root,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.addCleanup(server.wait)
        self.addCleanup(server.terminate)
        while not answers(port):
            self.assertIsNone(server.poll())
        result = self.new(
            "--base-url",
            f"http://127.0.0.1:{port}",
            "--start-target",
            f"{shlex.quote(sys.executable)} -c 'raise SystemExit(1)'",
            "--step",
            "assess",
            "--step",
            "verify",
            answers="y\ny\n",
        )
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertIn("already answers", result.stdout)
        self.assertFalse((self.run_dir() / "target.log").exists())
        self.assertTrue(answers(port))

    def test_verify_stops_before_the_verifier_when_it_cannot_run(self):
        cases = (
            ((), {}, "needs the application URL"),
            (
                (
                    "--base-url",
                    f"http://127.0.0.1:{free_port()}",
                    "--start-target",
                    f"{shlex.quote(sys.executable)} -c 'raise SystemExit(1)'",
                ),
                {},
                "stopped before it answered",
            ),
            (("--base-url", "http://127.0.0.1:9"), {"VERIFY_EXIT": "2"}, "without results to import (exit 2)"),
        )
        for arguments, environment, message in cases:
            with self.subTest(message=message):
                shutil.rmtree(self.output, ignore_errors=True)
                self.trace.unlink(missing_ok=True)
                result = self.new(
                    *arguments,
                    "--step",
                    "assess",
                    "--step",
                    "verify",
                    "--step",
                    "review",
                    answers="y\ny\ny\n",
                    **environment,
                )
                self.assertEqual(result.returncode, 1, (result.stdout, result.stderr))
                self.assertIn(message, result.stdout + result.stderr)
                self.assertEqual(self.calls("review"), [])
                if not environment:
                    self.assertEqual(self.verifier_calls(), [])

    def test_verifier_settings_belong_to_a_new_run(self):
        completed = self.new("--step", "assess", answers="y\n")
        self.assertEqual(completed.returncode, 0, (completed.stdout, completed.stderr))
        for arguments in (("--account", "jim"), ("--start-target", "true"), ("--source", ".")):
            with self.subTest(arguments=arguments):
                result = self.launch("service-api", "--run", str(self.run_dir()), *arguments, "--step", "verify")
                self.assertEqual(result.returncode, 2)
                self.assertIn("Verifier settings saved with the run", result.stderr)
        for arguments in (("--account", "jim smith"), ("--start-target", "docker run 'unclosed")):
            with self.subTest(arguments=arguments):
                result = self.launch("other", "--output-root", str(self.output), "--repo", "./src", *arguments)
                self.assertEqual(result.returncode, 2)
                self.assertFalse((self.output / "other").exists())
        self.assertEqual(self.verifier_calls(), [])

    def test_overview_explains_calls_and_lists_only_valid_saved_runs(self):
        home = self.root / "my home"
        runs = home / "assessments"
        result = self.launch(
            "service-api", "--output-root", str(runs), "--repo", "https://example.org/team/api.git", answers="0\n"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        (created,) = (runs / "service-api").iterdir()
        stamps = [f"2026120{day}-090000-run" for day in range(1, 8)]
        for stamp in stamps:
            shutil.copytree(created, created.with_name(stamp))
        shutil.rmtree(created)
        # Shared directories, runs of another test name and other files that look like runs stay hidden.
        shared = runs / "service-api" / "20261209-090000-shared"
        shutil.copytree(runs / "service-api" / stamps[0], shared)
        shared.chmod(0o755)
        (runs / "web-shop").mkdir(mode=0o700)
        shutil.copytree(runs / "service-api" / stamps[0], runs / "web-shop" / "20261209-090000-renamed")
        (runs / "DVWA").mkdir()
        (runs / "DVWA" / "20261209-090000-report.md").write_text("report")

        result = self.launch(HOME=str(home))
        self.assertEqual(result.returncode, 0, result.stderr)
        for text in ("New run:", "Saved run:", "verifier-report", "examples:", "--step assess --step review"):
            self.assertIn(text, result.stdout)
        listed = result.stdout.split("latest runs")[1].splitlines()[1:]
        expected = [str(runs / "service-api" / stamp) for stamp in reversed(stamps)][:5]
        self.assertEqual([shlex.split(line)[-1] for line in listed], expected)
        self.assertFalse(self.trace.exists())

        reopened = self.launch(*shlex.split(listed[0])[2:], answers="0\n")
        self.assertEqual(reopened.returncode, 0, reopened.stderr)
        self.assertIn(f"Run directory      {expected[0]}", reopened.stdout)

        incomplete = self.launch("--repo", "https://example.org/team/api.git")
        self.assertEqual(incomplete.returncode, 2)
        self.assertIn("Saved run:  python3 workflow.py NAME --run RUN_DIRECTORY", incomplete.stderr)


if __name__ == "__main__":
    unittest.main()
