"""Offline checks with a stand-in for the public Analyzer CLI."""

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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
    if os.environ.get('PAUSE') and '--resume' not in args:
        marker.write_text('interrupted')
        (output / 'console.log').write_text('Provider temporarily unavailable')
        sys.exit(3)
    marker.write_text('complete')
    sys.exit(int(os.environ.get('ASSESS_EXIT', '0')))
if not marker.exists():
    sys.exit(2)
state = marker.read_text()
if command == 'results' and (state != 'complete' or os.environ.get('CORRUPT')):
    sys.exit(2)
print(json.dumps({'assessment_status': state}))
"""


class WorkflowTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        analyzer = self.root / "appsec-analyzer"
        analyzer.write_text(f"#!{sys.executable}\n{FAKE_ANALYZER}", encoding="utf-8")
        analyzer.chmod(0o700)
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
        self.assertEqual(after, [*before, "--resume"])
        self.assertEqual(after[-2], "10.5")
        self.assertEqual(self.calls("review"), [["review", str(directory / "assessment"), "--with", "claude"]])

    def test_declined_assessment_leaves_the_result_directory_unused(self):
        result = self.new("--step", "assess", "--step", "review", answers="n\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn("assess: Skipped", result.stdout)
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
        review_rows = [line for line in result.stdout.splitlines() if line.strip().startswith("2  Open Claude review")]
        self.assertEqual(len(review_rows), 2)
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


if __name__ == "__main__":
    unittest.main()
