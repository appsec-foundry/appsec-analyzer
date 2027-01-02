"""Console output in the look of AppSec Analyzer: colour only on a terminal or
with FORCE_COLOR, never with NO_COLOR, and escape sequences only from the
Verifier itself, never from the assessment or the model (VER-005). With
--console-log the run's console output is also saved, owner-only and without
the status line. Offline: a fake transport and planner."""

from __future__ import annotations

import contextlib
import io
import os
import re
import stat
import sys
from types import SimpleNamespace

import pytest
import yaml

from appsec_verifier import cli, guided
from appsec_verifier.invocation import as_called, called_as
from appsec_verifier.preflight import Check, render
from appsec_verifier.progress import _CLEAR, _FRAME_OPEN, console_log
from appsec_verifier.term_style import Style, color_enabled, columns
from appsec_verifier.tools import httpx_transport

SGR = re.compile(r"\x1b\[[0-9;]*m")
HOSTILE = "\x1b]0;pwned\x07\x1b[2J"   # sets the window title, rings, clears the screen


class Tty(io.StringIO):
    def isatty(self):
        return True


@pytest.mark.parametrize(("env", "tty", "expected"), [
    ({}, True, True),
    ({}, False, False),
    ({"NO_COLOR": "1"}, True, False),
    ({"NO_COLOR": "1", "FORCE_COLOR": "1"}, True, False),
    ({"FORCE_COLOR": "1"}, False, True),
    ({"FORCE_COLOR": "0"}, False, False),
    ({"TERM": "dumb"}, True, False),
])
def test_colour_follows_no_color_force_color_and_the_terminal(env, tty, expected):
    assert color_enabled(Tty() if tty else io.StringIO(), env) is expected


def test_the_width_comes_from_the_terminal_of_stdout_or_stderr_else_the_analyzers_120(monkeypatch):
    """Without a terminal to ask, as behind `docker run` without `-t`, or in a CI log, the console assumes AppSec
    Analyzer's 120 columns: 80 leave the progress grid too narrow, and a log viewer breaks 140 a second time."""
    terminals: dict[int, int] = {}

    def size(fd):
        if fd in terminals:
            return os.terminal_size((terminals[fd], 24))
        raise OSError(25, "not a terminal")

    monkeypatch.delenv("COLUMNS", raising=False)
    monkeypatch.setattr(os, "get_terminal_size", size)
    assert columns() == 120
    terminals[sys.__stderr__.fileno()] = 97         # standard output redirected, the progress on the terminal
    assert columns() == 97
    terminals[sys.__stdout__.fileno()] = 131
    assert columns() == 131
    monkeypatch.setenv("COLUMNS", "88")
    assert columns() == 88


def test_truecolor_only_when_the_terminal_says_so():
    assert Style.for_stream(Tty(), {"COLORTERM": "truecolor"})("x", "ok") == "\x1b[38;2;143;209;158mx\x1b[0m"
    assert Style.for_stream(Tty(), {})("x", "ok") == "\x1b[32mx\x1b[0m"


@pytest.fixture
def assessment(tmp_path):
    threats = [
        {"id": "T-1", "cwe": "CWE-79", "severity": f"high{HOSTILE}", "title": "xss",
         "evidence": {"file": "a.ts", "line": 1}},
        {"id": "T-2", "cwe": "CWE-89", "severity": "critical", "title": "sqli",
         "evidence": {"file": "b.ts", "line": 2}},
    ]
    path = tmp_path / "assessment.yaml"
    path.write_text(yaml.safe_dump({"threats": threats}))
    return path


def _overview(path) -> str:
    """The first screen of the guided run."""
    _, plans, errors = cli._load_assessment(path)
    assert errors == []
    return guided.overview(path, plans)


def test_without_a_terminal_the_output_is_plain_with_analyzer_style_facts(assessment):
    out = _overview(assessment)
    assert "\x1b" not in out and "\x07" not in out
    assert out.startswith("▶ AppSec Verifier · assessment · ")
    assert "  Findings   : 2 runtime candidates of 2 · critical 1 · " in out


def test_force_color_colours_the_overview_but_strips_escapes_from_the_assessment(assessment, monkeypatch):
    monkeypatch.setenv("FORCE_COLOR", "1")
    out = _overview(assessment)
    assert SGR.search(out) and "appsec-verifier" in out                      # the logo
    assert "\x1b[31mcritical 1\x1b[0m" in out                                 # severity colour
    plain = SGR.sub("", out)
    assert "\x1b" not in plain and "\x07" not in plain and "high]0;pwned[2j 1" in plain


def test_no_color_wins_over_force_color(assessment, monkeypatch):
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.setenv("NO_COLOR", "1")
    assert "\x1b" not in _overview(assessment)


def test_the_verdicts_after_done_have_the_names_and_colours_of_the_results_above():
    """Run 162: the results showed a blocked finding in one colour and the Verdicts line after Done in another
    (VER-013). Both now name and colour every verdict alike."""
    summary = {"confirmed": 1, "shown_without_exploit": 0, "not_reproducible": 1, "blocked": 1, "inconclusive": 1,
               "not_attempted": 0}
    doc = {"meta": {"summary": summary}, "results": [
        {"finding_ref": {"id": f"T-{n}"}, "verdict": verdict}
        for n, verdict in enumerate(("confirmed", "not-reproducible", "blocked-by-control", "inconclusive"))]}
    paths = {"md": "r.md", "html": "r.html", "yaml": "r.yaml", "evidence": "/nonexistent-evidence"}
    st = Style(True)
    verdicts = "\n".join(cli._verify_summary(st, doc, paths, []))
    for verdict, n in (("confirmed", 1), ("not-reproducible", 1), ("blocked-by-control", 1), ("inconclusive", 1)):
        from appsec_verifier.verify.report import _VERDICT_LABEL

        label = f"{_VERDICT_LABEL[verdict]:<{len('not verified: blocked by a control')}}"
        assert f"{st(label, cli._VERDICT_MARK[verdict][1])}{st('  ', 'muted')}{n}\n" in verdicts, verdict
    assert st("not verified: blocked by a control", "muted") in verdicts


def test_the_coloured_summary_has_the_order_and_the_column_of_the_analyzers():
    flagged = {"technical_review": {"status": "needs-attention"}}
    doc = {"meta": {"model": "claude-sonnet-5-5"}, "results": [
        {"finding_ref": {"id": "T-1"}, "verdict": "confirmed", **flagged},
        {"finding_ref": {"id": "T-2"}, "verdict": "inconclusive", **flagged},
        *({"finding_ref": {"id": f"T-{n}"}, "verdict": "not-attempted", "eligibility": {"status": "dynamic"}}
          for n in range(3, 13))]}
    paths = {"md": "r.md", "html": "r.html", "yaml": "r.yaml", "evidence": "/nonexistent-evidence"}
    extra = [("Run", "1m05s · 3 model calls · 7 requests · $0.42 of $5.00 at API prices"), ("Coverage", "2/2"),
             ("Confirmed in code, no runtime result", "1 stagnation"), ("Action log", "log.jsonl"),
             ("Annotated", "a.yaml"), ("Annotated report", "a.html"), ("Guide", "README.md")]

    def shown(**more):
        return [SGR.sub("", row) for row in cli._verify_summary(Style(True), doc, paths, extra, **more)]

    assert shown(project="demo", resume="appsec-verifier verify --resume") == [
        "", "Verification of demo finished in 1m05s · claude-sonnet-5-5", "",
        "  Findings     12 · 2 tested",
        "               verified     1",
        "               undecided    1",
        "               not tested  10",
        "  Review       T-1, T-2 (Technical QA needs attention)",
        "  Cost         ≈ USD 0.42 of 5.00 at API prices · 3 model calls · 7 requests",
        "  Coverage     2/2",
        "  Details      Confirmed in code, no runtime result: 1 stagnation",
        "  Report       r.html (also r.md, r.yaml)",
        "  Annotated    a.yaml",
        "               a.html",
        "  Action log   log.jsonl",
        "  Guide        README.md",
        "  Next steps   appsec-verifier verify --resume",
        "               continues this run: findings with a verdict keep it, the others are tested"]
    extra[0] = ("Run", "1m05s · 3 model calls · 7 requests")
    assert "  Usage        3 model calls · 7 requests" in shown()
    doc["meta"]["interrupted"] = True
    assert shown()[1] == "Verification interrupted after 1m05s · claude-sonnet-5-5"
    assert "Done" in cli._verify_summary(Style(False), doc, paths, extra)


@pytest.mark.parametrize(("row", "offered"), [
    ({"verdict": "inconclusive"}, True),
    ({"verdict": "not-attempted", "limits_hit": "cost"}, True),
    ({"verdict": "not-attempted"}, False),          # a missing prerequisite: the same run would not test it either
    ({"verdict": "confirmed"}, False),
])
def test_the_coloured_summary_names_resume_only_when_it_would_test_a_finding_again(row, offered):
    doc = {"meta": {}, "results": [{"finding_ref": {"id": "T-1"}, **row}]}
    paths = {"md": "r.md", "html": "r.html", "yaml": "r.yaml", "evidence": "/nonexistent-evidence"}
    assert any("Next steps" in line for line in cli._verify_summary(Style(True), doc, paths, [], resume="x")) is offered


def test_the_command_to_resume_keeps_the_settings_and_is_confirmed_again(tmp_path):
    args = cli.build_guided_parser().parse_args(
        [str(tmp_path / "a b.yaml"), "--url", "http://localhost:3000", "--overwrite", "--account", "jim"])
    command = guided.resume_invocation(args)
    assert command.startswith(f"appsec-verifier verify --assessment '{tmp_path}/a b.yaml' ")
    assert "--url http://localhost:3000" in command and "--account jim" in command
    assert command.split().count("--resume") == 1
    assert not {"--overwrite", "--yes", "--non-interactive"} & set(command.split())


def test_started_by_the_analyzer_the_console_names_its_command(monkeypatch, capsys):
    monkeypatch.setenv("APPSEC_VERIFIER_CALLED_AS", "appsec-analyzer verify")
    monkeypatch.setattr(cli, "_logo_shown", False)
    title = [SGR.sub("", line) for line in cli._title(Style(True), "verify")]
    assert title[0].endswith("  appsec-analyzer verify") and title[2].endswith(cli.version_string())
    for argv in (["--help"], ["verify", "--help"], ["a.yaml", "--help"], ["preflight", "--help"], ["--nonsense"]):
        with contextlib.suppress(SystemExit):
            cli.main(argv)
        out, err = capsys.readouterr()
        # What is left names the data directory, not a command.
        assert "appsec-analyzer verify" in out + err
        assert "appsec-verifier" not in (out + err).replace("share/appsec-verifier/", "")
        assert "verify verify" not in (out + err).replace("verify verify --help", "")


@pytest.mark.parametrize("value", ["", "appsec-analyzer", f"x{HOSTILE} verify", "a; rm verify", "../x verify"])
def test_any_other_name_for_the_command_is_ignored(monkeypatch, value):
    monkeypatch.setattr("os.environ", {"APPSEC_VERIFIER_CALLED_AS": value})
    assert called_as() == "appsec-verifier" and as_called("appsec-verifier runs") == "appsec-verifier runs"


def test_results_strip_escapes_from_assessment_and_model_text(capsys):
    doc = {"results": [{"finding_ref": {"id": f"T-1{HOSTILE}", "title": f"xss{HOSTILE}"}, "class": "xss",
                        "verdict": "confirmed", "confidence": f"high{HOSTILE}", "rationale": f"ran{HOSTILE}"}]}
    for st in (Style(False), Style(True)):
        plain = SGR.sub("", "\n".join(cli._results(st, doc, [], {}, full=True)))
        assert "\x1b" not in plain and "\x07" not in plain
        assert "verified" in plain and "ran]0;pwned[2J" in plain


def test_results_name_what_an_untested_variant_needs_and_how_to_provide_it():
    """docs/specification.md (Results): a finding or variant the run could not test shows what it needs, keyed as
    the test plan keys it (the variant's digest), and under it how to provide it; a tested variant says why it is
    not confirmed, as the report does."""
    digest = "ab" * 32
    rows = [{"finding_ref": {"id": "T-2", "title": "idor", "variant": "variant-002", "variant_digest": digest},
             "class": "access-control", "verdict": "not-attempted",
             "rationale": "not tested: safe mode; every declared variant needs a state change"},
            {"finding_ref": {"id": "T-2", "title": "idor", "variant": "variant-001", "variant_digest": "cd" * 32},
             "class": "access-control", "verdict": "inconclusive", "rationale": "no proof"},
            {"finding_ref": {"id": "T-3", "title": "sqli"}, "class": "injection", "verdict": "not-attempted",
             "rationale": "not tested: safe mode"}]
    rows = [{**row, "eligibility": {"status": "dynamic"}} for row in rows]
    blocked = {"T-2-" + digest[:16]: ("intrusive", "safe mode"), "T-3": ("marker", "no marker_file")}
    output = cli._results(Style(False), {"results": rows}, [], blocked, verbose=True)
    lines = [" ".join(line.split()) for line in output]
    at = lines.index("· T-2 access-control needs intrusive mode idor")
    assert lines[at + 1] == "run with --allow-intrusive"
    at = lines.index("· T-3 injection needs marker file sqli")
    assert lines[at + 1] == "a marker_file in a scope file"
    at = lines.index("? T-2 access-control undecided idor")
    assert lines[at + 1] == "Agent's assessment: no proof."


def test_on_a_terminal_results_wrap_title_and_reason_instead_of_cutting_them(monkeypatch):
    """Cut at the terminal's width, a title and its reason ended in the middle of a word; they wrap under their
    columns. Of the agent's rationale the list gives the first sentence, as the done line; --print all of it."""
    monkeypatch.setenv("COLUMNS", "100")
    title = "Unauthenticated memories listing joins full user records of every account — routes/memory.ts:24"
    first = ("GET /rest/memories returned 200 with an identical 6183-byte body without credentials and as account-1, "
             "while a random path next to it returned 500.")
    rows = [{"finding_ref": {"id": "T-41", "title": title}, "class": "access-control", "verdict": "confirmed",
             "confidence": "medium", "rationale": first + " Anyone can read the memory list.",
             "eligibility": {"status": "dynamic"}}]
    lines = [SGR.sub("", line) for line in cli._results(Style(True), {"results": rows}, [], {}, verbose=True)]
    assert lines[2:] == [
        "  ● T-41            access-control  verified (medium)  Unauthenticated memories listing joins full",
        "                                                       user records of every account —",
        "                                                       routes/memory.ts:24",
        "    GET /rest/memories returned 200 with an identical 6183-byte body without credentials and as",
        "    account-1, while a random path next to it returned 500."]
    full = SGR.sub("", "\n".join(cli._results(Style(True), {"results": rows}, [], {}, full=True)))
    assert "Anyone can read the memory list." in full


def test_results_list_no_needs_of_a_confirmed_finding_and_count_alike_variants():
    """Run 133: T-001 was confirmed, so its variants that would need --allow-intrusive are not listed; T-002's three
    untested variants with one need share a line that counts them. --print still lists each one."""
    def row(fid, digest, verdict, rationale=""):
        return {"finding_ref": {"id": fid, "title": fid.lower(), "variant_digest": digest}, "class": "xss",
                "verdict": verdict, "rationale": rationale, "eligibility": {"status": "dynamic"}}

    rows = [row("T-1", "a" * 64, "confirmed", "script ran"), row("T-1", "b" * 64, "not-attempted"),
            row("T-1", "c" * 64, "not-attempted", "not tested: another variant of this finding already confirmed it"),
            *(row("T-2", d * 64, "not-attempted") for d in "def")]
    blocked = {f"T-{n}-{d * 16}": ("intrusive", "safe mode") for n, d in (("1", "b"), ("2", "d"), ("2", "e"),
                                                                           ("2", "f"))}
    output = cli._results(Style(False), {"results": rows}, [], blocked, verbose=True)
    lines = [" ".join(line.split()) for line in output]
    assert [line for line in lines if line.startswith(("●", "·"))] == [
        "● T-1 xss verified t-1", "· T-2 xss needs intrusive mode t-2"]
    assert lines[lines.index("· T-2 xss needs intrusive mode t-2") + 1] == "run with --allow-intrusive · 3 variants"
    full = cli._results(Style(False), {"results": rows}, [], blocked, full=True)
    assert sum("needs intrusive mode" in line for line in full) == 4


def test_a_confirmed_finding_s_unconfirmed_variant_stands_under_it_and_only_unsupported_findings_are_counted():
    """Run 136: T-004 variant-001 confirmed, variant-002 inconclusive. The finding has one result line, the other
    variant's result under it, never a line of its own that reads as the finding's result; the note at the end
    counts only the unsupported findings, not variants shown elsewhere. --print still lists every row."""
    def row(fid, variant, verdict, rationale="", status="dynamic", **extra):
        return {"finding_ref": {"id": fid, "title": fid.lower(), "variant": variant,
                                "variant_digest": (variant or fid)[-1] * 64},
                "class": "injection", "verdict": verdict, "rationale": rationale, "eligibility": {"status": status},
                **extra}

    rows = [row("T-4", "variant-001", "confirmed", "engine error only for the break", confidence="medium"),
            row("T-4", "variant-002", "inconclusive", "", confidence="low",
                observations=["Experiment without proof: the controls stopped at step 7, where control 'true #1' got "
                              "HTTP 500: the template does not form a valid statement there"]),
            row("T-9", None, "inconclusive", "nothing held", confidence="low"),
            row("T-50", None, "not-attempted", "no supported proof method for CWE-915", status="unsupported")]
    output = cli._results(Style(False), {"results": rows}, [], {}, verbose=True)
    lines = [" ".join(line.split()) for line in output]
    marked = [line for line in lines if line.startswith(("●", "?", "·"))]
    assert marked == ["● T-4 injection verified (medium) t-4", "? T-9 injection undecided (low) t-9"]
    at = lines.index("● T-4 injection verified (medium) t-4")
    assert lines[at + 2] == ("variant-002: undecided (low) · No proof: the test ran, but the controls stopped at "
                             "step 7, where control 'true #1' got HTTP 500: the template does not form a valid "
                             "statement there.")
    assert lines[-1] == "1 unsupported or incomplete finding not listed (--print lists them)"
    full = [" ".join(line.split()) for line in cli._results(Style(False), {"results": rows}, [], {}, full=True)]
    assert sum(line.startswith(("●", "?", "·")) for line in full) == 4


def test_facts_strip_escapes_and_colour_by_role():
    lines = cli._facts(Style(True), [("Target", f"http://a{HOSTILE} (will contact)"), ("Mode", "safe", "ok"),
                                     ("Verdicts", [("1 confirmed", "critical"), (f"0 blocked{HOSTILE}", "muted")])])
    plain = SGR.sub("", "\n".join(lines))
    assert "\x1b" not in plain and "\x07" not in plain
    assert "\x1b[95mhttp://a]0;pwned[2J\x1b[0m\x1b[90m (will contact)\x1b[0m" in lines[0]
    assert "\x1b[32msafe\x1b[0m" in lines[1] and "\x1b[31m1 confirmed\x1b[0m" in lines[2]
    assert [SGR.sub("", line) for line in lines][:2] == ["  Target     : http://a]0;pwned[2J (will contact)",
                                                          "  Mode       : safe"]


@pytest.mark.parametrize("sep, start", [("/", "/home/runner/work/"), ("\\", "C:\\work\\")])
def test_a_path_too_long_for_a_row_breaks_after_a_separator_in_a_log_and_stays_whole_in_a_terminal(
        monkeypatch, sep, start):
    """A log viewer broke it back at column 0. In a terminal it can be copied, and a URL is never broken."""
    monkeypatch.setenv("COLUMNS", "120")
    path = start + sep.join(["some-project", "some-project", ".work", "runs", "app", "standard", "20261227-163618",
                             "assessment", "appsec-assessment-app-standard.yaml"])
    url = "https://app.example/" + "a/" * 60
    rows = [("Assessment", f"{path} · app · 2026-12-27T17:20:48Z"), ("Report", url)]
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    first, second, report = [SGR.sub("", line) for line in cli._facts(Style(True), rows)]
    column = first.index(start)
    assert len(first) <= 119 and first.endswith(sep) and second[:column].isspace()
    assert first[column:] + second[column:] == f"{path} · app · 2026-12-27T17:20:48Z"
    assert report.endswith(url)
    assert "\x1b[90m" not in cli._facts(Style(True), rows)[1]             # the path keeps its colour
    monkeypatch.setattr(sys, "stdout", Tty())
    whole = [SGR.sub("", line) for line in cli._facts(Style(True), rows)]
    assert whole[0].endswith(path) and whole[1].strip() == "app · 2026-12-27T17:20:48Z"


def test_a_list_value_wraps_between_its_parts_under_its_column(monkeypatch):
    monkeypatch.setenv("COLUMNS", "60")
    st = Style(True)
    parts = [(f"Category {n} {n}", "bold") for n in range(12)]
    lines = cli._facts(st, [("Categories", parts)])
    plain = [SGR.sub("", line) for line in lines]
    start = plain[0].index("Category 0 0")
    assert len(plain) > 1 and all(len(line) <= 59 for line in plain)
    assert all(line[:start].isspace() for line in plain[1:])           # under the value's column
    # each part whole and in its colour, in order
    assert [part for line in plain for part in line[start:].split(" · ")] == [text for text, _ in parts]
    assert st("Category 11 11", "bold") in lines[-1]
    assert len(cli._facts(Style(False), [("Categories", parts)])) == 1      # off a terminal one line


def test_how_tos_wrap_at_spaces_only_so_paths_and_ids_stay_whole():
    assert cli._wrap_whole("example: /home/u/appsec-verifier/examples/juice-shop/identities.yaml (docs)", 20) == [
        "example:", "/home/u/appsec-verifier/examples/juice-shop/identities.yaml", "(docs)"]
    assert cli._wrap_whole("T-101, T-102, T-103", 8) == ["T-101,", "T-102,", "T-103"]


def test_the_logo_appears_once_per_run_then_the_title_line():
    st = Style(True)
    first, second = cli._title(st, "assessment"), cli._title(st, "verify")
    assert len(first) == 4 and first[3] == ""
    assert "appsec-verifier" in first[0] and "assessment" in SGR.sub("", first[2])
    assert [SGR.sub("", line) for line in second] == [f"▶ AppSec Verifier · verify · {cli.version_string()}"]
    assert cli._title(Style(False), "scope") == [f"▶ AppSec Verifier · scope · {cli.version_string()}"]


def test_preflight_marks_take_the_colour_of_their_status():
    checks = [Check("Target", "ok", "200"), Check("alice", "warn", "w"), Check("bob", "fail", f"401{HOSTILE}"),
              Check("Proxy", "info", "-")]
    coloured = render(checks, Style(True)).split("\n")
    assert [line[2:12] for line in coloured] == ["\x1b[32m✓\x1b[0m", "\x1b[33m⚠\x1b[0m", "\x1b[31m✗\x1b[0m",
                                                  "\x1b[90m·\x1b[0m"]
    assert "\x1b" not in SGR.sub("", "\n".join(coloured))
    assert render(checks) == ("  ✓ Target       200\n  ⚠ alice        w\n  ✗ bob          401]0;pwned[2J\n"
                              "  · Proxy        -")


# ── help and usage errors ─────────────────────────────────────────────────────

@pytest.mark.parametrize("argv, expected", [
    (["verify", "security-assessment.yaml"], [
        "usage: appsec-verifier verify --assessment FILE (--scope FILE | --url URL) [options]",
        "appsec-verifier verify: error: the following arguments are required: --assessment",
        "To be asked for the settings instead: appsec-verifier ASSESSMENT",
        "Options and examples: appsec-verifier verify --help"]),
    (["security-assessment.yaml", "--bogus"], [
        "usage: appsec-verifier ASSESSMENT [options]",
        "appsec-verifier: error: unrecognized arguments: --bogus",
        "Options and examples: appsec-verifier ASSESSMENT --help"]),
])
def test_a_usage_error_shows_the_short_usage_and_where_the_examples_are(argv, expected, capsys):
    with pytest.raises(SystemExit) as exit_:
        cli.main(argv)
    assert exit_.value.code == cli.EXIT_BLOCKED and capsys.readouterr().err.splitlines() == expected


@pytest.mark.parametrize("argv, error", [
    (["a.yaml", "--target", "http://x", "--show-cost"],
     "appsec-verifier: error: unrecognized arguments: --show-cost; did you mean --show-costs?"),
    (["verify", "--assessment", "a.yaml", "--url", "http://x", "--min-sev", "low"],
     "appsec-verifier: error: unrecognized arguments: --min-sev low; did you mean --min-severity?"),
    (["preflight", "--assessment", "a.yaml", "--url", "http://x", "--test-mod"],
     "appsec-verifier: error: unrecognized arguments: --test-mod; did you mean --test-model?"),
])
def test_an_abbreviated_option_is_an_error_that_names_the_option_meant(argv, error, capsys):
    """argparse would take `--show-cost` for `--show-costs`; an option counts only as written."""
    with pytest.raises(SystemExit) as exit_:
        cli.main(argv)
    assert exit_.value.code == cli.EXIT_BLOCKED and error in capsys.readouterr().err.splitlines()


def test_an_option_of_another_command_names_that_command(capsys):
    """`preflight --dry-run` used to answer "did you mean --dry-run?"."""
    with pytest.raises(SystemExit) as exit_:
        cli.main(["preflight", "--assessment", "a.yaml", "--url", "http://x", "--dry-run"])
    assert exit_.value.code == cli.EXIT_BLOCKED
    assert ("appsec-verifier: error: unrecognized arguments: --dry-run; --dry-run is an option of verify"
            in capsys.readouterr().err.splitlines())


def test_the_documented_aliases_still_work():
    args = cli.build_guided_parser().parse_args(["a.yaml", "--target", "http://x", "--ci"])
    assert (args.target, args.non_interactive) == ("http://x", True)
    args = cli.build_parser().parse_args(["verify", "--assessment", "a.yaml", "--target", "http://x", "--show-costs"])
    assert (args.target, args.show_costs) == ("http://x", True)


@pytest.mark.parametrize("argv", [["verify", "--help"], ["preflight", "--help"], ["scope", "--help"],
                                  ["export", "--help"], ["security-assessment.yaml", "--help"]])
def test_help_ends_with_examples_that_fit_a_terminal(argv, capsys, monkeypatch):
    monkeypatch.setenv("COLUMNS", "80")
    with pytest.raises(SystemExit) as exit_:
        cli.main(argv)
    out = capsys.readouterr().out
    assert exit_.value.code == 0 and ("\nExamples:\n" in out or "\nExample:\n" in out)
    assert max(len(line) for line in out.splitlines()) <= 90


def test_verify_help_groups_its_options(capsys):
    with pytest.raises(SystemExit):
        cli.main(["verify", "--help"])
    out = capsys.readouterr().out
    assert [g for g in ("target and input:", "findings to test:", "model:", "limits:", "mode:", "output:")
            if f"\n{g}\n" in out] == ["target and input:", "findings to test:", "model:", "limits:", "mode:",
                                      "output:"]


def test_top_level_help_lists_the_commands_with_examples(capsys):
    assert cli.main(["--help"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "Commands:" in out and "\nExamples:\n" in out and "  plan " not in out


# ── --console-log ─────────────────────────────────────────────────────────────

URL = "http://localhost:3000"


def _verify(tmp_path, monkeypatch, *extra, title="idor", rationale="x"):
    """A run against a fake target whose planner answers at once; returns the exit code and the output dir."""
    class Planner:
        def next_step(self, ctx, history):
            return {"verdict": {"verdict": "inconclusive", "rationale": rationale}}

    def target(method, url, headers, **kw):
        assert (method, url) == ("GET", URL), url
        return SimpleNamespace(status_code=200, headers={}, json=lambda: (_ for _ in ()).throw(ValueError()))

    info = {"profile": "anthropic-api", "model": "m", "runtime": "Anthropic API", "auth": "API key"}
    monkeypatch.setattr(cli, "_build_planner_factory", lambda args: (Planner, dict(info)))
    monkeypatch.setattr(httpx_transport, "transport_from_scope", lambda scope: target)
    threat = {"id": "T-1", "cwe": "CWE-639", "severity": "high", "title": title,
              "evidence": {"file": "a.ts", "line": 1}}
    (tmp_path / "a.yaml").write_text(yaml.safe_dump({"threats": [threat]}))
    out = tmp_path / "out"
    rc = cli.main(["verify", "--assessment", str(tmp_path / "a.yaml"), "--yes", "--test-all", "--output", str(out),
                   *extra])
    return rc, out


def test_the_console_log_is_written_only_with_console_log(tmp_path, monkeypatch, capsys):
    rc, out = _verify(tmp_path, monkeypatch, "--url", URL)
    assert rc == cli.EXIT_OK and (out / "verification.md").is_file() and not (out / "console.log").exists()
    assert "console.log" not in capsys.readouterr().out

    rc, out = _verify(tmp_path, monkeypatch, "--url", URL, "--console-log", "--overwrite")
    shown = capsys.readouterr()
    log = (out / "console.log").read_text(encoding="utf-8")
    assert rc == cli.EXIT_OK and stat.S_IMODE((out / "console.log").stat().st_mode) == 0o600
    # everything the run printed, from its settings before the output directory existed to the summary that names
    # the log, in the order printed
    for line in (shown.out + shown.err).splitlines():
        assert line in log
    assert log.index("Assessment :") < log.index("Preflight") < log.index("Done") < log.index(f"Console    : {out}/")


def test_the_console_log_is_plain_unless_color(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("FORCE_COLOR", "1")
    _verify(tmp_path, monkeypatch, "--url", URL, "--console-log")
    assert SGR.search(capsys.readouterr().out)          # the console keeps its colour
    log = (tmp_path / "out" / "console.log").read_text()
    assert "\x1b" not in log and re.search(r"^Verification of \S+ finished in ", log, re.M)

    _verify(tmp_path, monkeypatch, "--url", URL, "--console-log", "color", "--overwrite")
    assert SGR.search(capsys.readouterr().out) and SGR.search((tmp_path / "out" / "console.log").read_text())


@pytest.mark.parametrize("width", [80, 100])
@pytest.mark.parametrize("verbose", [False, True])
def test_with_colour_forced_no_console_line_runs_past_the_terminal(tmp_path, monkeypatch, capsys, width, verbose):
    """The console of a run in `docker run` with FORCE_COLOR: each line wraps at spaces within the width, the
    grid's entries under their column or, where that is too narrow, under the time; only a path, kept whole to be
    copied, may run past the edge, where the terminal would break it in its first column."""
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.setenv("COLUMNS", str(width))
    why = ("The test never established which user id belongs to account-1 or account-2, so the claim that the "
           "record is someone else's is an assumption and a longer run may get further.")
    _verify(tmp_path, monkeypatch, "--url", URL, *(["--verbose"] if verbose else []),
            title="Basket ownership checks missing across basket, coupon and order routes of the shop", rationale=why)
    shown = capsys.readouterr()
    lines = SGR.sub("", shown.out + shown.err).splitlines()
    if verbose:
        assert any("longer run may get further" in line for line in lines)
    else:
        assert "No conclusive proof" in " ".join(" ".join(lines).split())
        assert not any("longer run may get further" in line for line in lines)
    for line in lines:
        if len(line) > width - 1:
            head, _, word = line.rstrip().rpartition(" ")
            assert len(head) <= width - 1 and "/" in word, line


def test_a_blocked_run_writes_no_console_log(tmp_path, monkeypatch):
    rc, out = _verify(tmp_path, monkeypatch, "--url", "localhost:3000", "--console-log")
    assert rc == cli.EXIT_BLOCKED and not out.exists()


def test_the_console_log_leaves_out_the_status_line_and_appends_on_resume(tmp_path, capsys):
    path = tmp_path / "console.log"
    with console_log() as log:
        print("before the output directory")
        sys.stderr.write(_FRAME_OPEN + "⠋ status \x1b[K\r\x1b[?25h\x1b[?2026l")
        sys.stderr.write(_CLEAR)
        log.start(path)
        print("entry")
    assert path.read_text() == "before the output directory\nentry\n"
    assert "status" in capsys.readouterr().err         # the console still shows the status line

    with console_log() as log:
        log.start(path, append=True)
        print("resumed")
    assert path.read_text() == "before the output directory\nentry\nresumed\n"

    with console_log():
        print("a run that ends before its output directory")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["console.log"]


def test_summary_counts_findings_and_preserves_variant_counts_and_retained_results():
    from appsec_verifier.verify.effort import RunEffort

    def row(fid, verdict, **fields):
        return {"finding_ref": {"id": fid}, "verdict": verdict, "eligibility": {"status": "dynamic"}, **fields}

    rows = [row("T-1", "inconclusive", limits_hit="stagnation"), row("T-1", "confirmed"),
            row("T-2", "inconclusive", limits_hit="time"), row("T-3", "not-attempted", limits_hit="time"),
            row("T-4", "confirmed", retained=True)]
    doc = {"meta": {"summary": {"total": 5}}, "results": rows}
    stats = RunEffort(3, 4)
    for fid in ("T-1", "T-1", "T-2"):
        stats.start(fid)
    effort = stats.lines(doc, show_costs=True)
    paths = {"md": "r.md", "html": "r.html", "yaml": "r.yaml", "evidence": "/nonexistent-evidence"}
    text = "\n".join(cli._verify_summary(Style(False), doc, paths, effort))
    assert "2 verified · 1 undecided · 1 not tested" in text
    assert "Partial · time limit reached" in text
    assert "2/3 scheduled findings started (66%) · 3/4 runs including variants" in text
    assert "1 no progress · 1 limit reached (by attempt)" in text
    assert doc["meta"]["summary"] == {"total": 5}


def test_effort_hides_costs_and_unknown_phases_and_ignores_old_limits():
    from appsec_verifier.verify.effort import RunEffort

    stats = RunEffort()
    stats.model_call("Test agent", 1.25, 0.1)
    stats.model_call("Test agent", 0.5, None)
    stats.model_call("Evidence QA", 0.01, 0.25)
    stats.model_call("untrusted", 1, 123)
    doc = {"meta": {}, "results": [{"retained": True, "limits_hit": "time"}]}
    assert stats.lines(doc, show_costs=True, api_prices=True) == [
        ("Test agent", "2 model calls · 1.75s · cost unavailable"),
        ("Evidence QA", "1 model call · 0.01s · $0.2500 at API prices")]
    assert "$" not in str(stats.lines(doc, show_costs=False))


def test_compact_results_count_findings_keep_mixed_verdicts_and_group_reasons(monkeypatch):
    monkeypatch.setenv("COLUMNS", "100")

    def row(fid, verdict="not-attempted", **extra):
        return {"finding_ref": {"id": fid, "title": f"Title {fid} — src/file.ts:34"},
                "eligibility": {"status": "dynamic"}, "verdict": verdict, "confidence": "medium",
                "rationale": "long explanation", **extra}

    rows = [row("T-1", "confirmed"), row("T-2", "confirmed"), row("T-2", "not-reproducible"),
            row("T-3", "inconclusive", limits_hit="stagnation"),
            row("T-3", "inconclusive", proof={"missing": ["access restriction"]}),
            row("T-4", limits_hit="time"), row("T-4", limits_hit="time"), row("T-5", limits_hit="time"),
            row("T-6"), row("T-7"), row("T-8", eligibility={"status": "unsupported"}),
            row("T-9", "blocked-by-control"), row("T-10", "shown-without-exploit")]
    plans = [SimpleNamespace(id=r["finding_ref"]["id"], severity="high") for r in rows]
    plans[1].severity = plans[2].severity = "critical"
    blocked = {fid: ("browser", "unavailable") for fid in ("T-6", "T-7")}
    lines = cli._results(Style(False), {"results": rows}, plans, blocked)
    plain = [" ".join(line.split()) for line in lines if line]
    assert plain == [
        "Results", "Verified (2)", "● T-2 critical Title T-2 1 verified, 1 not verified: not reproduced",
        "● T-1 high Title T-1", "Verified without exploit (1)", "◐ T-10 high Title T-10",
        "Not verified: blocked by a control (1)", "⊘ T-9 high Title T-9", "Undecided (1)",
        "? T-3 high Title T-3 2 variants · Agent stuck, Missing access rule",
        "Not attempted (2)", "2 Time limit. Continue with --resume and a higher --max-duration.",
        "Missing prerequisites (2)", "2 Proof browser",
        "1 unsupported or incomplete finding not listed (--print lists them)"]


def test_compact_results_keep_reason_and_strip_controls_at_narrow_width(monkeypatch):
    monkeypatch.setenv("COLUMNS", "60")
    row = {"finding_ref": {"id": "T-1", "title": HOSTILE + "Long title " * 20}, "verdict": "inconclusive",
           "observations": ["Experiment without proof: control got no answer"], "rationale": HOSTILE}
    plan = SimpleNamespace(id="T-1", severity="critical")
    marked = cli._results(Style(True), {"results": [row]}, [plan], {})[-1]
    plain = SGR.sub("", marked)
    assert plain.startswith("  ? T-1  critical  ]0;pwned[2J") and plain.endswith("…  No response")
    assert len(plain) < 60 and "\x1b" not in plain and "\x07" not in plain


def test_default_results_show_undecided_findings_and_point_to_report(tmp_path, monkeypatch, capsys):
    rc, out = _verify(tmp_path, monkeypatch, "--url", URL)
    assert rc == cli.EXIT_OK
    results, done = capsys.readouterr().out.split("\nResults\n")[1].split("\nDone\n")
    assert "Undecided (1)" in results and "? T-1 high idor No conclusive proof" in " ".join(results.split())
    assert str(out / "verification.html") in done


def test_final_review_flags_include_negative_and_mixed_results_without_repeating_shared_issues():
    review = {"status": "needs-attention", "issues": [{"detail": HOSTILE}]}
    rows = [{"finding_ref": {"id": "T-1"}, "eligibility": {"status": "dynamic"}, "verdict": verdict,
             "evidence_review": review, "technical_review": {"status": "needs-attention"}}
            for verdict in ("not-reproducible", "confirmed")]
    doc = {"meta": {}, "results": rows}
    plans = [SimpleNamespace(id="T-1", severity="high")]
    paths = {kind: "v" for kind in ("html", "md", "yaml", "evidence")}
    for lines in (cli._verify_summary(Style(False), doc, paths, []),
                  cli._results(Style(False), doc, plans, {}), cli._results(Style(False), doc, plans, {}, verbose=True)):
        text = "\n".join(lines)
        assert HOSTILE not in text and "Technical QA needs attention" in text
        assert text.count("1 open evidence issue") == 1 and "2 open evidence issues" not in text
