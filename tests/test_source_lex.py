"""Offset-preserving lexical contracts used by passive scanners."""

import subprocess
import sys
from pathlib import Path

import pytest
from shared._source_lex import call_end, code_only, rejecting_check, without_comments

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


@pytest.mark.parametrize("marker", ["// guard(x)", "/* guard(x) */"])
def test_comments_are_blank_but_locations_survive(marker):
    text = 'const url = "https://example.invalid";\n' + marker + "\nuse(url);"
    cleaned = without_comments(text)
    assert len(cleaned) == len(text)
    assert cleaned.count("\n") == text.count("\n")
    assert "https://example.invalid" in cleaned
    assert "guard" not in cleaned


def test_python_string_is_not_a_comment():
    assert without_comments('value = "#keep" #drop', python=True).strip() == 'value = "#keep"'


@pytest.mark.parametrize("prefix", ["", " ", "x; "])
def test_unterminated_comment_is_blanked(prefix):
    assert without_comments(prefix + "/* unfinished") == prefix + " " * len("/* unfinished")


def test_call_does_not_end_at_parenthesis_in_string():
    text = 'check(" ) ", nested(x)); unrelated();'
    assert text[: call_end(text, text.index("("))] == 'check(" ) ", nested(x))'


def test_ignored_predicate_is_not_rejection():
    assert not rejecting_check("allowed.has(value);")
    assert rejecting_check('if (!allowed.has(value)) throw new Error("no");')


def test_quoted_literals_are_blank_with_escapes_and_line_breaks_kept():
    assert code_only('f("a\\"b") {') == "f(" + " " * 6 + ") {"
    assert code_only('x = "a\\\nb"; {') == "x =    \n  ; {"
    assert code_only("don't {") == "don't {"  # an unclosed quote is no literal


# Each pattern reads quoted literals in scanned or recorded text. An unclosed
# quote followed by many backslashes, as in a minified library, made them
# backtrack exponentially and stalled a whole assessment (WebGoat's jQuery).
@pytest.mark.parametrize(
    "call",
    [
        "from shared._source_lex import code_only as f; f(text)",
        "from analyzers.egress_clients import _LITERAL; _LITERAL.findall(text)",
        "from runtime.diagnostic_bundle import _QUOTED; _QUOTED.findall(text)",
    ],
)
def test_unclosed_quote_before_many_backslashes_finishes_in_linear_time(call):
    script = f"import sys; sys.path.insert(0, {str(SCRIPTS)!r}); text = \"x = '\" + '\\\\' * 64 + ';'; {call}"
    # A separate process, so a regression fails here instead of stalling the test run.
    subprocess.run([sys.executable, "-c", script], check=True, timeout=20)
