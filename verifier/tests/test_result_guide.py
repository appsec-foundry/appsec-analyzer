"""VER-080: the guide (README.md) in a run's output directory, after AppSec Analyzer's reading guide (REQ-055).
It lists the files present, names those to check before sharing and holds no results; a README.md of the
directory's own stays. Offline."""

from __future__ import annotations

import fnmatch

import yaml

from appsec_verifier.verify.guide import GUIDE_NAME, is_guide, load_mapping, render_guide, write_guide


def _front(text: str) -> dict:
    assert text.startswith("---\nguide_version: ")
    return yaml.safe_load(text.split("---\n", 2)[1])


def _run_dir(path, *names):
    path.mkdir()
    for name in names:
        if name.endswith("/"):
            (path / name).mkdir()
        else:
            (path / name).write_text("x")
    return path


def test_the_guide_lists_the_files_present_and_what_to_check_before_sharing(tmp_path):
    out = _run_dir(tmp_path / "run", "verification.html", "verification.md", "verification.yaml", "evidence/",
                   "agent-log.jsonl", "a.annotated.yaml", "a.annotated.md", "a.figure1.svg", "notes.txt")
    assert write_guide(out) == str(out / GUIDE_NAME)
    text = (out / GUIDE_NAME).read_text()
    head = _front(text)
    assert head["generator"]["name"] == "AppSec Verifier" and head["authoritative_file"] == "verification.yaml"
    listed = [line.split("`")[1] for line in text.splitlines() if line.startswith("- `")]
    assert listed == ["README.md", "verification.html", "verification.md", "verification.yaml", "evidence/",
                      "agent-log.jsonl", "a.annotated.md", "a.annotated.yaml", "a.figure1.svg"]
    share = text.split("## Before you share", 1)[1]
    assert "`evidence/`" in share and "`a.annotated.md`" in share and "`verification.yaml`" in share
    assert "`a.annotated.yaml`" not in share and "`README.md`" not in share and "notes.txt" not in text
    assert "failed-findings.json" not in text and "console.log" not in text      # not written, not listed


def test_a_run_that_stopped_early_gets_a_guide_of_what_it_left(tmp_path):
    out = _run_dir(tmp_path / "run", "verification.yaml")
    text = render_guide(out, generated="2026-12-20T00:00:00Z")
    listed = [line.split("`")[1] for line in text.splitlines() if line.startswith("- `")]
    assert listed == ["README.md", "verification.yaml"]


def test_the_guide_holds_no_results(tmp_path):
    out = _run_dir(tmp_path / "run", "verification.yaml")
    (out / "verification.yaml").write_text(yaml.safe_dump({"results": [{"verdict": "confirmed",
                                                                         "rationale": "SECRET-RESULT"}]}))
    text = render_guide(out, generated="t")
    assert "SECRET-RESULT" not in text and "confirmed" not in text


def test_a_readme_of_the_directorys_own_stays_and_the_verifiers_own_is_replaced(tmp_path):
    out = _run_dir(tmp_path / "run", "verification.yaml")
    (out / GUIDE_NAME).write_text("# My project\n")
    assert write_guide(out) == f"not written: {out} holds a README.md of its own"
    assert (out / GUIDE_NAME).read_text() == "# My project\n"
    (out / GUIDE_NAME).unlink()
    write_guide(out)
    first = (out / GUIDE_NAME).read_text()
    assert is_guide(out / GUIDE_NAME)
    (out / "verification.md").write_text("x")
    write_guide(out)
    assert (out / GUIDE_NAME).read_text() != first and "`verification.md`" in (out / GUIDE_NAME).read_text()


def test_a_link_in_place_of_the_readme_is_not_followed(tmp_path):
    out = _run_dir(tmp_path / "run", "verification.yaml")
    target = tmp_path / "elsewhere.md"
    target.write_text("---\nguide_version: 1\n---\n")
    (out / GUIDE_NAME).symlink_to(target)
    assert write_guide(out).startswith("not written")
    assert target.read_text() == "---\nguide_version: 1\n---\n"


def test_every_file_a_run_writes_has_a_line():
    """The names cli.verify checks before writing, plus the annotated copies and figures, each match an entry."""
    keys = list(load_mapping()["files"])
    review = load_mapping()["review"]
    written = ["verification.yaml", "verification.html", "verification.md", "agent-log.jsonl", "console.log",
               "evidence/", "failed-findings.json", "appsec-assessment.annotated.md",
               "appsec-assessment.annotated.yaml", "appsec-assessment.annotated.html", "appsec-assessment.figure1.svg"]
    for name in written:
        assert any(name == k or ("*" in k and fnmatch.fnmatchcase(name, k)) for k in keys), name
    assert all(r in keys for r in review)
