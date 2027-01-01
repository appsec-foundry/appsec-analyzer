"""Exercise group selection and the real CLI without recursively running pytest."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import PurePosixPath
from xml.etree import ElementTree

import pytest
import run_tests as runner
import yaml
from coverage import Coverage


@pytest.mark.parametrize("group", runner.GROUPS)
def test_shipped_groups_resolve_to_existing_unique_test_files(group):
    paths = runner.select_tests(group)
    assert paths
    assert len(paths) == len(set(paths))
    assert all(path.startswith("tests/test_") and path.endswith(".py") for path in paths)
    assert all((runner.ROOT / path).is_file() for path in paths)
    assert "tests/test_full_run_e2e.py" not in paths


def test_report_group_includes_section_presence_and_fragment_consumers():
    assert {
        "tests/test_section_condition_wiring.py",
        "tests/test_fragment_invariant_parity.py",
        "tests/test_e2e_pipeline.py",
    } <= set(runner.select_tests("report"))


def test_prose_formatting_group_covers_producer_and_direct_consumers():
    assert {
        "tests/test_inline_code_formatter.py",
        "tests/test_apply_prose_fixes.py",
        "tests/test_compose_threat_model.py",
        "tests/test_qa_checks_cov_band3.py",
        "tests/test_walkthrough_renderer.py",
        "tests/test_e2e_pipeline.py",
    } <= set(runner.select_tests("prose-formatting"))


@pytest.mark.parametrize("family", ["sample", "alternate"])
def test_exact_group_rejects_partial_rename_and_inventory_detects_addition(tmp_path, monkeypatch, family):
    (tmp_path / "tests").mkdir()
    first = f"tests/test_{family}.py"
    added = f"tests/test_{family}_extra.py"
    (tmp_path / first).touch()
    (tmp_path / added).touch()
    monkeypatch.setattr(runner, "GROUPS", {"example": (first, added)})
    monkeypatch.setattr(runner, "MANUAL_TESTS", {})
    monkeypatch.setattr(runner, "SOURCE_TESTS", {})
    monkeypatch.setattr(runner, "SOURCE_PREFIX_TESTS", {})
    assert runner.select_tests("example", tmp_path) == [first, added]
    assert runner.group_problems(tmp_path) == []
    (tmp_path / "tests/test_unrelated.py").touch()
    assert "tests/test_unrelated.py" in "\n".join(runner.group_problems(tmp_path))
    assert runner.select_tests("example", tmp_path) == [first, added]
    (tmp_path / first).rename(tmp_path / "tests/test_renamed.py")
    with pytest.raises(ValueError, match="missing or unsafe"):
        runner.select_tests("example", tmp_path)


def test_stale_selector_fails_even_when_other_files_match(tmp_path, monkeypatch):
    (tmp_path / "test_present.py").touch()
    monkeypatch.setitem(runner.GROUPS, "example", ("test_present.py", "test_missing.py"))
    with pytest.raises(ValueError, match="test_missing"):
        runner.select_tests("example", tmp_path)


def test_stale_group_returns_error_without_launching_pytest(monkeypatch, capsys):
    monkeypatch.setitem(runner.GROUPS, "example", ("tests/test_nonexistent_group_member.py",))
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **kw: pytest.fail("pytest must not run"))
    assert runner.main(["example"]) == 2
    assert "missing or unsafe" in capsys.readouterr().err


@pytest.fixture
def fake_pytest_env(tmp_path):
    """Capture the child invocation with a stand-in for python -m pytest."""
    for dependency in ("yaml", "jinja2", "jsonschema", "pytest_cov"):
        (tmp_path / f"{dependency}.py").touch()
    (tmp_path / "pytest.py").write_text(
        "import json, os, sys\n"
        "if __name__ == '__main__':\n"
        "    print(json.dumps({'args': sys.argv[1:], 'cwd': os.getcwd()}))\n"
        "    sys.exit(int(os.environ.get('TEST_CHILD_STATUS', '0')))\n"
    )
    return {**os.environ, "PYTHONPATH": str(tmp_path), "PIP_NO_INDEX": "1"}


def _cli(*args, env=None, cwd=None):
    return subprocess.run(
        [sys.executable, str(runner.ROOT / "scripts/run_tests.py"), *args],
        env=env,
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("status", [0, 1, 2, 5])
def test_cli_preserves_arguments_working_directory_and_pytest_exit_status(fake_pytest_env, tmp_path, status):
    fake_pytest_env["TEST_CHILD_STATUS"] = str(status)
    result = _cli("e2e", "-k", "golden or schema", "-q", env=fake_pytest_env, cwd=tmp_path)
    assert result.returncode == status
    invocation = json.loads(result.stdout)
    assert invocation == {
        "args": ["tests/test_e2e_pipeline.py", "-k", "golden or schema", "-q"],
        "cwd": str(runner.ROOT),
    }


def test_default_cli_runs_the_complete_suite_without_coverage(fake_pytest_env):
    result = _cli(env=fake_pytest_env)
    assert result.returncode == 0
    assert json.loads(result.stdout)["args"] == ["tests/"]


def test_unknown_group_fails_instead_of_silently_running_a_subset(fake_pytest_env):
    result = _cli("rpeort", env=fake_pytest_env)
    assert result.returncode == 2
    assert "invalid choice" in result.stderr
    assert not result.stdout


def test_list_does_not_launch_pytest(fake_pytest_env):
    fake_pytest_env["TEST_CHILD_STATUS"] = "99"
    result = _cli("--list", "quick", env=fake_pytest_env)
    assert result.returncode == 0
    assert result.stdout.splitlines() == runner.select_tests("quick")


@pytest.mark.parametrize("args", [("quick",), ("group", "report"), ("coverage",), ("golden or schema",)])
def test_shell_wrapper_routes_groups_coverage_and_legacy_patterns(fake_pytest_env, args):
    result = subprocess.run(
        ["bash", str(runner.ROOT / "scripts/run-tests.sh"), *args, "-q"],
        env=fake_pytest_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    actual = json.loads(result.stdout)["args"]
    if args[0] == "coverage":
        assert actual[0] == "tests/"
        assert "--cov=scripts" in actual
    elif args[0] == "golden or schema":
        assert actual == ["tests/", "-k", "golden or schema", "-v", "-q"]
    else:
        assert actual == [*runner.select_tests(args[-1]), "-q"]


@pytest.mark.parametrize("installed,serial", [(False, False), (True, False), (True, True)])
def test_large_local_targets_use_optional_workers(tmp_path, installed, serial):
    if installed:
        (tmp_path / "xdist.py").touch()
    result = subprocess.run(
        [
            "make",
            "--dry-run",
            "check-analyzer",
            "test-controller",
            "BASE=HEAD",
            f"PYTHON={sys.executable} -S",
            *(["LOCAL_PARALLEL="] if serial else []),
        ],
        env={**os.environ, "PYTHONPATH": str(tmp_path)},
        cwd=runner.ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    commands = [line for line in result.stdout.splitlines() if "-m pytest" in line]
    assert len(commands) == 3
    for line in commands:
        assert ("-n 4" in line) == (installed and not serial)


def test_make_targets_use_the_shared_runner():
    result = subprocess.run(
        ["make", "--dry-run", "test-quick", "test-group", "GROUP=report", "test-full", "test-incremental"],
        cwd=runner.ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    for group in ("quick", '"report"', "all", "incremental"):
        assert f"scripts/run_tests.py {group} " in result.stdout
    assert "--cov" not in result.stdout


def test_wrapper_requires_a_name_after_group(fake_pytest_env):
    result = subprocess.run(
        ["bash", str(runner.ROOT / "scripts/run-tests.sh"), "group"],
        env=fake_pytest_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert "group name" in result.stderr
    assert not result.stdout


def test_every_test_has_an_explicit_group_or_manual_role():
    grouped = {path for group in runner.GROUPS for path in runner.select_tests(group)}
    discovered = {path.relative_to(runner.ROOT).as_posix() for path in (runner.ROOT / "tests").rglob("test_*.py")}
    assert discovered == grouped | set(runner.MANUAL_TESTS)


def test_scanner_group_includes_architecture_producers_and_bridge():
    assert {
        "tests/test_route_inventory.py",
        "tests/test_architecture_coverage_checks.py",
        "tests/test_arch_coverage_bridge.py",
        "tests/test_repo_scan.py",
    } <= set(runner.select_tests("scanner"))


def test_report_group_includes_qa_and_diagram_consumers():
    assert {
        "tests/test_qa_checks.py",
        "tests/test_figure1_svg.py",
        "tests/test_figure2_svg.py",
        "tests/test_walkthrough_renderer.py",
    } <= set(runner.select_tests("report"))


def test_shipped_inventory_and_source_routes_are_valid():
    assert runner.group_problems() == []


def test_every_python_source_has_a_reviewed_route_or_full_suite_reason():
    scripts = runner.ROOT / "scripts"
    sources = {
        path.relative_to(runner.ROOT).as_posix()
        for path in scripts.rglob("*.py")
        if not {"node_modules", "__pycache__"} & set(path.relative_to(scripts).parts)
    }
    assert "scripts/orchestrator/assessment_stage2.py" in sources
    assert sources <= runner.SOURCE_TESTS.keys() | runner.FULL_SUITE_SOURCES.keys()
    assert not runner.SOURCE_TESTS.keys() & runner.FULL_SUITE_SOURCES.keys()
    for path, reason in runner.FULL_SUITE_SOURCES.items():
        assert path in sources
        assert reason.strip()
        result = runner.select_changed([path])
        assert result.paths == ("tests/",)
        assert any(reason in explanation for explanation in result.reasons)


@pytest.fixture
def selection_repo(tmp_path, monkeypatch):
    groups = {
        "quick": ("tests/test_contract.py",),
        "producer": ("tests/test_emitter.py",),
        "consumer": ("tests/test_reader.py",),
        "unrelated": ("tests/test_elsewhere.py",),
    }
    sources = {"scripts/emitter.py": ("tests/test_emitter.py", "tests/test_reader.py")}
    for path in [*(p for paths in groups.values() for p in paths), *sources]:
        target = tmp_path / path
        target.parent.mkdir(exist_ok=True)
        target.touch()
    monkeypatch.setattr(runner, "GROUPS", groups)
    monkeypatch.setattr(runner, "MANUAL_TESTS", {})
    monkeypatch.setattr(runner, "SOURCE_TESTS", sources)
    monkeypatch.setattr(runner, "SOURCE_PREFIX_TESTS", {})
    monkeypatch.setattr(runner, "requirement_tests", lambda paths, root: [])
    return tmp_path


def _touch(root, path):
    (root / path).parent.mkdir(parents=True, exist_ok=True)
    (root / path).touch()


@pytest.mark.parametrize("prefix,name", [("notes/plans/", "layout-plan.md"), ("docs/drafts/", "2026-review.md")])
def test_working_document_under_a_routed_directory_selects_only_its_readers(selection_repo, monkeypatch, prefix, name):
    _touch(selection_repo, prefix + name)
    monkeypatch.setattr(runner, "SOURCE_PREFIX_TESTS", {prefix: ("tests/test_contract.py",)})
    result = runner.select_changed([prefix + name, "scripts/emitter.py"], selection_repo)
    assert set(result.paths) == {"tests/test_contract.py", "tests/test_emitter.py", "tests/test_reader.py"}


@pytest.mark.parametrize("name", ["inventory.md", "edge-cases-2026.md"])
def test_document_under_a_routed_directory_also_selects_tests_that_name_it(selection_repo, monkeypatch, name):
    _touch(selection_repo, f"notes/plans/{name}")
    (selection_repo / "tests/test_reader.py").write_text(f'SOURCE = ROOT / "notes" / "plans" / "{name}"\n')
    monkeypatch.setattr(runner, "SOURCE_PREFIX_TESTS", {"notes/plans/": ("tests/test_contract.py",)})
    result = runner.select_changed([f"notes/plans/{name}"], selection_repo)
    assert set(result.paths) == {"tests/test_contract.py", "tests/test_reader.py"}


def test_named_route_precedes_the_directory_route(selection_repo, monkeypatch):
    _touch(selection_repo, "notes/plans/inventory.md")
    monkeypatch.setattr(runner, "SOURCE_PREFIX_TESTS", {"notes/plans/": ("tests/test_contract.py",)})
    monkeypatch.setitem(runner.SOURCE_TESTS, "notes/plans/inventory.md", ("tests/test_reader.py",))
    assert runner.select_changed(["notes/plans/inventory.md"], selection_repo).paths == ("tests/test_reader.py",)


@pytest.mark.parametrize("path", ["notes/plans/data.yaml", "notes/other/plan.md", "notes/plans.md"])
def test_directory_route_covers_only_markdown_inside_it(selection_repo, monkeypatch, path):
    _touch(selection_repo, path)
    (selection_repo / "notes/plans").mkdir(exist_ok=True)
    monkeypatch.setattr(runner, "SOURCE_PREFIX_TESTS", {"notes/plans/": ("tests/test_contract.py",)})
    result = runner.select_changed([path], selection_repo)
    assert result.paths == ("tests/",)
    assert "no reviewed" in result.reasons[0]


def test_directory_route_with_a_missing_directory_or_test_is_reported(selection_repo, monkeypatch):
    (selection_repo / "notes").mkdir()
    routes = {"notes/": ("tests/test_absent.py",), "absent/": ("tests/test_contract.py",)}
    monkeypatch.setattr(runner, "SOURCE_PREFIX_TESTS", routes)
    problems = runner.group_problems(selection_repo)
    assert [p for p in problems if "prefix route" in p] == [
        "invalid source prefix route: notes/",
        "invalid source prefix route: absent/",
    ]


@pytest.mark.parametrize("name", ["emitter", "converter"])
def test_changed_source_selects_producer_and_consumer_without_unrelated(selection_repo, monkeypatch, name):
    root = selection_repo
    source = f"scripts/{name}.py"
    (root / source).touch()
    monkeypatch.setattr(runner, "SOURCE_TESTS", {source: ("tests/test_emitter.py", "tests/test_reader.py")})
    result = runner.select_changed([source], root)
    assert set(result.paths) == {
        "tests/test_emitter.py",
        "tests/test_reader.py",
    }
    assert any("2 reviewed test module(s)" in reason for reason in result.reasons)


def test_changed_test_selects_only_itself(selection_repo):
    result = runner.select_changed(["tests/test_elsewhere.py"], selection_repo)
    assert result.paths == ("tests/test_elsewhere.py",)
    assert any("changed test module" in reason for reason in result.reasons)


def test_changed_test_does_not_expand_overlapping_groups(selection_repo, monkeypatch):
    monkeypatch.setitem(
        runner.GROUPS,
        "producer",
        ("tests/test_emitter.py", "tests/test_reader.py"),
    )

    result = runner.select_changed(["tests/test_reader.py"], selection_repo)

    assert result.paths == ("tests/test_reader.py",)


def test_changed_selection_adds_requirement_guards(selection_repo, monkeypatch):
    guard = "tests/test_elsewhere.py::test_requirement"
    monkeypatch.setattr(runner, "requirement_tests", lambda paths, root: [guard])
    result = runner.select_changed(["scripts/emitter.py"], selection_repo)
    assert guard in result.paths
    assert any("requirement guard" in reason for reason in result.reasons)


def test_changed_selection_does_not_duplicate_guard_inside_selected_module(selection_repo, monkeypatch):
    guard = "tests/test_emitter.py::test_requirement"
    monkeypatch.setattr(runner, "requirement_tests", lambda paths, root: [guard])
    result = runner.select_changed(["scripts/emitter.py"], selection_repo)
    assert "tests/test_emitter.py" in result.paths
    assert guard not in result.paths
    assert any("0 exact pytest selector(s) added; 1 covered" in reason for reason in result.reasons)


@pytest.mark.parametrize(
    "path",
    [
        "scripts/unknown.py",
        "schemas/shared.json",
        "templates/report.j2",
        "agents/reviewer.md",
        "skills/sample/SKILL.md",
        "tests/conftest.py",
        "tests/fixtures/input.json",
        "pyproject.toml",
        "data/shared.yaml",
    ],
)
def test_unknown_and_shared_paths_fall_back_to_all(selection_repo, path):
    target = selection_repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.touch()
    result = runner.select_changed([path], selection_repo)
    assert result.paths == ("tests/",)
    assert "no reviewed" in result.reasons[0]


def test_multiple_reviewed_source_modules_union_their_routes(selection_repo, monkeypatch):
    (selection_repo / "scripts/second.py").touch()
    monkeypatch.setitem(runner.SOURCE_TESTS, "scripts/second.py", ("tests/test_reader.py",))
    result = runner.select_changed(["scripts/emitter.py", "scripts/second.py"], selection_repo)
    assert set(result.paths) == {
        "tests/test_emitter.py",
        "tests/test_reader.py",
    }
    assert any("scripts/second.py" in reason and "1 reviewed test module(s)" in reason for reason in result.reasons)


@pytest.mark.parametrize("name", ["shared_parser", "legacy_converter"])
def test_explicit_full_suite_reason_overrides_other_focused_routes(selection_repo, monkeypatch, name):
    source = f"scripts/{name}.py"
    (selection_repo / source).touch()
    reason = "Consumer behavior is not bounded by measured tests."
    monkeypatch.setattr(runner, "FULL_SUITE_SOURCES", {source: reason})
    result = runner.select_changed(["scripts/emitter.py", source], selection_repo)
    assert result.paths == ("tests/",)
    assert any(reason in explanation for explanation in result.reasons)
    assert any("scripts/emitter.py" in explanation for explanation in result.reasons)


def test_deleted_source_requires_full_suite(selection_repo):
    (selection_repo / "scripts/emitter.py").unlink()
    assert runner.select_changed(["scripts/emitter.py"], selection_repo).paths == ("tests/",)


@pytest.mark.parametrize("names", [("alpha", "beta"), ("convert", "publish")])
def test_full_suite_explains_every_unrouted_path_and_retains_reviewed_reasons(selection_repo, names):
    unknown = [f"scripts/{name}.py" for name in names]
    for path in unknown:
        (selection_repo / path).touch()
    paths = [unknown[0], "scripts/emitter.py", "scripts/deleted.py", unknown[1]]
    result = runner.select_changed(paths, selection_repo)
    assert result.paths == ("tests/",)
    assert len([reason for reason in result.reasons if reason.startswith("full suite:")]) == 3
    for path in paths:
        assert any(repr(path) in reason for reason in result.reasons)


def test_new_test_requires_inventory_review(selection_repo):
    (selection_repo / "tests/test_new.py").touch()
    result = runner.select_changed(["tests/test_new.py"], selection_repo)
    assert result.paths == ("tests/",)
    assert any("test_new.py" in reason for reason in result.reasons)


def test_empty_diff_selects_no_tests(selection_repo):
    result = runner.select_changed([], selection_repo)
    assert result.paths == ()
    assert result.reasons == ("no changed paths; no tests selected",)


def test_task_paths_normalize_relative_and_absolute_names(tmp_path):
    names = ["./scripts/emitter.py", str(tmp_path / "scripts/emitter.py"), "docs/../tests/test_reader.py"]
    assert runner.task_paths(names, tmp_path) == ["scripts/emitter.py", "tests/test_reader.py"]


@pytest.mark.parametrize("name", ["../outside.py", "/elsewhere/scripts/emitter.py"])
def test_task_paths_reject_names_outside_the_repository(tmp_path, name):
    with pytest.raises(ValueError, match="outside the repository"):
        runner.task_paths([name], tmp_path)


def test_escaped_test_symlink_is_rejected(selection_repo, tmp_path):
    outside = tmp_path.parent / f"{tmp_path.name}-outside.py"
    outside.touch()
    path = selection_repo / "tests/test_reader.py"
    path.unlink()
    path.symlink_to(outside)
    with pytest.raises(ValueError, match="unsafe"):
        runner.select_tests("consumer", selection_repo)
    assert runner.select_changed(["scripts/emitter.py"], selection_repo).paths == ("tests/",)


def test_invalid_route_and_duplicate_membership_are_reported(selection_repo, monkeypatch):
    monkeypatch.setitem(runner.SOURCE_TESTS, "scripts/emitter.py", ("tests/test_missing.py",))
    monkeypatch.setitem(runner.GROUPS, "quick", ("tests/test_contract.py", "tests/test_contract.py"))
    problems = runner.group_problems(selection_repo)
    assert any("duplicate" in problem for problem in problems)
    assert any("invalid source route" in problem for problem in problems)


def test_make_changed_targets_share_runner_and_validate_inventory():
    result = subprocess.run(
        ["make", "--dry-run", "test-plan", "test-changed", "validate", "BASE=dev"],
        cwd=runner.ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert 'scripts/run_tests.py --list --changed-against "dev"' in result.stdout
    assert 'scripts/run_tests.py --changed-against "dev" all -q' in result.stdout
    assert "scripts/run_tests.py --check-groups" in result.stdout


def test_path_selection_ignores_unrelated_worktree_changes():
    result = _cli("--list", "--path", "scripts/run_tests.py")
    assert result.returncode == 0
    selected = result.stdout.splitlines()
    assert "tests/test_run_tests.py" in selected
    assert "tests/" not in selected
    assert set(selected) == set(runner.select_changed(["scripts/run_tests.py"]).paths)


def test_path_selection_refuses_full_suite_fallback(fake_pytest_env):
    result = _cli("--path", "unrouted/neutral-file.txt", env=fake_pytest_env)
    assert result.returncode == 2
    assert "full suite" in result.stderr
    assert not result.stdout


@pytest.mark.parametrize(
    "args",
    [
        ("--path", "scripts/run_tests.py", "--changed-against", "HEAD"),
        ("--path", "scripts/run_tests.py", "report"),
        ("--path", "scripts/run_tests.py", "--check-groups"),
    ],
)
def test_path_selection_rejects_conflicting_modes(fake_pytest_env, args):
    result = _cli(*args, env=fake_pytest_env)
    assert result.returncode == 2
    assert not result.stdout


def test_make_test_for_passes_each_file_and_requires_files():
    # Under `make test-for` the parent's FILES reaches this make through MAKEFLAGS and would run the selection again.
    env = {key: value for key, value in os.environ.items() if key not in {"MAKEFLAGS", "MFLAGS", "MAKELEVEL", "FILES"}}
    result = subprocess.run(
        ["make", "--dry-run", "test-for", "FILES=scripts/a.py tests/test_a.py"],
        cwd=runner.ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert 'scripts/run_tests.py --path "scripts/a.py" --path "tests/test_a.py" all -q' in result.stdout
    missing = subprocess.run(
        ["make", "test-for"], cwd=runner.ROOT, env=env, capture_output=True, text=True, check=False
    )
    assert missing.returncode != 0
    assert "FILES" in missing.stdout + missing.stderr


def test_explicit_pattern_retains_name_filter(fake_pytest_env):
    result = subprocess.run(
        ["bash", str(runner.ROOT / "scripts/run-tests.sh"), "pattern", "scanner", "-q"],
        env=fake_pytest_env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(result.stdout)["args"] == ["tests/", "-k", "scanner", "-q"]


def _git(root, *args):
    return subprocess.run(
        ["git", "-c", "user.name=Selection Test", "-c", "user.email=selection@example.invalid", *args],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


@pytest.fixture
def git_repo(tmp_path):
    _git(tmp_path, "init", "-b", "dev")
    for name in ("committed", "staged", "unstaged", "deleted", "renamed", "cancelled", "untouched"):
        (tmp_path / name).write_text("initial\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "Initial neutral fixture")
    return tmp_path, _git(tmp_path, "rev-parse", "HEAD")


def test_git_selection_includes_each_change_state_and_both_rename_paths(git_repo):
    root, base = git_repo
    (root / "committed").write_text("committed change\n")
    _git(root, "add", "committed")
    _git(root, "commit", "-m", "Branch change")
    for name in ("staged", "cancelled"):
        (root / name).write_text("staged change\n")
        _git(root, "add", name)
    (root / "cancelled").write_text("initial\n")
    (root / "unstaged").write_text("local change\n")
    (root / "deleted").unlink()
    _git(root, "mv", "renamed", "name with spaces")
    (root / "new\nfile.py").touch()
    assert set(runner.changed_paths(base, root)) == {
        "committed",
        "staged",
        "unstaged",
        "deleted",
        "renamed",
        "name with spaces",
        "cancelled",
        "new\nfile.py",
    }


def test_git_selection_uses_merge_base_and_excludes_upstream_only_changes(git_repo):
    root, base = git_repo
    _git(root, "checkout", "-b", "upstream")
    (root / "upstream-only").touch()
    _git(root, "add", ".")
    _git(root, "commit", "-m", "Upstream advance")
    _git(root, "checkout", "dev")
    (root / "committed").write_text("branch change\n")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "Local branch change")
    assert runner.changed_paths("upstream", root) == ["committed"]


def test_git_selection_rejects_invalid_reference_and_clean_repo_is_empty(git_repo):
    root, base = git_repo
    assert runner.changed_paths(base, root) == []
    with pytest.raises(ValueError, match="cannot determine"):
        runner.changed_paths("--invalid-reference", root)


def test_changed_cli_lists_reasons_without_running_pytest(selection_repo, monkeypatch, capsys):
    monkeypatch.setattr(runner, "changed_paths", lambda base: ["scripts/emitter.py"])
    original = runner.select_changed
    monkeypatch.setattr(runner, "select_changed", lambda paths: original(paths, selection_repo))
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **kw: pytest.fail("pytest must not run"))
    assert runner.main(["--list", "--changed-against", "dev"]) == 0
    output = capsys.readouterr()
    assert "tests/test_reader.py" in output.out
    assert "2 reviewed test module(s)" in output.err


def test_changed_cli_preserves_pytest_status(selection_repo, monkeypatch):
    monkeypatch.setattr(runner, "changed_paths", lambda base: ["scripts/emitter.py"])
    original = runner.select_changed
    monkeypatch.setattr(runner, "select_changed", lambda paths: original(paths, selection_repo))
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 5)

    monkeypatch.setattr(runner.subprocess, "run", run)
    assert runner.main(["--changed-against", "dev", "all", "-q"]) == 5
    assert calls == [[sys.executable, "-m", "pytest", "tests/test_emitter.py", "tests/test_reader.py", "-q"]]


def test_changed_cli_clean_selection_does_not_launch_pytest(selection_repo, monkeypatch, capsys):
    monkeypatch.setattr(runner, "changed_paths", lambda base: [])
    original = runner.select_changed
    monkeypatch.setattr(runner, "select_changed", lambda paths: original(paths, selection_repo))
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **kw: pytest.fail("pytest must not run"))
    assert runner.main(["--changed-against", "dev", "all", "-q"]) == 0
    assert "no tests selected" in capsys.readouterr().err


def test_requirement_routes_load_real_bindings():
    guards = runner.requirement_tests(["scripts/model/merge_threats.py"])
    assert any(guard.startswith("tests/test_merge_threats.py::") for guard in guards)
    assert all("::" in guard and (runner.ROOT / guard.split("::", 1)[0]).is_file() for guard in guards)


@pytest.mark.parametrize("guard", ["tests/test_missing.py", "../escaped.py", "scripts/emitter.py"])
def test_unusable_requirement_guard_requires_full_suite(selection_repo, monkeypatch, guard):
    monkeypatch.setattr(runner, "requirement_tests", lambda paths, root: [guard])
    result = runner.select_changed(["scripts/emitter.py"], selection_repo)
    assert result.paths == ("tests/",)
    assert "requirement guard" in result.reasons[0]


@pytest.mark.parametrize("document", ["requirements: [", "{}"])
def test_invalid_requirement_bindings_are_rejected(tmp_path, document):
    (tmp_path / "data").mkdir()
    (tmp_path / "schemas").mkdir()
    (tmp_path / "data/requirement-bindings.yaml").write_text(document)
    schema = "schemas/requirement-bindings.schema.yaml"
    (tmp_path / schema).write_text((runner.ROOT / schema).read_text())
    with pytest.raises(ValueError, match="invalid requirement bindings"):
        runner.requirement_tests(["scripts/example.py"], tmp_path)


def test_changed_wrapper_forwards_reference_and_pytest_options(tmp_path, fake_pytest_env):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "run-tests.sh").write_text((runner.ROOT / "scripts/run-tests.sh").read_text())
    (scripts / "run_tests.py").write_text("import json, sys\nprint(json.dumps(sys.argv[1:]))\n")
    result = subprocess.run(
        ["bash", str(scripts / "run-tests.sh"), "changed", "dev", "-q", "-x"],
        env=fake_pytest_env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(result.stdout) == ["--changed-against", "dev", "all", "-q", "-x"]


def test_invalid_base_stops_cli_before_pytest(monkeypatch, capsys):
    def invalid(base):
        raise ValueError("cannot determine changed paths: invalid base")

    monkeypatch.setattr(runner, "changed_paths", invalid)
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **kw: pytest.fail("pytest must not run"))
    assert runner.main(["--changed-against", "absent"]) == 2
    assert "invalid base" in capsys.readouterr().err


def test_group_validator_cli_stops_on_inventory_drift(monkeypatch, capsys):
    monkeypatch.setattr(runner, "group_problems", lambda: ["unassigned test"])
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **kw: pytest.fail("pytest must not run"))
    assert runner.main(["--check-groups"]) == 2
    assert "unassigned test" in capsys.readouterr().err


@pytest.mark.parametrize(
    "source, required",
    [
        ("ARCHITECTURE.md", {"tests/test_module_boundaries.py", "tests/test_requirements_verification.py"}),
        ("Makefile", {"tests/test_run_tests.py", "tests/test_check_specs.py", "tests/test_full_run_e2e_driver.py"}),
        ("appsec_analyzer/cli.py", {"tests/test_public_scan_cli.py", "tests/test_public_assessment_operations.py"}),
        ("appsec_analyzer/assessment/console.py", {"tests/test_console_log.py", "tests/test_console_cost_display.py"}),
        (
            "appsec_analyzer/assessment/events.py",
            {"tests/test_assessment_review.py", "tests/test_multi_repo_assessment.py"},
        ),
        ("appsec_analyzer/scanners/service.py", {"tests/test_public_scan_cli.py", "tests/test_module_boundaries.py"}),
        (
            "appsec_analyzer/scanners/snapshot.py",
            {"tests/test_scanner_cache.py", "tests/test_assessment_scanner_findings.py"},
        ),
        (
            "scripts/analyzers/config_iac_scanner.py",
            {"tests/test_config_iac_scanner.py", "tests/test_agent_config_checks.py", "tests/test_security_score.py"},
        ),
        (
            "scripts/exporters/export_sarif.py",
            {"tests/test_export_sarif.py", "tests/test_threat_fixture.py", "tests/test_e2e_pipeline.py"},
        ),
        (
            "scripts/renderers/figure1_dfd.py",
            {
                "tests/test_figure1_dfd.py",
                "tests/test_figure1_detail.py",
                "tests/test_compose_threat_model.py",
                "tests/test_export_html.py",
                "tests/test_qa_checks.py",
            },
        ),
        (
            "scripts/renderers/figure2_svg.py",
            {"tests/test_figure2_svg.py", "tests/test_compose_threat_model.py", "tests/test_qa_checks.py"},
        ),
        (
            "scripts/model/finalize_component_inventory.py",
            {
                "tests/test_finalize_component_inventory.py",
                "tests/test_fragment_invariant_parity.py",
                "tests/test_build_trust_boundary_assessment_input.py",
            },
        ),
        (
            "scripts/renderers/inline_code_formatter.py",
            {
                "tests/test_inline_code_formatter.py",
                "tests/test_apply_prose_fixes.py",
                "tests/test_compose_threat_model.py",
                "tests/test_qa_checks.py",
                "tests/test_e2e_pipeline.py",
            },
        ),
        (
            "scripts/analyzers/repo_scan.py",
            {"tests/test_repo_scan.py", "tests/test_scanner_review_regressions.py"},
        ),
        (
            "scripts/run_tests.py",
            {"tests/test_run_tests.py"},
        ),
        (
            "scripts/runtime/aggregate_run_issues.py",
            {
                "tests/test_aggregate_run_issues.py",
                "tests/test_orchestration_controller.py",
                "tests/test_recommend_fixes.py",
                "tests/test_terminate_run.py",
            },
        ),
        (
            "scripts/renderers/pregenerate_fragments.py",
            {
                "tests/test_pregenerate_fragments.py",
                "tests/test_compose_threat_model.py",
                "tests/test_assert_completeness.py",
                "tests/test_threat_fixture.py",
            },
        ),
        (
            "scripts/renderers/render_completion_summary.py",
            {
                "tests/test_render_completion_summary.py",
                "tests/test_completion_relay.py",
            },
        ),
        (
            "scripts/analyzers/security_score.py",
            {"tests/test_security_score.py", "tests/test_repo_scan.py"},
        ),
        (
            "CHANGELOG.md",
            {"tests/test_requirements_verification.py"},
        ),
        (
            "docs/internal/decisions.md",
            {"tests/test_check_specs.py", "tests/test_decision_register.py", "tests/test_requirements_verification.py"},
        ),
        (
            "data/requirement-bindings.yaml",
            {"tests/test_check_specs.py", "tests/test_run_tests.py"},
        ),
    ],
)
def test_shipped_source_routes_include_reviewed_producers_and_consumers(source, required):
    selection = runner.select_changed([source])
    assert required <= set(selection.paths)
    assert "tests/test_full_run_e2e.py" not in selection.paths


@pytest.mark.parametrize(
    "source, consumer",
    [
        ("data/context-routing-bindings.json", "context_routing"),
        ("data/context-routing-catalog.yaml", "context_routing"),
        ("data/weakness-classes.yaml", "weakness_class_config_consistency"),
        ("docs/internal/contracts/cleanup-whitelist.md", "runtime_cleanup"),
        ("schemas/fragments/verdict.schema.json", "validate_fragment"),
        ("schemas/stride-analyst-context.schema.json", "schemas"),
        ("scripts/renderers/_severity_rollup.py", "severity_rollup"),
        ("scripts/shared/_severity_policy.py", "compose_threat_model_cov2"),
        ("scripts/shared/_severity_policy.py", "reference_format"),
        ("scripts/renderers/_business_relevance.py", "emit_verdict_to_model"),
        ("scripts/contexts/business_context_preview.py", "requirements_verification"),
        ("scripts/renderers/compose_threat_model.py", "threat_fixture"),
        ("scripts/runtime/runtime_cleanup.py", "threat_model_health"),
        ("scripts/renderers/summarize_threat_model.py", "render_completion_summary"),
        ("scripts/model/triage_compute_ranking.py", "build_threat_model_yaml"),
        ("scripts/validators/validate_fragment.py", "validate_fragment"),
        ("templates/fragments/verdict.md.j2", "compose_threat_model"),
        ("tests/fixtures/e2e/golden/threat-model.md", "e2e_pipeline"),
    ],
)
def test_previously_unrouted_sources_keep_their_consumer_routes(source, consumer):
    assert f"tests/test_{consumer}.py" in runner.SOURCE_TESTS.get(source, ())


def test_all_shipped_source_routes_remain_selective():
    # Any unbounded member makes the union fall back, so one selection checks
    # every route without repeatedly validating the same complete inventory.
    selection = runner.select_changed(list(runner.SOURCE_TESTS))
    assert selection.paths != ("tests/",), selection.reasons


def test_abuse_case_priority_change_selects_its_consumers_without_the_full_suite():
    result = runner.select_changed(
        [
            "scripts/shared/_severity_policy.py",
            "scripts/model/match_abuse_cases.py",
            "scripts/renderers/render_abuse_cases.py",
        ]
    )
    assert {
        "tests/test_severity_policy.py",
        "tests/test_match_abuse_cases.py",
        "tests/test_abuse_case_verdicts.py",
        "tests/test_render_abuse_cases.py",
        "tests/test_triage_compute_ranking.py",
        "tests/test_build_threat_model_yaml.py",
        "tests/test_orchestration_controller.py",
        "tests/test_reference_format.py",
        "tests/test_threat_fixture.py",
    } <= set(result.paths)
    assert "tests/" not in result.paths
    assert "tests/test_install_baseline.py" not in result.paths


@pytest.mark.parametrize(
    "source, readers",
    [
        ("agents/appsec-ms-renderer.md", {"dispatch_manifest", "prompt_token_bounds"}),
        ("agents/appsec-secarch-renderer.md", {"prompt_token_bounds"}),
        (
            "agents/appsec-threat-renderer.md",
            {
                "dispatch_manifest",
                "fragment_authoring_fidelity",
                "phase_group_prompts",
                "schema_drift",
                "validate_ms_compactness",
                "requirements_resolution",
            },
        ),
    ],
)
def test_renderer_prompts_select_their_contract_readers_without_full_suite(source, readers):
    readers |= {
        "agent_doc_shell_snippets",
        "completion_contract",
        "fragment_invariant_parity",
        "requirements_verification",
        "stride_outputs",
    }
    selection = runner.select_changed([source])
    assert {f"tests/test_{reader}.py" for reader in readers} <= set(selection.paths)
    assert "tests/" not in selection.paths
    assert "tests/test_orchestration_controller.py" not in selection.paths


def test_modules_on_the_golden_fixture_replay_route_to_it():
    """threat_fixture replays these producers, so every routed module they import must select it."""
    replayed = ("scripts/renderers/compose_threat_model.py", "scripts/model/build_threat_model_yaml.py")
    source = "\n".join((runner.ROOT / path).read_text(encoding="utf-8") for path in replayed)
    imported = set(re.findall(r"^\s*(?:from|import)\s+([A-Za-z_][\w.]*)", source, re.M))
    routed = [path for path in runner.SOURCE_TESTS if path.startswith("scripts/")]
    on_replay = [path for path in routed if ".".join(PurePosixPath(path).with_suffix("").parts[1:]) in imported]
    assert "scripts/renderers/figure1_dfd.py" in on_replay
    for path in on_replay:
        assert "tests/test_threat_fixture.py" in runner.SOURCE_TESTS[path], path


@pytest.fixture
def ci_coverage_workflow():
    # BaseLoader preserves GitHub's YAML 1.2 `on` key and boolean spellings.
    return yaml.load((runner.ROOT / ".github/workflows/coverage.yml").read_text(), Loader=yaml.BaseLoader)


def test_ci_coverage_keeps_credentials_out_of_test_execution(ci_coverage_workflow):
    workflow = ci_coverage_workflow
    assert set(workflow["on"]) == {"push", "pull_request", "workflow_dispatch"}
    assert workflow["permissions"] == {"contents": "read"}
    for name in ("parts", "coverage", "tests"):
        assert "secrets." not in json.dumps(workflow["jobs"][name])
    for name in ("parts", "coverage"):
        assert workflow["jobs"][name]["env"]["APPSEC_LIVE_HOST"] == "0"
    upload = workflow["jobs"]["codecov"]
    assert upload["needs"] == "coverage"
    assert "github.event_name != 'pull_request'" in upload["if"]
    assert "pull_request.head.repo" not in upload["if"]
    assert "github.actor != 'dependabot[bot]'" in upload["if"]
    assert "github.ref == 'refs/heads/main'" in upload["if"]
    for job in workflow["jobs"].values():
        assert "env" not in job or "secrets." not in json.dumps(job["env"])
        if "uses" in job:
            # The Verifier's tests are a workflow of this repository and receive no secrets.
            assert job["uses"] == "./.github/workflows/verifier.yml" and "secrets" not in job
        for step in job.get("steps", ()):
            if "uses" in step:
                assert re.fullmatch(r"[\w-]+/[\w-]+@[0-9a-f]{40}", step["uses"])
                if step["uses"].startswith("actions/checkout@"):
                    assert step["with"]["persist-credentials"] == "false"
    assert not any("pip install" in step.get("run", "") for step in upload["steps"])
    action = next(step for step in upload["steps"] if step.get("uses", "").startswith("codecov/"))
    options = action["with"]
    assert options["files"] == ".ci-coverage/coverage.xml"
    assert options["disable_search"] == "true"
    assert options["plugins"] == "noop"
    assert options["fail_ci_if_error"] == "true"
    assert options.get("skip_validation", "false") == "false"
    assert re.fullmatch(r"v\d+\.\d+\.\d+", options["version"])


@pytest.mark.parametrize("token", ["", "synthetic-upload-value", "$(touch unexpected-token-command)"])
def test_ci_coverage_token_check_fails_closed_without_disclosure(ci_coverage_workflow, tmp_path, token):
    steps = ci_coverage_workflow["jobs"]["codecov"]["steps"]
    check = next(step for step in steps if step.get("name") == "Check upload token is configured")
    result = subprocess.run(
        ["bash", "-e", "-c", check["run"]],
        cwd=tmp_path,
        env={"PATH": os.defpath, "CODECOV_TOKEN": token},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == (0 if token else 1)
    if token:
        assert token not in result.stdout + result.stderr
    else:
        assert "Add CODECOV_TOKEN" in result.stdout
    assert not (tmp_path / "unexpected-token-command").exists()


@pytest.mark.parametrize(("test_status", "engine_status"), [(0, 0), (0, 2), (1, 0), (2, 0), (5, 2)])
def test_ci_coverage_make_preserves_test_and_engine_failures(tmp_path, test_status, engine_status):
    executable = tmp_path / "python"
    log = tmp_path / "calls.jsonl"
    executable.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "if sys.argv[2] == 'pytest':\n"
        "    assert os.environ['APPSEC_LIVE_HOST'] == '0'\n"
        "with open(os.environ['CI_COVERAGE_LOG'], 'a') as output:\n"
        "    output.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "sys.exit(int(os.environ['CI_TEST_STATUS' if sys.argv[2] == 'pytest' else 'CI_ENGINE_STATUS']))\n"
    )
    executable.chmod(0o700)
    result = subprocess.run(
        ["make", "--no-print-directory", "coverage-ci", f"PYTHON={executable}"],
        cwd=runner.ROOT,
        env={
            "PATH": os.defpath,
            "CI_COVERAGE_LOG": str(log),
            "CI_TEST_STATUS": str(test_status),
            "CI_ENGINE_STATUS": str(engine_status),
            "APPSEC_LIVE_HOST": "1",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert len(calls) == 2
    assert calls[0][:3] == ["-m", "pytest", "tests"]
    assert "--continue-on-collection-errors" in calls[0]
    assert "--cov" in calls[0]
    assert "--cov-report=xml:coverage.xml" in calls[0]
    assert calls[1] == ["-m", "coverage", "report", "--include=scripts/*"]
    expected_status = test_status or engine_status
    if expected_status:
        assert result.returncode != 0
        assert f"Error {expected_status}" in result.stderr
    else:
        assert result.returncode == 0, result.stderr


def test_only_main_pushes_and_manual_runs_measure_coverage(ci_coverage_workflow):
    jobs = ci_coverage_workflow["jobs"]
    measured = "inputs.suite == 'coverage' || (github.event_name == 'push' && github.ref == 'refs/heads/main')"
    assert " ".join(jobs["coverage"]["if"].split()) == f"${{{{ {measured} }}}}"
    assert (
        " ".join(jobs["parts"]["if"].split()) == f"${{{{ needs.changes.outputs.analyzer == 'true' && !({measured}) }}}}"
    )
    assert any(step.get("run", "").startswith("make coverage-ci") for step in jobs["coverage"]["steps"])
    assert "coverage-ci" not in json.dumps(jobs["parts"]) and "upload-artifact" not in json.dumps(jobs["parts"])
    upload = " ".join(jobs["codecov"]["if"].split())
    assert "needs.coverage.result != 'skipped'" in upload
    assert "(github.ref == 'refs/heads/dev' && github.event_name == 'workflow_dispatch')" in upload


def test_ci_leaves_slow_tests_out_of_pull_requests_to_dev_only(ci_coverage_workflow):
    job = ci_coverage_workflow["jobs"]["parts"]
    fast = "(github.event_name == 'pull_request' && github.base_ref != 'main') || inputs.suite == 'fast'"
    assert job["strategy"]["matrix"]["part"] == f"${{{{ fromJSON(({fast}) && '[1, 2]' || '[1, 2, 3, 4]') }}}}"
    assert job["env"]["FAST"] == f"${{{{ ({fast}) && '--fast' || '' }}}}"
    assert job["steps"][-1]["run"] == (
        'make test-ci PYTHON=python PYTEST_ARGS="-n 4 --part ${{ matrix.part }}/${{ strategy.job-total }} $FAST"'
    )


@pytest.mark.parametrize(
    ("analyzer", "verifier", "parts", "coverage", "passes"),
    [
        ("true", "success", "success", "skipped", True),
        ("true", "success", "skipped", "success", True),
        ("true", "success", "failure", "skipped", False),
        ("true", "success", "skipped", "failure", False),
        ("true", "success", "cancelled", "skipped", False),
        ("true", "success", "skipped", "skipped", False),
        # Only the Verifier changed: its tests decide.
        ("false", "success", "skipped", "skipped", True),
        ("false", "failure", "skipped", "skipped", False),
        ("true", "failure", "success", "skipped", False),
        ("true", "skipped", "success", "skipped", False),
        # The job that finds the changed program failed.
        ("", "skipped", "skipped", "skipped", False),
    ],
)
def test_the_check_for_branch_rules_passes_only_when_the_needed_job_did(
    ci_coverage_workflow, analyzer, verifier, parts, coverage, passes
):
    job = ci_coverage_workflow["jobs"]["tests"]
    assert job["needs"] == ["changes", "verifier", "parts", "coverage"] and "always()" in job["if"]
    result = subprocess.run(
        ["bash", "-e", "-c", job["steps"][0]["run"]],
        env={
            "PATH": os.defpath,
            "ANALYZER": analyzer,
            "VERIFIER": verifier,
            "PARTS": parts,
            "COVERAGE": coverage,
        },
        capture_output=True,
        check=False,
    )
    assert (result.returncode == 0) == passes


@pytest.mark.parametrize(
    ("changed", "select", "expected"),
    [
        (["verifier/a.py"], "true", ("false", "true")),
        (["scripts/a.py"], "true", ("true", "false")),
        (["verifier/a.py", "README.md"], "true", ("true", "true")),
        ([".github/dependabot.yml"], "true", ("true", "true")),
        # A push, a manual run, or a pull request to main runs the tests of both programs.
        (["verifier/a.py"], "false", ("true", "true")),
    ],
)
def test_a_pull_request_runs_the_tests_of_the_programs_it_changes(
    ci_coverage_workflow, tmp_path, changed, select, expected
):
    def git(*arguments):
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false"]
        subprocess.run(["git", *identity, *arguments], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q")
    git("commit", "-q", "--allow-empty", "-m", "base")
    for name in changed:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("x")
    git("add", "-A")
    git("commit", "-q", "-m", "change")
    output = tmp_path / ".git" / "output"
    step = next(step for step in ci_coverage_workflow["jobs"]["changes"]["steps"] if step.get("id") == "find")
    subprocess.run(
        ["bash", "-e", "-c", step["run"]],
        cwd=tmp_path,
        env={"PATH": os.environ["PATH"], "SELECT": select, "GITHUB_OUTPUT": str(output)},
        check=True,
        capture_output=True,
    )
    assert output.read_text() == f"analyzer={expected[0]}\nverifier={expected[1]}\n"


def _collected(*arguments):
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", *arguments],
        cwd=runner.ROOT,
        env={**os.environ, "PYTHONPATH": f"{runner.ROOT}:{runner.ROOT / 'scripts'}"},
        capture_output=True,
        text=True,
        check=False,
    )
    return result.returncode, [line for line in result.stdout.splitlines() if "::" in line]


def test_the_parts_of_a_selection_run_each_test_exactly_once():
    path = "tests/test_finding_state.py"
    parts = [_collected(path, "--part", f"{number}/3")[1] for number in (1, 2, 3)]
    assert all(parts)
    assert sorted(sum(parts, [])) == sorted(_collected(path)[1])
    for invalid in ("0/3", "4/3", "1", "a/b"):
        assert _collected(path, "--part", invalid)[0] != 0


def test_the_fast_selection_leaves_out_only_listed_tests_and_keeps_whole_runs():
    listed = set((runner.ROOT / "tests/slow-tests.txt").read_text(encoding="utf-8").splitlines()[1:])
    path = "tests/test_controller_e2e.py"
    everything, fast = set(_collected(path)[1]), set(_collected(path, "--fast")[1])
    assert fast < everything
    assert all(test.partition("[")[0] in listed for test in everything - fast)
    assert any("test_headless_runner_publishes_through_the_cli_transport" in test for test in fast)


@pytest.mark.parametrize("status", [0, 1, 5])
def test_ci_test_target_runs_all_tests_without_coverage_and_keeps_the_status(tmp_path, status):
    executable = tmp_path / "python"
    log = tmp_path / "calls.jsonl"
    executable.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "assert os.environ['APPSEC_LIVE_HOST'] == '0'\n"
        "with open(os.environ['CI_TEST_LOG'], 'a') as output:\n"
        "    output.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "sys.exit(int(os.environ['CI_TEST_STATUS']))\n"
    )
    executable.chmod(0o700)
    result = subprocess.run(
        ["make", "--no-print-directory", "test-ci", f"PYTHON={executable}", "PYTEST_ARGS=-n 4"],
        cwd=runner.ROOT,
        env={"PATH": os.defpath, "CI_TEST_LOG": str(log), "CI_TEST_STATUS": str(status), "APPSEC_LIVE_HOST": "1"},
        capture_output=True,
        text=True,
        check=False,
    )
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert len(calls) == 1
    assert calls[0][:3] == ["-m", "pytest", "tests"]
    assert "--continue-on-collection-errors" in calls[0]
    assert calls[0][-2:] == ["-n", "4"]
    assert not any(argument.startswith("--cov") for argument in calls[0])
    assert (result.returncode == 0) == (status == 0)


def test_ci_coverage_scope_and_floor():
    measurement = Coverage(config_file=str(runner.ROOT / "pyproject.toml"))
    assert set(measurement.get_option("run:source")) == {"scripts", "appsec_analyzer"}
    assert measurement.get_option("report:fail_under") == 50


def test_ci_coverage_writes_real_xml_for_both_packages_and_subprocesses(tmp_path):
    for package in ("scripts", "appsec_analyzer"):
        directory = tmp_path / package
        directory.mkdir()
        (directory / "__init__.py").write_text("")
        (directory / f"{package}_probe.py").write_text("def value():\n    return 42\n")
    (tmp_path / "test_probe.py").write_text(
        "import subprocess, sys\n"
        "def test_both_packages():\n"
        "    from appsec_analyzer.appsec_analyzer_probe import value\n"
        "    assert value() == 42\n"
        "    subprocess.run([sys.executable, '-c',\n"
        "        'from scripts.scripts_probe import value; assert value() == 42'], check=True)\n"
    )
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "test_probe.py",
            "-p",
            "pytest_cov",
            "--cov",
            f"--cov-config={runner.ROOT / 'pyproject.toml'}",
            "--cov-report=xml:coverage.xml",
            "-q",
        ],
        cwd=tmp_path,
        env={"PATH": os.defpath, "PYTHONPATH": str(tmp_path), "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    report = ElementTree.parse(tmp_path / "coverage.xml").getroot()
    classes = report.findall(".//class")
    for package in ("scripts", "appsec_analyzer"):
        probe = next(item for item in classes if item.attrib["filename"].endswith(f"{package}_probe.py"))
        assert probe.attrib["line-rate"] == "1"


@pytest.mark.parametrize(
    ("filename", "readers"),
    [
        (
            "AGENTS.md",
            {
                "context_prompt_budgets",
                "decision_register",
                "lazy_phase_group_loading",
                "run_tests",
            },
        ),
        ("CONTRIBUTING.md", {"run_tests"}),
    ],
)
def test_repository_guidance_routes_to_its_readers(filename, readers):
    selection = runner.select_changed([filename])
    expected = {f"tests/test_{name}.py" for name in readers | {"requirements_verification"}}
    assert set(selection.paths) == expected
    assert any(
        filename in reason and f"{len(expected)} reviewed test module(s)" in reason for reason in selection.reasons
    )
    assert "tests/test_full_run_e2e.py" not in selection.paths


def test_required_selection_commands_stay_in_agent_and_maintainer_guidance():
    # The Analyzer's guidance names the standalone gate and the reviewed routes, not the Advisor's dev-branch plan.
    for filename in ("AGENTS.md", "CONTRIBUTING.md"):
        document = (runner.ROOT / filename).read_text()
        assert "make check-analyzer BASE=" in document
        assert "scripts/run_tests.py" in document
    assert 'make test-for FILES="' in (runner.ROOT / "AGENTS.md").read_text()
