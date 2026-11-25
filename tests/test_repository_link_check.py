"""The repository link check at the start of a combined run (REQ-002): offline, no model call."""

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from orchestrator import orchestration_controller as controller
from runtime import interactive_budget

from tests.test_multi_repo_controller import checkout

LINKED = {"web": {"config.js": 'export const API = "http://ledger:8080";\n'}, "ledger": {}}
UNLINKED = {"web": {}, "ledger": {}}


class Started(BaseException):
    """The run reached its session: it would hold its output and start."""


def start(tmp_path, monkeypatch, repos, *extra, terminal=False, answer=None, progress=None):
    """Start an assessment up to its session; returns the readline calls and start-check rows."""
    asked, rows = [], []
    monkeypatch.setattr(controller, "_assessment_runtime_fingerprint", lambda: "a" * 64)
    monkeypatch.setattr(controller, "_assessment_session", lambda *a, **k: (_ for _ in ()).throw(Started()))
    monkeypatch.setattr(
        interactive_budget,
        "can_prompt",
        lambda **flags: terminal and not (flags["non_interactive"] or flags["quiet"] or flags["json_output"]),
    )
    monkeypatch.setattr(controller, "_restart_readline", lambda: asked.append(True) or answer)
    monkeypatch.setattr(controller, "_restart_write", lambda text: None)
    check = controller._assessment_repository_links
    monkeypatch.setattr(
        controller, "_assessment_repository_links", lambda *a, **k: rows.append(check(*a, **k)) or rows[-1]
    )
    argv = []
    for name, files in repos.items():
        checkout(tmp_path / name)
        for path, text in files.items():
            (tmp_path / name / path).write_text(text)
        argv += ["--repo", str(tmp_path / name)]
    argv += ["--output", str(tmp_path / "out"), "--hard-budget", "5", "--trust-mode", "trusted", "--model", "haiku"]
    with pytest.raises(Started):
        controller.assess_repositories(
            [*argv, *extra], host_factory=lambda *a: pytest.fail("no model call"), progress=progress
        )
    return asked, rows


def test_linked_repositories_start_without_a_question(tmp_path, monkeypatch):
    asked, rows = start(tmp_path, monkeypatch, LINKED, terminal=True)
    assert asked == [] and rows == [None]


@pytest.mark.parametrize("answer", ["no\n", "\n", "", "yess\n"])
def test_only_an_explicit_yes_continues_without_a_link(tmp_path, monkeypatch, answer):
    with pytest.raises(controller.CallError, match="no link to the other selected repositories found for ledger, web"):
        start(tmp_path, monkeypatch, UNLINKED, terminal=True, answer=answer)
    out = tmp_path / "out"
    # The stop comes before the run holds its output: nothing is left to resume.
    assert not (out / ".assessment-state.json").exists() and not (out / ".assessment-work").exists()


@pytest.mark.parametrize("answer", ["yes\n", "YES\n", "y\n"])
def test_yes_starts_the_run_and_keeps_the_warning(tmp_path, monkeypatch, answer):
    asked, rows = start(tmp_path, monkeypatch, UNLINKED, terminal=True, answer=answer)
    assert asked == [True]
    assert rows[0][:2] == ("⚠", "Repo links") and "ledger, web" in rows[0][2]


@pytest.mark.parametrize("extra, terminal", [((), False), (("--non-interactive",), True), (("--quiet",), True)])
def test_without_a_person_at_the_terminal_the_start_warns_and_continues(tmp_path, monkeypatch, extra, terminal):
    asked, rows = start(tmp_path, monkeypatch, UNLINKED, *extra, terminal=terminal)
    assert asked == []
    assert rows[0][0] == "⚠" and "does not prove" in rows[0][2] and "one combined report" in rows[0][2]


def test_the_progress_feed_receives_the_warning(tmp_path, monkeypatch):
    lines = []
    asked, _ = start(tmp_path, monkeypatch, UNLINKED, terminal=True, progress=lines.append)
    assert asked == [] and any(line.startswith("Warning: no link") for line in lines)


@pytest.mark.parametrize("extra, repos", [(("--resume",), UNLINKED), (("--rebuild",), UNLINKED), ((), {"web": {}})])
def test_one_repository_resume_and_rebuild_skip_the_check(tmp_path, monkeypatch, extra, repos):
    monkeypatch.setattr("contexts.repository_links.find_links", lambda *a: pytest.fail("no link check"))
    asked, rows = start(tmp_path, monkeypatch, repos, *extra, terminal=True)
    assert asked == [] and rows == []


def test_skip_preflight_skips_the_check():
    scope = SimpleNamespace(repositories=(1, 2))
    new = SimpleNamespace(resume=False, rebuild=False)
    assert controller._repository_link_check_applies(new, scope)
    assert not controller._repository_link_check_applies(SimpleNamespace(**vars(new), skip_preflight=True), scope)


def test_skip_preflight_reaches_the_controller(tmp_path, monkeypatch):
    from appsec_analyzer import cli, codex_cli

    cli._engine_imports()
    monkeypatch.setattr(codex_cli, "preflight", lambda **kw: {"version": codex_cli.MINIMUM_VERSION})
    seen = []
    for name in ("web", "ledger"):
        checkout(tmp_path / name)
    monkeypatch.setattr(controller, "assess_main", lambda request, **kw: seen.append(request.namespace()) or 0)
    argv = ["assess", "--repo", str(tmp_path / "web"), "--repo", str(tmp_path / "ledger")]
    argv += ["--output", str(tmp_path / "out"), "--profile", "codex-cli", "--non-interactive", "--skip-preflight"]
    assert cli.main(argv) == 0
    assert seen[0].skip_preflight is True


def test_the_run_reuses_the_inventories_the_check_computed(tmp_path, monkeypatch):
    from analyzers import route_inventory

    scans = []
    real = route_inventory.build_inventory
    monkeypatch.setattr(route_inventory, "build_inventory", lambda root: scans.append(root) or real(root))
    monkeypatch.setattr(controller, "_PREPARED_INVENTORIES", {})
    start(tmp_path, monkeypatch, LINKED)
    # The architecture step asks for the same scope's inventories once the run holds its output.
    scope = controller._PREPARED_INVENTORIES and next(iter(controller._PREPARED_INVENTORIES.values()))[0]
    assert len(scans) == 2 and scope is not None
    controller._assessment_inventories(scope)
    assert len(scans) == 2 and not controller._PREPARED_INVENTORIES
    controller._assessment_inventories(scope)
    assert len(scans) == 4
