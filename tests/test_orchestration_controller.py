from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import orchestrator.orchestration_controller as controller
import pytest

ROOT = Path(__file__).resolve().parents[1]


# ── The blocked-lock question is decided here, not in the runtime ────────────
#
# A headless run printed the full "Held lock" menu into its log and then died at
# the controller gate (2026-09-05). The runtime was told to skip the question
# "under APPSEC_HEADLESS=1" — a condition it cannot evaluate, because it reads
# the action, never the environment. The decision now rides in the action.


def test_compose_if_ready_requires_llm_fragments(tmp_path):
    """No render fragments on disk → cannot compose, caller must dispatch Stage 2."""
    output = tmp_path / "out"
    (output / ".fragments").mkdir(parents=True)
    (output / "threat-model.yaml").write_text("meta: {}\n", encoding="utf-8")
    assert controller._compose_if_ready(output, "") is False


def test_compose_if_ready_blocks_when_requirements_export_fails(tmp_path, monkeypatch):
    output = tmp_path / "out"
    fragments = output / ".fragments"
    fragments.mkdir(parents=True)
    (fragments / "ms-verdict.json").write_text("{}", encoding="utf-8")
    (fragments / "security-architecture.md").write_text("## 6. Security Architecture\n", encoding="utf-8")

    def fake_run(cmd, **_kwargs):
        if any("renderers/compose_threat_model.py" in str(part) for part in cmd):
            (output / "threat-model.md").write_text("# Threat Model\n", encoding="utf-8")
        returncode = 1 if any("model/emit_requirement_trace_to_model.py" in str(part) for part in cmd) else 0
        return subprocess.CompletedProcess(cmd, returncode, "", "incomplete requirements assessment")

    monkeypatch.setattr(controller.subprocess, "run", fake_run)
    assert controller._compose_if_ready(output, "") is False
    blocked = json.loads((output / ".compose-blocked.json").read_text(encoding="utf-8"))
    assert blocked["step"] == "model/emit_requirement_trace_to_model.py"
    # The stop names the step and its last output line.
    assert controller._compose_blocker(output) == (
        "in model/emit_requirement_trace_to_model.py: incomplete requirements assessment"
    )


def test_a_failed_report_check_names_its_issues_not_its_raw_report(tmp_path, monkeypatch):
    output = tmp_path / "out"
    fragments = output / ".fragments"
    fragments.mkdir(parents=True)
    (fragments / "ms-verdict.json").write_text("{}", encoding="utf-8")
    (fragments / "security-architecture.md").write_text("## 6. Security Architecture\n", encoding="utf-8")
    # A failed check before a long passing one: the stored detail keeps only the report's tail.
    report = {
        "toc_closure": {"check": "toc_closure", "issue_count": 1, "issues": ["unresolved TOC/link anchor: #gone"]},
        "contract": {"check": "contract", "issue_count": 0, "issues": [], "warnings": ["w" * 80] * 40},
    }

    def fake_run(cmd, **_kwargs):
        if any("renderers/compose_threat_model.py" in str(part) for part in cmd):
            (output / "threat-model.md").write_text("# Threat Model\n", encoding="utf-8")
        if "final_structure" in cmd:
            return subprocess.CompletedProcess(cmd, 1, json.dumps(report, indent=2), "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(controller.subprocess, "run", fake_run)
    assert controller._compose_if_ready(output, "") is False
    blocked = json.loads((output / ".compose-blocked.json").read_text(encoding="utf-8"))
    assert "toc_closure" not in blocked["detail"]
    assert controller._compose_blocker(output) == (
        "in validators/qa_checks.py final_structure: toc_closure: unresolved TOC/link anchor: #gone"
    )


def _valid_recon_signals() -> dict:
    keys = (
        "has_public_routes",
        "has_auth_surface",
        "has_role_concept",
        "has_secrets_in_repo",
        "has_ci_pipeline",
        "has_external_apis",
        "has_client_storage",
        "has_multi_tenancy_signal",
        "has_open_self_registration",
        "has_llm_surface",
    )
    return {
        "schema_version": 2,
        "signals": {key: False for key in keys},
        "signal_evidence": {key: {"status": "none", "locations": []} for key in keys},
        "signal_classification": {"has_open_self_registration": "deterministic"},
        "component_hints": [],
    }


def test_runtime_environment_opt_outs_are_absent():
    source = Path(controller.__file__).read_text(encoding="utf-8")
    assert "APPSEC_THIN_ORCHESTRATOR" not in source
    assert "APPSEC_CONTEXT_V2" not in source


# --- _emit / main: the CLI + exit-code boundary --------------------------------


# --- post-lock failure must release the lock -----------------------------------


# --- verbose/tracing markers ---------------------------------------------------


# --- _fetch_requirements arg modes ---------------------------------------------


# --- _run_script real failure + stream paths -----------------------------------


def test_run_script_raises_with_exit_code(monkeypatch):
    monkeypatch.setattr(
        controller,
        "_run_step",
        lambda *a, **k: subprocess.CompletedProcess(a, 5, stdout="", stderr="boom"),
    )
    with pytest.raises(controller.ControllerError) as excinfo:
        controller._run_script("whatever.py", [])
    assert excinfo.value.exit_code == 5
    assert "boom" in str(excinfo.value)


def test_run_script_streams_when_not_quiet(monkeypatch, capsys):
    monkeypatch.setattr(
        controller,
        "_run_step",
        lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout="OUT", stderr="ERR"),
    )
    controller._run_script("whatever.py", [], quiet=False)
    err = capsys.readouterr().err
    assert "OUT" in err
    assert "ERR" in err


# --- _prepasses WARN branch ----------------------------------------------------


# --- _duration_estimate fallbacks ----------------------------------------------


# --- _checkpoint_needs_render branches -----------------------------------------


# --- rebuild clean-slate note + actor-model env --------------------------------


def test_append_event_swallows_oserror(tmp_path):
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    # output_dir.mkdir() raises because the parent path is a file → swallowed.
    controller._append_event(blocker / "sub", "EVENT", "detail")


# ---------------------------------------------------------------------------
# Interactive orchestrator-model prompt signal (thin-path ACTION)
# ---------------------------------------------------------------------------


# --- Bootstrap-stub recovery (2026-07-19) -----------------------------------
# `model/triage_compute_ranking.py --bootstrap-yaml` leaves a `meta._bootstrap` stub
# when Phase 11 is cut off. Every gate in `next` only tested that
# threat-model.yaml EXISTS, so the stub passed as canonical and the run
# continued on an empty model.


# ---------------------------------------------------------------------------
# Deterministic yaml-derived export backstop (_export_if_configured)
# ---------------------------------------------------------------------------


class TestIacSurfaceDetection:
    def test_detects_a_top_level_marker(self, tmp_path):
        (tmp_path / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
        assert controller._has_iac_surface(tmp_path) is True

    def test_detects_a_nested_marker(self, tmp_path):
        nested = tmp_path / "services" / "api"
        nested.mkdir(parents=True)
        (nested / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
        assert controller._has_iac_surface(tmp_path) is True

    def test_detects_a_path_scoped_marker(self, tmp_path):
        workflows = tmp_path / ".github" / "workflows"
        workflows.mkdir(parents=True)
        (workflows / "ci.yml").write_text("on: push\n", encoding="utf-8")
        assert controller._has_iac_surface(tmp_path) is True

    def test_committed_agent_settings_are_a_surface_on_their_own(self, tmp_path):
        """A repository can carry a coding-agent posture and no IaC file at all;
        skipping the scan there would drop every agent_config check."""
        agent = tmp_path / ".claude"
        agent.mkdir()
        (agent / "settings.json").write_text('{"permissions": {"allow": []}}\n', encoding="utf-8")
        assert controller._has_iac_surface(tmp_path) is True

    @pytest.mark.parametrize(
        "relative",
        [
            "k8s/db.yaml",
            "deploy/overlays/prod/service.yml",
            "charts/api/Chart.yaml",
            "infra/main.tf",
            "compose.yaml",
            "Dockerfile.prod",
        ],
    )
    def test_kubernetes_helm_and_terraform_files_are_a_surface_on_their_own(self, tmp_path, relative):
        """The catalog checks these files even in a repository without a container file or workflow."""
        (tmp_path / relative).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / relative).write_text("x: 1\n", encoding="utf-8")
        assert controller._has_iac_surface(tmp_path) is True

    def test_a_bare_yml_outside_workflows_is_not_a_surface(self, tmp_path):
        (tmp_path / "config.yml").write_text("a: 1\n", encoding="utf-8")
        assert controller._has_iac_surface(tmp_path) is False

    def test_empty_repository_has_no_surface(self, tmp_path):
        assert controller._has_iac_surface(tmp_path) is False

    def test_pruned_directories_do_not_select_a_surface(self, tmp_path):
        vendored = tmp_path / "node_modules" / "pkg"
        vendored.mkdir(parents=True)
        (vendored / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
        assert controller._has_iac_surface(tmp_path) is False

    def test_hitting_the_entry_cap_fails_safe_to_true(self, tmp_path, monkeypatch):
        """An unwalked remainder must never silently drop the config scan."""
        (tmp_path / "a.txt").write_text("x", encoding="utf-8")
        monkeypatch.setattr(controller, "_IAC_WALK_MAX_ENTRIES", 0)
        assert controller._has_iac_surface(tmp_path) is True


class TestRetiredSelfReportedProvenance:
    """`signal_classification` and `component_hints[].classification` asked the
    producer to grade the reliability of its own output — a question a model
    that guesses cannot answer, and one no production code ever read. Both were
    `required`, so a wrong enum token in either killed a paid run.

    They stay declared until the next schema_version bump: `.recon-signals.json`
    is on the NEVER-delete list, so artifacts preserved from earlier runs still
    carry them and must keep validating under `additionalProperties: false`.
    """

    def _schema(self):
        return json.loads((ROOT / "schemas/recon-signals.schema.json").read_text(encoding="utf-8"))

    def test_neither_field_is_required(self):
        schema = self._schema()
        assert "signal_classification" not in schema["required"]
        assert "classification" not in schema["properties"]["component_hints"]["items"]["required"]

    def test_an_artifact_without_them_validates(self):
        value = _valid_recon_signals()
        value.pop("signal_classification")
        value["component_hints"] = [
            {"component_id": "backend-api", "component_type": "api-endpoint", "deployment_zones": ["internet"]}
        ]
        errors = list(controller.Draft202012Validator(self._schema()).iter_errors(value))
        assert errors == []

    def test_a_preserved_artifact_still_validates(self):
        """A run's own earlier output must not become invalid mid-migration."""
        value = _valid_recon_signals()
        value["component_hints"] = [
            {
                "component_id": "backend-api",
                "component_type": "api-endpoint",
                "deployment_zones": ["internet"],
                "classification": "deterministic",
            }
        ]
        errors = list(controller.Draft202012Validator(self._schema()).iter_errors(value))
        assert errors == []

    def test_the_producer_prompt_no_longer_teaches_the_retired_vocabulary(self):
        """The collision lived in the flattened template, not in the schema.

        `has_open_self_registration` appeared as an object-valued key whose inner
        `status` enum is `supporting|candidate|none`, and five lines later as a
        direct enum key valued `deterministic|llm-fallback`. Keeping either
        vocabulary in the prompt keeps the confusion available.
        """
        prompt = (ROOT / "agents/appsec-recon-scanner.md").read_text(encoding="utf-8")
        assert "signal_classification" not in prompt
        assert "llm-fallback" not in prompt


# ---------------------------------------------------------------------------
# REQ-010 — a declared --context source reaches the run or stops it
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# OR-8: a controller abort converges on the single terminator
# ---------------------------------------------------------------------------


def test_deterministic_steps_run_in_their_own_session(tmp_path):
    """A terminal Ctrl-C reaches the controller's cancellation, not the step, so it cannot become a failed run."""
    import os

    script = tmp_path / "session.py"
    script.write_text("import os\nprint(os.getsid(0), os.getpid())\n")
    completed = controller._run_script(str(script), [])
    child_session, child_pid = map(int, completed.stdout.split())
    assert child_session == child_pid != os.getsid(0)


# --- a stop request ends a running controller step -----------------------------


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    # A killed child that nobody reaped yet is gone for our purpose.
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return True
    return stat.rsplit(")", 1)[1].split()[0] != "Z"


def test_a_stop_request_ends_a_running_step_and_its_children(tmp_path, monkeypatch):
    from runtime.analyst_host import HostCancelled

    pid_file = tmp_path / "child.pid"
    # The step starts a grandchild, as a scanner would, and both would run for minutes.
    script = (
        "import subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(300)'])\n"
        f"open({str(pid_file)!r}, 'w').write(str(child.pid))\n"
        "time.sleep(300)\n"
    )
    monkeypatch.setattr(controller, "STEP_POLL_SECONDS", 0.05)
    stop = {"now": False}
    monkeypatch.setattr(controller, "_STEP_STOP", lambda: stop["now"])

    def request_stop():
        while not pid_file.exists() or not pid_file.read_text(encoding="utf-8"):
            time.sleep(0.02)
        stop["now"] = True

    import threading

    threading.Thread(target=request_stop, daemon=True).start()
    started = time.monotonic()
    with pytest.raises(HostCancelled, match="stopped"):
        controller._run_step([sys.executable, "-c", script])
    assert time.monotonic() - started < 30
    grandchild = int(pid_file.read_text(encoding="utf-8"))
    deadline = time.monotonic() + 5
    while _alive(grandchild) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not _alive(grandchild)


def test_a_step_without_stop_request_returns_its_output(monkeypatch):
    monkeypatch.setattr(controller, "STEP_POLL_SECONDS", 0.05)
    monkeypatch.setattr(controller, "_STEP_STOP", lambda: False)
    completed = controller._run_step(
        [
            sys.executable,
            "-c",
            "import sys, time; time.sleep(0.3); print('out'); print('err', file=sys.stderr); sys.exit(3)",
        ]
    )
    assert (completed.returncode, completed.stdout, completed.stderr) == (3, "out\n", "err\n")


def test_a_step_timeout_still_raises_and_ends_the_step(monkeypatch):
    monkeypatch.setattr(controller, "STEP_POLL_SECONDS", 0.05)
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        controller._run_step([sys.executable, "-c", "import time; time.sleep(300)"], timeout=0.3)
    assert time.monotonic() - started < 30


def test_stop_on_terminate_links_steps_to_the_run_and_restores_afterwards():
    state = SimpleNamespace(cancelled=False)
    before = controller._STEP_STOP
    with controller._stop_on_terminate(state):
        assert controller._STEP_STOP() is False
        state.cancelled = True
        assert controller._STEP_STOP() is True
    assert controller._STEP_STOP is before
