from __future__ import annotations

import os
import time

import pytest

from appsec_verifier import cli
from appsec_verifier.agent import tools as agent_tools


@pytest.fixture(autouse=True)
def _no_implicit_live_browser(request, monkeypatch):
    """Unit/CLI tests must inject a browser; only the opt-in browser module may start Chrome."""
    if request.node.path.name == "test_browser_live.py":
        return
    from appsec_verifier.tools.browser import ProofBrowser

    original = ProofBrowser.__init__

    def refused(_headless):
        raise AssertionError("offline tests must supply a fake browser launcher")

    def initialize(self, *args, **kwargs):
        kwargs.setdefault("launcher", refused)
        original(self, *args, **kwargs)

    monkeypatch.setattr(ProofBrowser, "__init__", initialize)


@pytest.fixture(autouse=True)
def time_zone():
    """Reports show local time; tests run in UTC whatever the machine uses, and `time_zone(name)` picks another."""
    if not hasattr(time, "tzset"):
        yield lambda name: pytest.skip("the time zone cannot be set on this system")
        return
    before = os.environ.get("TZ")

    def use(name):
        os.environ.pop("TZ", None) if name is None else os.environ.update(TZ=name)
        time.tzset()

    use("UTC")
    yield use
    use(before)


@pytest.fixture(autouse=True)
def _plain_console(monkeypatch):
    """Console colour follows NO_COLOR, FORCE_COLOR and the terminal; tests start
    from plain output whatever the developer's environment sets."""
    for name in ("FORCE_COLOR", "NO_COLOR", "COLORTERM"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(cli, "_logo_shown", False)


@pytest.fixture(autouse=True)
def _no_implicit_run_plan(request, monkeypatch):
    """`verify` asks the model for a plan first (VER-084). The scripted planners of the other tests answer steps
    only, so there the run goes on without a plan, as after a failed call; test_run_plan.py runs the real one."""
    if request.node.path.name != "test_run_plan.py":
        from appsec_verifier import run_plan

        monkeypatch.setattr(run_plan, "make", lambda *a, **k: run_plan.RunPlan("none", "not planned in this test"))


@pytest.fixture(autouse=True)
def _temporary_data_directory(tmp_path_factory):
    """A run without --output writes below the user data directory (VER-058); tests get a temporary one. Its own
    MonkeyPatch, so a test's monkeypatch.undo() cannot send a run into the developer's home."""
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("XDG_DATA_HOME", str(tmp_path_factory.mktemp("data")))
        yield


REAL_MODEL_TEST = cli._model_test


@pytest.fixture(autouse=True)
def _passing_model_test(monkeypatch):
    """`verify` asks the model once before the first finding (VER-032). Most tests
    fake the planner without a host, so the test passes here; the tests of the
    model test itself restore REAL_MODEL_TEST."""
    from appsec_verifier.preflight import Check

    monkeypatch.setattr(cli, "_model_test",
                        lambda factory, budget, **_: Check("Model test", "ok", "fake model answered"))


REAL_PROBE_FIRST = agent_tools.probe_first


@pytest.fixture(autouse=True)
def _probe_already_ran(monkeypatch):
    """The control-character probe is the first injection experiment on an input (VER-054). Most tests exercise
    another form, so they start as if the probe had run there; the tests of that order ask for probe_gate."""
    monkeypatch.setattr(agent_tools, "probe_first", lambda cwe, plan, accepted: None)


@pytest.fixture(autouse=True)
def _unpaced_requests(monkeypatch):
    """Request pacing (VER-015) would sleep 1/rate_rps between requests in every test that sends some; tests skip
    the wait. The pacing tests inject their own sleep, or pass time.sleep where they measure real spacing."""
    from appsec_verifier.limits import RunBudget

    monkeypatch.setattr(RunBudget.__init__, "__defaults__", (time.monotonic, lambda seconds: None))


@pytest.fixture
def probe_gate(monkeypatch):
    """The order of VER-054 as a run has it: another form waits for the probe."""
    monkeypatch.setattr(agent_tools, "probe_first", REAL_PROBE_FIRST)
