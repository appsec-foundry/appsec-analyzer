"""Shared fixtures for standalone engine tests."""

from __future__ import annotations

import argparse
import faulthandler
import os
import signal
import subprocess
import sys
import time
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


SLOW_TESTS = ROOT / "tests" / "slow-tests.txt"
SLOW_SECONDS = 1.0
# Slow, but part of --fast: whole runs through the command and the controller, and the test catalog.
ALWAYS_FAST = (
    "tests/test_controller_e2e.py::test_headless_runner_publishes_through_the_cli_transport",
    "tests/test_controller_fixture.py::test_each_aspect_gets_its_own_jobs_and_an_aspect_without_candidates_gets_none",
    "tests/test_run_tests.py::test_every_python_source_has_a_reviewed_route_or_full_suite_reason",
)


def _part(value: str) -> tuple[int, int]:
    number, _, total = value.partition("/")
    if number.isdecimal() and total.isdecimal() and 1 <= int(number) <= int(total):
        return int(number), int(total)
    raise argparse.ArgumentTypeError(f"{value!r} is not N/M with N from 1 to M")


def pytest_addoption(parser):
    parser.addoption("--part", type=_part, metavar="N/M", help="run only part N of M of the selected tests")
    parser.addoption("--fast", action="store_true", help=f"leave out the tests in tests/{SLOW_TESTS.name}")
    parser.addoption(
        "--record-slow", action="store_true", help=f"after the run, write tests/{SLOW_TESTS.name} from its durations"
    )


def pytest_configure(config):
    if config.getoption("--record-slow") and not hasattr(config, "workerinput"):
        config.pluginmanager.register(_SlowTests(), "slow-tests")


def _function(nodeid: str) -> str:
    return nodeid.partition("[")[0]


class _SlowTests:
    """The functions of which a case took SLOW_SECONDS or longer, setup and teardown included."""

    def __init__(self):
        self.seconds: dict[str, float] = {}

    def pytest_runtest_logreport(self, report):
        self.seconds[report.nodeid] = self.seconds.get(report.nodeid, 0.0) + report.duration

    def pytest_sessionfinish(self):
        slow = {_function(nodeid) for nodeid, seconds in self.seconds.items() if seconds >= SLOW_SECONDS}
        SLOW_TESTS.write_text(
            f"# Tests of {SLOW_SECONDS:g} s or longer, left out of pull requests (--fast). Written by `make slow-tests`.\n"
            + "".join(f"{name}\n" for name in sorted(slow)),
            encoding="utf-8",
        )


def pytest_collection_modifyitems(config, items):
    chosen = list(items)
    if config.getoption("--fast"):
        slow = set(SLOW_TESTS.read_text(encoding="utf-8").splitlines()) - set(ALWAYS_FAST)
        chosen = [item for item in chosen if _function(item.nodeid) not in slow]
    if part := config.getoption("--part"):
        # By the test's name, so that a test stays in its part when others are added.
        number, total = part
        chosen = [item for item in chosen if zlib.crc32(item.nodeid.encode()) % total == number - 1]
    if len(chosen) != len(items):
        kept = set(chosen)
        config.hook.pytest_deselected(items=[item for item in items if item not in kept])
        items[:] = chosen


@pytest.fixture(autouse=True)
def claude_cli_reports_subscription(monkeypatch):
    """Billing detection must not depend on the developer's real Claude login."""
    from appsec_analyzer.assessment import console
    from appsec_analyzer.engine import initialize

    initialize()
    from runtime.analyst_host import clear_claude_auth_status

    clear_claude_auth_status()
    console._claude_cli_bills_api.cache_clear()
    console._claude_cli_provider.cache_clear()
    monkeypatch.setenv("APPSEC_CLAUDE_EXECUTABLE", "/nonexistent/claude")
    for name in list(os.environ):
        if console._CLAUDE_BASE_URL.fullmatch(name) or console._CLAUDE_CLOUD_SWITCH.fullmatch(name):
            monkeypatch.delenv(name)
    # A run keeps its budget and progress on the class; the next test in this process starts without them.
    for name, value in {"path": None, "last_retry": None, "max_parallel": None, "budget": None}.items():
        monkeypatch.setattr(console._AssessmentProgress, name, value)
    monkeypatch.setattr(console._AssessmentProgress, "show_costs", False)
    yield
    clear_claude_auth_status()
    console._claude_cli_bills_api.cache_clear()
    console._claude_cli_provider.cache_clear()


@pytest.fixture(autouse=True)
def stall_watch_ends_with_its_test():
    """A diagnostic log that a test leaves open keeps its timer and signal handler; the next test starts without."""
    alarm = getattr(signal, "SIGALRM", None)
    if alarm is None:
        yield
        return
    previous = signal.getsignal(alarm)
    yield
    if signal.getsignal(alarm) is not previous:
        signal.setitimer(signal.ITIMER_REAL, 0)
        faulthandler.unregister(alarm)
        signal.signal(alarm, signal.SIG_DFL if previous is None else previous)


@pytest.fixture
def run_plugin_script():
    """Run one repository-owned engine script without a shell."""

    def run(
        script: str, *args: str, check: bool = True, env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        relative = Path(script)
        target = (SCRIPTS / relative).resolve()
        if relative.is_absolute() or SCRIPTS not in target.parents or not target.is_file():
            raise ValueError("script must name an existing file under scripts/")

        environment = os.environ.copy()
        search_path = [str(SCRIPTS), str(ROOT)]
        if environment.get("PYTHONPATH"):
            search_path.append(environment["PYTHONPATH"])
        environment["PYTHONPATH"] = os.pathsep.join(search_path)
        environment["CLAUDE_PLUGIN_ROOT"] = str(ROOT)
        # A test's own values, such as another plugin root, override the defaults.
        environment.update(env or {})
        return subprocess.run(
            [sys.executable, str(target), *map(str, args)],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            check=check,
        )

    return run


@pytest.fixture
def berlin_time():
    """Local time is German time during the test, by a rule that needs no time zone data."""
    if not hasattr(time, "tzset"):
        pytest.skip("the time zone cannot be set on this system")
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("TZ", "CET-1CEST,M3.5.0,M10.5.0/3")
        time.tzset()
        yield
    time.tzset()


@pytest.fixture
def output_dir(tmp_path: Path) -> Path:
    """An empty run output directory; modules that need their own layout define a local fixture."""
    directory = tmp_path / "output"
    directory.mkdir()
    return directory
