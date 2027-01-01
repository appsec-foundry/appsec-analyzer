"""Shared fixtures for standalone engine tests."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def _part(value: str) -> tuple[int, int]:
    number, _, total = value.partition("/")
    if number.isdecimal() and total.isdecimal() and 1 <= int(number) <= int(total):
        return int(number), int(total)
    raise argparse.ArgumentTypeError(f"{value!r} is not N/M with N from 1 to M")


def pytest_addoption(parser):
    parser.addoption("--part", type=_part, metavar="N/M", help="run only part N of M of the selected tests")


def pytest_collection_modifyitems(config, items):
    """Deal the tests out in turn, so that neighbouring slow tests end up in different parts."""
    if part := config.getoption("--part"):
        number, total = part
        chosen = set(sorted(item.nodeid for item in items)[number - 1 :: total])
        config.hook.pytest_deselected(items=[item for item in items if item.nodeid not in chosen])
        items[:] = [item for item in items if item.nodeid in chosen]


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
    yield
    clear_claude_auth_status()
    console._claude_cli_bills_api.cache_clear()
    console._claude_cli_provider.cache_clear()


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
