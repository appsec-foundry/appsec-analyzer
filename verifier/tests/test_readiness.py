"""The `check` command (VER-091): what is ready, what is missing and what that means. Nothing is contacted."""

from __future__ import annotations

import json
import sys

import pytest

from appsec_verifier import cli, readiness
from appsec_verifier.agent import HostUnavailable
from appsec_verifier.auth import browser_login
from appsec_verifier.tools import browser


@pytest.fixture
def machine(monkeypatch):
    """A machine where every part is ready; `lacks` takes parts away."""
    def resolve(profile, *, environ, check_access):
        assert check_access is False            # no request to the provider
        return None, {"runtime": "Claude CLI 2.1", "auth": "login"}

    monkeypatch.setattr(readiness, "resolve", resolve)
    monkeypatch.setattr(readiness.ProofBrowser, "check_available", staticmethod(lambda: None))
    monkeypatch.setattr(browser_login, "unavailable", lambda: None)

    def lacks(*names):
        if "model" in names:
            def missing(*_, **__):
                raise HostUnavailable("Claude CLI (`claude`) was not found on PATH")
            monkeypatch.setattr(readiness, "resolve", missing)
        if "browser" in names:
            def unavailable():
                raise browser.BrowserUnavailable("Playwright is not installed; run `pipx inject x`")
            monkeypatch.setattr(readiness.ProofBrowser, "check_available", staticmethod(unavailable))
        if "window" in names:
            monkeypatch.setattr(browser_login, "unavailable", lambda: "there is no display")
    return lacks


@pytest.mark.parametrize("missing, ready, code", [
    ((), [True, True, True], cli.EXIT_OK),
    (("browser", "window"), [True, False, False], cli.EXIT_OK),
    (("model",), [False, True, True], cli.EXIT_BLOCKED),
])
def test_json_names_each_part(machine, capsys, missing, ready, code):
    machine(*missing)
    assert cli.main(["check", "--json"]) == code
    result = json.loads(capsys.readouterr().out)
    assert result["kind"] == "readiness" and result["ok"] == ready[0]
    assert [part["ready"] for part in result["parts"]] == ready
    assert all(part["without"] and part["detail"] for part in result["parts"])


def test_the_text_says_what_is_lost_and_how_to_add_it(machine, capsys):
    machine("browser")
    assert cli.main(["check"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "pipx inject x" in out and "cross-site scripting cannot be confirmed" in out
    assert "test accounts need" not in out and "not tested against the provider" in out


def test_another_profile_is_checked_by_its_own_rules(monkeypatch, capsys):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    assert cli.main(["check", "--profile", "codex", "--json"]) == cli.EXIT_BLOCKED
    assert "OPENAI_API_KEY" in json.loads(capsys.readouterr().out)["parts"][0]["detail"]


def test_outside_linux_no_command_is_named_that_cannot_help(monkeypatch):
    monkeypatch.setitem(sys.modules, "playwright", None)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", None)
    monkeypatch.delenv(browser.CONTAINER_MARKER, raising=False)
    monkeypatch.setattr(browser.sys, "platform", "darwin")
    with pytest.raises(browser.BrowserUnavailable, match="needs Linux") as stop:
        browser.ProofBrowser.check_available()
    assert "pipx" not in str(stop.value)


def test_in_the_container_no_installation_is_proposed(monkeypatch):
    monkeypatch.setitem(sys.modules, "playwright", None)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", None)
    monkeypatch.setenv(browser.CONTAINER_MARKER, "1")
    assert browser_login.unavailable() == "the container image has no browser"
