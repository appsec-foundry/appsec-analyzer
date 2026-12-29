"""Source access is read-only and confined to the repository (VER-017)."""

from __future__ import annotations

import pytest

from appsec_verifier.agent.source_reader import SourceAccessError, SourceReader


def _repo(tmp_path):
    (tmp_path / "routes").mkdir()
    (tmp_path / "routes" / "basket.ts").write_text("\n".join(f"line {i}" for i in range(1, 101)))
    (tmp_path / "secret.txt").write_text("outside-of-routes but inside repo")
    return SourceReader(tmp_path, context_lines=5)


def test_read_window_around_line(tmp_path):
    r = _repo(tmp_path)
    w = r.read_window("routes/basket.ts", around_line=50)
    assert w["start_line"] == 45
    assert "line 50" in w["text"] and "line 44" not in w["text"]


def test_traversal_refused(tmp_path):
    r = _repo(tmp_path)
    with pytest.raises(SourceAccessError):
        r.read_window("../../etc/passwd")


def test_absolute_path_refused(tmp_path):
    r = _repo(tmp_path)
    with pytest.raises(SourceAccessError):
        r.read_window("/etc/passwd")


def test_missing_file_refused(tmp_path):
    r = _repo(tmp_path)
    with pytest.raises(SourceAccessError):
        r.read_window("routes/nope.ts")


@pytest.mark.parametrize("relpath", [".env", ".env.local", "config/.env.production", ".ENV", ".git/config",
                                     "sub/.git/config", ".git", ".aws/credentials", "certs/server.key",
                                     "certs/tls.PEM", ".ssh/id_ed25519", ".codex/auth.json", ".config/gh/hosts.yml",
                                     ".envrc", "id_rsa", ".npmrc", ".git-credentials",
                                     "prod.env", ".env-prod", "deploy/.env_staging", "credentials.json",
                                     "config/secrets.yml", "infra/terraform.tfstate", "terraform.tfstate.backup",
                                     ".yarnrc.yml", ".dockerconfigjson", "service-account.json"])
def test_files_holding_secrets_are_refused(tmp_path, relpath):
    """Credential stores and VCS internals never reach the model, though inside the repository (VER-016)."""
    r = _repo(tmp_path)
    target = tmp_path / relpath
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.name != ".git":
        target.write_text("DB_PASSWORD=hunter2-real\n")
    else:
        target.write_text("gitdir: /elsewhere\n")
    with pytest.raises(SourceAccessError, match="not read") as exc:
        r.read_window(relpath)
    assert "hunter2" not in str(exc.value)
    assert not r.search("DB_PASSWORD")["matches"]


def test_symlink_to_a_secret_file_is_refused(tmp_path):
    r = _repo(tmp_path)
    (tmp_path / ".env").write_text("DB_PASSWORD=hunter2-real\n")
    (tmp_path / "routes" / "settings.ts").symlink_to(tmp_path / ".env")
    with pytest.raises(SourceAccessError, match="not read"):
        r.read_window("routes/settings.ts")


@pytest.mark.parametrize("relpath", [".env.example", "config/.env.sample", "src/environment.ts", "keys.ts"])
def test_env_templates_and_ordinary_sources_stay_readable(tmp_path, relpath):
    r = _repo(tmp_path)
    (tmp_path / relpath).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / relpath).write_text("API_URL=https://app.example.com\n")
    assert "API_URL" in r.read_window(relpath)["text"]


# ── find: locate files without guessing (VER-050) ─────────────────────────────

def _find_repo(tmp_path):
    for rel in ("routes/feedback.ts", "routes/login.ts", "frontend/feedback.component.ts",
                "feedback/helper.ts", "node_modules/pkg/feedback.ts", "certs/feedback.pem", ".git/feedback-head"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("x")
    (tmp_path / ".env").write_text("DB_PASSWORD=hunter2-real\n")
    return SourceReader(tmp_path)


def test_find_locates_files_by_substring_and_ranks_name_matches_first(tmp_path):
    r = _find_repo(tmp_path)
    assert r.find("feedback.ts")["matches"] == ["routes/feedback.ts"]   # not the vendor copy, not the component
    names = r.find("feedback")["matches"]
    assert {"routes/feedback.ts", "frontend/feedback.component.ts", "feedback/helper.ts"} <= set(names)
    assert names[-1] == "feedback/helper.ts"   # "feedback" only in the path, not the name: ranked last


def test_find_excludes_secrets_vendor_and_vcs(tmp_path):
    matches = _find_repo(tmp_path).find("feedback")["matches"]
    assert not any("node_modules" in m or m.endswith(".pem") or ".git" in m for m in matches)


def test_find_stays_in_the_repository(tmp_path):
    outside = tmp_path.parent / "outside_secret.ts"
    outside.write_text("x")
    r = _find_repo(tmp_path)
    (tmp_path / "link.ts").symlink_to(outside)        # a symlinked file resolves outside the repository
    assert "link.ts" not in r.find("link")["matches"]
    assert r.find("outside_secret")["matches"] == []


def test_find_rejects_an_empty_query(tmp_path):
    with pytest.raises(SourceAccessError):
        _find_repo(tmp_path).find("")


def _search_repo(tmp_path):
    (tmp_path / "routes").mkdir()
    (tmp_path / "routes" / "payment.ts").write_text("export function getPaymentMethods () {\n  return 1\n}\n")
    (tmp_path / "server.ts").write_text("import * as payment from './routes/payment'\n"
                                        "app.get('/api/Cards', utils.asyncHandler(payment.getPaymentMethods()))\n")
    (tmp_path / ".env").write_text("GETPAYMENTMETHODS_KEY=s3cr3t\n")
    (tmp_path / "id_rsa").write_text("getPaymentMethods private key\n")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("getPaymentMethods\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.js").write_text("getPaymentMethods\n")
    (tmp_path / "blob.bin").write_bytes(b"getPaymentMethods\x00\x01")
    return SourceReader(tmp_path)


def test_search_finds_a_symbol_inside_another_file(tmp_path):
    """VER-050: the registration of a handler in another file, with path, line and the line itself."""
    out = _search_repo(tmp_path).search("getPaymentMethods")
    found = {(m["path"], m["line"]) for m in out["matches"]}
    assert found == {("routes/payment.ts", 1), ("server.ts", 2)} and out["truncated"] is False
    assert "more_files" not in out
    line = next(m["text"] for m in out["matches"] if m["path"] == "server.ts")
    assert line.startswith("app.get('/api/Cards'")


def test_search_excludes_secrets_vcs_vendor_and_binary_files(tmp_path):
    """Refused case: credential files, keys, .git, vendor trees and binary files never answer a search."""
    paths = {m["path"] for m in _search_repo(tmp_path).search("getpaymentmethods")["matches"]}
    assert paths == {"routes/payment.ts", "server.ts"}
    assert _search_repo_matches(tmp_path / "again", "s3cr3t") == []


def _search_repo_matches(path, text):
    path.mkdir()
    return _search_repo(path).search(text)["matches"]


def test_search_stays_in_the_repository_and_bounds_its_answer(tmp_path):
    outside = tmp_path.parent / "outside_search.ts"
    outside.write_text("getPaymentMethods outside\n")
    r = _search_repo(tmp_path)
    (tmp_path / "link.ts").symlink_to(outside)           # a symlinked file resolves outside the repository
    assert all(m["path"] != "link.ts" for m in r.search("outside")["matches"])
    (tmp_path / "many.ts").write_text("\n".join("needle " + "x" * 400 for _ in range(60)))
    out = r.search("needle")
    assert len(out["matches"]) == 40 and out["truncated"] is True
    assert all(len(m["text"]) <= 200 for m in out["matches"])
    assert out["more_files"] == [{"path": "many.ts", "lines": 20}]


def test_search_names_a_definition_the_walk_reaches_after_the_line_limit(tmp_path):
    """VER-050: usages that come first in the walk do not hide the file that defines the symbol; the further
    files carry only path and count, and the excluded files stay out of that list too (refused case)."""
    r = _search_repo(tmp_path)
    (tmp_path / "a_usages.ts").write_text("\n".join(f"use(getPaymentMethods) // {i}" for i in range(45)))
    out = r.search("getPaymentMethods")
    assert len(out["matches"]) == 40 and {m["path"] for m in out["matches"]} == {"a_usages.ts"}
    assert out["truncated"] is True
    assert out["more_files"] == [{"path": "a_usages.ts", "lines": 5}, {"path": "server.ts", "lines": 1},
                                 {"path": "routes/payment.ts", "lines": 1}]


def test_search_counts_a_directory_of_many_further_files_as_one_entry(tmp_path):
    """Copies in one directory, such as fixtures or generated code, do not crowd a single definition out of the
    list of further files."""
    (tmp_path / "a.ts").write_text("needle\n")
    (tmp_path / "fixtures").mkdir()
    for i in range(5):
        (tmp_path / "fixtures" / f"f{i}.ts").write_text("needle\nneedle\n")
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "def.ts").write_text("const needle = 1\n")
    out = SourceReader(tmp_path).search("needle", limit=1, file_limit=2)
    assert out["more_files"] == [{"path": "fixtures/", "files": 5, "lines": 10}, {"path": "lib/def.ts", "lines": 1}]
    assert out["truncated"] is True


def test_search_bounds_the_list_of_further_files(tmp_path):
    for name in ("a.ts", "b.ts", "c.ts", "d.ts"):
        (tmp_path / name).write_text("needle\n")
    out = SourceReader(tmp_path).search("needle", limit=1, file_limit=2)
    assert [m["path"] for m in out["matches"]] == ["a.ts"]
    assert out["more_files"] == [{"path": "b.ts", "lines": 1}, {"path": "c.ts", "lines": 1}]
    assert out["truncated"] is True


class _EveryFile(SourceReader):
    """The reference answer: every file masked before it is searched."""

    def _masking_may_add(self, needle):
        return True


def _masked_repo(tmp_path):
    from appsec_verifier.auth.sessions import SessionManager

    (tmp_path / "config.ts").write_text('password = "hunter2xyz"\n{"accessToken": 207391}\n'
                                        "Authorization: Bearer abcdefgh12345\nconst limit = 3\n")
    (tmp_path / "session.ts").write_text("const cookie = 'sessionValue77'\n")
    (tmp_path / "plain.ts").write_text("const limit = 4\nrouter.get('/api/Cards')\n")
    return SessionManager([{"role": "account-1", "auth": {"token_env": "TOKEN"}}], None,
                          env={"TOKEN": "sessionValue77"})


@pytest.mark.parametrize("text", ["const limit", "api/Cards", "withheld", "credential", '": "', "[cred",
                                  "account-1 tok", "hunter2xyz", "sessionValue77", "207391", "bearer"])
def test_search_answers_as_if_every_file_were_masked(tmp_path, text):
    """Skipping the files that lack the string changes no answer, also for a string only masking puts into a file,
    and no secret value is found (VER-016)."""
    sessions = _masked_repo(tmp_path)
    out = SourceReader(tmp_path, sessions=sessions).search(text)
    assert out == _EveryFile(tmp_path, sessions=sessions).search(text)
    assert not any(s in m["text"] for m in out["matches"] for s in ("hunter2xyz", "sessionValue77", "207391"))


def test_search_finds_what_only_masking_puts_into_a_file(tmp_path):
    """A placeholder and the quotes around a masked number are found as the model sees the file."""
    reader = SourceReader(tmp_path, sessions=_masked_repo(tmp_path))
    assert [(m["path"], m["line"]) for m in reader.search("withheld")["matches"]] == [
        ("config.ts", 1), ("config.ts", 2), ("config.ts", 3)]
    assert [(m["path"], m["line"]) for m in reader.search('": "')["matches"]] == [("config.ts", 2)]
    assert [m["path"] for m in reader.search("account-1 tok")["matches"]] == ["session.ts"]


def test_search_masks_only_the_files_that_hold_the_string(tmp_path, monkeypatch):
    """Masking is most of a search's time, so a file without the string is not masked; every file is when the
    string reaches into a placeholder or the placeholders cannot be listed (refused shortcut)."""
    from appsec_verifier.agent import source_reader

    sessions = _masked_repo(tmp_path)
    masked, real = [], source_reader.model_data
    monkeypatch.setattr(source_reader, "model_data", lambda text, s=None: masked.append(text) or real(text, s))

    def count(reader, text):
        masked.clear()
        reader.search(text)
        return len(masked)

    class Unlisted:
        def redact(self, value):
            return value

    assert count(SourceReader(tmp_path, sessions=sessions), "api/Cards") == 1
    assert count(SourceReader(tmp_path), "const limit") == 2
    assert count(SourceReader(tmp_path, sessions=sessions), "account-1 tok") == 3
    assert count(SourceReader(tmp_path, sessions=sessions), '": "') == 3
    assert count(SourceReader(tmp_path, sessions=Unlisted()), "api/Cards") == 3


@pytest.mark.parametrize("text", ["", "ab", "  a ", "x" * 201, "a\x00bc"])
def test_search_rejects_a_query_out_of_bounds(tmp_path, text):
    with pytest.raises(SourceAccessError):
        _search_repo(tmp_path).search(text)


def test_model_source_masks_credentials_before_selecting_lines_and_cutting(tmp_path):
    from appsec_verifier.auth.sessions import SessionManager

    sessions = SessionManager([{"role": "demo", "auth": {"token_env": "TOKEN"}}], None, env={"TOKEN": "testCanary123"})
    reader = SourceReader(tmp_path, max_bytes=100, sessions=sessions)
    source = tmp_path / "example.txt"
    source.write_text("-----BEGIN PRIVATE KEY-----\nprivate-canary\n-----END PRIVATE KEY-----\n"
                      "selected = 'testCanary123'\napi_key = 'sourceCanary'\n")
    assert reader.read_window(source.name, around_line=2, context=0)["text"] == ""
    assert reader.read_window(source.name, around_line=4, context=0)["text"].startswith("selected")
    assert "Canary" not in reader.read_window(source.name)["text"]
    assert reader.search("private-canary")["matches"] == []
    assert "testCanary" not in reader.search("selected")["matches"][0]["text"]


def test_model_source_masks_common_camel_case_fields_and_numeric_json(tmp_path):
    source = tmp_path / "config.txt"
    source.write_text('clientSecret = "sourceCanary"\n{"accessToken": 207391}\n'
                      'echo sourceCanary 207391\npassword: |-\n  blockCanary\n'
                      'api_key = "incompleteCanary')
    excerpt = SourceReader(tmp_path).read_window(source.name)["text"]
    assert "Canary" not in excerpt and "207391" not in excerpt
    assert "clientSecret" in excerpt and "accessToken" in excerpt


@pytest.mark.parametrize("relpath", [".env.example", ".env-sample", "example.env", "prod.example.env",
                                     "src/secrets.service.ts", "src/credentials.ts", "src/environment.ts", "env.js",
                                     "routes/credentials.py", "main.tf"])
def test_code_and_templates_with_similar_names_stay_readable(tmp_path, relpath):
    r = _repo(tmp_path)
    target = tmp_path / relpath
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("findMe()\n")
    assert "findMe" in r.read_window(relpath)["text"]
    assert [m["path"] for m in r.search("findMe")["matches"]] == [relpath]


def test_php_constants_that_hold_secrets_are_masked(tmp_path):
    r = _repo(tmp_path)
    (tmp_path / "wp-config.php").write_text(
        "define('DB_PASSWORD', 'hunter2-real');\ndefine( \"SECURE_AUTH_KEY\", \"s1-real\" );\n"
        "define('NONCE_SALT','it\\'s-real');\ndefine('DB_NAME', 'shop');\ndefine('PAGE_KEY', 'home');\n")
    text = r.read_window("wp-config.php")["text"]
    assert "real" not in text and text.count("[credential withheld]") == 3
    assert "'shop'" in text and "'home'" in text and text.count("\n") >= 4
