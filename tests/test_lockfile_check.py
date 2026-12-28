"""REQ-058: which entries of dependency files contradict their own name, checksum or source."""

import json

import pytest

from appsec_analyzer import compromise_check
from appsec_analyzer.lockfile_check import compare

NPM = "https://registry.npmjs.org/"


def npm(**rows):
    packages = {f"node_modules/{name}": {"version": "1.0.0", **row} for name, row in rows.items()}
    return json.dumps({"lockfileVersion": 3, "packages": packages}, indent=1).encode()


def entry(package, digest="AAAA", **extra):
    return {"resolved": f"{NPM}{package}/-/x-1.0.0.tgz", "integrity": f"sha512-{digest}", **extra}


def found(files):
    signs, notes, unread = compare(files)
    assert not unread
    return [(r["sign"], r["file"], r["line"], r["package"]) for r in signs + notes]


YARN = """# yarn lockfile v1

"@s/a@^1.0.0", "@s/a@^1.0.1":
  version "1.0.1"
  resolved "https://registry.yarnpkg.com/@s/a/-/a-1.0.1.tgz#00"
  integrity sha512-AAAA

"cjs@npm:real@^1.0.0":
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/real/-/real-1.0.0.tgz#00"
  integrity sha512-BBBB
"""
BERRY = """__metadata:
  version: 8

"cjs@npm:real@^1.0.0":
  version: 1.0.0
  resolution: "real@npm:1.0.0"
  checksum: 10c0/aaaa
  languageName: node

"fs@patch:fs@npm%3A^2#optional!builtin":
  version: 2.0.0
  resolution: "fs@patch:fs@npm%3A2.0.0#optional!builtin"
  checksum: 10c0/bbbb

"fs@npm:^2":
  version: 2.0.0
  resolution: "fs@npm:2.0.0"
  checksum: 10c0/cccc

"shop@workspace:.":
  version: 0.0.0
  resolution: "shop@workspace:."
"""
PNPM = """lockfileVersion: '9.0'

packages:

  '@s/a@1.0.0':
    resolution: {integrity: sha512-AAAA}
    engines: {node: '>=8'}

  b@2.0.0:
    resolution: {integrity: sha512-BBBB}
"""


@pytest.mark.parametrize(
    "path, text",
    [
        ("yarn.lock", YARN),
        ("yarn.lock", BERRY),
        ("pnpm-lock.yaml", PNPM),
        ("requirements.txt", "requests==2.0  # see https://example.com/a\n--index-url https://pypi.org/simple\n"),
        ("requirements.txt", "--index-url http://localhost:3141/simple\n"),
        ("uv.lock", '[[package]]\nname = "a"\nsource = { registry = "https://pypi.org/simple" }\n'),
        ("poetry.lock", '[[package]]\nname = "a"\nversion = "1"\n'),
        ("package.json", '{"dependencies": {"a": "^1.0.0", "b": "npm:c@1", "d": "workspace:*", "e": "file:../e"}}'),
    ],
)
def test_ordinary_dependency_files_have_no_sign(path, text):
    assert found({path: text.encode()}) == []


def test_an_entry_that_loads_another_package_is_a_sign():
    assert found({"package-lock.json": npm(good=entry("good"), left=entry("evil"))}) == [
        ("other-package", "package-lock.json", 9, "left")
    ]
    changed = YARN.replace("/@s/a/-/", "/@s/b/-/")
    assert found({"yarn.lock": changed.encode()}) == [("other-package", "yarn.lock", 3, "@s/a")]
    changed = BERRY.replace('"real@npm:1.0.0"', '"evil@npm:1.0.0"')
    assert [row[0] for row in found({"yarn.lock": changed.encode()})] == ["other-package"]
    changed = PNPM.replace("sha512-BBBB}", f"sha512-BBBB, tarball: {NPM}evil/-/evil-2.0.0.tgz}}")
    assert found({"pnpm-lock.yaml": changed.encode()}) == [("other-package", "pnpm-lock.yaml", 9, "b")]


def test_an_alias_counts_only_when_a_dependency_declares_it():
    aliased = {"cjs": entry("real", name="real")}
    assert [row[0] for row in found({"package-lock.json": npm(**aliased)})] == ["other-package"]
    aliased["user"] = entry("user", dependencies={"cjs": "npm:real@^1.0.0"})
    assert found({"package-lock.json": npm(**aliased)}) == []


def test_the_same_version_with_two_checksums_is_a_sign_across_lockfiles():
    files = {"a/package-lock.json": npm(lib=entry("lib")), "b/package-lock.json": npm(lib=entry("lib", "BBBB"))}
    assert [row[:2] for row in found(files)] == [
        ("other-checksum", "a/package-lock.json"),
        ("other-checksum", "b/package-lock.json"),
    ]
    # Another algorithm or version proves nothing.
    files["b/package-lock.json"] = npm(lib={**entry("lib"), "integrity": "sha1-CCCC"})
    assert found(files) == []
    files["b/package-lock.json"] = npm(lib=entry("lib", "BBBB", version="1.0.1"))
    assert found(files) == []


@pytest.mark.parametrize(
    "path, text, package",
    [
        ("package-lock.json", npm(a=entry("a", resolved="http://registry.npmjs.org/a/-/a-1.0.0.tgz")).decode(), "a"),
        ("package.json", '{"dependencies": {"a": "git://github.com/x/a.git"}}', "a"),
        ("requirements.txt", "--extra-index-url http://pypi.example.com/simple\n", ""),
        ("uv.lock", '[[package]]\nname = "a"\nsource = { registry = "http://pypi.example.com/simple" }\n', ""),
    ],
)
def test_an_unencrypted_download_is_a_sign(path, text, package):
    assert [(row[0], row[3]) for row in found({path: text.encode()})] == [("unencrypted-download", package)]


@pytest.mark.parametrize(
    "path, text, package",
    [
        ("package-lock.json", npm(a={"resolved": "git+ssh://git@github.com/x/a.git#abc"}).decode(), "a"),
        ("package.json", '{"dependencies": {"a": "x/a#main"}}', "a"),
        ("requirements-dev.txt", "a @ git+https://github.com/x/a@abc\n", "a"),
        ("uv.lock", '[[package]]\nname = "a"\nsource = { git = "https://github.com/x/a?rev=1" }\n', "a"),
        ("poetry.lock", '[[package]]\nname = "a"\n[package.source]\ntype = "git"\nurl = "https://x.org/a"\n', "a"),
    ],
)
def test_a_direct_source_is_only_a_note(path, text, package):
    signs, notes, _ = compare({path: text.encode()})
    assert not signs and [(row["sign"], row["package"]) for row in notes] == [("direct-source", package)]


def test_a_missing_checksum_is_a_note_only_beside_recorded_ones():
    bare = {"resolved": f"{NPM}b/-/b-1.0.0.tgz"}
    signs, notes, _ = compare({"package-lock.json": npm(a=entry("a"), b=bare)})
    assert not signs and [(row["sign"], row["package"]) for row in notes] == [("missing-checksum", "b")]
    assert found({"package-lock.json": npm(b=bare)}) == []


def test_an_unreadable_file_is_named_and_stops_nothing():
    signs, _, unread = compare({"package-lock.json": b"{", "a/package-lock.json": npm(left=entry("evil"))})
    assert len(signs) == 1 and [row["path"] for row in unread] == ["package-lock.json"]
    for broken in (b"[]", b'{"packages": {"node_modules/a": 1}}', b'{"dependencies": {"a": {"version": 1}}}'):
        compare({"package-lock.json": broken, "package.json": broken})


def test_a_large_lockfile_is_read_and_cited_at_its_manifest(tmp_path):
    (tmp_path / "package-lock.json").write_bytes(npm(left=entry("evil")))
    manifest = {"package.json": b'{\n "dependencies": {\n  "left": "1.0.0"\n }\n}'}
    left_out = ({"path": "package-lock.json", "reason": "oversized"},)
    result = compromise_check.check_files(manifest, left_out, tmp_path)
    (row,) = result["signs"]
    assert (row["file"], row["line"], row["lockfile"]) == ("package.json", 3, "package-lock.json")
    assert result["unchecked"] == []


def test_lockfiles_of_tests_are_left_out():
    assert compromise_check.check_files({"tests/package-lock.json": npm(left=entry("evil"))})["signs"] == []
