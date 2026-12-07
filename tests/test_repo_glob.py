"""Brackets in repository paths are literal wherever component paths are matched.

Frameworks use them in real folder and file names (Next.js ``[id]`` and
``(shop)``, Nuxt ``[...slug].vue``). Read as a character class, ``[code]``
misses the existing file and matches a sibling such as ``c`` instead.
"""

from __future__ import annotations

from fnmatch import fnmatchcase
from pathlib import Path

import pytest
from analyzers.discover_identity_providers import _owner
from contexts.build_trust_boundary_assessment_input import _in_paths
from orchestrator.build_stride_dispatch_manifest import _glob_files, _owns_file
from shared._repo_glob import PathIndex, glob_matcher, glob_to_regex, is_pattern, literal_prefix, owns, stdlib_pattern
from validators.validate_evidence_lines import _resolve_evidence_file
from validators.validate_fragment import _component_claims, _repository_pattern_matches

ROUTE = "app/api/coupon/[code]/route.ts"
SIBLING = "app/api/coupon/c/route.ts"


def _repo(tmp_path: Path, *files: str) -> Path:
    for name in files:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("export const x = 1\n")
    return tmp_path


@pytest.mark.parametrize(
    "path",
    [ROUTE, "app/api/[...path]/route.ts", "app/(shop)/cart/page.tsx", "src/routes/[[lang]]/+page.svelte"],
)
def test_a_bracketed_path_names_one_file(path):
    assert not is_pattern(path)
    assert owns(path, path)
    assert fnmatchcase(path, stdlib_pattern(path))


def test_a_bracketed_path_does_not_match_a_sibling_its_class_would():
    assert not owns(ROUTE, SIBLING)
    assert not fnmatchcase(SIBLING, stdlib_pattern(ROUTE))


def test_a_bracketed_folder_owns_the_files_below_it():
    assert owns("app/[id]", "app/[id]/page.tsx")
    assert not owns("app/[id]", "app/i/page.tsx")


def test_wildcards_keep_their_meaning():
    assert owns("app/**", ROUTE)
    assert owns("app/api/coupon/*/route.ts", ROUTE)
    assert not owns("app/*", ROUTE)
    assert fnmatchcase("app/a.ts", stdlib_pattern("app/?.ts"))
    assert literal_prefix("app/[id]/*.ts") == "app/[id]/"


def test_the_architecture_check_finds_an_existing_bracketed_file(tmp_path):
    root = _repo(tmp_path, ROUTE)
    assert _repository_pattern_matches(root, ROUTE)
    assert _repository_pattern_matches(root, "app/**")


def test_the_architecture_check_rejects_a_bracketed_path_when_only_its_sibling_exists(tmp_path):
    root = _repo(tmp_path, SIBLING)
    assert not _repository_pattern_matches(root, ROUTE)


def test_the_dispatch_manifest_counts_bracketed_files(tmp_path):
    root = _repo(tmp_path, ROUTE, SIBLING)
    assert _glob_files(root, [ROUTE]) == [ROUTE]
    assert _owns_file("app/api/coupon/[code]", ROUTE)
    assert not _owns_file("app/api/coupon/[code]", SIBLING)


def test_component_claims_cover_a_bracketed_folder():
    component = {"paths": ["app/api/coupon/[code]"]}
    assert _component_claims(component, ROUTE)
    assert not _component_claims(component, SIBLING)


def test_trust_boundary_input_keeps_a_bracketed_file_with_its_component():
    assert _in_paths(ROUTE, [ROUTE])
    assert not _in_paths(SIBLING, [ROUTE])


def test_identity_integration_goes_to_the_component_that_lists_its_bracketed_folder():
    components = [
        {"id": "web", "tier": "application", "paths": ["app"]},
        {"id": "auth", "tier": "application", "paths": ["app/api/auth/[...nextauth]"]},
    ]
    assert _owner("app/api/auth/[...nextauth]/route.ts", components) == "auth"


def test_evidence_basename_fallback_finds_a_bracketed_file(tmp_path):
    root = _repo(tmp_path, "pages/products/[id].vue", "pages/products/i.vue")
    assert _resolve_evidence_file(root, "[id].vue") == root / "pages/products/[id].vue"


def _scan_owns(paths, file):
    """Ownership as `_path_owns` decided it by scanning every path, before `PathIndex`."""
    if not isinstance(file, str) or not file or "\\" in file or file.startswith("/"):
        return False
    if any(part in {"", ".", ".."} for part in file.split("/")) or ":" in file:
        return False
    for path in paths or []:
        if not isinstance(path, str) or "\\" in path or path.startswith("/") or ":" in path:
            continue
        pattern = path.rstrip("/")
        if not pattern or any(part in {"", ".", ".."} for part in pattern.split("/")):
            continue
        if glob_to_regex(pattern).fullmatch(file):
            return True
        if not is_pattern(pattern) and file.startswith(pattern + "/"):
            return True
    return False


INDEX_PATHS = [
    ROUTE,
    "app/(shop)",
    "app/(shop)/",
    "src/routes/[[lang]]/+page.svelte",
    "lib/a.b+c$.ts",
    "pkg",
    "pkg/sub/",
    "tools/**",
    "**/*.spec.ts",
    "web/*/index.ts",
    "web/?.js",
    "docs/**/",
    "a/**/b.ts",
    "/abs/path.ts",
    "C:/win.ts",
    "back\\slash.ts",
    "x/../y.ts",
    "./rel.ts",
    "dup//slash.ts",
    "",
    "/",
    7,
    None,
]
INDEX_FILES = [
    ROUTE,
    SIBLING,
    "app/(shop)/cart/page.tsx",
    "app/(shop)",
    "app/(shopping)/x.ts",
    "lib/a.b+c$.ts",
    "lib/aXb+c$.ts",
    "pkg",
    "pkg/x.ts",
    "pkg/sub/deep/y.ts",
    "pkgs/x.ts",
    "tools/a/b/c.sh",
    "tools",
    "src/a.spec.ts",
    "a.spec.ts",
    "web/app/index.ts",
    "web/app/x/index.ts",
    "web/a.js",
    "web/ab.js",
    "docs/x.md",
    "a/b.ts",
    "a/q/r/b.ts",
    "abs/path.ts",
    "/abs/path.ts",
    "x/../y.ts",
    "rel.ts",
    "dup//slash.ts",
    "",
    "pkg/",
    3,
]


@pytest.mark.parametrize("file", INDEX_FILES)
def test_an_index_owns_exactly_what_a_scan_of_every_path_owns(file):
    assert PathIndex(INDEX_PATHS).owns(file) == _scan_owns(INDEX_PATHS, file)
    for path in INDEX_PATHS:
        assert PathIndex([path]).owns(file) == _scan_owns([path], file), path


def test_an_index_learns_added_paths_and_keeps_every_given_path():
    index = PathIndex(["pkg/a.ts"])
    assert not index.owns("lib/b.ts")
    index.add("lib")
    index.add("/abs.ts")
    assert index.owns("lib/b.ts")
    assert index.listed == {"pkg/a.ts", "lib", "/abs.ts"}
    assert not index.owns("abs.ts")


@pytest.mark.parametrize("file", [f for f in INDEX_FILES if isinstance(f, str)])
def test_a_glob_matcher_matches_as_the_compiled_globs_do(file):
    globs = [g for g in INDEX_PATHS if isinstance(g, str) and g]
    assert glob_matcher(INDEX_PATHS)(file) == any(glob_to_regex(g).search(file) for g in globs)


def test_an_index_of_thousands_of_files_answers_without_compiling_them():
    files = [f"packages/p{i}/src/m{j}.ts" for i in range(60) for j in range(60)]
    glob_to_regex.cache_clear()
    index = PathIndex(files)
    assert all(index.owns(f) for f in files[::97])
    assert not index.owns("packages/p0/src/other.ts")
    assert glob_to_regex.cache_info().currsize == 0
