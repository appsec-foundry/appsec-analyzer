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
from contexts.build_analyst_context import _matches as _analyst_path_matches
from contexts.build_stride_evidence_bundles import BundleError, _normalize_routing_values, _owned_routing_path
from contexts.build_trust_boundary_assessment_input import _in_paths
from contexts.multi_repo_analysis import validate_executable_evidence
from orchestrator.build_stride_dispatch_manifest import _glob_files, _owns_file
from runtime.assessment_host import Rejection
from runtime.multi_repo_scope import AssessmentScope, RepositoryView
from shared._repo_glob import PathIndex, glob_matcher, glob_to_regex, is_pattern, literal_prefix, owns, stdlib_pattern
from validators.validate_evidence_lines import _resolve_evidence_file
from validators.validate_fragment import _component_claims, _repository_pattern_matches, repository_evidence_errors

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


# Route and file names from Nuxt, Next.js and SvelteKit, and other characters a
# file name may hold. Each must stay one literal file at every check of cited
# evidence and of literal routing paths.
FRAMEWORK_FILES = (
    "pages/users/[id].vue",
    "server/api/[...slug].ts",
    "app/(shop)/[[lang]]/page.tsx",
    "src/routes/[slug=word]/+page.svelte",
    "assets/{brand}/theme!.ts",
)


@pytest.mark.parametrize("path", FRAMEWORK_FILES)
def test_cited_evidence_accepts_an_existing_file_with_framework_characters(tmp_path, path):
    repo = _repo(tmp_path, path)

    assert repository_evidence_errors([{"file": path, "line": 1}], repo, require_line=True, require_code=True) == []


@pytest.mark.parametrize(
    ("file", "reason"),
    [
        ("pages/users/d.vue", "a file that does not exist in this repository"),
        ("pages/users/*.vue", "a pattern with * or ? instead of one file"),
        ("pages/users/?d].vue", "a pattern with * or ? instead of one file"),
        ("pages/users", "a folder instead of a file"),
        ("../pages/users/[id].vue", "not repository-relative"),
        ("/pages/users/[id].vue", "not repository-relative"),
        ("./pages/users/[id].vue", "not repository-relative"),
        (None, "no file path"),
    ],
)
def test_cited_evidence_names_why_a_file_cannot_be_cited(tmp_path, file, reason):
    """A sibling the bracket class would match, a pattern or an escape is still rejected, with its own reason."""
    repo = _repo(tmp_path, "pages/users/[id].vue")

    errors = repository_evidence_errors([{"file": file, "line": 1}], repo, require_line=True)

    assert len(errors) == 1 and reason in errors[0], errors


def test_cited_evidence_rejects_a_link_out_of_the_repository(tmp_path):
    outside = _repo(tmp_path / "outside", "secret.ts")
    repo = _repo(tmp_path / "repo", "app.ts")
    (repo / "pages").mkdir()
    (repo / "pages" / "[id].vue").symlink_to(outside / "secret.ts")

    errors = repository_evidence_errors([{"file": "pages/[id].vue", "line": 1}], repo)

    assert len(errors) == 1 and "outside the repository" in errors[0], errors


def test_cited_evidence_names_the_repository_that_holds_a_file(tmp_path):
    """A row with the wrong repository_id is told which repository of the run holds its file."""
    other = RepositoryView("repo-" + "2" * 16, tmp_path / "web", "b" * 40, "c" * 64, {ROUTE: b"export const x = 1\n"})
    own = RepositoryView("repo-" + "1" * 16, tmp_path / "ui", "b" * 40, "c" * 64, {"lib.ts": b"export const y = 2\n"})
    scope = AssessmentScope((own, other), tmp_path / "output")
    artifact = {"threats": [{"evidence": [{"repository_id": own.repository_id, "file": ROUTE, "line": 1}]}]}

    with pytest.raises(Rejection) as raised:
        validate_executable_evidence(scope, artifact, "STRIDE evidence does not cite an executable implementation")

    assert f"a file of repository {other.repository_id!r}" in str(raised.value.errors)
    artifact["threats"][0]["evidence"][0]["repository_id"] = other.repository_id
    validate_executable_evidence(scope, artifact, "STRIDE evidence does not cite an executable implementation")


def test_a_bracketed_routing_folder_is_a_literal_path(tmp_path):
    repo = _repo(tmp_path, "pages/[slug]/index.vue")
    component = {"component_id": "web", "component_paths": ["pages/**"], "focus_paths": ["pages/[slug]"]}

    focus, _ = _normalize_routing_values(component, {"primary": repo})

    assert focus == ["pages/[slug]"]
    component["focus_paths"] = ["pages/*"]
    with pytest.raises(BundleError, match="literal repository-relative paths"):
        _normalize_routing_values(component, {"primary": repo})


def test_a_routing_folder_outside_a_bracketed_component_is_not_owned():
    """The literal prefix of `app/[locale]/admin/**` is the whole bracketed path, not `app`."""
    paths = ["app/[locale]/admin/**/*.ts"]

    assert _owned_routing_path(paths, "app/[locale]/admin", is_directory=True)
    assert not _owned_routing_path(paths, "app/public", is_directory=True)


def test_analyst_focus_matches_a_bracketed_component_path_and_not_its_sibling():
    assert _analyst_path_matches("pages/[id].vue", "pages/[id].vue")
    assert _analyst_path_matches("pages/[id]/edit.vue", "pages/[id]")
    assert not _analyst_path_matches("pages/d.vue", "pages/[id].vue")
    assert _analyst_path_matches("pages/[id].vue", "pages/*.vue")
