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
from shared._repo_glob import is_pattern, literal_prefix, owns, stdlib_pattern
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
