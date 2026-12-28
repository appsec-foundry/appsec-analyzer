#!/usr/bin/env python3
"""Check that the release metadata of this checkout describes one coherent release.

Mirrors AppSec Analyzer's scripts/check_release_meta.py. Checks, in order:

1. `ENGINE_VERSION` in `appsec_verifier/version_info.py` and the README version badge name the
   same version, and that version is a PEP 440 release, not a `.devN` marker.
2. `CHANGELOG.md` keeps an empty `## Unreleased` heading and has a dated heading for the version.
3. A tag, given with `--tag` or as `$GITHUB_REF_NAME` on a tag push, is `v<version>`.

Exit 0 means release-ready; exit 1 names the first failed check.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from datetime import date
from pathlib import Path

# Public PEP 440 versions in canonical spelling, such as 0.1.0, 0.2.0rc1, 0.1.1.dev0.
VERSION = re.compile(r"\d+(?:\.\d+)*(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?")
ENGINE_VERSION = re.compile(r'(?m)^ENGINE_VERSION = "([^"]+)"$')
BADGE_VERSION = re.compile(r"img\.shields\.io/badge/version-([^-)]+)-")
UNRELEASED = re.compile(r"(?ms)^## Unreleased[^\n]*\n(?P<body>.*?)(?=^## |\Z)")


class ReleaseMetaError(Exception):
    """A release-metadata invariant does not hold."""


def read_versions(root: Path) -> dict[str, str]:
    """The version each file declares, keyed by its path."""
    versions = {}
    for name, pattern in (("appsec_verifier/version_info.py", ENGINE_VERSION), ("README.md", BADGE_VERSION)):
        found = pattern.findall((root / name).read_text(encoding="utf-8"))
        if len(found) != 1:
            raise ReleaseMetaError(f"{name}: expected one version, found {len(found)}")
        versions[name] = found[0]
    return versions


def check_version(versions: dict[str, str]) -> str:
    distinct = set(versions.values())
    if len(distinct) != 1:
        raise ReleaseMetaError("versions differ: " + ", ".join(f"{name}={value}" for name, value in versions.items()))
    version = distinct.pop()
    if not VERSION.fullmatch(version):
        raise ReleaseMetaError(f"version {version!r} is not a canonical PEP 440 version")
    if ".dev" in version:
        raise ReleaseMetaError(f"version {version!r} is a development marker, not a release")
    return version


def check_changelog(text: str, version: str) -> None:
    match = UNRELEASED.search(text)
    if not match:
        raise ReleaseMetaError("CHANGELOG.md has no '## Unreleased' heading")
    body = re.sub(r"<!--.*?-->", "", match.group("body"), flags=re.DOTALL)
    if any(line.strip() and not line.lstrip().startswith("#") for line in body.splitlines()):
        raise ReleaseMetaError("CHANGELOG.md still has notes under '## Unreleased'; move them to the release heading")
    heading = re.search(rf"(?m)^## {re.escape(version)} \((\d{{4}}-\d{{2}}-\d{{2}})\)$", text)
    if not heading:
        raise ReleaseMetaError(f"CHANGELOG.md has no heading '## {version} (YYYY-MM-DD)'")
    try:
        date.fromisoformat(heading.group(1))
    except ValueError as exc:
        raise ReleaseMetaError(f"CHANGELOG.md heading for {version} has an invalid date") from exc


def resolve_tag(explicit: str | None) -> str | None:
    if explicit:
        return explicit
    # On a tag push GITHUB_REF_NAME is the tag; a branch name is ignored.
    return os.environ.get("GITHUB_REF_NAME") if os.environ.get("GITHUB_REF_TYPE") == "tag" else None


def check(root: Path, tag: str | None) -> str:
    """Run every check and return the version, or raise ReleaseMetaError at the first failure."""
    version = check_version(read_versions(root))
    check_changelog((root / "CHANGELOG.md").read_text(encoding="utf-8"), version)
    if tag is not None and tag != f"v{version}":
        raise ReleaseMetaError(f"tag {tag!r} does not match version {version!r}; expected 'v{version}'")
    return version


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tag", help="release tag; default: $GITHUB_REF_NAME on a tag push")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args(argv)
    tag = resolve_tag(args.tag)
    try:
        version = check(args.repo_root, tag)
    except (ReleaseMetaError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"Release metadata of {version} is consistent" + (f" and matches tag {tag}." if tag else "; no tag checked."))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
