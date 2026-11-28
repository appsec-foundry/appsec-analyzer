#!/usr/bin/env python3
"""Check that the release metadata of this checkout describes one coherent release.

Checks, in order:

1. `setup.py`, `engine.json`, `appsec_analyzer/__init__.py` and the README version badge
   name the same version, and that version is a PEP 440 release, not a `.devN` marker.
2. `engine.json` lists its own `analysis_version` among sorted, unique compatible versions.
3. `CHANGELOG.md` keeps an empty `## Unreleased` heading and has a dated heading for the version.
4. A tag, given with `--tag` or as `$GITHUB_REF_NAME` on a tag push, is `v<version>`.

Without a tag it checks 1 to 3, which is what a release commit must satisfy before it is tagged.
Exit 0 means release-ready; exit 1 names the first failed check.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import date
from pathlib import Path

# Public PEP 440 versions in the canonical spelling this repository uses, such as 0.1.0, 0.2.0rc1, 0.1.1.dev0.
VERSION = re.compile(r"\d+(?:\.\d+)*(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?")
SETUP_VERSION = re.compile(r'(?m)^\s*version="([^"]+)",\s*$')
INIT_VERSION = re.compile(r'(?m)^ENGINE_VERSION = "([^"]+)"$')
BADGE_VERSION = re.compile(r"img\.shields\.io/badge/version-([^-)]+)-")
UNRELEASED = re.compile(r"(?ms)^## Unreleased[^\n]*\n(?P<body>.*?)(?=^## |\Z)")


class ReleaseMetaError(Exception):
    """A release-metadata invariant does not hold."""


def _one(pattern: re.Pattern[str], text: str, where: str) -> str:
    found = pattern.findall(text)
    if len(found) != 1:
        raise ReleaseMetaError(f"{where}: expected one version, found {len(found)}")
    return found[0]


def read_versions(root: Path) -> dict[str, str]:
    """The version each metadata file declares, keyed by its location."""
    engine = json.loads((root / "engine.json").read_text(encoding="utf-8"))
    return {
        "setup.py": _one(SETUP_VERSION, (root / "setup.py").read_text(encoding="utf-8"), "setup.py"),
        "engine.json": str(engine.get("engine_version", "")),
        "appsec_analyzer/__init__.py": _one(
            INIT_VERSION,
            (root / "appsec_analyzer/__init__.py").read_text(encoding="utf-8"),
            "appsec_analyzer/__init__.py",
        ),
        "README.md badge": _one(BADGE_VERSION, (root / "README.md").read_text(encoding="utf-8"), "README.md badge"),
    }


def check_version(versions: dict[str, str]) -> str:
    distinct = set(versions.values())
    if len(distinct) != 1:
        listed = ", ".join(f"{where}={value}" for where, value in versions.items())
        raise ReleaseMetaError(f"versions differ: {listed}")
    version = distinct.pop()
    if not VERSION.fullmatch(version):
        raise ReleaseMetaError(f"version {version!r} is not a canonical PEP 440 version")
    if ".dev" in version:
        raise ReleaseMetaError(f"version {version!r} is a development marker, not a release")
    return version


def check_analysis_versions(engine: dict) -> None:
    current = engine.get("analysis_version")
    compatible = engine.get("compatible_analysis_versions")
    if not isinstance(current, int) or isinstance(current, bool) or current < 1:
        raise ReleaseMetaError("engine.json analysis_version must be an integer >= 1")
    if (
        not isinstance(compatible, list)
        or not compatible
        or any(not isinstance(item, int) or isinstance(item, bool) or item < 1 for item in compatible)
    ):
        raise ReleaseMetaError("engine.json compatible_analysis_versions must be a non-empty list of positive integers")
    if compatible != sorted(set(compatible)):
        raise ReleaseMetaError("engine.json compatible_analysis_versions must be sorted and unique")
    if current not in compatible:
        raise ReleaseMetaError("engine.json compatible_analysis_versions must include analysis_version")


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


def check_tag(tag: str, version: str) -> None:
    if tag != f"v{version}":
        raise ReleaseMetaError(f"tag {tag!r} does not match version {version!r}; expected 'v{version}'")


def resolve_tag(explicit: str | None) -> str | None:
    if explicit:
        return explicit
    # On a tag push GITHUB_REF_NAME is the tag; a branch name is ignored.
    ref = os.environ.get("GITHUB_REF_NAME", "")
    return ref if os.environ.get("GITHUB_REF_TYPE") == "tag" else None


def check(root: Path, tag: str | None) -> list[str]:
    """Run every check; return the confirmations, or raise ReleaseMetaError at the first failure."""
    version = check_version(read_versions(root))
    done = [f"version {version} in setup.py, engine.json, appsec_analyzer/__init__.py and the README badge"]
    check_analysis_versions(json.loads((root / "engine.json").read_text(encoding="utf-8")))
    done.append("engine.json analysis versions are consistent")
    check_changelog((root / "CHANGELOG.md").read_text(encoding="utf-8"), version)
    done.append(f"CHANGELOG.md has a dated heading for {version} and an empty Unreleased section")
    if tag is None:
        done.append("no tag given; tag not checked")
    else:
        check_tag(tag, version)
        done.append(f"tag {tag} matches")
    return done


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tag", help="release tag; default: $GITHUB_REF_NAME on a tag push")
    parser.add_argument("--repo-root", default=str(Path(__file__).resolve().parent.parent))
    args = parser.parse_args(argv)
    try:
        done = check(Path(args.repo_root), resolve_tag(args.tag))
    except (ReleaseMetaError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    for line in done:
        print(f"OK  {line}")
    print("Release metadata is consistent.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
