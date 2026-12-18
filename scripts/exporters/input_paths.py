"""Ordered evidence for reviewed input paths. A shared location is not proof of a shared value."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass

from shared._finding_state import is_review_contradicted


@dataclass(frozen=True)
class Location:
    file: str
    line: int
    repository_id: str | None
    sha256: str | None


@dataclass
class InputPath:
    name: str
    kind: str
    safeguard: str
    flow: str
    locations: list[Location | None]


@dataclass
class Step:
    key: str
    location: Location | None
    paths: list[int]
    incoming: dict[str, list[int]]


def _location(row: object, qualified: bool) -> Location | None:
    """Older single-repository results do not constrain the shape of each path citation."""
    if not isinstance(row, dict):
        return None
    file, line = row.get("file"), row.get("line")
    if not isinstance(file, str) or not file.strip() or len(file) > 512 or type(line) is not int or line < 1:
        return None
    if file.startswith("/") or "\\" in file or ".." in file.split("/") or re.match(r"^[^/]*:", file):
        return None
    repo, digest = row.get("repository_id"), row.get("sha256")
    if qualified or repo is not None or digest is not None:
        if not isinstance(repo, str) or not re.fullmatch(r"repo-[a-f0-9]{16}", repo):
            return None
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
            return None
    return Location(file, line, repo, digest)


def reviewed_paths(finding: dict, qualified: bool) -> list[InputPath]:
    source = finding.get("input_source") or {}
    if source.get("basis") != "review" or is_review_contradicted(finding):
        return []
    paths = []
    # The current review records up to 16 paths with 8 citations each. Bound older
    # artifacts too, before allocating the graph or aligning the citations.
    count = 0
    for value in source.get("values", []):
        count += max(1, len(value["evidence"]))
        if count > 2048 or len(paths) >= 128:
            raise ValueError("too many reviewed inputs for an SVG")
        locations = [_location(row, qualified) for row in value["evidence"]]
        paths.append(InputPath(value["name"], value["kind"], value["safeguard"], value["flow"], locations or [None]))
    return paths


def steps(paths: list[InputPath]) -> Iterator[Step]:
    """Align equal citations while preserving every path's order, even on repeated visits.

    Delay a join until all paths that still cite that location have reached it.
    If orders conflict, draw a separate visit instead of reversing a recorded edge.
    """
    pending = {i: list(reversed(path.locations)) for i, path in enumerate(paths, 1)}
    remaining = Counter(site for sites in pending.values() for site in sites)
    previous: dict[int, str] = {}
    number = 0
    while pending:
        heads = Counter(sites[-1] for sites in pending.values())
        site = next((s for s in heads if s is None or heads[s] == remaining[s]), next(iter(heads)))
        members = [i for i, sites in pending.items() if sites[-1] == site]
        if site is None:
            members = members[:1]  # Two gaps are never a shared location.
        number += 1
        key = f"citation-{number}"
        incoming: dict[str, list[int]] = {}
        for i in members:
            pending[i].pop()
            if not pending[i]:
                del pending[i]
            remaining[site] -= 1
            if site is None:
                previous.pop(i, None)
                continue
            if i in previous:
                incoming.setdefault(previous[i], []).append(i)
            previous[i] = key
        yield Step(key, site, members, incoming)
