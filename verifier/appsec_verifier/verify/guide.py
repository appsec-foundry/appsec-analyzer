"""The guide of a run's output directory, `README.md` (VER-080), after AppSec Analyzer's reading guide
(`scripts/renderers/render_result_guide.py`, REQ-055).

It lists the files the run wrote, says which to read first and names those that can show data of the tested
application and must be checked before sharing (VER-022). It holds no results or evidence of its own. The fixed
texts are in `data/result-guide.yaml`; only files present in the directory are listed, so a run that stopped
early gets a guide that matches what it left. As in the Analyzer, the guide starts with a YAML block that marks
it as the Verifier's, and a README.md of the directory's own stays: the guide is then not written.
"""

from __future__ import annotations

import fnmatch
import os
from datetime import datetime, timezone
from pathlib import Path

import yaml

from ..version_info import ENGINE_VERSION, resource_root

GUIDE_NAME = "README.md"
GENERATOR_NAME = "AppSec Verifier"
SOURCE_REPOSITORY = "https://github.com/appsec-foundry/appsec-verifier"
_GUIDE_START = b"---\nguide_version: "

_INTRO = ("AppSec Verifier wrote this guide when the run ended, without a model call. It lists the files in this "
          "folder; the results are in the report. Read `verification.html` first; `verification.yaml` holds the "
          "same results as data.")

_BODY = """# Guide to this verification run

{intro}

## Files

{files}

## Before you share

{review}
"""


def load_mapping() -> dict:
    with open(resource_root() / "data" / "result-guide.yaml", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def is_guide(path: Path) -> bool:
    """Whether path is a regular file that starts like a guide this module writes."""
    if path.is_symlink() or not path.is_file():
        return False
    with path.open("rb") as handle:
        return handle.read(len(_GUIDE_START)) == _GUIDE_START


def _present(key: str, out_dir: Path) -> list[str]:
    """The names in out_dir that a key of the mapping describes."""
    if "*" in key:
        return sorted(p.name for p in out_dir.iterdir()
                      if not p.is_symlink() and p.is_file() and fnmatch.fnmatchcase(p.name, key))
    path = out_dir / key.rstrip("/")
    if path.is_symlink():
        return []
    return [key] if (path.is_dir() if key.endswith("/") else path.is_file()) else []


def _matches(name: str, keys: list[str]) -> bool:
    return any(name == key or ("*" in key and fnmatch.fnmatchcase(name, key)) for key in keys)


def render_guide(out_dir: Path, *, generated: str) -> str:
    """The guide's Markdown for the files now present in out_dir, the guide itself included."""
    mapping = load_mapping()
    out_dir = Path(out_dir)
    files, review, seen = [], [], set()
    for key, text in mapping["files"].items():
        names = [GUIDE_NAME] if key == GUIDE_NAME else _present(key, out_dir)
        for name in names:
            if name in seen:
                continue
            seen.add(name)
            files.append(f"- `{name}`: {text}")
            if _matches(name, mapping["review"]):
                review.append(f"`{name}`")
    head = {
        "guide_version": mapping["guide_version"],
        "generator": {"name": GENERATOR_NAME, "version": ENGINE_VERSION, "source": SOURCE_REPOSITORY},
        "generated": generated,
        "report": "verification.html",
        "authoritative_file": "verification.yaml",
    }
    review_text = ("Only you can read these files. Passwords and tokens are masked, but these files can show data "
                   f"of the tested application; check them before you share them: {', '.join(review)}."
                   if review else "No file in this folder holds data of the tested application.")
    return ("---\n" + yaml.safe_dump(head, sort_keys=False, allow_unicode=True) + "---\n\n"
            + _BODY.format(intro=_INTRO, files="\n".join(files), review=review_text))


def write_guide(out_dir: Path) -> str:
    """Write README.md into out_dir and return the line the run prints: its path, or why it was not written."""
    from .report import write_text_atomically

    path = Path(out_dir) / GUIDE_NAME
    if os.path.lexists(path) and not is_guide(path):
        return f"not written: {out_dir} holds a {GUIDE_NAME} of its own"
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    write_text_atomically(path, render_guide(out_dir, generated=generated))
    return str(path)
