"""Bounded requirements catalog admission shared by analysis workflows."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import yaml

from appsec_analyzer.engine import initialize

MAX_CATALOG_BYTES = 1_048_576


def read_catalog(path: Path) -> tuple[bytes, dict, dict]:
    """Read a catalog; return its Analyzer-format bytes, the parsed catalog and what was read.

    The third value names the format and holds the checksum of the file as supplied.
    """
    body, source = _normalized(path)
    return _admit(body, source)


def read_catalogs(paths: list[Path]) -> tuple[bytes, dict, dict]:
    """Read one or several catalogs as one; several are combined after each passes on its own.

    With several, the third value has format ``combined``, lists every catalog with the
    checksum of its file as supplied, and ``source_sha256`` is the checksum of the combined catalog.
    """
    if len(paths) == 1:
        return read_catalog(paths[0])
    initialize()
    from requirements.catalog_formats import MAX_CATALOGS, CatalogFormatError, catalog_label, combine

    if not 2 <= len(paths) <= MAX_CATALOGS:
        raise ValueError(f"supply 1 to {MAX_CATALOGS} requirements catalogs, not {len(paths)}")
    parts = []
    for path in paths:
        label = catalog_label(str(path))
        try:
            body, source = _normalized(path)
            _admit(body, source)
        except OSError as exc:
            raise ValueError(f"{label}: requirements catalog cannot be opened ({exc.strerror or 'error'})") from None
        except ValueError as exc:
            raise ValueError(f"{label}: {exc}") from None
        parts.append((label, body, source))
    try:
        body, source = combine(parts)
    except CatalogFormatError as exc:
        raise ValueError(f"requirements catalogs cannot be combined: {exc}") from None
    return _admit(body, source)


def _normalized(path: Path) -> tuple[bytes, dict]:
    initialize()
    from requirements.catalog_formats import MAX_RAW_BYTES, CatalogFormatError, normalize

    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > MAX_RAW_BYTES:
            raise ValueError("requirements catalog must be a bounded regular file")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(MAX_RAW_BYTES + 1)
    finally:
        os.close(fd)
    try:
        body, source = normalize(raw)
    except CatalogFormatError as exc:
        raise ValueError(f"requirements catalog cannot be read: {exc}") from None
    return body, source


def _admit(body: bytes, source: dict) -> tuple[bytes, dict, dict]:
    from requirements.requirements_state import validate_catalog

    if len(body) > MAX_CATALOG_BYTES:
        raise ValueError("requirements catalog exceeds its size limit")
    errors, _warnings = validate_catalog(body)
    if errors:
        raise ValueError("requirements catalog violates its schema")
    catalog = yaml.safe_load(body)
    return body, catalog, source
