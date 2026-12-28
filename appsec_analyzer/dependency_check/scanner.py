"""Download the pinned OSV-Scanner and run it on copied lockfiles only (REQ-057).

The scanner sees a private directory with the lockfiles of the admitted source and nothing else. It gets
Analyzer's own empty configuration, because a configuration file in the repository could hide results, and
an environment without credentials and without PATH, so it cannot start a build tool of the checked project.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

import yaml

MAX_BINARY_BYTES = 200 * 1024 * 1024
MAX_OUTPUT_BYTES = 256 * 1024 * 1024
DOWNLOAD_TIMEOUT = 60
# The first run also downloads the database of each package ecosystem; the npm one alone exceeds 200 MB.
SCAN_TIMEOUT = 900
_NO_VULNERABILITY, _VULNERABILITIES, _NO_PACKAGES = 0, 1, 128
_PASSED_ENVIRONMENT = (
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "https_proxy",
    "http_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "SYSTEMROOT",
)


class ScanError(Exception):
    """The check could not finish. The message is fixed text for the user."""


def cache_directory() -> Path:
    """Where the scanner and its database stay between runs, next to the saved assessments."""
    from shared.assessment_location import data_base

    return data_base().parent / "dependency-check"


def release() -> dict:
    from appsec_analyzer import resource_root

    return yaml.safe_load((resource_root() / "data" / "dependency-scanner.yaml").read_text(encoding="utf-8"))


def supported_products() -> list[dict]:
    """The products with a known end of support per release line."""
    from appsec_analyzer import resource_root

    return yaml.safe_load((resource_root() / "data" / "end-of-life.yaml").read_text(encoding="utf-8"))["products"]


def _platform_key() -> str:
    machine = platform.machine().lower()
    machine = {"amd64": "x86_64", "aarch64": "arm64"}.get(machine, machine)
    return f"{sys.platform}-{machine}"


def _sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _open(url: str):
    return urllib.request.urlopen(url, timeout=DOWNLOAD_TIMEOUT)  # noqa: S310 - fixed https URL from packaged data


def install(directory: Path, spec: dict | None = None) -> Path:
    """The verified scanner program; downloaded when the cache has none or a changed one."""
    spec = spec or release()
    entry = spec["files"].get(_platform_key())
    if entry is None:
        raise ScanError(f"{spec['name']} offers no program for this platform")
    target = directory / f"{spec['version']}-{entry['file']}"
    if target.is_file() and not target.is_symlink() and _sha256(target) == entry["sha256"]:
        return target
    url = spec["url"].format(version=spec["version"], file=entry["file"])
    handle, name = tempfile.mkstemp(prefix=".download-", dir=directory)
    partial = Path(name)
    try:
        digest, size = hashlib.sha256(), 0
        with os.fdopen(handle, "wb") as out, _open(url) as response:
            while chunk := response.read(1 << 20):
                size += len(chunk)
                if size > MAX_BINARY_BYTES:
                    raise ScanError(f"the download of {spec['name']} is larger than expected")
                digest.update(chunk)
                out.write(chunk)
        if digest.hexdigest() != entry["sha256"]:
            raise ScanError(f"the downloaded {spec['name']} does not match its known checksum and was discarded")
        partial.chmod(0o700)
        partial.replace(target)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ScanError(f"{spec['name']} could not be downloaded from github.com") from exc
    finally:
        partial.unlink(missing_ok=True)
    return target


def _environment(cache: Path, home: Path) -> dict[str, str]:
    passed = {name: os.environ[name] for name in _PASSED_ENVIRONMENT if os.environ.get(name)}
    return {
        **passed,
        "HOME": str(home),
        "TMPDIR": str(home),
        "TEMP": str(home),
        "TMP": str(home),
        "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(cache),
    }


def _run(program: Path, source: Path, cache: Path, work: Path, *, online: bool) -> dict | None:
    """One scanner run; None when it did not finish, for example without a network."""
    config, report = work / "config.toml", work / "report.json"
    config.write_text("", encoding="utf-8")
    report.unlink(missing_ok=True)
    mode = ["--offline-vulnerabilities", "--download-offline-databases"] if online else ["--offline"]
    command = [
        str(program),
        "scan",
        "source",
        *mode,
        # Package names would go to a resolver, and call analysis would build the project.
        "--no-resolve",
        "--no-call-analysis=all",
        "--no-ignore",
        "--all-packages",
        "--config",
        str(config),
        "--format",
        "json",
        "--output-file",
        str(report),
        "--recursive",
        str(source),
    ]
    try:
        done = subprocess.run(
            command,
            cwd=work,
            env=_environment(cache, work),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=SCAN_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode == _NO_PACKAGES:
        return {"results": []}
    if done.returncode not in (_NO_VULNERABILITY, _VULNERABILITIES):
        return None
    try:
        if report.stat().st_size > MAX_OUTPUT_BYTES:
            return None
        document = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    return document if isinstance(document, dict) and isinstance(document.get("results") or [], list) else None


def _saved_database_time(cache: Path) -> str | None:
    """The oldest saved database file decides how current an offline result is."""
    times = [path.stat().st_mtime for path in cache.glob("osv-scalibr/*/all.zip")]
    return datetime.fromtimestamp(min(times), UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if times else None


def has_saved_database(cache: Path | None = None) -> bool:
    return _saved_database_time(cache or cache_directory()) is not None


def scan(files: Mapping[str, bytes], cache: Path | None = None) -> tuple[dict, str | None, bool]:
    """Scan the given lockfiles: the scanner's report, the database time, and whether it was updated now."""
    cache = cache or cache_directory()
    with tempfile.TemporaryDirectory(prefix="appsec-dependencies-") as temporary:
        root = Path(temporary)
        try:
            cache.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not os.access(cache, os.W_OK):
                raise PermissionError
        except OSError:
            cache = root / "cache"  # A read-only home costs a download per run, not the check.
            cache.mkdir()
        program = install(cache)
        source, work = root / "source", root / "work"
        work.mkdir()
        for relative, data in files.items():
            target = source / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        report = _run(program, source, cache, work, online=True)
        if report is not None:
            now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            return _relative(report, source), now, True
        report = _run(program, source, cache, work, online=False)
        if report is None:
            raise ScanError("the vulnerability database could not be downloaded and no saved one could be used")
        return _relative(report, source), _saved_database_time(cache), False


def _relative(report: dict, source: Path) -> dict:
    """The report with the paths of the given files instead of the private copy."""
    base = source.resolve()
    rows = []
    for row in report.get("results") or []:
        try:
            path = Path(row["source"]["path"]).resolve().relative_to(base).as_posix()
        except (KeyError, TypeError, ValueError):
            continue
        rows.append({"path": path, "packages": row.get("packages") or []})
    return {"results": rows}
