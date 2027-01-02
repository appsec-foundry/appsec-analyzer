"""Print the assessment of the newest earlier Verifier run against URL whose findings include every id in IDS.

    python3 e2e/find_assessment.py http://localhost:3000 T-072,T-130 [--fallback FILE]

Looks at the runs the Verifier keeps (`<data>/appsec-verifier/runs/<project>/<time>/verification.yaml`), newest
first; a run counts when its target has the same host and port as URL (localhost, 127.0.0.1 and ::1 are the same)
and the assessment it names (`meta.source_assessment`) still exists and lists every id among its `threats`. When
none does, --fallback FILE is taken if it lists every id (the wrapper passes the recorded Juice Shop assessment in
tests/fixtures/); else exit code 1. Used by e2e/juice_effort_poc.sh so a run against another target (another
project) is not picked by mistake.
"""

import sys
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from appsec_verifier.run_dirs import data_base

LOOPBACK = {"localhost", "127.0.0.1", "::1"}


def place(url) -> tuple:
    u = urlsplit(url if isinstance(url, str) else "")
    host = (u.hostname or "").lower()
    try:
        port = u.port or {"http": 80, "https": 443}.get(u.scheme)
    except ValueError:
        port = None
    return ("loopback" if host in LOOPBACK else host, port)


def has_ids(path: Path, ids: set[str]) -> bool:
    try:
        doc = yaml.safe_load(path.read_text()) or {}
    except (OSError, yaml.YAMLError):
        return False
    return ids <= {t.get("id") for t in doc.get("threats") or [] if isinstance(t, dict)}


def find(url: str, ids: set[str], runs: Path | None = None) -> str | None:
    want = place(url)
    reports = sorted((runs or data_base()).glob("*/*/verification.yaml"),
                     key=lambda p: p.stat().st_mtime, reverse=True)
    seen = set()
    for report in reports:
        try:
            meta = (yaml.safe_load(report.read_text()) or {}).get("meta") or {}
        except (OSError, yaml.YAMLError):
            continue
        path = meta.get("source_assessment")
        if not isinstance(path, str) or path in seen or not Path(path).is_file():
            continue
        if place((meta.get("target") or {}).get("base_url")) != want:
            continue
        seen.add(path)
        if has_ids(Path(path), ids):
            return path
    return None


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    fallback = None
    if "--fallback" in argv:
        i = argv.index("--fallback")
        fallback = Path(argv[i + 1]) if i + 1 < len(argv) else None
        del argv[i:i + 2]
    if len(argv) != 2:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    ids = {i.strip() for i in argv[1].split(",") if i.strip()}
    found = find(argv[0], ids)
    if not found and fallback and fallback.is_file() and has_ids(fallback, ids):
        found = str(fallback.resolve())
        print("no earlier run fits; taking the recorded Juice Shop assessment of this checkout", file=sys.stderr)
    if found:
        print(found)
    return 0 if found else 1


if __name__ == "__main__":
    sys.exit(main())
