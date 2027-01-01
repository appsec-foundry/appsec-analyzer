"""Print what a Verifier run did per finding: version, verdict, rationale, what the proof missed, and each step.

    python3 e2e/run_trace.py RUN_DIR [RUN_DIR ...] [--ids T-058,T-130]

A RUN_DIR holds verification.yaml and agent-log.jsonl. Prints one line per step (tool, method, path, role, status,
length, note), for comparing runs step by step without opening their reports. Both files are already redacted
(VER-016); this prints no response bodies. Reads only local files; needs PyYAML (the Verifier's own Python has it).
"""

import argparse
import json
from pathlib import Path

import yaml


def trace(run: Path, ids: set[str] | None) -> None:
    doc = yaml.safe_load((run / "verification.yaml").read_text())
    print(f"##### {run}  version={(doc.get('meta') or {}).get('verifier_version')}")
    steps: dict[str, list[dict]] = {}
    for line in (run / "agent-log.jsonl").read_text().splitlines():
        e = json.loads(line)
        if "step" in e:
            steps.setdefault(e.get("finding"), []).append(e)
    for r in doc.get("results") or []:
        fid = (r.get("finding_ref") or {}).get("id")
        if fid not in steps or (ids and fid not in ids):
            continue
        print(f"\n=== {fid} {r.get('verdict')}\nrationale: {r.get('rationale')}\n"
              f"missing: {(r.get('proof') or {}).get('missing')}")
        for e in steps[fid]:
            a, res = e.get("args") or {}, e.get("result") or {}
            what = e.get("tool") or f"VERDICT {e.get('verdict')}"
            detail = str(res.get("error") or res.get("reason") or "")[:160]
            note = str(e.get("note") or e.get("rationale") or "")[:200]
            print(f"  {str(e.get('step')):>4} {what} {a.get('method', '')} {a.get('path', '')} as={a.get('role', '-')} "
                  f"-> {res.get('status', '')} {res.get('length', '')} {detail} | {note}")
    print()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("runs", nargs="+", type=Path, help="run directories")
    ap.add_argument("--ids", help="only these finding ids, comma-separated")
    args = ap.parse_args()
    ids = set(args.ids.split(",")) if args.ids else None
    for run in args.runs:
        trace(run, ids)


if __name__ == "__main__":
    main()
