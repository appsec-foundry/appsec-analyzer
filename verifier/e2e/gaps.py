"""Every finding a run did not confirm, grouped by why, as Markdown: the work list of an improvement round.

    python3 gaps.py VERIFICATION_YAML

The groups follow the round in e2e/HANDOVER.md: a setting the run lacked (safe mode, marker file, accounts, test
resources) is fixed by running differently; "no proof method" and "tried" are where the Verifier itself may fall
short; whether the assessment was wrong needs a person or the evidence. One line per finding: its strongest
verdict over all variants and instances, and the reason the run gave.
"""

import sys
from collections import defaultdict

import yaml

ORDER = ["confirmed", "shown-without-exploit", "inconclusive", "blocked-by-control", "not-reproducible",
         "not-attempted"]
# (group, words in the reason that put a not-attempted finding there), first match wins.
SETTINGS = [
    ("setting: safe mode (--allow-intrusive)", ("safe mode",)),
    ("setting: marker file", ("marker_file", "marker file")),
    ("setting: callback", ("callback",)),
    ("setting: test resource or accounts", ("test resource", "test_resources", "account", "identit", "role")),
    ("Verifier: no request for the finding", ("names no request", "no request")),
    ("Verifier: limit reached", ("limit", "budget", "cost")),
    ("covered by another variant", ("another variant",)),
]


def group_of(result: dict) -> str:
    verdict = result.get("verdict", "missing")
    if verdict != "not-attempted":
        return f"tried: {verdict}"
    if (result.get("eligibility") or {}).get("status") == "unsupported":
        return "Verifier: no proof method for the class"
    reason = (result.get("rationale") or "").lower()
    for group, words in SETTINGS:
        if any(w in reason for w in words):
            return group
    return "not attempted: other reason"


def main() -> int:
    try:
        results = yaml.safe_load(open(sys.argv[1])).get("results") or []
    except FileNotFoundError:
        print(f"## Not confirmed\n\n`{sys.argv[1]}` is missing: the run ended before its report.")
        return 1
    best: dict[str, dict] = {}
    for r in results:
        fid = (r.get("finding_ref") or {}).get("id", "?")
        rank = ORDER.index(r.get("verdict", "not-attempted"))
        if fid not in best or rank < ORDER.index(best[fid].get("verdict", "not-attempted")):
            best[fid] = r
    groups: dict[str, list[dict]] = defaultdict(list)
    for _fid, r in sorted(best.items()):
        if r.get("verdict") != "confirmed":
            groups[group_of(r)].append(r)
    confirmed = sum(r.get("verdict") == "confirmed" for r in best.values())
    print(f"## Not confirmed: {len(best) - confirmed} of {len(best)} findings ({confirmed} confirmed)\n")
    print("| Group | Findings |\n| --- | --- |")
    for group, items in sorted(groups.items(), key=lambda g: -len(g[1])):
        print(f"| {group} | {len(items)} |")
    for group, items in sorted(groups.items(), key=lambda g: -len(g[1])):
        print(f"\n### {group}\n")
        for r in items:
            ref = r.get("finding_ref") or {}
            why = " ".join((r.get("rationale") or "").split())
            limits = r.get("limits_hit")
            extra = f" (limit: {limits})" if limits else ""
            title = (ref.get("title") or "").split(" — ")[0]
            short = why[:300] + ("…" if len(why) > 300 else "")
            print(f"- **{ref.get('id')}** {r.get('class') or ref.get('cwe', '')}, {title}{extra}: {short}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
