"""Compare the verdicts of one run with a PoC's expected.yaml and print a Markdown summary.

    python3 evaluate.py EXPECTED VARIANT VERIFICATION_YAML [--strict]

Exit status 0 when every must_be and must_not_be holds (with --strict also every hoped_for), else 1.
A finding the run did not report counts as verdict "missing".
"""

import argparse
import sys

import yaml


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("expected")
    ap.add_argument("variant")
    ap.add_argument("verification")
    ap.add_argument("--strict", action="store_true")
    args = ap.parse_args()

    expected = yaml.safe_load(open(args.expected))["variants"][args.variant]
    try:
        results = yaml.safe_load(open(args.verification)).get("results") or []
    except FileNotFoundError:
        print(f"## {args.variant}: no report\n\n`{args.verification}` is missing: the run ended before its report.")
        return 1
    verdicts: dict[str, str] = {}
    for r in results:
        fid = (r.get("finding_ref") or {}).get("id")
        if fid in expected:
            # Several variants or instances of one finding: the strongest verdict counts.
            order = ["confirmed", "shown-without-exploit", "inconclusive", "blocked-by-control",
                     "not-reproducible", "not-attempted"]
            v = r.get("verdict", "missing")
            old = verdicts.get(fid)
            verdicts[fid] = v if old is None or order.index(v) < order.index(old) else old

    rows, failed, warned = [], 0, 0
    for fid, rule in expected.items():
        v = verdicts.get(fid, "missing")
        status = "ok"
        if "must_be" in rule and v not in rule["must_be"]:
            status = "FAIL"
        if v in rule.get("must_not_be", []):
            status = "FAIL"
        if status == "ok" and "hoped_for" in rule and v not in rule["hoped_for"]:
            status = "FAIL" if args.strict else "warn"
        failed += status == "FAIL"
        warned += status == "warn"
        rules = "; ".join(f"{k}: {', '.join(rule[k])}" for k in ("must_be", "must_not_be", "hoped_for") if k in rule)
        rows.append(f"| {fid} | {v} | {rules} | {status} |")

    print(f"## {args.variant}: {'FAILED' if failed else 'passed'}"
          f" ({failed} failed, {warned} warnings)\n")
    print("| Finding | Verdict | Expected | Result |\n| --- | --- | --- | --- |")
    print("\n".join(rows))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
