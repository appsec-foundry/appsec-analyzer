"""Compare Verifier runs that differ in reasoning effort: verdicts, cost, time and tokens per class and finding.

    python3 e2e/effort_compare.py DIR [DIR ...] [--ids T-072,T-130] [--json]

A DIR is a run directory (with verification.yaml and agent-log.jsonl) or a directory holding several, such as the
output of e2e/effort_poc.py. A run's level is its `meta.model_effort`, `default` when the run sent none; runs of
the same level (rounds) are added up. Considered are the findings a run tested: those with a log line or a verdict
other than not-attempted, or only those in --ids. Cost is the sum of `model[].usd` in agent-log.jsonl, a call is
one entry of it, a review call one on an evidence or technical review line, a step call any other. A finding's
verdict is the best of its variants' (confirmed before inconclusive before not-attempted). Time is a
finding's `timing`, a run's from its first start to its last finish. Prints Markdown tables; --json prints the
numbers instead. Reads only local files.
"""

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from statistics import mean

import yaml

ORDER = ("low", "medium", "high", "xhigh", "max", "default")
# A finding's verdict is the best of its variants' (verification.yaml has one result per variant).
RANK = ("confirmed", "shown-without-exploit", "not-reproducible", "inconclusive", "blocked", "not-attempted")
SHORT = {"confirmed": "conf", "inconclusive": "inc", "not-reproducible": "n-rep", "not-attempted": "n-att",
         "shown-without-exploit": "shown", "blocked": "blk"}


def _time(s: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None
    except ValueError:
        return None


def run_dirs(paths: list[Path]) -> list[Path]:
    found = []
    for p in paths:
        if (p / "verification.yaml").exists():
            found.append(p)
        else:
            found += sorted(d.parent for d in p.glob("*/verification.yaml"))
    return found


def load_run(path: Path, ids: set[str] | None = None) -> dict:
    """One run: its level and, per finding, verdict, class, cost, calls, steps, minutes and review state."""
    doc = yaml.safe_load((path / "verification.yaml").read_text()) or {}
    meta = doc.get("meta") or {}
    calls_of = defaultdict(list)          # finding -> [(kind, model entry)]
    steps_of = defaultdict(int)
    target_errors = 0                     # requests the target did not answer (agent/tools.py: "request failed: X")
    log = path / "agent-log.jsonl"
    for line in log.read_text().splitlines() if log.exists() else []:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        fid = rec.get("finding")
        if isinstance(rec.get("step"), int):
            steps_of[fid] = max(steps_of[fid], rec["step"])
        kind = "review" if "evidence_review" in rec or rec.get("tool") == "technical_review" else "step"
        calls_of[fid] += [(kind, m) for m in rec.get("model") or [] if isinstance(m, dict)]
        result = rec.get("result") if isinstance(rec.get("result"), dict) else {}
        if (ids is None or fid in ids) and any(
                str(e).startswith("request failed:") for e in (rec.get("refused"), result.get("error")) if e):
            target_errors += 1
    variants = defaultdict(list)          # finding -> its results, one per variant
    for res in doc.get("results") or []:
        fid = (res.get("finding_ref") or {}).get("id")
        if ids is not None and fid not in ids:
            continue
        variants[fid].append(res)
    findings = {}
    for fid, results in variants.items():
        verdicts = [r.get("verdict") for r in results]
        if ids is None and fid not in calls_of and all(v == "not-attempted" for v in verdicts):
            continue
        starts = [t for r in results if (t := _time((r.get("timing") or {}).get("started")))]
        ends = [t for r in results if (t := _time((r.get("timing") or {}).get("finished")))]
        reviews = [(r.get("technical_review") or {}).get("status") for r in results]
        findings[fid] = {
            "class": next((r["class"] for r in results if r.get("class")), "-"),
            "verdict": min(verdicts, key=lambda v: RANK.index(v) if v in RANK else len(RANK)),
            "variants": verdicts,
            "limits_hit": next((r["limits_hit"] for r in results if r.get("limits_hit")), None),
            # agent/hosts.py: a failed model call ends the finding inconclusive with "<host> call failed: <code>"
            # or "<host> stopped for this run: ..." (a usage limit of a subscription login, for one).
            "model_failed": any(m in str(r.get("rationale") or "") for r in results
                                for m in (" call failed: ", " stopped for this run: ")),
            "calls": calls_of.get(fid, []), "steps": steps_of.get(fid, 0),
            "minutes": (max(ends) - min(starts)).total_seconds() / 60 if starts and ends else None,
            "technical_review": ("needs-attention" if "needs-attention" in reviews
                                 else next(filter(None, reviews), None)),
            "start": min(starts) if starts else None, "end": max(ends) if ends else None}
    starts = [f["start"] for f in findings.values() if f["start"]]
    ends = [f["end"] for f in findings.values() if f["end"]]
    return {"dir": path.name, "level": meta.get("model_effort") or "default", "model": meta.get("model"),
            "interrupted": bool(meta.get("interrupted")), "findings": findings,
            "unassigned_calls": calls_of.get(None, []), "target_errors": target_errors,
            # VER-017: verify counts every model call of the run in meta.model_calls; calls outside the action log
            # (the login-field question of auth/accounts.py, the model test) have no cost there, so USD omits them.
            # Against every logged call of the run, also of findings --ids leaves out.
            "unlogged_calls": (meta["model_calls"] - sum(len(v) for v in calls_of.values()))
            if isinstance(meta.get("model_calls"), int) else None,
            "minutes": (max(ends) - min(starts)).total_seconds() / 60 if starts and ends else None}


def _usd(calls) -> float:
    return sum(m.get("usd") or 0 for _, m in calls)


def _tokens(calls) -> list[int]:
    return [m["output_tokens"] for _, m in calls if isinstance(m.get("output_tokens"), int)]


def _stats(findings: list[dict], extra_calls=()) -> dict:
    calls = [c for f in findings for c in f["calls"]] + list(extra_calls)
    tokens = _tokens(calls)
    n = len(findings)
    usd = _usd(calls)
    minutes = [f["minutes"] for f in findings if f["minutes"] is not None]
    return {"findings": n,
            "confirmed": sum(f["verdict"] == "confirmed" for f in findings),
            "inconclusive": sum(f["verdict"] == "inconclusive" for f in findings),
            "other": sum(f["verdict"] not in ("confirmed", "inconclusive") for f in findings),
            "usd": round(usd, 3), "usd_per_finding": round(usd / n, 3) if n else None,
            "minutes_per_finding": round(mean(minutes), 1) if minutes else None,
            "calls": len(calls), "fallbacks": sum(bool(m.get("fallback_model")) for _, m in calls),
            "output_tokens_mean": round(mean(tokens)) if tokens else None,
            "output_tokens_max": max(tokens) if tokens else None,
            "steps_mean": round(mean(f["steps"] for f in findings), 1) if findings else None,
            "limits_hit": sum(bool(f["limits_hit"]) for f in findings),
            "model_failed": sum(bool(f.get("model_failed")) for f in findings),
            "review_objections": sum(f["technical_review"] == "needs-attention" for f in findings)}


def compare(runs: list[dict]) -> dict:
    levels = sorted({r["level"] for r in runs}, key=lambda lvl: (ORDER.index(lvl) if lvl in ORDER else 99, lvl))
    by_level = {lvl: [r for r in runs if r["level"] == lvl] for lvl in levels}
    out = {"levels": levels, "runs": [], "levels_total": {}, "classes": {}, "kinds": {}, "findings": {}}
    for r in runs:
        out["runs"].append({"dir": r["dir"], "level": r["level"], "model": r["model"], "interrupted": r["interrupted"],
                            "minutes": round(r["minutes"], 1) if r["minutes"] else None,
                            **(_stats(list(r["findings"].values()), r["unassigned_calls"])),
                            "unlogged_calls": r.get("unlogged_calls"), "target_errors": r.get("target_errors", 0)})
    for lvl, rs in by_level.items():
        all_f = [f for r in rs for f in r["findings"].values()]
        out["levels_total"][lvl] = {"runs": len(rs), **_stats(all_f, [c for r in rs for c in r["unassigned_calls"]])}
        for cls in sorted({f["class"] for f in all_f}):
            out["classes"].setdefault(cls, {})[lvl] = _stats([f for f in all_f if f["class"] == cls])
        for kind in ("step", "review"):
            calls = [c for f in all_f for c in f["calls"] if c[0] == kind]
            tokens = _tokens(calls)
            out["kinds"].setdefault(kind, {})[lvl] = {
                "calls": len(calls), "usd": round(_usd(calls), 3),
                "output_tokens_mean": round(mean(tokens)) if tokens else None,
                "output_tokens_max": max(tokens) if tokens else None}
        for r in rs:
            for fid, f in r["findings"].items():
                row = out["findings"].setdefault(fid, {"class": f["class"], "levels": {}})
                row["levels"].setdefault(lvl, []).append(
                    {"dir": r["dir"], "verdict": f["verdict"], "variants": f["variants"],
                     "usd": round(_usd(f["calls"]), 3), "steps": f["steps"],
                     "minutes": round(f["minutes"], 1) if f["minutes"] is not None else None,
                     "limits_hit": f["limits_hit"], "technical_review": f["technical_review"]})
    for row in out["findings"].values():
        verdicts = {v["verdict"] for runs_ in row["levels"].values() for v in runs_}
        row["differs"] = len(verdicts) > 1
    return out


def _cell(v) -> str:
    if v is None:
        return "-"
    if isinstance(v, float):
        return f"{v:.2f}" if abs(v) < 100 else f"{v:.0f}"
    return str(v)


def _table(head: list[str], rows: list[list]) -> str:
    lines = ["| " + " | ".join(head) + " |", "|" + "|".join(" --- " for _ in head) + "|"]
    return "\n".join(lines + ["| " + " | ".join(_cell(c) for c in row) + " |" for row in rows])


def _verdicts(e: dict) -> str:
    """The finding's verdict, with its variants' in brackets when it has several."""
    short = SHORT.get(e["verdict"], e["verdict"])
    return short + (f" ({'+'.join(SHORT.get(v, v) for v in e['variants'])})" if len(e["variants"]) > 1 else "")


def markdown(c: dict) -> str:
    levels = c["levels"]
    parts = ["## Runs", _table(
        ["run", "effort", "model", "findings", "conf", "inc", "other", "USD", "USD/finding", "min", "calls",
         "unlogged calls", "target errors", "model failed", "out tok/call", "max out tok", "fallbacks", "limits hit",
         "QA objections"],
        [[r["dir"] + (" (interrupted)" if r["interrupted"] else ""), r["level"], r["model"], r["findings"],
          r["confirmed"], r["inconclusive"], r["other"], r["usd"], r["usd_per_finding"], r["minutes"], r["calls"],
          r["unlogged_calls"], r["target_errors"], r["model_failed"], r["output_tokens_mean"], r["output_tokens_max"],
          r["fallbacks"], r["limits_hit"],
          r["review_objections"]]
         for r in c["runs"]]),
        "Unlogged calls: model calls verify counted (`meta.model_calls`) outside the action log, such as the "
        "question for login fields; USD and tokens leave them out. Target errors: requests the target did not "
        "answer (`request failed: ConnectError` and the like); a run with many of them tested a target that was "
        "down, and its verdicts do not count. Model failed: findings a failed model call ended (a usage limit, "
        "for one); their verdicts do not count either."]
    parts += ["## Per effort (rounds added up)", _table(
        ["effort", "runs", "findings", "conf", "inc", "other", "USD", "USD/finding", "min/finding", "steps/finding",
         "out tok/call", "max out tok", "limits hit", "QA objections"],
        [[lvl, t["runs"], t["findings"], t["confirmed"], t["inconclusive"], t["other"], t["usd"],
          t["usd_per_finding"], t["minutes_per_finding"], t["steps_mean"], t["output_tokens_mean"],
          t["output_tokens_max"], t["limits_hit"], t["review_objections"]] for lvl, t in c["levels_total"].items()])]
    parts += ["## Per class", _table(
        ["class", "effort", "findings", "conf", "inc", "USD/finding", "min/finding", "steps/finding", "out tok/call"],
        [[cls, lvl, s["findings"], s["confirmed"], s["inconclusive"], s["usd_per_finding"], s["minutes_per_finding"],
          s["steps_mean"], s["output_tokens_mean"]]
         for cls, per in c["classes"].items() for lvl in levels if (s := per.get(lvl))])]
    parts += ["## Test steps and reviews", _table(
        ["call kind", "effort", "calls", "USD", "out tok/call", "max out tok"],
        [[kind, lvl, s["calls"], s["usd"], s["output_tokens_mean"], s["output_tokens_max"]]
         for kind, per in c["kinds"].items() for lvl in levels if (s := per.get(lvl)) and s["calls"]])]

    def cell(entries):
        return " / ".join(f"{_verdicts(e)} ${e['usd']:.2f} {e['steps']}st"
                          + (f" {e['minutes']:.0f}m" if e["minutes"] is not None else "")
                          + (f" [{e['limits_hit']}]" if e["limits_hit"] else "") for e in entries)
    parts += ["## Per finding (verdict, cost, steps, minutes; rounds separated by /; * verdicts differ)", _table(
        ["finding", "class", *levels],
        [[fid + (" *" if row["differs"] else ""), row["class"], *(cell(row["levels"].get(lvl, [])) or "-"
                                                                    for lvl in levels)]
         for fid, row in sorted(c["findings"].items(), key=lambda kv: (kv[1]["class"], str(kv[0])))])]
    return "\n\n".join(parts) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("dirs", nargs="+", type=Path, help="run directories, or directories that hold them")
    ap.add_argument("--ids", help="only these finding ids, comma-separated")
    ap.add_argument("--json", action="store_true", help="print the numbers as JSON")
    args = ap.parse_args(argv)
    dirs = run_dirs(args.dirs)
    if not dirs:
        print("no verification.yaml found in " + ", ".join(map(str, args.dirs)), file=sys.stderr)
        return 2
    ids = {i.strip() for i in args.ids.split(",") if i.strip()} if args.ids else None
    result = compare([load_run(d, ids) for d in dirs])
    print(json.dumps(result, indent=2) if args.json else markdown(result), end="" if not args.json else "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
