"""Classify each undecided variant of a run by why it ended, from verification.yaml and agent-log.jsonl.

A run stopped before it wrote verification.yaml is read from agent-log.jsonl alone.

Offline and read-only: reads the two files of one run directory, contacts nothing, calls no model. Every
inconclusive variant, and every variant a write refused in safe mode after its agent ran, gets exactly one cause:

    attempts-without-plan  the step bound ended it before any accepted test plan
    attempts-with-plan     the step bound ended it after an accepted test plan
    stagnation             the controller stopped it (grouped by the rule of its last refusal)
    proof-rejected         a verdict failed the proof check and no repair passed
    finding-cost           the finding's share of the cost ceiling
    time                   the run's time limit or authorisation window
    run-limit              the run's cost, model-call or request cap, also a model call stopped at its
                           budget (budget_exhausted) though the report names no limit
    model-refused          a model call failed or the model refused (no limit)
    safe-mode              the test needed a write this run does not send
    prerequisite           a runtime prerequisite or an access rule was missing
    probe-failed           the Verifier itself failed
    agent-gave-up          the agent's own inconclusive verdict, none of the above
    aborted                the run ended before this agent run did (log-only analysis)

Per variant it also counts, from the action log: model decisions, decisions up to and including the first
accepted plan, orientation reads, refused steps, QA follow-ups and the steps after them that the result's proof
does not use, proof-feedback rounds and model cost (reviews included). It is a maintainer's
analysis tool, not part of the package.

Usage: python tests/tools/inconclusive_causes.py RUN_DIR [--json] [--all]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

import yaml

ORIENTATION = ("read_context", "read_source", "find_source", "search_source", "derive_request", "read_response",
               "check_prerequisite")
VERDICT_ROUNDS = ("proof_feedback", "qa_feedback", "presentation_request", "presentation_feedback")
TIME_LIMITS = ("time", "window")
RUN_LIMITS = ("cost", "calls", "requests")


def _time(text):
    return datetime.fromisoformat(str(text).replace("Z", "+00:00")) if text else None


def _records(path: Path) -> list[dict]:
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def _terminal(r: dict) -> bool:
    """The record that ends one variant's agent run (agent/loop.py _finish and _stopped, verify/runner.py)."""
    return ("verdict" in r and "limits_hit" in r) or "stopped" in r or "probe_failed" in r or "interrupted" in r


def segments(records: list[dict]) -> dict[str, list[list[dict]]]:
    """Per finding, the records of each agent run in order. Variants of one finding never run at the same time
    (verify/runner.py), so a finding's records split at each terminal record; records without a step after it
    (technical and evidence review) belong to the run before."""
    out: dict[str, list[list[dict]]] = defaultdict(list)
    open_: dict[str, bool] = {}
    for r in records:
        fid = r.get("finding")
        if fid is None:
            continue
        if not open_.get(fid) and (r.get("step") is not None or not out[fid]):
            out[fid].append([])
            open_[fid] = True
        out[fid][-1].append(r)
        if _terminal(r):
            open_[fid] = False
    return out


def _is_control(r: dict, previous: dict | None) -> bool:
    """A request the Verifier sent for an accepted plan, without a model decision (agent/loop.py
    send_experiment_controls). Newer logs label it `control`; older ones are recognised as an answered request
    without a model call or note right after an accepted plan, an experiment record or another control."""
    if r.get("tool") != "http_request":
        return False
    if "control" in r:
        return True
    if "model" in r or "note" in r or previous is None:
        return False
    p = previous
    return (p.get("tool") == "plan_test" and (p.get("result") or {}).get("accepted")) or p.get("_control", False)


def _used(step: int, r: dict, cited: set[int]) -> bool:
    """Whether a step after a QA follow-up served the result: the proof cites it, it is an accepted plan whose
    later controls the proof cites, or it is itself a verdict round."""
    if r.get("tool") is None or r.get("tool") in VERDICT_ROUNDS:
        return True
    if r.get("tool") == "plan_test" and (r.get("result") or {}).get("accepted"):
        return any(c > step for c in cited)
    return step in cited


def metrics(seg: list[dict], cited: set[int]) -> dict:
    """Step counts of one agent run. A decision is one pass of the agent loop: its records share a step number,
    so decisions are the distinct step numbers of agent-chosen records."""
    decisions: list[tuple[int, dict]] = []
    seen: set[int] = set()
    previous = None
    usd = 0.0
    calls = 0
    for r in seg:
        for call in r.get("model") or []:
            calls += 1
            usd += float(call.get("usd") or 0)
        step = r.get("step")
        tool = r.get("tool")
        code_run = False
        if tool == "experiment":
            code_run = True
        elif _is_control(r, previous):
            code_run = r["_control"] = True
        elif tool == "plan_test" and previous is not None and previous.get("tool") == "experiment" \
                and "model" not in r and "note" not in r:
            code_run = True          # the Verifier's next template candidate (run_read_experiment)
        previous = r
        if step is None or _terminal(r) and r.get("limits_hit") == "attempts" and "stopped" not in r:
            continue                 # the bound's own end record is not a decision
        if code_run or "stopped" in r or "probe_failed" in r or "interrupted" in r:
            continue
        if tool is None and "refused" not in r and "verdict" not in r:
            continue
        if step in seen:
            continue
        seen.add(step)
        decisions.append((step, r))

    def refused(r):
        res = r.get("result") or {}
        return bool("refused" in r or (isinstance(res, dict) and res.get("error")))

    plan_at = next((i + 1 for i, (_, r) in enumerate(decisions)
                    if r.get("tool") == "plan_test" and (r.get("result") or {}).get("accepted")), None)
    qa_at = next((i for i, (_, r) in enumerate(decisions) if r.get("tool") == "qa_feedback"), None)
    after_qa = decisions[qa_at + 1:] if qa_at is not None else []
    return {
        "decisions": len(decisions),
        "plan_at": plan_at,
        "reads": sum(r.get("tool") in ORIENTATION for _, r in decisions),
        "reads_before_plan": sum(r.get("tool") in ORIENTATION for _, r in decisions[:plan_at or len(decisions)]),
        "refused": sum(refused(r) for _, r in decisions),
        "refused_before_plan": sum(refused(r) for _, r in decisions[:plan_at or len(decisions)]),
        "proof_feedback": sum(r.get("tool") == "proof_feedback" for _, r in decisions),
        "qa_rounds": sum(r.get("tool") == "qa_feedback" for _, r in decisions),
        "qa_steps": (1 + len(after_qa)) if qa_at is not None else 0,
        "qa_steps_unused": sum(not _used(s, r, cited) for s, r in after_qa),
        "presentation": sum(r.get("tool") in ("presentation_request", "presentation_feedback") for _, r in decisions),
        "model_calls": calls,
        "usd": round(usd, 4),
        "tools": dict(Counter(r.get("tool") or "verdict" for _, r in decisions)),
    }


def _stuck(rationale: str) -> str:
    """What a stopped agent last ran into (agent/controller.py): the allowance, or the tool and the first clause of
    its last refusal, numbers and quoted values left out, so refusals for the same rule group together."""
    if "experiment allowance is exhausted" in rationale:
        return "experiment allowance (three plans) exhausted"
    if "repetition allowance exhausted" in rationale:
        return "repetition allowance exhausted"
    last = rationale.partition("; the last: ")[2] or rationale
    last = re.sub(r"'[^']*'|\"[^\"]*\"|\d+", "…", last)
    return re.split(r"[;(]| \u2014 ", last, maxsplit=1)[0].strip()[:100]


def cause(result: dict, m: dict | None) -> tuple[str, str]:
    """The one cause of an undecided result and, for stagnation, its group."""
    limit = result.get("limits_hit")
    rationale = " ".join(str(result.get("rationale") or "").split())
    observations = [str(o) for o in result.get("observations") or []]
    proof = result.get("proof") or {}
    if result.get("verdict") == "aborted":
        return "aborted", ""
    if limit == "attempts":
        planned = (m or {}).get("plan_at") is not None or bool(proof.get("kind"))
        return ("attempts-with-plan" if planned else "attempts-without-plan"), ""
    if limit == "stagnation":
        return "stagnation", _stuck(rationale)
    if limit == "finding-cost":
        return "finding-cost", ""
    if limit in TIME_LIMITS:
        return "time", limit
    if limit in RUN_LIMITS:
        return "run-limit", limit
    if limit == "safe-mode":
        return "safe-mode", ""
    if limit:
        return "other-limit", limit
    if rationale.startswith("probe failed"):
        return "probe-failed", rationale
    if any(o.startswith("Model call failed: ") for o in observations):
        failed = next(o for o in observations if o.startswith("Model call failed: "))
        if "budget_exhausted" in failed:
            # The model host stopped at the call allowance the cost ceiling left; the report names no limit.
            return "run-limit", "cost (model call budget exhausted)"
        return "model-refused", "refused" if "model_refused" in failed else "failed"
    if any(o.startswith("Runtime prerequisite") and "not met" in o for o in observations) \
            or any("access restriction" in str(x) for x in proof.get("missing") or []):
        return "prerequisite", ""
    if proof.get("checked") is False or proof.get("missing"):
        return "proof-rejected", ""
    if m and m.get("proof_feedback"):
        return "proof-rejected", ""
    return "agent-gave-up", ""


def _from_log(segs: dict[str, list[list[dict]]]) -> list[dict]:
    """Results rebuilt from the action log alone, for a run stopped before it wrote verification.yaml: the verdict,
    rationale and limit of each run's terminal record (a stop's reason counts as its limit), the variant of its
    first plan, and `aborted` for a run without one. The proof's cited steps are not in the log."""
    out = []
    for fid, runs in segs.items():
        for seg in runs:
            end = next((r for r in seg if _terminal(r)), None) or {}
            plan = next((r for r in seg if r.get("tool") == "plan_test"), None) or {}
            verdict = end.get("verdict") or ("inconclusive" if "stopped" in end else "aborted")
            limit = end.get("limits_hit") or end.get("stopped")
            out.append({"finding_ref": {"id": fid, "variant": (plan.get("args") or {}).get("variant")},
                        "verdict": verdict, "limits_hit": None if limit is True else limit,
                        "rationale": end.get("rationale") or end.get("reason") or "", "_seg": seg})
    return out


def classify(run_dir: Path, *, include_all: bool = False) -> list[dict]:
    """Without verification.yaml (a stopped run) the results come from the action log alone (_from_log)."""
    log_path = run_dir / "agent-log.jsonl"
    segs = segments(_records(log_path)) if log_path.exists() else {}
    report = run_dir / "verification.yaml"
    doc = yaml.safe_load(report.read_text(encoding="utf-8")) if report.exists() else {"results": _from_log(segs)}
    variants_per_finding = Counter((r.get("finding_ref") or {}).get("id") for r in doc.get("results") or [])
    rows = []
    for r in doc.get("results") or []:
        ref = r.get("finding_ref") or {}
        fid = ref.get("id")
        timing = r.get("timing") or {}
        start, end = _time(timing.get("started")), _time(timing.get("finished"))
        seg = r.get("_seg")
        if seg is None and start and end:
            for s in segs.get(fid, []):
                first = _time(next((x.get("time") for x in s if x.get("step") is not None), s[0].get("time")))
                if first and start <= first <= end:
                    seg = s
                    break
        cited = set((r.get("proof") or {}).get("steps") or [])
        m = metrics(seg, cited) if seg else None
        undecided = r.get("verdict") in ("inconclusive", "aborted") \
            or (r.get("limits_hit") == "safe-mode" and seg)
        if not undecided and not include_all:
            continue
        kind, group = cause(r, m) if undecided else ("decided", r.get("verdict"))
        rows.append({"finding": fid, "variant": ref.get("variant"), "class": r.get("class"),
                     "verdict": r.get("verdict"), "limits_hit": r.get("limits_hit"), "cause": kind,
                     "group": group, "variants_of_finding": variants_per_finding[fid],
                     "logged": seg is not None, **(m or {})})
    return rows


def summary(rows: list[dict]) -> str:
    undecided = [r for r in rows if r["cause"] != "decided"]
    lines = [f"Undecided variants: {len(undecided)}", "", "| Cause | Variants | Median decisions | Median plan at "
             "| Reads (sum) | Refused (sum) | QA steps (sum) | USD (sum) |", "| --- | ---: | ---: | ---: | ---: "
             "| ---: | ---: | ---: |"]

    def median(values):
        values = sorted(v for v in values if v is not None)
        return values[len(values) // 2] if values else "–"

    by = defaultdict(list)
    for r in undecided:
        by[r["cause"]].append(r)
    for kind, items in sorted(by.items(), key=lambda kv: -len(kv[1])):
        lines.append(f"| {kind} | {len(items)} | {median(r.get('decisions') for r in items)} "
                     f"| {median(r.get('plan_at') for r in items)} | {sum(r.get('reads', 0) for r in items)} "
                     f"| {sum(r.get('refused', 0) for r in items)} | {sum(r.get('qa_steps', 0) for r in items)} "
                     f"| {sum(r.get('usd', 0) for r in items):.2f} |")
    groups = Counter(r["group"] for r in undecided if r["cause"] == "stagnation")
    if groups:
        lines += ["", "Stagnation by what the agent last tried:"]
        lines += [f"- {n} × {g or 'unnamed'}" for g, n in groups.most_common()]
    unlogged = sum(not r["logged"] for r in undecided)
    if unlogged:
        lines += ["", f"{unlogged} undecided variants have no matching action-log run (no step counts)."]
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("--json", action="store_true", help="one JSON object per variant instead of the summary")
    parser.add_argument("--all", action="store_true", help="include decided variants (cause: decided)")
    args = parser.parse_args(argv)
    rows = classify(args.run_dir, include_all=args.all)
    if args.json:
        for row in rows:
            print(json.dumps(row, sort_keys=True))
    else:
        print(summary(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
