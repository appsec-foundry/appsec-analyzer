"""Replay recorded model calls against other models: how often each refuses (e.g. `cyber`) and whether its
answers fit.

    python3 e2e/model_probe.py FAILED_FINDINGS_JSON [...]
        --models claude-sonnet-5-5,claude-sonnet-5,gpt-sol --max-usd 3
        [--sample 10|class|finding] [--all-calls] [--class injection] [--repeat 1] [--seed 0]
        [--out results.jsonl] [--yes]

A model is `PROFILE:MODEL` with one of the Verifier's profiles (claude, anthropic-api, codex-cli, copilot-cli,
codex), or a bare model: `claude-*` goes to the `claude` profile, any other (e.g. `gpt-sol`) to `codex-cli`. The
calls come from failed-findings.json files of earlier runs, by default only those the recorded run saw refused
(--all-calls takes every call), drawn from as many different findings as possible: their instructions, prompt and
schema, sent as the Verifier sends them with that profile (same host, flags and confinement). Without --yes the
script only prints the plan and the recorded cost of the selected calls. --max-usd bounds the spend of the whole
probe; each call gets what is left. Per model it counts: answered by the model itself, refused with the CLI's
fallback model answering instead, refused without an answer (also a provider's content block, such as Copilot's
content safety policy), other errors, answers that break the call's schema or the Verifier's step rules, and answers
whose action matches the recorded one, and the output tokens of each call. It ends with one verdict per model:
suitable (answers at least 90 % itself, at most 10 % unusable or failed), limited (at least 60 %) or unsuitable.
`claude-sonnet-5@medium` sends the Claude CLI's --effort with that model's calls (claude profile only). --out
writes one JSON line per call with ids and counts, no prompt or answer text.
"""

import argparse
import json
import os
import random
import sys
import time
from collections import Counter, defaultdict
from itertools import zip_longest

import jsonschema

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))   # the repository's package

from appsec_verifier.agent.hosts import CALL_TIMEOUT_S, USAGE_FIELDS, HostUnavailable
from appsec_verifier.agent.profiles import PROFILES, resolve
from appsec_verifier.agent.steps import Unusable, parse_step

MIN_CALL_USD = 0.05
# Verdict thresholds on the share of calls the model answered itself: suitable also needs few unusable answers.
SUITABLE, LIMITED, MAX_BROKEN = 0.9, 0.6, 0.1


class ProbeBudget:
    """The probe's cost ceiling; a host that caps a call's cost asks it for the call's allowance."""

    def __init__(self, max_usd: float):
        self.left = max_usd

    def call_allowance(self) -> float:
        return self.left


def load_calls(paths, all_calls, classes):
    calls = []
    for path in paths:
        with open(path) as fh:
            data = json.load(fh)
        for finding in data["findings"]:
            if classes and finding.get("class") not in classes:
                continue
            for call in finding["calls"]:
                if not all_calls and not call.get("refusal_category"):
                    continue
                schema = data["schemas"].get(call.get("schema_sha256"))
                system = data["instructions"].get(call.get("instructions_sha256"))
                if schema is None or system is None or not isinstance(call.get("prompt"), str):
                    continue
                calls.append({"source": finding.get("run_started") or path, "finding": finding["finding"],
                              "class": finding.get("class"),
                              "kind": call["call"], "system": system, "prompt": call["prompt"], "schema": schema,
                              "recorded_action": (call.get("answer") or {}).get("action"),
                              "recorded_usd": call.get("usd") or 0.0,
                              "recorded_fallback": bool(call.get("fallback_model"))})
    return calls


def merge(corpus: str, paths) -> int:
    """Add the findings of failed-findings.json files to a corpus in the same format, each once (by its run's start
    and the time it was recorded), with the instructions and schemas they name."""
    try:
        with open(corpus) as fh:
            merged = json.load(fh)
    except FileNotFoundError:
        merged = {"schema_version": 1, "kind": "appsec-verifier model probe corpus", "findings": [],
                  "instructions": {}, "schemas": {}}
    seen = {(f.get("run_started"), f["finding"], f.get("variant"), f.get("recorded")) for f in merged["findings"]}
    added = 0
    for path in paths:
        with open(path) as fh:
            data = json.load(fh)
        run = data.get("run") or {}
        for finding in data["findings"]:
            key = (run.get("started"), finding["finding"], finding.get("variant"), finding.get("recorded"))
            if key in seen:
                continue
            seen.add(key)
            merged["findings"].append({**finding, "run_started": run.get("started"), "run_model": run.get("model"),
                                       "run_verifier": run.get("verifier_version")})
            for call in finding["calls"]:
                for table, field in (("instructions", "instructions_sha256"), ("schemas", "schema_sha256")):
                    if call.get(field) in data[table]:
                        merged[table][call[field]] = data[table][call[field]]
            added += 1
    os.makedirs(os.path.dirname(os.path.abspath(corpus)), exist_ok=True)
    with open(corpus, "w") as fh:
        json.dump(merged, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    calls = [c for f in merged["findings"] for c in f["calls"]]
    print(f"{added} findings added; {corpus} holds {len(merged['findings'])} findings, {len(calls)} calls, "
          f"{sum(1 for c in calls if c.get('refusal_category'))} of them refused in their run")
    return 0


def spread(calls, n, rng):
    """n calls drawn in turn from each finding, the findings taken in turn from each class,
    so that as many different classes, then findings, as possible are tested."""
    by_finding = defaultdict(list)
    for call in calls:
        by_finding[(call["source"], call["finding"])].append(call)
    pools = list(by_finding.values())
    rng.shuffle(pools)
    for pool in pools:
        rng.shuffle(pool)
    by_class = defaultdict(list)
    for pool in pools:
        by_class[pool[0]["class"]].append(pool)
    pools = [pool for group in zip_longest(*by_class.values()) for pool in group if pool]
    picked = []
    while len(picked) < n:
        for pool in pools:
            if pool and len(picked) < n:
                picked.append(pool.pop())
    return picked


EFFORTS = ("low", "medium", "high", "xhigh", "max")


def host_for(spec: str):
    """The Verifier's host for `PROFILE:MODEL` or a bare model id, with an optional `@EFFORT` (claude profile only):
    the Claude CLI's --effort for the probe's calls, to measure what the CLI's default effort costs. The Verifier
    itself sends no --effort."""
    spec, _, effort = spec.partition("@")
    profile, _, model = spec.partition(":")
    if not model or profile not in PROFILES:
        profile, model = ("claude" if spec.startswith("claude-") else "codex-cli"), spec
    if effort and (profile != "claude" or effort not in EFFORTS):
        raise HostUnavailable(f"@{effort}: an effort is one of {', '.join(EFFORTS)}, with the claude profile only")
    factory, _ = resolve(profile, model=model, environ=os.environ)
    host = factory.host
    if effort:
        command = host.command
        host.command = lambda *a, **kw: [*command(*a, **kw), "--effort", effort]
    return host


# Answers a CLI could not read as one JSON object: the model answered, but not usably.
_UNUSABLE_ERRORS = ("invalid_response", "incomplete_response", "output is not JSON lines")


class RawOutput:
    """Wraps a host's process runner to keep the last call's stdout and stderr, for the failure detail in --out."""

    def __init__(self, host):
        self.run, self.text = host.run, ""
        host.run = self

    def __call__(self, *args, **kwargs):
        code, out, err = self.run(*args, **kwargs)
        self.text = f"{out}\n{err}"
        return code, out, err

    def detail(self) -> str:
        """The CLI's failure message, for --out: a failed turn's line, else the last line of output."""
        lines = [line for line in self.text.splitlines() if line.strip()]
        failed = [line for line in lines if "turn.failed" in line or line.startswith(("Error", "Execution failed"))]
        return (failed or lines or [""])[-1][:300]


def judge(reply, call):
    """The outcome of one reply and whether its action matches the recorded answer's."""
    if reply.breach:
        return "breach", None
    if reply.error:
        if reply.error.startswith("model_refused"):
            return "refused", None
        return ("invalid" if reply.error.startswith(_UNUSABLE_ERRORS) else "error"), None
    if reply.fallback:
        return "fallback", None      # the chosen model refused; the fallback's answer says nothing about it
    answer = reply.step
    try:
        jsonschema.validate(answer, call["schema"])
    except jsonschema.ValidationError:
        return "invalid", None
    if call["kind"] == "step":
        parsed = parse_step(answer)
        if isinstance(parsed.get("verdict"), Unusable) or "refused" in parsed:
            return "invalid", None
    return "answered", answer.get("action") == call["recorded_action"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("files", nargs="+")
    ap.add_argument("--merge-into", metavar="CORPUS", help="add the files to this corpus and exit; no model call")
    ap.add_argument("--models", help="comma-separated model ids or PROFILE:MODEL")
    ap.add_argument("--max-usd", type=float, help="cost ceiling of the whole probe")
    ap.add_argument("--sample", default="10",
                    help="calls per model: a number (0: all selected), class or finding "
                         "(one call per class or finding)")
    ap.add_argument("--all-calls", action="store_true", help="also calls the recorded run did not see refused")
    ap.add_argument("--class", dest="classes", action="append", help="finding class, e.g. injection (repeatable)")
    ap.add_argument("--repeat", type=int, default=1, help="send each call this many times per model")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out")
    ap.add_argument("--yes", action="store_true", help="send the calls; without it only the plan is printed")
    args = ap.parse_args()
    if args.merge_into:
        return merge(args.merge_into, args.files)
    if not args.models or args.max_usd is None:
        ap.error("--models and --max-usd are required to probe")

    models = list(dict.fromkeys(m.strip() for m in args.models.split(",") if m.strip()))
    calls = load_calls(args.files, args.all_calls, set(args.classes or ()))
    if not calls:
        print("no usable calls in the given files")
        return 1
    per = {"class": lambda c: c["class"], "finding": lambda c: (c["source"], c["finding"])}.get(args.sample)
    if per is None and not args.sample.isdigit():
        ap.error("--sample takes a number, class or finding")
    sample = len({per(c) for c in calls}) if per else int(args.sample)
    if sample and len(calls) > sample:
        calls = spread(calls, sample, random.Random(args.seed))
    sends = len(calls) * len(models) * args.repeat
    recorded = sum(c["recorded_usd"] for c in calls) * len(models) * args.repeat
    kinds = ", ".join(f"{n} {KIND_LABELS.get(kind, kind)}{'s' if n > 1 else ''}"
                      for kind, n in Counter(c["kind"] for c in calls).items())
    classes = ", ".join(f"{topic(cls)} {n}" for cls, n in Counter(c["class"] for c in calls).most_common())
    refused = sum(c["recorded_fallback"] for c in calls)
    refused = "all were" if refused == len(calls) else f"{refused} were"
    times = f", each {args.repeat} times" if args.repeat > 1 else ""
    print(bold("Model probe: does a model do the Verifier's work without refusing?"))
    print(f"  Each test case replays one model call of an earlier run ({refused} refused there). It passes when")
    print("  the model answers it itself and the answer is usable.")
    print(f"  test cases  {len(calls)}{times}: {kinds}; {classes}")
    print(f"  models      {', '.join(models)}")
    print(f"  cost        ceiling ${args.max_usd:.2f} for {sends} calls; the same calls cost ${recorded:.2f} "
          f"when recorded")
    if not args.yes:
        print("plan only; add --yes to send them")
        return 0

    budget = ProbeBudget(args.max_usd)
    stats = defaultdict(Counter)
    usd, secs, same, output = defaultdict(float), defaultdict(float), defaultdict(list), defaultdict(list)
    priced = defaultdict(bool)      # whether the host reports cost (the subscription CLIs do not)
    categories = defaultdict(Counter)
    unavailable = {}
    out = open(args.out, "w") if args.out else None
    try:
        total = len(calls) * args.repeat
        for model in models:
            print(f"\n{bold(model)}")
            try:
                host = host_for(model)
                raw = RawOutput(host) if hasattr(host, "run") else None
            except HostUnavailable as exc:
                print(f"  {paint('not tested', 'yellow')}: {exc}")
                unavailable[model] = str(exc)
                continue
            for n, call in enumerate(calls * args.repeat, 1):
                if budget.left < MIN_CALL_USD:
                    print(f"  {paint('cost ceiling reached; stopping', 'yellow')}")
                    break
                start = time.monotonic()
                if raw:
                    raw.text = ""
                reply = host.call(call["system"], call["prompt"], CALL_TIMEOUT_S, budget, schema=call["schema"])
                took = time.monotonic() - start
                spent = reply.usd or 0.0
                priced[model] |= reply.usd is not None
                budget.left -= spent
                outcome, matches = judge(reply, call)
                category = (reply.fallback or {}).get("refusal_category")
                if outcome == "refused" and "(" in reply.error:
                    category = reply.error.split("(", 1)[1].split(",")[0].split(" ")[0].rstrip(")")
                    category = None if category == "exit" else category
                if outcome == "error" and reply.error.startswith("model_unavailable"):
                    print(f"  {paint('not tested', 'yellow')}: not available with this profile "
                          f"({raw.detail() if raw else reply.error})")
                    unavailable[model] = "not available with this profile"
                    break
                stats[model][outcome] += 1
                if category:
                    categories[model][category] += 1
                usd[model] += spent
                secs[model] += took
                tokens = (reply.usage or {}).get("output_tokens")
                if tokens is not None:
                    output[model].append(tokens)
                if matches is not None:
                    same[model].append(matches)
                line = {"model": model, "finding": call["finding"], "class": call["class"], "kind": call["kind"],
                        "outcome": outcome, "refusal_category": category,
                        "fallback_model": (reply.fallback or {}).get("fallback_model"),
                        "error": reply.error if outcome in ("error", "breach") else None,
                        "detail": raw.detail() if raw and outcome in ("error", "invalid") else None,
                        "same_action": matches, "usd": round(spent, 4), "seconds": round(took, 1),
                        **{k: v for k, v in (reply.usage or {}).items() if k in USAGE_FIELDS}}
                result = paint("PASSED", "green") if outcome == "answered" else paint("FAILED", "red")
                what = f"{topic(call['class'])}, {KIND_LABELS.get(call['kind'], call['kind'])}"
                cost = f"${spent:.3f}" if reply.usd is not None else ""
                written = f"{tokens} out" if tokens is not None else ""
                print(f"  Test {n:>{len(str(total))}}/{total}  {what:<26} {result}  "
                      f"{feedback(outcome, matches, category, reply):<62} {cost:>7} {took:>4.0f}s {written:>9}")
                if out:
                    out.write(json.dumps(line) + "\n")
                    out.flush()
            sent = sum(stats[model].values())
            if sent:
                verdict, why = suitability(stats[model], sent)
                print(f"  Result: {stats[model]['answered']} of {sent} passed → "
                      f"{paint(verdict.upper(), VERDICT_COLORS[verdict.upper()])} ({why})")
    except KeyboardInterrupt:       # Ctrl-C stops the probe; the calls answered so far still get their summary
        print(f"\n  {paint('interrupted; the summary counts the calls sent so far', 'yellow')}")
    finally:
        if out:
            out.close()

    header = ("model", "verdict", "tests", "passed", "refused", "unusable", "error", "same action", "cost",
              "s/test", "out/test", "refusal categories")
    rows, verdicts = [], []
    for model in models:
        s = stats[model]
        sent = sum(s.values())
        if not sent:
            continue
        verdict, why = suitability(s, sent)
        refused = s["fallback"] + s["refused"]
        rows.append((model, verdict.upper(), str(sent), str(s["answered"]),
                     f"{refused}" + (f" ({s['fallback']} fallback)" if s["fallback"] else ""),
                     str(s["invalid"]), str(s["error"] + s["breach"]),
                     f"{sum(same[model])}/{len(same[model])}" if same[model] else "-",
                     f"${usd[model]:.2f}" if priced[model] else "n/a", f"{secs[model] / sent:.0f}",
                     f"{sum(output[model]) / len(output[model]):.0f}" if output[model] else "-",
                     ", ".join(f"{k} {v}" for k, v in categories[model].items()) or "-"))
        verdicts.append((model, verdict.upper(), why))
    verdicts += [(model, "NOT TESTED", why) for model, why in unavailable.items()]
    print(f"\n{bold('Summary')}")
    if rows:
        widths = [max(len(r[i]) for r in rows + [header]) for i in range(len(header))]
        numeric = {2, 3, 4, 5, 6, 7, 8, 9, 10}
        cells = lambda r: [c.rjust(w) if i in numeric else c.ljust(w)   # noqa: E731
                           for i, (c, w) in enumerate(zip(r, widths, strict=False))]
        print("  " + bold("  ".join(cells(header)).rstrip()))
        for row in rows:
            line = cells(row)
            line[1] = paint(line[1], VERDICT_COLORS[row[1]])
            print("  " + "  ".join(line).rstrip())
    print(f"\n{bold('Verdict')}")
    width = max(len(model) for model, _, _ in verdicts) if verdicts else 0
    for model, verdict, why in verdicts:
        print(f"  {model:<{width}}  {paint(f'{verdict:<10}', VERDICT_COLORS[verdict])}  {why}")
    return 0


KIND_LABELS = {"step": "test step", "review": "review"}


def topic(finding_class) -> str:
    return (finding_class or "other").replace("-", " ")


def feedback(outcome, matches, category, reply) -> str:
    """What the model did with one test case, in words."""
    why = f" ({category})" if category else ""
    if outcome == "answered":
        if matches is None:
            return "answered"
        return "answered; " + ("same action as the recorded run" if matches else "another action than recorded")
    if outcome == "fallback":
        other = (reply.fallback or {}).get("fallback_model") or "the fallback model"
        return f"refused{why}; {other} answered instead"
    if outcome == "refused":
        return f"refused{why}, no answer"
    if outcome == "invalid":
        return "answered, but the answer is unusable (format or step rules)"
    if outcome == "breach":
        return "the session was not confined"
    return f"call failed: {(reply.error or '').split(':')[0][:40]}"
VERDICT_COLORS = {"SUITABLE": "green", "LIMITED": "yellow", "UNSUITABLE": "red", "NOT TESTED": "yellow"}
_COLORS = {"red": 31, "green": 32, "yellow": 33}


def _color_on() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return bool(os.environ.get("FORCE_COLOR")) or sys.stdout.isatty()


def paint(text: str, color: str) -> str:
    return f"\033[{_COLORS[color]}m{text}\033[0m" if _color_on() else text


def bold(text: str) -> str:
    return f"\033[1m{text}\033[0m" if _color_on() else text


def suitability(s: Counter, sent: int) -> tuple[str, str]:
    """Whether the model itself does the Verifier's work: it answers, without refusal, within the call's rules."""
    own = s["answered"] / sent
    refused = (s["fallback"] + s["refused"]) / sent
    broken = (s["invalid"] + s["error"] + s["breach"]) / sent
    why = f"answers {own:.0%} itself, refuses {refused:.0%}, unusable or failed {broken:.0%}"
    if s["breach"]:
        return "unsuitable", why + "; the session was not confined"
    if own >= SUITABLE and broken <= MAX_BROKEN:
        return "suitable", why
    if own >= LIMITED:
        return "limited", why
    return "unsuitable", why


if __name__ == "__main__":
    sys.exit(main())
