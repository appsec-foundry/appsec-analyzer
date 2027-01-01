"""Prepare and score the experiment on inconclusive findings from saved run records.

The procedure, its cases and its decision rule are in
docs/internal/analysis/inconclusive-experiment-2026-12-22.md. This is a maintainer's analysis tool, not part of
the package. It is offline: it reads saved results from two local Git repositories and HAR files from a local
directory, contacts no target, calls no model and changes no saved result.

`prepare` writes one directory per role, so each person can be handed only what they may see:

    key-author/   original records and the answer key to fill in (part 1)
    reader-1/ …   the eleven entries, each in version A or B, and an answer sheet (part 1)
    reviewer-1/ … the blinded cases, the proof rules of each run and a label sheet (part 2)
    organiser/    which case is which, the score sheet and the sheet of agreed labels; for nobody else

Version B is written by the fixed rules in `summary_b`, not by a person. `score` reads the filled sheets.

Usage: python tests/tools/inconclusive_experiment.py prepare --runs APPSEC_ANALYZER_TEST --har DIR --output DIR
       python tests/tools/inconclusive_experiment.py score DIR
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import random
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
_BASE = "results/juice-shop/standard/"
_NAME = "/verification-juice-shop-standard"
# run: commit of the results repository, path without extension, Verifier commit whose rules applied
RUNS = {
    "reference": ("6fd874633229c05558d8146715dec233459f6f22", _BASE + "20261222-155709_dev_2b501f2c" + _NAME,
                  "2dab4daa"),
    "december-22": ("cc1fc93931d8962c0a2b9cba1fe52659cd68c13e", _BASE + "20261222-105035_dev_2b501f2c" + _NAME,
                    "3a0c84e0"),
    "december-14": ("4522fd425dc37de752fadea7ad8e316c39fa5208", _BASE + "20261214-064758_dev_336224b8" + _NAME,
                    "2c61b7af"),
}
CONTROLS = ("T-010", "T-011")
ORDER = ("T-032", "T-033", "T-034", "T-010", "T-042", "T-078", "T-080", "T-011", "T-081", "T-082", "T-097")
READER_1_A = ("T-032", "T-034", "T-078", "T-081", "T-097", "T-010")
HISTORICAL = (("december-14", "VF-008"), ("december-22", "VF-063"), ("december-14", "VF-021"),
              ("december-22", "VF-009"))
MARGIN = 2

QUESTIONS = ("observed", "follows", "missing", "why_ended")
VERDICTS = ("confirmed", "shown-without-exploit", "not-reproducible", "blocked-by-control", "inconclusive")
NEGATIVE = ("not-reproducible", "blocked-by-control")
UNASSESSABLE = "unassessable"

# What a confirmation of the class needs (VER-009, VER-011, VER-053), for the field "Missing evidence".
CLASS_PROOF = {
    "xss": "An execution of the marker in the browser.",
    "injection": "Generated controls whose answers differ with the input alone and stay the same when repeated, "
                 "or an engine error that only a syntax break in the input causes.",
}
_AGENT = "Agent's assessment: "
_STEP = re.compile(r"^(\S+) (\S+) (.+) as (\S+) → (.*)$", re.S)
_MARKER = re.compile(r"vrf[0-9a-f]{8}")
_STATIC = re.compile(r"\.(?:js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|webp)(?:\?|$)", re.I)
_CODE_MADE = ("Own test record:", "Prerequisite read:", "Derived request:")


class ExperimentError(Exception):
    pass


# ── reading the saved records ────────────────────────────────────────────────

def git_show(repo: Path, commit: str, path: str) -> str:
    done = subprocess.run(["git", "-C", str(repo), "show", f"{commit}:{path}"], capture_output=True, check=False)
    if done.returncode:
        raise ExperimentError(f"{repo} does not hold {path} at {commit[:8]}. In a shallow clone fetch it first: "
                              f"git -C {repo} fetch --depth 1 origin {commit}")
    return done.stdout.decode("utf-8")


def har_index(directory: Path | None) -> dict[str, Path]:
    """Every HAR file below `directory` by its SHA-256, so a file counts only if the saved result names it."""
    if directory is None:
        return {}
    return {hashlib.sha256(p.read_bytes()).hexdigest(): p for p in sorted(directory.rglob("*.har"))}


def har_digest(result: dict) -> str | None:
    return next((e.get("sha256") for e in result.get("evidence") or [] if e.get("kind") == "har"), None)


def _body(content: dict) -> str:
    text = content.get("text") or ""
    if content.get("encoding") == "base64":
        return base64.b64decode(text).decode("utf-8", "replace")
    return text


def exchanges(result: dict, hars: dict[str, Path]) -> list[dict]:
    """The recorded steps in order. A body comes from the HAR file, otherwise from the exchanges the saved
    result shows; `answer` is None where neither has it."""
    poc = result.get("poc") or {}
    shown = {s["step"]: s for s in poc.get("shown") or [] if "response" in s}
    path = hars.get(har_digest(result) or "")
    entries = json.loads(path.read_text(encoding="utf-8"))["log"]["entries"] if path else []
    out = []
    for s in sorted(poc.get("steps") or [], key=lambda s: s["step"]):
        match = _STEP.match(s["line"])
        if not match:
            raise ExperimentError(f"unknown form of step {s['step']}: {s['line']}")
        tool, method, url, role, answer = match.groups()
        row = {"step": s["step"], "tool": tool, "method": method, "url": url, "role": role, "status": answer,
               "sent": None, "answer": None, "loaded": []}
        own = [e for e in entries if e.get("_step") == s["step"]]
        if tool == "browser_check":
            for e in own:
                if not _STATIC.search(e["request"]["url"]):
                    body = _body(e["response"]["content"])
                    row["loaded"].append({"line": f"{e['request']['method']} {e['request']['url']} → "
                                                  f"{e['response']['status']}",
                                          "answer": body if _MARKER.search(body) else None})
        elif own:
            row["sent"] = (own[-1]["request"].get("postData") or {}).get("text") or ""
            row["answer"] = _body(own[-1]["response"]["content"])
        elif s["step"] in shown:
            row["sent"] = shown[s["step"]]["request"].replace("\r\n", "\n").partition("\n\n")[2]
            row["answer"] = shown[s["step"]]["response"].replace("\r\n", "\n").partition("\n\n")[2]
        out.append(row)
    return out


# ── anonymising ──────────────────────────────────────────────────────────────

_REPLACE = (
    (re.compile(r"\[F-\d{3}\]\([^)]*\)"), "—"),
    (re.compile(r"^!\[Evidence image.*\n?", re.M), ""),
    (re.compile(r"^x-recruiting:.*\n?", re.M | re.I), ""),
    (re.compile(r"`?evidence/[\w.-]+\.(\w+)`?"), r"the \1 file"),
    (re.compile(r"(https?://)?(?:127\.0\.0\.1|localhost):\d+"), "http://target.invalid"),
    (re.compile(r"(?:OWASP\s+)?juice[\s_-]?shop|juice-sh\.op", re.I), "the application"),
    (re.compile(r"\b[TF]-\d{3}\b"), "this finding"),
    (re.compile(r"(#details-|\"details-|id=\")t-\d{3}", re.I), r"\1finding"),
)


def anonymise(text: str) -> str:
    """Take out the names that lead straight to the published run. Paths and source files stay, because the
    evidence cannot be judged without them, so someone who knows the application can still recognise it."""
    for pattern, new in _REPLACE:
        text = pattern.sub(new, text)
    return text


# ── part 1: version A and version B ──────────────────────────────────────────

def entry(report: str, finding: str) -> tuple[str, str]:
    """The finding's entry in the report and its test details."""
    fid = re.escape(finding.lower())
    main = re.search(rf'^<a id="{fid}"></a>\n(.*?)(?=^<a id="|^## )', report, re.M | re.S)
    details = re.search(rf'^<a id="details-{fid}"></a>\n(.*?^</details>)\s*(?=^<a id="|^#|\Z)', report, re.M | re.S)
    if not main or not details:
        raise ExperimentError(f"the report has no complete entry for {finding}")
    return main.group(1).rstrip(), details.group(1).rstrip()


def _opening(text: str) -> tuple[str, str, str]:
    """Split an entry into heading with result table, opening summary and the rest."""
    table = re.search(r"^\|(?:.*\n)(?:\|.*\n)+", text, re.M)
    rest = re.search(r"^(?:\*\*Requests\*\*|\*\*How the verification went\*\*|##### )", text, re.M)
    if not table or not rest or rest.start() < table.end():
        raise ExperimentError("an entry has no result table followed by its requests or its test description")
    return text[:table.end()], text[table.end():rest.start()].strip(), text[rest.start():]


def _steps(numbers) -> str:
    numbers = sorted(set(numbers))
    runs: list[list[int]] = []
    for n in numbers:
        if runs and n == runs[-1][-1] + 1:
            runs[-1].append(n)
        else:
            runs.append([n])
    parts = [str(r[0]) if len(r) == 1 else f"{r[0]} to {r[-1]}" if len(r) > 2 else f"{r[0]}, {r[1]}" for r in runs]
    return ("step " if len(numbers) == 1 else "steps ") + ", ".join(parts)


def _marked_values(sent: str | None) -> list[str]:
    """The values of a JSON body that carry the test marker."""
    try:
        data = json.loads(sent or "")
    except ValueError:
        return []
    out, open_ = [], [data]
    while open_:
        value = open_.pop()
        if isinstance(value, dict):
            open_ += value.values()
        elif isinstance(value, list):
            open_ += value
        elif isinstance(value, str) and _MARKER.search(value):
            out.append(value)
    return sorted(out)


def _holds(answer: str, value: str) -> bool:
    return value in answer or json.dumps(value, ensure_ascii=False)[1:-1] in answer


def observation(result: dict, rows: list[dict]) -> str:
    if not rows:
        return "No request was recorded."
    out = []
    http = [r for r in rows if r["tool"] != "browser_check"]
    status: dict[str, list[int]] = {}
    for r in http:
        status.setdefault(r["status"].split(",")[0], []).append(r["step"])
    if status:
        out.append("The application answered " + "; ".join(f"{s} ({_steps(n)})" for s, n in status.items()) + ".")
    for r in http:
        values = _marked_values(r["sent"])
        if not values:
            continue
        if r["answer"] is None:
            continue
        kept = all(_holds(r["answer"], v) for v in values)
        out.append(f"The answer to step {r['step']} {'contains' if kept else 'does not contain all of'} the marked "
                   "input it sent.")
        later = [x["step"] for x in http if x["step"] > r["step"] and x["answer"] and x["method"] == "GET"
                 and all(_holds(x["answer"], v) for v in values)]
        if later:
            out.append(f"A later read returned that input ({_steps(later)}).")
    checks = [r for r in rows if r["tool"] == "browser_check"]
    ran = [r["step"] for r in checks if ", marker executed" in r["status"]]
    idle = [r["step"] for r in checks if ", marker not executed" in r["status"]]
    if ran:
        out.append(f"The browser recorded an execution of the marker ({_steps(ran)}).")
    if idle:
        out.append(f"The browser recorded no execution of the marker ({_steps(idle)}).")
    proof = result.get("proof") or {}
    if proof.get("checked"):
        why = ((result.get("poc") or {}).get("why") or {}).get("lead", "")
        out.append(f"The Verifier's proof check passed on {_steps(proof['steps'])}. {why}".rstrip())
    return " ".join(out)


def missing(result: dict, opening: str) -> str:
    if (result.get("proof") or {}).get("checked"):
        return "None for the checked proof. It covers the cited requests only."
    if result["class"] not in CLASS_PROOF:
        raise ExperimentError(f"no proof text for class {result['class']}")
    out = CLASS_PROOF[result["class"]]
    said = re.search(r"^\*\*Why not confirmed:\*\* " + re.escape(_AGENT) + r"(.*)$", opening, re.M)
    return f"{out} Agent's explanation, not checked: {said.group(1)}" if said else out


def why_ended(result: dict) -> str:
    rationale, limit = result.get("rationale") or "", result.get("limits_hit")
    stopped = re.search(r"\(stopped: (.*)\)\.?$", rationale, re.S) or \
        re.match(r"stopped(?: by limit)?: (.*)$", rationale, re.S)
    if stopped:
        return f"The Verifier stopped the test. Recorded reason: {stopped.group(1).rstrip('.')}."
    if limit:
        return f"The Verifier stopped the test. Recorded limit: {limit}."
    if rationale:
        return f"The agent returned the verdict {result['verdict']}. No limit is recorded."
    return "Reason unknown."


def summary_b(result: dict, rows: list[dict], opening: str) -> str:
    """The opening summary of version B: the same rules for every case, from saved fields only."""
    verdict = f"{result['verdict'].capitalize()}, " + (
        f"{result['confidence']} confidence." if result.get("confidence") else "no confidence recorded.")
    fields = (("Verdict", verdict), ("Observation", observation(result, rows)),
              ("Missing evidence", missing(result, opening)), ("Why the test ended", why_ended(result)))
    table = "\n".join(["| Question | Record |", "| --- | --- |"]
                      + [f"| {name} | {' '.join(text.split()).replace('|', chr(92) + '|')} |" for name, text in fields])
    # A checked proof stays as the report states it; for an open finding the fields replace the opening.
    return f"{table}\n\n{opening}" if (result.get("proof") or {}).get("checked") else table


def _fence(text: str) -> str:
    longest = max([len(m) for m in re.findall(r"`{3,}", text)] or [2])
    return "`" * (longest + 1) + f"\n{text}\n" + "`" * (longest + 1)


def record(rows: list[dict]) -> str:
    """The recorded exchanges, the same in both versions and for the reviewers."""
    if not rows:
        return "No request was recorded.\n"
    out = []
    for r in rows:
        out.append(f"**Step {r['step']}** · `{r['tool']} {r['method']} {r['url']}` as {r['role']} → {r['status']}\n")
        if r["sent"]:
            out.append("Sent:\n\n" + _fence(r["sent"]) + "\n")
        for item in r["loaded"]:
            out.append(f"- Loaded by the page: `{item['line']}`"
                       + (", the answer contains the marker:\n\n" + _fence(item["answer"]) if item["answer"] else ""))
        if r["loaded"]:
            out.append("")
        if r["tool"] != "browser_check":
            out.append("Answer:\n\n" + _fence(r["answer"]) + "\n" if r["answer"] is not None
                       else "Answer: the body is not in the available records.\n")
    return "\n".join(out)


def reader_case(number: int, report: str, result: dict, rows: list[dict], version: str) -> str:
    main, details = entry(report, result["finding_ref"]["id"])
    head, opening, rest = _opening(main)
    if version == "B":
        opening = summary_b(result, rows, opening)
    text = f"{head}\n{opening}\n\n{rest}\n\n{details}\n\n##### Recorded exchanges\n\n{record(rows)}"
    return f"## Case {number}\n\n{anonymise(text)}"


# ── writing the packs ────────────────────────────────────────────────────────

_TRIAL = "> Trial pack, not for the experiment: HAR files are missing, so some answers have no body.\n\n"


def _yaml(comment: str, data) -> str:
    return "".join(f"# {line}\n" for line in comment.splitlines()) + yaml.safe_dump(data, sort_keys=False,
                                                                                    allow_unicode=True)


def _version(finding: str, reader: int) -> str:
    return "A" if (finding in READER_1_A) == (reader == 1) else "B"


def review_case(number: int, result: dict, rows: list[dict], rules: str) -> str:
    """One blinded case: no verdict, proof decision, rationale, QA, rating or choice of decisive steps."""
    ref = result["finding_ref"]
    prepared = [line.split(" Reason:")[0] for line in result.get("observations") or []
                if line.startswith(_CODE_MADE)]
    text = [f"- Weakness: {ref['cwe']}, {result['class']}: {ref['title']}", f"- Proof rules: `rules/{rules}/`",
            f"- Identities in the recorded requests: {', '.join(sorted({r['role'] for r in rows})) or 'none'}"]
    text += [f"- Preparation: {line}" for line in prepared]
    return f"## Case {number}\n\n" + anonymise("\n".join(text) + f"\n\n{record(rows)}")


def build(results: dict[str, tuple[list[dict], str]], hars: dict[str, Path], rules: dict[str, dict[str, str]],
          *, seed: int, allow_incomplete: bool = False) -> dict[str, str]:
    """All files of the packs by relative path. `results` holds each run's results and report."""
    reference, report = results["reference"]
    by_id = {r["finding_ref"]["id"]: r for r in reference if r["verdict"] in VERDICTS}
    if absent := [f for f in ORDER if f not in by_id]:
        raise ExperimentError(f"the reference run has no tested result for {', '.join(absent)}")
    review = [("reference", r) for r in reference if r["verdict"] in VERDICTS]
    for run, rid in HISTORICAL:
        found = [r for r in results[run][0] if r["result_id"] == rid]
        if not found:
            raise ExperimentError(f"the run {run} has no result {rid}")
        review.append((run, found[0]))
    lacking = [f"{run} {r['finding_ref']['id']}" for run, r in review
               if har_digest(r) and har_digest(r) not in hars]
    if lacking and not allow_incomplete:
        raise ExperimentError("no HAR file with the recorded SHA-256 for " + ", ".join(lacking)
                              + ". --allow-incomplete writes a trial pack without them.")
    trial = _TRIAL if lacking else ""
    out: dict[str, str] = {}

    rows = {f: exchanges(by_id[f], hars) for f in ORDER}
    numbers = {f: n for n, f in enumerate(ORDER, 1)}
    original = [reader_case(numbers[f], report, by_id[f], rows[f], "A") for f in ORDER]
    out["key-author/records.md"] = f"# Original records\n\n{trial}" + "\n\n".join(original) + "\n"
    out["key-author/key.yaml"] = _yaml(
        "Answer key. State the facts with their steps; write \"unknown\" where the record is silent.\n"
        "Keep it from the readers until both have answered.",
        {numbers[f]: dict.fromkeys(QUESTIONS, "") for f in ORDER})
    for reader in (1, 2):
        cases = [reader_case(numbers[f], report, by_id[f], rows[f], _version(f, reader)) for f in ORDER]
        out[f"reader-{reader}/cases.md"] = f"# Cases\n\n{trial}" + "\n\n".join(cases) + "\n"
        out[f"reader-{reader}/answers.yaml"] = _yaml(
            "For each case: what was observed, what follows from it, what evidence is missing, why the test ended.\n"
            "Answer alone and from the case only.", {numbers[f]: dict.fromkeys(QUESTIONS, "") for f in ORDER})
    out["organiser/part1-scores.yaml"] = _yaml(
        "Score each answer against the key: true or false for each question. unsupported_conclusion: true if the\n"
        "reader drew a confirmation, a negative conclusion or a changed verdict the record does not support.",
        {f"reader-{reader}": {f: {"version": _version(f, reader), **dict.fromkeys(QUESTIONS),
                                  "unsupported_conclusion": None} for f in ORDER} for reader in (1, 2)})

    random.Random(seed).shuffle(review)
    names = {run: chr(ord("A") + n) for n, run in enumerate(RUNS)}
    blinded = [review_case(n, r, exchanges(r, hars), names[run]) for n, (run, r) in enumerate(review, 1)]
    for reviewer in (1, 2):
        base = f"reviewer-{reviewer}"
        out[f"{base}/cases.md"] = f"# Cases\n\n{trial}" + "\n\n".join(blinded) + "\n"
        out[f"{base}/labels.yaml"] = _yaml(
            f"label: one of {', '.join(VERDICTS)} or {UNASSESSABLE}, for the attempted variant only.\n"
            "steps: the step numbers that support it. scope: what the label covers. Work alone.",
            {n: {"label": None, "steps": [], "scope": ""} for n in range(1, len(review) + 1)})
        for run, files in rules.items():
            for name, text in files.items():
                out[f"{base}/rules/{names[run]}/{name}"] = text
    out["organiser/part2-agreed.yaml"] = _yaml(
        "After both reviewers labelled alone: agreed is needed only where their labels differ, "
        f"{UNASSESSABLE} if they\nstay apart. scope_matches: true if the scope both named is the one the Verifier "
        "tested; needed for\nevery agreed negative verdict.",
        {n: {"run": run, "finding": r["finding_ref"]["id"], "result": r["result_id"], "verifier": r["verdict"],
             "agreed": None, "scope_matches": None} for n, (run, r) in enumerate(review, 1)})
    return out


# ── scoring ──────────────────────────────────────────────────────────────────

def score_readers(scores: dict) -> dict:
    fields = (*QUESTIONS, "unsupported_conclusion")
    open_ = [f"{reader} {f} {q}" for reader, cases in scores.items() for f, s in cases.items() for q in fields
             if not isinstance(s.get(q), bool)]
    if open_:
        raise ExperimentError(f"part 1: {len(open_)} scores are not true or false, the first: {open_[0]}")
    right: dict[str, dict[str, bool]] = {}
    unsupported = []
    for reader, cases in scores.items():
        for f, s in cases.items():
            right.setdefault(f, {})[s["version"]] = all(s[q] for q in QUESTIONS)
            if s["unsupported_conclusion"]:
                unsupported.append({"finding": f, "version": s["version"], "reader": reader})
    if odd := [f for f in ORDER if set(right.get(f, {})) != {"A", "B"}]:
        raise ExperimentError(f"part 1: not scored once in each version: {', '.join(odd)}")
    kinds = Counter({(True, True): "both", (True, False): "A only", (False, True): "B only",
                     (False, False): "neither"}[right[f]["A"], right[f]["B"]] for f in ORDER if f not in CONTROLS)
    counts = {k: kinds[k] for k in ("both", "A only", "B only", "neither")}
    margin = counts["B only"] - counts["A only"]
    controls = {f: right[f] for f in CONTROLS}
    forward = margin >= MARGIN and all(c["B"] for c in controls.values()) \
        and not any(u["version"] == "B" for u in unsupported)
    return {"fully correct": counts, "B minus A": margin, "controls": controls,
            "unsupported conclusions": unsupported,
            "decision": "take B forward for a larger reader study" if forward else "keep A and record the errors"}


def score_reviews(agreed: dict, first: dict, second: dict) -> dict:
    rows, disagreed = [], []
    for n, case in agreed.items():
        labels = [sheet[n]["label"] for sheet in (first, second)]
        for label in (*labels, *([case["agreed"]] if case["agreed"] else [])):
            if label not in (*VERDICTS, UNASSESSABLE):
                raise ExperimentError(f"part 2: case {n} has the label {label!r}")
        if labels[0] != labels[1]:
            disagreed.append(n)
            if not case["agreed"]:
                raise ExperimentError(f"part 2: the reviewers differ on case {n} and no agreed label is given")
        label = case["agreed"] if labels[0] != labels[1] else labels[0]
        if label in NEGATIVE and label == case["verifier"] and not isinstance(case["scope_matches"], bool):
            raise ExperimentError(f"part 2: case {n} needs scope_matches")
        rows.append({**case, "label": label})

    def measures(cases: list[dict]) -> dict:
        def share(picked, good):
            known = [c for c in picked if c["label"] != UNASSESSABLE]
            return f"{sum(map(good, known))}/{len(known)}" if known else "unavailable"

        def of(verdict):
            return [c for c in cases if c["verifier"] == verdict]

        out = {"supported confirmations": share(of("confirmed"), lambda c: c["label"] == "confirmed")}
        for verdict in NEGATIVE:
            out[f"supported {verdict}"] = share(
                of(verdict), lambda c, v=verdict: c["label"] == v and c["scope_matches"] is True)
        out["undecided despite sufficient evidence"] = share(
            of("inconclusive"), lambda c: c["label"] != "inconclusive")
        table = Counter((c["verifier"], c["label"]) for c in cases)
        out["Verifier → reviewers"] = {f"{v} → {label}": n for (v, label), n in sorted(table.items())}
        out[UNASSESSABLE] = [c["finding"] for c in cases if c["label"] == UNASSESSABLE]
        return out

    reference = [c for c in rows if c["run"] == "reference"]
    definite = sum(c["verifier"] != "inconclusive" for c in reference)
    return {"reference run": {**measures(reference), "definite result coverage": f"{definite}/{len(reference)}"},
            "historical cases": [{k: c[k] for k in ("run", "finding", "result", "verifier", "label", "scope_matches")}
                                 for c in rows if c["run"] != "reference"],
            "initial disagreements": disagreed}


# ── command line ─────────────────────────────────────────────────────────────

def prepare(args) -> int:
    if args.output.exists() and any(args.output.iterdir()):
        raise ExperimentError(f"{args.output} is not empty; filled sheets are never overwritten")
    results, rules = {}, {}
    for run, (commit, path, verifier) in RUNS.items():
        results[run] = (yaml.safe_load(git_show(args.runs, commit, path + ".yaml"))["results"],
                        git_show(args.runs, commit, path + ".md"))
        rules[run] = {Path(name).name: git_show(ROOT, verifier, name)
                      for name in ("requirements.md", "docs/specification.md")}
    files = build(results, har_index(args.har), rules, seed=args.seed, allow_incomplete=args.allow_incomplete)
    for name, text in files.items():
        target = args.output / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    print(f"{len(files)} files in {args.output}")
    return 0


def score(args) -> int:
    def load(name):
        return yaml.safe_load((args.directory / name).read_text(encoding="utf-8"))

    out = {}
    if args.part in (None, 1):
        out["part 1"] = score_readers(load("organiser/part1-scores.yaml"))
    if args.part in (None, 2):
        out["part 2"] = score_reviews(load("organiser/part2-agreed.yaml"), load("reviewer-1/labels.yaml"),
                                      load("reviewer-2/labels.yaml"))
    print(yaml.safe_dump(out, sort_keys=False, allow_unicode=True), end="")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Prepare and score the experiment on inconclusive findings.")
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("prepare", help="write the packs for the readers, reviewers, key author and organiser")
    p.add_argument("--runs", type=Path, required=True, help="local clone of appsec-analyzer-test")
    p.add_argument("--har", type=Path, help="directory with the unpacked workflow artifacts")
    p.add_argument("--output", type=Path, required=True, help="empty or new directory for the packs")
    p.add_argument("--seed", type=int, default=20261222, help="order of the blinded cases")
    p.add_argument("--allow-incomplete", action="store_true", help="write a trial pack if HAR files are missing")
    p.set_defaults(run=prepare)
    s = commands.add_parser("score", help="evaluate the filled sheets")
    s.add_argument("directory", type=Path)
    s.add_argument("--part", type=int, choices=(1, 2), help="only this part")
    s.set_defaults(run=score)
    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except ExperimentError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
