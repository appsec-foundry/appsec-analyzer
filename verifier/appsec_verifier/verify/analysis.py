"""Offline accounting for one saved invocation (VER-074, VER-075, VER-076, VER-079)."""

from __future__ import annotations

import json
import math
import os
import re
import stat
from bisect import bisect_right
from collections import Counter, defaultdict
from io import BytesIO
from pathlib import Path

import yaml
from jsonschema.validators import validator_for

from ..static_evidence import contradicted_no_result, left_out, no_runtime_result, weakness_no_result
from ..version_info import resource_root
from .effort import PHASES, _reason
from .narrative import _timestamp
from .report import RUN_LIMITS, VERIFIED, _has_support, _overall

_MAX_BYTES = 64 * 1024 * 1024
_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def _read(path: Path) -> bytes:
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > _MAX_BYTES:
            raise ValueError
        data = stream.read(_MAX_BYTES + 1)
        if len(data) > _MAX_BYTES:
            raise ValueError
        return data


def _bounded_yaml(data):
    # The report writer can emit aliases for shared evidence. Bound their expanded
    # size before schema validation and reject merges before YAML construction.
    depth = 0
    aliases = False
    for n, event in enumerate(yaml.parse(data, Loader=_LOADER)):
        if isinstance(event, yaml.events.CollectionStartEvent):
            depth += 1
        elif isinstance(event, yaml.events.CollectionEndEvent):
            depth -= 1
        elif isinstance(event, yaml.events.AliasEvent):
            aliases = True
        elif isinstance(event, yaml.events.ScalarEvent) and (
            event.tag == "tag:yaml.org,2002:merge" or (not event.style and event.value == "<<")
        ):
            raise ValueError
        if depth > 64 or n >= 1_000_000:
            raise ValueError
    doc = yaml.load(data, Loader=_LOADER)
    if aliases:
        remaining = _MAX_BYTES
        nodes = 1_000_000

        def visit(value, level):
            nonlocal remaining, nodes
            nodes -= 1
            if isinstance(value, str | bytes):
                remaining -= len(value)
            if level > 64 or nodes < 0 or remaining < 0:
                raise ValueError
            if isinstance(value, dict):
                for key, child in value.items():
                    visit(key, level + 1)
                    visit(child, level + 1)
            elif isinstance(value, list):
                for child in value:
                    visit(child, level + 1)

        visit(doc, 0)
    return doc


def _report(path: Path) -> dict:
    data = _read(path)
    schema = yaml.safe_load((resource_root() / "schemas/verification.schema.yaml").read_text(encoding="utf-8"))
    try:
        doc = _bounded_yaml(data)
        if not validator_for(schema)(schema).is_valid(doc):
            raise ValueError
        ids = {row["result_id"] for row in doc["results"]}
        if len(ids) != len(doc["results"]) or any(not re.fullmatch(r"VF-[0-9]{3,12}", i) for i in ids):
            raise ValueError
        return doc
    except (yaml.YAMLError, TypeError, OverflowError, RecursionError, AttributeError, KeyError) as error:
        raise ValueError from error


def _interval(row):
    timing = row.get("timing", {})
    start, end = _timestamp(timing.get("started")), _timestamp(timing.get("finished"))
    if start is not None and end is not None and start <= end:
        return start, end
    return None


_REFUSAL_KINDS = {"schema": "invalid arguments", "refused": "refused by a rule", "proposal": "refused proposal"}
_MAX_REFUSAL_ROWS, _MAX_REASONS, _REASON_CAP = 40, 3, 200


def _refusals(refused, reasons, names):
    """VER-079: per finding, the steps the Verifier refused, by action and kind with their counts. The recorded
    reasons are log text and follow only with `reasons`, the most frequent first."""
    if not refused:
        return
    yield "Refused steps by finding (action · kind · count)"
    rows = 0
    for fid, groups in sorted(refused.items(), key=lambda item: (-sum(item[1].values()), item[0])):
        for (tool, kind), count in groups.most_common():
            if rows >= _MAX_REFUSAL_ROWS:
                yield "  further refused steps omitted"
                return
            rows += 1
            yield f"  {names[fid]}  {tool} · {_REFUSAL_KINDS[kind]} · {count}"
            for text, n in reasons.get((fid, tool, kind), Counter()).most_common(_MAX_REASONS):
                yield f"    {n}× {text}"


def _events(path, rows, reasons=False):
    """Match only unambiguous time windows. A step reset can also be a QA follow-up."""
    try:
        data = _read(path)
    except (OSError, ValueError):
        return ["Agent events unavailable"]
    windows = defaultdict(list)
    for row in rows:
        if span := _interval(row):
            windows[row["finding_ref"]["id"]].append((*span, row["result_id"]))
    for intervals in windows.values():
        intervals.sort()
        if any(a[1] >= b[0] for a, b in zip(intervals, intervals[1:], strict=False)):
            return ["Agent events unavailable (overlapping variants)"]
    names = {fid: fid if re.fullmatch(r"[TF]-[0-9]{1,12}", fid) else f"Finding {number}"
             for number, fid in enumerate(dict.fromkeys(row["finding_ref"]["id"] for row in rows), 1)}
    refused, texts = defaultdict(Counter), defaultdict(Counter)
    seen = set()
    counts = Counter()
    partial = False
    matched = 0
    for n, line in enumerate(BytesIO(data)):
        if n >= 200_000 or len(line) > 1024 * 1024:
            partial = True
            break
        try:
            event = json.loads(line)
            if not isinstance(event, dict) or not isinstance(event.get("finding"), str):
                raise ValueError
            stamp = _timestamp(event.get("time"))
            result = event.get("result", {})
            if stamp is None or not isinstance(result, dict):
                raise ValueError
        except (ValueError, RecursionError, OverflowError):
            partial = True
            continue
        spans = windows.get(event["finding"], [])
        i = bisect_right(spans, stamp, key=lambda span: span[0]) - 1
        if i < 0 or stamp > spans[i][1]:
            continue
        matched += 1
        tool = event.get("tool")
        kind = result.get("error_kind")
        if "refused" in event or kind == "schema":
            counts["rejected proposals"] += 1
        if "refused" in event or kind in ("schema", "refused"):
            # VER-079: an action name is shown only in the form the Verifier's own actions have.
            name = tool if isinstance(tool, str) and re.fullmatch(r"[a-z][a-z_]{0,39}", tool) else "step"
            group = (name, kind if kind in ("schema", "refused") else "proposal")
            refused[event["finding"]][group] += 1
            reason = event.get("refused") if "refused" in event else result.get("error")
            if reasons and isinstance(reason, str) and reason:
                text = "".join(ch if ch.isprintable() else " " for ch in reason)
                text = " ".join(text.split())
                texts[(event["finding"], *group)][text[:_REASON_CAP]] += 1
        if kind == "refused":
            counts["tool refusals"] += 1
        if tool == "proof_feedback" and result.get("status") == "insufficient":
            counts["rejected verdicts (proof feedback)"] += 1
        if "error" in result and isinstance(tool, str) and isinstance(event.get("args"), dict):
            try:
                key = (spans[i][2], tool, json.dumps(event["args"], sort_keys=True))
            except RecursionError:
                partial = True
                continue
            counts["repeated failed actions"] += int(key in seen)
            seen.add(key)
    if not matched:
        return ["Agent events unavailable (no matching records)"]
    labels = ("repeated failed actions", "rejected proposals", "tool refusals", "rejected verdicts (proof feedback)")
    return [("Agent events (partial)" if partial else "Agent events") + "  " + " · ".join(
        f"{counts[k]} {k}" for k in labels), *_refusals(refused, texts, names)]


def _phases(meta, show_costs):
    phases = meta.get("model_phases")
    if not phases:
        yield "Model time and cost by phase unavailable"
        return
    for name in PHASES:
        if name not in phases:
            continue
        phase = phases[name]
        seconds, usd = phase["seconds"], phase["usd"]
        try:
            finite = math.isfinite(seconds) and (usd is None or math.isfinite(usd))
        except OverflowError as error:
            raise ValueError from error
        if not finite:
            raise ValueError
        text = f"{name}  {phase['calls']} calls · {seconds:.2f}s"
        if show_costs or meta.get("show_costs"):
            text += " · cost unavailable" if usd is None else f" · ${usd:.4f}"
            if usd is not None and meta.get("api_prices"):
                text += " at API prices"
        yield text


def _counts(counts):
    return " · ".join(f"{n} {name}" for name, n in counts.most_common()) or "none"


def _stop(row):
    limit = row.get("limits_hit")
    if row.get("rationale") == "the run was interrupted while this finding was tested":
        return "interrupted"
    if limit in (*RUN_LIMITS, "attempts", "finding-cost"):
        return f"{limit} limit"
    if limit or row["verdict"] in ("inconclusive", "not-attempted"):
        return _reason(row)
    return "definite verdict"


def _summary(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[row["finding_ref"]["id"]].append(row)
    attempts = [r for r in rows if r.get("timing") or r["verdict"] != "not-attempted"]
    started = {r["finding_ref"]["id"] for r in attempts}
    scheduled = [r for r in rows if r.get("scheduled")]
    planned = {r["finding_ref"]["id"] for r in scheduled}
    known = all("scheduled" in r for r in rows)
    if known and any(not r["scheduled"] for r in attempts):
        raise ValueError
    yield f"Selected  {len(groups)} findings · {len(rows)} results"
    if known:
        yield (f"Coverage  {len(started)}/{len(planned)} scheduled findings started · "
               f"{len(attempts)}/{len(scheduled)} runs including variants")
    else:
        yield (f"Coverage (reconstructed)  {len(started)} findings started · {len(attempts)} attempts · "
               "schedule unavailable")
    verdicts = Counter(_overall(group) for group in groups.values())
    unsupported = sum(all(r["eligibility"]["status"] != "dynamic" and r["verdict"] == "not-attempted"
                          for r in group) for group in groups.values())
    if unsupported:
        verdicts["not-attempted"] -= unsupported
        verdicts["unsupported or incomplete"] = unsupported
    yield "Verdicts  " + _counts(+verdicts)
    open_groups = {fid: group for fid, group in groups.items() if _overall(group) == "inconclusive"}
    supported = {fid for fid, group in open_groups.items() if any(map(_has_support, group))}
    if in_code := sum(any(map(no_runtime_result, group)) for group in open_groups.values()):
        yield f"Confirmed in code  {in_code} of {verdicts['inconclusive']} inconclusive"
    if weakness := sum(any(map(weakness_no_result, group)) for group in open_groups.values()):
        yield f"Weakness only in code  {weakness} of {verdicts['inconclusive']} inconclusive"
    if against := sum(any(map(contradicted_no_result, group)) for group in open_groups.values()):
        yield f"Contradicted in code  {against} of {verdicts['inconclusive']} inconclusive"
    if supported:
        yield f"Supporting evidence  {len(supported)} of {verdicts['inconclusive']} inconclusive"
    unstarted = Counter()
    for fid, group in groups.items():
        if fid in started:
            continue
        if all(r["eligibility"]["status"] != "dynamic" for r in group):
            reason = "unsupported or incomplete"
        elif any(r.get("limits_hit") in RUN_LIMITS for r in group):
            reason = "run limit"
        elif any(r.get("rationale") == "not tested: the run was interrupted" for r in group):
            reason = "interrupted"
        elif any(left_out(r) for r in group):
            reason = "contradicted in code"
        elif group[0].get("readiness") == "blocked" and fid not in planned:
            reason = "missing prerequisite"
        else:
            reason = "other or unknown"
        unstarted[reason] += 1
    yield "Unstarted findings  " + _counts(unstarted)
    yield "Stops by attempt  " + _counts(Counter(_stop(r) for r in attempts))
    matrix = defaultdict(Counter)
    details = []
    by_class, by_verdict = Counter(), Counter()
    missing = 0
    for number, (fid, group) in enumerate(groups.items(), 1):
        verdict = _overall(group)
        labels = {row.get("readiness", "unavailable") for row in group}
        label = labels.pop() if len(labels) == 1 else "unavailable"
        matrix[label][verdict if fid in started else "unstarted"] += 1
        name = fid if re.fullmatch(r"[TF]-[0-9]{1,12}", fid) else f"Finding {number}"
        elapsed = 0
        variants = []
        for row in group:
            span = _interval(row)
            if not span:
                if row.get("timing") or row["verdict"] != "not-attempted":
                    missing += 1
                continue
            seconds = span[1] - span[0]
            elapsed += seconds
            by_class[row.get("class") or "unclassified"] += seconds
            by_verdict[row["verdict"]] += seconds
            variants.append(f"{row['result_id']} {seconds:.2f}s")
        total = f"{elapsed:.2f}s" if variants else "time unavailable" if fid in started else "unstarted"
        note = " · supporting evidence" if fid in supported else ""
        details.append(f"{name}  {verdict}{note} · {total}" + (" · " + ", ".join(variants) if variants else ""))

    yield "Readiness  definite / started · verdicts among started · unstarted"
    for label, counts in matrix.items():
        unstarted = counts.pop("unstarted", 0)
        n = counts.total()
        definite = sum(counts[v] for v in VERIFIED)
        rate = f"{definite}/{n} ({definite / n:.0%})" if n else "n/a"
        yield f"  {label}  {rate} · {_counts(counts)} · {unstarted} unstarted"
    yield f"Summed attempt time (may overlap) · {missing} missing durations"
    for title, totals in (("Class", by_class), ("Verdict", by_verdict)):
        yield title + "  " + (" · ".join(f"{k} {v:.2f}s" for k, v in totals.most_common()) or "unavailable")
    yield "Findings and timed variants (result IDs)"
    yield from details


def analyze(directory: Path, *, show_costs=False, reasons=False) -> str:
    doc = _report(directory / "verification.yaml")
    meta = doc["meta"]
    rows = [r for r in doc["results"] if not r.get("retained")]
    retained = len(doc["results"]) - len(rows)
    lines = [f"Latest invocation · {retained} retained results excluded"]
    if meta.get("interrupted"):
        lines.append("Interrupted")
    lines.append(f"Model calls  {meta.get('model_calls', 'unavailable')}")
    lines.extend(_phases(meta, show_costs))
    lines.extend(_events(directory / "agent-log.jsonl", rows, reasons))
    lines.extend(_summary(rows))
    return "\n".join(lines)
