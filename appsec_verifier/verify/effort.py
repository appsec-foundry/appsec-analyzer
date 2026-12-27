"""Display-only run accounting (VER-072, VER-073, VER-075). Never changes budgets or saved verdicts."""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field
from threading import Lock

from ..static_evidence import contradicted_no_result, left_out, no_runtime_result, weakness_no_result

PHASES = ("Run planning", "Test agent", "Technical QA", "Presentation", "Evidence QA")


@dataclass
class _Phase:
    calls: int = 0
    seconds: float = 0
    usd: float | None = 0


@dataclass
class RunEffort:
    """One invocation, excluding retained results. Parallel calls contribute their own durations."""

    scheduled: int = 0
    variants: int = 0
    started: set[str] = field(default_factory=set)
    attempts: int = 0
    _phases: dict[str, _Phase] = field(default_factory=dict)
    _lock: Lock = field(default_factory=Lock)

    def start(self, fid: str) -> None:
        with self._lock:
            self.started.add(fid)
            self.attempts += 1

    def model_call(self, phase: str, seconds: float, usd: float | None) -> None:
        with self._lock:
            row = self._phases.setdefault(phase, _Phase())
            row.calls += 1
            row.seconds += seconds
            if type(usd) not in (int, float) or not 0 <= usd < math.inf:
                row.usd = None
            elif row.usd is not None:
                row.usd += usd

    def snapshot(self) -> dict:
        """Numeric totals only, for the current invocation."""
        with self._lock:
            return {name: {"calls": row.calls, "seconds": row.seconds, "usd": row.usd}
                    for name in PHASES if (row := self._phases.get(name))}

    def lines(self, doc: dict, *, show_costs: bool, api_prices: bool = False) -> list[tuple[str, str]]:
        """Only fixed labels, counts and measured amounts enter the console and Markdown."""
        from .report import RUN_LIMITS

        lines = []
        limit_hit = None
        reasons, in_code, weakness, against = Counter(), Counter(), Counter(), Counter()
        for row in doc["results"]:
            if row.get("retained"):
                continue
            limit = row.get("limits_hit")
            if limit in RUN_LIMITS:
                limit_hit = limit
            if row.get("verdict") == "inconclusive":
                bucket = (in_code if no_runtime_result(row) else weakness if weakness_no_result(row)
                          else against if contradicted_no_result(row) else reasons)
                bucket[_reason(row)] += 1
        if doc["meta"].get("interrupted"):
            lines.append(("Status", "Partial · interrupted"))
        elif limit_hit:
            lines.append(("Status", f"Partial · {limit_hit} limit reached"))
        elif len(self.started) < self.scheduled:
            lines.append(("Status", "Partial · some scheduled findings did not start"))
        if self.scheduled:
            coverage = f"{len(self.started)}/{self.scheduled} scheduled findings started"
            coverage += f" ({100 * len(self.started) // self.scheduled}%)"
            if self.variants != self.scheduled:
                coverage += f" · {self.attempts}/{self.variants} runs including variants"
            lines.append(("Coverage", coverage))
        for label, counts in (("Undecided", reasons), ("Confirmed in code, no runtime result", in_code),
                              ("Weakness only in code, no runtime result", weakness),
                              ("Contradicted in code, no runtime result", against)):
            if counts:
                lines.append((label, " · ".join(f"{n} {reason}" for reason, n in counts.most_common())
                              + " (by attempt)"))
        for phase in PHASES:
            if row := self._phases.get(phase):
                text = f"{row.calls} model call{'s' if row.calls != 1 else ''} · {row.seconds:.2f}s"
                if show_costs:
                    text += f" · ${row.usd:.4f}" if row.usd is not None else " · cost unavailable"
                    if api_prices and row.usd is not None:
                        text += " at API prices"
                lines.append((phase, text))
        return lines


def _reason(row: dict) -> str:
    """Group undecided attempts by recorded signals, without printing agent-supplied explanations."""
    from .report import _EXPERIMENT_NO_PROOF, _MODEL_CALL_FAILED, _PREREQUISITE_MISSING

    limit = row.get("limits_hit")
    if limit == "stagnation":
        return "no progress"
    if limit == "safe-mode":
        return "write refused"
    if limit:
        return "limit reached"
    observations = row.get("observations") or []
    if any(item.startswith(_MODEL_CALL_FAILED) for item in observations):
        return "model failure"
    if any(_PREREQUISITE_MISSING.match(item) for item in observations):
        return "missing prerequisite"
    if (row.get("proof") or {}).get("missing") or any(item.startswith(_EXPERIMENT_NO_PROOF) for item in observations):
        return "insufficient evidence"
    return "other"


def short_reason(row: dict) -> str:
    """Fixed labels for VER-073. Never put free-form rationale in the compact list."""
    from .report import _EXPERIMENT_NO_PROOF

    limits = {"attempts": "Step limit", "time": "Time limit", "cost": "Cost limit",
              "finding-cost": "Finding cost limit", "calls": "Model call limit", "requests": "Request limit",
              "window": "Test window ended", "stagnation": "Agent stuck"}
    if limit := row.get("limits_hit"):
        return limits.get(limit, "Limit reached")
    rationale = row.get("rationale") or ""
    if rationale.startswith("probe failed:"):
        return "Verifier error"
    if rationale in ("not tested: the run was interrupted", "the run was interrupted while this finding was tested"):
        return "Interrupted"
    if rationale.startswith("no answered target request"):
        return "No answered target request"
    if left_out(row):
        return "Contradicted in code"
    if rationale.startswith("not tested: this location was already confirmed"):
        return "Location already confirmed"
    if rationale.startswith(("not tested: another variant", "not tested: the finding was already confirmed")):
        return "Covered by another variant"
    reason = _reason(row)
    if reason == "insufficient evidence":
        experiments = [o for o in row.get("observations") or [] if o.startswith(_EXPERIMENT_NO_PROOF)]
        missing = (row.get("proof") or {}).get("missing") or []
        if any("access restriction" in m for m in [*missing, *experiments]):
            return "Missing access rule"
        if experiments and not missing:
            if any("was redirected" in o for o in experiments):
                return "Redirected"
            if any("got no answer" in o for o in experiments):
                return "No response"
            return "Inconclusive controls"
    if reason == "other":
        return "No conclusive proof" if row["verdict"] == "inconclusive" else "Other reason (see report)"
    return reason.capitalize()
