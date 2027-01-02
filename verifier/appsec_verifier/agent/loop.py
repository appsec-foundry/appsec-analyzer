"""The agent loop that drives a probe (VER-001, VER-008, VER-011, VER-013, VER-015, VER-017, VER-019, VER-024, VER-036,
VER-043, VER-046, VER-047, VER-052, VER-053, VER-054, VER-055, VER-057, VER-059, VER-078, VER-079).

An accepted read injection plan runs its generated controls at once, trying the plan's next template candidate
when a control meets a server error or an answer shows an engine error; a write plan's controls run only when the
agent asks with send_controls. An
accepted comparison without credentials sends its three reads at once the same way (VER-057). Before the first other
injection plan on an input the probe has not covered, the Verifier runs the control-character probe there itself, in
the agent's step (VER-054).
Each model call's cost and token counts go on the next action-log record.

A ``Planner`` (the model, injected) is asked for the next step given the finding
and what the tools have returned so far; it either calls a tool or submits a
verdict. Every action is validated against the strict tool schemas here,
whichever planner produced it, and nothing invalid runs: a tool call or verdict with invalid
arguments goes back to the planner as an error and counts as a failed action, any
other invalid action ends the finding inconclusive. The loop executes tool calls through the confined AgentTools,
enforces a step limit, which the first accepted plan raises to the steps its proof needs where fewer are left
(VER-015), the run budget and the authorisation window (checked
before every planner call), and never lets a bad tool call escape
— errors go back to the planner as data. Every tool result is redacted of
credential values before the planner sees it (VER-016). A planner that never
submits ends inconclusive, not refuted (VER-024), unless an injection experiment
with controls the Verifier generated held the proof: its steps, checked again,
then carry the verdict (VER-043, held_verdict). A confirmed verdict stands
only if the code finds the proof its class requires (proof.py). Every step —
tool call with the planner's note and outcome, refused proposal, stopping limit, verdict — goes to
`ctx.log`, the run's action log (VER-017), and to `ctx.progress`, the console.
What each step sent to the target and got back is kept apart from the history
the planner sees and becomes the finding's proof of concept, whatever the
verdict and also when a limit stops it (verify/poc.py, VER-034).
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import replace
from functools import partial
from typing import Protocol

from ..limits import LimitExceeded
from ..tools.http import SAFE_METHODS
from ..verify import poc
from ..verify.probes import ProbeContext, ProbeResult
from .controller import Controller
from .experiments import carrier_failed, carrier_stops, control_failed, observed_by
from .proof import check_proof, retain_login_observations
from .steps import check_action
from .tools import AgentTools, ToolError

_VERDICTS = ("confirmed", "shown-without-exploit", "not-reproducible", "blocked-by-control", "inconclusive",
             "not-attempted")
# What the action log keeps of a tool result: outcome and refusal reasons, never body or source text.
_LOGGED_RESULT = ("status", "length", "executed", "markup_break", "blocked", "error", "path", "start_line",
                  "marker_read", "callback_hit", "accepted", "elapsed_ms", "engine_error", "name_error",
                  "body_withheld", "plan_step", "observation", "steps", "error_kind", "recovery", "max_steps")
_PROPOSAL_CAP = 500


def _proof_needs(cls: str, plan: dict) -> str | None:
    """Every request an access-control proof under `plan` cites, as the plan's answer and the proof feedback name
    them (VER-043)."""
    from .experiments import access_proof_reads

    needs = access_proof_reads(plan) if cls == "access-control" else None
    return f"the proof, confirmed or negative, cites {needs}; each an answered request sent after the plan" \
        if needs else None


def _request_attempts(history: list[dict]) -> int:
    """Requests that count against the per-finding attempt cap (an experiment's tagged controls are excluded)."""
    return sum(h.get("tool") in ("http_request", "browser_check") and not h.get("experiment") for h in history)


class Planner(Protocol):
    def next_step(self, ctx: ProbeContext, history: list[dict]) -> dict:
        """Return {"tool": name, "args": {...}} or {"verdict": {...}}."""
        ...


MODEL_CALL_FAILED = "Model call failed: "      # an observation the code adds; the report's reason line reads it
EXPERIMENT_NO_PROOF = "Experiment without proof: "   # likewise, an experiment whose controls gave no proof
EXPERIMENT_HELD = "Experiment proof held: "   # likewise, controls that gave the proof the agent did not confirm
# Observations only the code adds, which the reason line reads (verify/report.py, why_not_confirmed); a model's
# observation that starts like one is dropped, so the model cannot supply the reason (VER-024).
VERIFIER_CONCLUDED = "Concluded by the Verifier: "   # likewise, a verdict the code gave from a proof that held
_CODE_OBSERVATIONS = (MODEL_CALL_FAILED, EXPERIMENT_NO_PROOF, EXPERIMENT_HELD, VERIFIER_CONCLUDED,
                      "Runtime prerequisite ")


def held_verdict(ctx, history: list[dict], declined: int, stopped: ProbeResult) -> ProbeResult | None:
    """VER-043: the verdict of a finding that ended without one from the agent, where an injection experiment whose
    controls the Verifier generated met the proof: the steps of the latest such experiment, checked again like a
    citation (proof.check_proof), carry the verdict their form supports. None where no such experiment holds, where
    the agent gave a verdict after it (`declined` is the history length at the agent's last verdict), which stands,
    or where the check fails. No request and no model call."""
    if getattr(ctx.plan, "cls", None) != "injection":
        return None
    held = next((n for n in range(len(history), declined, -1)
                 if history[n - 1].get("tool") == "experiment"
                 and isinstance(history[n - 1].get("result"), dict)
                 and history[n - 1]["result"].get("proof") == "holds"
                 and isinstance(history[n - 1]["result"].get("steps"), list)), None)
    if held is None:
        return None
    steps = [n for n in history[held - 1]["result"]["steps"] if isinstance(n, int)]
    why = "the test ended without a verdict from the test agent" + (
        f" ({stopped.rationale})" if stopped.rationale else "")
    result = check_proof(ctx, history, ProbeResult(verdict="confirmed", confidence="low", rationale=why), steps)
    if (result.proof or {}).get("checked") is not True or result.verdict not in ("confirmed",
                                                                                "shown-without-exploit"):
        return None
    cited = ", ".join(map(str, result.proof["steps"]))
    result.rationale = f"The controls the Verifier generated met the proof (steps {cited}); {why}."
    result.observations = [*result.observations,
                           f"{VERIFIER_CONCLUDED}{result.verdict} from steps {cited}; {why}."]
    result.limits_hit = stopped.limits_hit
    return result


def _result_from_verdict(v: dict) -> ProbeResult:
    verdict = v.get("verdict")
    if verdict not in _VERDICTS:
        return ProbeResult(verdict="inconclusive",
                           rationale=f"agent returned an invalid verdict {verdict!r}")
    return ProbeResult(
        verdict=verdict,
        confidence="low",
        rationale=v.get("rationale"),
        proof=None,  # only the checker may create the evidence contract
        identities_used=v.get("identities_used", []),
        state_changes=v.get("state_changes", []),
        deviation=v.get("deviation"),
        # An observation with the code's own prefix is the code's alone (VER-024).
        observations=[o for o in v.get("observations", []) if not str(o).startswith(_CODE_OBSERVATIONS)],
        # The model's own account of evidence is not taken over: the code records it (VER-034).
    )


def untested_write(ctx, result: ProbeResult) -> ProbeResult:
    """VER-052: a finding whose test ends without a checked result after this run refused a write it would send
    with --allow-intrusive is not tested in this mode, whichever of not-attempted and inconclusive the agent
    chose, like a finding whose named requests all write: the report names the refused writes and how to allow
    them, and the console lists it under intrusive mode (limits_hit safe-mode). A result the proof check
    accepted, one a limit stopped, and one without a refused write are returned as they are."""
    refused = getattr(ctx, "refused_writes", None)
    if (result.verdict not in ("not-attempted", "inconclusive") or (result.proof or {}).get("checked") is True
            or result.limits_hit or not isinstance(refused, list) or not refused):
        return result
    writes = ", ".join(refused[:3]) + (f" and {len(refused) - 3} more" if len(refused) > 3 else "")
    # The unmet proof of an inconclusive verdict goes with it: the reason is the mode, not a missing citation.
    return replace(result, verdict="not-attempted", proof=None, limits_hit="safe-mode",
                   rationale=f"not tested: safe mode; the finding needs {writes}, which this run does not send; "
                             "run with --allow-intrusive to test it")


def take_model_calls(ctx) -> list[dict]:
    """The model calls made since the last action-log record (agent/hosts.py), cleared: what each cost and, where
    the host reports them, its token counts. Numbers only, never content (VER-017)."""
    calls = getattr(ctx, "model_calls", None)
    if not isinstance(calls, list) or not calls:
        return []
    ctx.model_calls = []
    return calls


def _said(ctx, action: dict) -> dict:
    """What the agent said with a step, for the action log and the console: its note and, only in a run with
    --log-reasoning, its reasoning (VER-079). Neither enters the history, so no later prompt, proof or report
    holds it."""
    keep = ("note", "reasoning") if getattr(ctx, "log_reasoning", False) is True else ("note",)
    return {k: action[k] for k in keep if action.get(k)}


def _log(ctx, step: int | None, **record) -> None:
    calls = []
    if ctx.log is not None:
        calls = take_model_calls(ctx)
        ctx.log({"finding": ctx.plan.id, "step": step, **record, **({"model": calls} if calls else {})})
    if ctx.progress is not None:
        # VER-017, VER-070: the console names the model that answered when a fallback answered after a refusal,
        # and why the chosen model refused.
        call = next((c for c in calls if isinstance(c, dict) and c.get("fallback_model")), None)
        fallback = {"answered_by": call["fallback_model"],
                    **({"refusal_category": call["refusal_category"]} if call.get("refusal_category") else {})
                    } if call else {}
        ctx.progress.step({"step": step, **record, **fallback})


def _stopped(ctx, step: int, exc: LimitExceeded, **record) -> ProbeResult:
    _log(ctx, step, **record, stopped=exc.kind, reason=str(exc))
    return ProbeResult(verdict="inconclusive", rationale=exc.rationale(), limits_hit=exc.kind)


def _finish(ctx, step: int, result: ProbeResult) -> ProbeResult:
    _log(ctx, step, verdict=result.verdict, rationale=result.rationale, limits_hit=result.limits_hit)
    return result


class AgentProbe:
    """A generic agent-driven probe. `cls` is the verification class it is
    registered for (e.g. "access-control" for IDOR). `planner_factory` returns a
    FRESH planner per run, because a planner carries per-run conversation state."""

    def __init__(self, cls: str, planner_factory: Callable[[], Planner], *, max_steps: int = 12):
        self.cls = cls
        self._planner_factory = planner_factory
        self._max_steps = max_steps

    def run(self, ctx: ProbeContext) -> ProbeResult:
        controller = Controller(ctx)
        result = self._run(ctx, controller)
        if self.cls == "session":
            retain_login_observations(ctx, getattr(ctx, "agent_history", []), result)
        # A model may correctly report inconclusive immediately after the comparison feedback. Still retain
        # the code-checked observed access separately from the missing restriction (VER-010/057).
        if self.cls == "access-control" and result.verdict == "inconclusive" and not result.proof:
            history = getattr(ctx, "agent_history", [])
            observed = next((h.get("result", {}).get("steps") for h in reversed(history)
                             if h.get("tool") == "experiment" and h.get("result", {}).get("access_observed")), None)
            if observed:
                checked = check_proof(ctx, history, replace(result, verdict="confirmed"), observed)
                if (checked.proof or {}).get("observed_access"):
                    result.proof, result.evidence = checked.proof, checked.evidence
                    result.observations = checked.observations
        # VER-024: a failed model call that ended the test is the reason the report gives, in the code's own words.
        failed = getattr(ctx, "model_call_failed", None)
        if failed and result.verdict == "inconclusive" and not result.limits_hit and result.rationale == failed:
            result.observations = [*result.observations, MODEL_CALL_FAILED + failed]
        result.technical_review = getattr(ctx, "technical_review_result", None)
        if result.technical_review and result.technical_review["status"] != "not-reviewed":
            _log(ctx, None, tool="technical_review", note="Technical QA: " + result.technical_review["status"],
                 result=result.technical_review)
        # Every preparation route the owner used outside the finding's own is a recorded deviation (VER-008).
        result.observations = [*result.observations, *(
            f"Deviation: the owner created its own test resource with {route}, a route the assessment names for "
            "this resource outside this finding (VER-043)." for route in controller.deviations)]
        # The request that created the test's own record, which the plan could not show before the run (VER-008).
        result.observations = [*result.observations, *(
            f"Own test record: created with {route}, a request outside this finding's file (VER-008)."
            for route in controller.own_records)]
        # A harmless read the finding's own request needed but the assessment never named (VER-047).
        result.observations = [*result.observations, *(
            f"Prerequisite read: {route}, a request this finding's test needed but the assessment does not name "
            "(VER-047)." for route in controller.prerequisites)]
        for item in getattr(ctx, "prerequisite_checks", []):
            result.observations.append(f"Runtime prerequisite {item['condition']}: {item['status']} "
                                       f"(recorded steps {item['steps']}).")
        # VER-024: why the controls of an unconfirmed finding's experiments gave no proof, in the check's words, and
        # which controls did give it when the agent still did not confirm, so the reason is not read as a missing
        # proof.
        if result.verdict != "confirmed":
            experiments = [h["result"] for h in getattr(ctx, "agent_history", [])
                           if h.get("tool") == "experiment" and isinstance(h.get("result"), dict)]
            reasons = [e["reason"] for e in experiments if e.get("proof") == "missing" and e.get("reason")]
            result.observations.extend(EXPERIMENT_NO_PROOF + str(reason) for reason in dict.fromkeys(reasons))
            held = [e["steps"] for e in experiments if e.get("proof") == "holds" and e.get("steps")]
            if held:
                result.observations.append(EXPERIMENT_HELD + "steps " + ", ".join(map(str, held[-1])))
        for request in ctx.derived_requests:
            origin = (f"supported by recorded step {request['evidence_step']}" if request.get("evidence_step")
                      else f"resolved from the source for the {request['resolved_for']}" if request.get("resolved_for")
                      else "resolved from the source before the test")
            result.observations.append(
                f"Derived request: {request['method']} {request['path']}, {origin}. Reason: {request['reason']}"
            )
        return result

    def _run(self, ctx: ProbeContext, controller: Controller) -> ProbeResult:
        from .technical_review import TechnicalReview

        planner = self._planner_factory()
        qa = TechnicalReview(ctx, self._planner_factory, planner)
        ctx.technical_review_result = qa.state
        ctx.evidence_test_planner = planner
        ctx.evidence_reviewer_factory = self._planner_factory
        tools = AgentTools(ctx)
        history: list[dict] = []
        ctx.agent_history = history
        ctx.accepted_plans = {}   # the steps of this history
        sent: list[dict] = []  # per step what went to the target and came back, never shown to the planner
        ctx.responses = {}
        ctx.created, ctx.owned, ctx.written = set(), set(), set()
        ctx.own_record_used = False
        ctx.own_record_retry = False   # VER-008: set when the first own-record write was filtered or failed
        # VER-008: when the assessment names no route, routes the source registers for the finding's handlers are
        # resolved in code before the first model call, and anchor the agent's derivations as derive() would.
        from .derivation import source_registrations

        registered = source_registrations(ctx)
        if registered:
            ctx.derived_requests = [*ctx.derived_requests, *registered]
            ctx.inferred_route_roots = [{"method": r["method"], "path": r["path"]} for r in registered]
        last_rejected = None
        last_cited = None
        repairs = 0
        # VER-015: the variant's first accepted plan keeps the steps its proof needs, past the attempts bound.
        limit, planned = self._max_steps, False
        # VER-059: after a verdict that cites steps the agent composes its presentation from the recorded steps, and
        # may correct it once before the Verifier leaves anything out. `presented` holds the result and verdict whose
        # presentation is awaited; they stand, and the answer adds only its presentation.
        presentation_requested = presentation_repaired = False
        presented = None
        qa_candidate = None
        declined = 0   # VER-043: the history length at the agent's last verdict; a later held proof may conclude

        def conclude(step: int, result, verdict, *, live: bool = True):
            """Record the verdict's evidence and end the finding (VER-034, VER-035, VER-059). Without `live`, a limit
            ended the wait for the agent, so no application page is opened."""
            from ..verify.browser_evidence import attach_explanation, capture_application, recapture
            from ..verify.presentation import present

            if self.cls == "access-control":
                from .access_policy import apply_intent_review

                result = apply_intent_review(result, qa.state)
            result = untested_write(ctx, result)
            cited = (result.proof or {}).get("steps") or verdict.get("proof_steps")
            if live and result.limits_hit is None:
                capture_application(ctx, tools, history, sent, result, verdict.get("browser_evidence"),
                                    cited)
            result = poc.attach(ctx, history, sent, result, cited, verdict.get("highlight"),
                                verdict.get("presentation"))
            attach_explanation(ctx, result, verdict.get("image_explanation"))
            # An evidence review may ask for another page for an unclear screenshot, or present the proof of
            # concept again (VER-042, VER-059).
            ctx.recapture = partial(recapture, ctx, tools, history, sent, result, cited)
            ctx.represent = partial(present, ctx, history, sent, result, cited)
            return _finish(ctx, step, result)

        def ask_presentation(step: int, tool: str, result, verdict, message: dict) -> None:
            """Send the agent the redacted record of the steps its verdict rests on with `message` (VER-059). The
            excerpts are model context, not action-log content."""
            from ..verify.presentation import repair_context

            evidence = repair_context(ctx, history, sent, result, verdict.get("proof_steps"))
            _log(ctx, step, tool=tool, result={**message, "required_steps": evidence["required_steps"]})
            history.append({"tool": tool, "args": {}, "result": {**message, **evidence}})

        def attach_stopped(stopped):
            # A follow-up cannot erase an already checked observation when its budget ends.
            cited = None
            if qa_candidate is not None:
                prior, cited = qa_candidate
                stopped = replace(prior, limits_hit=stopped.limits_hit, observations=[
                    *prior.observations, "Technical QA follow-up stopped before a revised conclusion."])
                qa.state["reason"] = "Technical objections remain; the follow-up stopped within the existing limits."
                if self.cls == "access-control":
                    from .access_policy import apply_intent_review

                    stopped = apply_intent_review(stopped, qa.state)
            elif (concluded := held_verdict(ctx, history, declined, stopped)) is not None:
                # VER-043: the proof held and the agent gave no verdict after it; the checked steps conclude.
                stopped, cited = concluded, concluded.proof["steps"]
            from ..verify.presentation import present

            result = poc.attach(ctx, history, sent, stopped, cited)
            ctx.represent = partial(present, ctx, history, sent, result, cited)    # an evidence review may (VER-059)
            return result

        def keep(step: int, name: str) -> None:
            response = tools.take_response()
            if response is not None:
                ctx.responses[step] = response
            entries = tools.take_exchanges()
            if entries:
                sent.append({"step": step, "tool": name, "entries": entries})

        def send_experiment_controls(role, *, write=False):
            """Send the accepted plan's bounded controls as their own numbered steps, in one action and without
            a model call (VER-011). `write` sends a write plan's controls, which the agent asks for explicitly;
            otherwise a read plan's, which run on acceptance. Returns (the steps it sent, a ProbeResult to end
            the probe on a limit, or None). When experiment_requests refuses the plan nothing is sent."""
            sent_steps: list[int] = []
            try:
                requests = controller.run(lambda: tools.experiment_requests(role=role, write=write))
            except LimitExceeded as exc:
                return sent_steps, attach_stopped(_stopped(ctx, len(history) + 1, exc))
            except ToolError as exc:
                if write:   # the agent asked; tell it why nothing was sent
                    result = {"error": str(exc), "error_kind": exc.kind}
                    step_n = len(history) + 1
                    _log(ctx, step_n, tool="send_controls", result=result)
                    history.append({"tool": "send_controls", "args": {}, "result": result})
                return sent_steps, None
            labels = tools.control_labels()
            unread = False   # VER-011: the carrying request of an observed probe failed, so its GET shows nothing of it
            for position, request in enumerate(requests):
                if unread and request.get("observing") is not None:
                    unread = False
                    continue
                step_n = len(history) + 1
                try:
                    ctx.budget.check_time()
                    ctx.guard.check_window()
                    if _request_attempts(history) >= limit:
                        raise LimitExceeded("attempts", "per-finding request attempt limit reached")
                    controller.before("http_request", request, experiment=True)
                    result = controller.run(lambda request=request: tools.http_request(**request))
                except ToolError as exc:
                    result = {"error": str(exc), "error_kind": exc.kind}
                except LimitExceeded as exc:
                    keep(step_n, "http_request")
                    return sent_steps, attach_stopped(_stopped(ctx, step_n, exc))
                keep(step_n, "http_request")
                controller.observe("http_request", request, result)
                if ctx.sessions is not None:
                    result = ctx.sessions.redact(result)
                # Which control of the series this is: the requests differ only in a value the console cuts off.
                label = {"control": labels[position]} if position < len(labels) else {}
                history.append({"tool": "http_request", "args": request, "result": result, "experiment": True,
                                **label})
                _log(ctx, step_n, tool="http_request", args=request,
                     result={k: result[k] for k in _LOGGED_RESULT if k in result}, **label)
                sent_steps.append(step_n)
                # VER-011: under an observing GET the answer to the request that carries a control is not its
                # observation; that request stops the controls only when it did not take the value.
                plan_now = getattr(tools, "_experiment", None)
                carrier = observed_by(plan_now) and request.get("observing") is None
                if carrier_stops(plan_now, result) if carrier else control_failed(plan_now, result):
                    break
                unread = bool(carrier) and bool(plan_now.get("error_probe")) and carrier_failed(result)
            if write and not any(type(history[n - 1]["result"].get("status")) is int for n in sent_steps):
                tools.release_controls()
            return sent_steps, None

        def report_experiment(sent_steps):
            """Append the experiment's own feedback step and return it (VER-011, VER-043, VER-057)."""
            from .experiments import comparison_ready, injection_ready, latest_plan, plan_view, sent_in_code

            view = plan_view(history, sent_steps)
            start, plan = latest_plan(view)
            comparison = sent_in_code(plan)
            feedback = (comparison_ready if comparison else injection_ready)(ctx, view, sent_steps)
            feedback["plan_step"] = start
            _log(ctx, len(history) + 1, tool="experiment", result=feedback)
            history.append({"tool": "experiment", "args": {}, "result": feedback})
            return feedback

        def run_read_experiment(role):
            """Run an accepted read plan's controls, and, if the template did not form a valid statement (a server
            error, or an engine error in an answer), the plan's next template candidate in turn, until the proof
            holds or the candidates run out (VER-011). The candidates are at most three, each run once, and not
            tried when the failure is one they cannot change, so the finding keeps its experiments for a revision."""
            sent_steps, stop = send_experiment_controls(role)
            if stop is not None or not sent_steps:
                return stop
            feedback = report_experiment(sent_steps)
            while (feedback.get("proof") != "holds" and (feedback.get("failed_control") or {}).get("template")
                   and feedback["failed_control"].get("candidates", True)):
                candidate = tools.next_candidate()
                if candidate is None:
                    break
                args, result = candidate
                controller.observe("plan_test", args, result, candidate=True)   # shares the declaration slot (VER-011)
                ctx.accepted_plans[len(history) + 1] = result["experiment"]
                if ctx.sessions is not None:
                    result = ctx.sessions.redact(result)   # VER-016, as for the agent's own plan_test
                _log(ctx, len(history) + 1, tool="plan_test", args=args,
                     result={k: result[k] for k in _LOGGED_RESULT if k in result})
                history.append({"tool": "plan_test", "args": args, "result": result})
                sent_steps, stop = send_experiment_controls(role)
                if stop is not None:
                    return stop
                if not sent_steps:
                    break
                feedback = report_experiment(sent_steps)
            return None

        def run_probe(args):
            """VER-054: before the first other experiment the agent declares on an input, the Verifier runs the
            control-character probe there itself, in the same step: the probe's plan is accepted and its controls
            sent as an agent's would be, a write's too, since the declared plan asks for writes on that request. Returns
            (a ProbeResult to end the probe on a limit, or None; the refusal to record for the declared plan, or
            None). Nothing is sent when the probe's own plan is refused."""
            nonlocal limit, planned
            from . import tools as tool_rules
            from .experiments import probe_plan, proof_steps

            if tool_rules.probe_first(getattr(ctx.plan, "cwe", ""), args, getattr(ctx, "accepted_plans", None)) is None:
                return None, None
            probe = probe_plan(args)
            step_n = len(history) + 1
            try:
                controller.before("plan_test", probe)
                result = controller.run(lambda: tools.call("plan_test", probe))
            except ToolError as exc:
                # What the declared plan would be refused for after the probe, so one revision fixes both.
                also = [p for p in tools.template_problems(args) if p not in str(exc)
                        and not ("finding marker" in p and "finding marker" in str(exc))]
                return None, {"error": "nothing was sent: the control-character probe the Verifier runs on this input "
                                       f"before the plan (VER-054) was refused: {exc}"
                                       + (f"; the declared plan also: {'; '.join(also)}" if also else ""),
                              "error_kind": exc.kind}
            except LimitExceeded as exc:
                keep(step_n, "plan_test")
                return attach_stopped(_stopped(ctx, step_n, exc, tool="plan_test", args=probe)), None
            keep(step_n, "plan_test")
            controller.observe("plan_test", probe, result)
            if ctx.sessions is not None:
                result = ctx.sessions.redact(result)  # VER-016, as for the agent's own plan_test
            result = {**result, "run_by": "verifier"}
            _log(ctx, step_n, tool="plan_test", args=probe,
                 result={k: result[k] for k in _LOGGED_RESULT if k in result})
            history.append({"tool": "plan_test", "args": probe, "result": result})
            ctx.accepted_plans[len(history)] = result["experiment"]
            if not planned and decision + proof_steps(result["experiment"]) > limit:
                limit = decision + proof_steps(result["experiment"])   # VER-015, as for the first accepted plan
            planned = True
            if probe.get("method", "GET") in SAFE_METHODS:
                return run_read_experiment(probe.get("role")), None
            sent_steps, stop = send_experiment_controls(probe.get("role"), write=True)
            if stop is None and sent_steps:
                report_experiment(sent_steps)
            return stop, None

        decision = 0
        while decision < limit:
            decision += 1
            step = len(history) + 1
            ctx.controller_state = {
                "remaining_decisions": limit - decision + 1,
                "remaining_request_actions": limit - _request_attempts(history),
                "remaining_run_requests": ctx.budget.limits.max_requests - ctx.budget.requests,
            }
            try:
                ctx.budget.check_time()
                ctx.budget.check_finding_cost()  # VER-051: stop this finding, not the run, at its spend cap
                ctx.guard.check_window()  # no model call once the authorisation window has closed
                if ctx.progress is not None:
                    ctx.progress.activity(decision, limit)
                controller.before_model()
                proposal = controller.run(lambda: planner.next_step(ctx, history))
            except LimitExceeded as exc:
                if presented is not None:      # the verdict was complete; only its presentation was awaited
                    return conclude(step, *presented, live=False)
                return attach_stopped(_stopped(ctx, step, exc))
            action = check_action(proposal)  # VER-019: no unchecked arguments
            if presented is not None and "verdict" not in action:
                if action.get("refused") == "submit_verdict":   # logged; the checked verdict stands without it
                    _log(ctx, step, refused=action["error"],
                         proposal=json.dumps(proposal, default=str)[:_PROPOSAL_CAP])
                return conclude(step, *presented)   # VER-059: only a verdict answers a presentation feedback
            if "refused" in action:
                # VER-017: refused and logged, nothing runs; counted like a failed action (VER-036)
                controller.refuse(action["refused"], action["error"])
                args = action["args"] if isinstance(action["args"], dict) else {}   # None: not one JSON object
                call = {"tool": action["refused"], "args": args, **_said(ctx, action)}
                result = {"error": action["error"], "error_kind": "schema"}
                _log(ctx, step, **call, result=result)
                history.append({"tool": action["refused"], "args": args, "result": result})
                continue
            if "verdict" in action:
                if action != proposal:  # the step contract refused what the planner proposed (VER-017)
                    _log(
                        ctx,
                        step,
                        refused=action["verdict"]["rationale"],
                        proposal=json.dumps(proposal, default=str)[:_PROPOSAL_CAP],
                    )
                verdict = action["verdict"]
                # VER-043: a verdict the step contract or a failed model call put in the agent's place is not the
                # agent's; a proof that held before it concludes the finding.
                if presented is None and (action != proposal or (
                        getattr(ctx, "model_call_failed", None) is not None
                        and verdict.get("rationale") == ctx.model_call_failed)):
                    concluded = held_verdict(ctx, history, declined, ProbeResult(
                        verdict="inconclusive", rationale=verdict.get("rationale")))
                    if concluded is not None:
                        return conclude(step, concluded, {"proof_steps": concluded.proof["steps"]}, live=False)
                if verdict.get("verdict") not in ("confirmed", "shown-without-exploit"):
                    declined = len(history)     # VER-043: a verdict the agent gave stands over an earlier held proof
                from ..verify.presentation import assess

                if presented is not None:
                    # VER-059: the answer to a presentation request or correction adds its presentation only; the
                    # result and verdict stand, whatever else the answer says. An answer without one, such as a host
                    # error, keeps the earlier one. Before the Verifier leaves anything out of one, the agent may
                    # correct it once, while a step is left; an answer without any is not asked for again.
                    (result, kept), presented = presented, None
                    again = verdict.get("presentation")
                    verdict = {**kept, **({"presentation": again} if again is not None else {})}
                    checked = assess(ctx, history, sent, result, verdict.get("proof_steps"),
                                     verdict.get("presentation"))
                    problems = [*([f"it would leave out {'; '.join(checked.left_out)}"] if checked.left_out else []),
                                *([checked.why] if checked.why else [])]
                    if problems and verdict.get("presentation") is not None and not presentation_repaired \
                            and decision < limit:
                        presentation_repaired, presented = True, (result, verdict)
                        ask_presentation(step, "presentation_feedback", result, verdict, {
                            "status": "presentation needs a correction", "reason": "; ".join(problems),
                            "next": "submit the same verdict again with a corrected presentation; only the "
                                    "presentation of that answer is used"})
                        continue
                    return conclude(step, result, verdict)
                result = check_proof(ctx, history, _result_from_verdict(verdict), verdict.get("proof_steps"))
                if ((result.proof or {}).get("checked") is False and not (result.proof or {}).get("observed_access")
                        and repairs < 2 and decision < limit):
                    repairs += 1
                    last_rejected = result
                    last_cited = verdict.get("proof_steps")
                    feedback = {
                        "status": "insufficient",
                        "missing": result.proof["missing"],
                        "remaining_steps": limit - decision,
                    }
                    # VER-043: an access-control proof cites several requests; name all of them at once, since
                    # a check names only its first failing condition and the repairs are few.
                    from .experiments import latest_plan as governing_plan

                    if needs := _proof_needs(self.cls, governing_plan(history)[1]):
                        feedback["needs"] = needs
                    if self.cls == "access-control":
                        from .experiments import existing_citation

                        # VER-043: every cited step the existing-record proof cannot count, and whether it holds
                        # without them, since the check names only the first.
                        if hint := existing_citation(ctx, history, verdict.get("proof_steps"),
                                                     verdict.get("verdict")):
                            feedback["citation"] = hint
                    if self.cls == "injection" and result.proof.get("claimed") in ("not-reproducible",
                                                                                   "blocked-by-control"):
                        from .proof import negative_ready

                        # VER-043: a refused negative names the steps that already meet one, if any do.
                        if ready := negative_ready(ctx, history):
                            feedback["negative_ready"] = ready
                    _log(ctx, step, tool="proof_feedback", result=feedback)
                    history.append({"tool": "proof_feedback", "args": {}, "result": feedback})
                    continue
                if last_rejected is not None and verdict.get("verdict") == "inconclusive":
                    # A corrected conclusion may explain an unavailable prerequisite more accurately than
                    # the earlier rejected verdict. Retain the code's failure, classification and the verdict it
                    # refused, but replace the rejected model claim and its citations with the corrected conclusion.
                    result.proof = last_rejected.proof
                    missing = "; ".join((result.proof or {}).get("missing", ["insufficient proof"]))
                    previous = "Earlier proof attempt was not accepted: " + missing
                    label = (last_rejected.rationale or "indicative, not proven").partition(":")[0]
                    corrected = (result.rationale or "No further proof collected").rstrip(". ")
                    result.rationale = f"{label}: {corrected}. {previous}"
                    if "proof_steps" not in verdict:
                        verdict = {**verdict, "proof_steps": last_cited}
                # VER-046: intent objections invalidate access-control confirmations at the final gate.
                feedback = None
                confirmed_checked = result.verdict == "confirmed" and (result.proof or {}).get("checked") is True
                intent_only = confirmed_checked and self.cls == "access-control"
                if confirmed_checked and not intent_only:
                    # VER-046: not reviewed, also after QA engaged the finding, so no question can lead the agent to
                    # replace the checked proof with a later claim. A question QA asked this variant is answered by
                    # the follow-up's checked proof and is not left as an open objection beside it.
                    asked = qa.state["rounds"] > 0
                    qa.state.update(status="not-reviewed", issues=[], reason=(
                        "The follow-up QA asked for produced a checked proof, which is not reviewed (VER-046)."
                        if asked else "A confirmed verdict whose proof check passed is not reviewed (VER-046)."))
                else:
                    # VER-046: no question about a test this run's mode does not send (VER-052).
                    feedback = qa.consider(history, result, tools, controller, limit - decision,
                                           intent=intent_only,
                                           follow_up=untested_write(ctx, result).limits_hit != "safe-mode")
                if feedback is not None:
                    if (result.proof or {}).get("checked") is True:
                        qa_candidate = (result, verdict.get("proof_steps"))
                    _log(ctx, step, tool="qa_feedback", note="Technical QA requests a follow-up", result=feedback)
                    history.append({"tool": "qa_feedback", "args": {}, "result": feedback})
                    continue
                # VER-059: after a verdict that cites steps, while a step is left, the agent receives the redacted
                # record of the steps it rests on and composes its presentation from it; the verdict and its checked
                # proof stay as they are. Without a step left, the verdict's own presentation counts.
                cites = assess(ctx, history, sent, result, verdict.get("proof_steps"), None).why \
                    != "the verdict cites no step"
                if cites and not presentation_requested and decision < limit:
                    presentation_requested, presented = True, (result, verdict)
                    ask_presentation(step, "presentation_request", result, verdict, {
                        "status": "verdict recorded; compose its presentation",
                        "next": "submit the same verdict again with presentation, quoting only recorded_evidence; "
                                "only the presentation of that answer is used"})
                    continue
                return conclude(step, result, verdict)
            name, args = action["tool"], action["args"]
            if name == "send_controls":
                # The agent asks the Verifier to send an accepted write plan's controls, in one action and
                # without a model call per request (VER-011). A read plan's controls already ran on acceptance.
                sent_steps, stop = send_experiment_controls(args.get("role"), write=True)
                if stop is not None:
                    return _finish(ctx, len(history), stop)
                if sent_steps:
                    report_experiment(sent_steps)
                continue
            if name == "plan_test":
                stop, refused = run_probe(args)
                if stop is not None:
                    return _finish(ctx, len(history), stop)
                step = len(history) + 1     # the probe's steps come before the declared plan's
                if refused is not None:
                    controller.observe(name, args, refused)
                    _log(ctx, step, tool=name, args=args, **_said(ctx, action), result=refused)
                    history.append({"tool": name, "args": args, "result": refused})
                    continue
            call = {"tool": name, "args": args, **_said(ctx, action)}
            if ctx.progress is not None:
                ctx.progress.activity(decision, limit, name, args)
            try:
                if name in ("http_request", "browser_check") and _request_attempts(history) >= limit:
                    raise LimitExceeded("attempts", "per-finding request attempt limit reached")
                controller.before(name, args)
                tools.note = action.get("note")     # shown as the agent's reason if it asks for writes (VER-052)
                result = controller.run(lambda name=name, args=args: tools.call(name, args))
            except ToolError as exc:
                result = {"error": str(exc), "error_kind": exc.kind}
            except LimitExceeded as exc:
                keep(step, name)
                return attach_stopped(_stopped(ctx, step, exc, **call))
            keep(step, name)
            controller.observe(name, args, result)
            if name == "plan_test" and result.get("accepted"):
                ctx.accepted_plans[len(history) + 1] = result["experiment"]
                from .experiments import proof_steps

                # VER-015: the first accepted plan keeps the steps its proof needs; a revised one adds none. VER-043:
                # its answer names every request the proof cites, so no refused verdict has to name them.
                if not planned and decision + proof_steps(result["experiment"]) > limit:
                    limit = decision + proof_steps(result["experiment"])
                    result["max_steps"] = limit
                planned = True
                if needs := _proof_needs(self.cls, result["experiment"]):
                    result["needs"] = needs
            if ctx.sessions is not None:
                result = ctx.sessions.redact(result)  # VER-016: no credential value reaches the planner
            _log(ctx, step, **call, result={k: result[k] for k in _LOGGED_RESULT if k in result})
            history.append({"tool": name, "args": args, "result": result})
            if name == "revise_observation" and result.get("accepted"):
                report_experiment(result["steps"])
            # When the steps so far already meet the class proof by a signal the code sets itself (an executed
            # XSS marker, an SSRF callback hit, a path-traversal marker read), tell the agent so its next step
            # is the verdict (VER-043). The code still re-checks the cited steps before a confirmed verdict.
            if name in ("http_request", "browser_check") and isinstance(result, dict):
                from .proof import proof_ready

                ready = proof_ready(ctx, history)
                if ready:
                    result["proof_ready"] = {"steps": ready,
                                             "next": "submit_verdict confirmed and cite these steps in proof_steps"}
                # The opposite signal: the accepted privileged-function plan can no longer confirm (VER-010).
                from .experiments import reference_unavailable

                unavailable = reference_unavailable(ctx, history)
                if unavailable:
                    result["proof_unavailable"] = unavailable
            # An accepted read injection plan runs its generated controls, or the agent's own, at once and reports
            # whether the proof already holds, or that own controls support only a negative verdict, so the agent
            # submits the verdict instead of a separate step (VER-011, VER-043). A write plan sends nothing here;
            # the agent calls send_controls for generated controls. An out-of-band or other flow is the agent's own.
            if name == "plan_test" and result.get("accepted"):
                stop = run_read_experiment(args.get("role"))
                if stop is not None:
                    return _finish(ctx, len(history), stop)
        return _finish(
            ctx,
            limit,
            attach_stopped(
                ProbeResult(
                    verdict="inconclusive", rationale="step budget exhausted without a verdict", limits_hit="attempts"
                ),
            ),
        )
