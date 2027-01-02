"""The evidence the code requires before a finding counts as confirmed
(VER-009 to VER-013, VER-022, VER-043, VER-053, VER-055, VER-057, VER-066, VER-067, VER-078).

The model's verdict alone never confirms a finding. A confirmed verdict cites
its proof in `proof_steps`: step numbers of the loop's history, counted from 1
as the prompt and the action log number them. The code checks those steps
against what the tools actually returned. The latest test plan names the route,
variant and identities the proof must match; for a confirmation its steps may
also precede that plan, except in an injection experiment (VER-011), and an
assumption the plan still lists as missing blocks nothing (VER-043). Cited
steps are checked against the plan they were sent under, not one accepted after
them. A negative verdict still needs attempts after its plan; an injection's
needs boolean experiments without a true/false split in at least two declared
contexts on one input (VER-013):

- xss (VER-009): a browser_check in which the marker executed. The browser's
  screenshot and event record become the evidence; no proof_steps are needed.
  A browser_check whose own URL carried the marker already joined (also
  percent-encoded) does not count: the page could echo a parameter through
  alert(). Next to such a check, another counts only if no answer it loaded
  held the joined marker, which the page could have stored. A marker that
  broke out of its HTML context on the finding's route without executing is
  labelled "indicative: breaks HTML context", never confirmed.
- access-control (VER-010): a declared operator-owned resource is present for
  an allowed identity and an independently authenticated denied identity.
  Without one, at medium confidence: a resource a normal account created with
  the finding's marker, which its owner reads back, a request without a role
  does not see, and another normal account sees; or a privileged function
  whose answer a normal account receives identically to a privileged account
  while a request without a role is refused (VER-041); or, from the comparison
  the Verifier sent itself, a request without credentials that receives the
  identical answer an account of the run received while a random path next to
  it does not (VER-057). That comparison supports no negative verdict.
- injection (VER-011): a declared experiment repeats baseline and true/false
  conditions twice, holding every other input and identity fixed. A selected
  JSON value reproduces the nonempty baseline only for the true condition.
  Timing needs alternating controls and two 2–5 s separations with identical
  response bodies. Error codes, body hashes and reflections alone are no proof
  for this form. A page or text answer is observed through a selected text,
  or for arithmetic through each control's own result in the answer
  (VER-055). Two further declared forms exist (VER-053): a Verifier-built
  UNION whose own marker constant returns through the query channel, and a
  syntax-breaking versus balanced pair whose break alone raises a backend
  engine error (its class, not the error text, decides). All are checked in
  experiments.injection_check. A code-evaluation finding may instead be shown
  without exploit (VER-066) by the name test: every fresh unknown name raises
  an evaluation error that the names the language knows do not. The form that
  holds decides the verdict, whatever the agent claimed: the name test gives
  shown-without-exploit, at medium confidence when the answers name the error
  for the fresh name and low otherwise, never confirmed; every other form
  confirms. No other class has such an indirect proof.
- open-redirect (VER-012): a cited http_request answered 301, 302, 303, 307 or
  308 whose `location` leads to the finding's redirect host,
  `<marker>.invalid`. The marker is random per finding, so only a target that
  took the destination from the request can name it; `.invalid` never
  resolves (RFC 6761), so nothing is contacted, and the redirect is not
  followed.
- path-traversal (VER-012): a cited http_request whose response body held the
  content of the marker file the operator placed (scope `marker_file`), seen
  in code (`marker_read`). The model never sees that content, and a request
  that carried it does not count, so an echo cannot stand in for a read.
- ssrf (VER-012): a request with the finding's marker arrived at the
  Verifier's callback listener (tools/callback.py). The listener's record is
  the evidence; no proof_steps are needed. The guard never lets the Verifier
  itself contact the listener, so only the target can have sent it.
- any other class: never confirmed, there is no check for it.

A confirmed verdict that fails its check becomes inconclusive with the reason;
the model's claim stays in the rationale. A passing check replaces the model's
evidence with the code's: for xss the browser's files, for ssrf the listener's
hits (time, method, source address), otherwise a record of the cited exchanges
(method, path, params, body, identity, status, length, body hash, for a
redirect the host it leads to, for a traversal whether the marker was read; no
response body, no headers), redacted of credential values and written
owner-only under evidence/.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from ..planning import evidence_id
from ..verification_context import planned_route
from ..verify.probes import DEFAULT_FORMS, ProbeResult
from .experiments import (
    ObservationError,
    access_check,
    callback_injection_check,
    change_sender,
    complete_experiment_citations,
    experiment_groups,
    injection_proof,
    latest_plan,
    name_test_confidence,
    observe,
    plan_view,
    sent_in_code,
    sent_texts,
    token,
)
from .tools import _decoded

_REDIRECTS = (301, 302, 303, 307, 308)


def redirect_host(marker) -> str | None:
    """The host an open-redirect proof must lead to, or None without a marker."""
    return "".join(marker) + ".invalid" if marker and all(marker) else None


_UNNAMED = ("a cited step is a read the finding does not name; it prepares or observes and is no proof (VER-047): "
            "send the request on a route of this finding")


def _unnamed(step: dict) -> bool:
    """Whether a step is a read the finding does not name (VER-008, VER-047), which the controller marked in its
    recorded arguments. It prepares or observes and is never a proof, whatever its answer shows."""
    return bool((step.get("args") or {}).get("prerequisite"))


def _holding_experiment_steps(history: list[dict]):
    """The steps of the latest experiment the Verifier ran that reported the injection proof holds (VER-011), or
    None. Those are read controls the code generated and sent itself, so the verdict can rest on them even when
    the model cited nothing or the wrong steps."""
    for h in reversed(history):
        if h.get("tool") == "experiment" and isinstance(h.get("result"), dict):
            result = h["result"]
            if result.get("proof") == "holds" and isinstance(result.get("steps"), list):
                return [n for n in result["steps"] if isinstance(n, int)]
    return None


def _sent_steps(history: list[dict]):
    """The reads the Verifier sent for the governing access-control plan (VER-078), as its feedback step lists
    them, or None. The verdict rests on them whatever the model cited; they are re-checked like any citation."""
    start, _ = latest_plan(history)
    for h in reversed(history[start:] if start else []):
        result = h.get("result")
        if h.get("tool") == "experiment" and isinstance(result, dict) and result.get("plan_step") == start:
            steps = result.get("steps")
            return [n for n in steps if isinstance(n, int)] if isinstance(steps, list) and steps else None
    return None


def _xss_routes(ctx, history: list[dict]) -> list[str]:
    """The routes an XSS browser_check must sit on to count: the finding's variant routes and any request the
    code derived for it, narrowed to a declared plan path when the agent gave one (VER-043)."""
    variants = getattr(ctx.plan, "verification_context", {}).get("variants", [])
    routes = [v["request"]["path"] for v in variants if (v.get("request") or {}).get("path")]
    if not variants:
        # Deriving a write for stored XSS must not erase the assessed page used for readback.
        routes += [e.path for e in getattr(ctx.plan, "endpoints", ()) if e.method in ("GET", "PAGE")]
        # A write's recorded answer is rendered at its own route (VER-009). The controller lets a browser_check
        # navigate only to a route the finding names for GET, so on a write's route it can only render that answer.
        routes += [e.path for e in getattr(ctx.plan, "endpoints", ()) if e.method not in ("GET", "PAGE")]
    routes += [r["path"] for r in getattr(ctx, "derived_requests", [])]
    _, plan = latest_plan(history)
    if plan.get("path"):
        routes = [plan["path"]]
    return routes


def _xss_steps(ctx, history: list[dict]) -> tuple[list[int], bool]:
    """The browser_check steps that executed the marker in a verified context, on one of the finding's routes,
    and whether any step was left out by the echo guard: a step whose own URL carried the joined marker could be
    reading back what it just sent, and next to such a step so could one that loaded an answer holding the joined
    marker. Earlier unrelated history (plan hypotheses, read_source, stored writes elsewhere) does not bear on
    it. proof_ready and the _xss proof check share this selection, so they never disagree."""
    routes = _xss_routes(ctx, history)
    joined = "".join(getattr(ctx, "marker", None) or ())
    steps, echoed = [], []
    for n, h in enumerate(history, 1):
        result = h.get("result")
        if (h.get("tool") == "browser_check" and isinstance(result, dict) and not _unnamed(h)
                and result.get("executed") is True and result.get("context_verified") is True
                and (not routes or any(planned_route(rp, h.get("args", {}).get("path") or "") for rp in routes))):
            carried = joined and joined in _decoded(h.get("args", {}).get("path") or "")
            (echoed if carried else steps).append(n)
    if echoed:
        steps = [n for n in steps if not history[n - 1]["result"].get("joined_in_answer")]
    return steps, bool(echoed)


def proof_ready(ctx, history: list[dict]):
    """The recorded steps that already meet this finding's class proof through a signal the code sets itself —
    an executed XSS marker on the finding's route, an SSRF callback hit, an open redirect to the marker host, a
    path-traversal marker read — for the agent's next step, or None. Pure: it selects nothing the model merely
    asserts, and proof.py re-checks every cited step before a confirmed verdict stands (VER-009 to VER-013).
    Injection readiness is reported by the experiment feedback."""
    cls = getattr(ctx.plan, "cls", None)
    if cls == "xss":
        steps, _ = _xss_steps(ctx, history)
    elif cls == "ssrf":
        steps = [n for n, h in enumerate(history, 1)
                 if h.get("tool") == "http_request" and not _unnamed(h)
                 and (h.get("result") or {}).get("callback_hit") is True]
    elif cls == "open-redirect":
        host = redirect_host(getattr(ctx, "marker", None))
        steps = [n for n, h in enumerate(history, 1)
                 if h.get("tool") == "http_request" and not _unnamed(h)
                 and (h.get("result") or {}).get("status") in _REDIRECTS
                 and host is not None and _location_host(ctx, (h.get("result") or {}).get("location")) == host]
    elif cls == "path-traversal" and not any(
            r["finding_id"] == ctx.plan.id for r in (getattr(ctx, "scope", None) or {}).get("archive_checks", [])):
        steps = [n for n, h in enumerate(history, 1)
                 if h.get("tool") == "http_request" and not _unnamed(h)
                 and (h.get("result") or {}).get("marker_read") is True]
    else:
        return None
    return sorted(steps) or None


def check_proof(ctx, history: list[dict], result: ProbeResult, cited) -> ProbeResult:
    """`result` if it is not confirmed or its proof holds, else an inconclusive result with the reason."""
    if result.verdict not in ("confirmed", "shown-without-exploit", "not-reproducible", "blocked-by-control"):
        return result
    if getattr(ctx.plan, "cls", None) == "injection":
        cited = complete_experiment_citations(history, cited if cited is not None else [])
    if result.verdict in ("not-reproducible", "blocked-by-control"):
        return _negative(ctx, plan_view(history, cited), result, cited)
    if result.verdict == "shown-without-exploit" and getattr(ctx.plan, "cls", None) != "injection":
        return _downgrade(result, "no indirect proof exists for this class; only code evaluation has one, the name "
                          "test (VER-066)")
    # The plan guides the agent; an assumption it still lists as missing blocks nothing once the class's proof
    # below holds, and steps sent before the latest plan count when they meet it (VER-043). Cited steps are
    # checked against the plan that governed them, not one accepted after them (plan_view).
    cls = getattr(ctx.plan, "cls", None)
    if cls == "session":
        from .session_proof import session_check

        view = plan_view(history, cited)
        error = session_check(ctx, view, cited)
        if error:
            return _downgrade(result, error)
        observations = [o for n in cited or [] for o in view[n - 1].get("result", {}).get("login_observations", [])]
        if observations:
            result.evidence = _write_record(ctx, "cookie_observations", observations)
        result = _checked(result, view, cited, ctx)
        if observations:
            result.proof["cookie_observations"] = observations
        return result

    if cls == "xss":
        executed = [
            n
            for n, h in enumerate(history, 1)
            if h.get("tool") == "browser_check" and h.get("result", {}).get("executed") is True
        ]
        return _checked(_xss(ctx, history, result), history, executed, ctx)
    if cls == "ssrf":
        hits = [
            n
            for n, h in enumerate(history, 1)
            if h.get("tool") == "http_request" and h.get("result", {}).get("callback_hit") is True
        ]
        return _checked(_ssrf(ctx, result, history), history, hits, ctx)
    if cls == "path-traversal" and any(
        r["finding_id"] == ctx.plan.id for r in (getattr(ctx, "scope", None) or {}).get("archive_checks", [])
    ):
        proof = getattr(ctx, "archive_proof", None)
        selected = [n for n in cited or [] if type(n) is int and 1 <= n <= len(history)
                    and history[n - 1].get("tool") == "archive_probe"
                    and history[n - 1].get("result") == proof]
        if not proof or not proof.get("escaped_marker") or not selected:
            return _downgrade(result, "archive traversal needs a fresh escaped-marker readback after its upload")
        result = _checked(result, history, selected, ctx)
        result.proof["archive"] = proof
        result.proof["form"] = "archive-marker"
        return result
    if cls == "injection" and latest_plan(plan_view(history, cited))[1].get("oob_template"):
        view = plan_view(history, cited)
        exchanges, problem = _cited_exchanges(ctx, view, cited, 2)
        if problem is None:
            problem = callback_injection_check(ctx, view, cited)
        if problem is not None:
            return _downgrade(result, problem)
        result.evidence = _write_record(ctx, "exchanges", exchanges)
        return _checked(result, view, cited, ctx)
    if cls == "injection":
        # The auth-artifact form for a login bypass (VER-049), otherwise the response-field or timing form
        # (VER-011). Steps chosen by code (VER-043): when the cited steps do not carry the proof but the latest
        # experiment the Verifier ran reported it holds, check and record those steps instead. XSS and SSRF
        # already work this way; the code never confirms on steps it has not re-checked here.
        effective = cited if isinstance(cited, list) else []
        if injection_proof(ctx, plan_view(history, effective), effective):
            holding = _holding_experiment_steps(history)
            if holding and injection_proof(ctx, plan_view(history, holding), holding) is None:
                effective = holding
        view = plan_view(history, effective)
        exchanges, problem = _cited_exchanges(ctx, view, effective, 2)
        if problem is None:
            problem = injection_proof(ctx, view, effective)
        if problem is not None:
            return _downgrade(result, problem)
        result.evidence = _write_record(ctx, "exchanges", exchanges)
        # VER-066: the form that holds decides the level. The name test shows the weakness without an exploit and
        # never confirms; every other form confirms.
        result.verdict = "shown-without-exploit" if latest_plan(view)[1].get("name_set") else "confirmed"
        return _checked(result, view, effective, ctx)
    check, minimum = {
        "access-control": (None, 2),
        "open-redirect": (_redirect, 1),
        "path-traversal": (_traversal, 1),
    }.get(cls, (None, 0))
    if check is None and cls != "access-control":
        return _downgrade(result, f"there is no proof check for class {cls!r}")
    if cls == "access-control" and sent_in_code(latest_plan(plan_view(history, cited))[1]):
        # VER-057, VER-078: the Verifier sent the comparison, so its reads stand in for a citation that does not
        # hold; they are re-checked below, and a comparison they do not meet gives its own reason.
        sent = _sent_steps(plan_view(history, cited)) or _holding_experiment_steps(history)
        if sent and (not isinstance(cited, list)
                     or access_check(ctx, plan_view(history, cited), cited) is not None):
            cited = sent
    view = plan_view(history, cited)
    exchanges, problem = _cited_exchanges(ctx, view, cited, minimum)
    if problem is None:
        if cls == "access-control":
            problem = access_check(ctx, view, cited)
        else:
            problem = check(ctx, exchanges)
    if problem is not None:
        return _downgrade(result, problem)
    result.evidence = _write_record(ctx, "exchanges", exchanges)
    result = _checked(result, view, cited, ctx)
    from .access_policy import require_restriction

    return require_restriction(ctx, view, cited, result)


def retain_login_observations(ctx, history, result):
    """Keep value-free issuance evidence even when missing or conflicting attributes leave no verdict."""
    observations = {o["observation_id"]: o for h in history if h.get("tool") == "plan_test"
                    for o in h.get("result", {}).get("login_observations", [])}
    if observations and not (result.proof or {}).get("cookie_observations"):
        items = list(observations.values())
        result.evidence = [*result.evidence, *_write_record(ctx, "cookie_observations", items)]
        result.proof = {"checked": False, **(result.proof or {}), "cookie_observations": items}
    if observations:
        result.identities_used = sorted(set(result.identities_used) | {o["role"] for o in observations.values()})


def proof_form(cls, plan) -> str | None:
    """The proof form a confirmation of class `cls` rests on under `plan`, a key of PROOF_FORMS (verify/probes.py),
    so the console and report say what this form showed rather than what the class usually shows."""
    forms = {"injection": (("name_set", "name-error"), ("oob_template", "out-of-band"),
                           ("auth_artifact", "auth-resource"), ("error_set", "engine-error"),
                           ("markers", "returned-marker"), ("expression_template", "computed-expression")),
             "access-control": (("signed_in", "comparison-without-credentials"), ("change", "record-change"),
                                ("owner", "record-marker"), ("existing", "named-record"),
                                ("reference", "privileged-comparison"))}
    return next((form for key, form in forms.get(cls, ()) if plan.get(key)), DEFAULT_FORMS.get(cls or ""))


def _checked(result, history, cited, ctx=None):
    if result.verdict not in ("confirmed", "shown-without-exploit", "not-reproducible", "blocked-by-control"):
        return result
    _, plan = latest_plan(history)
    own = plan.get("kind") == "access-control" and (plan.get("owner") or plan.get("reference") or plan.get("existing")
                                                    or plan.get("signed_in") or plan.get("exposure"))
    result.confidence = (
        "high" if result.verdict == "confirmed" and plan.get("kind") not in ("boolean", "timing") and not own
        else "medium"
    )
    if result.verdict == "shown-without-exploit":
        result.confidence = name_test_confidence(
            [history[n - 1].get("result") or {} for n in cited or []
             if str(history[n - 1].get("control") or "").startswith("unknown name")])
    events = {k: v for k, v in (result.proof or {}).items() if k in ("executed", "callback_hit")}
    scope = "cited requests only"
    if plan.get("change"):
        writer = "a request without a login" if change_sender(history, plan) == "" else "another account"
        scope = (f"cited requests only, on a resource {plan['owner']} created and {writer} wrote to; the "
                 "record with the markers stays on the target")
        events["marker"] = "".join(getattr(ctx, "marker", None) or ())
        events["second_marker"] = plan.get("second_marker")
    elif plan.get("owner"):
        scope = (f"cited requests only, on a resource {plan['owner']} created; the record with the marker stays "
                 "on the target")
        events["marker"] = "".join(getattr(ctx, "marker", None) or ())
    elif plan.get("existing"):
        scope = f"cited requests only, on a record {plan['existing']} already had; nothing was created"
    elif plan.get("reference") or plan.get("signed_in"):
        scope = "cited requests only; the access comparison and its expected restriction are recorded separately"
    if ctx is not None and getattr(ctx.plan, "cls", None) == "access-control":
        from .access_observation import selected_observation

        selected = selected_observation(ctx, plan.get("path"), plan.get("method", "GET"))
        if selected:
            events["access_observation"] = selected
    result.proof = {
        **events,
        "checked": True,
        "contract": 3,
        "steps": cited or [],
        "kind": plan.get("kind", "marker"),
        "form": ("record-change-without-login" if change_sender(history, plan) == "" else
                 proof_form(getattr(getattr(ctx, "plan", None), "cls", None), plan)),
        "tested_path": plan.get("path"),
        "variant": plan.get("variant"),
        "hypothesis": plan.get("hypothesis"),
        "observation_pointer": plan.get("pointer"),
        **({"observation_text": plan["text"]} if plan.get("text") else {}),     # VER-055
        "scope": scope,
    }
    if plan.get("exposure"):
        result.proof["form"] = "declared-exposure"
    if plan.get("existing") and getattr(ctx, "existing_form", None):
        result.proof["form"] = ctx.existing_form          # VER-067: by the user name or the collection's list
    elif events.get("access_observation"):
        result.proof["form"] = "selected-access"
    result.identities_used = sorted(
        {
            h.get("args", {}).get("role") or "anonymous"
            for h in history
            if h.get("tool") in ("http_request", "browser_check", "archive_probe")
        }
    )
    return result


def _negative(ctx, history, result, cited):
    answered = [
        h
        for h in history
        if h.get("tool") in ("http_request", "browser_check", "archive_probe")
        and type(h.get("result", {}).get("status")) is int
    ]
    if ctx.plan.cls == "session":
        answered += [h for h in history if h.get("tool") == "plan_test"
                     and h.get("result", {}).get("login_observations")]
    if not answered:
        return ProbeResult(
            verdict="not-attempted",
            confidence="low",
            rationale="no answered target request supports the proposed verdict",
        )
    if ctx.plan.cls == "access-control" and sent_in_code(latest_plan(history)[1]):
        # VER-078: as for a confirmation, the reads the Verifier sent stand in for a citation that does not hold.
        sent = _sent_steps(history)
        if sent and (not isinstance(cited, list) or access_check(
                ctx, history, cited, negative=True, blocked=result.verdict == "blocked-by-control") is not None):
            cited = sent
    if (
        not isinstance(cited, list)
        or not cited
        or any(type(n) is not int or not 1 <= n <= len(history) for n in cited)
        or len(cited) != len(set(cited))
    ):
        return _downgrade(result, "cite distinct executed attempts for a negative verdict")
    selected = [history[n - 1] for n in cited]
    if ctx.plan.cls == "session":
        from .session_proof import session_check

        error = session_check(ctx, history, cited, negative=True)
        if error:
            return _downgrade(result, error)
        observations = [o for n in cited for o in history[n - 1].get("result", {}).get("login_observations", [])]
        if observations:
            result.evidence = _write_record(ctx, "cookie_observations", observations)
        result = _checked(result, history, cited, ctx)
        if observations:
            result.proof["cookie_observations"] = observations
        return result
    if ctx.plan.cls == "xss" and result.verdict == "not-reproducible":
        marker = getattr(ctx, "marker", None) or ()
        if all(
            h.get("tool") == "browser_check"
            and h.get("result", {}).get("executed") is False
            and type(h["result"].get("status")) is int
            and 200 <= h["result"]["status"] < 300
            and marker
            and all(part in _decoded(h.get("args", {}).get("path", "")) for part in marker)
            and not h["result"].get("error")
            and not h["result"].get("blocked")
            for h in selected
        ):
            return _checked(result, history, cited)
        return _downgrade(result, "the browser did not complete an unblocked execution attempt")
    if ctx.plan.cls == "injection":
        return _injection_negative(ctx, history, result, cited)
    start, plan = latest_plan(history)
    if not start or len(cited) < 2:
        return _downgrade(result, "declare a hypothesis and cite a reference plus a fresh test attempt")
    if early := sorted(n for n in cited if n <= start):
        # The plan that governs the citations is the last one before the last cited step (plan_view).
        return _downgrade(result, f"step {early[0]} precedes the plan in step {start} that governs the cited "
                                  "steps; cite a reference plus a fresh test attempt of one experiment, sent after "
                                  f"its plan: {_answered_steps(history, after_plan=True)}")
    # An own-resource proof also cites the owner's write, and its plan path may hold a placeholder: access_check
    # matches those paths itself.
    own = ctx.plan.cls == "access-control" and (plan.get("owner") or plan.get("reference") or plan.get("existing")
                                               or plan.get("signed_in") or plan.get("exposure"))
    stray = next((n for n, h in zip(cited, selected, strict=False) if (
        h.get("tool") != "http_request"
        or (not own and not planned_route(plan.get("path") or "", h.get("args", {}).get("path") or ""))
        or type(h.get("result", {}).get("status")) is not int)), None)
    if stray is not None:
        # VER-043: name the step and what to cite instead, as the injection check does.
        return _downgrade(result, f"negative proof must contain answered requests to the planned target; step {stray} "
                                  f"is not one: cite only {_answered_steps(history, after_plan=True)}")
    if ctx.plan.cls == "access-control":
        problem = access_check(ctx, history, cited, negative=True, blocked=result.verdict == "blocked-by-control")
        if problem:
            return _downgrade(result, problem)
    else:
        return _downgrade(
            result, "this class has no checked negative experiment; report the observations as inconclusive"
        )
    exchanges, error = _cited_exchanges(ctx, history, cited, 2)
    if error:
        return _downgrade(result, error)
    result.evidence = _write_record(ctx, "exchanges", exchanges)
    return _checked(result, history, cited, ctx)


_TEMPLATES = ("sql_template", "expression_template", "predicate_template", "operator_challenge",
              "js_predicate_template", "sql_marker")
_REJECTIONS = (400, 403, 406, 422)


def _injection_negative(ctx, history, result, cited):
    """VER-013, VER-011: an injection's negative verdict rests on experiments on one input in at least two
    declared contexts, each checked against its own plan: the baseline answers 2xx with the same content every
    time, and the true and false controls answer alike, so the injected condition decides nothing. They answer
    2xx alike for not-reproducible, with one repeatable rejection for blocked-by-control. A context is the
    declared template, or the control pair the agent chose. The proof names the contexts, and that a syntax
    error the target answers like an empty result is not excluded."""
    problem, contexts = _injection_negative_problem(ctx, history, result.verdict, cited)
    if problem:
        return _downgrade(result, problem)
    exchanges, error = _cited_exchanges(ctx, history, cited, 2)
    if error:
        return _downgrade(result, error)
    result.evidence = _write_record(ctx, "exchanges", exchanges)
    result = _checked(result, history, cited, ctx)
    named = "; ".join(f"step {s}: {str(c)[:80]}" for s, c in sorted(contexts.values(), key=lambda v: v[0]))
    result.proof["contexts"] = [{"plan_step": s, "context": c} for s, c in sorted(contexts.values(),
                                                                                    key=lambda v: v[0])]
    result.proof["scope"] = (f"cited requests only; the true and false controls answered alike in {len(contexts)} "
                             f"declared contexts ({named}); a syntax error the target answers like an empty result "
                             "is not excluded")
    return result


def _injection_negative_problem(ctx, history, verdict, cited) -> tuple[str | None, dict]:
    """The rule of `_injection_negative`, without writing evidence: the first condition the cited steps miss, or
    None, and the declared contexts (context token -> (plan step, context)) they cover."""
    experiments: dict[int, list[int]] = {}
    for n in sorted(cited):
        if history[n - 1].get("tool") != "http_request":
            return (f"step {n} is not an answered request; cite only the experiments' requests "
                    f"({_answered_steps(history, after_plan=True)})"), {}
        start, _ = latest_plan(history[:n - 1])
        if not start:
            return f"step {n} precedes every plan; cite the controls of declared experiments", {}
        experiments.setdefault(start, []).append(n)
    inputs, contexts = set(), {}
    for start, steps in experiments.items():
        problem, entry = _negative_experiment(ctx, history, start, steps, verdict)
        if problem:
            return problem, {}
        inputs.add(entry["input"])
        contexts.setdefault(entry["context"], (start, entry["label"]))
    if len(inputs) != 1:
        return "cite experiments on one input; each input needs its own negative result", {}
    if len(contexts) < 2:
        return ("a negative verdict needs true and false controls that answer alike in at least two declared "
                "contexts on the same input, such as a numeric and a quoted one; declare another plan for the "
                "second, another template or your own positive and negative values, and cite both experiments"), {}
    return None, contexts


def _negative_experiment(ctx, history, start, steps, verdict) -> tuple[str | None, dict]:
    """One experiment of an injection's negative verdict, the controls `steps` of the plan at `start`: the
    condition it misses, or None and its input, context token and context label."""
    plan, groups, error = experiment_groups(plan_view(history, steps), steps, getattr(ctx, "accepted_plans", None))
    if plan.get("error_probe"):
        # VER-053/VER-054: the engine-error probe triages reachability; a probe that raised no engine error is
        # not a checked negative, so a negative verdict rests on boolean experiments instead.
        return ("the engine-error probe has no checked negative form; cite boolean experiments for a negative "
                "verdict"), {}
    if plan.get("name_set"):
        # VER-066: an evaluator that answers every name alike may still evaluate; no negative form either.
        return "the name test has no checked negative form; cite boolean experiments for a negative verdict", {}
    if not error and plan.get("kind") != "boolean":
        return (f"the experiment of step {start} has no true and false controls; a negative verdict cites boolean "
                "experiments"), {}
    if error or len(groups.get("baseline") or []) < 2 or any(len(g) < 2 for g in groups.values()):
        return error or "repeat the baseline and each control before drawing a negative conclusion", {}
    problem = _no_split(ctx, plan, groups, verdict)
    if problem:
        return f"{problem} (experiment of step {start})", {}
    declared = next((plan[k] for k in _TEMPLATES if plan.get(k)), None)
    context = token(declared) if declared is not None else token([plan.get("positive"), plan.get("negative")])
    return None, {"input": token([plan.get("path"), plan.get("method", "GET"), plan.get("input_location"),
                                  plan.get("input_name")]),
                  "context": context,
                  "label": declared if declared is not None else f"{plan.get('positive')} / {plan.get('negative')}"}


def negative_ready(ctx, history, current=None) -> dict | None:
    """VER-043, VER-013: the steps that already meet an injection's negative verdict, so the agent is told which to
    cite, as a confirmation's are (proof_ready). Pure: it sets no verdict and writes no evidence; the cited steps
    are checked again when the verdict comes. Candidates are the controls of every completed experiment, and
    `current` (plan step, control steps) for the one whose feedback is being built; an experiment that misses the
    rule is left out, as the agent may leave it out, and the rest must meet it as a whole. Not-reproducible is
    tried before blocked-by-control. None when no choice of the recorded experiments meets it."""
    from .experiments import experiment_steps

    runs = {n: experiment_steps(history, n) for n, h in enumerate(history, 1)
            if h.get("tool") == "plan_test" and (h.get("result") or {}).get("accepted") is True}
    if current is not None:
        runs[current[0]] = sorted(current[1])
    runs = {n: steps for n, steps in runs.items() if steps}
    for verdict in ("not-reproducible", "blocked-by-control"):
        by_input: dict[str, list[int]] = {}
        for start, steps in sorted(runs.items()):
            try:
                problem, entry = _negative_experiment(ctx, history, start, steps, verdict)
            except (KeyError, TypeError, ValueError):
                continue
            if not problem:
                by_input.setdefault(entry["input"], []).extend(steps)
        for steps in by_input.values():
            cited = sorted(steps)
            if _injection_negative_problem(ctx, history, verdict, cited)[0] is None:
                return {"verdict": verdict, "steps": cited,
                        "next": f"these steps already meet a {verdict} verdict: to submit it, cite exactly them in "
                                "proof_steps; another experiment is needed only to confirm"}
    return None


def _no_split(ctx, plan, groups, verdict) -> str | None:
    """One experiment of an injection's negative verdict (VER-013): the baseline answers 2xx with the same
    content each time, and every control answers alike: 2xx with one observation, not merely the sent value
    echoed, for not-reproducible; one repeatable rejection for blocked-by-control."""
    baseline = groups["baseline"]
    tests = [(n, r) for k, g in groups.items() if k != "baseline" for n, r in g]
    statuses = [r["status"] for _, r in baseline]
    if not tests or len(set(statuses)) != 1 or not 200 <= statuses[0] < 300:
        return "the baseline does not answer 2xx the same way each time"
    try:
        values = [observe(ctx, n, plan) for n, _ in baseline]
    except ObservationError as exc:
        return str(exc)
    except (KeyError, IndexError):
        return "the selected JSON field is absent in a baseline answer; correct it with revise_observation"
    except (ValueError, TypeError, RecursionError):
        return "the planned response observation cannot be compared"
    if len({token(v) for v in values}) != 1 or values[0] in (None, "", [], {}):
        return "the baseline does not answer with the same content each time"
    if plan.get("text"):
        # VER-055: the text must show a result, not the page: in every baseline answer, in no control answer, and
        # not part of a sent value.
        if any(plan["text"] in sent for sent in sent_texts(plan)):
            return "the selected text is part of a sent value"
        if values[0] is not True:
            return "the selected text is missing from the baseline's answer; choose a text its result shows"
    answers = [r["status"] for _, r in tests]
    if verdict == "blocked-by-control":
        if len(set(answers)) != 1 or answers[0] not in _REJECTIONS:
            return "no repeatable target rejection contrasts with a working reference"
        return None
    if len(set(answers)) != 1 or not 200 <= answers[0] < 300:
        return "the true and false controls do not answer 2xx alike"
    try:
        values = [observe(ctx, n, plan) for n, _ in tests]
    except ObservationError as exc:
        return str(exc)
    except (KeyError, IndexError):
        return "the selected JSON field is absent in a control answer; correct it with revise_observation"
    except (ValueError, TypeError, RecursionError):
        return "the planned response observation cannot be compared"
    if len({token(v) for v in values}) != 1:
        return "the true and false controls answer differently, so this is no negative result"
    if plan.get("text") and values[0] is not False:
        return ("the selected text appears in the controls' answers too, so it shows the page rather than a result "
                "(VER-055)")
    if any(str(plan[k]) in token(v) for k in ("positive", "negative") if plan.get(k) for v in values):
        return "the controls' answer carries the sent value"
    return None


def _downgrade(result: ProbeResult, reason: str, label: str = "indicative, not proven") -> ProbeResult:
    return ProbeResult(
        verdict="inconclusive",
        confidence="low",
        identities_used=result.identities_used,
        # The verdict the check refused, so the report does not call a refused negative verdict a confirmation.
        proof={"checked": False, "contract": 3, "missing": [reason], "claimed": result.verdict},
        observations=result.observations,
        rationale=f"{label}: {reason}. Agent's claim: {result.rationale or ''}".strip(),
    )


def _xss(ctx, history: list[dict], result: ProbeResult) -> ProbeResult:
    # No execution plan is required (VER-043). The probe is pinned to one variant (planning.expand_variants);
    # that variant's request route, and any request the code derived for this finding, decide which
    # browser_check counts, so the per-variant discipline the old plan provided is kept without the plan. If
    # the agent did declare a plan with a path, it narrows to that path (_xss_routes, shared with proof_ready).
    routes = _xss_routes(ctx, history)
    steps, echoed = _xss_steps(ctx, history)
    if not steps and not echoed:
        where = f" on the finding's route {routes[0]}" if routes else ""
        # VER-009: no execution, but a browser_check on the route may still have seen the marker break out of its
        # HTML context — a stronger indicative signal than plain reflection, still not a confirmation.
        broke = any(
            h.get("tool") == "browser_check" and not _unnamed(h)
            and (not routes or any(planned_route(rp, h.get("args", {}).get("path") or "") for rp in routes))
            and isinstance(h.get("result"), dict)
            and h["result"].get("markup_break") is True
            for h in history
        )
        if broke:
            return _downgrade(result, "the marker broke out of its HTML context but did not execute" + where,
                              "indicative: breaks HTML context")
        return _downgrade(result, "no browser_check saw the marker execute" + where, "indicative, not executed")
    if not steps:
        return _downgrade(
            result,
            "a request carried the already joined marker, so the dialog may be an echo, not executed script",
            "indicative, not executed",
        )
    result.evidence = [e for p in (history[n - 1]["result"] for n in steps) for e in p.get("evidence") or []]
    result.proof = {"executed": True}
    return result


def _location_host(ctx, location) -> str | None:
    """The host a redirect's Location leads to, resolved against the target as a browser would."""
    if not isinstance(location, str):
        return None
    try:
        host = urlsplit(urljoin(getattr(ctx, "target_base", None) or "", location)).hostname
    except ValueError:
        return None
    return host.rstrip(".") if host else None


def _answered_steps(history: list[dict], *, after_plan: bool = False) -> str:
    """The answered requests a verdict can cite, such as `steps 4-13, 19-28`, so a rejected citation names what
    to cite instead (VER-043); with `after_plan` only those sent after an accepted test plan."""
    steps = [n for n, h in enumerate(history, 1)
             if h.get("tool") == "http_request" and type((h.get("result") or {}).get("status")) is int
             and (not after_plan or latest_plan(history[:n - 1])[0])]
    spans = []
    for n in steps:
        if spans and spans[-1][1] == n - 1:
            spans[-1][1] = n
        else:
            spans.append([n, n])
    return "steps " + ", ".join(f"{a}-{b}" if a < b else str(a) for a, b in spans) if spans else "none yet"


def _cited_exchanges(ctx, history: list[dict], cited, minimum: int) -> tuple[list[dict], str | None]:
    if not isinstance(cited, list) or len(cited) < minimum:
        steps = "two steps" if minimum == 2 else "one step"
        return [], f"a confirmed verdict must cite at least {steps} in proof_steps"
    if any(type(n) is not int for n in cited) or len(cited) != len(set(cited)):
        return [], "proof steps must be distinct integer request ids"
    exchanges = []
    comparison_groups = {}
    for n in cited:
        if type(n) is not int or not 1 <= n <= len(history):
            return [], f"proof step {n!r} does not exist"
        step = history[n - 1]
        res, args = step.get("result") or {}, step.get("args") or {}
        if step.get("tool") != "http_request" or not isinstance(res.get("status"), int):
            return [], f"proof step {n} is not an answered http_request; the answered requests are " + (
                _answered_steps(history))
        exchange = {
            "step": n, "method": str(args.get("method") or "GET").upper(), "path": args.get("path"),
            "params": args.get("params") or {}, "json": args.get("json"), "form": args.get("form"),
            "role": args.get("role"), **({"unnamed": True} if _unnamed(step) else {}),
            "status": res["status"], "length": res.get("length"), "body_sha256": res.get("body_sha256"),
        }
        if args.get("comparison") and step.get("experiment") is True:
            # Retain equality evidence without storing withheld bodies or disclosing their keyed digests.
            response = getattr(ctx, "responses", {}).get(n, {})
            digest = response.get("digest") if response.get("complete") else None
            group = comparison_groups.setdefault(digest, len(comparison_groups) + 1) if digest else None
            exchange.update(comparison_body_group=group, body_withheld=bool(res.get("body_withheld")))
        response = getattr(ctx, "responses", {}).get(n, {})
        if response.get("access_observation"):
            exchange["access_observation"] = response["access_observation"]
        if "exposure_match" in response:
            exchange["exposure_match"] = response["exposure_match"]
        if "location" in res:
            exchange["location_host"] = _location_host(ctx, res["location"])
        if "auth_access" in res:
            exchange["auth_access"] = res["auth_access"]
        if "marker_read" in res:
            exchange["marker_read"] = res["marker_read"] is True
        if isinstance(res.get("elapsed_ms"), int) and not isinstance(res["elapsed_ms"], bool):
            exchange["elapsed_ms"] = res["elapsed_ms"]
        exchanges.append(exchange)
    return exchanges, None


def _redirect(ctx, exchanges: list[dict]) -> str | None:
    host = redirect_host(getattr(ctx, "marker", None))
    if host is None:
        return "this run has no redirect marker for the finding"
    if any(e["status"] in _REDIRECTS and e.get("location_host") == host and not e.get("unnamed")
           for e in exchanges):
        return None
    if any(e.get("unnamed") for e in exchanges):
        return _UNNAMED
    return f"no cited step was answered with a redirect (301, 302, 303, 307, 308) to {host}"


def _traversal(ctx, exchanges: list[dict]) -> str | None:
    content = ((getattr(ctx, "scope", None) or {}).get("marker_file") or {}).get("content")
    if not content:
        return "the scope names no marker file to read"
    for e in exchanges:
        sent = json.dumps([e["path"], e["params"], e["json"], e.get("form")], default=str)
        if e.get("marker_read") and content not in sent and not e.get("unnamed"):   # an echo is not a read
            return None
    if any(e.get("unnamed") for e in exchanges):
        return _UNNAMED
    return "no cited step returned the content of the scope's marker file"


def _ssrf(ctx, result: ProbeResult, history=None) -> ProbeResult:
    listener, marker = getattr(ctx, "listener", None), "".join(getattr(ctx, "marker", None) or ())
    if listener is None or not marker:
        return _downgrade(result, "this run has no callback listener for the finding")
    attempts = {
        h.get("result", {}).get("callback_attempt")
        for h in history or []
        if h.get("tool") == "http_request" and not _unnamed(h) and h.get("result", {}).get("callback_hit") is True
    }
    hits = [hit for attempt in attempts for hit in getattr(ctx, "callback_records", {}).get(attempt, [])]
    if not hits:
        return _downgrade(result, "no callback was recorded within the observation window of a cited attempt")
    if not (getattr(ctx, "scope", {}) or {}).get("callback", {}).get("expect_rejected"):
        return _downgrade(result, "callback retrieval was observed; the operator has not declared it forbidden")
    result.evidence = _write_record(ctx, "callback_hits", hits, kind="callback")
    result.proof = {"callback_hit": True}
    result.observations.append(
        "Only the controlled callback retrieval was observed; other internal reachability is unproven."
    )
    return result


def _write_record(ctx, key: str, items: list[dict], kind: str = "exchange") -> list[dict]:
    """`items` as an owner-only evidence file; [] when the run has no evidence directory."""
    directory = getattr(ctx, "evidence_dir", None)
    if directory is None:
        return []
    record = {
        "finding_id": ctx.plan.id,
        "class": ctx.plan.cls,
        key: items,
        "captured": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    if ctx.sessions is not None:
        record = ctx.sessions.redact(record)
    directory = Path(directory)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = directory / f"{re.sub(r'[^A-Za-z0-9_.-]', '_', evidence_id(ctx.plan))}-{key.replace('_', '-')}.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(record, indent=2, default=str))
    path.chmod(0o600)  # also when an earlier run left the file with wider rights
    return [
        {
            "kind": kind,
            "path": f"evidence/{path.name}",
            "redacted": True,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }
    ]
