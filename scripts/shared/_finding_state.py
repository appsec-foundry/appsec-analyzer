"""shared/_finding_state.py — the one authority for a finding's evidence state.

Every surface that asks "is this finding confirmed?", "was it refuted?",
"is it in the report?" or "may it count as evidence?" calls these predicates
instead of reading ``evidence_tier`` / ``evidence_check`` itself. Before this
module those rules were copied into a dozen readers and disagreed: Figure 2
and the team questions treated only verified evidence as confirmed, while the
summary count, the posture verdict and the severity companions also counted
unchecked findings.

Decision (operator, see ``docs/internal/decisions.md``): a finding is
*confirmed* only when its evidence was established — ``llm-verified``,
``absence-verified`` or ``verified-prior``. ``post-check``,
``pointer-resolved``, ``unchecked``, ``ambiguous`` and ``refuted`` are not
confirmed. Unconfirmed findings stay in the register; they are only not called
confirmed.

Field sources, newest first:

* ``evidence_basis``, written with ``evidence_check`` by every producer that
  sets a verdict (``record_evidence``): the evidence verifier, the
  deterministic line and absence checks, abuse-case promotion and the
  shallower-depth carry-forward; ``confirmed`` and ``in_report_scope`` when a
  producer states them;
* legacy fields (``evidence_tier``, ``evidence_check``) for runs, resumes,
  rerenders and baselines written before ``evidence_basis`` existed.

Legacy limitation: a legacy ``evidence_check: verified`` also covers pointers
the deterministic line check merely resolved, so the legacy fallback cannot
tell ``pointer-resolved`` from ``llm-verified`` and treats both as verified.
``evidence_basis`` separates them.

Deliberately not routed here:

* abuse-case step verdicts and boundary-leg verdicts (``render_abuse_cases``,
  ``triage_compute_ranking``, the abuse and boundary sections of
  ``compose_threat_model``) — they judge chain steps, not a finding's own
  evidence;
* checks that require a fresh verifier receipt for this run
  (``evidence_check == "verified"`` without ``verified-prior``:
  ``flow_route_auth``, ``qa_checks._is_verified_disabled_code_comment``,
  the exact-sink join in ``merge_threats``) — they need ``llm-verified`` once
  the finalize pass writes it;
* checks on one specific state (``carried-unverified-shallower-depth``,
  ``ambiguous`` review mitigations, the verifier guard, sampling, ordering,
  and the partner choice and ``ambiguous`` partner of ``merge_threats`` joining
  verification findings).
"""

from __future__ import annotations

CONFIRMED_BASES = frozenset({"llm-verified", "absence-verified", "verified-prior"})
DISCREDITED_BASES = frozenset({"refuted", "ambiguous"})
POST_CHECK_BASIS = "post-check"
PRIOR_BASIS = "verified-prior"
_LEGACY_CONFIRMED_CHECKS = frozenset({"verified", "verified-prior"})
_PRACTICE_TIER = "insecure-practice"


def _text(value: object) -> str:
    return value.strip().lower() if isinstance(value, str) else ""


def evidence_basis(threat: dict | None) -> str:
    """The finding's evidence basis: the finalized field, else the legacy check."""
    if not isinstance(threat, dict):
        return ""
    return _text(threat.get("evidence_basis")) or _text(threat.get("evidence_check"))


def record_evidence(threat: dict, check: str, basis: str | None = None) -> None:
    """Set a verdict and its basis together; the basis defaults to the check.

    ``verified`` is the only check with more than one basis, so every producer
    that sets it names how it was established.
    """
    threat["evidence_check"] = check
    threat["evidence_basis"] = basis or check


def basis_unstated(threat: dict | None) -> bool:
    """A verified verdict that does not say whether a verifier or a pointer made it."""
    if not isinstance(threat, dict):
        return False
    return not _text(threat.get("evidence_basis")) and _text(threat.get("evidence_check")) == "verified"


def is_refuted(threat: dict | None) -> bool:
    """Evidence verification refuted the finding; it leaves the delivered model."""
    return evidence_basis(threat) == "refuted"


def is_discredited(threat: dict | None) -> bool:
    """The finding's evidence was refuted or could not be established.

    Weaker than ``not is_confirmed``: an unchecked or practice-tier finding is
    not discredited. Used where a finding only has to be usable evidence, for
    example as a companion CWE that lifts a severity cap.
    """
    return evidence_basis(threat) in DISCREDITED_BASES


def evidence_established(threat: dict | None) -> bool:
    """The finding's evidence was established, whatever its exploitability tier."""
    if not isinstance(threat, dict):
        return False
    basis = _text(threat.get("evidence_basis"))
    if basis:
        return basis in CONFIRMED_BASES
    return _text(threat.get("evidence_check")) in _LEGACY_CONFIRMED_CHECKS


def is_confirmed(threat: dict | None) -> bool:
    """The finding is confirmed exploitable on established evidence."""
    if not isinstance(threat, dict):
        return False
    finalized = threat.get("confirmed")
    if isinstance(finalized, bool):
        return finalized
    if _text(threat.get("evidence_tier")) == _PRACTICE_TIER:
        return False
    return evidence_established(threat)


PROOF_NOT_REVIEWED = {
    "kind": "not-reviewed",
    "reason": "The evidence review did not record whether the source settles the complete attack path.",
}
CHECK_VERIFIED = "verified"
CHECK_CONDITIONAL = "verified-with-condition"
CHECK_WEAKNESS = "weakness-only"
CHECK_UNDECIDED = "not-decided"
CHECK_CONTRADICTED = "contradicted"
CODE_CHECKS = (CHECK_VERIFIED, CHECK_CONDITIONAL, CHECK_WEAKNESS, CHECK_UNDECIDED, CHECK_CONTRADICTED)
_PROOF_CONTRADICTED = {"kind": "other", "reason": "Verification evidenced a control at this location."}


def code_proof(threat: dict | None) -> dict | None:
    """Whether the code alone settles a confirmed finding, or which conditions stay open (REQ-008).

    ``None`` for a finding that is not confirmed. A finding without a record, such as one of an earlier
    assessment or one only an abuse-case step confirmed, is open: a missing statement is never proof.
    """
    if not isinstance(threat, dict) or not is_confirmed(threat) or is_review_contradicted(threat):
        return None
    recorded = threat.get("code_proof")
    proof = dict(recorded) if isinstance(recorded, dict) else {}
    settled = proof.get("status") == "settled" and bool(proof.get("evidence"))
    conditions = [row for row in proof.get("open_conditions") or [] if isinstance(row, dict)]
    if not settled and not conditions:
        conditions = [dict(PROOF_NOT_REVIEWED)]
    if threat.get("verification_contradicted") and _PROOF_CONTRADICTED not in conditions:
        conditions.append(dict(_PROOF_CONTRADICTED))
    proof["status"] = "open" if conditions else "settled"
    if conditions:
        proof["open_conditions"] = conditions
    return proof


def code_check(threat: dict | None) -> str | None:
    """The one result of checking a finding in the code (REQ-008, REQ-056), or ``None`` where no code was checked.

    ``verified``: access, effect and missing or ineffective protection are in the code. ``verified-with-condition``:
    the same, and something named in ``code_proof`` still decides. ``weakness-only``: the weakness is in the code,
    but no attack of its own. ``not-decided``: the code read so far does not decide it. ``contradicted``: the code
    speaks against it.
    """
    if not isinstance(threat, dict) or threat.get("source") in (
        "deployment-check",
        "dependency-check",
        "compromise-check",
        "secret-check",
    ):
        return None
    if is_review_contradicted(threat) or is_refuted(threat):
        return CHECK_CONTRADICTED
    if proof := code_proof(threat):
        return CHECK_VERIFIED if proof["status"] == "settled" else CHECK_CONDITIONAL
    return CHECK_WEAKNESS if evidence_established(threat) else CHECK_UNDECIDED


def is_carried_from_prior(threat: dict | None) -> bool:
    """The finding keeps the evidence verdict of an earlier assessment of the same source."""
    return evidence_basis(threat) == PRIOR_BASIS


def review_before_fix(threat: dict | None, open_decision: dict | None) -> bool:
    """The finding needs a manual review before its fix is scheduled: the
    architect reviewer left its assessment open and its evidence does not
    confirm it. ``open_decision`` is the finding's entry from
    ``analyzers.architect_review_runtime.open_decisions``."""
    return (
        isinstance(threat, dict)
        and bool(open_decision)
        and open_decision.get("assessment") == "unresolved"
        and not is_confirmed(threat)
    )


def is_review_contradicted(threat: dict | None) -> bool:
    """The evidence review refuted a finding that stays in the register (REQ-040, REQ-056).

    That holds for a finding that only verification reported and for one the
    review's second round refuted after the first had left it open. Both keep
    the review's reason, unlike a survey finding the first round refuted,
    because the review reads only bounded windows.
    """
    return isinstance(threat, dict) and bool(threat.get("evidence_review_contradicted"))


def reliability(threat: dict | None) -> str:
    """How sure the report is that the weakness is real: ``high``, ``medium`` or ``low`` (REQ-047).

    This says true or false positive and never touches the severity. High needs
    established evidence from both the survey and verification, which do not
    feed each other. Scanner hits are starting points for both, so a scanner
    beside one method is no second opinion. A post-check tests a fixed property,
    not the whole claim, so it reaches medium without confirming the finding.
    """
    if not isinstance(threat, dict) or is_review_contradicted(threat) or threat.get("verification_contradicted"):
        return "low"
    if threat.get("source") == "deployment-check":
        return "high"  # REQ-053: the recorded response shows it; no claim about the source needs a second method.
    if threat.get("source") == "secret-check":
        return "medium"  # REQ-062: the value is in the source; whether it still gives access is open.
    if threat.get("source") == "compromise-check":
        return "medium"  # REQ-058: the pattern is in the source, but it can have a legitimate reason.
    if threat.get("source") == "dependency-check":
        # REQ-057: the versions are in the source. A malware report can be wrong, or mean another package.
        return "medium" if threat.get("cwe") == "CWE-506" else "high"
    if evidence_basis(threat) == POST_CHECK_BASIS:
        return "medium"
    if not evidence_established(threat):
        return "low"
    methods = threat.get("found_by") or []
    return "high" if "survey" in methods and "verification" in methods else "medium"


def counts_toward_assessment(threat: dict | None) -> bool:
    """The finding may support the verdict, severity totals, weaknesses, and fixes (REQ-040)."""
    return in_report_scope(threat) and not is_review_contradicted(threat)


def raises_verdict(threat: dict | None) -> bool:
    """The finding may raise the verdict: it counts, and it is not in configuration
    that serves only local development (REQ-009, REQ-040).

    Outdated dependencies count as a finding but leave the verdict alone, because the check does not
    show that the application uses the vulnerable code; malware raises it (REQ-057). Signs of a compromise
    leave it alone too, because they ask for a check and prove nothing (REQ-058), and so do credentials that only
    fixed rules found, because nobody has checked what they give access to (REQ-062)."""
    if isinstance(threat, dict) and threat.get("source") in ("compromise-check", "secret-check"):
        return False
    if isinstance(threat, dict) and threat.get("source") == "dependency-check" and threat.get("cwe") != "CWE-506":
        return False
    return counts_toward_assessment(threat) and not (
        isinstance(threat, dict) and threat.get("development_only") is True
    )


def in_report_scope(threat: dict | None) -> bool:
    """The finding belongs to the delivered model (the finalized field, else not refuted)."""
    if not isinstance(threat, dict):
        return False
    finalized = threat.get("in_report_scope")
    if isinstance(finalized, bool):
        return finalized
    return not is_refuted(threat)
