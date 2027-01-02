# Analysis: a matchable record for the NoSQL boolean split (cause 1, 2026-12-22)

This continues the improvement-log entry "Why the NoSQL injection findings do not confirm" (Open problems, 2026-12-22) and the free-reads handover. The $where engine-error form (cause 2) is built and measured (run 51145322239); this document is the design question the handover left open as cause 1, written before any code so the maintainer can decide the requirement. Following the agent-latitude feedback, every option here widens an evidence path or supplies data the Verifier already governs, not a new refusal.

## The problem, from the runs

A NoSQL boolean proof (VER-011) splits the recorded answers into a true and a false class joined with `&&` to a baseline that finds a record: the true predicate repeats the baseline's record, the false one suppresses it. Where the baseline matches no record, both classes answer alike and nothing confirms. Measured for the two most-repeated unconfirmed NoSQL findings:

- `trackOrder.ts:18` (`$where`, GET /rest/track-order/:id). The predicate is `this.orderId === '<id>'`, so the baseline must be a real order id the identity can read. In the measuring run (51145322239) the agent found one (an order readable by admin-1) and T-042 confirmed through the boolean predicate form. It did not confirm in earlier runs where it used no real order id. So the record is discoverable when an order exists and is readable; the path is not reliable, not a missing mechanism.
- `likeProductReviews.ts:25` (operator injection, POST /rest/products/reviews). The review id is discoverable, but the "like" action is single-use per identity: the handler answers 403 "already liked" on a repeat and 404 on an unknown review. The boolean proof repeats baseline, true and false controls at least twice (VER-011), and each control is a like, so the second control hits the guard. T-097 stayed inconclusive for this reason, not for a missing record.

## What the Verifier already provides

VER-008 already covers the matchable-record case for injection, and the code implements part of it:

- An injection proof whose baseline must match a stored record may create the test's own marked record first, one creating POST per finding, derived from the source even when it is declared outside the finding's file (`OWN_RECORD_CLASSES` includes `injection`, `derivation.py`). The agent may also read an existing readable record's id as a prerequisite (VER-047).
- Where an experiment's controls all answer alike because the baseline matched no record, the feedback says so and names the two ways on: a baseline that is the id of a record a test identity may read, or the test's own record created first.

So the common case is handled, and the measured T-042 confirmation shows it. The gap is two cases the single own-record POST and a one-shot read do not reach.

## The two remaining cases

### A. A record that needs a multi-step create

An order (`trackOrder`) is not created by one POST; it needs a basket and a checkout flow. The one-POST own-record create of VER-008 cannot build it, so when no readable order exists the baseline has nothing to match. Options:

- A1. Rely on discovery of an existing readable record, as today. It worked for T-042 when an order existed. No change; the limit is that it depends on the target's state and the identity's reach, and the finding stays inconclusive otherwise, with the feedback already naming the missing record.
- A2. Let the agent perform the record's own multi-step create through its normal derived writes (more than one write for the one test record). This touches VER-008's "one creating request per finding" and sends more state-changing requests, so it needs a requirement and new VER-014 bookkeeping for several own-record writes. Larger and more invasive; recommended only if several findings need it, which the runs do not yet show.

### B. A single-use write action (the like endpoint)

The boolean proof's repeated identical controls clash with an action the target allows once per identity. This is not a matchable-record problem; the engine-error form does not reach it either (operator injection, not a `$where` string splice, so the probe correctly raised no error in run 51145322239). Options:

- B1. A fresh target record per control (a new review per like), so each control acts once. Creating reviews is itself a write and a review the account has not liked; it multiplies state and needs a requirement, and the review-create route must be derivable. Invasive.
- B2. A reduced-repetition proof for a declared single-use action: fewer than two repeats where the target refuses the repeat, with the refusal itself recorded. This changes the VER-011 repetition rule, a proof-rule change that needs the maintainer's explicit decision, and weakens the stability the repeats buy.
- B3. Leave single-use write-action injection out of scope and report it inconclusive with the reason, as today. The weakness is real but the Verifier's safe, repeatable proof does not fit a one-shot state change.

## Recommendation

The matchable-record mechanism is already in place for the case that occurs most (a discoverable readable record), and the measured T-042 confirmation is the evidence. The remaining cases are high effort and invasive relative to the few findings they unblock, and each changes a safety or proof rule:

1. Keep A1 and B3 as the default: discover an existing record where one exists, otherwise report inconclusive with the feedback that already names what is missing. No code, no requirement.
2. Do not build A2 or B1/B2 now. Revisit only if a second target shows several findings blocked for these reasons; measurement so far is one target.
3. The larger lever for the injection confirmation rate is not here but in the cases the runs actually stop on across targets; a second authorised target (injection-handover Next steps) would show whether A2 or B is worth the state and proof-rule cost.

Open for the maintainer: whether to accept 1 as the resting state for cause 1, or to commission a requirement for A2 or B. A request for either is not approval of its wording.
