# Handover: PoC — does pinning the model to claude-sonnet-5 improve results and cut cost? (2026-12-12)

This handover lets a fresh session run one clean A/B proof of concept and nothing else. Background is the
intrusive-run handover `juice-intrusive-handover-2026-12-12.md` (item 6, model refusals) and the measurements in
`inconclusive-findings-2026-12-10.md`. Read this file first; the A/B is self-contained.

**Status: run on 2026-12-12; result and recommendation (keep the default) under "Result".**

## Goal

Decide, with a measurement rather than an estimate, whether running the `claude` profile with
`--model claude-sonnet-5` instead of the default `claude-sonnet-5-5`:

1. **cuts cost**, and
2. **keeps or improves result quality** (confirmed findings),

on the Juice Shop target. Nothing else is in scope for this PoC: no cookie-session change, no new behaviour, no
code.

## Why we suspect it (evidence from the run of 2026-12-12 06:22, 30 findings)

The uploaded `verification.yaml` / `agent-log.jsonl` of that run (operator's machine; not in the repo) showed:

- `meta.model`: `claude-sonnet-5-5`, profile `claude`.
- **326 model calls, 293 of them fell back** to `claude-sonnet-5` with `refusal_category: cyber` — the primary model
  refused ~90 % of the intrusive planning prompts and the Claude CLI's own fallback answered. The Verifier only
  records this (VER-017); it does not choose the fallback.
- **Total cost ≈ $40.66** (sum of per-step `model[].usd`). The 293 fallback calls were **$39.43 (97 %)**; the 30
  calls the primary answered directly were **$1.23**.
- Per call: clean $0.041 vs fallback $0.135 (3.3×). Driver: the prompt cache is per model, so every switch to the
  fallback rebuilds the context (fallback ~19k cache-creation tokens/call vs ~8k for a clean call;
  run totals cache-creation 5.85M > cache-read 3.8M).
- Result: **0 confirmed of 30** (26 inconclusive, 4 not attempted). Many inconclusive rationales are
  tooling/model blockers (refused plans, budget exhausted), not security signal.
- The run was bounded by **time** (06:22–07:51, ~89 min, limit 5400 s; 5 findings `limits_hit: time`), not by the
  cost limit (that was 100 USD with raises 40→80→100, unspent beyond ~$40).

Hypothesis: `claude-sonnet-5` is already the model doing ~90 % of the work via fallback. Making it the primary
removes the refuse-then-fallback double path and the per-step cache rebuild, so cost should fall and the
refusal-driven agent errors should disappear. **Projection (to be confirmed, not a result): ~$40 → low-teens USD,
roughly 3×; fallbacks ~293 → ~0; confirmed count same or higher.**

## Guardrails (unchanged)

- This PoC **needs real model calls**, so it runs **on the operator's machine**, not from a cloud session. The cloud
  session has the `claude` binary but **no credential** (`ANTHROPIC_API_KEY` / `CLAUDE_CODE_OAUTH_TOKEN` unset) and
  the no-real-runs rule (AGENTS.md) applies regardless.
- The operator runs Juice Shop and the Verifier locally; they are authorised to test it; use a cost limit.
- No routes, fields or findings of the target go into code. Never loosen a code-checked proof, scope, budget or
  write lock. New behaviour needs VER wording and the maintainer's approval first; this PoC introduces none.
- Never commit run directories or credentials.

## Method — one variable only

Run the **same** small `--only` set **twice**, changing **only `--model`**, everything else identical (same
assessment, same identities, same scope, same limits). Do **not** fold in the cookie-session change here, or the
result cannot be attributed to the model.

Pick ONLY findings of **the assessment being run** that came close to a confirmation in an earlier full run and
whose confirmation does **not** depend on the cookie lever or a challenge flag. Finding ids are per assessment: the
ids under `examples/juice-shop/result/` belong to the example assessment, not to the operator's (a first attempt
with `T-001,T-004,T-058,T-060` tested only one finding — see Result). For the operator's assessment of 2026-12-09
the set used was `T-072,T-130,T-131,T-135,T-137`.

`verify` takes the assessment as `--assessment FILE` and needs `--scope FILE` or `--url URL`. Run A — baseline
(default model), with the scope of the intrusive run:

```
appsec-verifier verify --assessment <assessment.yaml> --scope <scope.yaml> --url http://localhost:3000 \
  --account jim@juice-sh.op=JIM_PW --account bender@juice-sh.op=BENDER_PW \
  --admin-account admin@juice-sh.op=ADMIN_PW --login-url http://localhost:3000/rest/user/login \
  --allow-intrusive --profile claude --only T-072,T-130,T-131,T-135,T-137 \
  --cost-limit 15 --max-duration 2700 --non-interactive --yes --output <dir>/A-default
```

Run B — pinned to sonnet-5: the same command plus `--model claude-sonnet-5` and `--output <dir>/B-sonnet-5`.

The assessment was `/home/mrohr/assessments/juice-shop/20261209-175251-_w69wjfi/assessment/appsec-assessment.yaml`,
the scope `~/run-intrusive-20261212-072131-scope.yaml`.

## Result (2026-12-12, operator's machine)

Run A 09:30–09:44 UTC, run B 09:44–10:18 UTC; both intrusive, same scope, accounts and limits, neither hit a
run limit.

| Metric | A: default (`sonnet-5-5`) | B: `--model claude-sonnet-5` |
| --- | --- | --- |
| agent model calls | 60 | 63 |
| of these fallbacks (`cyber`) | **42 (70 %)** | **0** |
| cost (Σ `model[].usd`) | **$5.07** | **$3.63** (−28 %) |
| cache-creation / cache-read tokens | 750k / 759k | 446k / 622k |
| output tokens | 62k | **172k** (2.8×) |
| wall clock | ~14 min | **~33 min** (2.3×) |
| confirmed / inconclusive | **1** / 4 | 0 / 5 |

Per finding (A → B): T-072 $1.23 → $0.63, T-130 $0.69 → $1.05, T-131 $2.30 → $0.66, T-135 $0.69 → $0.67,
T-137 $0.17 → $0.61.

Per call: in A a call `sonnet-5-5` answered itself cost $0.036 (7k cache-creation, 615 output tokens), a fallback
call $0.105 (15k cache-creation, 1.2k output); in B every call cost $0.058 (7k cache-creation, 2.7k output). Pinning
removes the doubled cache build of the fallback, as the hypothesis said, but `sonnet-5` as primary writes more than
twice the output it writes as fallback, which eats most of the saving.

**Quality — no measurable difference; the 1 : 0 is not a model effect.**

- T-137: both runs sent the same three requests and got the same answers (configuration readable by account-1 and
  without credentials, random neighbour path 500). A's technical QA cleared it; B's QA objected that the endpoint is
  plausibly public by design (pre-login configuration, grouped with `/rest/captcha` and `/rest/country-mapping`,
  only `llmApiUrl` redacted). The Juice Shop front end does load this configuration before login, so B's objection
  is sound and A's confirmation is doubtful, not a better result.
- T-130: B got further — account-2 read account-1's basket item, anonymous got 401 — and stopped on the proof
  check (one cited step not a GET of the planned path) and a QA coverage note (DELETE untested). A sent the same
  cross-account read in its last step and stopped on `attempts`.
- Confounds: both runs had `earlier_hints: true` and B ran after A on the same target without cleanup
  (`state_changes_cleaned: false`), so B could reuse A's requests (T-137 in B repeats A's requests) and saw A's
  leftover state. A clean comparison needs `--no-earlier-hints` and alternating order.

A first attempt with `T-001,T-004,T-058,T-060` (read-only) tested only T-058 (the other ids mean different
findings in this assessment, T-060 does not exist): A 14/14 fallbacks $1.07, B 0 fallbacks $1.12; no verdict.

**Reading.** Pinning removes the fallbacks completely and saves about a quarter of the cost (not 3×); it is about
2.3× slower; result quality is not measurably different. Scaled to the 06:22 run: about $29 instead of $40, but
that run was bounded by time (90 min, $40 of $100 spent), so a 2.3× slower model would test about half the
findings.

**Recommendation.** Keep the default; do not change the profile. Use `--model claude-sonnet-5` only for a run
where cost, not time, is the limit (and then raise `--max-duration`). More A/B runs are not worth it; the
inconclusive verdicts in both arms come from the step budget (`--max-attempts`, T-130) and from test accounts
without own records (T-131: no order; T-135: no own complaint), so the existing-record proof (VER-067) cannot be
built. Those are the next levers.

## What to compare

| Metric | Where | Expectation for B |
| --- | --- | --- |
| `meta.model_fallbacks` (sum of `calls`) | verification.yaml | ~0 (down from a large share in A) |
| `meta.model_calls` | verification.yaml | similar |
| total cost (Σ `model[].usd`) | agent-log.jsonl | clearly lower (projected ~3×) |
| `summary.confirmed` / `inconclusive` | verification.yaml | same or better |
| "budget exhausted" / refused-plan rationales | results[].rationale | fewer |

## How to read the numbers (self-contained)

`verification.yaml` carries `meta.model_calls`, `meta.model_fallbacks` and `summary` directly. Total USD and the
fallback share are summed from the per-step `model[].usd` in `agent-log.jsonl`:

```python
import json, collections
tot=fb=fb_usd=0.0; n=fn=0; cat=collections.Counter()
for line in open("agent-log.jsonl"):
    line=line.strip()
    if not line: continue
    for m in (json.loads(line).get("model") or []):
        u=m.get("usd",0) or 0; tot+=u; n+=1
        if m.get("fallback_model"):
            fb+=1; fb_usd+=u; cat[m.get("refusal_category")]+=1
print(f"calls={n} cost=${tot:.2f} fallbacks={int(fb)} "
      f"({100*fb/n:.0f}% of calls, {100*fb_usd/tot:.0f}% of cost) cats={dict(cat)}")
```

Run it once per run and compare. A clear drop in fallbacks and cost with equal-or-better `confirmed` confirms the
lever.

## Caveats / confounds

- `claude-sonnet-5` is the older model; on the few prompts the primary answered directly it may be marginally weaker.
  Net expectation is cost clearly down, quality same-or-better — the A/B settles it.
- Keep the cookie-session lever out of this PoC. Some Juice Shop findings are also gated by challenge flags
  disabled on Docker/Heroku (`isChallengeEnabled`, `disabledEnv: [Docker, Heroku]`); choosing confirmable, non-gated
  IDs avoids reading a model effect into a target property.
- If A is bounded by time rather than cost (as the 2026-12-12 run was), the cost gap may understate the real saving;
  note which limit each run hit (`limits_hit`, and the wall-clock in `meta.generated` vs the last log line).

## Where things live / open items

- Branch: `claude/happy-pascal-uxzd6z`; parent handover `juice-intrusive-handover-2026-12-12.md` (PR #8 merged to
  main; this branch has the later work).
- An offline PoC proving the *separate* cookie-session lever (that a `method: session` identity attaches both
  `Authorization: Bearer` and `Cookie: token=…`, while `form` sends only the bearer) was built and passed on the real
  code path; it is unrelated to this model PoC and lives only in a prior session's scratchpad.
- This PoC changes no code and needs no approval; it is a measurement the operator runs.
- The result was recorded on branch `claude/serene-pascal-f6s3qp`. Run directories stay on the operator's machine
  (`~/model-ab-20261212-103019/`).
