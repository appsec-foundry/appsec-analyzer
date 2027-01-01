# Handover: reasoning effort per weakness class — PoC plan (2026-12-12)

> Continued: the PoC ran on the operator's machine. State and next steps: [`effort-poc-runner-handover-2026-12-12.md`](effort-poc-runner-handover-2026-12-12.md); results and observations: [`effort-poc-analysis.md`](effort-poc-analysis.md).

For a fresh session. Self-contained. It records what the model probes of 2026-12-12 showed about model refusals, cost and the Claude CLI's reasoning effort, what was built (`--effort`, probe extensions), and the PoC the maintainer wants next: measure, per weakness class, what each effort level does to verdicts, cost and time. Branch: `claude/exciting-carson-ryhmve`.

Guardrails (AGENTS.md, unchanged): no real `verify` run or model probe from a cloud session (no credential; the no-real-runs rule applies); the operator runs Juice Shop and the Verifier locally and is authorised to test it; every live run has a cost limit; never loosen a code-checked proof, scope, budget or write lock; a new default (model or effort) is a change to model use and needs VER wording and the maintainer's approval first; never commit run directories or credentials.

## 1. What is settled

Background: `model-pinning-poc-handover-2026-12-12.md` (A/B default vs `--model claude-sonnet-5`) and `genericity-and-model-cost-handover-2026-12-12.md` section 1.

- **Refusals are deterministic, not flaky.** The probe corpus (`e2e/model-probe/calls.json`, 204 calls of 29 findings that `claude-sonnet-5-5` refused, 153 access control, 40 injection, 6 XSS, 5 open redirect) replayed against `claude-sonnet-5-5`: 4 of 4 refused again (`cyber`), the CLI's fallback `claude-sonnet-5` answered each. The cost of a refusal is the fallback with a cold prompt cache: $0.033–0.149 per call vs $0.018–0.040 for `claude-sonnet-5` asked directly.
- **Kimi K3 via `copilot-cli` is not an alternative.** 10 of 40 calls (operator interrupted): 7 answered and usable, 2 refused (`content-safety`, no fallback, so a live run's finding would end), 1 unusable after 146 s; 8–23 s per call; cost not reported. It moves the refusal problem instead of removing it, and sends prompts (target source and answers) to another provider.
- **The Claude CLI's default effort is what made `claude-sonnet-5` expensive and slow as main model.** The `claude` profile sent no `--effort` (the `codex-cli` and `copilot-cli` profiles send `medium`), so the CLI's default applied. Probe of 8 refused calls (5 access control, 2 injection, 1 XSS; 7 test steps, 1 review), `claude-sonnet-5` with the CLI default first (it warms the cache) and then `@low`:

| | CLI default | `low` | change |
| --- | --- | --- | --- |
| output tokens per call | 1 866 | 424 | −77 % |
| seconds per call | 22 | 6 | −73 % |
| USD per call | 0.046 | 0.033 | −30 % (cache build is the same for both) |
| same action as recorded | 7/8 | 8/8 | |
| worst call | 7 949 tokens, 90 s | 818 tokens, 11 s | |

  An earlier probe of `@low`, `@medium`, `@high` (low ran first and paid the cache, so compare tokens and time, not cost) gave per call 468 / 1 447 / 1 132 output tokens, 7 / 18 / 14 s, same action 7/8, 4/8, 5/7, one unusable answer with `high`, one 6 133-token outlier with `medium`. Effort does not change the refusal rate of `claude-sonnet-5` (0 in every probe).
- **Projection, not a measurement:** the A/B run B (`--model claude-sonnet-5`, CLI default effort) cost $0.73 per finding and took 33 min for 5 findings; with `low` about $0.50 per finding and 9–12 min, cheaper and faster than the default (`sonnet-5-5` with fallback: $1.01 per finding, 14 min). The maintainer's target is at most about $1 per finding.
- **Limits of the probe:** "same action as recorded" only means agreement with what `claude-sonnet-5` did as fallback, one step out of 10–12; it says nothing about whether a finding gets confirmed. That needs live runs (section 3).

## 2. What was built (branch `claude/exciting-carson-ryhmve`)

- `verify --effort LEVEL` and `preflight --effort LEVEL` (VER-023, approved 2026-12-12): reasoning effort of an agent CLI profile for one run. `claude`: `low|medium|high|xhigh|max`, without the option no `--effort` is sent (CLI default). `codex-cli`, `copilot-cli`: `low|medium|high`, default `medium` as before. API profiles and unknown levels are refused before anything is contacted. Recorded as `meta.model_effort` and on the report's Run line (`· model claude-sonnet-5 · effort low`). Code: `agent/profiles.py` (`resolve(effort=…)`), `EFFORTS`/`effort` on the three CLI hosts, `cli.py` `--effort`. Tests: `tests/test_hosts.py` (effort block at the end), `tests/test_budget_prompt.py` (report), pinned dicts in `tests/test_host_anthropic.py`, `tests/test_failure_debug.py`. The `--effort` flag needs a Claude CLI that knows it (2.1.346 does).
- `e2e/model_probe.py`: a model spec may end in `@LEVEL` (claude profile only); each test line, the summary (`out/test`) and `--out` show output tokens; Ctrl-C prints the summary of the calls sent so far.
- No default changed. Making `claude-sonnet-5` and/or `low` the default, or an effort per call kind (reviews `high`, steps `low`), is a separate decision with its own VER wording.

## 3. The PoC: effort per weakness class, live

Question: does a higher effort confirm findings that `low` leaves inconclusive, and in which classes; and what does each level cost per finding? Hypothesis to test, not assumed: test steps do as well at `low`; access control (two identities, record ownership) and injection (controls, form selection) may profit from `medium`/`high`; XSS and open redirect do not; the evidence and technical reviews (1–2 calls per finding, they decide the verdict, e.g. T-137) may profit from `high` at little cost.

**Step 1 — probe per class (cheap, ~$3–5, operator).** More calls per class and reviews included; the default model first so the cache is warm for the others:

```bash
make model-probe MODELS=claude-sonnet-5,claude-sonnet-5@low,claude-sonnet-5@high SAMPLE=12 REPEAT=2 MAX_USD=7 PROBE_ARGS="--class access-control --class injection --all-calls --out effort-class.jsonl"
```

Per model, class and call kind:

```bash
python3 -c "import json,collections as c;d=c.defaultdict(list);[d[(r['model'],r['class'],r['kind'])].append(r) for r in map(json.loads,open('effort-class.jsonl'))];[print(*k,len(v),'ok',sum(r['outcome']=='answered' for r in v),'out',sum(r.get('output_tokens',0) for r in v)//len(v),'usd',round(sum(r['usd'] for r in v),3)) for k,v in sorted(d.items())]"
```

XSS (6) and open redirect (5) are too few in the corpus for a per-class statement; extend it first with `--merge-into` from the `failed-findings.json` of newer runs if needed.

**Step 2 — live A/B per effort (decisive, operator's machine).** 8–10 findings of the operator's assessment, mixed across classes, that came close to a confirmation before and are not gated by a Juice Shop challenge flag or missing test data. Candidates from the 2026-12-09 assessment: T-072, T-130, T-137 (access control), plus injection, XSS and open-redirect findings chosen from `inconclusive-causes-juice-2026-12-09.md`. Before the runs: seed one order and one complaint for each test account (T-131, T-135 need an owned record, VER-067), and check the challenge flags (`GET /api/Challenges/`).

One run per effort, everything else identical. `e2e/effort_poc.py` runs them one after another, only for the findings in `--ids`, alternates the order from round to round, runs `--prepare` (reset and seed the target) before every run, and continues where it stopped when started again; `default` as a level sends no `--effort`:

```bash
python3 e2e/effort_poc.py --ids <ids> --out effort-poc --levels low,medium,high --rounds 2 \
  --prepare './reset-juice-shop.sh' -- \
  --assessment <assessment.yaml> --scope <scope.yaml> --url http://localhost:3000 \
  --account jim@juice-sh.op=JIM_PW --account bender@juice-sh.op=BENDER_PW \
  --admin-account admin@juice-sh.op=ADMIN_PW --login-url http://localhost:3000/rest/user/login \
  --allow-intrusive --profile claude --model claude-sonnet-5 --cost-limit 15 --max-duration 3600
```

With Juice Shop in Docker, `e2e/juice_effort_poc.sh test` (one finding, `low`, $3) and then `e2e/juice_effort_poc.sh full <ids>` do the same with the reset, the seeding (`e2e/juice_seed.py`), the passwords and the comparison included.

`effort_poc.py` adds `--only`, `--effort`, `--output effort-poc/rN-LEVEL` and `--no-earlier-hints --non-interactive --yes`, refuses verify options without `--cost-limit`, and asks once after showing the plan and the most it can cost (runs × `--cost-limit`, here 6 × $15). `--prepare` is the operator's own command (restart Juice Shop, seed an order and a complaint per test account); without it the script waits for Enter before each run. Confounds seen in the first A/B that this avoids: earlier hints, state left by the previous run, order.

**What to compare, per class and per finding:** `python3 e2e/effort_compare.py effort-poc` prints Markdown tables per run, per effort (rounds added up), per class, per call kind (test steps vs reviews) and per finding: verdict (a finding's best variant), cost (Σ `model[].usd` in `agent-log.jsonl`), minutes, steps used, `limits_hit`, output tokens per call, fallbacks and technical-review objections; `--json` prints the numbers. Keep run directories local.

**Decision it feeds (maintainer):** a default effort for the `claude` profile; whether `claude-sonnet-5` becomes the default model (the 2.3× slowdown that argued against it came from the CLI default effort); and whether reviews or classes get a different effort than test steps. Each needs VER wording first.

## 4. Other open items

- Sticky fallback (after the first `cyber` refusal, send the rest of the finding to the fallback model directly): moot if `claude-sonnet-5` with a fixed effort becomes the default; otherwise a VER proposal.
- A per-finding cost cap in USD: VER-051 caps a finding at 25 % of `--cost-limit` (at least $0.50), configurable only in `data/limits.yaml`. An absolute cap would be a new option (VER wording). It stops expensive findings, it does not make them cheaper.
- `tests/test_callback.py::test_a_local_target_without_a_callback_gets_one_on_a_free_loopback_port` fails in the cloud container with and without these changes (environment); the rest of the suite passes.
