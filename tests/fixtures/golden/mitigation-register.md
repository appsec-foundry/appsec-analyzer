## 10. Mitigation Register

Each fix stands with its finding in the [Findings Register](#8-findings-register), with its steps and a check. This index lists the fixes by priority, those for the most severe findings first.

**Measures:** ● [P1](#measures-p1) before deployment: 1 · ◕ [P2](#measures-p2) this sprint: 1 · ◑ [P3](#measures-p3) next quarter: 1 · ○ [P4](#measures-p4) backlog: 0

<a id="measures-p1"></a>
### P1 — Immediate

| Fix | Resolves | Effort |
|---|---|---|
| ● [M-001](#m-001) — Parameterize product search | [F-001](#f-001) — SQL injection in product search | Low |

<a id="measures-p2"></a>
### P2 — This Sprint

<a id="m-003"></a>
#### M-003 — Rotate the signing key

**Priority:** P2 — This Sprint · **Effort:** Low · **File:** `routes/search.ts:23`

**How:**

1. Rotate the key.

**Verification:** Confirm injection input returns no account records.

---

<a id="measures-p3"></a>
### P3 — Next Quarter

**Reviews and decisions** - settle these before fixing the finding.

| Check first | Finding |
|---|---|
| ◑ [M-002](#m-002) — Review the remaining query paths | [F-001](#f-001) — SQL injection in product search |

<a id="measures-p4"></a>
### P4 — Backlog

_No P4 mitigations._
