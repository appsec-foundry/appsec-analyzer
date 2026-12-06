## 10. Mitigation Register

Each fix stands with its finding in the [Findings Register](#8-findings-register), with its steps and a check. This index lists the fixes by priority: P1 before deployment, P2 this sprint, P3 next quarter, P4 backlog.

### P1 — Immediate

- ● [M-001](#m-001) — Parameterize product search → [F-001](#f-001)

### P2 — This Sprint

<a id="m-003"></a>
#### M-003 — Rotate the signing key

**Priority:** P2 — This Sprint · **Effort:** Low · **File:** `routes/search.ts:23`

**How:**

1. Rotate the key.

**Verification:** Confirm injection input returns no account records.

---

### P3 — Next Quarter

- ◑ [M-002](#m-002) — Review the remaining query paths → [F-001](#f-001)

### P4 — Backlog

_No P4 mitigations._
