---
reason: Reduce waiting in ChatGPT subscription assessments while keeping the reasoning effort for architecture, STRIDE and test case investigation.
affected_ids: [REQ-018, REQ-023]
compatibility: New Codex CLI assessments default to four parallel jobs. Selected standard-depth roles use low effort. Explicit settings still win. A changed profile snapshot can require a new run. Saved reports are unchanged.
verification: Check all depths, role aliases, custom profiles, CLI overrides, controller limits and unchanged Copilot, Claude and OpenAI API settings with offline tests and make check-analyzer.
---

The user approved the REQ-023 wording and both changes for Codex CLI. Four workers can reach plan limits sooner. Lower reasoning effort could affect finding quality. The user chose the combined change over changing parallelism alone. Call and duration limits stay in force. No live comparison established a speed or quality improvement.
