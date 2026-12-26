---
reason: A crashed scanner or an error in Analyzer itself left no traceback. A scanner's KeyError was shown as an invalid input, a ValueError was not named as a possible defect, and warnings of finished steps were dropped.
affected_ids: [REQ-050]
compatibility: Saved results and commands stay unchanged. `failed-jobs.json` gains the optional field `run_error` and is also written without a failed job. A crashed scanner is named `internal_error` instead of `invalid_input`. The diagnostics gain `step-warnings.log`.
verification: Offline tests cover a crashed scanner, an internal error, a ValueError of a check and of a failed operation, a crashed and a rejecting step, warnings with a secret, a cancelled run, a refused setting and a file that cannot be written.
---

# Find the cause of a crash

The user asked on 2026-12-26 whether the logging is good enough to derive the cause of an error, and approved the changed wording of REQ-050 the same day.

## Decisions

The error goes into the existing debug file, so a stop names one file whatever failed. The shared diagnostic feed keeps excluding error texts and scanner output; it gains the error type and Analyzer's code location.

Warnings of finished steps can name source files. They go into a file of their own beside the feed.

A ValueError counts as a possible defect only when no check in Analyzer raised it, because Analyzer also rejects inputs with that type.

## Risks raised and accepted

Error texts and scanner output can contain source code. Masking does not recognize every secret, so the files stay private and do not belong in public issues. There are no additional model calls.

An error before the run holds its output directory has no private place for a file and keeps its message on the console only.
