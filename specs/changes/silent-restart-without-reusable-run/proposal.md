---
reason: >-
  When the output directory held an unfinished run with nothing to reuse, `assess` printed a line about that run before it started anew. The line asked for no decision, and its cause text could mislead: a run that stopped before any model call, for example on a repository without source files, was shown as "a result failed validation".
affected_ids: [REQ-016]
compatibility: >-
  The user outcome of REQ-016 is unchanged: the run still starts a new scan without asking. Only the one-line message for a run that left no accepted steps and no history is dropped. A run that left accepted steps or history still asks and still names how the previous run ended. Scripts that read the removed line from the terminal no longer find it; the result files and exit codes do not change.
verification: >-
  The offline test for a run with nothing to reuse now expects no output and no question. The other restart tests, which cover the question, the unexpected-end wording, and the choice defaults, run unchanged.
---

# Start silently when an unfinished run has nothing to reuse

The user asked whether this line needs to be shown at all, and chose to remove it over keeping it only for runs that made model calls. The acceptance contract described the line, so the sentence in REQ-016 now says the new scan starts without a message.

Risk raised: a user whose earlier run spent money and left nothing no longer sees why. The cost and the failure cause remain in the run's own diagnostics and in the closing output of the new run.
