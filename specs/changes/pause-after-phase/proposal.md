---
reason: Users want to check at low cost whether many applications get through the first phases of an assessment before paying for complete runs. The engine could already pause after a phase, but only by number and not from the public command.
affected_ids: [REQ-016]
compatibility: New optional assess flag --pause-after PHASE with phase names and new exit code 4 for a requested pause. Runs without the flag are unchanged. Exit code 3 keeps its meaning. Scripts that treat every code other than 0 and 20 as an error see a requested pause as an error, which it is not; scripts that use the flag must know code 4. The flag is not part of the run settings, so request identities, receipts and saved results do not change, and a resume without it reuses the accepted steps. The internal controller option took a phase number before and now takes a name.
verification: Focused offline tests in tests/test_public_assessment_operations.py (forwarding by name, settings unchanged, unknown names refused with the valid names, phase names match the console phases), tests/test_single_repo_controller.py (pause at the named phase and resume without repeating its jobs, the last phase that ran when the named phase is skipped) and tests/test_multi_repo_assessment.py (exit code 4 and its message, progress file status). No live assessment.
---

# Stop a run after a chosen phase

Many assessments of new applications stopped early on a generic error. To find such errors at low cost across many applications, users asked for a mode that runs only up to an early phase.

An evaluation of 19 earlier attempts showed that Reconnaissance itself never failed on a real error. Early validation failures came in Trust boundaries; later stops were mostly provider rate limits, which no early check can predict. `controls` is the last phase that runs once for the whole system. From the survey on, work and cost grow with the number of components. In two Juice Shop standard runs, the phases up to Controls cost USD 1.45 and 1.90 of USD 18.40 and 15.46.

## Decision

The user approved this wording for REQ-016 on 2026-12-06 and asked for the implementation on `dev`:

> Before a run starts, users can choose a phase after which it stops; the run then ends as paused at that phase, in a way automation can tell apart from a failure, a budget stop, or an interruption, and it can be resumed later.

The user chose a separate exit code over keeping exit code 3, because series of runs over many repositories need to tell a requested pause from a budget stop or a rate limit.

## Risks raised

- The phases before the pause make real model calls; their cost grows with the repository.
- The same data reaches the model as at the start of a complete run; nothing new is sent.
- A paused run shows only that the phases up to the pause passed. Survey and verification failures, rate limits and report errors stay possible; the guide says so.
- Paused runs leave working data in their output directories.
- Phases are named, not numbered, so the value keeps its meaning when phases are added or skipped.
