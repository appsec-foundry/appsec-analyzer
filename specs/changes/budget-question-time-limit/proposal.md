---
reason: A Juice Shop run stopped at 99 % because nobody answered the budget question for 3 h 21 min. The wait counted against the four-hour time limit, the question ended without an answer, and the run stopped as interrupted. A later --resume was refused because the time was used up. During the wait no model call runs or starts, so the run is stopped in the sense of REQ-016, whose time does not count against the limit.
affected_ids: [REQ-023]
compatibility: The REQ-023 outcome is unchanged. Only its acceptance rule changes, so that the time the budget question waits for an answer, machine sleep included, no longer counts against the run's time limit. The time limit of the waiting job itself still runs, so a very late answer can still skip that one optional job. Call and spending limits are unchanged. Saved assessments and state files are not affected.
verification: tests/test_interactive_budget.py::test_waiting_for_the_answer_does_not_count_against_the_run_time_limit waits four hours, with and without machine sleep, and checks that the answer still counts and the time left is unchanged; it fails without the change. tests/test_multi_repo_assessment.py::test_time_stop_names_the_time_limit_and_how_to_go_on and tests/test_assessment_state.py::test_budget_report_is_incomplete_redacted_and_resumable check that a time stop is named as such.
---

# Budget question does not use up the time limit

Changes the acceptance rule of REQ-023 for the interactive budget question. The user guide sentence on the wait is corrected to match.

## Decisions

The user approved the wording on 2026-12-09.

- The wait for the answer does not count against the run's time limit, as for a stopped run (REQ-016).
- The question has no timeout of its own. Deciding for the user after a timeout would be worse than waiting.

## Risks raised

- **A run can wait indefinitely at the question.** It costs no money, because no model call runs, but it keeps the lock on the output directory and the temporary checkout.
- **The waiting job's own time limit still runs.** After a very late answer, that optional job is skipped; the report is still completed.

## Rejected alternative

Keep counting the wait, show the deadline in the question, and report clearly when it passes. This needs no rule change, but the run would still stop.
