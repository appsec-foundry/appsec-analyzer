---
reason: Developers could not see what to change in their code. In the Juice Shop assessment of 2026-11-12, 164 of 168 fixes repeated a single finding, none showed code, and the concrete steps for a finding stood about 3,000 lines away from it in the Mitigation Register.
affected_ids: [REQ-012]
compatibility: Saved assessments without proposed changes stay readable and show their steps. Fix IDs stay stable for exports and the review handoff. Proposing changes adds model output and may read more source of the assessed repository; analysis jobs whose request changes run again on --resume.
verification: make check-specs BASE=7163551c and the tests that read the changed specification files; tests/test_report_anatomy.py for the report shape. The implementation needs intended and negative cases for source matching, unknown helper locations, runs without a catalog, proposed code that tries to end its block, and older assessments, which tests/test_fix_proposals.py, the proposal tests in tests/test_mitigation_register.py and tests/test_export_html.py, and the fix proposal controller tests in tests/test_multi_repo_assessment.py cover. No live assessment runs for this change.
---

# Show the fix on the vulnerable code

On 2026-12-05 the user approved this REQ-012 wording: "Findings describe how an attack could work and what damage it could do, mark the vulnerable code, and show the fix as a change to that code, built from what the project already uses and, when a requirements catalog is configured, from its requirements." It replaces "Findings describe how an attack could work, what damage it could do, and what developers need to change."

The approved acceptance points are in the acceptance contract: affected lines with line numbers at every severity; the fix as a change on those lines that must match the examined source, with steps when it cannot; frameworks, helpers, and conventions found in the repository; catalog requirements and prescribed implementations only when a catalog is configured; and an untested label, a check for every fix, and each fix shown once with its finding. The contract adds two rules from the demo the user reviewed: a finding that an existing control may already prevent gets no proposed change, and model-proposed code is validated, encoded, and never run.

The user was shown these risks before approving:

- Model cost: proposed changes add model output and possibly a step that reads route registrations, helpers, and catalog guidance. The amount is not measured yet. A first stage limited to Critical and High findings (71 of 126 in the Juice Shop assessment) was offered to cap cost. The user questioned that limit, and the approved wording applies at every severity. The first live run the user starts measures the cost.
- Data: there is no new recipient. The model may read more source of the assessed repository under the existing source admission and secret filtering. Catalog text already reaches the survey.
- Wrong fixes: developers may copy a plausible but wrong change. Source matching, the existence check for named helpers, the untested label, and the check step limit this risk; they do not prove a change correct.
- Report safety: proposed code is untrusted model output and must not end its code block or add markup.
- Compatibility: older assessments show their steps. Fix IDs remain for SARIF, pentest tasks, the review handoff, and the priority tables. A changed request identity reruns accepted analysis jobs on --resume.

This change records the requirement only. The REQ-012 binding keeps its partial coverage; the implementation adds its guards.

## Report shape

The user reviewed a demo of the combined finding card on 2026-12-05 and approved its design. The report anatomy changes accordingly:

- The finding card carries the fix: its ID, priority and effort, the steps, an example when the analysis wrote one, and a check. A review or investigation stands near the top of the card as **Check first**.
- A fix that applies to several findings stands in full on the first of their cards. The other cards name it and link there.
- The Mitigation Register keeps its priority groups but only lists the fixes with links to their cards. A mitigation that no finding card names keeps its full block there.
- Links to a mitigation from other sections lead to the card. The user chose this over a link to an index line in §10, which would take a second click.
- Nearly identical steps stay until the fix step of this change produces structured output. The user chose this over a similarity filter, which could merge steps that name different files, functions, or values.
- Every finding with a source location shows its affected lines, at every severity and for every weakness class. Low findings get one context line. A finding at several locations shows up to three excerpts, each with its file name. Its **Instances** field lists every location; the earlier cap of eight is gone because REQ-008 keeps each affected location.
- A weakness whose only content is its single finding no longer has its own §7 block. Its anchor, title, and lasting fix move into the finding card's **Weakness** field. A sentence below the §7 list names these weaknesses with their findings. Design weaknesses, and weaknesses with an anti-pattern, architecture evidence, or a practice site without a finding, keep their block.

## Proposed changes

- A separate step proposes the change: the optional `fix_proposer` role runs once the register is final, per component in jobs of at most six findings. It adds jobs with request identities of their own, so the identities of existing jobs stay as they were and `--resume` reruns no job that an earlier run accepted.
- It uses the evidence review's model, Sonnet at every depth by default. Profiles set it with the evidence review's model setting, so profile identities stay the same.
- Every finding in the register with a source location gets a request, at every severity the register shows. Low findings below the register floor get none.
- A job reads source windows around the finding's locations and the component's controls, and may read more source of the component under the existing source admission and secret masking. No new recipient receives data.
- The controller compares each proposed line with the examined source and checks that named project parts and controls stand at their cited lines and that only supplied requirements are named. A proposal that still fails after its corrections is dropped, and its finding keeps its steps.
- The finding card shows the result between the code excerpt and the fix: **Proposed change** with one diff block per location, **Built on**, and **Check the change**; or **Where to change**; or **Existing control** with the way to confirm it. An excerpt whose lines the diff shows is left out.
- The cost is not measured. The estimate for the Juice Shop assessment is about 25 jobs on Sonnet, roughly USD 2 to 3 on top of about USD 17. The first live run the user starts measures it.

## HTML report by default

- `assess` adds the HTML report to every run's outputs; `--no-html` removes it for one run, and `--html` stays accepted for existing commands. The default is applied after the scan profile is resolved, so scan profile identities keep their fingerprint. The run settings change, though: `--resume` of a run started before this version takes it over as a new run that reuses its accepted analysis steps. Resuming with `--no-html` keeps the earlier settings and continues the run.
- Without Pandoc the run completes and names the `export` command that creates the HTML report later. Figures 1 and 2 are SVG files and are always embedded. Mermaid diagrams are drawn when the Mermaid CLI is installed; without it they stay as text and the run says so, as the `export` command already does. When the Mermaid CLI is installed but cannot draw, for example without a usable browser, the run writes the HTML report with the Mermaid diagrams as text and names the reason, so Figures 1 and 2 are not lost with the drawings. The user stressed on 2026-12-05 that the diagrams, above all Figures 1 and 2, must stay in the HTML report.
- The page carries a content security policy that allows no script and no other host; styles are inline and images are data URIs. Code excerpts and diffs become coloured rows whose text is encoded. Medium and lower finding cards fold; Critical and High stay open.
