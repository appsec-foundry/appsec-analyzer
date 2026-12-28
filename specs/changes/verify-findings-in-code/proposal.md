---
reason: The evidence review reads the code for every finding, but the report took "confirmed" from the first analysis. In the Juice Shop run 20261223-113350_dev_b2b974ef, 89 of 130 findings read "not confirmed", although the review had shown access, effect and missing protection with citations for 32 of them.
affected_ids: [REQ-008, REQ-054, REQ-056]
compatibility: More findings can count as confirmed and carry a CVSS score, and a claimed confirmation with a gap loses it. Standard and thorough assessments look at more findings a second time, within the existing budget. The structured result gains the optional fields code_check and exploit_prerequisite; evidence_tier, evidence_basis and code_proof keep their meaning. Saved results stay valid and are shown from their saved fields.
verification: Offline tests with scripted model answers cover the cases in the acceptance section, and the saved run was rendered again. The bindings stay partial. One run with a real model measured the first version; the changes to the second round since then are tested offline only. Another run needs the user's request and a cost limit.
---

# Verify findings in the code

Changes REQ-056 from following up on undecided findings to verifying every finding, and REQ-008 to show one result per finding.

## Decisions

- **No separate phase.** The evidence review already reads the deciding code. It gets the full question and its answer sets the result. The user left this choice to the implementation on 2026-12-23.
- **The review decides in both directions.** A complete path verifies a finding the first analysis called a practice; a gap takes a claimed confirmation back. Without a path the first judgment stays.
- **Another needed weakness is no open condition.** A token in local storage or a weak hash has no attack of its own. It stays "weakness only" and names what an attacker needs first.
- **No general conditions.** Six of the 39 open findings of that run were open only because a proxy or firewall might exist, which is true of every application.
- **A combined finding keeps the best result.** A scanner's text could previously replace a confirmed instance at the same place.

## Check against the source

The 32 findings with a complete path were compared with the Juice Shop source at the commit of the run. 26 hold. Six do not, and each led to a rule in the review's instructions: a rate limit registered elsewhere was missed (T-019), three first need script execution or the victim's password (T-044, T-072, T-073), and two reach only the attacker's own account (T-083, T-096). Whether a model follows these rules is not measured.

## Changes after the first measured run

One Juice Shop run at standard depth (20261223-140921, commit d4466b76, USD 23.14) verified 11 findings, and all 11 hold against the source. It left 74 findings undecided or as a weakness only. 46 of them named code that nobody had read, and the second round settled 26 of 115 findings.

- **The second round reads across components of one repository.** A component's review follows data flows, so the authentication code could not see the route registration, and the registration could not see the user model. The user asked on 2026-12-23 for the missing code to be supplied. The files belong to the same analyzed application and other jobs of the run already send them to the same model provider. Other repositories, tests, and files outside the analysis stay closed.
- **Missing source is supplied up front.** For 43 of 50 open findings of that run, the search finds code that the question names or that uses the affected code. Whether the model then settles them is not measured.
- **Small groups.** Up to 15 findings shared 24 reads; a job now takes five. This makes more model calls. The added cost is not measured.
- **Neighboring results.** The unprotected product update appeared three times with two different results. A finding near a decided one now sees that result. This does not merge the findings, and it has no effect when the first round decides both.
- **No condition from the purpose of the application.** One finding stayed open only because the application is meant for training.

## Changes after the second measured run

The second Juice Shop run (20261223-161055, commit 857bd925, USD 22.93) verified 17 findings and contradicted 9; all of them hold against the source. The second round settled 49 of 112 findings. Two errors led to changes, which the user asked for on 2026-12-23. They are tested offline only.

- **What the application supplies is no missing weakness.** Overwriting another user's passkey became "weakness only" because the attacker needs the victim's credential ID, which a public endpoint returns. The public signing key was treated the same way. The second round now checks this for findings with an otherwise complete path, five in that run.
- **The code drops general proxy conditions.** Five findings depended only on a proxy that might exist, although the instructions exclude this. The filter drops a condition only if it says nothing but that an unnamed proxy, gateway, or firewall might act or is not shown. Everything else stays, such as a named gateway, a header, encryption, middleware, or a second open question, because a wrongly dropped condition would present a finding as verified. A general reason in unexpected words can therefore still appear.

## Open question

Whether the second round's additional findings fit the budget of a standard run on a large repository. If not, the most severe come first and the report counts the rest.
