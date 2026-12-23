---
reason: The evidence review reads the code for every finding, but the report took "confirmed" from the first analysis. In the Juice Shop run 20261223-113350_dev_b2b974ef, 89 of 130 findings read "not confirmed", although the review had shown access, effect and missing protection with citations for 32 of them.
affected_ids: [REQ-008, REQ-054, REQ-056]
compatibility: More findings can count as confirmed and carry a CVSS score, and a claimed confirmation with a gap loses it. Standard and thorough assessments look at more findings a second time, within the existing budget. The structured result gains the optional fields code_check and exploit_prerequisite; evidence_tier, evidence_basis and code_proof keep their meaning. Saved results stay valid and are shown from their saved fields.
verification: Offline tests with scripted model answers cover the cases in the acceptance section, and the saved run was rendered again. The bindings stay partial, because no run with a real model has measured how many findings the check settles, how often it is wrong, or what it costs. That comparison needs the user's request and a cost limit.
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

## Open question

Whether the second round's additional findings fit the budget of a standard run on a large repository. If not, the most severe come first and the report counts the rest.
