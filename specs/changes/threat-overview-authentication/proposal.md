---
reason: The Threat Overview left out severe authentication weaknesses. They had no type of their own, were counted under "Hardcoded Secrets & Weak Cryptography" or "Other findings", and a limit of five types hid further ones. The example of a type could be a minor finding, because a nuance of the code check decided among equal severities.
affected_ids: [REQ-012]
compatibility: The attack class `auth-bypass` keeps its ID and anchor and covers only authentication and sessions; the class `secrets-and-cryptography` is added at the end of the taxonomy and of the fragment schema. The Top Threats table, the figures, and their numbers follow the new division when a report is rendered. Findings, severities, totals, YAML and SARIF are unchanged. Older fragments stay valid, and their findings move to the class of their CWE. The Threat Overview can have more types and be taller. No model call is added; the prompt of the threat renderer grows by two sentences.
verification: '`tests/test_threat_overview.py` covers the selection of types, the grouping by effect, the order of findings, the table that replaces a failed figure, and titles without locations. `tests/test_compose_threat_model.py` covers the division of authentication, authorization and secrets by CWE and older fragments that list a secret under authentication. `tests/test_schema_integrity.py` keeps taxonomy, schema, and the list of effects aligned. The overview was also drawn without a model from saved assessments of 13 applications in several languages.'
---

# Show every severe type of threat, with authentication as its own

The user saw an example of this change for two applications and approved it on 2027-01-02, with this text in place of the REQ-012 sentence about a total of five types: "Every type with a critical or high finding is shown, the most severe first, with its most important examples and their fixes. Authentication, authorization, and secrets are separate types."

Later that day the user asked to say what an attacker can do instead of naming weaknesses, to combine several findings in one description where that makes sense, and to keep the figure free of too much text. The sentence therefore reads "with what an attacker can do and how to fix it" instead of "with its most important examples and their fixes", and the sentence before it no longer repeats the fixes.

## Raised effects and the user's decisions

- The figure grows, by about two thirds for an application with many severe types. A variant that keeps the limit of five was offered and not chosen, because it would hide types with High findings again.
- The Top Threats table takes over the new division, since both use the same types and numbers.
- Descriptions written by a model would be more specific but add cost and could claim effects the finding does not show. The fixed list stays general; the fix and the finding IDs lead to the concrete case.

## Choices made during implementation

- The CWE lists of authentication, authorization and secrets follow what the findings of the saved assessments carry and the neighbouring CWEs with the same cause. A few neighbouring CWEs of injection and exposure joined their types for the same reason, such as argument injection and exposed debug data. CWE-620 (unverified password change) moved from authorization to authentication.
- Conditions of an attack no longer rank an example lower. They describe the attack, not its weight.
- The names of connected stores and services left the component cards, because the boxes below and Figure 1 show them and the user asked for less text.
- Fixes come from the saved findings. A fix that is narrower or more general than its finding stays as it is; that belongs to the analysis, not to the figure.
