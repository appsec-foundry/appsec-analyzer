---
reason: Assessments stopped with "Model input could not be checked for secrets" when a repository held a short password such as "object", "complete" or "source". Analyzer learned the value from the repository and then found it in its own instructions, output schema or prompt framing, so the check withheld every call. Short values also masked parts of longer words, such as "admin" inside "administrator".
affected_ids: [REQ-051]
compatibility: No command, option or saved result changes. Assessments that stopped for this reason now run. Provider credentials, long known values and values detected in Analyzer's own text still stop a call. Short learned values are masked in model data where they stand as whole tokens, not inside longer words.
verification: tests/test_model_secrets.py covers short passwords that equal words of the instructions, schema, preamble and packet keys; whole-token masking; long values and short credentials that still stop a call, including after a merge; a short value copied into framed data; keys with detected or long secrets; and values inside redaction markers. The existing REQ-051 guards, the tests of the changed modules, Ruff and make check-specs ran.
---

# Check Analyzer's own text without short learned values

The user reported an assessment that stopped in `require_clean` and asked for a robust, generic fix of the recurring problems with the model secret check.

## Cause

Analyzer learns every value assigned to a credential name in the selected source, whatever its length. The request check compared Analyzer's own instructions, the output schema and the prompt framing with all of these values as plain substrings. It withheld the call when masking would have changed that text. A repository with `password = "object"` therefore could not be assessed, because the schema contains `"type": "object"`.

## Change

- Analyzer's own text is checked for provider credentials, values of 16 or more characters and values the detectors find in that text itself.
- A prompt records its framing: the same prompt rendered with every data string emptied. A known value may appear in the prompt only as often as in its framing.
- Short learned values match only as whole tokens. A value found in its context inside a longer token is then masked wherever it occurs.
- Keys stop a call only for a credential, a long value or a value detected in the key itself.
- Redaction markers are not searched for known values.

## Raised risks and decisions

- Data sent to models: no data string that was masked before is sent unmasked as a whole token. A short value inside a longer word, such as `admin` in `administrator`, is no longer masked. The risk is low because such a short value already appears in identifiers throughout the source.
- Analyzer's own text comes from the installed package and controller code, not from analyzed data. A short value that happens to appear in it discloses nothing about the repository.
