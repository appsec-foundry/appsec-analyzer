---
reason: With --base-url, assess sends one request to the deployment and checks its HTTP(S) settings, but the Scope group of the startup header named only design, code, and configuration and excluded runtime testing without exception. Users saw the check only among the start checks.
affected_ids: [REQ-016]
compatibility: Runs without --base-url show the same header and structured start event as before. With --base-url, the console header, the plain progress lines, and the structured start event gain an HTTPS check row, and the Excludes row excludes runtime testing only beyond that check. Model calls, data sent to models or other hosts, saved results, and resume are unchanged.
verification: tests/test_assessment_scope.py covers the row for an http:// and an https:// address, a query and fragment that never reach the row, the unchanged scope without --base-url, and an assess start that names the check in the console's Scope group and the structured start event before the check runs. Ruff on the changed Python files and make check-specs BASE=743fa223. No live assessment runs for this change.
---

# Name the HTTPS check in the startup scope

On 2026-12-06 the user noticed in an assessment with `--base-url http://app:3000` that the startup header showed the HTTPS check only among the start checks, while its Scope group excluded runtime testing. The user approved this layout of the Scope group for an `http://` address:

```text
Focus      : Security design, code, and configuration
HTTPS check: http://app:3000/ (--base-url) · redirect to HTTPS and security headers from one anonymous GET; shown in the report, not as findings
Abuse cases: Built-in
Coverage   : Depends on models, context, depth, and budget
Excludes   : SCA/CVE scanning, comprehensive secret scanning, and runtime testing beyond the HTTPS check
```

For an `https://` address the row names the TLS version, the certificate, and the security headers instead of the redirect.

## Decisions

- The check belongs to the Scope group, not to the threat analysis methods. It produces no findings, because REQ-053 keeps its result out of model calls, findings, severity, ranking, and scores. It also runs before the first model call and examines the running deployment rather than the source. The user agreed.
- The row is named after the check, like the start check and the report section, and states what it examines, so that the header shows that HTTP(S) security settings are checked and not only which deployment is meant.
- The row shows the given `--base-url` without query and fragment, not an IP address. The header appears before the host name is resolved, a proxy resolves the name itself, and HTTPS validates the name. The address the check connected to stays in the saved result.
- This is a clearer start message, not a new user outcome, so REQ-016 keeps its wording and only its acceptance rule for the startup scope changes.
