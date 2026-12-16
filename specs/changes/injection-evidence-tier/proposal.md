---
reason: A deterministic injection rule matches only the shape of a query or command line, yet its hit counted as confirmed exploitable. A hit that inserts only a constant was reported as a High or Critical SQL or command injection. NoSQL injection, path traversal, and expression language injection could also be confirmed without showing where outside input enters.
affected_ids: [REQ-009]
compatibility: No command, option, or saved-result format changes. A new assessment can give the tier insecure practice to findings that earlier runs confirmed, so they lose their CVSS score and severity counts, scores, and comparisons with earlier runs can shift. Earlier saved results keep their tiers.
verification: Not implemented yet. Implementation needs intended and negative cases for pattern hits with request input and with constants in Java, Node.js, TypeScript, and Python, and for confirmed NoSQL, path traversal, and expression language findings with and without a traced input. This change ran make check-specs only.
---

# Injection findings need evidence of outside input

The user asked whether Analyzer checks that a reported SQL injection or other injection takes its value from outside the system. The user approved the changed REQ-009 wording in the conversation. Implementation was not requested yet.

## Findings that led to the change

A scan of small example repositories, without model calls, showed:

- The regex injection rules for Java, Node.js, TypeScript, and Python report a query or command that inserts only a constant, for example `"SELECT u FROM " + TABLE` or `os.system("ls /tmp")`.
- These rules set no evidence tier, so the merge step gives each hit the tier confirmed exploitable.
- The rules miss real injections through a variable, `String.format`, `+` concatenation in JavaScript, `JdbcTemplate`, Spring Data native queries with SpEL, MyBatis `${}`, Sequelize, Prisma `$queryRawUnsafe`, and SQLAlchemy `text()`.

The recorded Juice Shop run (`tests/fixtures/full-run/juice-shop-20261209`) showed:

- Both regex SQL injection hits were real and the survey traced them from request input to the query.
- The trace rule covers only CWE-78, 79, 89, 94, 95, 918, and 1336. Three findings without a trace were confirmed: NoSQL injection T-038 and T-096 (CWE-943) and path traversal T-031 (CWE-22).

## Decisions

- The user approved the narrow change: pattern hits are insecure practices unless evidence shows exploitation, and every injection kind needs evidence of outside input to be confirmed.
- A claim about reachability without login was removed from the draft. Route and login analysis does not cover every framework, and REQ-054 already covers the attacker's access.
- A deterministic input-to-sink tracer for Java with Spring, Node.js, TypeScript, and Python was deferred. The Juice Shop run showed no case it would have added, and a tracer limited to one function misses the usual Spring path from controller to service to repository. No Spring run was available to check.

## Risks raised

- A real finding whose input the survey cannot trace is downgraded, though it stays in the report.
- The survey must write a trace for more findings, which adds some output and occasional correction turns.
- No new data goes to models or other hosts.
