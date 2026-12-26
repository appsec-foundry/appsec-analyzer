---
reason: Attacks in 2026 changed repositories themselves, not only packages. The deterministic scanners reported none of their typical traces, and --sca finds only packages that are already reported. The user wants to notice a possible compromise.
affected_ids: [REQ-058]
compatibility: Every assessment can contain one more finding and fix with the new source value compromise-check, so totals and SARIF can rise by one. The verdict, scores and other findings do not change. The Scope section and the start checks have one more line, which also names dependencies from Git or a web address. The YAML holds the new optional field meta.compromise_check, and scan-sources --json the new optional field compromise_signs and compromise_notes per repository; validators with a saved copy of the schemas need the current one. No model calls, downloads or credentials.
verification: Cover each sign and ordinary source that resembles it, unread files, one finding for several signs, an automatic start command alone, a run without a sign, and hostile file names, with full offline controller runs. Run make check-specs and the offline Analyzer gate. No model run.
---

# Notice signs of a compromised repository

On 2026-12-26 the user asked whether malware detection makes sense in the sense of a possible compromise, received the full text of REQ-058 with its risks, and approved it with the order to implement it on a feature branch.

Decided here: no option of its own. The check costs seconds and nothing else, and those affected would not turn it on. `--sca` stays separate because of its download.

Not used: GuardDog, which is built for packages and brings Semgrep and YARA, and a model as detector, which costs money and often marks harmless code as malicious. Long encoded blocks alone are no sign: they appeared in 55 files of 95 Python projects.

The rules were run over the source archives of 95 PyPI projects (about 141,000 files) on 2026-12-26. Hidden text and workflow secrets had no hit, decoded code one, a template in Salt that is legitimate. The rule for decoded code was adjusted on the same projects, so other sources can show more. The archives hold no editor or assistant settings; how common automatic start commands are was not measured. The rules were tested on harmless stand-ins, not on real malware.

On 2026-12-26 the user also asked for checksum comparisons and unusual dependency sources and approved the three added sentences. Checksums are not compared with the public registry: that would send package names and versions, and package managers check them against the lockfile when they install. The rules were run over 50 lockfiles with about 13,500 entries, 19 of them generated for common JavaScript projects and most others from the same archives. One false alarm, a package patched by Yarn, was fixed; none remained. Old lockfiles that record `http://` addresses of the registry were not among them and will be reported.

Risks: false alarms remain possible, and changed or well disguised attacks are not found. The report therefore asks for a check and never states that a repository is compromised or clean.
