# Übergabe zur Taint-Analyse von Injection-Findings

Stand 16. Dezember 2026. **Alle fünf P0-Korrekturen aus Phase 1 sind in `34d7cbcbd0e380c67857fd31e3d1777007a7deae` umgesetzt. Phase 2 ist offen.** Die vollständige Testmatrix über Sprachen, Herkunft, Produzenten und Analysetiefen steht noch aus.

## Einstieg für die nächste Session

Der lokale Worktree liegt unter `/home/mrohr/appsec-analyzer-injection` auf dem Feature-Branch `claude/elegant-thompson-d6oyey`. Ziel eines späteren Pull Requests ist `dev`. Die Phase-1-Commits liegen lokal. Der ursprüngliche Review bezog sich auf `b0b958b3` gegenüber `649df4bf`.

Diesen Startauftrag kannst du in eine neue Session kopieren.

```text
Arbeite im Worktree /home/mrohr/appsec-analyzer-injection auf dem bestehenden Feature-Branch claude/elegant-thompson-d6oyey an Phase 2 weiter. Lies AGENTS.md und docs/internal/analysis/injection-taint-handoff-2026-12-16.md. Prüfe den aktuellen Stand und grenze die offenen Punkte aus Phase 1 von den Erweiterungen in Phase 2 ab. Beginne mit der Abdeckung und der Berichtsdarstellung. Lege mir geänderte Nutzerzusagen mit Akzeptanzpunkten, Kosten und Datenübertragung vor und warte auf meine Freigabe. Verwende gezielte Offline-Tests. Keine Live-Modellaufrufe, Commits, Merges oder Pushes ohne gesonderten Auftrag.
```

## Bereits getroffene Entscheidungen

Maßgeblich sind [Anforderungen](../../../requirements.md), [Akzeptanzvertrag](../contracts/requirement-acceptance.md), [Testbindungen](../../../data/requirement-bindings.yaml) und [Projektregeln](../../../AGENTS.md). Die Vorschläge zur [Bewertung nach Herkunft](../../../specs/changes/rate-injection-by-input-source/proposal.md) und zur [Prüfung nach automatischen Checks](../../../specs/changes/review-injection-after-post-check/proposal.md) dokumentieren die Entscheidungen.

- **REQ-009** Wenn für alle eingefügten Werte Konstanten oder für Anwendungsnutzer unveränderliche Konfiguration belegt sind, erscheint die Stelle unter „Insecure practices without a finding“. Sie bekommt keine Risikostufe, auch kein Low. Das gilt auch bei einer ursprünglichen Bewertung als Critical.
- **REQ-009** Bleibt die Herkunft eines Werts ungeklärt oder fällt das Review aus, bleibt das Finding höchstens Medium, mit „Check first“ und ohne CVSS. Datenbankinhalte, Uploads, Nachrichten, andere Dienste und über die Anwendung änderbare Einstellungen zählen als externe Quellen. Externer Einfluss allein belegt keine Ausnutzbarkeit.
- **REQ-040** Die Ausnahme für automatische Bestätigungen wurde für Injection-Findings aufgehoben. Auf jeder Tiefe prüft ein unabhängiges Review die Herkunft, auch nach erfolgreichem Post-Check. Ein vorhandenes Review kann denselben Prüfgegenstand abdecken. Ein ausschließlich durch Verifikation erkanntes und anschließend widerlegtes Finding bleibt mit Begründung sichtbar und zählt nicht zur Bewertung. Zusätzliche Reviews können Kosten und Quelltextübertragung erhöhen.
- **REQ-008 und REQ-054** Der Bericht unterscheidet belegte Ausnutzbarkeit und unsichere Praxis. Er zeigt einen vorhandenen Datenfluss oder die belegbaren Teile des Angriffspfads und offene Fragen.

Die Herkunftsprüfung betrifft `assess`. Die Befehle `scan-sources` und `score` bleiben deterministisch und ohne Modellaufrufe. Ein ausgefülltes Feld `input_source` belegt für sich keine vollständige Taint-Analyse. Die Zuordnung hängt von den [Injection-CWEs](../../../scripts/shared/_injection.py) ab.

## Phase 1 · Umgesetzte P0-Korrekturen

| Bereich | Ergebnis | Regressionstests |
| --- | --- | --- |
| [Scanner](../../../scripts/analyzers/injection_source.py) und [Merge](../../../scripts/model/merge_threats.py) | Der Scanner gibt Hinweise zu einfachen Ausdrücken. Gleichnamige Parameter, lokale Neuzuweisungen, SpEL, Klammern in SQL-Templates und mehrteilige Pfade sind abgedeckt. Bei ausgefallenem Review reicht ein Scannerhinweis nicht zum Ausschluss. | [Scannerfälle](../../../tests/test_source_auth_scanner.py) und [Review-Ausfall in allen drei Tiefen](../../../tests/test_multi_repo_builder.py) |
| [Verifikation und Zusammenführung](../../../scripts/model/merge_threats.py) | Die Herkunft wird auch bei eigenständigen Verifikationsfindings ausgewertet. Für die Wiederverwendung einer Prüfung zählen Komponente, Fundstelle, CWE-Familie, Routen und Mechanismus. Eine offene Herkunft bleibt nach dem Zusammenführen sichtbar. | [Modellaufbau](../../../tests/test_multi_repo_builder.py), [Gruppierung](../../../tests/test_merge_threats.py), [Verifikation](../../../tests/test_case_outcomes.py) und [Controller](../../../tests/test_multi_repo_controller.py) |
| [Review-Validator](../../../scripts/contexts/multi_repo_analysis.py) | Ein Review darf bei unbekannter Herkunft eine unsichere Praxis bestätigen. Zur Bestätigung der Ausnutzbarkeit muss es externen Einfluss belegen. | [Review-Entscheidungen](../../../tests/test_multi_repo_analysis.py) |
| [Ranking](../../../scripts/model/triage_compute_ranking.py) und [Angriffsketten](../../../scripts/model/promote_verified_abuse_cases.py) | Ein bestätigter Kettenschritt klärt keine offene Herkunft. Die Kette kann Critical sein, ohne das unbestätigte Einzelfinding auf Critical zu heben. Die Hochstufungsregel senkt keine bereits vergebene Bewertung. Die Herkunftsregeln gelten weiterhin. | [Rangliste](../../../tests/test_triage_compute_ranking.py) und [Bestätigung von Kettenschritten](../../../tests/test_promote_verified_abuse_cases.py) |
| [Referenzvergleiche](../../../tests/test_e2e_pipeline.py) | Die geprüften Referenzen enthalten vier zusätzliche Angaben zur Ausnutzbarkeit in Markdown und vier zusätzliche Felder `evidenceTier` in SARIF. | `test_compose_matches_golden` und `test_export_sarif_matches_golden` |

## Stand der Offline-Prüfung

- `make check-analyzer BASE=649df4bf06a6af94a1da8f1be9ce07e43f688b66` bestand mit 1.174 und 169 Tests. Das Gate lief vor den letzten Korrekturen. Danach bestanden die gezielten Nachtests, die Spezifikationsprüfung und die Ruff-Prüfungen der geänderten Dateien. Das Gate wurde auf dem endgültigen Commit nicht erneut ausgeführt.
- Der zusätzliche breite Testlauf wurde vorzeitig beendet. Die bekannten Fehler wurden korrigiert und gezielt nachgetestet. Die noch ausstehenden ausgewählten Prüfungen und die unterbrochenen Tests bestanden. Es gibt kein Gesamtergebnis für diesen breiten Lauf.
- Eine zusätzliche synthetische Probe prüfte 14 CWE-Zuordnungen mit vier vorgegebenen Herkunftsentscheidungen in drei Tiefen. Das prüft, wie der Analyzer die Entscheidungen verarbeitet. Es sagt nichts darüber aus, wie zuverlässig reale Modellläufe die Herkunft erkennen.
- Kein Live-Assessment und keine vollständige Testsuite. Der Vergleich von Markdown, HTML, PDF und SARIF über die gesamte Fallmatrix ist offen.

Für lokale Prüfungen wurde die Python-3.12-Umgebung unter `/home/mrohr/appsec-analyzer/.venv` verwendet. Mit `TMPDIR=/var/tmp` lagen temporäre Ausgaben außerhalb des Checkouts unter `/tmp/.git`. Vor neuen Änderungen den aktuellen Stand prüfen und die betroffenen Tests anhand der Bindungen auswählen. Die Auswahl für den gesamten Controller umfasst auch viele lange, fachfremde Simulationen.

```sh
git status --short --branch
git merge-base dev HEAD
export PATH="/home/mrohr/appsec-analyzer/.venv/bin:$PATH"
export PYTHONPATH=.:scripts TMPDIR=/var/tmp
python3 scripts/check_specs.py --for scripts/model/merge_threats.py
```

## Phase 1 · Offene Qualifikation

Die folgenden Punkte bilden eine Prüfliste für die noch fehlenden Kombinationen. Vorhandene Regressionstests als Ausgangspunkt verwenden und nur fehlende Fälle ergänzen. Für Quick, Standard und Thorough die Herkunft aus Survey, Scanner und Verifikation bis zum endgültigen Ergebnis vergleichen. SQL, NoSQL, Betriebssystembefehle, Code, Ausdruckssprachen, Templates, XSS, SSRF, Pfadzugriffe, LDAP und XPath berücksichtigen. Fehlende oder abweichende CWE-Zuordnungen gesondert prüfen.

1. Vergleiche einen direkten Requestwert, einen zuvor gespeicherten Wert und einen Wert aus einer durch Mandanten änderbaren Einstellung. Alle drei können extern beeinflusst sein.
2. Prüfe eine gebundene Abfrage und eine teilweise gebundene Abfrage mit einem weiteren dynamischen Wert. Die Bindung eines Werts sagt nichts über den anderen aus.
3. Vergleiche zwei Findings an derselben Stelle mit unterschiedlichen Aufrufern. Nach der Konsolidierung muss erkennbar bleiben, welcher Pfad geprüft wurde und wo Belege fehlen.
4. Prüfe die Ergebnisse nach der letzten Bewertungsstufe. Ein früheres korrektes Zwischenergebnis reicht nicht aus, wenn eine spätere Zusammenführung oder Hochstufung die Herkunft oder den Evidenzstatus verändert.

## Phase 2 · Offene Nutzerentscheidungen

Die folgenden Punkte sind Empfehlungen. Geänderte Nutzerzusagen gemäß den Projektregeln vor dem Implementieren zur Freigabe vorlegen. Bei Zustimmung Anforderungen, Akzeptanzvertrag, Bindungen und Änderungsvorschlag zusammen pflegen.

1. **Umfang von REQ-009 und REQ-040.** Für jeden erkannten Injection-Kandidaten auf jeder Tiefe einen Analyseversuch dokumentieren. Jeden eingefügten Wert, seine Herkunft, die Weitergabe, Transformationen, Schutzmaßnahmen und verbleibende Lücken berücksichtigen. Offen ist, ob der Bericht auch für ausgeschlossene und widerlegte Kandidaten jeden Analyseschritt dokumentieren soll. Die Regeln für Post-Checks und die Bewertung sind bereits entschieden.
2. **Ergebnisse.** Taint beschreibt die Beeinflussbarkeit eines Werts. Reachability beschreibt, wer die Stelle unter welchen Voraussetzungen erreicht. Exploitability beschreibt die nachgewiesene Sicherheitsverletzung. Severity bewertet deren Folgen. Die vorgeschlagenen Ergebnisse `Tainted`, `Untainted`, `Sanitized` und `Unknown` sind noch kein Schema. Eine wirksame Schutzmaßnahme gilt nur für den belegten Pfad und Verwendungskontext. Bei gemischten Pfaden darf ein sicherer Pfad keinen unsicheren verdecken.
3. **Tiefe und Kosten.** Quick, Standard und Thorough können unterschiedlich weit verfolgen. Fehlende Aufrufer, unzugängliche Dateien oder ausgeschöpftes Budget als konkrete Lücke nennen. Mehr unabhängige Prüfungen können zusätzliche Modellaufrufe, Quelltextübertragung und Kosten verursachen. Die einfachere Variante nutzt vorhandene Lesebudgets und weist mehr Fälle als ungeklärt aus.
4. **Darstellung nach REQ-008 und REQ-054.** Entscheiden, ob Übersicht und Karten Herkunft, Erreichbarkeit und Ausnutzbarkeit separat zeigen sollen. Für eine strukturierte Aufrufkette benötigen alle Zwischenschritte eigene Belege. Keine Zwischenstationen aus Freitext erfinden. Ältere gespeicherte Ergebnisse ohne neue Felder müssen weiterhin lesbar bleiben.

## Phase 2 · Abdeckung und Bericht

Diese Beobachtungen stammen aus den früheren synthetischen Proben. Prüfe sie zuerst am aktuellen Branch. Ein fehlender direkter Scannertreffer lässt offen, was eine modellgestützte Untersuchung finden würde.

- **Java und Spring Boot.** `JdbcTemplate.queryForList`, `queryForObject` und teilweise parametrisierte JPA-Abfragen mit dynamischem Sortierausdruck lieferten in den Proben weder einen direkten Treffer noch einen SQL-Prüfkandidaten. Controller, Service und Repository gemeinsam testen. `@ConfigurationProperties`, qualifizierte Feldzugriffe und SpEL berücksichtigen.
- **TypeScript und Node.js.** Express und NestJS mit direkten sowie ausgelagerten Handlern prüfen. Bei Stringverkettung und Prisma `$queryRawUnsafe` fehlte der direkte Treffer. Ein Prüfpunkt an der Route kann trotzdem vorhanden sein.
- **Python.** Flask, FastAPI und Django mit Hilfsfunktionen, SQLAlchemy `execute(text(...))` und vorab aufgebauten SQL-Strings prüfen. In den letzten beiden Fällen fehlte der direkte Treffer.
- **Weitere Sprachen.** Den gleichen Testkatalog auf C#, PHP und Go ausweiten. Diese Sprachen wurden hier nicht praktisch qualifiziert. Vor neuen Parserabhängigkeiten den Nutzen gegenüber den vorhandenen Scannern und der modellgestützten Prüfung abwägen.

Im [Renderer](../../../scripts/renderers/compose_threat_model.py) zeigen die Karten in Kapitel 8 bereits „Exploitation“, „Data flow“ und gegebenenfalls „Check first“. Die Spalte „Reliability“ in der Übersicht gibt an, wie sicher die Einschätzung ist. Der Ausnutzbarkeitsstatus fehlt dort. Im [HTML-Export](../../../scripts/exporters/export_html.py) sind Karten ab Medium abwärts eingeklappt. Kapitel 7 nennt ausgeschlossene Stellen und Quellen. Bei älteren gespeicherten Ergebnissen kann die Angabe allein auf dem Scanner beruhen. Prüfen, wie sich diese Fälle von unabhängig geprüften Quellen unterscheiden lassen.

Für die Abnahme bestätigte, unklare und ausgeschlossene Fälle in Markdown, HTML, PDF und [SARIF](../../../scripts/exporters/export_sarif.py) vergleichen. Bei unklaren Fällen prüfen, ob der Hinweis schon vor dem Aufklappen sichtbar ist. Eine optionale Zusammenfassung sollte Kandidaten und endgültige Findings getrennt zählen.
