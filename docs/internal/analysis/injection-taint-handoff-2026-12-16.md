# Übergabe zur Taint-Analyse von Injection-Findings

Stand 16. Dezember 2026. Die [abgestufte Vertiefung](../../../specs/changes/injection-review-depth/proposal.md) ergänzt Phase 2 auf dem Feature-Branch. Für Messungen mit echten Modellantworten fehlt weiterhin ein eigener Auftrag mit Budget.

## Ergänzung nach dem Review

- Die [Leselimits](../../../scripts/runtime/assessment_host.py) gelten pro Auftrag der unabhängigen Prüfung. Quick erlaubt eine weitere Runde mit bis zu zwölf Ausschnitten, Standard drei Runden mit insgesamt 24 und Thorough sechs mit insgesamt 48. Ein fertiges Ergebnis beendet den Auftrag. Das Gesamtbudget bleibt unverändert.
- Die [Quellenauswahl](../../../scripts/contexts/multi_repo_analysis.py) sucht in den erlaubten Dateien nach möglichen Aufrufern, Schreibstellen und Hilfsfunktionen. Der Suchlauf betrachtet pro Auftrag bis zu 1.024 Dateien, zwei Millionen Bytes und 50.000 Zeilen. Namen liefern Hinweise. Erst die unabhängige Prüfung bewertet die tatsächlichen Pfade.
- Die [Regressionstests](../../../tests/test_injection_depth.py) prüfen zwei Aufrufer in mehreren Dateien mit einem geschützten und einem ungeklärten Pfad. Sie verfolgen vorgegebene Entscheidungen für alle hinterlegten Injection-CWEs aus Survey oder Scanner mit und ohne anschließende Verifikation durch die Zusammenführung. Weitere Tests prüfen die Leselimits, mobile SQL-Regeln, neue Abuse-Case-Funde und ausgeschlossene Stellen im Verifikationsanhang.
- Ein synthetischer Vergleich von Markdown, HTML, PDF und SARIF deckt bestätigte, offene, widerlegte und ausgeschlossene Fälle ab. Die erzeugten PDF-Seiten wurden visuell geprüft. SARIF kennzeichnet Widersprüche als Hinweis ohne Bewertung oder Fix.

## Phase 2 · Umsetzung

Die freigegebenen Änderungen an REQ-008, REQ-009 und REQ-054 stehen im [Änderungsvorschlag](../../../specs/changes/injection-value-paths/proposal.md). Die [Anleitung](../../security-assessment.md#how-injection-findings-are-rated) beschreibt die sichtbaren Ergebnisse.

- **Erkennung.** Die [Scannerregeln](../../../data/source-auth-checks.yaml) berücksichtigen unter anderem Spring JDBC, teilweise gebundene JPA-Abfragen, Stringverkettung in JavaScript und TypeScript, Prisma und SQLAlchemy. Bei einfachen Zuweisungen in Python und JavaScript prüft der Scanner die unmittelbar folgende Zeile. [SQL-Prüfstellen](../../../data/code-sites.yaml) können auch ohne direkten Treffer die Verifikation auslösen.
- **Herkunft und Schutz.** Das unabhängige Review dokumentiert für jeden eingefügten Wert und Aufruferpfad Herkunft, Weitergabe, Schutzwirkung und offene Fragen in `input_source.values`. Pro Entscheidung sind bis zu 16 Einträge und acht Belegstellen möglich. Reicht der Platz nicht, soll das Review die Lücke ausdrücklich als unbekannt ausweisen. Der [Validator](../../../scripts/contexts/multi_repo_analysis.py) prüft die Belegverweise innerhalb der jeweiligen Entscheidung. Bestätigte Ausnutzbarkeit setzt externen Einfluss und fehlenden oder unwirksamen Schutz auf demselben Pfad voraus.
- **Tiefe und Kosten.** Quick beginnt mit naheliegenden Belegen, Standard verfolgt Aufrufe über Dateien hinweg und Thorough untersucht zusätzlich alternative Pfade und Transformationen. Die Bewertungsregeln gelten weiter. Die aktuellen Leselimits stehen oben. Mehr Kandidaten können zusätzliche Modellkosten und Quelltextübertragung verursachen.
- **Bericht.** Die [Übersicht](../../../scripts/renderers/compose_threat_model.py) nennt den Ausnutzbarkeitsstatus. „Check first“ ist bei eingeklappten HTML-Karten sichtbar. Die Karten trennen Herkunft, Schutz, Erreichbarkeit und Ausnutzbarkeit. Bei ausgeschlossenen Stellen steht, ob ein Review, ein Scanner oder eine unbekannte Grundlage vorliegt. Ältere Ergebnisse bleiben ohne neue Modellaufrufe lesbar.
- **Konsole.** „Taint review“ zeigt je Komponente die Zahl der Injection-Kandidaten in aktiven Review-Aufträgen. Der Balken gilt für die gesamte Komponente. Parallele Aufträge zählen gemeinsam, auch bei Abbruch wird der Zähler bereinigt. Im Textprotokoll stehen Beginn und Ende. „Injection“ fasst am Ende der Konsolidierung die Findings nach Herkunft zusammen und zählt ausgeschlossene Fundstellen getrennt. Wiederholte Prüfungen können denselben Kandidaten betreffen. Die Anzeige selbst verursacht keine Modellaufrufe.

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

## Offline-Prüfung nach dem Review

Das Offline-Gate mit dem unten genannten Basiscommit bestand in beiden Testblöcken (1.174 und 169 Tests). Die Referenzvergleiche für Markdown und SARIF bestanden ebenfalls. Für den zusätzlichen historischen Replay-Test fehlt die lokale, nicht versionierte Datei `tests/fixtures/e2e/_last-run/threat-model.yaml`. Es wurde kein Live-Lauf gestartet.

## Frühere Offline-Prüfung vor dem Review

- `make check-analyzer BASE=649df4bf06a6af94a1da8f1be9ce07e43f688b66` lief vor der Konsolenerweiterung. Im ersten Testblock bestanden 1.167 Tests. Sieben Tests verweigerten Ausgabeverzeichnisse unter `/tmp/.git`. Alle sieben bestanden gezielt mit `TMPDIR=/var/tmp`. Der separat ausgeführte Folgeblock bestand mit 169 Tests. Das vollständige Gate wurde danach nicht erneut ausgeführt.
- Die gezielten Tests für Scanner, Prüfkandidaten, Review, Zusammenführung, Bewertung, Schemata und Referenzexporte bestanden. Die [SQL-Beispiele](../../../tests/test_source_auth_scanner.py) decken Java, TypeScript, Python, C#, Go und PHP ab. Die [Review-Tests](../../../tests/test_multi_repo_analysis.py) prüfen 14 CWE-Zuordnungen und drei Tiefen mit vorgegebenen Antworten zu Requestwerten, gespeicherten Werten und Mandanteneinstellungen.
- Die [Konsolentests](../../../tests/test_multi_repo_assessment.py) prüfen parallele Aufträge, Abbruch, Protokoll und Darstellung bei 80 und 140 Spalten. Die ergänzenden 231 Tests zu Fortschritt und Laufzustand bestanden. Ruff, Spezifikationsprüfung und Diff-Prüfung bestanden ebenfalls.
- Die Referenzvergleiche für Markdown und SARIF bestanden. Eine synthetische Probe bestätigte die Angaben in Markdown, HTML und der PDF-Druckvorlage. Die PDF-Datei wurde erzeugt. Es gab weder einen Live-Lauf noch einen Lauf der gesamten Testsuite.

Für lokale Prüfungen wurde die Python-3.12-Umgebung unter `/home/mrohr/appsec-analyzer/.venv` verwendet. Mit `TMPDIR=/var/tmp` lagen temporäre Ausgaben außerhalb des Checkouts unter `/tmp/.git`. Vor neuen Änderungen den aktuellen Stand prüfen und die betroffenen Tests anhand der Bindungen auswählen. Die Auswahl für den gesamten Controller umfasst auch viele lange, fachfremde Simulationen.

```sh
git status --short --branch
git merge-base dev HEAD
export PATH="/home/mrohr/appsec-analyzer/.venv/bin:$PATH"
export PYTHONPATH=.:scripts TMPDIR=/var/tmp
python3 scripts/check_specs.py --for scripts/model/merge_threats.py
```

## Offene Qualifikation

Die Beispiele prüfen die Verarbeitung vorgegebener Entscheidungen. Sie messen weder die Erkennungsrate für einzelne Frameworks noch die Vollständigkeit des statischen Suchlaufs. Ohne passende CWE-Zuordnung löst ein Titel allein keine Injection-Prüfung aus.

Erst mit freigegebenem Budget messen, wie zuverlässig reale Modellantworten die Quellen und Schutzmaßnahmen erkennen und wie sich Kosten und Quelltextübertragung verändern. Für einen Vergleich eignen sich dieselben Fundstellen in Quick, Standard und Thorough, einschließlich indirekter Aufrufe und gespeicherter Werte.
