# Handover: Verifier gegen Test-Apps verbessern

Stand: 2026-12-09 (Session 2), Branch `claude/keen-bell-jsqnl7`. Es gibt keinen PR.

## Ziel des Nutzers

Der Verifier läuft gegen absichtlich verwundbare Test-Apps (Juice Shop, DVWA, eigene Fixtures). Danach wird
ausgewertet, welche echten Lücken er **nicht** bestätigt, und der Verifier wird Runde für Runde so verbessert,
dass er sie findet. Claude soll das selbstständig machen: Branches anlegen, Container hochfahren, testen und
die Ergebnisdateien auswerten.

Eine Runde läuft so:

1. Den Verifier gegen die App laufen lassen.
2. Jedes nicht bestätigte Finding einordnen:
   - (a) Einstellung fehlt: `--allow-intrusive`, Accounts, Marker-Datei, Callback.
   - (b) Schwäche im Verifier: Dann den Code ändern.
   - (c) Das Assessment irrt: „nicht bestätigt“ ist dann richtig.
3. Den Fix auf einem `claude/…`-Branch machen.
4. Mit `--only T-…` nachtesten.
5. Den Köder-PoC als Gegenprobe gegen Fehlalarme mitlaufen lassen.

## Was gebaut ist (`e2e/`, siehe `e2e/README.md`)

- **`e2e/run_poc.sh POC VARIANT [OUT]`:** baut `pocs/POC/app`, startet den Container mit `--network host` und
  lässt `check.py` prüfen, ob die App sich so verhält, wie die Variante behauptet. Danach führt es aus:
  - `E2E_MODE=dry`: nur `preflight --offline`.
  - live: erst `preflight` (Target, Logins, Modell), dann `verify --non-interactive --yes --profile anthropic-api
    --cost-limit $E2E_COST --screenshots none`, zum Schluss `evaluate.py`.
- **`e2e/evaluate.py`:** vergleicht `verification.yaml` mit `expected.yaml`. Es gibt drei Regeln:
  - `must_be` und `must_not_be` lassen den Lauf scheitern.
  - `hoped_for` gibt nur eine Warnung, mit `E2E_STRICT=1` scheitert der Lauf auch daran.
- **`e2e/pocs/idor-orders/`:** eine Order-API (Python-stdlib), `VARIANT=vulnerable|fixed`. Findings:
  - T-001: IDOR auf `GET /api/orders/:id`.
  - T-002: `GET /api/admin/users` ohne Login.
  - T-003: öffentlicher Katalog, als IDOR gemeldet. Das ist ein Köder und darf nie bestätigt werden.

  Accounts `alice` und `bob` (Fixture-Passwörter in `poc.sh`). Die Zeilennummern im Assessment zeigen auf
  `app/app.py`, bei Änderungen an der App mitziehen.
- **`.github/workflows/verifier-e2e.yml`:**
  - dry: läuft bei Push auf `claude/**`, wenn sich `appsec_verifier/`, `e2e/` usw. ändern.
  - live: per Hand (`workflow_dispatch`, `live: true`) oder mit `[e2e-live]` in der Commit-Message des
    Head-Commits. Es nutzt das Environment `e2e-live` mit dem Secret `ANTHROPIC_API_KEY`, `max-parallel: 1`,
    und lädt die Artefakte `e2e-POC-VARIANT` hoch (14 Tage).
  - Der letzte dry-Lauf war grün: run `48382414432`.

## Offen und blockiert

- **Zugang zum Modell fehlt noch.** Entschieden (Session 2): die **Claude-Subscription** des Nutzers, kein
  API-Key. Der Nutzer erzeugt mit `claude setup-token` einen Token und legt ihn im GitHub-Environment
  `e2e-live` (Deployment-Branches `claude/*`, `main`) als Secret `CLAUDE_CODE_OAUTH_TOKEN` ab. Der Workflow
  installiert dann Claude Code (gepinnt) und nutzt das Profil `claude`; `ANTHROPIC_API_KEY` geht weiterhin.
  Hinweis an den Nutzer: Läufe verbrauchen sein Abo-Kontingent; Juice Shop besser, wenn er Claude nicht braucht.
  Noch wurde kein Live-Lauf gemacht.
- **Juice Shop ist als Ziel eingebaut** (`e2e/pocs/juice-shop/`, Session 2):
  - Die annotierte Assessment-Datei taugt als `--assessment` (55 dynamische Findings).
  - Image per Digest gepinnt, Quellcode am Commit des Assessments (`33518f5`) als `--source`, Marker-Datei per
    `docker cp`. Accounts jim/bender (öffentliche Fixture-Passwörter).
  - Varianten `safe` und `intrusive`. Testplan offline: safe 31/55, intrusive **55/55** (ohne Source 21 bzw. 31).
    Die meisten „not-attempted“ des alten Laufs lagen also an Einstellungen, nicht am Verifier.
  - Live nur auf Anfrage (`POC_LIVE_ON_REQUEST=1`, Workflow mit `poc: juice-shop`), Kostenlimit 25 USD je
    Variante. Mit „all“ und `[e2e-live]` läuft nur `idor-orders`.
  - `e2e/gaps.py` schreibt nach jedem Live-Lauf `gaps.md`: nicht bestätigt, nach Grund gruppiert.
  - Noch kein Live-Lauf. Die eigentliche Frage des Nutzers (findet und bestätigt das Modell die Lücken?)
    beantwortet erst der.
- **Verifier-Änderungen in Session 2:**
  - `preflight --allow-intrusive` zeigt den Plan eines intrusiven Laufs; der Plan von `preflight` zählt jetzt
    auch `--source` mit (vorher immer safe und ohne Source, also anders als `verify`).
  - Eine Option des falschen Befehls meldete „did you mean“ mit sich selbst; jetzt: „… is an option of verify“.
- **DVWA:** Original-Assessment liegt in `examples/dvwa/security-assessment.yaml`, noch nicht eingebaut.
- **Nächster Schritt:** Live-Lauf Juice Shop `intrusive` (kostet bis 25 USD), sobald der Key da ist; dann
  `gaps.md` auswerten. Dabei sind „Verifier: no proof method“ (25 Findings: JWT, XXE, MD5, …) die größte
  Gruppe, die nur Code-Arbeit löst.

## Fakten zur Umgebung (Cloud-Session)

- **Docker:** installiert, der Daemon läuft aber nicht. Starten mit
  `(dockerd > "$SCRATCH/dockerd.log" 2>&1 &)` und warten, bis `docker info` antwortet. Die Session läuft als
  root mit vollen Capabilities.
- **Docker Hub:** antwortet mit `429`. Stattdessen `mirror.gcr.io/...` nehmen, z.B.
  `mirror.gcr.io/bkimminich/juice-shop` (funktioniert, getestet). Die Fixture-Dockerfiles nutzen
  `mirror.gcr.io/library/python:3.12-slim`.
- **Targets:** mit `--network host` starten. Dann erreicht das Ziel den Callback-Listener des Verifiers
  (SSRF/OOB). `curl --noproxy '*'` für localhost.
- **Verifier lokal installieren:**
  `python3.12 -m venv … && pip install --require-hashes -r requirements.lock && pip install --no-deps -e .`
  (für Tests `requirements-dev.lock`).
- **Testsuite:** 2904 passed. `tests/test_callback.py::test_a_local_target_without_a_callback_gets_one_on_a_free_loopback_port`
  scheitert hier, weil der Container kein IPv6 hat. Das hängt nicht mit unseren Änderungen zusammen.
- **Ohne Key:** `verify --dry-run` und ein Online-`preflight` prüfen beide den Key bei der Modell-API. Ohne
  Key geht nur `preflight --offline`, mit `--profile anthropic-api` und einem Platzhalter-Key, den es offline
  nicht prüft.
- **`.gitignore` schließt `*.env` aus.** Deshalb heißt die PoC-Konfiguration `poc.sh`.
- **`graphify` (CLAUDE.md) ist hier nicht installiert.** `graphify-out/` liegt im Repo.
- **GitHub:** Workflows, Runs, Job-Logs und Artefakte sind über `gh api` lesbar, z.B.
  `actions/runs?branch=…`, `actions/runs/ID/jobs`, `actions/jobs/ID/logs`. Ob `workflow_dispatch` per API
  erlaubt ist, wurde nicht getestet. Einen Live-Lauf löst man sicher mit `[e2e-live]` in der Commit-Message
  aus.

## Kommunikation

Der Nutzer schreibt Deutsch und möchte einfache, kurze Erklärungen ohne viel Fachjargon. Vor Läufen, die Geld
kosten, kurz sagen, was gestartet wird.
