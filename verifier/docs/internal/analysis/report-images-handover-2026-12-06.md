# Handover: images in the reports and a visible missing proof browser (2026-12-06)

## Status

- WP1 and WP2 are built and committed on `main`: 25f19e9 (VER-035 wording and docs), a1a036e (WP1), 9b9b058 (WP2), 3c9d039 (graph). What was built is in their commit messages; the sections on causes and WP1/WP2 below are kept as the record of what was agreed.
- WP3 is committed in appsec-analyzer-test: 16cc8a2 (`run-suite.py --local-verifier` beside the container mode, which stays the default) and d584918 (the GitHub runner verifies with the proof browser and keeps the run directories as an artifact). Venv per commit from the suite's clone and `requirements.lock`; the app's port published on 127.0.0.1 only; no host networking, so SSRF and out-of-band findings stay unconfirmed in local mode; the mode shows in the header, the Verifier step, the commit message and `verifier.mode` in `run-verification-*.json`. Details in that repository's README.
- Checked against real runs (2026-12-12): the GitHub runner run `20261206-155331` (Juice Shop, standard) has 18 PNGs, 10 of them embedded in the annotated HTML, the first real run that does (cause 5). Since 50a153d the report is also written as `verification.html`; the intrusive run of 2026-12-11 (`~/run-intrusive-20261211-070418`) embeds 36 of its 52 PNGs there. Runs in the container still take no images, as intended.
- All three work packages are done; nothing in this handover is open.

Agreed with the maintainer in conversation. The facts below were checked against the code at d08bbee. Work directly on `main` (maintainer's choice); other sessions use the same checkout, so commit only your own hunks and only when asked.

## Trigger

The suite run `/home/mrohr/appsec-analyzer-test/.work/verify/main/juice-shop/standard/20261206-132342/` (Juice Shop, standard depth, 29m55s, $13.59, 6 verified, 11 undecided) produced an `appsec-assessment-juice-shop-standard.annotated.html` without a single image. The maintainer wants the relevant proof images in the report.

## Causes (verified)

1. No image was taken at all. `evidence/` holds 14 HAR and 6 exchange JSON files, no PNG; `verification.md` says per finding "Application screenshot: none, the proof browser is unavailable."; the 10 XSS findings ended "needs proof browser". `run-suite.py` always runs the Verifier in its container image (`class Verifier`, run-suite.py:810, `docker run --network container:<app> --cap-drop ALL --security-opt no-new-privileges`), and that image has no Chrome (Dockerfile comment, docs/container.md:11). Without Chrome there are neither application screenshots nor HTTP images, since those are rendered in Chrome too.
2. The console did not say so before the run. `_proof_browser` (cli.py:1530) returns `unavailable (<reason>); XSS findings cannot be confirmed`, and the filter at cli.py:996 drops every settings line that starts with `unavailable` and ends with `cannot be confirmed` ("what is missing is said once, in the test plan"). The test plan names the missing browser only for the XSS findings, never that every finding loses its screenshots and HTTP images. docs/specification.md:278 says "Without Playwright or Chrome the `Browser` line in the run settings says so", so showing the line restores what the specification already says. Check the filter's origin with `git log -S` before changing it.
3. In the container the hint misleads: `ProofBrowser.check_available` (tools/browser.py:623) with `_playwright_install_command` (:163) suggests `/usr/local/bin/python3.12 -m pip install playwright==1.64.1` and installing Chrome, which cannot help there; the test plan repeats "install Playwright and Google Chrome" (cli.py:1642, `_run_hints` cli.py:1688).
4. Even with Chrome the reports embed only application screenshots: `_application` (verify/report.py:952) and the "Exploit in the application" part of `_poc_markdown` (:1057). HTTP images and the evidence review's explanation panels appear only as file names in the `files:` footer (:943). This follows VER-035 as changed in 2c12d08 (2026-11-08). In `examples/juice-shop/result` 1 of 19 PNGs is embedded.
5. The annotated HTML copy embeds what the Markdown names as `![alt](evidence/….png)` on a line of its own (`_md_figure` verify/annotated_report.py:718, `_data_uri` :728: path must match `_SHOT`, no symlink, PNG or JPEG magic bytes, at most `MAX_FIGURE_BYTES` 16 MiB). Only tests/test_annotated_report.py:420 covers this; no real run has produced an annotated HTML with images yet (feature 553ac33, every run since was in the container).

## Decided with the maintainer

1. VER-035, approved wording, apply verbatim. Replace "HTTP screenshots are saved under `evidence/` for later use and are not embedded in the report." with "HTTP screenshots and the other images of a finding are saved under `evidence/`; the report also shows them for a finding verified with or without exploit (VER-066), not for other verdicts."
2. The verdict alone selects: a result whose verdict is in `VERIFIED_VERDICTS` (verify/report.py:58: `confirmed`, `shown-without-exploit`) shows every image its evidence record lists; results of other verdicts show none (the files stay in `evidence/` and in the `files:` footer). No selection by file name or image kind, so it holds for every class and target.
3. That includes the evidence review's explanation panels (`presentation_review: true`, verify/evidence_review.py:355). They carry the test agent's revised explanation, which no Markdown or HTML report shows otherwise (only `verification.yaml`); for T-058 in the Juice Shop example it is the limit "the /support/logs part … was not tested".
4. Why other verdicts are left out, from the DVWA runs of 2026-11-13 to 15 in `~/.local/share/appsec-verifier/runs/dvwa/`: T-044 and T-046 (inconclusive) show only normal requests without the payload and "HTML omitted"; the T-002 explanation panel (inconclusive) is the agent's working note ("I lack recorded request/response bodies …"). In run 2026-11-14T20-23-50 this drops 7 of 19 recorded images.
5. The text excerpts stay; the images come before them. Applies to `verification.md` and to both annotated copies (VER-038), since both use `_poc_markdown` (report.py:941 and annotated_report.py:345).
6. Chrome inside the container is not pursued: it would need seccomp or `SYS_ADMIN` loosening that the browser's isolation (`unshare --user --net`) is meant to avoid.

## Work packages

### WP1: say before the run that there will be no images (message change, no requirement)

- When the proof browser is unavailable, the `Browser` settings line stays visible and says what the run loses: XSS findings cannot be confirmed (when one is selected) and no finding gets screenshots or HTTP images (when a screenshot class is selected). Keep the reason and hint said once (test plan or settings line, not both).
- In the container image the hint says to run the Verifier from an installation outside a container (docs/container.md) instead of the pip command, in `check_available` and in the test plan's hint. Detection is open: an `ENV` marker in the Dockerfile's final stage (check tests/test_container_image.py and the Dockerfile row under "Relation to AppSec Analyzer" in AGENTS.md; note the deliberate difference in a comment) or `/.dockerenv` and `/run/.containerenv`. Recommended: the `ENV` marker, because it names exactly this image.
- Tests that touch this: tests/test_endpoints.py:404 and :426, tests/test_browser.py:417. Add: the line is shown with an XSS finding selected; the container hint.
- Docs: docs/cli.md where the run settings are described, docs/container.md:11 (also no HTTP images), docs/specification.md:278 if wording changes.

### WP2: images in the reports (VER-035)

- requirements.md:93: the approved sentence.
- `_poc_markdown`: for a verified result, every image evidence entry (`kind: screenshot`, PNG or JPEG path) that `_application` does not already show, as `![<label> <path>](<path>)` lines before the step excerpts. It must also appear where the function returns early (`if not poc.get("steps") or not (steps or poc.get("shown"))`), for example when a limit stopped the finding. Heading: "Evidence images" (the term of docs/cli.md:180) or inside "Proof of concept"; decide from a rendered sample.
- verify/annotated_report.py: the embedding path stays as it is (do not widen `_SHOT` or `_data_uri`). Its texts say "screenshot" (docstring lines 6 and 19 to 23, `_md_figure`, "Screenshot not embedded" asserted at tests/test_annotated_report.py:427); adjust where an HTTP image makes them wrong and name any changed assertion in the summary. Check how 1200 px wide, tall HTTP images look under `img.ver-shot{max-width:100%}` in the Analyzer's HTML layout.
- Texts that become wrong: verify/poc.py:35 ("saved for later use, not embedded"), verify/evidence_review.py:317 (comment: panels are not embedded, so their height is no presentation issue), docs/specification.md:312 and :745, docs/how-verification-works.md:284, README.md:175 if needed, docs/cli.md where the report's content is described. Keep the evidence reviewer's behaviour (VER-042 unchanged, no model cost); only its stated reason changes.
- Tests: `verification.md` and the annotated HTML show an HTTP image and an explanation panel for a confirmed result and none for an inconclusive one; the application screenshot is not shown twice; a rejected file (symlink, wrong magic bytes) stays "not embedded".
- Offline check with real images, without a run: `examples/juice-shop/result` (19 PNGs, all 7 results confirmed) and `~/.local/share/appsec-verifier/runs/dvwa/2026-11-14T20-23-50` (mixed verdicts). Examples are fixed inputs: copy them into the scratchpad, never edit them. `annotate_html` needs an Analyzer HTML report whose anchors match the findings; build a small one in the scratchpad or use a test fixture. Render the result in Chrome and judge it from the picture (memory: evidence images look professional).

### WP3: the suite runs the Verifier with a browser (repository appsec-analyzer-test)

- Decided (2026-12-06): an option beside the container mode, not a replacement. The container mode stays the default: it runs without privileges and confirms SSRF and out-of-band findings through the loopback callback, but takes no images. The option gives screenshots, HTTP images and XSS confirmation.
- Facts: the suite clones the Verifier, builds its image and runs it in the app container's network namespace (`class Verifier`, run-suite.py:810), so the target is `127.0.0.1:<port>` and the auto callback listener on loopback is reachable by the app (console line "Callback: 127.0.0.1:43675 (the target must reach this machine's loopback, not via docker -p)"). Google Chrome 148 is installed on the host; Playwright is in none of the local venvs. After a1a036e a container run shows the `Browser` line and points to an installation outside a container.
- Decided and built in 16cc8a2 (see Status); the questions as they were asked:
  1. Where the local Verifier comes from: the suite's clone plus a venv from `requirements.lock` (pins `playwright==1.64.1`), or another installation.
  2. How it reaches the app: publish the app's port on `127.0.0.1` only.
  3. The callback: from a published port the app container cannot reach the host's loopback, so SSRF and out-of-band findings stay unconfirmed in local mode, unless the app container uses host networking, which exposes the vulnerable app on every host interface and needs an explicit decision.
  4. The option's name and how the run directory and console say which mode ran.
- `/home/mrohr/appsec-analyzer-test` is not writable from the sandboxed Bash; edits there need the Write/Edit tools or an unsandboxed command with permission. Chrome and browser tests run only outside the Bash sandbox.

## Checks

`ruff check .`, the focused tests of the changed modules, then `python3 -m pytest -q` once, unsandboxed (tests/test_progress.py expects an `img` row that needs Chrome). Run `graphify update .` after code changes. Before asking for a commit: show the new tests red against HEAD (`git archive HEAD` into the scratchpad) and green with the change. No real `verify` run without the maintainer's explicit request and a cost limit (AGENTS.md).
