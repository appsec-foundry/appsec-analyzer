# Graph Report - appsec-verifier  (2026-12-06)

## Corpus Check
- 222 files · ~829,446 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 18 file(s) not represented in the graph (top: .har 7, (none) 6, .lock 2)

## Summary
- 8121 nodes · 22096 edges · 307 communities (273 shown, 34 thin omitted)
- Extraction: 92% EXTRACTED · 8% INFERRED · 0% AMBIGUOUS · INFERRED: 1730 edges (avg confidence: 0.87)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `3c9d039b`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- Agent tools tests
- test_hosts.py
- Request derivation tests
- SessionManager
- tools.py
- cli.py
- test_preflight_checks.py
- poc.py
- test_evidence_review.py
- Resp
- Proof of concept tests
- OpenAIHost
- annotated_report.py
- Run budget and limits
- test_browser_login.py
- Run progress tests
- test_controller.py
- report.py
- Console output tests
- test_scope_guard.py
- Parallel execution deadlines
- Experiment tests
- Auth flow tests
- main
- Endpoint
- progress.py
- json
- Browser live tests
- test_report.py
- access_policy.py
- Failure handling tests
- Context
- build_guided_parser
- Proof check tests
- replace
- Test accounts
- presentation.py
- ProbeResult
- printable
- HTML login
- Guided run
- PoC render tests
- json
- DVWA weak crypto findings
- Guarded HTTP client and probes
- Tests existing record
- Tests host anthropic
- loop.py
- _login_ctx
- Verification
- experiments.py
- Security assessment
- run_verification
- Tests technical review
- GuardedHttpClient
- test_browser_evidence.py
- Browser
- test_callback.py
- Security assessment (2)
- Cli
- Tests auth
- Security assessment dvwa standard 0.1.0
- hosts.py
- Tests earlier confirmations
- Security assessment.annotated
- Derivation
- Security assessment (3)
- test_source_reader.py
- _confirm
- Security assessment (4)
- Container
- Tests container image
- RunProgress
- Unusable
- Proof shape gaps 2026 11 10
- Tests guided
- test_priority1_coverage.py
- test_annotated_report.py
- Anthropic model catalog
- Security assessment dvwa standard 0.1.0 (2)
- Handover: images in the reports and a visible missing proof browser (2026-12-06)
- test_access_without_credentials.py
- Security assessment.annotated (2)
- hosts.py
- Security assessment dvwa standard 0.1.0 (3)
- AGENTS
- test_cost_followup.py
- Model catalog
- Security assessment dvwa standard 0.1.0 (4)
- Security assessment (5)
- Paste
- Handover: sign-in in a browser the Verifier opens (2026-12-06)
- target
- Security assessment (6)
- Security assessment dvwa standard 0.1.0 (5)
- Security assessment dvwa standard 0.1.0 (6)
- Container (2)
- test_container_smoke.py
- AgentProbe
- httpx_transport.py
- Security assessment (7)
- Scope
- Tests name test
- ScopeGuard
- test_review_images.py
- Tests login program
- test_actionlog.py
- _inj_ctx
- Security assessment (8)
- Security assessment.annotated (3)
- Genericity review handoff 2026 11 12
- Security assessment.annotated (4)
- Security assessment.annotated (5)
- test_progress.py
- Run 144 access control proof gap 2026 11 22
- VER-042: Review evidence clarity
- test_url_scope.py
- Write prompt
- Security assessment dvwa standard 0.1.0 (7)
- Tests budget prompt
- httpx_transport.py
- Evidence verification handoff 2026 11 08
- setup.py
- Security assessment dvwa standard 0.1.0 (8)
- Guard hardening handoff 2026 11 07
- check_pins.py
- Tests preflight
- How verification works
- Console.log
- Security assessment (9)
- Security assessment.annotated (6)
- Scope (2)
- _build_planner_factory
- Verification simplification plan 2026 11 10
- xss_context
- Loader
- Progress (2)
- same_origin
- test_browser.py
- Tests rating
- Transport
- Tests screenshot credentials
- Access control proofs handover 2026 11 22
- Tests identities preflight
- Conftest
- VER-030: Safe mode is the default
- LimitExceeded
- Security assessment dvwa standard 0.1.0 (9)
- Security assessment.annotated (7)
- execution_deadline
- _tools
- Security assessment.annotated (8)
- Security assessment.annotated (9)
- Recorder
- Security assessment.annotated (10)
- VER-016: Handle test credentials as secrets
- BrowserUnavailable
- test_result_times.py
- _page_ctx
- Security assessment (10)
- Security assessment dvwa standard 0.1.0 (10)
- VER-010: Prove access-control findings by comparison
- Security assessment (11)
- Security assessment (12)
- Security assessment (13)
- Security assessment dvwa standard 0.1.0 (11)
- Security assessment dvwa standard 0.1.0 (12)
- Security assessment dvwa standard 0.1.0 (13)
- Security assessment.annotated (11)
- Security assessment.annotated (12)
- Security assessment.annotated (13)
- AGENTS.md: maintainer and coding-agent instructions
- sessions.py
- model_configuration
- Security assessment dvwa standard 0.1.0 (14)
- appsec_verifier/__init__.py
- plans_from
- Security assessment.annotated (14)
- results
- to_html
- Limits
- Security assessment (15)
- Verification (4)
- Verification (5)
- Verifiable cwes
- SourceReader
- Security assessment dvwa standard 0.1.0 (15)
- Identities
- test_a_crashed_browser_is_a_tool_error_and_starts_again
- Verification (6)
- Identities (2)
- Dependabot
- Tests guided (2)
- test_search_answers_as_if_every_file_were_masked
- Security assessment (16)
- Identities (3)
- Tests guided (3)
- Security assessment (17)
- endpoints.py
- Security assessment (19)
- Security assessment dvwa standard 0.1.0 (16)
- Security assessment dvwa standard 0.1.0 (17)
- Security assessment dvwa standard 0.1.0 (18)
- Security assessment.annotated (15)
- Security assessment.annotated (16)
- _qa_run
- interactive.py
- Continuous control (VER-036): deadlines before each call, request must match assessed/declared/derived route, source route registrations, page-script file path rule (VER-056), prerequisite reads, repetition budget per accepted plan, stagnation stops
- Security assessment (20)
- ScriptedPlanner
- Security assessment dvwa standard 0.1.0 (19)
- Security assessment dvwa standard 0.1.0 (20)
- Security assessment dvwa standard 0.1.0 (21)
- _verify_asking
- Verification (9)
- Tests guided (4)
- test_context_runtime.py
- test_several_repositories.py
- test_own_access.py
- test_result_times.py
- .headers
- Security assessment dvwa standard 0.1.0 (22)
- Security assessment dvwa standard 0.1.0 (23)
- Security assessment (22)
- Security assessment (23)
- Security assessment.annotated (17)
- HostReply
- model_data
- .redact
- ConsoleLog
- parallel.py
- Security assessment (27)
- test_reported_verification_steps.py
- evidence_verifier
- Security assessment dvwa standard 0.1.0 (24)
- Security assessment dvwa standard 0.1.0 (25)
- Security assessment dvwa standard 0.1.0 (26)
- Security assessment dvwa standard 0.1.0 (27)
- Security assessment dvwa standard 0.1.0 (28)
- Security assessment dvwa standard 0.1.0 (29)
- Security assessment dvwa standard 0.1.0 (30)
- Security assessment dvwa standard 0.1.0 (31)
- Security assessment dvwa standard 0.1.0 (32)
- Security assessment dvwa standard 0.1.0 (33)
- Security assessment dvwa standard 0.1.0 (34)
- Security assessment dvwa standard 0.1.0 (35)
- Security assessment dvwa standard 0.1.0 (36)
- Security assessment (30)
- stride_analyzer
- test_template_candidates_share_their_declarations_experiment_slot
- Security assessment (33)
- test_late_model_response_cannot_read_source
- Security assessment (35)
- test_an_objection_beside_a_confirmed_result_is_named_where_the_result_is
- Security assessment.annotated (18)
- Security assessment.annotated (19)
- Security assessment.annotated (20)
- Security assessment.annotated (21)
- Security assessment.annotated (22)
- Security assessment.annotated (23)
- Security assessment.annotated (24)
- Security assessment.annotated (25)
- Security assessment.annotated (26)
- Security assessment.annotated (27)
- Security assessment.annotated (28)
- test_cli_pipe_cap_is_enforced_while_reading
- Security assessment dvwa standard 0.1.0 (37)
- Security assessment dvwa standard 0.1.0 (38)
- Security assessment dvwa standard 0.1.0 (39)
- Security assessment dvwa standard 0.1.0 (40)
- Security assessment dvwa standard 0.1.0 (41)
- Security assessment.annotated (29)
- Security assessment.annotated (30)
- Security assessment.annotated (31)
- Security assessment.annotated (32)
- Security assessment.annotated (33)
- _attach
- check
- VER-011: Prove injection without exfiltration
- ._billed_call
- Security assessment.annotated (34)
- Security assessment.annotated (35)
- Requirements (6)
- Requirements (7)
- Requirements (8)
- Requirements (9)
- Run160
- _StatusGuard
- verification.yaml
- LoopbackReceiver
- _search_repo
- test_planning_changes.py
- _PanelBrowser
- test_without_output_an_existing_report_is_not_asked_about
- test_without_a_terminal_an_existing_report_is_left_to_verify
- test_access_control_asks_neither_rules_nor_records
- CLAUDE.md
- test_endpoints.py

## God Nodes (most connected - your core abstractions)
1. `Resp` - 234 edges
2. `AgentTools` - 189 edges
3. `AgentProbe` - 186 edges
4. `ToolError` - 184 edges
5. `Limits` - 159 edges
6. `replace()` - 144 edges
7. `_ctx()` - 143 edges
8. `ProbeResult` - 142 edges
9. `RunBudget` - 138 edges
10. `Endpoint` - 127 edges

## Surprising Connections (you probably didn't know these)
- `Decided with the maintainer` --references--> `_poc_markdown()`  [INFERRED]
  docs/internal/analysis/report-images-handover-2026-12-06.md → appsec_verifier/verify/report.py
- `Design` --references--> `_launch_chrome()`  [INFERRED]
  docs/internal/analysis/browser-login-handover-2026-12-06.md → appsec_verifier/tools/browser.py
- `Rejected, with reasons` --references--> `_seed()`  [INFERRED]
  docs/internal/analysis/browser-login-handover-2026-12-06.md → appsec_verifier/agent/prompts.py
- `Causes (verified)` --references--> `_proof_browser()`  [INFERRED]
  docs/internal/analysis/report-images-handover-2026-12-06.md → appsec_verifier/cli.py
- `Causes (verified)` --references--> `_run_hints()`  [INFERRED]
  docs/internal/analysis/report-images-handover-2026-12-06.md → appsec_verifier/cli.py

## Import Cycles
- 2-file cycle: `appsec_verifier/auth/program.py -> appsec_verifier/auth/sessions.py -> appsec_verifier/auth/program.py`
- 2-file cycle: `appsec_verifier/auth/interactive.py -> appsec_verifier/auth/sessions.py -> appsec_verifier/auth/interactive.py`
- 3-file cycle: `appsec_verifier/auth/html_login.py -> appsec_verifier/auth/program.py -> appsec_verifier/auth/sessions.py -> appsec_verifier/auth/html_login.py`

## Hyperedges (group relationships)
- **Anyone can become administrator (missing authorization and mass assignment)** — examples_dvwa_security_assessment_dvwa_standard_0_1_0_f_033, examples_dvwa_security_assessment_dvwa_standard_0_1_0_f_034, examples_dvwa_security_assessment_dvwa_standard_0_1_0_f_035, examples_dvwa_security_assessment_dvwa_standard_0_1_0_ac_t_002, examples_dvwa_security_assessment_dvwa_standard_0_1_0_ac_t_004 [EXTRACTED 1.00]
- **Findings tested by the AppSec Verifier in safe mode** — examples_juice_shop_result_security_assessment_annotated_f_001, examples_juice_shop_result_security_assessment_annotated_f_004, examples_juice_shop_result_security_assessment_annotated_f_033, examples_juice_shop_result_security_assessment_annotated_f_034, examples_juice_shop_result_security_assessment_annotated_f_039, examples_juice_shop_result_security_assessment_annotated_f_058, examples_juice_shop_result_security_assessment_annotated_f_060, examples_juice_shop_result_security_assessment_annotated_f_069, examples_juice_shop_result_security_assessment_annotated_dynamic_verification [EXTRACTED 1.00]
- **Hardcoded secrets in source (W-005)** — examples_dvwa_security_assessment_f_009, examples_dvwa_security_assessment_f_011, examples_dvwa_security_assessment_f_012, examples_dvwa_security_assessment_f_024, examples_dvwa_security_assessment_f_027, examples_dvwa_security_assessment_f_053, examples_dvwa_security_assessment_f_055, examples_dvwa_security_assessment_w_005 [EXTRACTED 1.00]
- **JWT forgery chain: hardcoded signing key plus unpinned algorithm** — examples_juice_shop_result_security_assessment_annotated_f_048, examples_juice_shop_result_security_assessment_annotated_f_078, examples_juice_shop_result_security_assessment_annotated_w_046, examples_juice_shop_result_security_assessment_annotated_w_003, examples_juice_shop_result_security_assessment_annotated_m_065, examples_juice_shop_result_security_assessment_annotated_m_091, examples_juice_shop_result_security_assessment_annotated_ac_t_005, examples_juice_shop_result_security_assessment_annotated_ac_t_003 [EXTRACTED 1.00]
- **Login tokens can be forged (hardcoded keys and weak token encryption)** — examples_dvwa_security_assessment_dvwa_standard_0_1_0_f_009, examples_dvwa_security_assessment_dvwa_standard_0_1_0_f_011, examples_dvwa_security_assessment_dvwa_standard_0_1_0_f_028, examples_dvwa_security_assessment_dvwa_standard_0_1_0_w_005, examples_dvwa_security_assessment_dvwa_standard_0_1_0_w_006 [EXTRACTED 1.00]
- **Code-checked proof requirements per finding class (VER-009 to VER-013)** — requirements_ver_009, requirements_ver_010, requirements_ver_011, requirements_ver_012, requirements_ver_013 [EXTRACTED 1.00]
- **Registration role mass-assignment cluster (findings, fixes, abuse cases)** — examples_juice_shop_result_security_assessment_annotated_f_066, examples_juice_shop_result_security_assessment_annotated_f_067, examples_juice_shop_result_security_assessment_annotated_f_068, examples_juice_shop_result_security_assessment_annotated_m_079, examples_juice_shop_result_security_assessment_annotated_m_080, examples_juice_shop_result_security_assessment_annotated_m_081, examples_juice_shop_result_security_assessment_annotated_ac_t_004, examples_juice_shop_result_security_assessment_annotated_ac_b_002, examples_juice_shop_result_security_assessment_annotated_w_008 [EXTRACTED 1.00]
- **Server takeover through command injection and request-controlled eval** — examples_dvwa_security_assessment_dvwa_standard_0_1_0_f_007, examples_dvwa_security_assessment_dvwa_standard_0_1_0_f_032, examples_dvwa_security_assessment_dvwa_standard_0_1_0_w_001, examples_dvwa_security_assessment_dvwa_standard_0_1_0_w_009 [EXTRACTED 1.00]
- **One agent step: model proposal, controller, scope check, then proof check of the verdict** — docs_how_verification_works_one_call_per_step, docs_how_verification_works_controller, docs_how_verification_works_scope_check, docs_how_verification_works_verdict_proof_check [EXTRACTED 1.00]
- **Verified attack chain AC-T-002 (cookie-driven IDOR then mass assignment)** — examples_dvwa_security_assessment_f_034, examples_dvwa_security_assessment_f_035, examples_dvwa_security_assessment_ac_t_002, examples_dvwa_security_assessment_m_044, examples_dvwa_security_assessment_m_045 [EXTRACTED 1.00]
- **Safety invariants of the Verifier that must not be weakened** — agents_inv_guarded_http, agents_inv_limits_in_code, agents_inv_agent_tools_confined, agents_inv_safe_mode_default, agents_inv_secrets_not_stored, agents_inv_credentials_dropped_on_redirect, agents_inv_model_hosts_only_plan, agents_inv_proof_browser_isolated, agents_inv_callback_listener_loopback, agents_inv_confirmed_needs_code_proof, agents_inv_missing_scope_blocks_run [EXTRACTED 1.00]
- **XSS from missing output encoding (W-004)** — examples_dvwa_security_assessment_f_001, examples_dvwa_security_assessment_f_019, examples_dvwa_security_assessment_f_044, examples_dvwa_security_assessment_f_045, examples_dvwa_security_assessment_f_046, examples_dvwa_security_assessment_f_047, examples_dvwa_security_assessment_f_048, examples_dvwa_security_assessment_f_049, examples_dvwa_security_assessment_f_050, examples_dvwa_security_assessment_w_004 [EXTRACTED 1.00]
- **Analyses where a real injection weakness fails to fit a proof form or the cheapest form is skipped** — docs_internal_analysis_boolean_sqli_collection_sink_2026_11_10_problem, docs_internal_analysis_injection_proof_form_selection_2026_11_21_root_cause, docs_internal_analysis_proof_shape_gaps_2026_11_10_gap_auth_state, docs_internal_analysis_proof_shape_gaps_2026_11_10_gap_blind, docs_internal_analysis_unverified_findings_juice_std3_2026_11_21_t035_operator_probe, docs_internal_analysis_evidence_verification_handoff_2026_11_08_injection_misclassification [INFERRED 0.75]
- **Run safety boundary controls (scope, confirmation, mode, limits, confinement)** — requirements_ver_001, requirements_ver_002, requirements_ver_014, requirements_ver_015, requirements_ver_017, requirements_ver_018, requirements_ver_030, requirements_ver_036 [INFERRED 0.85]
- **Evidence recording, presentation and review chain** — requirements_ver_034, requirements_ver_035, requirements_ver_059, requirements_ver_042, requirements_ver_022 [INFERRED 0.95]

## Communities (307 total, 34 thin omitted)

### Community 0 - "Agent tools tests"
Cohesion: 0.03
Nodes (78): _candidates(), AgentTools, replace_marker(), _elapsed_ms(), _hide(), _auth_tools(), _ctx(), FakeListener (+70 more)

### Community 1 - "test_hosts.py"
Cohesion: 0.04
Nodes (102): HostPlanner, HostReply, check_action(), inconclusive(), parse_step(), prompt(), _shown(), system_prompt() (+94 more)

### Community 2 - "Request derivation tests"
Cohesion: 0.07
Nodes (69): bind_path_input(), validate_path_input(), ToolError, test_an_exposure_finding_offers_no_other_plan_and_no_own_requests(), test_only_the_comparison_reaches_the_random_path(), test_plan_test_refuses_a_comparison_the_run_cannot_send(), client(), test_a_document_base_is_respected_and_conflicting_documents_stay_unresolved() (+61 more)

### Community 3 - "SessionManager"
Cohesion: 0.06
Nodes (7): is_html(), _account(), AuthError, _json(), _locked(), Session, SessionManager

### Community 4 - "tools.py"
Cohesion: 0.04
Nodes (50): declaration(), covers(), refused_write(), access_methods(), _access_steps(), agent_controls(), auth_artifact_check(), bracket_params() (+42 more)

### Community 5 - "cli.py"
Cohesion: 0.03
Nodes (82): rule_requests(), named_roles(), handler_of(), unavailable(), describe(), can_prompt(), _access_setup_hints(), _accounts_note() (+74 more)

### Community 6 - "test_preflight_checks.py"
Cohesion: 0.04
Nodes (70): AssessmentError, _load_yaml(), read_assessment(), check_source(), held(), check_target(), generation_test(), _names() (+62 more)

### Community 7 - "poc.py"
Cohesion: 0.03
Nodes (46): boolean_classes(), complementary(), name_failed(), _answer_difference(), _as_bytes(), _blocked_lead(), _body(), _brief() (+38 more)

### Community 8 - "test_evidence_review.py"
Cohesion: 0.05
Nodes (75): take_model_calls(), _experiment_state(), strict_json(), _attach(), _call(), _checks(), _clean(), _emit() (+67 more)

### Community 9 - "Resp"
Cohesion: 0.04
Nodes (67): test_inconclusive_model_keeps_the_comparison_record_without_withheld_bodies(), _run(), next_step(), target(), test_a_confirmed_comparison_reads_as_the_same_answer_on_the_console_in_the_report_and_image(), target(), test_a_refused_request_without_credentials_confirms_nothing(), target() (+59 more)

### Community 10 - "Proof of concept tests"
Cohesion: 0.06
Nodes (47): by_role(), difference(), exchange_document(), _exchange_screenshot(), _json(), _leaves(), observation_groups(), observed() (+39 more)

### Community 11 - "OpenAIHost"
Cohesion: 0.16
Nodes (12): _get(), OpenAIHost, _post(), _status_reason(), post(), _openai_response(), test_an_openai_refusal_is_named_as_on_the_other_hosts_without_its_text(), test_openai_request_is_tool_less_unstored_and_priced() (+4 more)

### Community 12 - "annotated_report.py"
Cohesion: 0.05
Nodes (48): _after_heading(), _anchor(), annotate_html(), annotate_report(), annotated_name(), _cell(), copy_figures(), _counts() (+40 more)

### Community 13 - "Run budget and limits"
Cohesion: 0.06
Nodes (13): test_rate_wait_does_not_outlive_budget(), FakeClock, test_cli_blocks_on_an_invalid_limit_before_contact(), test_cost_ceiling_stops(), test_invalid_limits_are_refused(), test_pace_spaces_requests_at_the_rate(), test_pace_without_a_rate_never_waits(), test_per_finding_cap_is_off_when_the_share_is_zero() (+5 more)

### Community 14 - "test_browser_login.py"
Cohesion: 0.08
Nodes (32): proxy_settings(), cookie(), FakeHost, Http, Launcher, manager(), Req, run_verify() (+24 more)

### Community 15 - "Run progress tests"
Cohesion: 0.09
Nodes (49): ProbeResult, _category_plan(), Clock, _plan(), _rows(), test_a_changed_rating_follows_the_verdict_and_an_unchanged_one_is_not_shown(), test_a_checked_negative_verdict_says_its_proof_was_checked_in_grey(), test_a_checked_proof_stands_out_with_what_it_showed() (+41 more)

### Community 16 - "test_controller.py"
Cohesion: 0.10
Nodes (34): Controller, context(), test_a_refused_get_names_the_prerequisite_read_of_an_own_record(), test_a_request_may_add_endpoint_required_fields_beyond_the_declared_sink(), test_a_revised_plan_gets_a_fresh_experiment_budget(), test_absolute_path_cannot_escape_finding_base_prefix(), test_accepted_experiment_pins_non_sink_fields_across_probes(), test_accepted_write_experiment_may_send_each_control_twice() (+26 more)

### Community 17 - "report.py"
Cohesion: 0.05
Nodes (50): load_verifiable_cwes(), proof_shown(), _anchor(), _application(), _category(), _code(), _declared_variant(), _details() (+42 more)

### Community 18 - "Console output tests"
Cohesion: 0.05
Nodes (31): _results(), need(), result(), limitations(), _wrap_whole(), color_enabled(), assessment(), _overview() (+23 more)

### Community 19 - "test_scope_guard.py"
Cohesion: 0.13
Nodes (26): _ambiguous_path(), g(), test_alternate_host_spellings_are_refused(), test_an_auth_host_names_an_ipv6_address_in_brackets(), test_auth_host_allowed_only_for_auth_purpose(), test_auth_needs_a_scheme_the_scope_allows(), test_callback_requires_declared_host_and_port(), test_deny_path_wins_over_allow() (+18 more)

### Community 20 - "Parallel execution deadlines"
Cohesion: 0.07
Nodes (33): timeout(), _console(), _plan(), Probe, _run(), _summary(), test_a_confirmed_findings_further_variants_come_after_the_other_findings(), test_a_finding_is_tested_after_the_finding_it_depends_on() (+25 more)

### Community 21 - "Experiment tests"
Cohesion: 0.07
Nodes (47): engine_error_signature(), _error_probe_check(), assessment_errors(), context_errors(), access_history(), boolean_history(), check(), _coerced() (+39 more)

### Community 22 - "Auth flow tests"
Cohesion: 0.09
Nodes (37): LoginUI, s256(), Clock, _code_flow(), _device(), FakeReceiver, jwt(), mgr() (+29 more)

### Community 23 - "main"
Cohesion: 0.05
Nodes (48): _default_output(), fits(), main(), data_base(), hold_run(), in_progress(), latest_run(), _lock() (+40 more)

### Community 24 - "Endpoint"
Cohesion: 0.08
Nodes (27): _spans_whole(), _test_cases(), request(), variant_request(), Endpoint, _blocker(), _plan(), test_a_class_without_its_proof_prerequisite_is_not_tested() (+19 more)

### Community 25 - "progress.py"
Cohesion: 0.08
Nodes (11): category(), _action(), _clip(), _control_value(), duration(), _experiment_title(), _line(), _outcome() (+3 more)

### Community 26 - "json"
Cohesion: 0.06
Nodes (29): matches(), _route_list(), confirming_form(), pointer_value(), _access_hint(), _class_rules(), _closing(), _common() (+21 more)

### Community 27 - "Browser live tests"
Cohesion: 0.07
Nodes (29): marker_expression(), capture_masked(), _check(), Target, test_a_blocked_payload_that_broke_its_html_context_is_marked_but_not_executed(), test_a_dialog_over_the_payload_is_hidden_for_the_screenshot_and_named(), test_a_page_script_that_never_returns_ends_the_check_with_the_proof_kept(), test_a_page_that_opens_a_websocket_is_checked_without_hanging() (+21 more)

### Community 28 - "test_report.py"
Cohesion: 0.05
Nodes (51): _analyzer_report(), annotate_assessment(), _coverage(), _pointers(), _tested_scope(), write_reports(), write_text_atomically(), test_the_proof_of_concept_links_its_shown_steps_and_its_har_file() (+43 more)

### Community 29 - "access_policy.py"
Cohesion: 0.09
Nodes (18): access_rule(), _compared(), established_restriction(), finding_restriction(), operator_restriction(), restriction(), run(), existing_check() (+10 more)

### Community 30 - "Failure handling tests"
Cohesion: 0.06
Nodes (43): Checked, _ctx(), FakeHost, InterruptedAtT3, _login_tools(), _plans(), _project_runs(), Resp (+35 more)

### Community 31 - "Context"
Cohesion: 0.10
Nodes (4): Browser, Context, Page, Strict

### Community 32 - "build_guided_parser"
Cohesion: 0.14
Nodes (9): _add_account_options(), _add_run_options(), build_guided_parser(), build_parser(), _days(), _Parser, _wrap(), test_the_guided_runs_invocation_keeps_the_browser_sign_in_at_the_terminal() (+1 more)

### Community 33 - "Proof check tests"
Cohesion: 0.07
Nodes (48): proof_ready(), _access_fixture(), _check(), _ctx(), FakeListener, _later_plan(), _oob_plan(), _oob_req() (+40 more)

### Community 34 - "replace"
Cohesion: 0.05
Nodes (34): test_a_variant_id_padded_with_extra_descriptors_resolves_to_the_declared_one(), test_an_experiment_on_a_write_needs_intrusive_mode(), mk(), test_an_invented_variant_id_resolves_by_matching_method_and_path(), test_command_injection_probes_carry_no_fixed_values(), test_every_generated_control_passes_the_verifiers_own_checks(), test_fixed_on_controls_the_agent_chose_names_the_forms_that_take_it(), replace() (+26 more)

### Community 35 - "Test accounts"
Cohesion: 0.07
Nodes (38): account_identities(), AccountError, choose_fields(), _default_port(), login_entry_points(), parse_account(), resolve_login_url(), same_host() (+30 more)

### Community 36 - "presentation.py"
Cohesion: 0.04
Nodes (49): redirect_host(), _code_excerpt(), compared_with(), comparison_document(), comparison_rows(), _engine_error(), _exchange_marks(), _focus() (+41 more)

### Community 37 - "ProbeResult"
Cohesion: 0.09
Nodes (31): default_registry(), Probe, ProbeContext, ProbeRegistry, test_runner_groups_variants_and_report_matches_schema(), test_runner_stops_later_tests_after_review_budget_limit(), test_runner_keeps_actual_test_times_after_evidence_review(), run() (+23 more)

### Community 38 - "printable"
Cohesion: 0.20
Nodes (12): _count(), _entries(), _field(), find_runs(), _listing(), _meta(), _read(), _remove() (+4 more)

### Community 39 - "HTML login"
Cohesion: 0.06
Nodes (37): _arguments(), candidates(), declarations(), _Document, document_bases(), _literal(), _object(), _url() (+29 more)

### Community 40 - "Guided run"
Cohesion: 0.08
Nodes (23): clean(), _csv(), _select(), _session_roles(), _ask_browser(), _ask_identities(), check(), _ask_mode() (+15 more)

### Community 41 - "PoC render tests"
Cohesion: 0.08
Nodes (49): _ctx(), _doc(), _get(), _har(), _html(), Planner, RenderBrowser, Resp (+41 more)

### Community 42 - "json"
Cohesion: 0.08
Nodes (34): Browser, _good(), _p(), _probe(), _recorded(), transport(), _row(), test_a_cited_step_that_sent_nothing_need_not_and_cannot_be_listed() (+26 more)

### Community 43 - "DVWA weak crypto findings"
Cohesion: 0.09
Nodes (53): Finding class: Cryptographic Failures, Control 6.2.1 User Registration (Missing), Control category 6.9 Cryptography Secrets and Data Protection (Unsafe), Control 6.9.1 Database credential management (Weak), Control 6.9.2 API token encryption key management (Unsafe), Control 6.9.3 Password Hashing and Credential Storage (Unsafe), CWE-1391, CWE-321 (+45 more)

### Community 44 - "Guarded HTTP client and probes"
Cohesion: 0.12
Nodes (20): _ctx(), _idor_run(), Resp, test_a_stopping_limit_is_logged(), test_a_verdict_that_breaks_its_schema_goes_back_and_the_corrected_one_counts(), test_a_verdict_that_stays_invalid_never_confirms(), test_an_invalid_answer_to_the_presentation_request_keeps_the_checked_verdict(), test_arguments_that_are_not_one_json_object_go_back_to_the_planner() (+12 more)

### Community 45 - "Tests existing record"
Cohesion: 0.09
Nodes (29): existing_collection(), card_context(), cards(), transport(), context(), document(), requester(), run() (+21 more)

### Community 46 - "Tests host anthropic"
Cohesion: 0.10
Nodes (29): AnthropicHost, _reason(), APITimeoutError, _ctx(), FakeClient, _full_ctx(), _host(), _msg() (+21 more)

### Community 47 - "loop.py"
Cohesion: 0.07
Nodes (24): apply_intent_review(), control_failed(), ask_presentation(), attach_stopped(), conclude(), keep(), report_experiment(), run_read_experiment() (+16 more)

### Community 48 - "_login_ctx"
Cohesion: 0.08
Nodes (21): _login_ctx(), _login_field_plan(), _login_plan(), _login_target(), _pin(), _stops(), test_a_login_engine_error_confirms_from_a_message_less_stack_without_a_scope_file(), test_a_login_variant_with_two_inputs_confirms_with_a_fixed_password() (+13 more)

### Community 49 - "Verification"
Cohesion: 0.04
Nodes (48): at, confirmed, mode, authenticated, role, cost_limit_usd, max_attempts, max_calls (+40 more)

### Community 50 - "experiments.py"
Cohesion: 0.05
Nodes (46): exposure_check(), selected_observation(), require_restriction(), access_check(), access_observations(), body_of(), callback_injection_check(), comparison_ready() (+38 more)

### Community 51 - "Security assessment"
Cohesion: 0.09
Nodes (46): AC-T-006: Remote Code Execution via Server-Side Injection, C-03 DVWA REST API, §6.10 File Parser and Outbound Request Controls (Weak), CWE-200 Exposure of Sensitive Information, CWE-209 Error Message Information Exposure, CWE-22 Path Traversal, CWE-434 Unrestricted Upload of File with Dangerous Type, CWE-601 Open Redirect (+38 more)

### Community 52 - "run_verification"
Cohesion: 0.10
Nodes (23): stop_running(), evidence_id(), new_marker(), provenance(), rating_after_verification(), _failure_site(), _iso(), _result_entry() (+15 more)

### Community 53 - "Tests technical review"
Cohesion: 0.12
Nodes (41): execution_context(), on_marker(), Host, test_browser_execution_attribution(), context(), attempt(), conclusion(), consider() (+33 more)

### Community 54 - "GuardedHttpClient"
Cohesion: 0.06
Nodes (35): RunBudget, ScopeGuard, GuardedHttpClient, strip_cross_origin_auth(), test_a_privileged_account_never_writes(), test_transport_from_scope_checks_addresses(), test_redirect_cookie_is_masked_even_when_final_response_only_echoes_its_value(), _http() (+27 more)

### Community 55 - "test_browser_evidence.py"
Cohesion: 0.08
Nodes (23): attach_explanation(), _content_type(), entry(), _phrase(), setup_capture(), test_an_executed_xss_with_its_screenshot_is_not_called_without_one(), test_another_page_replaces_only_the_live_screenshot_and_joins_the_har(), test_application_capture_uses_cited_identity_read_only_and_records_requests() (+15 more)

### Community 56 - "Browser"
Cohesion: 0.07
Nodes (16): BrowserError, _leave_unconnected(), mask_credentials(), ProofBrowser, keep(), on_route(), mark(), _quietly() (+8 more)

### Community 57 - "test_callback.py"
Cohesion: 0.06
Nodes (18): _auto_callback(), CallbackListener, CallbackUnavailable, _ServerV6, _free_port(), _plan(), test_a_local_target_without_a_callback_gets_one_on_a_free_loopback_port(), test_guard_never_lets_the_verifier_reach_the_listener() (+10 more)

### Community 58 - "Security assessment (2)"
Cohesion: 0.12
Nodes (42): AC-T-005: Authentication Bypass via Exposed Secret Material, §6.9 Cryptography Secrets and Data Protection (Unsafe), §6.9.1 Database credential management (Weak), §6.9.2 API token encryption key management (Unsafe), CWE-321 Use of Hard-coded Cryptographic Key, CWE-327 Broken or Risky Cryptographic Algorithm, CWE-328 Use of Weak Hash, CWE-330 Use of Insufficiently Random Values (+34 more)

### Community 59 - "Cli"
Cohesion: 0.07
Nodes (43): docs/cli.md: command guide (commands, options, scope and identities files, what a run produces), Access control assumptions: no login must not get data, one account must not touch another record, normal account must not get admin answer; --declared-access-only, access_rules: per request who may use it (owner, signed-in, admin, anyone); comparison confirms only when access breaks the rule, Commands table: guided run, verify, preflight, scope, export, runs, update and what each contacts, Console output columns and events (start, agent, step, refused, limit, check, result, img, rating, done), Exit codes: 0 all tested, 2 not started, 3 limit reached, 130 Ctrl-C, export command: convert verification.yaml into analyzer-verification.json (Analyzer does not read it), Files a run writes: verification.md/.yaml, agent-log.jsonl, evidence/ HAR, failed-findings.json, console.log, annotated copies (+35 more)

### Community 60 - "Tests auth"
Cohesion: 0.09
Nodes (22): FakeResp, FakeTransport, _mgr(), test_a_page_with_a_user_name_may_reach_a_model_and_one_with_a_password_may_not(), test_a_password_that_is_a_plain_word_is_masked_only_where_it_stands_as_a_value(), test_a_placeholder_names_the_account_and_the_kind_of_the_secret(), test_a_placeholder_says_what_it_hides_without_telling_more(), test_a_token_that_is_not_a_word_stays_masked_in_any_text() (+14 more)

### Community 61 - "Security assessment dvwa standard 0.1.0"
Cohesion: 0.10
Nodes (37): A3 Supply-Chain / Build Attacker, C-02 CI/CD Pipeline, Finding class: Missing Audit Logging & Accountability, Finding class: Supply-Chain Integrity, Control category 6.11 Operations Runtime and Supply Chain Controls (Unsafe), Control 6.11.2 CI workflow action pinning and permissions (Weak), Control 6.11.3 Static analysis (CodeQL) in CI (Adequate), Control 6.11.4 Secret handling in workflows (Unsafe) (+29 more)

### Community 62 - "hosts.py"
Cohesion: 0.13
Nodes (15): build_info(), _clean(), read_git(), _info(), _repository(), git(), _stamp(), test_a_checkout_without_stamp_is_read_from_git() (+7 more)

### Community 63 - "Tests earlier confirmations"
Cohesion: 0.09
Nodes (26): load_plans(), _body(), _clean(), earlier_confirmations(), for_prompt(), _hint(), _key(), plan_key() (+18 more)

### Community 64 - "Security assessment.annotated"
Cohesion: 0.05
Nodes (40): abuse_cases, attack_surface, components, instances, mitigations, threats, threats, changelog (+32 more)

### Community 65 - "Derivation"
Cohesion: 0.06
Nodes (32): _declarations(), _declared(), derive(), _enclosing(), _evidence_line(), _Forms, _hinted(), _imports_finding_file() (+24 more)

### Community 66 - "Security assessment (3)"
Cohesion: 0.13
Nodes (38): A3 Supply-Chain / Build Attacker, C-02 CI/CD Pipeline, §6.11 Operations Runtime and Supply Chain Controls (Unsafe), §6.11.1 Database network isolation and persistence (Partial), §6.11.2 CI workflow action pinning and permissions (Weak), §6.11.3 Static analysis (CodeQL) in CI (Adequate), §6.11.4 Secret handling in workflows (Unsafe), §6.11.5 Container image build hardening (Weak) (+30 more)

### Community 67 - "test_source_reader.py"
Cohesion: 0.21
Nodes (15): SourceAccessError, _find_repo(), _repo(), test_absolute_path_refused(), test_env_templates_and_ordinary_sources_stay_readable(), test_files_holding_secrets_are_refused(), test_find_excludes_secrets_vendor_and_vcs(), test_find_locates_files_by_substring_and_ranks_name_matches_first() (+7 more)

### Community 68 - "_confirm"
Cohesion: 0.13
Nodes (22): _confirm(), test_arithmetic_proof_rechecks_its_computed_values_after_an_observation_correction(), negative(), _experiments(), _expression_plan(), _inj_ctx(), _negative(), _page_target() (+14 more)

### Community 69 - "Security assessment (4)"
Cohesion: 0.08
Nodes (37): §6.2 Identity and Authentication Controls (Unsafe), §6.2.1 User Registration (Missing), §6.2.2 Password Reset (Missing), §6.2 API login credential verification (Unsafe), §6.8 Browser and Cross-Origin Controls (Weak), §6.8.1 Browser Security Headers and CORS/CSRF Posture (Weak), §6.9.3 Password Hashing and Credential Storage (Unsafe), CWE-1390 Weak Authentication (+29 more)

### Community 70 - "Container"
Cohesion: 0.06
Nodes (36): concurrency, cancel-in-progress, group, APPSEC_CONTAINER_IMAGE, name, runs-on, steps, timeout-minutes (+28 more)

### Community 71 - "Tests container image"
Cohesion: 0.09
Nodes (25): _instructions(), _not_in_lock(), _requirements(), _run_commands(), _secret_settings(), test_build_requirements_cover_the_build_system(), test_build_stops_without_readable_git_data(), test_checks_reject_unsafe_dockerfiles() (+17 more)

### Community 72 - "RunProgress"
Cohesion: 0.07
Nodes (8): payload(), category_name(), _minutes(), RunProgress, _spans(), columns(), test_the_status_line_stays_away_while_the_question_waits_and_the_new_limit_shows(), test_the_width_comes_from_the_terminal_of_stdout_or_stderr_else_the_analyzers_140()

### Community 74 - "Proof shape gaps 2026 11 10"
Cohesion: 0.12
Nodes (22): Boolean SQLi proof fails on a collection/search sink (Juice Shop product search, 2026-11-10), Empty versus nonempty result set cannot be pointed at with /data/0/...; balancing payload comments out OR description clause so true branch cannot reproduce uninjected baseline, injection_check requires 2xx answers, a declared JSON pointer value and baseline == positive == positive_other, plan_test friction: input_location query is not an enum value; hypothesis required but not visible in the error, Genuine boolean oracle on /rest/products/search rejected: both variants of T-004 ended inconclusive although the weakness is real, Repetition allowance counted identical cited requests and starved a corrected template (stagnation at step 10), Injection proof-form selection: confirm cheaply before exploiting (2026-11-21), The engine-error probe (VER-053) is the cheapest robust confirmer; an earlier run confirmed T-004 with q=apple quote pair (+14 more)

### Community 76 - "test_priority1_coverage.py"
Cohesion: 0.11
Nodes (22): _strict(), _change(), setup(), test_agent_archive_result_keeps_requests_and_cleanup(), test_archive_escape_has_recorded_cleanup_and_code_checked_proof(), test_archive_probe_keeps_the_selected_variant_and_its_declared_field(), test_archive_probe_refuses_without_authority_before_any_request(), test_archive_scope_declaration_is_strict() (+14 more)

### Community 77 - "test_annotated_report.py"
Cohesion: 0.09
Nodes (38): _annotated(), _between(), _copy(), _html(), _result(), test_a_block_is_shown_as_a_lowered_rating(), test_a_finding_none_of_whose_variants_was_tested_gets_no_section(), test_a_finding_without_a_unique_anchor_is_listed_at_the_end() (+30 more)

### Community 78 - "Anthropic model catalog"
Cohesion: 0.06
Nodes (34): cache_read_usd_per_million, cache_write_5m_usd_per_million, cache_write_usd_per_million, input_usd_per_million, output_usd_per_million, cache_read_usd_per_million, cache_write_5m_usd_per_million, cache_write_usd_per_million (+26 more)

### Community 79 - "Security assessment dvwa standard 0.1.0 (2)"
Cohesion: 0.11
Nodes (34): A1 Anonymous Internet Attacker, A2 Authenticated Internet Attacker, AC-B-001 User reads or changes data of another user or tenant (not rated, Inconclusive), AC-T-001 Account Takeover via XSS + Token Hijacking (Medium, Inconclusive), AC-T-002 Bulk Data Exfiltration via Broken Object Authorization (High, Fully viable), AC-T-004 Privilege Escalation via Mass-Assignment on Registration (Critical, Fully viable), AC-T-005 Authentication Bypass via Exposed Secret Material (High, Inconclusive), AC-T-006 Remote Code Execution via Server-Side Injection (High, Inconclusive) (+26 more)

### Community 80 - "Handover: images in the reports and a visible missing proof browser (2026-12-06)"
Cohesion: 0.22
Nodes (8): Checks, Decided with the maintainer, Handover: images in the reports and a visible missing proof browser (2026-12-06), Status, Trigger, Work packages, WP1: say before the run that there will be no images (message change, no requirement), WP3: the suite runs the Verifier with a browser (repository appsec-analyzer-test)

### Community 81 - "test_access_without_credentials.py"
Cohesion: 0.09
Nodes (41): _offered_schema(), remaining_variants(), policy(), rule(), test_a_creation_or_anonymous_control_policy_cannot_prove_another_accounts_read(), test_a_finding_whose_requests_anyone_may_use_is_not_tested(), need(), test_a_normal_accounts_privileged_answer_breaks_only_admin() (+33 more)

### Community 82 - "Security assessment.annotated (2)"
Cohesion: 0.06
Nodes (34): meta, accepted_risks, analysis_duration_seconds, analysis_version, analyst, assessment_depth, asset_classification, business_context_sha256 (+26 more)

### Community 83 - "hosts.py"
Cohesion: 0.04
Nodes (37): catalog_prices(), _default_client(), _breach(), _events(), CodexCliHost, query(), _features(), _reconnect() (+29 more)

### Community 84 - "Security assessment dvwa standard 0.1.0 (3)"
Cohesion: 0.11
Nodes (31): Finding class: Error Information Disclosure, Finding class: Insecure File Handling, Finding class: Open Redirect, Control category 6.10 File Parser and Outbound Request Controls (Weak), CWE-200, CWE-209, CWE-22, CWE-434 (+23 more)

### Community 85 - "AGENTS"
Cohesion: 0.10
Nodes (16): httpx==0.28.1 with httpcore and h11 (HTTP stack of GuardedHttpClient), Identities file: methods form, bearer, basic, session, oidc-authorization-code, oidc-device-code, oidc-password, oidc-client-credentials, command, none; holds env-var names not secrets, Login program (method command): run without shell outside scope and limits, shown before confirmation, prints bearer token or JSON session, Controller decides whether a step may run: finding or variant request, declared resource, evidenced route, derive_request, up to three harmless prerequisite GETs, Injection experiments: agent declares plan_test template, Verifier generates true/false controls and sends read controls at once; write controls only on send_controls, appsec_verifier/agent/derivation.py (module named in the docs), appsec_verifier/agent/experiments.py (module named in the docs), appsec_verifier/tools/http.py and httpx_transport.py (module named in the docs) (+8 more)

### Community 86 - "test_cost_followup.py"
Cohesion: 0.08
Nodes (28): _contract_case(), _feedback(), _holding_steps(), _js_plan(), _negative_across(), _quoted(), _reviews_ctx(), _reviews_plan() (+20 more)

### Community 87 - "Model catalog"
Cohesion: 0.09
Nodes (30): aliases, gpt-astra, gpt-luna, gpt-sol, cache_read_usd_per_million, cache_write_12h_usd_per_million, cache_write_30m_usd_per_million, input_usd_per_million (+22 more)

### Community 88 - "Security assessment dvwa standard 0.1.0 (4)"
Cohesion: 0.06
Nodes (31): meta, accepted_risks, analysis_duration_seconds, analysis_version, analyst, assessment_depth, asset_classification, business_context_sha256 (+23 more)

### Community 89 - "Security assessment (5)"
Cohesion: 0.04
Nodes (46): completed_at, yaml_sha256, branch, commit_sha, meta, accepted_risks, analysis_duration_seconds, analysis_version (+38 more)

### Community 90 - "Paste"
Cohesion: 0.13
Nodes (15): _ansi_c_quotes(), ask_hidden(), ask_hidden_block(), _decode_ansi_c(), PasteError, _read_block(), session_from_curl(), _drain() (+7 more)

### Community 91 - "Handover: sign-in in a browser the Verifier opens (2026-12-06)"
Cohesion: 0.17
Nodes (11): Decided with the maintainer, Design, Goal, Handover: sign-in in a browser the Verifier opens (2026-12-06), Not in the first version, Open decision (ask first, before any VER wording), Rejected, with reasons, Requirements and documentation (show the wording before implementing) (+3 more)

### Community 92 - "target"
Cohesion: 0.07
Nodes (18): _always_failing_target(), target(), _double_quoted_target(), target(), _echo_target(), target(), _generic_500_target(), target() (+10 more)

### Community 93 - "Security assessment (6)"
Cohesion: 0.06
Nodes (33): threats, changelog, abuse_case_fingerprints, analysis_version, assessment_depth, baseline_sha, carried_forward_components, changed (+25 more)

### Community 94 - "Security assessment dvwa standard 0.1.0 (5)"
Cohesion: 0.24
Nodes (28): Asset: Database account credentials (sensitivity High, assumed), Asset: User login credentials (sensitivity High, assumed), C-03 DVWA REST API (mostly in vulnerabilities/), Finding class: Cross-Site Scripting (XSS), Control category 6.7 Output Encoding and Rendering Controls (Weak), Control 6.7.1 Output Encoding and Client-Side Rendering (Weak), CWE-79, F-001 Reflected XSS from Unescaped Output (High) (+20 more)

### Community 95 - "Security assessment dvwa standard 0.1.0 (6)"
Cohesion: 0.07
Nodes (29): threats, changelog, abuse_case_fingerprints, analysis_version, assessment_depth, baseline_sha, carried_forward_components, changed (+21 more)

### Community 96 - "Container (2)"
Cohesion: 0.13
Nodes (17): container/build-requirements.txt: hashed build tools (packaging, setuptools, wheel) for the container wheel, packaging 26.3, setuptools 84.2.1, wheel 0.48.0 satisfy build-system.requires in pyproject.toml, container/requirements.txt: hashed runtime dependencies of the container image (base plus [agent], no proof browser), anthropic==0.125.0 (SDK for anthropic-api profile, kept below 1), jsonschema==4.26.0 with referencing, rpds-py, attrs (schema validation of YAML files), pydantic==2.14.3 and pydantic-core 2.50.4, pyyaml==6.0.3 (assessment, scope and identities YAML), requirements.lock: source of the pinned versions and hashes (raise a version there first) (+9 more)

### Community 97 - "test_container_smoke.py"
Cohesion: 0.23
Nodes (11): _host_user(), inputs(), _model_check(), _preflight(), _run(), test_claude_cli_starts(), test_export_writes_to_the_output_volume(), test_preflight_accepts_credentials_from_the_environment() (+3 more)

### Community 98 - "AgentProbe"
Cohesion: 0.22
Nodes (23): AgentProbe, context(), transport(), revision(), test_a_corrected_observation_does_not_confirm_a_parameterised_query(), test_a_correction_and_partial_citations_cannot_hide_bad_evidence(), damage(), test_a_correction_cannot_confirm_reflection_static_text_or_missing_text() (+15 more)

### Community 99 - "httpx_transport.py"
Cohesion: 0.06
Nodes (27): ScopeViolation, AddressCheckingBackend, _host_pattern(), checked(), _install_backend(), _NoCookies, _proxy_url(), transport_from_scope() (+19 more)

### Community 100 - "Security assessment (7)"
Cohesion: 0.22
Nodes (28): AC-T-001: Account Takeover via XSS + Token Hijacking, Asset: Database account credentials, Asset: User login credentials, §6.7 Output Encoding and Rendering Controls (Weak), §6.7.1 Output Encoding and Client-Side Rendering (Weak), CWE-79 Cross-site Scripting, F-001: Reflected XSS from Unescaped Output (High), F-019: Stored XSS (High) (+20 more)

### Community 101 - "Scope"
Cohesion: 0.07
Nodes (27): allow_state_change, auth_hosts, base_url, callback, base_url, host, port, environment (+19 more)

### Community 102 - "Tests name test"
Cohesion: 0.18
Nodes (17): _claim(), step(), _code_ctx(), _evaluator(), target(), _kept_as_data(), target(), _name_plan() (+9 more)

### Community 103 - "ScopeGuard"
Cohesion: 0.08
Nodes (9): _auth_entry(), Decision, _dissect(), _ip(), is_loopback(), _parse_iso(), parse_network(), _safe_dissect() (+1 more)

### Community 104 - "test_review_images.py"
Cohesion: 0.16
Nodes (17): HostCallError, _PassingFailure, ImageHost, png(), _review(), shot(), test_a_host_without_images_never_gets_them_and_a_refusing_host_gets_text_only_afterwards(), test_a_symlinked_or_foreign_screenshot_is_never_read() (+9 more)

### Community 105 - "Tests login program"
Cohesion: 0.11
Nodes (21): _checked(), _expiry(), obtain(), parse_output(), program_env(), _auth(), _parse(), Runs (+13 more)

### Community 106 - "test_actionlog.py"
Cohesion: 0.14
Nodes (10): check_destination(), _destination(), open_log(), write_output(), ActionLog, _lines(), test_append_keeps_earlier_records_and_a_new_run_starts_fresh(), test_linked_report_and_log_leave_external_file_untouched() (+2 more)

### Community 107 - "_inj_ctx"
Cohesion: 0.09
Nodes (20): _error_plan(), _inj_ctx(), _marker_plan(), Script, _search_target(), target(), test_a_break_whose_counterpart_also_fails_does_not_confirm(), test_a_generic_failure_does_not_confirm_the_engine_error_form() (+12 more)

### Community 108 - "Security assessment (8)"
Cohesion: 0.13
Nodes (26): A1 Anonymous Internet Attacker, A2 Authenticated Internet Attacker, AC-B-001: User reads or changes data of another user or tenant, AC-T-002: Bulk Data Exfiltration via Broken Object Authorization, AC-T-004: Privilege Escalation via Mass-Assignment on Registration, AppSec Analyzer v0.1.0a0, Browser Runtime, §6.4 Authorization Controls (Weak) (+18 more)

### Community 109 - "Security assessment.annotated (3)"
Cohesion: 0.12
Nodes (26): Supply-Chain / Build Attacker, AppSec Analyzer v0.1.0a0 (analysis v6), AppSec Verifier 0.1.0a1 (41af96b1, 2026-11-12), C-02 Sequelize application data access, C-03 CI/CD Pipeline, C-04 Web3 / Wallet / NFT Surface, C-05 Angular Frontend, C-06 MarsDB Embedded Store (+18 more)

### Community 110 - "Genericity review handoff 2026 11 12"
Cohesion: 0.12
Nodes (24): Genericity review handoff 2026-11-12: were the rules tuned to Juice Shop?, Access control in safe mode with two normal accounts and no test resource had no proof (largest class CWE-639, 862, 863), Commit 42dc88d: requests and proofs beyond Express and JSON (VER-008, 053, 055, 056), Commit 9f6d2fa: CWE-285 joins access control, CWE-23 and 73 join path traversal, CWE drift in the Analyzer: one weakness gets different CWEs in different runs; CWE-285, 23, 73 take their class proof, CWE positive list limits testing: unsupported DVWA 41 of 73, Spring 26 of 43, Juice Shop 59 of 110, mostly static weaknesses, Injection observation read only a JSON pointer; VER-055 adds text and whole-number observation in page answers; more engine-error tokens, Open items: indicative path for unsupported CWEs, mass assignment CWE-915, safe-mode access control, command template separators, XML bodies, separate routing files (+16 more)

### Community 111 - "Security assessment.annotated (4)"
Cohesion: 0.17
Nodes (25): AC-B-007 User misuses a privileged function for another purpose (Fully viable), Asset: Shop relational data, 6.4 Authorization Controls [Weak], Dynamic verification section (§ before Management Summary), F-010 Insecure Direct Object Reference (payment.ts) [Critical], F-010 contradicted by verification: control evidenced at payment.ts:41 and :70, F-039 Unauthenticated key and log file exposure (keyServer.ts:14) [High], F-058 Encryption keys and logs served without authorization (server.ts:278) [High] (+17 more)

### Community 112 - "Security assessment.annotated (5)"
Cohesion: 0.15
Nodes (25): AC-T-007 Privileged Action via Prompt Injection into a Tool-Calling Model (Fully viable), Internet Attacker (can self-register), Juice Shop User (victim role), C-01 Juice Shop Express Server, Configured chatbot LLM provider, Requester-chosen image URL host, Configured solutions webhook, F-038 Chatbot accepts client-supplied message roles and history [High] (+17 more)

### Community 113 - "test_progress.py"
Cohesion: 0.07
Nodes (23): short_model(), _redact_all(), _shown(), slow_ticker(), _started(), test_a_block_cut_short_by_a_limit_shows_its_held_controls_before_the_stop(), test_a_confirmed_findings_other_variants_are_not_tested(), test_a_control_shows_no_credential_value() (+15 more)

### Community 114 - "Run 144 access control proof gap 2026 11 22"
Cohesion: 0.18
Nodes (17): Task 8: sessions some applications read from a cookie while the Verifier sends the token as a header (Juice /rest/user/whoami), Run 144 analysis (2026-11-22): why no access-control finding was confirmed, Breadth: object-level reads of an existing record affect one to three findings per assessment across five assessments, Correction on merged changes: da71da9 role fix worked; T-035 confirmed by engine-error probe not by 834eae6 $in/$nin; VER-066 name test never reached, Ranked next steps: time/throughput, tell agent when no preparation route exists, owner-anchor read proof, preparation from source, console message fix, cookie auth and name-test routing, Result: 6 confirmed (injection/XSS), 5 inconclusive, 32 not tested; 29m57s, 107 calls, USD 12.76; time limit hit at finding 10 of 30, Run 144: Juice Shop intrusive claude (Sonnet 5.5) run, 32 findings high and above, limits 30 min, USD 30, 500 calls, T-002 basket variants: no creation route exists; no proof form compares two accounts reads of an existing record (+9 more)

### Community 115 - "VER-042: Review evidence clarity"
Cohesion: 0.21
Nodes (14): status, T-058 Encryption keys and logs served without authorization (confirmed), Technical QA status per variant (not-reviewed or clear), Evidence reviewer, Independent QA agent, Test agent (model-driven), VER-019: Keep model and tool output from steering the run, VER-042: Review evidence clarity (+6 more)

### Community 116 - "test_url_scope.py"
Cohesion: 0.14
Nodes (20): _rule(), read_report(), _ok(), _scope_file(), Target, test_a_scope_file_that_does_not_forbid_writes_leaves_them_to_allow_intrusive(), test_a_scope_file_that_forbids_writes_blocks_an_intrusive_run_before_any_contact(), test_a_scope_file_that_forbids_writes_still_runs_read_only() (+12 more)

### Community 117 - "Write prompt"
Cohesion: 0.21
Nodes (3): text(), _now(), WritePrompt

### Community 118 - "Security assessment dvwa standard 0.1.0 (7)"
Cohesion: 0.15
Nodes (21): C-01 MariaDB database, C-04 DVWA Web Application, Finding class: Unauthenticated Management Plane, Control 6.11.1 Database network isolation and persistence (Partial), Control category 6.2 Identity and Authentication Controls (Unsafe), Control 6.2 API login credential verification (Unsafe), CWE-306, CWE-307 (+13 more)

### Community 119 - "Tests budget prompt"
Cohesion: 0.10
Nodes (19): CeilingPrompt, read_answer(), _budget(), FakeProgress, _prompt(), test_a_cost_that_cannot_be_bounded_is_never_a_question(), test_a_higher_ceiling_the_operator_typed_lets_the_run_go_on(), test_a_run_asks_at_most_max_raises_times() (+11 more)

### Community 120 - "httpx_transport.py"
Cohesion: 0.12
Nodes (12): HttpxTransport, ResponseTooLarge, serve(), _serve(), start(), test_a_compressed_answer_is_bounded_by_its_decoded_size(), test_a_request_can_get_a_shorter_timeout_than_the_transport(), test_an_answer_that_trickles_in_ends_after_the_timeout() (+4 more)

### Community 121 - "Evidence verification handoff 2026 11 08"
Cohesion: 0.12
Nodes (19): appsec_verifier/tools/browser.py (module named in the docs), Proof browser: headless Chrome via Playwright in a loopback-only network namespace; every page request intercepted; alert/confirm/prompt replaced by reporting function, Worked example: reflected XSS finding T-036 confirmed in three steps (probe, browser_check with marker payload, submit_verdict), XSS proof check: browser_check on the finding route with executed marker, request did not carry joined marker; negative XSS needs a loaded 2xx page carrying both marker parts, Handoff 2026-11-08 (German): improving evidence checks, reliability of proofs before more test capability, Implementation update: structured planning, fresh controls for SQL/NoSQL/LDAP and arithmetic, literal-input contract, timing never confirms, declared sessions and resources, Gap 1: a safe parameterized search (apple/APPLE vs banana) was confirmed as injection by injection_check, Gap 6: no live-model evaluation of test selection; offline test hands the planner the filter bypass (+11 more)

### Community 123 - "Security assessment dvwa standard 0.1.0 (8)"
Cohesion: 0.11
Nodes (22): AC-B-006 User keeps using a withdrawn right (Medium, Inconclusive), Finding class: Broken Authentication, Control 6.10.1 reCAPTCHA verification outbound call (Partial), Control category 6.3 Session and Token Controls (Weak), Control 6.3.1 Anti-CSRF token on login form (Partial), CWE-288, CWE-384, CWE-613 (+14 more)

### Community 124 - "Guard hardening handoff 2026 11 07"
Cohesion: 0.12
Nodes (21): Target on same machine: --network host so localhost reaches the target and the SSRF listener can be reached; otherwise SSRF stays inconclusive, Gap 5: SSRF callback hits not correlated per attempt; management endpoints and XXE need their own bounded proofs, Handoff 2026-11-07 (German): hardening of the Verifier, third session, Callback listener binds loopback only; remote targets need a TLS tunnel named in callback.base_url, Decisions: limits must be > 0 except rate 0, http_request follows no redirects, callback only loopback, marker file 16-128 chars, timing proof, dependencies never raised automatically, Lockfiles with hashes and anthropic<1 rule (0a18e08) and venv recipe for pinned test runs, Open points: internal host names without networks, anthropic-api refusal as refused, anthropic 1.x migration to httpx2, Open: VER-012 text says operator-controlled benign URL but code observes a redirect to <marker>.invalid (+13 more)

### Community 125 - "check_pins.py"
Cohesion: 0.14
Nodes (6): candidates(), _json(), main(), outdated(), pins(), main()

### Community 126 - "Tests preflight"
Cohesion: 0.15
Nodes (12): confirm_authorization(), test_ci_flag_confirms_without_prompt(), test_default_yes_does_not_confirm_a_non_interactive_run(), must_not_run(), test_enter_confirms_only_with_default_yes_and_the_prompt_says_so(), test_interactive_ctrl_c_declines(), test_interactive_default_no_declines(), test_interactive_eof_declines() (+4 more)

### Community 127 - "How verification works"
Cohesion: 0.09
Nodes (27): docs/how-verification-works.md: how a verdict comes about, with one XSS finding walked through, Before the first request: CWE positive list, test plan, one confirmation, pre-flight (one GET, one login per identity, one fixed model prompt), Where it lives in the code: stage to file table (cli, loader, preflight, runner, agent loop, controller, proof, browser, limits, report), When a call goes wrong: invalid step is inconclusive, schema-breaking arguments refused, retry once on passing failure, three failed calls stop model calls, tool use by claude/codex-cli is a confinement breach, appsec_verifier/tools/callback.py (module named in the docs), appsec_verifier/agent/controller.py (module named in the docs), appsec_verifier/agent/hosts.py and host_*.py (module named in the docs), appsec_verifier/limits.py and data/limits.yaml (module named in the docs) (+19 more)

### Community 128 - "Console.log"
Cohesion: 0.10
Nodes (27): Choosing findings: --category (incl. quick), --severity, --min-severity, --only; quick findings first, then most severe first, Output directory and --resume: private per-run directory, --overwrite, resume keeps checked verdicts, earlier-confirmation hints, --no-earlier-hints, Analysis brief: unverified findings, juice-shop-std3 run 143 (2026-11-21), Group A never reached (time limit): candidate measures order cheapest-first, parallel read-only findings in intrusive run, surface the binding limit, retune default caps, Group C: T-023 and T-024 need a marker_file in a scope file; data gap not a bug, Run 143: intrusive strict-severity run, 5 confirmed, 5 inconclusive, 33 not tested; ended at 29m55s of 1800 s at finding 10 of 30; USD 10.92 of 30, R2 (VER-050): source content search for a literal string, with path and line, same confinement as read_source, R4 (VER-026): within one severity, read-reachable findings first, then writes, then findings without a named request (+19 more)

### Community 129 - "Security assessment (9)"
Cohesion: 0.19
Nodes (21): C-01 MariaDB database, C-04 DVWA Web Application, §6.10.1 reCAPTCHA verification outbound call (Partial), §6.5 Query Construction and Data Access Controls (Weak), §6.5.1 Login SQL query construction (Weak), CWE-530 Exposure of Backup File, CWE-89 SQL Injection, F-002: SQL injection (High) (+13 more)

### Community 130 - "Security assessment.annotated (6)"
Cohesion: 0.10
Nodes (21): model, reasoning_effort, requested_model, model, reasoning_effort, requested_model, model, reasoning_effort (+13 more)

### Community 132 - "Scope (2)"
Cohesion: 0.10
Nodes (20): allow_state_change, base_url, deny_paths, environment, expected_build, commit, version, hosts (+12 more)

### Community 133 - "_build_planner_factory"
Cohesion: 0.09
Nodes (16): ClaudeHost, PlannerFactory, resolve(), _build_planner_factory(), ProfileError, test_profile_selection_builds_a_host_planner(), _args(), FakeRun (+8 more)

### Community 134 - "Verification simplification plan 2026 11 10"
Cohesion: 0.14
Nodes (18): Evidence presentation review: after a confirmed finding checks that report text and screenshots show the proof; never changes a verdict, appsec_verifier/verify/evidence_review.py (module named in the docs), appsec_verifier/agent/technical_review.py (module named in the docs), proof_ready signal: when recorded steps already meet the class proof the tool result names them and the next step is submit_verdict, Technical QA: independent reviewer of negative or unproven results in separate calls; can only ask questions, never confirm, Analyzer verification_context v1 (REQ-049): variants, request, query/sink construction, processing order, controls, unknowns, shared schema in both repositories, Simpler, cheaper verification: implementation plan (2026-11-10), D3: a variant whose request another variant already tested is not tested again (+10 more)

### Community 135 - "xss_context"
Cohesion: 0.10
Nodes (21): ExecutingBrowser, page_loads(), _pinned_xss(), Script, test_a_plan_names_its_variant_problem(), test_a_plan_on_another_hash_route_is_refused_and_proves_nothing(), pinned(), test_a_plan_without_a_variant_is_held_to_the_probes_only_one() (+13 more)

### Community 136 - "Loader"
Cohesion: 0.13
Nodes (13): preparation_endpoints(), classify(), _first_location(), _inventory(), _plain_name(), qualified(), walk(), repository_labels() (+5 more)

### Community 138 - "same_origin"
Cohesion: 0.06
Nodes (18): BrowserSignIn, _failure(), Apps, do_GET(), send(), _b64(), _Browser, _Context (+10 more)

### Community 139 - "test_browser.py"
Cohesion: 0.06
Nodes (42): screenshot_option(), _init_script(), observed_values(), _playwright_install_command(), _wrapper_script(), xss_frame(), _ctx(), _doc() (+34 more)

### Community 140 - "Tests rating"
Cohesion: 0.23
Nodes (12): _level(), rate(), test_a_block_lowers_likelihood_and_severity_one_level_each(), test_a_block_never_goes_below_informational(), test_a_threat_the_rules_cannot_read_is_not_rated(), test_confirmed_changes_nothing_when_the_exploit_was_already_assumed(), test_confirmed_never_goes_above_critical(), test_confirmed_raises_a_likelihood_below_high_and_the_severity_one_level() (+4 more)

### Community 141 - "Transport"
Cohesion: 0.20
Nodes (15): Abort, answer(), Fulfil, _answer(), test_answer_bounds_the_request_with_the_time_the_check_gives_it(), test_answer_hands_back_the_exchange_for_the_proof_of_concept(), test_guarded_client_can_hand_redirects_back(), test_identity_headers_never_go_to_another_origin() (+7 more)

### Community 142 - "Tests screenshot credentials"
Cohesion: 0.16
Nodes (12): capture(), framed(), redact(), save(), test_captions_are_masked_before_rendering_and_marked_in_evidence(), test_failed_framing_does_not_save_an_unlabelled_fallback(), test_live_application_observation_checks_before_writing(), test_masking_failures_never_allow_capture() (+4 more)

### Community 143 - "Access control proofs handover 2026 11 22"
Cohesion: 0.16
Nodes (15): Limits table: cost 10, calls 500, requests 2000, attempts 12, duration 1800 s, rate 5/s, parallel 4 (2 for codex-cli/copilot-cli); limits are run-wide, Model and costs: --profile, --model, --cost-limit (default USD 10, asks for higher in a terminal), per-finding quarter share, Limits that hold throughout: steps 12, spend 10 USD, per-finding 25 percent, calls 500, requests 2000, run time 1800 s, rate 5/s, Handover 2026-11-22: access-control proofs, a step reserve and per-call cost shares, Open analysis tasks: orientation cost, QA source reads, prerequisite reads as proof, routes outside evidence, cookie sessions, unanchored records, comparison image wording, per-finding cost share, Per-call cost shares apply only while another worker can still test a finding (RunBudget.add_testers), Commits done on main: VER-067 existing-record proof, derive_request hints, a3c8229 proof_feedback needs, c441a36 report colours, Juice Shop std3 runs 146-162: T-010, T-002, T-042 outcomes (inconclusive, blocked-by-control, model refusals) (+7 more)

### Community 144 - "Tests identities preflight"
Cohesion: 0.13
Nodes (17): _check_identities(), _load_yaml(), _read_scope(), _validate_scope(), load_scope(), test_scope_resources_do_not_authorize_other_hosts_or_roles(), _file(), test_a_run_without_a_terminal_asks_nothing() (+9 more)

### Community 145 - "Conftest"
Cohesion: 0.17
Nodes (8): _no_implicit_live_browser(), initialize(), refused(), _passing_model_test(), _plain_console(), _probe_already_ran(), probe_gate(), _temporary_data_directory()

### Community 146 - "VER-030: Safe mode is the default"
Cohesion: 0.17
Nodes (25): Juice Shop run console output (SVG image, plain text with colour codes, HTML), T-039 Unauthenticated key and log file exposure (inconclusive), Loopback callback listener, Headless proof browser, Run budget and limits (requests, rate, time, cost), VER-008: Verify the finding and its necessary preparation, VER-009: Require real execution as proof of XSS, VER-012: Prove traversal, redirect, and SSRF with harmless markers (+17 more)

### Community 147 - "LimitExceeded"
Cohesion: 0.12
Nodes (11): _clip(), _failure_key(), LimitExceeded, test_5xx_during_an_accepted_injection_experiment_is_an_observation_not_a_failure(), test_a_stop_after_failed_actions_names_the_last_one_and_is_not_called_a_limit(), test_accepted_plan_clears_schema_failures_but_does_not_reset_repetition_budget(), test_corrected_refusals_leave_room_and_the_same_one_three_times_stops(), test_http_receives_remaining_time_and_rejects_late_answer() (+3 more)

### Community 148 - "Security assessment dvwa standard 0.1.0 (9)"
Cohesion: 0.22
Nodes (16): Finding class: Injection, Control category 6.5 Query Construction and Data Access Controls (Weak), Control 6.5.1 Login SQL query construction (Weak), CWE-78, CWE-89, F-002 SQL injection (High), F-007 OS command injection in shell commands built from request input (Critical), F-022 SQL injection (High) (+8 more)

### Community 149 - "Security assessment.annotated (7)"
Cohesion: 0.21
Nodes (18): Abuse Cases (§9, verified attack chains), AC-B-001 User reads or changes data of another user or tenant (Fully viable), AC-B-002 User gains more rights than intended (Fully viable), AC-B-005 User exceeds a limit or a one-time entitlement (Fully viable), AC-T-002 Bulk Data Exfiltration via Broken Object Authorization (Partially blocked), AC-T-004 Privilege Escalation via Mass-Assignment on Registration (Fully viable), F-002 Systemic missing object ownership checks across address, basket, coupon [High], F-036 Wallet top-up accepts unvalidated attacker-chosen balance [High] (+10 more)

### Community 150 - "execution_deadline"
Cohesion: 0.11
Nodes (12): deadline_left(), _DeadlineExpired, execution_deadline(), expired(), test_deadline_and_error_cleanup_kill_the_cli_group(), test_deadline_interrupts_operation_and_restores_signal(), test_nested_deadline_preserves_window_reason(), test_a_deadline_off_the_main_thread_needs_a_marked_worker() (+4 more)

### Community 151 - "_tools"
Cohesion: 0.13
Nodes (20): _pinned(), _plan_args(), test_a_change_may_name_what_the_owner_created_and_then_read_with_its_marker(), transport(), test_a_change_meets_only_the_variants_own_write(), test_a_change_plan_gets_a_second_marker_of_the_verifier(), test_a_privileged_comparison_needs_no_writes(), test_a_read_variant_that_needs_the_header_is_planned_with_test_accounts() (+12 more)

### Community 152 - "Security assessment.annotated (8)"
Cohesion: 0.23
Nodes (17): AC-T-003 Privilege Escalation to Admin via JWT Algorithm Confusion (Fully viable), AC-T-005 Authentication Bypass via Exposed Secret Material (Fully viable), Asset: JWT session tokens, C-09 Authentication & Session Surface, 6.9 Cryptography Secrets and Data Protection [Weak], F-003 JWT stored in script-readable storage [High], F-048 Hardcoded JWT signing key and HMAC secrets [High], F-071 Chatbot trusts unverified JWT payload for identity [Medium] (+9 more)

### Community 153 - "Security assessment.annotated (9)"
Cohesion: 0.24
Nodes (17): Asset: User credentials (MD5 hashes), Attack Walkthroughs (§3, sequence diagrams per Critical), Critical Findings by Root Cause (mermaid tree), 6.5 Query Construction and Data Access Controls [Unsafe], F-004 SQL injection in product search (routes/search.ts:23) [Critical], F-011 SQL injection in login credential query (routes/login.ts:34) [Critical], F-012 Code injection in user profile (routes/userProfile.ts:61) [Critical], F-025 Request body orderLinesData evaluated by notevil in vm (b2bOrder.ts:23) [High] (+9 more)

### Community 154 - "Recorder"
Cohesion: 0.12
Nodes (8): Recorder, test_a_finding_an_earlier_run_wide_limit_stopped_is_shown_without_an_agent(), run(), test_the_agent_loop_announces_each_call_before_it_runs_and_reports_each_step(), test_the_runner_gives_the_rating_after_the_last_variant_of_a_finding_from_all_its_variants(), run(), test_the_runner_shows_only_findings_with_a_probe(), run()

### Community 155 - "Security assessment.annotated (10)"
Cohesion: 0.14
Nodes (16): evidence, steps, file, line, open_registration_resolution, disputed, evidence, open (+8 more)

### Community 156 - "VER-016: Handle test credentials as secrets"
Cohesion: 0.18
Nodes (27): Run header: safe read-only mode, no scope file, ci-flag authorisation, build unknown, Requirements for AppSec Verifier (requirements.md), AI Secure Coding Baseline (aiscb), appsec-assessment.yaml (assessment input), Authorisation scope (scope file or target URL), Model profile (agent CLI or API), Test identities (named role labels), VER-001: Require an explicit authorisation scope (+19 more)

### Community 157 - "BrowserUnavailable"
Cohesion: 0.15
Nodes (15): _proof_browser(), _screenshot_classes(), BrowserUnavailable, _sel(), test_browser_is_prepared_only_for_xss_and_reports_when_unavailable(), missing(), test_check_available_names_what_is_missing_and_how_to_add_it(), test_check_available_refuses_when_chrome_cannot_be_isolated() (+7 more)

### Community 158 - "test_result_times.py"
Cohesion: 0.17
Nodes (12): FindingPlan, list_categories(), select(), verified_findings(), test_a_report_with_a_proof_of_concept_is_schema_valid(), _p(), test_category_combines_with_min_severity(), test_category_matches_class() (+4 more)

### Community 159 - "_page_ctx"
Cohesion: 0.15
Nodes (12): _experiments(), _page_ctx(), _page_plan(), _page_target(), test_a_false_condition_answered_with_404_is_not_said_to_miss_the_handler(), test_a_generic_error_page_leaves_the_cause_open_and_tries_the_next_count(), test_a_marker_plan_failing_for_another_reason_tries_no_other_count_and_keeps_its_experiments(), test_a_marker_plan_tries_its_next_column_count_after_a_server_error() (+4 more)

### Community 160 - "Security assessment (10)"
Cohesion: 0.11
Nodes (23): evidence, scheme, scope, transport, evidence, evidence, data_flows, authentication (+15 more)

### Community 161 - "Security assessment dvwa standard 0.1.0 (10)"
Cohesion: 0.13
Nodes (15): scheme, scope, transport, data_flows, authentication, data_classification, diagram_label, direction (+7 more)

### Community 162 - "VER-010: Prove access-control findings by comparison"
Cohesion: 0.31
Nodes (15): Not tested findings (49) with reasons, Proof of concept excerpts with marked decisive parts and HAR evidence files, Proof of concept record per tested finding, VER-006: Select only verifiable finding classes, VER-022: Keep evidence reviewable, redacted and private, VER-034: Record a proof of concept for every tested finding, VER-035: Show the successful exploit and its HTTP proof, VER-049: Prove injection that yields authenticated state (+7 more)

### Community 163 - "Security assessment (11)"
Cohesion: 0.14
Nodes (13): abuse_case_analysis, catalog_evaluated, reason, status, id, reason, source, title (+5 more)

### Community 164 - "Security assessment (12)"
Cohesion: 0.10
Nodes (21): cases, actor, blocking_mitigation_ids, chain_verdict, combined_risk, goal, id, matched_finding_ids (+13 more)

### Community 165 - "Security assessment (13)"
Cohesion: 0.14
Nodes (14): capability, components, capabilities, complexity, deployment_zones, description, framework, handles_sensitive_data (+6 more)

### Community 166 - "Security assessment dvwa standard 0.1.0 (11)"
Cohesion: 0.14
Nodes (13): abuse_case_analysis, catalog_evaluated, reason, status, id, reason, source, title (+5 more)

### Community 167 - "Security assessment dvwa standard 0.1.0 (12)"
Cohesion: 0.14
Nodes (14): cases, actor, blocking_mitigation_ids, chain_verdict, combined_risk, goal, id, matched_finding_ids (+6 more)

### Community 168 - "Security assessment dvwa standard 0.1.0 (13)"
Cohesion: 0.14
Nodes (14): capability, components, capabilities, complexity, deployment_zones, description, framework, handles_sensitive_data (+6 more)

### Community 169 - "Security assessment.annotated (11)"
Cohesion: 0.14
Nodes (14): cases, actor, blocking_mitigation_ids, chain_verdict, combined_risk, goal, id, matched_finding_ids (+6 more)

### Community 170 - "Security assessment.annotated (12)"
Cohesion: 0.16
Nodes (13): AC-B-003 User takes over another account (Fully viable), 6.7 Output Encoding and Rendering Controls [Weak], F-001 Angular sanitizer bypass causes XSS in about, search, administration [High], F-022 Password reset relies on guessable security answer [High], M-028 Encode output instead of bypassing the framework sanitizer [P2], M-042 Strengthen recovery with emailed one-time token [P2], TC-AI-01 Untrusted content cannot steer the model into privileged actions, TC-AI-03 Model-selected tools, objects, and destinations are authorized and restricted (+5 more)

### Community 171 - "Security assessment.annotated (13)"
Cohesion: 0.14
Nodes (14): capability, components, capabilities, complexity, deployment_zones, description, framework, handles_sensitive_data (+6 more)

### Community 172 - "AGENTS.md: maintainer and coding-agent instructions"
Cohesion: 0.13
Nodes (11): AGENTS.md: maintainer and coding-agent instructions, Commits: subject "area: summary", body says what and why; never commit .env, run output or credentials, Conventions: from __future__ annotations, ruff E,F,I,UP,B at 120, module docstrings name VER-IDs, lazy optional imports, Layout table of appsec_verifier modules (cli, loader, scope/guard, limits, agent/, verify/, auth/, tools/), Tests run offline using fakes (FakeTransport, FakeClient, FakeRun, httpx.MockTransport), AppSec Verifier: active security test tool whose safety controls are part of the product, Setup and checks: hash-pinned installs, pytest, ruff; never verify against a real target to check a change, requirements.md: VER-ID requirement entries the specification cites (+3 more)

### Community 173 - "sessions.py"
Cohesion: 0.07
Nodes (28): artifact(), followup(), cookie_observations(), _accepted(), work(), work(), _capture(), Captured (+20 more)

### Community 174 - "model_configuration"
Cohesion: 0.05
Nodes (37): model, reasoning_effort, requested_model, model, reasoning_effort, requested_model, model, reasoning_effort (+29 more)

### Community 175 - "Security assessment dvwa standard 0.1.0 (14)"
Cohesion: 0.15
Nodes (13): model, reasoning_effort, requested_model, model, reasoning_effort, requested_model, model_configuration, control_analyst (+5 more)

### Community 176 - "appsec_verifier/__init__.py"
Cohesion: 0.17
Nodes (16): _pipx_source(), _metadata(), _setup(), run(), test_an_upgrade_that_cannot_run_or_times_out_exits_with_an_error(), test_anything_but_yes_or_enter_installs_nothing(), test_end_of_input_installs_nothing(), test_failed_upgrade_shows_the_pipx_output_and_exits_with_an_error() (+8 more)

### Community 177 - "plans_from"
Cohesion: 0.19
Nodes (15): plans_from(), test_plans_carry_the_endpoints_and_the_brief(), test_session_screenshot_selection_and_console_plan(), ControllerWithPlan(), document(), test_a_refused_or_unanswered_preparation_is_no_deviation(), test_any_creation_route_the_assessment_names_for_the_resource_prepares_it(), test_each_record_route_gets_its_own_collection_and_other_findings_get_none() (+7 more)

### Community 178 - "Security assessment.annotated (14)"
Cohesion: 0.17
Nodes (11): abuse_case_analysis, reason, status, business_context_trace, applied_finding_count, component_coverage, fields_present, sha256 (+3 more)

### Community 179 - "results"
Cohesion: 0.05
Nodes (40): reason, status, kind, marked, note, path, redacted, sha256 (+32 more)

### Community 180 - "to_html"
Cohesion: 0.14
Nodes (9): _cover(), _heading_ids(), add(), _navigation(), _text(), to_html(), test_screenshots_are_embedded_and_linked(), test_text_from_the_target_and_the_model_never_becomes_markup() (+1 more)

### Community 181 - "Limits"
Cohesion: 0.18
Nodes (10): limits, cost_limit_usd, finding_cost_fraction, max_attempts, max_calls, max_duration_s, max_requests, min_finding_cost_usd (+2 more)

### Community 182 - "Security assessment (15)"
Cohesion: 0.24
Nodes (11): AC-B-006: User keeps using a withdrawn right, §6.3 Session and Token Controls (Weak), §6.3.1 Anti-CSRF token on login form (Partial), CWE-384 Session Fixation, CWE-613 Insufficient Session Expiration, F-016: Login keeps the pre-authentication session ID at lower (High), F-068: User keeps using a withdrawn right (Medium), M-008: Manual review: verify User keeps using a withdrawn right at Token.php:57 (P3, effort Medium) (+3 more)

### Community 183 - "Verification (4)"
Cohesion: 0.12
Nodes (17): file, shown, steps, poc, elapsed_ms, facts, request, request_excerpt (+9 more)

### Community 184 - "Verification (5)"
Cohesion: 0.18
Nodes (11): checked, contract, form, hypothesis, kind, observation_pointer, scope, steps (+3 more)

### Community 185 - "Verifiable cwes"
Cohesion: 0.20
Nodes (9): verifiable_cwes, class, cwe, may_require_state_change, name, notes, proof_method, technique (+1 more)

### Community 186 - "SourceReader"
Cohesion: 0.13
Nodes (8): _holds_secrets(), SourceReader, done(), test_source_read_cap_applies_before_decoding(), test_model_source_masks_common_camel_case_fields_and_numeric_json(), test_model_source_masks_credentials_before_selecting_lines_and_cutting(), test_search_bounds_the_list_of_further_files(), test_search_counts_a_directory_of_many_further_files_as_one_entry()

### Community 187 - "Security assessment dvwa standard 0.1.0 (15)"
Cohesion: 0.22
Nodes (10): Finding class: OAuth / OIDC Misconfiguration, CWE-1390, CWE-598, F-014 Static public token in URL accepted as authentication (High), F-029 Login passwords sent in GET query string (High), F-040 OAuth password grant accepted by API login (Medium), M-025 Replace static URL token with session-bound credentials, M-039 Submit credentials via POST body over TLS (+2 more)

### Community 188 - "Identities"
Cohesion: 0.20
Nodes (9): login_url, password_env, password_field, username_env, username_field, identities, auth, method (+1 more)

### Community 190 - "Verification (6)"
Cohesion: 0.22
Nodes (9): images_reviewed, issues, presentations, reason, reviews, rounds, variants, visual_review (+1 more)

### Community 191 - "Identities (2)"
Cohesion: 0.20
Nodes (9): client_id, issuer, scope, target_origin, token_env, identities, auth, method (+1 more)

### Community 192 - "Dependabot"
Cohesion: 0.20
Nodes (9): dependency-name, update-types, interval, updates, directory, ignore, package-ecosystem, schedule (+1 more)

### Community 193 - "Tests guided (2)"
Cohesion: 0.18
Nodes (9): test_a_found_scope_file_that_cannot_be_used_blocks_and_is_not_replaced(), test_an_existing_report_is_not_asked_about_with_overwrite_or_resume(), test_an_unavailable_profile_blocks_before_any_question_and_names_the_option(), factory(), test_cancelling_at_any_question_contacts_nothing(), test_main_asks_nothing_without_a_terminal_or_with_the_flag(), test_non_interactive_runs_verify_with_the_options(), test_the_invocation_runs_the_same_settings() (+1 more)

### Community 194 - "test_search_answers_as_if_every_file_were_masked"
Cohesion: 0.15
Nodes (7): masked(), _EveryFile, _masked_repo(), test_search_answers_as_if_every_file_were_masked(), test_search_finds_what_only_masking_puts_into_a_file(), test_search_masks_only_the_files_that_hold_the_string(), count()

### Community 195 - "Security assessment (16)"
Cohesion: 0.22
Nodes (9): CWE-288 Authentication Bypass Using an Alternate Path, CWE-348 Use of Less Trusted Source, CWE-807 Reliance on Untrusted Inputs in a Security Decision, F-008: CAPTCHA bypass by posting step 2 directly (High), F-013: Client-controlled CAPTCHA completion flag (High), F-051: Spoofable client IP in access audit log (Medium), M-019: Verify CAPTCHA (P2, effort Low), M-024: Use trusted client IPs for rate limiting (P2, effort Low) (+1 more)

### Community 196 - "Identities (3)"
Cohesion: 0.22
Nodes (8): check_url, command, headers, target_origin, identities, auth, method, role

### Community 197 - "Tests guided (3)"
Cohesion: 0.22
Nodes (4): env(), go(), Script, with_resource()

### Community 198 - "Security assessment (17)"
Cohesion: 0.25
Nodes (8): assets, classification, component_refs, description, id, name, component_id, relation

### Community 199 - "endpoints.py"
Cohesion: 0.15
Nodes (12): _entries(), _Entry, finding_brief(), add(), _fits(), _list(), _locations(), login_endpoint() (+4 more)

### Community 200 - "Security assessment (19)"
Cohesion: 0.25
Nodes (8): business_context_trace, applied_finding_count, component_coverage, fields_present, sha256, source, source_kind, status

### Community 201 - "Security assessment dvwa standard 0.1.0 (16)"
Cohesion: 0.25
Nodes (8): assets, classification, component_refs, description, id, name, component_id, relation

### Community 202 - "Security assessment dvwa standard 0.1.0 (17)"
Cohesion: 0.43
Nodes (8): evidence, evidence, evidence, evidence, file, line, evidence, evidence

### Community 203 - "Security assessment dvwa standard 0.1.0 (18)"
Cohesion: 0.25
Nodes (8): business_context_trace, applied_finding_count, component_coverage, fields_present, sha256, source, source_kind, status

### Community 204 - "Security assessment.annotated (15)"
Cohesion: 0.46
Nodes (8): Asset: Product reviews and orders (MarsDB), F-033 NoSQL injection in product reviews $where (showProductReviews.ts:36) [High], F-034 NoSQL injection in order tracking $where predicate (trackOrder.ts:18) [High], M-051 Replace $where string with structured query [P2], M-052 Query orders by exact orderId match [P2], TC-INPUT-02 NoSQL predicates are not built from input, Variant not attempted: safe mode, state change needed, W-006 Document-database queries take their structure from application values [High]

### Community 205 - "Security assessment.annotated (16)"
Cohesion: 0.25
Nodes (8): Appendix A: Attack Vector Taxonomy, Attack vector: Architectural (no runtime entry point), Attack vector: Build-Time, Attack vector: Internet Anon, Attack vector: Internet Priv User, Attack vector: Internet User, Attack vector: Repo-Read, Attack vector: Victim-Required

### Community 206 - "_qa_run"
Cohesion: 0.14
Nodes (13): _args(), _qa_run(), plan(), target(), _review(), test_a_comparison_plan_is_accepted_in_safe_mode_and_gets_a_fresh_random_path(), test_a_follow_up_without_confirmation_does_not_restore_the_objected_confirmation(), test_an_exposure_finding_compares_any_path_of_its_route_but_reads_none_itself() (+5 more)

### Community 207 - "interactive.py"
Cohesion: 0.13
Nodes (9): authorization_code(), device_code(), _enter(), _loopback(), _open_url(), _plain(), _seconds(), _error_code() (+1 more)

### Community 208 - "Continuous control (VER-036): deadlines before each call, request must match assessed/declared/derived route, source route registrations, page-script file path rule (VER-056), prerequisite reads, repetition budget per accepted plan, stagnation stops"
Cohesion: 0.15
Nodes (14): Task 6: reads sent with prerequisite true were accepted as proof although VER-047 says a prerequisite read is never a proof, T-010 IDOR payment cards: fails at preparation; POST /api/Cards is registered in server.ts but derive_request refuses a search step and a non-evidence source, T-010: defensible negative recorded inconclusive; plan pinned the list route and a clean negative verdict needed the positive-proof ritual, Assessment handoff and bounded proof extensions (2026-11-09), Archive upload proof (VER-045): operator declares upload route, field, extraction directory and read mapping; generated ZIP with one ../marker entry; upload never retried, Existing state-change proof (VER-010) already implemented for operator-owned resources; no implicit workflow across variants, Path input proof (VER-044): one whole-segment placeholder bound, only that value encoded, guarded transport checks the URL; real in-memory SQLite tests, Route selection repaired under VER-005 and VER-008: explicit requests and resolved route references suppress unrelated source-location matches (+6 more)

### Community 209 - "Security assessment (20)"
Cohesion: 0.29
Nodes (7): abuse_cases, attack_surface, components, instances, mitigations, threats, added

### Community 210 - "ScriptedPlanner"
Cohesion: 0.16
Nodes (11): ScriptedPlanner, test_browser_source_can_supply_a_missing_request_and_reach_a_checked_proof(), target(), test_stored_workflow_uses_derived_creation_then_read_and_browser_proof(), target(), _registration_repo(), _registration_steps(), test_a_registration_of_another_files_handler_supplies_no_request() (+3 more)

### Community 211 - "Security assessment dvwa standard 0.1.0 (19)"
Cohesion: 0.29
Nodes (7): abuse_cases, attack_surface, components, instances, mitigations, threats, added

### Community 212 - "Security assessment dvwa standard 0.1.0 (20)"
Cohesion: 0.29
Nodes (7): steps, controls_found, finding_id, outcome, step, unverified, verdict

### Community 213 - "Security assessment dvwa standard 0.1.0 (21)"
Cohesion: 0.33
Nodes (7): Finding class: Cross-Site Request Forgery (CSRF), Control 6.2.2 Password Reset (Missing), Control category 6.8 Browser and Cross-Origin Controls (Weak), Control 6.8.1 Browser Security Headers and CORS/CSRF Posture (Weak), CWE-352, F-020 State-changing password change without CSRF protection (High), M-031 Add anti-CSRF protection to state-changing requests

### Community 214 - "_verify_asking"
Cohesion: 0.15
Nodes (11): _ask(), _prompt(), test_a_allows_writes_for_the_rest_of_the_run_without_asking_again(), test_a_finding_whose_requests_all_write_is_not_asked_about_and_stays_untested(), test_a_report_with_the_operators_answers_is_schema_valid(), test_anything_but_y_or_a_declines_and_the_finding_is_not_asked_again(), test_nothing_is_asked_where_writes_are_forbidden_or_nobody_can_answer(), test_the_agents_reason_is_its_claim_and_no_control_character_reaches_the_terminal() (+3 more)

### Community 215 - "Verification (9)"
Cohesion: 0.29
Nodes (7): technical_review, inspected_steps, issues, reason, reviews, rounds, status

### Community 217 - "Tests guided (4)"
Cohesion: 0.40
Nodes (3): Confirmation, test_the_confirmation_is_still_asked_after_the_questions(), confirm()

### Community 218 - "test_context_runtime.py"
Cohesion: 0.15
Nodes (7): test_a_pointer_into_an_html_answer_names_the_text_window_instead(), test_feedback_allows_a_missing_plan_to_be_repaired(), test_filter_order_drives_a_repeatable_query_experiment(), target(), test_forms_obey_guard_mode_and_marker_steering(), test_missing_variant_capability_still_allows_diagnosis_but_not_an_unsupported_plan(), test_response_inspection_is_redacted_bounded_and_finding_local()

### Community 219 - "test_several_repositories.py"
Cohesion: 0.20
Nodes (12): _assessment(), _finding(), _service(), test_a_location_of_an_unlisted_repository_locates_nothing(), test_a_location_under_an_unusable_label_locates_nothing(), test_a_result_finds_its_finding_by_the_key_that_names_the_repository(), test_a_route_is_resolved_in_the_findings_own_checkout(), test_an_assessment_of_one_repository_keeps_its_paths() (+4 more)

### Community 220 - "test_own_access.py"
Cohesion: 0.08
Nodes (36): _access_proof(), access_proof_reads(), proof_steps(), reference_unavailable(), _created_ids(), path_values(), record_segment(), test_the_assumption_names_the_restriction_of_the_own_resource_and_privileged_forms() (+28 more)

### Community 221 - "test_result_times.py"
Cohesion: 0.33
Nodes (9): build_annotations(), merge_reports(), _tested_build(), exported(), report(), row(), test_legacy_fallback_remains_the_original_report_time_across_multiple_merges(), test_resume_preserves_test_times_and_updates_only_retested_findings() (+1 more)

### Community 223 - "Security assessment dvwa standard 0.1.0 (22)"
Cohesion: 0.40
Nodes (5): open_registration_resolution, disputed, evidence, open, reason

### Community 224 - "Security assessment dvwa standard 0.1.0 (23)"
Cohesion: 0.40
Nodes (5): platform_security_settings, repositories, reason, selection, status

### Community 225 - "Security assessment (22)"
Cohesion: 0.40
Nodes (5): open_registration_resolution, disputed, evidence, open, reason

### Community 226 - "Security assessment (23)"
Cohesion: 0.40
Nodes (5): platform_security_settings, repositories, reason, selection, status

### Community 227 - "Security assessment.annotated (17)"
Cohesion: 0.40
Nodes (5): platform_security_settings, repositories, reason, selection, status

### Community 228 - "HostReply"
Cohesion: 0.07
Nodes (25): agent_registry(), failure(), FailureDebug, _message(), _now(), _sha256(), _where(), FakeHost (+17 more)

### Community 229 - "model_data"
Cohesion: 0.18
Nodes (10): credential_text(), _mask_text(), quoted(), model_data(), clean_text(), remember(), walk(), _private_text() (+2 more)

### Community 230 - ".redact"
Cohesion: 0.15
Nodes (4): plain_word(), _secret_vars(), text(), walk()

### Community 231 - "ConsoleLog"
Cohesion: 0.15
Nodes (4): console_log(), ConsoleLog, _Tee, test_the_console_log_leaves_out_the_status_line_and_appends_on_resume()

### Community 233 - "Security assessment (27)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, architect_reviewer

### Community 234 - "test_reported_verification_steps.py"
Cohesion: 0.22
Nodes (6): test_reported_command_post_marks_its_generated_controls(), target(), test_reported_header_steps_are_refused_before_target_contact(), test_reported_medium_xss_requires_runtime_medium_observation(), test_status_only_answers_do_not_meet_arithmetic_proof(), _arithmetic()

### Community 235 - "evidence_verifier"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, evidence_verifier

### Community 236 - "Security assessment dvwa standard 0.1.0 (24)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, abuse_case_deriver

### Community 237 - "Security assessment dvwa standard 0.1.0 (25)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, abuse_case_verifier

### Community 238 - "Security assessment dvwa standard 0.1.0 (26)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, actor_discoverer

### Community 239 - "Security assessment dvwa standard 0.1.0 (27)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, architect_reviewer

### Community 240 - "Security assessment dvwa standard 0.1.0 (28)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, architecture_analyst

### Community 241 - "Security assessment dvwa standard 0.1.0 (29)"
Cohesion: 0.50
Nodes (4): resolved, instances, reason_by_id, threats

### Community 242 - "Security assessment dvwa standard 0.1.0 (30)"
Cohesion: 0.50
Nodes (4): ms_renderer, model, reasoning_effort, requested_model

### Community 243 - "Security assessment dvwa standard 0.1.0 (31)"
Cohesion: 0.50
Nodes (4): post_stride_synthesizer, model, reasoning_effort, requested_model

### Community 244 - "Security assessment dvwa standard 0.1.0 (32)"
Cohesion: 0.50
Nodes (4): recon_scanner, model, reasoning_effort, requested_model

### Community 245 - "Security assessment dvwa standard 0.1.0 (33)"
Cohesion: 0.50
Nodes (4): secarch_renderer, model, reasoning_effort, requested_model

### Community 246 - "Security assessment dvwa standard 0.1.0 (34)"
Cohesion: 0.50
Nodes (4): threat_merger, model, reasoning_effort, requested_model

### Community 247 - "Security assessment dvwa standard 0.1.0 (35)"
Cohesion: 0.50
Nodes (4): triage_validator, model, reasoning_effort, requested_model

### Community 248 - "Security assessment dvwa standard 0.1.0 (36)"
Cohesion: 0.50
Nodes (4): trust_boundary_analyst, model, reasoning_effort, requested_model

### Community 249 - "Security assessment (30)"
Cohesion: 0.50
Nodes (4): ms_renderer, model, reasoning_effort, requested_model

### Community 250 - "stride_analyzer"
Cohesion: 0.50
Nodes (4): stride_analyzer, model, reasoning_effort, requested_model

### Community 252 - "Security assessment (33)"
Cohesion: 0.50
Nodes (4): secarch_renderer, model, reasoning_effort, requested_model

### Community 254 - "Security assessment (35)"
Cohesion: 0.50
Nodes (4): triage_validator, model, reasoning_effort, requested_model

### Community 256 - "Security assessment.annotated (18)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, abuse_case_verifier

### Community 257 - "Security assessment.annotated (19)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, architect_reviewer

### Community 258 - "Security assessment.annotated (20)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, architecture_analyst

### Community 259 - "Security assessment.annotated (21)"
Cohesion: 0.50
Nodes (4): model, reasoning_effort, requested_model, control_analyst

### Community 260 - "Security assessment.annotated (22)"
Cohesion: 0.50
Nodes (4): unanalysed_source, examples, files, reason

### Community 261 - "Security assessment.annotated (23)"
Cohesion: 0.50
Nodes (4): ms_renderer, model, reasoning_effort, requested_model

### Community 262 - "Security assessment.annotated (24)"
Cohesion: 0.50
Nodes (4): post_stride_synthesizer, model, reasoning_effort, requested_model

### Community 263 - "Security assessment.annotated (25)"
Cohesion: 0.50
Nodes (4): secarch_renderer, model, reasoning_effort, requested_model

### Community 264 - "Security assessment.annotated (26)"
Cohesion: 0.50
Nodes (4): stride_analyzer, model, reasoning_effort, requested_model

### Community 265 - "Security assessment.annotated (27)"
Cohesion: 0.50
Nodes (4): threat_merger, model, reasoning_effort, requested_model

### Community 266 - "Security assessment.annotated (28)"
Cohesion: 0.50
Nodes (4): trust_boundary_analyst, model, reasoning_effort, requested_model

### Community 268 - "Security assessment dvwa standard 0.1.0 (37)"
Cohesion: 0.67
Nodes (3): completed_at, yaml_sha256, enrichment_pass

### Community 269 - "Security assessment dvwa standard 0.1.0 (38)"
Cohesion: 0.67
Nodes (3): branch, commit_sha, git

### Community 270 - "Security assessment dvwa standard 0.1.0 (39)"
Cohesion: 0.67
Nodes (3): opt_in_actors_not_enabled, id, scope_note

### Community 271 - "Security assessment dvwa standard 0.1.0 (40)"
Cohesion: 0.67
Nodes (3): undecided_targets, component, target

### Community 272 - "Security assessment dvwa standard 0.1.0 (41)"
Cohesion: 0.67
Nodes (3): unexamined_source, component, files

### Community 278 - "Security assessment.annotated (29)"
Cohesion: 0.67
Nodes (3): completed_at, yaml_sha256, enrichment_pass

### Community 279 - "Security assessment.annotated (30)"
Cohesion: 0.67
Nodes (3): branch, commit_sha, git

### Community 280 - "Security assessment.annotated (31)"
Cohesion: 0.67
Nodes (3): opt_in_actors_not_enabled, id, scope_note

### Community 281 - "Security assessment.annotated (32)"
Cohesion: 0.67
Nodes (3): undecided_targets, component, target

### Community 282 - "Security assessment.annotated (33)"
Cohesion: 0.67
Nodes (3): unexamined_source, component, files

### Community 283 - "_attach"
Cohesion: 0.07
Nodes (15): evidence_name(), capture_application(), _render(), _attach(), _CodeMarks, _comparison_screenshot(), decisive_steps(), _login_cookie_screenshot() (+7 more)

### Community 288 - "VER-011: Prove injection without exfiltration"
Cohesion: 0.46
Nodes (8): T-004 SQL injection in product search (confirmed, 2 variants, engine error), T-033 NoSQL injection in product reviews $where (confirmed, 2 variants), T-034 NoSQL injection in order tracking $where predicate (confirmed, 2 variants), VER-011: Prove injection without exfiltration, VER-044: Verify injection through path inputs, VER-053: Prove injection by a returned marker or a triggering engine error, VER-054: Probe control characters before other injection forms, VER-055: Observe injection in text and HTML answers

### Community 298 - "Run160"
Cohesion: 0.29
Nodes (3): Run160, test_a_plan_after_long_orientation_keeps_the_steps_its_proof_needs(), factory()

### Community 300 - "verification.yaml"
Cohesion: 0.15
Nodes (21): Appendix: test plan, test agent explanation, technical QA and evidence review per finding, Cross-run keys per finding (normalized file and CWE), Rating change after verification: T-001 High to Critical, Remaining variants not tested after a confirmed variant, Summary and overview table of selected findings, T-001 Angular sanitizer bypass XSS (confirmed, 3 variants, High to Critical), T-060 Any authenticated user can list all user accounts (confirmed), T-069 User list readable by any authenticated user (confirmed) (+13 more)

### Community 303 - "LoopbackReceiver"
Cohesion: 0.21
Nodes (5): LoopbackReceiver, _get(), test_the_loopback_listener_answers_only_its_own_path_and_state(), browser(), test_the_loopback_listener_binds_only_to_127_0_0_1_and_gives_up_in_time()

### Community 305 - "_search_repo"
Cohesion: 0.25
Nodes (6): _search_repo(), _search_repo_matches(), test_search_excludes_secrets_vcs_vendor_and_binary_files(), test_search_finds_a_symbol_inside_another_file(), test_search_names_a_definition_the_walk_reaches_after_the_line_limit(), test_search_stays_in_the_repository_and_bounds_its_answer()

### Community 306 - "test_planning_changes.py"
Cohesion: 0.06
Nodes (30): add_quick(), category_order(), dependency_order(), _ease(), enrich(), expand_variants(), _finding_number(), _ids() (+22 more)

### Community 329 - "test_endpoints.py"
Cohesion: 0.11
Nodes (24): finding_endpoints(), test_a_finding_at_the_registration_or_at_the_handler_definition_names_the_entry_point(), test_a_path_that_is_not_the_targets_request_is_not_taken_for_one(), test_a_request_named_in_the_text_takes_the_attack_surface_template_and_its_login(), test_a_request_without_a_matching_entry_is_kept_once_without_a_login_claim(), test_a_route_id_of_the_finding_or_an_instance_names_the_entry_point_that_lists_it(), test_a_route_id_the_attack_surface_does_not_list_or_a_malformed_one_names_nothing(), test_a_url_named_without_a_method_does_not_widen_a_resolved_request() (+16 more)

## Ambiguous Edges - Review These
- `verification.yaml` → `appsec-assessment.yaml (assessment input)`  [AMBIGUOUS]
  examples/juice-shop/result/verification.md · relation: semantically_similar_to
- `status` → `Reviewer inputs: redacted recorded excerpts and deterministic layout observations`  [AMBIGUOUS]
  examples/juice-shop/result/verification.md · relation: conceptually_related_to
- `Summary and overview table of selected findings` → `VER-013: State each verdict and its confidence`  [AMBIGUOUS]
  examples/juice-shop/result/verification.md · relation: conceptually_related_to
- `VER-042: Review evidence clarity` → `Reviewer inputs: redacted recorded excerpts and deterministic layout observations`  [AMBIGUOUS]
  specs/changes/evidence-review/proposal.md · relation: conceptually_related_to
- `F-002 SQL injection (High)` → `TC-INPUT-01 Database queries are parameterized`  [AMBIGUOUS]
  examples/dvwa/security-assessment-dvwa-standard-0.1.0.md · relation: references
- `F-022 SQL injection (High)` → `TC-INPUT-01 Database queries are parameterized`  [AMBIGUOUS]
  examples/dvwa/security-assessment-dvwa-standard-0.1.0.md · relation: references
- `M-024: Use trusted client IPs for rate limiting (P2, effort Low)` → `M-061: Log REMOTE_ADDR unless proxy is trusted (P3, effort Low)`  [AMBIGUOUS]
  examples/dvwa/security-assessment.md · relation: semantically_similar_to
- `F-003 Unsalted MD5 password hashing (High)` → `TC-CRYPTO-01 Cryptographic primitives are current and not hand-rolled`  [AMBIGUOUS]
  examples/dvwa/security-assessment-dvwa-standard-0.1.0.md · relation: references
- `F-015 Non-cryptographic RNG for a secret/token (High)` → `TC-CRYPTO-02 Secrets and tokens use cryptographic randomness and are not derived from public data`  [AMBIGUOUS]
  examples/dvwa/security-assessment-dvwa-standard-0.1.0.md · relation: references
- `F-024 Hardcoded weak MariaDB root and user passwords in compose file (High)` → `TC-DATA-03 Secrets are not embedded in code, client bundles, or deployment files`  [AMBIGUOUS]
  examples/dvwa/security-assessment-dvwa-standard-0.1.0.md · relation: references
- `F-054 Broken hash primitive (Medium)` → `TC-CRYPTO-01 Cryptographic primitives are current and not hand-rolled`  [AMBIGUOUS]
  examples/dvwa/security-assessment-dvwa-standard-0.1.0.md · relation: references
- `W-010 Missing Workflow Permissions Block` → `Control category 6.4 Authorization Controls (Weak)`  [AMBIGUOUS]
  examples/dvwa/security-assessment-dvwa-standard-0.1.0.md · relation: references
- `F-006 Database errors and PHP errors displayed to clients (Medium)` → `TC-AUDIT-01 Security-relevant actions are logged, and logs and errors do not leak data`  [AMBIGUOUS]
  examples/dvwa/security-assessment-dvwa-standard-0.1.0.md · relation: references

## Knowledge Gaps
- **196 isolated node(s):** `AC-T-001: Account Takeover via XSS + Token Hijacking`, `AC-B-001: User reads or changes data of another user or tenant`, `AppSec Analyzer v0.1.0a0`, `Browser Runtime`, `CWE-285 Improper Authorization` (+191 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 3016 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **34 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `AgentTools` connect `Agent tools tests` to `Request derivation tests`, `SessionManager`, `tools.py`, `xss_context`, `Resp`, `test_browser.py`, `test_controller.py`, `_tools`, `json`, `Failure handling tests`, `check`, `replace`, `Test accounts`, `PoC render tests`, `json`, `Tests existing record`, `loop.py`, `_login_ctx`, `test_planning_changes.py`, `Tests technical review`, `GuardedHttpClient`, `test_browser_evidence.py`, `Browser`, `test_a_crashed_browser_is_a_tool_error_and_starts_again`, `test_source_reader.py`, `_confirm`, `test_priority1_coverage.py`, `_qa_run`, `test_access_without_credentials.py`, `test_cost_followup.py`, `test_context_runtime.py`, `test_own_access.py`, `AgentProbe`, `httpx_transport.py`, `test_reported_verification_steps.py`?**
  _High betweenness centrality (0.027) - this node is a cross-community bridge._
- **Are the 2 inferred relationships involving `Resp` (e.g. with `context()` and `context()`) actually correct?**
  _`Resp` has 2 INFERRED edges - model-reasoned connections that need verification._
- **What connects `AC-T-001: Account Takeover via XSS + Token Hijacking`, `AC-B-001: User reads or changes data of another user or tenant`, `AppSec Analyzer v0.1.0a0` to the rest of the system?**
  _196 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Agent tools tests` be split into smaller, more focused modules?**
  _Cohesion score 0.03199174406604747 - nodes in this community are weakly interconnected._
- **Why does `AgentProbe` connect `AgentProbe` to `Agent tools tests`, `test_hosts.py`, `Request derivation tests`, `xss_context`, `test_evidence_review.py`, `Resp`, `test_browser.py`, `Run progress tests`, `test_controller.py`, `LimitExceeded`, `_tools`, `Recorder`, `_page_ctx`, `replace`, `ProbeResult`, `HTML login`, `PoC render tests`, `Run160`, `Guarded HTTP client and probes`, `Tests existing record`, `Tests host anthropic`, `loop.py`, `_login_ctx`, `plans_from`, `test_planning_changes.py`, `Tests technical review`, `_confirm`, `test_priority1_coverage.py`, `_qa_run`, `test_access_without_credentials.py`, `ScriptedPlanner`, `test_cost_followup.py`, `test_context_runtime.py`, `target`, `test_own_access.py`, `HostReply`, `Tests name test`, `test_reported_verification_steps.py`, `_inj_ctx`, `test_late_model_response_cannot_read_source`?**
  _High betweenness centrality (0.027) - this node is a cross-community bridge._

### Low-confidence Hints
_AMBIGUOUS edges — the extractor was unsure. Verify before acting on these._

- **What is the exact relationship between `verification.yaml` and `appsec-assessment.yaml (assessment input)`?**
  _Edge tagged AMBIGUOUS (relation: semantically_similar_to) - confidence is low._
- **What is the exact relationship between `status` and `Reviewer inputs: redacted recorded excerpts and deterministic layout observations`?**
  _Edge tagged AMBIGUOUS (relation: conceptually_related_to) - confidence is low._