"""Run reviewed maintainer test groups and conservative change-based selections.

Exact membership detects additions and renames. Source routes name measured
producer and consumer modules directly; requirement bindings retain their exact
pytest selectors. Unknown paths and shared inputs require the full suite.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent


def _tests(names: str) -> tuple[str, ...]:
    """Expand explicit test module names; never infer membership from a glob."""
    return tuple(f"tests/test_{name}.py" for name in names.split())


# Every test file must appear here or in MANUAL_TESTS. Overlap is intentional:
# a consumer can guard more than one producer. Keep the frozen replay separate
# from the broader deterministic integration tests.
GROUPS = {
    "quick": _tests("""
        check_specs
        contract_integrity
        new_schemas
        run_tests
        script_layout
        runtime_cleanup
        schema_integrity
        taxonomy_coverage
    """),
    "prose-formatting": _tests("""
        apply_prose_fixes
        apply_prose_fixes_coverage
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov3
        e2e_pipeline
        inline_code_formatter
        qa_checks_cov_band3
        walkthrough_renderer
    """),
    "report": _tests("""
        boundary_conditions
        compact_tables
        mitigation_register
        report_markup
        mermaid_svg
        fix_proposals
        analysis_contributions
        actor_attribution
        actor_presentation
        component_labels
        annotate_architecture
        annotate_sequences
        build_plane
        build_supply_chain_view
        figure1b_compose
        figure1b_svg
        compose_depth_scoped_crossrefs

        compose_services
        deployment_inventory
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        compose_threat_model_cov3
        e2e_pipeline
        report_anatomy
        export_html
        export_pdf
        export_sarif
        export_threat_dragon
        export_threat_model_skill
        extract_report_section
        figure1_dfd
        figure1_detail
        figure1_layout_harness
        figure1_security
        role_names
        figure1_svg
        figure2_svg
        figure_deployment
        figure_details
        figure_theme
        threat_overview
        final_render_guards
        fragment_authoring_fidelity
        fragment_invariant_parity
        fragment_registry
        inline_code_formatter
        mermaid_validator
        no_bare_ids
        p1_renderer_correctness
        p2_structural_determinism
        p3_behavior_tuning
        p4_cross_reference_coverage
        pentest_tasks
        pregenerate_fragments
        pregenerate_fragments_coverage
        qa_checks
        qa_checks_cov_band1
        qa_checks_cov_band2
        qa_checks_cov_band3
        qa_checks_cov_band4
        query_threat_model
        reference_format
        render_abuse_cases
        render_changelog_audit
        render_integrity
        render_pentest_tasks
        render_properties
        render_requirements_banner
        result_guide
        render_review_report
        render_threat_model
        run_invariants
        sarif_validation
        section_condition_wiring
        slug
        summarize_threat_model
        threat_fixture
        validate_fragment
        walkthrough_renderer
    """),
    "scanner": _tests("""
        agent_tools
        authentication_uncertainty
        egress_flows
        foreign_manifest_shapes
        handler_credentials
        scanner_cache
        spring_flows
        spring_security
        agent_config_checks
        arch_coverage_bridge
        arch_coverage_bridge_coverage
        architecture_coverage_checks
        authnz_report
        authz_confirm
        backfill_scanner_remediation
        capability_signals
        check_target_specificity
        client_api_flows
        config_iac_checks
        config_iac_scanner
        config_scanner_wireup
        credential_lifecycle_checks
        crypto_path_xxe_checks
        database_privilege_separation
        detect_open_registration
        egress_clients
        handler_resolver
        iac_resource_checks
        lib_manifest
        manifest_readers
        mass_assignment_scanner
        php_flow
        recon_patterns
        repo_profile
        repo_scan
        declared_routes
        connexion_routes
        graphql_operations
        php_routes
        ruby_routes
        route_inventory
        source_usage
        source_usage_delegated
        scan_excludes
        secret_scan
        source_auth_scanner
        source_lex
        supply_chain_config
        scanner_review_regressions
        supply_chain_facts
    """),
    "prompts": _tests("""
        agent_config_checks
        agent_doc_shell_snippets
        authnz_review_skill
        context_prompt_budgets
        context_routing
        dispatch_prompt_cache_order
        lazy_phase_group_loading
        phase_group_prompts
        prompt_token_bounds
        runtime_doc_cli_contract
        stride_quick_profile
    """),
    "runtime": _tests("""
        assessment_budget_ceilings
        plain_directory
        acquire_lock_heartbeat
        active_tool_calls
        agent_lifecycle
        agent_logger
        agent_logger_branches
        agent_logger_checkpoint_abort
        analyst_catalog
        analyst_cli
        assessment_console
        analyst_controller
        analyst_host
        assessment_checkpoint
        assessment_context
        assessment_declarations
        assessment_host
        assessment_jobs
        assessment_posture
        assessment_review
        assessment_scanner_findings
        assessment_sources
        assessment_stage2
        assessment_state
        evidence_exploit_conditions
        code_proof
        evidence_follow_up
        injection_depth
        injection_paths
        multi_repo_analysis
        multi_repo_builder
        multi_repo_figures
        multi_repo_exports
        multi_repo_boundaries
        multi_repo_controller
        multi_repo_assessment
        repository_link_check
        repository_links
        verification_context
        single_repo_controller
        controller_fixture
        controller_e2e
        multi_repo_config
        multi_repo_discovery
        multi_repo_scope
        serving_units
        portable_model_readers
        reconcile_multi_repo_architecture
        review_multi_repo_connections
        validate_assessment_architecture
        analyst_isolation
        analyst_questions
        analyst_state
        build_analyst_context
        build_analyst_snapshot
        select_analyst_context
        eval_analyst
        render_analyst_report
        resolve_analyst_catalog
        agent_logger_cov
        agent_logger_run_scope
        aggregate_run_issues
        artifact_stamp
        assert_completeness
        budget_watchdog
        check_state
        check_state_coverage
        check_state_hung_aborted
        completion_contract
        completion_relay
        context_window_report
        cost_running_total
        cutoff_cause
        diagnostic_bundle
        dispatch_manifest
        dispatch_model_and_diagnostics
        dispatch_prompt_cache_order
        event_log
        gate_preconditions
        headless_usage
        remote_repositories
        lens_coverage
        live_run_holder
        log_agent_end
        log_event
        log_shape_contract
        measure_run
        orchestration_controller
        refusal_aware_stride
        render_completion_summary
        render_completion_summary_config
        render_completion_summary_verdict
        render_progress
        render_run_diagnosis
        run_defect_fixes_2026_07_24
        run_diagnostics_recovery_2026_07_20
        run_interruptible
        run_issues_pipeline
        run_ownership
        run_path_guard
        run_statistics_appendix
        run_summary
        run_timing
        runtime_cleanup
        runtime_doc_cli_contract
        runtime_helper_batch
        schema_canonicalize
        stage1_coverage_recovery_2026_07_20
        stage1_coverage_recovery_2026_08_02
        stamp_threat_model
        stride_attempt_writer
        stride_dispatch_waves
        stride_outputs
        stride_quick_profile
        term_style
        terminate_run
        thin_runtime_regressions_2026_07_20
        validate_analyst
        verify_run_costs
        wait_agent_calls
        watch_run
        write_stride_progress
    """),
    "incremental": _tests("""
        analysis_version_upgrade
        build_threat_model_yaml
        persist_run_baseline
    """),
    "e2e": _tests("""
        e2e_pipeline
    """),
    "qa-repair": _tests("""
        architect_review_runtime
        architect_review
        build_architect_context
        calibrate_architect_review
        apply_content_repair
        apply_content_repair_coverage
        apply_prose_fixes
        apply_prose_fixes_coverage
        eval_threat_model
        evidence_verification_schema
        ground_truth_recall
        guard_evidence_verification
        inline_code_formatter
        mermaid_validator
        qa_arch_coverage
        qa_arch_coverage_coverage
        qa_checks
        qa_checks_cov_band1
        qa_checks_cov_band2
        qa_checks_cov_band3
        qa_checks_cov_band4
        qa_depth_profile
        recommend_fixes
        repair_self_verification
        review_threat_model
        validate_evidence_lines
        validate_mitigation_quality
        validate_ms_compactness
    """),
    "findings": _tests("""
        result_robustness
        aggregate_threat_summary
        arch_coverage_bridge
        arch_coverage_bridge_coverage
        attack_step_quality
        auto_emitter_pass
        business_relevance
        critical_findings_sync
        cvss_eligibility
        decision_register
        derive_abuse_cases
        detect_impl_strategy
        emit_auth_coverage
        emit_clean_finding_titles
        emit_config_scan_mitigations
        emit_dep_update_activity
        emit_finding_fix_mitigations
        emit_general_mitigation_titles
        emit_known_bad_libs
        emit_meta_findings
        emit_review_mitigations
        emit_sca_practice
        emit_severity_rationale
        emit_source_lines
        emit_threat_vektors
        emit_verdict_to_model
        enforce_control_taxonomy
        enforce_yaml_invariants
        enrich_asset_links
        enrichment_pass
        finding_intake
        finding_routes
        hydrate_mitigation_details
        merge_threats
        ms_input_digest
        promote_verified_abuse_cases
        reconcile_privileged_roles
        reconcile_role_access
        register_titles
        sanitize_perimeter_claims
        security_relevance_filter
        security_score
        severity_rollup
        severity_policy
        team_questions
        threat_model_fields
        threat_model_health
        threats_merged_schema
        triage_compute_ranking
        triage_validate_ratings
        weakness_class_config_consistency
        weakness_signals
    """),
    "config": _tests("""
        detect_public_repo
        haiku_routing_per_depth
        load_business_context
        model_lineup
        model_release_pricing
        org_profile_schema
        phase_budgets
        reasoning_model_resolution
        resolve_config
        resolve_config_org_profile
        resolve_config_slug
        resolve_org_profile
        validate_config
    """),
    "requirements": _tests("""
        oscal_catalog_e2e
        build_verify_diff
        catalog_formats
        several_catalogs
        several_catalogs_e2e
        fetch_requirements
        harvest_requirements
        render_requirements_banner
        requirements_catalog_predicate
        requirements_gate
        requirements_mapping
        requirements_report
        requirements_resolution
        requirements_source_resolution
        requirements_state
        requirements_trace
        requirements_verification
        requirements_yaml
    """),
    "context": _tests("""
        business_context_preview
        business_impact_scope
        business_use_case
        abuse_case_gate
        abuse_case_hypothesis
        abuse_case_verdicts
        abuse_cases_schema
        build_abuse_case_contexts
        build_architecture_analysis_context
        build_cross_repo_register
        build_post_stride_contexts
        build_posture_verdict
        build_stride_evidence_bundles
        build_threat_modeling_context
        build_trust_boundary_assessment_input
        business_abuse_cases
        canonicalize_component_id
        classify_component
        context_prompt_budgets
        context_routing
        discover_identity_providers
        embedded_store_access
        finalize_component_inventory
        flow_route_auth
        load_related_repos
        match_abuse_cases
        normalize_security_architecture
        prepare_trust_boundary_context
        reclassify_components
        recon_signals_schema
        resolve_abuse_cases
        resolve_actors
        slice_actors
        slice_cross_repo_for_component
        stage1_context_edge_inventory
        topology_workloads
        validate_recon_summary
        validate_threat_modeling_context
        verify_abuse_cases
    """),
    "trust": _tests("""
        artifact_names
        assessment_location
        ensure_output_gitignore
        legacy_import
        path_guard
        model_secrets
        preflight_untrusted
        redact_known_secrets
        remote_url
        run_path_guard
        url_guard
    """),
    "shared": _tests("""
        local_time
        atomic_io
        boundary_interface
        finding_locator
        finding_state
        intermediate_json
        repo_glob
        reserve_ids
        safe_cond
        schema_drift
        schemas
        shared_paths
        threat_model_fields
        threat_model_fields_evidence
        validate_intermediate
        yaml_io
    """),
    "tooling": _tests("""
        check_fragment_registry
        check_release_meta
        check_specs
        check_target_specificity
        enforcement_mutations
        run_tests
    """),
    "integration": _tests("""
        e2e_cross_repo_fixture_script
        e2e_fixture_script
        e2e_spring_fixture_script
        full_run_e2e_driver
        full_run_fixture
        integration
        single_repo_no_cross_repo_regression
        threat_fixture
        verify_full_run_oracle
    """),
    "analyzer": _tests("""
        assess_depth_prompt
        console_cost_display
        console_log
        public_update_cli
        public_verify_cli
        verifier_separation
        version_info
        active_stride_policy
        analyst_documents
        analyzer_distribution
        assessment_budget_holds
        assessment_diagnostics
        failure_debug
        assessment_scope
        authnz_review_cli
        claude_token_env
        container_image
        depth_settings
        distribution
        interactive_budget
        module_boundaries
        organization_distribution
        platform_security_settings
        platform_settings_controller
        dependency_check
        compromise_check
        secret_check
        lockfile_check
        dependency_check_controller
        https_check
        https_check_controller
        profiles
        public_abuse_cases_cli
        public_assessment_operations
        public_cli_help
        public_export_cli
        public_repo_profile_cli
        public_review_cli
        public_scan_cli
        public_score_cli
        rate_limit_pause
        requirements_audit_cli
        review_sources
        score_summary
        startup_preflight
        tech_stack
        threat_analysis_cli
        verification_budget
    """),
    "providers": _tests("""
        api_hosts
        codex_cli
        codex_cli_wire
        codex_schema
        copilot_cli
        provider_backends
    """),
    "test-cases": _tests("""
        case_analysis
        case_candidates
        case_fixtures
        case_outcomes
        case_postchecks
        test_case_catalog
    """),
}

MANUAL_TESTS = {
    "tests/test_host_isolation_live.py": "Calls the real claude host and spends money; enabled by APPSEC_LIVE_HOST=1.",
    "tests/test_container_smoke.py": "Runs a built container image with Docker; enabled by APPSEC_CONTAINER_IMAGE.",
}

# These sources retain the full suite until their behavior has measured coverage.
# A file-content scan alone does not establish a bounded consumer route.
FULL_SUITE_SOURCES = {
    "scripts/shared/_yaml_io.py": "Shared YAML I/O has an unmeasured consumer in model/migrate_v3_to_v4.py.",
    "scripts/model/migrate_v3_to_v4.py": "Legacy migration has no measured behavioral tests.",
    "scripts/mock-server.py": "Manual server behavior has no measured behavioral tests.",
    "scripts/renderers/render_threat_model_schema.py": "Schema-document generation has no measured behavioral tests.",
}

# Each route lists every test module that executes the file, uses its
# module-level constants or classes, or reads it; `make audit-test-routes`
# measures this and rejects a route that misses one. Do not replace them with
# group names: groups are convenient maintainer suites, not dependency boundaries.
# Resource routes also cover tests that execute their loaders and renderers in
# subprocesses, where the audit records execution but not file reads.
# Repository documents (guidance, changelog, docs, specs, requirement bindings)
# are not runtime input: their routes name the tests that read them, including
# the tracked-file content scan. Shipped Markdown under agents/ and skills/
# remains runtime input and falls back to all unless explicitly routed below. threat_fixture replays
# build_threat_model_yaml and compose_threat_model, so modules they import
# route to it.
# Measured readers of every shipped agent or skill file: the prompt contracts,
# glob scans and tracked-file scans. A route for one of these files starts from
# its base and adds the tests that read that file by name or path.
_AGENT_FILE_TESTS = (
    "agent_doc_shell_snippets check_target_specificity context_routing requirements_verification stride_outputs"
)
_SKILL_FILE_TESTS = "check_target_specificity context_routing requirements_verification"

SOURCE_TESTS = {
    "ARCHITECTURE.md": _tests("requirements_verification module_boundaries"),
    "Makefile": _tests("run_tests check_specs full_run_e2e_driver requirements_verification"),
    # Public dispatch includes module entry, installed commands, and subprocess callers.
    "appsec_analyzer/cli.py": _tests("""
        public_cli_help public_scan_cli public_export_cli public_review_cli public_score_cli
        public_update_cli public_verify_cli public_repo_profile_cli public_abuse_cases_cli public_assessment_operations
        requirements_audit_cli authnz_review_cli threat_analysis_cli module_boundaries
        analyzer_distribution organization_distribution distribution runtime_doc_cli_contract
        assessment_host analyst_isolation review_sources remote_repositories plain_directory
        multi_repo_controller single_repo_controller controller_e2e profiles startup_preflight
        score_summary console_log console_cost_display assess_depth_prompt depth_settings
        claude_token_env model_secrets provider_backends codex_cli_wire codex_schema copilot_cli
        codex_cli version_info repository_link_check several_catalogs result_robustness
        platform_security_settings https_check full_run_e2e_driver
    """),
    "appsec_analyzer/verify.py": _tests("public_verify_cli public_cli_help analyzer_distribution verifier_separation"),
    "appsec_analyzer/assessment/console.py": _tests("""
        console_log console_cost_display assess_depth_prompt version_info codex_cli analyst_host
        assessment_review multi_repo_controller multi_repo_assessment single_repo_controller
        public_assessment_operations threat_analysis_cli module_boundaries analyzer_distribution
        failure_debug assessment_diagnostics profiles render_completion_summary
    """),
    "appsec_analyzer/assessment/events.py": _tests("""
        console_log console_cost_display assessment_review multi_repo_controller multi_repo_assessment
        single_repo_controller public_assessment_operations module_boundaries analyzer_distribution
    """),
    "appsec_analyzer/assessment/sections.py": _tests("""
        console_log console_cost_display multi_repo_assessment module_boundaries analyzer_distribution
    """),
    "appsec_analyzer/compromise_check.py": _tests("""
        compromise_check lockfile_check public_scan_cli
    """),
    "appsec_analyzer/secret_check.py": _tests("""
        secret_check multi_repo_scope model_secrets
    """),
    "appsec_analyzer/lockfile_check.py": _tests("""
        compromise_check lockfile_check
        foreign_manifest_shapes
    """),
    "appsec_analyzer/scanners/service.py": _tests("""
        compromise_check public_scan_cli remote_repositories plain_directory module_boundaries organization_distribution
        runtime_doc_cli_contract claude_token_env
    """),
    "appsec_analyzer/scanners/snapshot.py": _tests("""
        public_scan_cli remote_repositories plain_directory module_boundaries organization_distribution
        assessment_scanner_findings assessment_posture assessment_declarations scanner_cache
        multi_repo_controller multi_repo_assessment single_repo_controller check_target_specificity
    """),
    "scripts/runtime/remote_repositories.py": _tests("remote_repositories"),
    "scripts/poc/exploit_path_report.py": _tests("finding_state"),
    "scripts/orchestrator/assessment_context.py": _tests("assessment_context check_target_specificity"),
    "scripts/orchestrator/assessment_workspace.py": _tests(
        "multi_repo_assessment single_repo_controller assessment_context assessment_review assessment_posture check_target_specificity"
    ),
    "scripts/orchestrator/assessment_stage2.py": _tests(
        "evidence_follow_up assessment_stage2 assessment_checkpoint check_target_specificity"
    ),
    "scripts/orchestrator/assessment_checkpoint.py": _tests("assessment_checkpoint assessment_state assessment_stage2"),
    "scripts/orchestrator/assessment_review.py": _tests("injection_depth assessment_review check_target_specificity"),
    "scripts/model/analysis_contributions.py": _tests(
        "analysis_contributions compose_threat_model run_statistics_appendix threat_fixture"
    ),
    "scripts/orchestrator/assessment_declarations.py": _tests(
        "assessment_declarations assessment_posture multi_repo_boundaries check_target_specificity"
    ),
    "scripts/model/assessment_scanner_findings.py": _tests(
        "assessment_scanner_findings assessment_posture multi_repo_controller check_target_specificity"
    ),
    "scripts/model/finding_routes.py": _tests("finding_routes build_threat_model_yaml threat_fixture"),
    "scripts/model/fix_proposals.py": _tests("evidence_follow_up fix_proposals multi_repo_assessment"),
    "scripts/model/assessment_posture.py": _tests(
        "assessment_posture assessment_declarations check_target_specificity"
    ),
    "schemas/trust-boundary-coverage-v2.schema.json": _tests(
        "multi_repo_analysis multi_repo_boundaries multi_repo_controller schemas check_target_specificity multi_repo_builder multi_repo_exports"
    ),
    "scripts/runtime/assessment_state.py": _tests(
        "assessment_state legacy_import multi_repo_controller check_target_specificity finding_state gate_preconditions shared_paths stride_outputs"
    ),
    "schemas/multi-repo-state.schema.json": _tests(
        "assessment_state multi_repo_controller schemas check_target_specificity"
    ),
    "tests/e2e/fake_claude.py": _tests("controller_e2e"),
    "scripts/runtime/assessment_jobs.py": _tests(
        "evidence_follow_up injection_depth assessment_jobs failure_debug multi_repo_controller check_target_specificity finding_state gate_preconditions shared_paths stride_outputs"
    ),
    "schemas/assessment-job-receipt.schema.json": _tests(
        "assessment_jobs multi_repo_controller schemas check_target_specificity"
    ),
    "scripts/shared/assessment_sources.py": _tests(
        "assessment_sources multi_repo_analysis multi_repo_boundaries multi_repo_controller check_target_specificity finding_state gate_preconditions shared_paths stride_outputs multi_repo_builder multi_repo_figures multi_repo_exports portable_model_readers threat_fixture"
    ),
    "schemas/threat-model.output-v2.schema.yaml": _tests(
        "code_proof evidence_follow_up assessment_sources multi_repo_analysis multi_repo_boundaries multi_repo_controller schemas schema_integrity check_target_specificity multi_repo_builder multi_repo_figures multi_repo_exports"
    ),
    "scripts/contexts/multi_repo_analysis.py": _tests(
        "code_proof injection_paths injection_depth multi_repo_analysis evidence_exploit_conditions evidence_follow_up serving_units multi_repo_boundaries multi_repo_controller check_target_specificity finding_state gate_preconditions shared_paths stride_outputs multi_repo_builder multi_repo_exports threat_fixture"
    ),
    "schemas/multi-repo-architecture.schema.json": _tests(
        "multi_repo_analysis multi_repo_boundaries multi_repo_controller schemas check_target_specificity multi_repo_builder multi_repo_exports"
    ),
    "schemas/multi-repo-stride.schema.json": _tests(
        "multi_repo_analysis multi_repo_boundaries multi_repo_controller schemas check_target_specificity multi_repo_builder multi_repo_exports"
    ),
    "schemas/multi-repo-controls.schema.json": _tests(
        "multi_repo_analysis multi_repo_boundaries multi_repo_controller schemas check_target_specificity multi_repo_builder multi_repo_exports"
    ),
    "schemas/multi-repo-evidence-review.schema.json": _tests(
        "code_proof multi_repo_analysis evidence_exploit_conditions evidence_follow_up multi_repo_boundaries multi_repo_controller schemas check_target_specificity multi_repo_builder multi_repo_exports"
    ),
    "schemas/threats-merged-v2.schema.json": _tests(
        "code_proof multi_repo_analysis multi_repo_boundaries multi_repo_controller schemas check_target_specificity multi_repo_builder multi_repo_exports"
    ),
    "schemas/fragments/trust-boundary-candidates-v2.schema.json": _tests(
        "multi_repo_analysis multi_repo_boundaries multi_repo_controller schemas schema_integrity check_fragment_registry fragment_registry check_target_specificity multi_repo_builder multi_repo_exports"
    ),
    "schemas/fragments/trust-boundaries-v3.schema.json": _tests(
        "multi_repo_analysis multi_repo_boundaries multi_repo_controller schemas schema_integrity check_fragment_registry fragment_registry check_target_specificity multi_repo_builder multi_repo_exports"
    ),
    "schemas/trust-boundary-assessment-input-v2.schema.json": _tests(
        "multi_repo_analysis multi_repo_boundaries multi_repo_controller schemas schema_integrity check_target_specificity multi_repo_builder multi_repo_exports"
    ),
    "scripts/contexts/review_multi_repo_connections.py": _tests("""
        review_multi_repo_connections check_target_specificity finding_state gate_preconditions shared_paths stride_outputs
    """),
    "scripts/validators/validate_assessment_architecture.py": _tests(
        """
        threat_fixture
        validate_assessment_architecture review_multi_repo_connections
        check_target_specificity finding_state gate_preconditions shared_paths stride_outputs
        multi_repo_builder
        multi_repo_exports
        multi_repo_assessment
    """
    ),
    "schemas/multi-repo-connection-review.schema.json": _tests("""
        review_multi_repo_connections schemas check_target_specificity
    """),
    "schemas/component-inventory-finalization-v2.schema.json": _tests(
        """
        validate_assessment_architecture review_multi_repo_connections schemas check_target_specificity
        multi_repo_builder
        multi_repo_exports
    """
    ),
    "schemas/fragments/components-v2.schema.json": _tests(
        """
        validate_assessment_architecture review_multi_repo_connections schemas schema_integrity
        check_fragment_registry fragment_registry check_target_specificity
        multi_repo_builder multi_repo_figures
        multi_repo_exports
    """
    ),
    "schemas/fragments/data-flows-v2.schema.json": _tests(
        """
        validate_assessment_architecture review_multi_repo_connections schemas schema_integrity
        check_fragment_registry fragment_registry check_target_specificity
        multi_repo_builder
        multi_repo_exports
    """
    ),
    "scripts/analyzers/serving_units.py": _tests("""
        foreign_manifest_shapes
        serving_units multi_repo_controller
    """),
    "schemas/architecture-serving-units.schema.json": _tests("""
        serving_units schemas
    """),
    "scripts/runtime/multi_repo_discovery.py": _tests("""
        review_multi_repo_connections serving_units assessment_jobs controller_e2e
        multi_repo_discovery check_target_specificity finding_state gate_preconditions shared_paths stride_outputs
    """),
    "scripts/runtime/assessment_host.py": _tests("""
        evidence_follow_up
        injection_depth
        review_multi_repo_connections
        assessment_host multi_repo_discovery check_target_specificity finding_state gate_preconditions shared_paths stride_outputs
    """),
    "scripts/runtime/multi_repo_scope.py": _tests(
        """
        threat_fixture
        validate_assessment_architecture review_multi_repo_connections
        multi_repo_scope assessment_host multi_repo_discovery reconcile_multi_repo_architecture
        check_target_specificity finding_state gate_preconditions shared_paths stride_outputs
        multi_repo_builder multi_repo_figures
        multi_repo_exports
    """
    ),
    "schemas/multi-repo-scope.schema.json": _tests(
        """
        validate_assessment_architecture review_multi_repo_connections
        multi_repo_scope multi_repo_discovery reconcile_multi_repo_architecture schemas check_target_specificity
        multi_repo_builder multi_repo_figures
        multi_repo_exports
    """
    ),
    "scripts/contexts/reconcile_multi_repo_architecture.py": _tests("""
        validate_assessment_architecture review_multi_repo_connections
        reconcile_multi_repo_architecture multi_repo_discovery
        check_target_specificity finding_state gate_preconditions shared_paths stride_outputs
    """),
    "schemas/multi-repo-discovery.schema.json": _tests("""
        validate_assessment_architecture review_multi_repo_connections
        reconcile_multi_repo_architecture multi_repo_discovery schemas check_target_specificity
    """),
    "schemas/multi-repo-connections.schema.json": _tests("""
        validate_assessment_architecture review_multi_repo_connections
        reconcile_multi_repo_architecture multi_repo_discovery schemas check_target_specificity
    """),
    "agents/appsec-authnz-analyzer.md": _tests(
        f"{_AGENT_FILE_TESTS} agent_logger authnz_report authnz_review_skill fragment_invariant_parity"
    ),
    "skills/authnz-review/SKILL.md": _tests(
        f"{_SKILL_FILE_TESTS} authnz_review_skill lazy_phase_group_loading runtime_doc_cli_contract "
    ),
    "skills/authnz-review/save-and-export.md": _tests(
        f"{_SKILL_FILE_TESTS} authnz_review_skill lazy_phase_group_loading"
    ),
    "skills/authnz-review/HELP.txt": _tests(f"{_SKILL_FILE_TESTS}"),
    "skills/ask-security-assessment/SKILL.md": _tests(f"{_SKILL_FILE_TESTS} query_threat_model"),
    "skills/appsec-analyzer/SKILL.md": _tests(f"{_SKILL_FILE_TESTS} assessment_console single_repo_controller"),
    "skills/appsec-analyzer/business-context.md": _tests(f"{_SKILL_FILE_TESTS} single_repo_controller"),
    "data/supply-chain-controls.yaml": _tests("""
        emit_sca_practice
        scanner_review_regressions
    """),
    "data/config-iac-checks.yaml": _tests("""
        agent_config_checks
        config_iac_checks
        config_iac_scanner
        config_scanner_wireup
        emit_sca_practice
        iac_resource_checks
        merge_threats
        recommend_fixes
        stage1_context_edge_inventory
        supply_chain_facts
        validate_intermediate
        build_supply_chain_view
    """),
    "schemas/config-scan-findings.schema.yaml": _tests("""
        build_supply_chain_view
        config_iac_scanner
        config_scanner_wireup
        merge_threats
        orchestration_controller
        supply_chain_facts
        validate_intermediate
    """),
    "schemas/source-auth-findings.schema.yaml": _tests("""
        injection_paths
        source_auth_scanner
        authnz_report
        authz_confirm
        check_target_specificity
        context_routing
        credential_lifecycle_checks
        requirements_verification
        resolve_actors
        schemas
        security_score
        validate_intermediate
    """),
    "scripts/analyzers/__init__.py": _tests(
        "script_layout check_target_specificity gate_preconditions requirements_verification stride_outputs"
    ),
    "scripts/contexts/__init__.py": _tests(
        "script_layout check_target_specificity gate_preconditions requirements_verification stride_outputs"
    ),
    "scripts/exporters/__init__.py": _tests(
        "script_layout check_target_specificity gate_preconditions requirements_verification stride_outputs"
    ),
    "scripts/model/__init__.py": _tests(
        "script_layout check_target_specificity gate_preconditions requirements_verification stride_outputs"
    ),
    "scripts/orchestrator/__init__.py": _tests(
        "script_layout check_target_specificity gate_preconditions requirements_verification stride_outputs"
    ),
    "scripts/renderers/__init__.py": _tests(
        "script_layout check_target_specificity gate_preconditions requirements_verification stride_outputs"
    ),
    "scripts/repairs/__init__.py": _tests(
        "script_layout check_target_specificity gate_preconditions requirements_verification stride_outputs"
    ),
    "scripts/requirements/__init__.py": _tests(
        "script_layout check_target_specificity gate_preconditions requirements_verification stride_outputs"
    ),
    "scripts/runtime/__init__.py": _tests(
        "script_layout check_target_specificity gate_preconditions requirements_verification stride_outputs"
    ),
    "scripts/shared/__init__.py": _tests(
        "script_layout check_target_specificity gate_preconditions requirements_verification stride_outputs"
    ),
    "scripts/validators/__init__.py": _tests(
        "script_layout check_target_specificity gate_preconditions requirements_verification stride_outputs"
    ),
    "agents/appsec-architect-reviewer.md": _tests("""
        agent_logger
        completion_contract
        fragment_invariant_parity
        requirements_verification
        agent_doc_shell_snippets
        check_target_specificity
        prompt_token_bounds
        stride_outputs
    """),
    "scripts/analyzers/architect_review_runtime.py": _tests("""
        run_invariants
        actor_presentation
        runtime_doc_cli_contract
        threat_fixture
        render_completion_summary
        architect_review_runtime
        build_threat_model_yaml
        orchestration_controller
        check_target_specificity
        gate_preconditions
        run_path_guard
        stride_outputs
        auto_emitter_pass
        detect_public_repo
        emit_general_mitigation_titles
        render_completion_summary_config
        requirements_verification
    """),
    "schemas/ms-input-digest.schema.json": _tests("""
        ms_input_digest
        orchestration_controller
        schemas
    """),
    "schemas/analyst-request.schema.json": _tests("""
        analyst_cli
        analyst_controller
        analyst_host
        analyst_questions
        build_analyst_context
        render_analyst_report
        resolve_analyst_catalog
        analyst_isolation
        analyst_state
        build_analyst_snapshot
        schemas
        validate_analyst
        check_target_specificity
        requirements_verification
    """),
    "schemas/analyst-snapshot.schema.json": _tests("""
        analyst_cli
        analyst_controller
        analyst_host
        analyst_questions
        build_analyst_context
        render_analyst_report
        resolve_analyst_catalog
        analyst_isolation
        analyst_state
        build_analyst_snapshot
        schemas
        validate_analyst
        check_target_specificity
        requirements_verification
    """),
    "schemas/analyst-state.schema.json": _tests("""
        analyst_isolation
        analyst_state
        build_analyst_snapshot
        schemas
        validate_analyst
    """),
    "schemas/architect-review-runtime.schema.json": _tests("""
        render_completion_summary
        architect_review_runtime
        check_target_specificity
        schemas
        render_completion_summary_config
        requirements_verification
    """),
    "scripts/analyzers/architect_review.py": _tests("""
        orchestration_controller
        actor_presentation
        build_threat_model_yaml
        runtime_doc_cli_contract
        threat_fixture
        architect_review
        architect_review_runtime
        build_architect_context
        calibrate_architect_review
        check_target_specificity
        gate_preconditions
        run_path_guard
        stride_outputs
        auto_emitter_pass
        detect_public_repo
        emit_general_mitigation_titles
        render_completion_summary_config
        requirements_verification
    """),
    "scripts/contexts/build_architect_context.py": _tests("""
        build_architect_context
        architect_review_runtime
        calibrate_architect_review
        check_target_specificity
        gate_preconditions
        run_path_guard
        stride_outputs
        render_completion_summary_config
        requirements_verification
    """),
    "schemas/architect-review-job.schema.json": _tests("""
        architect_review_runtime
        orchestration_controller
        context_routing
        check_target_specificity
        requirements_verification
        schemas
    """),
    "schemas/architect-review-proposals.schema.json": _tests("""
        architect_review_runtime
        orchestration_controller
        check_target_specificity
        requirements_verification
        schemas
    """),
    "scripts/calibrate_architect_review.py": _tests("""
        calibrate_architect_review
        check_target_specificity
        gate_preconditions
        run_path_guard
        stride_outputs
        requirements_verification
    """),
    "schemas/architect-review-context.schema.json": _tests("""
        build_architect_context
        architect_review_runtime
        calibrate_architect_review
        check_target_specificity
        schemas
        requirements_verification
    """),
    "schemas/architect-review-calibration.schema.json": _tests("""
        architect_review_runtime
        calibrate_architect_review
        check_target_specificity
        schemas
        requirements_verification
    """),
    "agents/shared/architect-semantic-review.md": _tests("""
        agent_doc_shell_snippets
        check_target_specificity
        stride_outputs
        requirements_verification
    """),
    "tests/fixtures/architect-review/calibration.json": _tests("""
        calibrate_architect_review
        requirements_verification
    """),
    "tests/fixtures/run_invariants/juice-shop-thorough/.architect-review.json": _tests("run_invariants"),
    "tests/fixtures/run_invariants/juice-shop-thorough/threat-model.figure1.svg": _tests("run_invariants"),
    "tests/fixtures/run_invariants/juice-shop-thorough/threat-model.md": _tests("run_invariants"),
    "tests/fixtures/run_invariants/juice-shop-thorough/threat-model.yaml": _tests("run_invariants"),
    "tests/fixtures/run_invariants/juice-shop-thorough/tracked-files.txt": _tests("run_invariants"),
    "schemas/architect-corrections.schema.json": _tests("""
        architect_review
        architect_review_runtime
        build_architect_context
        calibrate_architect_review
        check_target_specificity
        schemas
        requirements_verification
    """),
    "scripts/shared/_severity_policy.py": _tests(
        """
        actor_attribution
        actor_presentation
        build_threat_model_yaml
        business_abuse_cases
        check_target_specificity
        compose_threat_model_cov2
        gate_preconditions
        match_abuse_cases
        merge_threats
        new_schemas
        orchestration_controller
        promote_verified_abuse_cases
        reference_format
        render_abuse_cases
        requirements_verification
        run_path_guard
        severity_policy
        stride_outputs
        threat_fixture
        triage_compute_ranking
        validate_evidence_lines
        validate_intermediate
        weakness_signals
        architect_review
        architect_review_runtime
        build_architect_context
        calibrate_architect_review
        multi_repo_builder
        multi_repo_exports
    """
    ),
    "scripts/model/build_plane.py": _tests("""
        multi_repo_figures
        build_plane
        build_supply_chain_view
        figure1_dfd
        figure1b_compose
        compose_threat_model
        pregenerate_fragments
        threat_fixture
        actor_presentation
        analysis_version_upgrade
        check_target_specificity
        compose_threat_model_cov2
        discover_identity_providers
        e2e_pipeline
        enforcement_mutations
        export_html
        export_pdf
        figure1_detail
        figure1b_svg
        finding_state
        gate_preconditions
        p1_renderer_correctness
        reference_format
        render_integrity
        render_properties
        requirements_mapping
        shared_paths
        stride_outputs
    """),
    "scripts/model/build_supply_chain_view.py": _tests("""
        build_supply_chain_view
        compose_threat_model
        figure1b_compose
        figure1b_svg
        threat_fixture
        actor_presentation
        analysis_version_upgrade
        check_target_specificity
        compose_threat_model_cov
        compose_threat_model_cov2
        compose_threat_model_cov3
        e2e_pipeline
        enforcement_mutations
        figure1_dfd
        finding_state
        gate_preconditions
        p1_renderer_correctness
        reference_format
        render_integrity
        render_properties
        requirements_mapping
        shared_paths
        stride_outputs
    """),
    "scripts/renderers/figure1b_svg.py": _tests("""
        figure1b_compose
        figure1b_svg
        threat_fixture
        check_target_specificity
        finding_state
        gate_preconditions
        shared_paths
        stride_outputs
    """),
    "schemas/supply-chain-view.schema.json": _tests("""
        build_supply_chain_view
        check_target_specificity
        figure1b_compose
        schemas
    """),
    "data/supply-chain-view-checks.yaml": _tests("""
        build_supply_chain_view
        check_target_specificity
        figure1b_compose
        figure1b_svg
        security_score
        weakness_class_config_consistency
    """),
    "scripts/model/authnz_report.py": _tests("""
        authnz_report
        authnz_review_skill
    """),
    "schemas/authnz-report.schema.json": _tests("""
        authnz_report
    """),
    "scripts/model/match_abuse_cases.py": _tests("""
        abuse_case_hypothesis
        abuse_case_verdicts
        build_abuse_case_contexts
        build_threat_model_yaml
        business_abuse_cases
        check_target_specificity
        compose_threat_model_cov2
        gate_preconditions
        match_abuse_cases
        orchestration_controller
        render_abuse_cases
        render_integrity
        requirements_verification
        run_defect_fixes_2026_07_24
        run_path_guard
        stride_outputs
        thin_runtime_regressions_2026_07_20
    """),
    "scripts/renderers/render_abuse_cases.py": _tests("""
        check_target_specificity
        compose_threat_model_cov2
        gate_preconditions
        orchestration_controller
        reference_format
        render_abuse_cases
        render_integrity
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "agents/appsec-ms-renderer.md": _tests("""
        agent_doc_shell_snippets
        agent_logger
        aggregate_run_issues
        check_target_specificity
        completion_contract
        dispatch_manifest
        fragment_invariant_parity
        prompt_token_bounds
        requirements_verification
        stride_outputs
    """),
    "agents/appsec-trust-boundary-analyst.md": _tests("""
        agent_doc_shell_snippets
        agent_logger
        check_target_specificity
        context_prompt_budgets
        dispatch_manifest
        prompt_token_bounds
        requirements_verification
    """),
    "data/cwe-boundary-legs.yaml": _tests("""
        boundary_conditions
        build_threat_model_yaml
        check_target_specificity
        merge_threats
        prepare_trust_boundary_context
    """),
    "schemas/fragments/trust-boundaries.schema.json": _tests("""
        build_threat_model_yaml
        check_fragment_registry
        check_target_specificity
        fragment_registry
        multi_repo_analysis
        multi_repo_boundaries
        prepare_trust_boundary_context
        schema_integrity
        schemas
        validate_fragment
    """),
    "scripts/run-headless.sh": _tests("""
        remote_repositories
        controller_e2e
        agent_logger
        budget_watchdog
        check_target_specificity
        e2e_cross_repo_fixture_script
        e2e_fixture_script
        e2e_spring_fixture_script
        full_run_e2e_driver
        headless_usage
        model_lineup
        render_completion_summary
        render_progress
        run_ownership
    """),
    "agents/appsec-secarch-renderer.md": _tests("""
        agent_doc_shell_snippets
        agent_logger
        check_target_specificity
        completion_contract
        fragment_invariant_parity
        prompt_token_bounds
        requirements_verification
        stride_outputs
    """),
    "agents/appsec-threat-renderer.md": _tests("""
        agent_doc_shell_snippets
        agent_logger
        agent_logger_cov
        check_target_specificity
        completion_contract
        dispatch_manifest
        fragment_authoring_fidelity
        fragment_invariant_parity
        phase_group_prompts
        requirements_resolution
        requirements_verification
        schema_drift
        stride_outputs
        validate_ms_compactness
    """),
    "scripts/orchestrator/dispatch_window.py": _tests("""
        check_target_specificity
        context_routing
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
        wait_agent_calls
    """),
    "agents/appsec-evidence-verifier.md": _tests("""
        agent_doc_shell_snippets
        agent_logger
        check_target_specificity
        completion_contract
        fragment_invariant_parity
        requirements_verification
        run_diagnostics_recovery_2026_07_20
        stride_outputs
    """),
    "data/stride-analysis-policy.md": _tests("""
        active_stride_policy
        active_tool_calls
        agent_doc_shell_snippets
        agent_logger
        aggregate_run_issues
        budget_watchdog
        check_target_specificity
        completion_contract
        context_prompt_budgets
        dispatch_prompt_cache_order
        fragment_invariant_parity
        prompt_token_bounds
        requirements_verification
        run_issues_pipeline
        schema_integrity
        stage1_context_edge_inventory
        stage1_coverage_recovery_2026_07_20
        stage1_coverage_recovery_2026_08_02
        stride_outputs
    """),
    "schemas/evidence-verifier-context.schema.json": _tests("""
        build_post_stride_contexts
        check_target_specificity
        new_schemas
        orchestration_controller
        requirements_verification
        schema_integrity
        schemas
    """),
    "schemas/stride.schema.yaml": _tests(
        """
        check_target_specificity
        intermediate_json
        merge_threats
        new_schemas
        orchestration_controller
        requirements_verification
        schema_drift
        schema_integrity
        schemas
        stage1_coverage_recovery_2026_07_20
        stride_attempt_writer
        stride_dispatch_waves
        validate_intermediate
        build_architect_context
        architect_review_runtime
        calibrate_architect_review
        refusal_aware_stride
        multi_repo_builder
        multi_repo_exports
    """
    ),
    "schemas/threat-model.output.schema.yaml": _tests(
        """
        evidence_follow_up
        actor_presentation
        build_threat_model_yaml
        check_target_specificity
        config_iac_checks
        detect_open_registration
        emit_clean_finding_titles
        emit_verdict_to_model
        enrichment_pass
        figure1_security
        load_related_repos
        merge_threats
        new_schemas
        prepare_trust_boundary_context
        promote_verified_abuse_cases
        qa_checks
        requirements_verification
        schema_drift
        schema_integrity
        schemas
        severity_policy
        team_questions
        validate_evidence_lines
        validate_fragment
        validate_intermediate
        weakness_class_config_consistency
        architect_review
        architect_review_runtime
        build_architect_context
        multi_repo_builder multi_repo_figures
        multi_repo_exports
    """
    ),
    "schemas/threats-merged.schema.yaml": _tests(
        """
        actor_attribution
        arch_coverage_bridge
        build_post_stride_contexts
        check_target_specificity
        merge_threats
        new_schemas
        promote_verified_abuse_cases
        requirements_verification
        schema_drift
        schema_integrity
        schemas
        severity_policy
        threats_merged_schema
        validate_intermediate
        weakness_class_config_consistency
        architect_review
        architect_review_runtime
        build_architect_context
        calibrate_architect_review
        multi_repo_builder
        multi_repo_exports
    """
    ),
    "scripts/contexts/build_post_stride_contexts.py": _tests("""
        build_post_stride_contexts
        check_target_specificity
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/schema_canonicalize.py": _tests("""
        validate_assessment_architecture
        stride_attempt_writer
        topology_workloads
        check_target_specificity
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        schema_canonicalize
        stage1_coverage_recovery_2026_07_20
        stride_dispatch_waves
        stride_outputs
        validate_fragment
        refusal_aware_stride
    """),
    "scripts/orchestrator/stride_dispatch_waves.py": _tests("""
        check_target_specificity
        gate_preconditions
        lens_coverage
        log_shape_contract
        orchestration_controller
        refusal_aware_stride
        requirements_verification
        run_diagnostics_recovery_2026_07_20
        run_path_guard
        stage1_coverage_recovery_2026_07_20
        stage1_coverage_recovery_2026_08_02
        stride_attempt_writer
        stride_dispatch_waves
        stride_outputs
        actor_presentation
        architect_review_runtime
        auto_emitter_pass
        build_threat_model_yaml
        detect_public_repo
        emit_general_mitigation_titles
        render_completion_summary_config
        runtime_doc_cli_contract
        threat_fixture
        write_stride_progress
    """),
    "scripts/validators/validate_intermediate.py": _tests(
        """
        config_iac_scanner
        actor_attribution
        actor_presentation
        arch_coverage_bridge
        authz_confirm
        build_post_stride_contexts
        build_threat_model_yaml
        build_threat_modeling_context
        build_trust_boundary_assessment_input
        check_target_specificity
        config_scanner_wireup
        credential_lifecycle_checks
        cvss_eligibility
        database_privilege_separation
        e2e_pipeline
        figure1_dfd
        fragment_invariant_parity
        gate_preconditions
        intermediate_json
        lens_coverage
        match_abuse_cases
        merge_threats
        new_schemas
        orchestration_controller
        pentest_tasks
        reclassify_components
        recon_signals_schema
        reconcile_role_access
        render_abuse_cases
        requirements_catalog_predicate
        requirements_trace
        requirements_verification
        resolve_actors
        review_threat_model
        run_diagnostics_recovery_2026_07_20
        run_path_guard
        schema_integrity
        severity_policy
        source_auth_scanner
        stage1_coverage_recovery_2026_07_20
        stage1_coverage_recovery_2026_08_02
        stride_attempt_writer
        stride_dispatch_waves
        stride_outputs
        threat_fixture
        threats_merged_schema
        triage_compute_ranking
        validate_intermediate
        architect_review
        architect_review_runtime
        build_architect_context
        calibrate_architect_review
        refusal_aware_stride
        multi_repo_builder
        multi_repo_exports
    """
    ),
    "AGENTS.md": _tests("""
        context_prompt_budgets
        decision_register
        lazy_phase_group_loading
        requirements_verification
        run_tests
    """),
    "CONTRIBUTING.md": _tests("""
        requirements_verification
        run_tests
    """),
    "CHANGELOG.md": _tests("requirements_verification"),
    "README.md": _tests("""
        requirements_verification
    """),
    "Dockerfile": _tests("container_image requirements_verification"),
    ".dockerignore": _tests("container_image requirements_verification"),
    "container/requirements.txt": _tests("container_image requirements_verification"),
    "container/build-requirements.txt": _tests("container_image requirements_verification"),
    "container/check_pins.py": _tests("container_image requirements_verification"),
    "examples/openshift/assessment-job.yaml": _tests("container_image requirements_verification"),
    "agents/shared/finding-title-contract.md": _tests("""
        agent_doc_shell_snippets
        check_target_specificity
        emit_clean_finding_titles
        requirements_verification
        stride_outputs
    """),
    "agents/shared/logging-standard.md": _tests("""
        agent_doc_shell_snippets
        budget_watchdog
        check_target_specificity
        requirements_verification
        stride_outputs
    """),
    "data/requirement-bindings.yaml": _tests("""
        check_specs
        check_target_specificity
        requirements_verification
        run_tests
        weakness_class_config_consistency
    """),
    "docs/harvester.md": _tests("requirements_verification"),
    "docs/headless-mode.md": _tests("requirements_verification"),
    "docs/images/figure1-example.svg": _tests("figure1_dfd requirements_verification"),
    "docs/internal/contracts/orchestration-actions.md": _tests("requirements_verification"),
    "docs/internal/contracts/schema-invariants.md": _tests("""
        requirements_verification
    """),
    "docs/internal/cost-model.md": _tests("requirements_verification"),
    "docs/internal/decisions.md": _tests("""
        check_specs
        decision_register
        dispatch_prompt_cache_order
        requirements_verification
    """),
    "docs/org-profiles.md": _tests("""
        business_abuse_cases
        requirements_verification
    """),
    "docs/security-assessment.md": _tests("requirements_verification"),
    "requirements.md": _tests("""
        check_specs
        requirements_verification
    """),
    "scripts/repairs/apply_prose_fixes.py": _tests("""
        actor_presentation
        analysis_version_upgrade
        apply_prose_fixes
        apply_prose_fixes_coverage
        attack_step_quality
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov2
        compose_threat_model_cov3
        e2e_pipeline
        enforcement_mutations
        gate_preconditions
        p1_renderer_correctness
        qa_checks
        qa_checks_cov_band2
        qa_checks_cov_band4
        reference_format
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        run_path_guard
        stride_outputs
        threat_fixture
        walkthrough_renderer
    """),
    "scripts/analyzers/actor_attribution.py": _tests("""
        actor_attribution
        check_target_specificity
        emit_threat_vektors
        gate_preconditions
        merge_threats
        reclassify_components
        requirements_verification
        run_path_guard
        severity_policy
        stride_outputs
        weakness_signals
    """),
    "data/consolidation-groups.yaml": _tests("""
        build_threat_model_yaml
        check_target_specificity
        config_iac_checks
        merge_threats
        threat_fixture
    """),
    "data/actor-attribution-rules.yaml": _tests("""
        actor_presentation
        build_supply_chain_view
        analysis_version_upgrade
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        compose_threat_model_cov3
        e2e_pipeline
        enforcement_mutations
        ms_input_digest
        p1_renderer_correctness
        reference_format
        render_integrity
        render_properties
        requirements_mapping
        actor_attribution
        check_target_specificity
        emit_threat_vektors
        requirements_verification
        weakness_class_config_consistency
        figure1b_compose
        figure1b_svg
    """),
    "scripts/model/reconcile_privileged_roles.py": _tests("""
        check_target_specificity
        discover_identity_providers
        embedded_store_access
        flow_route_auth
        fragment_invariant_parity
        gate_preconditions
        orchestration_controller
        reconcile_privileged_roles
        reconcile_role_access
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/reconcile_role_access.py": _tests("""
        validate_assessment_architecture review_multi_repo_connections
        figure1_security
        validate_fragment
        check_target_specificity
        discover_identity_providers
        embedded_store_access
        figure1_dfd
        flow_route_auth
        fragment_invariant_parity
        gate_preconditions
        orchestration_controller
        reconcile_privileged_roles
        reconcile_role_access
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/renderers/actor_presentation.py": _tests("""
        actor_attribution
        actor_presentation
        analysis_version_upgrade
        build_threat_model_yaml
        check_target_specificity
        compose_depth_scoped_crossrefs
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        compose_threat_model_cov3
        detect_public_repo
        e2e_pipeline
        emit_threat_vektors
        emit_verdict_to_model
        enforcement_mutations
        export_html
        export_pdf
        figure1_detail
        figure1_dfd
        figure1_layout_harness
        figure1_svg
        figure2_svg
        fragment_authoring_fidelity
        gate_preconditions
        ms_input_digest
        p1_renderer_correctness
        p3_behavior_tuning
        p4_cross_reference_coverage
        qa_checks
        qa_checks_cov_band1
        qa_checks_cov_band2
        qa_checks_cov_band4
        reconcile_privileged_roles
        reference_format
        render_abuse_cases
        render_integrity
        render_properties
        requirements_mapping
        requirements_trace
        requirements_verification
        run_path_guard
        run_statistics_appendix
        runtime_doc_cli_contract
        safe_cond
        severity_rollup
        stride_outputs
        taxonomy_coverage
        team_questions
        threat_fixture
        figure1b_compose
    """),
    "scripts/exporters/export_sarif.py": _tests("""
        injection_paths
        injection_depth
        script_layout
        check_target_specificity
        e2e_pipeline
        export_sarif
        export_threat_model_skill
        gate_preconditions
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        severity_policy
        stride_outputs
        threat_fixture
        architect_review
        architect_review_runtime
        build_architect_context
        multi_repo_exports
    """),
    "scripts/exporters/export_html.py": _tests("""
        check_target_specificity
        e2e_pipeline
        export_html
        mermaid_svg
        export_threat_model_skill
        gate_preconditions
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/exporters/export_pdf.py": _tests("""
        check_target_specificity
        e2e_pipeline
        export_html
        export_pdf
        export_threat_model_skill
        gate_preconditions
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/exporters/markdown_html.py": _tests("""
        e2e_pipeline
        export_html
        export_pdf
        export_threat_model_skill
        report_markup
    """),
    "scripts/exporters/export_threat_dragon.py": _tests("""
        check_target_specificity
        export_threat_dragon
        export_threat_model_skill
        gate_preconditions
        orchestration_controller
        render_completion_summary
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
        multi_repo_exports
    """),
    "scripts/renderers/figure1_dfd.py": _tests(
        """
        actor_presentation
        build_plane
        figure1b_compose
        analysis_version_upgrade
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        compose_threat_model_cov3
        detect_public_repo
        discover_identity_providers
        e2e_pipeline
        enforcement_mutations
        export_html
        export_pdf
        figure1_detail
        figure1_dfd
        figure2_svg
        figure_deployment
        figure_details
        gate_preconditions
        p1_renderer_correctness
        p2_structural_determinism
        pregenerate_fragments
        pregenerate_fragments_coverage
        qa_checks
        reference_format
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        run_path_guard
        stride_outputs
        threat_fixture
        multi_repo_figures
    """
    ),
    "scripts/renderers/threat_overview.py": _tests("""
        check_target_specificity
        compose_threat_model
        e2e_pipeline
        figure_theme
        report_anatomy
        threat_fixture
        threat_overview
    """),
    "scripts/renderers/figure2_svg.py": _tests("""
        actor_presentation
        analysis_version_upgrade
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov2
        e2e_pipeline
        enforcement_mutations
        figure2_svg
        gate_preconditions
        p1_renderer_correctness
        qa_checks
        reference_format
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        run_path_guard
        stride_outputs
        threat_fixture
    """),
    "scripts/model/finalize_component_inventory.py": _tests(
        """
        validate_assessment_architecture review_multi_repo_connections serving_units
        build_trust_boundary_assessment_input
        check_target_specificity
        discover_identity_providers
        finalize_component_inventory
        fragment_invariant_parity
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
        topology_workloads
        multi_repo_builder
        multi_repo_exports
    """
    ),
    "scripts/renderers/inline_code_formatter.py": _tests("""
        analysis_version_upgrade
        apply_prose_fixes
        apply_prose_fixes_coverage
        attack_step_quality
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        compose_threat_model_cov3
        e2e_pipeline
        enforcement_mutations
        gate_preconditions
        inline_code_formatter
        p1_renderer_correctness
        qa_checks
        qa_checks_cov_band2
        qa_checks_cov_band3
        qa_checks_cov_band4
        reference_format
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        run_path_guard
        stride_outputs
        threat_fixture
        walkthrough_renderer
    """),
    "scripts/run_tests.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        run_tests
        stride_outputs
        finding_state
        shared_paths
    """),
    "scripts/renderers/component_labels.py": _tests("""
        threat_fixture
        component_labels
        compose_threat_model
        figure1_svg
        pregenerate_fragments
    """),
    "scripts/renderers/walkthrough_renderer.py": _tests("""
        report_anatomy
        attack_step_quality
        check_target_specificity
        compose_threat_model
        e2e_pipeline
        gate_preconditions
        p1_renderer_correctness
        pregenerate_fragments
        pregenerate_fragments_coverage
        qa_checks
        qa_checks_cov_band3
        render_integrity
        requirements_verification
        run_path_guard
        severity_rollup
        stride_outputs
        walkthrough_renderer
    """),
    "scripts/analyzers/repo_scan.py": _tests("""
        script_layout
        check_target_specificity
        gate_preconditions
        repo_scan
        requirements_verification
        run_path_guard
        scanner_review_regressions
        stride_outputs
    """),
    "scripts/analyzers/config_iac_scanner.py": _tests("""
        agent_config_checks
        check_target_specificity
        config_iac_scanner
        config_scanner_wireup
        gate_preconditions
        iac_resource_checks
        repo_scan
        requirements_verification
        run_path_guard
        security_score
        stride_outputs
        supply_chain_facts
        validate_evidence_lines
        validate_intermediate
        assessment_posture
        assessment_scanner_findings
    """),
    "scripts/analyzers/supply_chain_facts.py": _tests("""
        build_supply_chain_view
        build_trust_boundary_assessment_input
        check_target_specificity
        config_iac_scanner
        config_scanner_wireup
        gate_preconditions
        repo_scan
        requirements_verification
        run_path_guard
        security_score
        stride_outputs
        supply_chain_facts
        validate_evidence_lines
        validate_intermediate
    """),
    "scripts/analyzers/iac_resource_checks.py": _tests("""
        agent_config_checks
        check_target_specificity
        gate_preconditions
        repo_scan
        requirements_verification
        run_path_guard
        security_score
        stride_outputs
        config_iac_checks
        config_iac_scanner
        config_scanner_wireup
        iac_resource_checks
        validate_intermediate
    """),
    "scripts/analyzers/deployment_inventory.py": _tests("""
        iac_resource_checks
        check_target_specificity
        deployment_inventory
        e2e_pipeline
        figure_deployment
        figure_details
        gate_preconditions
        requirements_verification
        run_path_guard
        runtime_cleanup
        stride_outputs
        threat_fixture
        assessment_posture
    """),
    "scripts/renderers/figure_deployment.py": _tests("""
        analysis_version_upgrade
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov2
        e2e_pipeline
        enforcement_mutations
        figure_deployment
        figure_details
        gate_preconditions
        p1_renderer_correctness
        reference_format
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        run_path_guard
        stride_outputs
        threat_fixture
    """),
    "scripts/renderers/figure_details.py": _tests("""
        analysis_version_upgrade
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov2
        e2e_pipeline
        enforcement_mutations
        figure_deployment
        figure_details
        gate_preconditions
        p1_renderer_correctness
        reference_format
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        run_path_guard
        stride_outputs
        threat_fixture
    """),
    "scripts/renderers/figure_theme.py": _tests("""
        compose_threat_model
        export_html
        export_pdf
        figure1_dfd
        figure1b_compose
        figure_details
        figure_theme
        qa_checks
        threat_fixture
    """),
    "scripts/renderers/compose_services.py": _tests("""
        iac_resource_checks
        analysis_version_upgrade
        check_target_specificity
        compose_services
        compose_threat_model
        compose_threat_model_cov2
        deployment_inventory
        e2e_pipeline
        enforcement_mutations
        figure_deployment
        figure_details
        gate_preconditions
        p1_renderer_correctness
        reference_format
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        run_path_guard
        stride_outputs
        threat_fixture
    """),
    "data/deployment-technology.yaml": _tests("""
        tech_stack
        public_score_cli
        iac_resource_checks
        check_target_specificity
        deployment_inventory
        e2e_pipeline
        figure_deployment
        figure_details
        requirements_verification
        threat_fixture
        weakness_class_config_consistency
    """),
    "schemas/deployment-inventory.schema.json": _tests("""
        check_target_specificity
        deployment_inventory
        e2e_pipeline
        figure_deployment
        figure_details
        requirements_verification
        schemas
        threat_fixture
    """),
    "scripts/analyzers/mass_assignment_scanner.py": _tests("""
        assessment_scanner_findings
        check_target_specificity
        gate_preconditions
        mass_assignment_scanner
        orchestration_controller
        repo_scan
        requirements_verification
        run_path_guard
        scanner_review_regressions
        stride_outputs
    """),
    "scripts/analyzers/handler_resolver.py": _tests("""
        actor_attribution
        arch_coverage_bridge
        architecture_coverage_checks
        authz_confirm
        check_target_specificity
        flow_route_auth
        gate_preconditions
        handler_resolver
        orchestration_controller
        repo_scan
        requirements_verification
        route_inventory
        run_path_guard
        security_score
        stride_outputs
        threat_fixture
    """),
    "scripts/analyzers/capability_signals.py": _tests("""
        capability_signals
        multi_repo_assessment
    """),
    "scripts/analyzers/client_api_flows.py": _tests("""
        client_api_flows
        controller_fixture
        multi_repo_assessment
    """),
    "scripts/analyzers/flow_route_auth.py": _tests("""
        architect_review_runtime
        check_target_specificity
        discover_identity_providers
        embedded_store_access
        flow_route_auth
        fragment_invariant_parity
        gate_preconditions
        orchestration_controller
        reconcile_role_access
        requirements_verification
        run_path_guard
        stride_outputs
        validate_fragment
        threat_fixture
        actor_presentation
        build_threat_model_yaml
    """),
    "scripts/analyzers/agent_tools.py": _tests("""
        agent_tools
        assessment_scanner_findings
        authz_confirm
        build_architecture_analysis_context
        build_trust_boundary_assessment_input
        check_target_specificity
        credential_lifecycle_checks
        crypto_path_xxe_checks
        detect_impl_strategy
        finalize_component_inventory
        fragment_invariant_parity
        gate_preconditions
        handler_resolver
        injection_depth
        injection_paths
        orchestration_controller
        php_flow
        reclassify_components
        repo_scan
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        scanner_review_regressions
        security_score
        source_auth_scanner
        stride_outputs
        threat_fixture
        validate_assessment_architecture
        validate_fragment
        weakness_signals
    """),
    "scripts/analyzers/ai_sdks.py": _tests("""
        agent_tools
        assessment_scanner_findings
        authz_confirm
        build_architecture_analysis_context
        build_trust_boundary_assessment_input
        case_candidates
        case_fixtures
        case_postchecks
        check_target_specificity
        credential_lifecycle_checks
        crypto_path_xxe_checks
        detect_impl_strategy
        discover_identity_providers
        dispatch_manifest
        embedded_store_access
        finalize_component_inventory
        flow_route_auth
        foreign_manifest_shapes
        fragment_invariant_parity
        gate_preconditions
        handler_resolver
        injection_depth
        injection_paths
        orchestration_controller
        php_flow
        php_routes
        reclassify_components
        recon_patterns
        reconcile_role_access
        repo_scan
        requirements_verification
        review_multi_repo_connections
        run_defect_fixes_2026_07_24
        run_path_guard
        runtime_doc_cli_contract
        scanner_review_regressions
        security_score
        source_auth_scanner
        source_usage
        source_usage_delegated
        stage1_coverage_recovery_2026_07_20
        stage1_coverage_recovery_2026_08_02
        stride_outputs
        test_case_catalog
        threat_fixture
        topology_workloads
        validate_assessment_architecture
        validate_fragment
        verification_budget
        weakness_signals
    """),
    "scripts/analyzers/source_auth_scanner.py": _tests("""
        agent_tools
        injection_paths
        injection_depth
        assessment_scanner_findings
        validate_assessment_architecture
        authz_confirm
        build_architecture_analysis_context
        build_trust_boundary_assessment_input
        check_target_specificity
        credential_lifecycle_checks
        crypto_path_xxe_checks
        detect_impl_strategy
        finalize_component_inventory
        fragment_invariant_parity
        gate_preconditions
        handler_resolver
        orchestration_controller
        php_flow
        reclassify_components
        repo_scan
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        scanner_review_regressions
        security_score
        source_auth_scanner
        stride_outputs
        threat_fixture
        validate_fragment
        weakness_signals
    """),
    "scripts/runtime/aggregate_run_issues.py": _tests("""
        actor_attribution
        aggregate_run_issues
        check_target_specificity
        dispatch_model_and_diagnostics
        gate_preconditions
        log_shape_contract
        orchestration_controller
        recommend_fixes
        render_integrity
        requirements_verification
        run_diagnostics_recovery_2026_07_20
        run_issues_pipeline
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
        terminate_run
        thin_runtime_regressions_2026_07_20
        topology_workloads
    """),
    "scripts/requirements/harvest_requirements.py": _tests("""
        check_target_specificity
        gate_preconditions
        harvest_requirements
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/renderers/ms_input_digest.py": _tests("""
        script_layout
        check_target_specificity
        gate_preconditions
        ms_input_digest
        orchestration_controller
        requirements_verification
        stride_outputs
    """),
    "scripts/renderers/pregenerate_fragments.py": _tests("""
        evidence_follow_up
        report_anatomy
        figure1b_compose
        script_layout
        actor_presentation
        analysis_version_upgrade
        assert_completeness
        build_threat_model_yaml
        check_target_specificity
        compose_depth_scoped_crossrefs
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        compose_threat_model_cov3
        dispatch_manifest
        e2e_pipeline
        emit_verdict_to_model
        enforcement_mutations
        figure1_dfd
        figure1_layout_harness
        figure2_svg
        figure_details
        fragment_authoring_fidelity
        gate_preconditions
        ms_input_digest
        p1_renderer_correctness
        p2_structural_determinism
        p3_behavior_tuning
        p4_cross_reference_coverage
        pregenerate_fragments
        pregenerate_fragments_coverage
        qa_checks
        qa_checks_cov_band1
        qa_checks_cov_band2
        qa_checks_cov_band4
        reference_format
        refusal_aware_stride
        render_integrity
        render_properties
        requirements_mapping
        requirements_trace
        requirements_verification
        run_path_guard
        run_statistics_appendix
        runtime_doc_cli_contract
        safe_cond
        severity_rollup
        stride_outputs
        taxonomy_coverage
        team_questions
        threat_fixture
    """),
    "scripts/runtime/recommend_fixes.py": _tests("""
        aggregate_run_issues
        check_target_specificity
        gate_preconditions
        orchestration_controller
        recommend_fixes
        requirements_verification
        run_diagnostics_recovery_2026_07_20
        run_issues_pipeline
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
        terminate_run
    """),
    "scripts/renderers/render_completion_summary.py": _tests("""
        architect_review_runtime
        actor_presentation
        check_target_specificity
        completion_relay
        compose_threat_model
        gate_preconditions
        p1_renderer_correctness
        render_completion_summary
        render_completion_summary_config
        render_completion_summary_verdict
        render_integrity
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
        team_questions
    """),
    "scripts/runtime/verify_run_costs.py": _tests("""
        aggregate_run_issues
        check_target_specificity
        context_window_report
        cost_running_total
        gate_preconditions
        measure_run
        model_release_pricing
        orchestration_controller
        persist_run_baseline
        recommend_fixes
        render_completion_summary
        requirements_verification
        run_diagnostics_recovery_2026_07_20
        run_issues_pipeline
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
        terminate_run
        verify_run_costs
    """),
    "scripts/renderers/term_style.py": _tests("""
        aggregate_run_issues
        architect_review_runtime
        check_target_specificity
        completion_relay
        controller_e2e
        cost_running_total
        finding_state
        gate_preconditions
        headless_usage
        measure_run
        model_release_pricing
        multi_repo_assessment
        p1_renderer_correctness
        persist_run_baseline
        render_completion_summary
        render_completion_summary_config
        render_completion_summary_verdict
        render_integrity
        render_progress
        requirements_verification
        shared_paths
        stride_outputs
        team_questions
        term_style
    """),
    "scripts/renderers/render_progress.py": _tests("""
        check_target_specificity
        gate_preconditions
        render_progress
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/analyzers/tech_stack.py": _tests("""
        foreign_manifest_shapes
        tech_stack public_score_cli score_summary module_boundaries analyzer_distribution
        plain_directory remote_repositories check_target_specificity
    """),
    "scripts/analyzers/security_score.py": _tests("""
        check_target_specificity
        gate_preconditions
        repo_scan
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        security_score
        stride_outputs
    """),
    "scripts/runtime/version_status.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/contexts/business_impact_scope.py": _tests("""
        business_impact_scope
        orchestration_controller
    """),
    "scripts/contexts/business_use_case.py": _tests("""
        build_threat_model_yaml
        business_use_case
        orchestration_controller
        threat_fixture
    """),
    "scripts/contexts/load_business_context.py": _tests("""
        aggregate_run_issues
        build_threat_model_yaml
        build_threat_modeling_context
        check_target_specificity
        compose_threat_model
        figure1_layout_harness
        gate_preconditions
        load_business_context
        orchestration_controller
        pregenerate_fragments
        qa_checks
        requirements_verification
        resolve_config
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
        threat_fixture
        validate_intermediate
    """),
    "scripts/renderers/team_questions.py": _tests("""
        architect_review_runtime
        analysis_version_upgrade
        build_threat_model_yaml
        check_target_specificity
        completion_relay
        compose_threat_model
        compose_threat_model_cov2
        e2e_pipeline
        enforcement_mutations
        gate_preconditions
        p1_renderer_correctness
        p2_structural_determinism
        p4_cross_reference_coverage
        qa_checks
        qa_checks_cov_band1
        qa_checks_cov_band2
        qa_checks_cov_band4
        reference_format
        render_completion_summary
        render_completion_summary_config
        render_completion_summary_verdict
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
        team_questions
        threat_fixture
    """),
    "scripts/model/build_threat_model_yaml.py": _tests(
        """
        code_proof
        evidence_follow_up
        injection_paths
        injection_depth
        actor_presentation
        build_threat_model_yaml
        check_target_specificity
        config_iac_checks
        dispatch_manifest
        gate_preconditions
        merge_threats
        orchestration_controller
        prepare_trust_boundary_context
        promote_verified_abuse_cases
        refusal_aware_stride
        requirements_catalog_predicate
        requirements_trace
        requirements_verification
        run_path_guard
        run_tests
        severity_policy
        stride_outputs
        threat_fixture
        validate_evidence_lines
        architect_review
        architect_review_runtime
        build_architect_context
        multi_repo_builder
        multi_repo_exports
        assessment_context
    """
    ),
    "scripts/orchestrator/orchestration_controller.py": _tests("""
        evidence_follow_up
        injection_depth
        multi_repo_controller
        multi_repo_assessment
        failure_debug
        single_repo_controller
        controller_fixture
        script_layout
        business_impact_scope
        architect_review_runtime
        agent_logger_cov
        auto_emitter_pass
        check_target_specificity
        config_scanner_wireup
        context_routing
        database_privilege_separation
        discover_identity_providers
        dispatch_manifest
        dispatch_model_and_diagnostics
        embedded_store_access
        flow_route_auth
        fragment_invariant_parity
        gate_preconditions
        orchestration_controller
        phase_group_prompts
        reasoning_model_resolution
        reconcile_role_access
        render_completion_summary
        render_completion_summary_config
        requirements_verification
        run_diagnostics_recovery_2026_07_20
        run_ownership
        run_path_guard
        runtime_doc_cli_contract
        runtime_cleanup
        source_auth_scanner
        stage1_coverage_recovery_2026_07_20
        stride_outputs
        thin_runtime_regressions_2026_07_20
    """),
    "scripts/renderers/_business_relevance.py": _tests("""
        analysis_version_upgrade
        business_relevance
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov2
        e2e_pipeline
        emit_verdict_to_model
        enforcement_mutations
        gate_preconditions
        p1_renderer_correctness
        reference_format
        render_completion_summary
        render_completion_summary_config
        render_completion_summary_verdict
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        run_path_guard
        stride_outputs
        threat_fixture
    """),
    "schemas/orchestration-action.schema.json": _tests("""
        check_target_specificity
        context_routing
        dispatch_model_and_diagnostics
        orchestration_controller
        requirements_verification
        schema_integrity
        schemas
        architect_review_runtime
    """),
    "agents/appsec-control-analyst.md": _tests("""
        agent_doc_shell_snippets
        agent_logger
        check_target_specificity
        context_prompt_budgets
        fragment_invariant_parity
        prompt_token_bounds
        requirements_verification
        stage1_context_edge_inventory
        stride_outputs
    """),
    "agents/appsec-recon-scanner.md": _tests("""
        agent_doc_shell_snippets
        agent_logger
        agent_logger_branches
        budget_watchdog
        check_target_specificity
        completion_contract
        fragment_invariant_parity
        match_abuse_cases
        orchestration_controller
        requirements_verification
        stage1_context_edge_inventory
        stride_outputs
    """),
    "data/architecture-analysis-policy.md": _tests("""
        active_stride_policy
        agent_logger
        context_prompt_budgets
        prompt_token_bounds
        schema_drift
        agent_doc_shell_snippets
        check_target_specificity
        fragment_invariant_parity
        orchestration_controller
        requirements_verification
        stride_outputs
        topology_workloads
    """),
    "schemas/architecture-topology-context.schema.json": _tests("""
        validate_assessment_architecture review_multi_repo_connections
        build_architecture_analysis_context
        check_target_specificity
        orchestration_controller
        requirements_verification
        schemas
        stride_outputs
        topology_workloads
    """),
    "schemas/fragments/components.schema.json": _tests(
        """
        validate_assessment_architecture review_multi_repo_connections
        build_threat_model_yaml
        build_trust_boundary_assessment_input
        check_target_specificity
        finalize_component_inventory
        fragment_invariant_parity
        requirements_verification
        schema_integrity
        schemas
        stride_outputs
        threat_fixture
        topology_workloads
        validate_fragment
        multi_repo_builder multi_repo_figures
        multi_repo_exports
    """
    ),
    "agents/shared/ms-template.md": _tests("""
        agent_doc_shell_snippets
        check_target_specificity
        requirements_verification
        stride_outputs
    """),
    "agents/shared/sec6-authoring.md": _tests("""
        agent_doc_shell_snippets
        check_target_specificity
        phase_group_prompts
        requirements_verification
        stride_outputs
    """),
    "agents/shared/prose-samples.md": _tests("""
        agent_doc_shell_snippets
        check_target_specificity
        requirements_verification
        stride_outputs
    """),
    "data/threat-category-taxonomy.yaml": _tests("""
        check_target_specificity
        compose_threat_model
        context_routing
        emit_general_mitigation_titles
        merge_threats
        orchestration_controller
        p1_renderer_correctness
        requirements_verification
        review_threat_model
        schemas
        taxonomy_coverage
        validate_intermediate
    """),
    "schemas/threat-category-taxonomy.schema.yaml": _tests("""
        check_target_specificity
        requirements_verification
        schemas
    """),
    "schemas/threat-taxonomy-slice.schema.yaml": _tests("""
        check_target_specificity
        orchestration_controller
        requirements_verification
        schemas
    """),
    "data/context-routing-bindings.json": _tests("""
        build_abuse_case_contexts
        build_architecture_analysis_context
        build_post_stride_contexts
        check_target_specificity
        context_routing
        orchestration_controller
        requirements_verification
    """),
    "data/context-routing-catalog.yaml": _tests("""
        check_target_specificity
        context_routing
        orchestration_controller
        requirements_verification
        weakness_class_config_consistency
    """),
    "data/required-permissions.yaml": _tests("""
        check_target_specificity
        context_routing
        orchestration_controller
        requirements_verification
        weakness_class_config_consistency
    """),
    "data/weakness-classes.yaml": _tests("""
        actor_attribution
        actor_presentation
        analysis_version_upgrade
        arch_coverage_bridge
        build_posture_verdict
        build_threat_model_yaml
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        compose_threat_model_cov3
        crypto_path_xxe_checks
        detect_impl_strategy
        discover_identity_providers
        e2e_pipeline
        enforcement_mutations
        export_html
        export_pdf
        figure1_detail
        figure1_dfd
        merge_threats
        p1_renderer_correctness
        qa_checks_cov_band1
        qa_checks_cov_band3
        qa_checks_cov_band4
        reference_format
        render_completion_summary
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        security_score
        severity_policy
        source_auth_scanner
        team_questions
        threat_fixture
        weakness_class_config_consistency
        weakness_signals
        figure1b_compose
    """),
    "docs/internal/contracts/cleanup-whitelist.md": _tests("""
        requirements_verification
        runtime_cleanup
    """),
    "schemas/fragments/verdict.schema.json": _tests("""
        evidence_follow_up
        analysis_version_upgrade
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov2
        e2e_pipeline
        enforcement_mutations
        p1_renderer_correctness
        pregenerate_fragments
        reference_format
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        schema_integrity
        threat_fixture
        validate_fragment
        validate_ms_compactness
    """),
    "schemas/stride-analyst-context.schema.json": _tests("""
        agent_config_checks
        agent_logger_cov
        build_threat_model_yaml
        check_target_specificity
        orchestration_controller
        requirements_verification
        schemas
        team_questions
        validate_intermediate
        build_architect_context
        architect_review_runtime
        calibrate_architect_review
    """),
    "scripts/renderers/_severity_rollup.py": _tests("""
        actor_presentation
        analysis_version_upgrade
        assert_completeness
        build_threat_model_yaml
        business_relevance
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        compose_threat_model_cov3
        discover_identity_providers
        e2e_pipeline
        emit_verdict_to_model
        enforcement_mutations
        export_html
        export_pdf
        figure1_detail
        figure1_dfd
        figure1_svg
        figure2_svg
        figure_details
        gate_preconditions
        ms_input_digest
        p1_renderer_correctness
        p4_cross_reference_coverage
        pregenerate_fragments
        pregenerate_fragments_coverage
        qa_checks
        qa_checks_cov_band1
        reference_format
        render_completion_summary
        render_completion_summary_config
        render_completion_summary_verdict
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        review_threat_model
        run_path_guard
        runtime_doc_cli_contract
        severity_policy
        severity_rollup
        stride_outputs
        summarize_threat_model
        team_questions
        threat_fixture
        validate_fragment
        walkthrough_renderer
        architect_review
        architect_review_runtime
        build_supply_chain_view
        figure1b_compose
        figure1b_svg
    """),
    "scripts/renderers/compose_threat_model.py": _tests("""
        code_proof
        evidence_follow_up
        foreign_manifest_shapes
        injection_paths
        injection_depth
        multi_repo_assessment
        report_anatomy
        figure1b_compose
        script_layout
        architect_review_runtime
        actor_presentation
        analysis_version_upgrade
        build_threat_model_yaml
        check_fragment_registry
        check_target_specificity
        compose_depth_scoped_crossrefs
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        compose_threat_model_cov3
        contract_integrity
        e2e_pipeline
        emit_verdict_to_model
        enforcement_mutations
        figure1_dfd
        figure1_layout_harness
        figure1_svg
        figure2_svg
        figure_details
        fragment_authoring_fidelity
        fragment_registry
        gate_preconditions
        manifest_readers
        ms_input_digest
        p1_renderer_correctness
        p3_behavior_tuning
        p4_cross_reference_coverage
        qa_checks
        qa_checks_cov_band1
        qa_checks_cov_band2
        qa_checks_cov_band4
        reference_format
        render_integrity
        render_properties
        requirements_mapping
        requirements_trace
        requirements_verification
        run_path_guard
        run_statistics_appendix
        run_tests
        runtime_doc_cli_contract
        safe_cond
        section_condition_wiring
        severity_rollup
        stride_outputs
        team_questions
        threat_fixture
    """),
    "scripts/runtime/runtime_cleanup.py": _tests("""
        analyst_isolation
        architect_review_runtime
        check_target_specificity
        context_routing
        gate_preconditions
        requirements_verification
        run_path_guard
        runtime_cleanup
        runtime_doc_cli_contract
        stride_outputs
        threat_model_health
    """),
    "scripts/renderers/summarize_threat_model.py": _tests("""
        portable_model_readers
        check_target_specificity
        gate_preconditions
        render_completion_summary
        render_completion_summary_config
        render_completion_summary_verdict
        requirements_verification
        review_threat_model
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
        summarize_threat_model
    """),
    "scripts/model/triage_compute_ranking.py": _tests("""
        architect_review_runtime
        actor_presentation
        build_threat_model_yaml
        check_target_specificity
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        severity_policy
        stride_outputs
        threat_fixture
        triage_compute_ranking
        triage_validate_ratings
    """),
    "scripts/validators/validate_fragment.py": _tests("""
        evidence_follow_up
        validate_assessment_architecture review_multi_repo_connections
        script_layout
        architect_review_runtime
        actor_presentation
        build_threat_model_yaml
        build_trust_boundary_assessment_input
        check_fragment_registry
        check_target_specificity
        detect_open_registration
        discover_identity_providers
        embedded_store_access
        figure1_dfd
        figure1_security
        finalize_component_inventory
        flow_route_auth
        fragment_invariant_parity
        fragment_registry
        gate_preconditions
        new_schemas
        orchestration_controller
        pregenerate_fragments
        prepare_trust_boundary_context
        recon_signals_schema
        reconcile_privileged_roles
        reconcile_role_access
        render_abuse_cases
        requirements_verification
        resolve_actors
        run_path_guard
        severity_policy
        stride_dispatch_waves
        stride_outputs
        threat_fixture
        validate_fragment
        validate_intermediate
        validate_ms_compactness
        topology_workloads
    """),
    "templates/fragments/verdict.md.j2": _tests("""
        evidence_follow_up
        analysis_version_upgrade
        compose_threat_model
        compose_threat_model_cov2
        e2e_pipeline
        enforcement_mutations
        p1_renderer_correctness
        reference_format
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        threat_fixture
    """),
    "tests/fixtures/e2e/golden/threat-model.md": _tests("""
        e2e_pipeline
        requirements_verification
    """),
    "scripts/shared/_artifact_stamp.py": _tests("""
        actor_attribution
        artifact_stamp
        check_target_specificity
        dispatch_manifest
        gate_preconditions
        merge_threats
        requirements_verification
        run_path_guard
        severity_policy
        stride_outputs
        weakness_signals
    """),
    "scripts/shared/_atomic_io.py": _tests("""
        assessment_state multi_repo_controller
        validate_assessment_architecture review_multi_repo_connections
        topology_workloads
        architect_review_runtime
        actor_attribution
        actor_presentation
        agent_logger_branches
        agent_logger_checkpoint_abort
        analysis_version_upgrade
        annotate_architecture
        annotate_sequences
        apply_prose_fixes_coverage
        atomic_io
        auto_emitter_pass
        build_abuse_case_contexts
        build_architecture_analysis_context
        build_post_stride_contexts
        build_stride_evidence_bundles
        build_threat_model_yaml
        build_threat_modeling_context
        build_trust_boundary_assessment_input
        check_target_specificity
        completion_relay
        compose_threat_model
        compose_threat_model_cov2
        config_iac_scanner
        config_scanner_wireup
        context_routing
        detect_impl_strategy
        detect_public_repo
        discover_identity_providers
        dispatch_manifest
        e2e_pipeline
        embedded_store_access
        emit_verdict_to_model
        enforce_yaml_invariants
        enforcement_mutations
        enrichment_pass
        export_html
        export_pdf
        finalize_component_inventory
        flow_route_auth
        fragment_invariant_parity
        gate_preconditions
        load_business_context
        merge_threats
        mermaid_validator
        orchestration_controller
        p1_renderer_correctness
        prepare_trust_boundary_context
        qa_checks
        qa_checks_cov_band1
        qa_checks_cov_band2
        qa_checks_cov_band4
        reclassify_components
        reconcile_role_access
        reference_format
        render_abuse_cases
        render_completion_summary
        render_integrity
        render_properties
        repo_scan
        requirements_mapping
        requirements_trace
        requirements_verification
        resolve_actors
        run_path_guard
        security_score
        severity_policy
        stride_outputs
        terminate_run
        threat_fixture
        triage_validate_ratings
        validate_fragment
        validate_ms_compactness
        validate_recon_summary
        validate_threat_modeling_context
        weakness_signals
        calibrate_architect_review
    """),
    "scripts/shared/_boundary_adjacency.py": _tests("""
        check_target_specificity
        gate_preconditions
        prepare_trust_boundary_context
        reclassify_components
        requirements_verification
        run_path_guard
        slice_cross_repo_for_component
        stride_outputs
        threat_fixture
        validate_intermediate
    """),
    "scripts/shared/_boundary_interface.py": _tests("""
        boundary_interface
        build_supply_chain_view
        compose_threat_model
        figure1_dfd
        figure1_detail
        figure1b_svg
        pregenerate_fragments
        threat_fixture
    """),
    "scripts/shared/_boundary_criticality.py": _tests("""
        script_layout
        actor_presentation
        analysis_version_upgrade
        build_threat_model_yaml
        check_target_specificity
        compose_depth_scoped_crossrefs
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        compose_threat_model_cov3
        e2e_pipeline
        emit_verdict_to_model
        enforcement_mutations
        export_sarif
        export_threat_dragon
        export_threat_model_skill
        figure1_dfd
        figure1_layout_harness
        figure1_svg
        figure2_svg
        figure_details
        fragment_authoring_fidelity
        gate_preconditions
        ms_input_digest
        orchestration_controller
        p1_renderer_correctness
        p3_behavior_tuning
        p4_cross_reference_coverage
        prepare_trust_boundary_context
        qa_checks
        qa_checks_cov_band1
        qa_checks_cov_band2
        qa_checks_cov_band4
        reference_format
        render_completion_summary
        render_integrity
        render_properties
        requirements_mapping
        requirements_trace
        requirements_verification
        run_path_guard
        run_statistics_appendix
        runtime_doc_cli_contract
        safe_cond
        severity_rollup
        stride_outputs
        taxonomy_coverage
        team_questions
        threat_fixture
        figure1b_compose
        multi_repo_exports
    """),
    "scripts/shared/_critical_findings_sync.py": _tests("""
        threat_fixture
        agent_config_checks
        auto_emitter_pass
        check_target_specificity
        critical_findings_sync
        detect_public_repo
        emit_config_scan_mitigations
        emit_finding_fix_mitigations
        emit_review_mitigations
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/shared/_lib_manifest.py": _tests("""
        foreign_manifest_shapes
        iac_resource_checks
        check_target_specificity
        compose_threat_model_cov2
        deployment_inventory
        e2e_pipeline
        emit_known_bad_libs
        figure_deployment
        figure_details
        gate_preconditions
        inline_code_formatter
        lib_manifest
        qa_checks
        qa_checks_cov_band2
        qa_checks_cov_band4
        requirements_verification
        run_path_guard
        stride_outputs
        threat_fixture
    """),
    "scripts/shared/_manifest_readers.py": _tests("""
        build_threat_model_yaml
        architect_review_runtime
        actor_presentation
        analysis_version_upgrade
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        compose_threat_model_cov3
        e2e_pipeline
        enforcement_mutations
        figure1_dfd
        foreign_manifest_shapes
        gate_preconditions
        manifest_readers
        p1_renderer_correctness
        reference_format
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        run_path_guard
        stride_outputs
        threat_fixture
        figure1b_compose
    """),
    "scripts/shared/_ms_component_refs.py": _tests("""
        analysis_version_upgrade
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        e2e_pipeline
        enforcement_mutations
        fragment_authoring_fidelity
        gate_preconditions
        p1_renderer_correctness
        pregenerate_fragments
        reference_format
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        run_path_guard
        stride_outputs
        threat_fixture
        validate_fragment
        validate_ms_compactness
    """),
    "scripts/shared/_path_guard.py": _tests("""
        architect_review_runtime
        actor_presentation
        aggregate_run_issues
        arch_coverage_bridge
        architecture_coverage_checks
        auto_emitter_pass
        build_threat_model_yaml
        check_target_specificity
        credential_lifecycle_checks
        crypto_path_xxe_checks
        detect_impl_strategy
        detect_open_registration
        detect_public_repo
        dispatch_manifest
        emit_sca_practice
        enrichment_pass
        flow_route_auth
        gate_preconditions
        handler_resolver
        log_agent_end
        mass_assignment_scanner
        orchestration_controller
        path_guard
        preflight_untrusted
        repo_scan
        requirements_verification
        resolve_actors
        route_inventory
        run_diagnostics_recovery_2026_07_20
        run_issues_pipeline
        run_path_guard
        runtime_cleanup
        runtime_helper_batch
        scanner_review_regressions
        security_score
        source_auth_scanner
        stride_outputs
        supply_chain_config
        terminate_run
        threat_fixture
        weakness_signals
        build_supply_chain_view
    """),
    "scripts/model/finding_intake.py": _tests("""
        arch_coverage_bridge
        config_iac_scanner
        finding_intake
        merge_threats
        promote_verified_abuse_cases
        assessment_scanner_findings
    """),
    "scripts/shared/_finding_locator.py": _tests("""
        compose_threat_model
        compose_threat_model_cov
        emit_review_mitigations
        finding_locator
        qa_checks
        reference_format
        render_abuse_cases
        threat_fixture
    """),
    "scripts/shared/_register_titles.py": _tests("""
        compose_threat_model
        emit_config_scan_mitigations
        emit_finding_fix_mitigations
        emit_general_mitigation_titles
        emit_review_mitigations
        qa_checks
        register_titles
        threat_fixture
    """),
    "scripts/shared/_fragment_ownership.py": _tests("""
        orchestration_controller
        qa_checks
        runtime_helper_batch
    """),
    "scripts/shared/_finding_state.py": _tests(
        """
        code_proof
        evidence_follow_up
        architect_review
        build_architect_context
        build_posture_verdict
        build_threat_model_yaml
        compose_threat_model_cov
        detect_impl_strategy
        figure2_svg
        finding_state
        match_abuse_cases
        merge_threats
        prepare_trust_boundary_context
        severity_policy
        severity_rollup
        team_questions
        threat_fixture
        validate_evidence_lines
        weakness_signals
        figure1b_compose
        multi_repo_builder
        multi_repo_exports
    """
    ),
    "scripts/shared/_paths.py": _tests("""
        validate_assessment_architecture review_multi_repo_connections
        aggregate_run_issues
        arch_coverage_bridge
        architecture_coverage_checks
        build_abuse_case_contexts
        build_stride_evidence_bundles
        build_threat_model_yaml
        check_target_specificity
        discover_identity_providers
        embedded_store_access
        flow_route_auth
        fragment_invariant_parity
        gate_preconditions
        handler_resolver
        match_abuse_cases
        orchestration_controller
        recon_patterns
        reconcile_role_access
        redact_known_secrets
        repo_scan
        requirements_verification
        route_inventory
        run_defect_fixes_2026_07_24
        run_path_guard
        scan_excludes
        scanner_review_regressions
        security_relevance_filter
        security_score
        shared_paths
        stride_outputs
        threat_fixture
        validate_fragment
        build_supply_chain_view
    """),
    "scripts/shared/_repo_glob.py": _tests("""
        repo_glob
        reclassify_components
        validate_fragment
        dispatch_manifest
        discover_identity_providers
        egress_flows
        build_trust_boundary_assessment_input
        reconcile_privileged_roles
        validate_evidence_lines
        qa_checks
    """),
    "scripts/shared/_requirements_gate.py": _tests("""
        aggregate_run_issues
        check_target_specificity
        gate_preconditions
        query_threat_model
        requirements_catalog_predicate
        requirements_trace
        requirements_verification
        review_threat_model
        run_path_guard
        stride_outputs
    """),
    "scripts/shared/_safe_cond.py": _tests("""
        analysis_version_upgrade
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov2
        compose_threat_model_cov3
        e2e_pipeline
        enforcement_mutations
        gate_preconditions
        p1_renderer_correctness
        qa_checks
        qa_checks_cov_band1
        qa_checks_cov_band2
        qa_checks_cov_band4
        reference_format
        render_integrity
        render_properties
        repair_self_verification
        requirements_mapping
        requirements_verification
        run_path_guard
        safe_cond
        section_condition_wiring
        stride_outputs
        threat_fixture
    """),
    "scripts/shared/_shared_sources.py": _tests("""
        script_layout
        config_iac_scanner
        abuse_case_verdicts
        actor_attribution
        actor_presentation
        agent_config_checks
        agent_logger_cov
        arch_coverage_bridge
        authz_confirm
        auto_emitter_pass
        build_threat_model_yaml
        build_threat_modeling_context
        build_trust_boundary_assessment_input
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov2
        config_scanner_wireup
        context_routing
        credential_lifecycle_checks
        crypto_path_xxe_checks
        cvss_eligibility
        database_privilege_separation
        detect_impl_strategy
        detect_public_repo
        discover_identity_providers
        dispatch_model_and_diagnostics
        e2e_pipeline
        embedded_store_access
        emit_review_mitigations
        export_sarif
        export_threat_model_skill
        figure1_dfd
        flow_route_auth
        fragment_invariant_parity
        gate_preconditions
        intermediate_json
        lens_coverage
        log_shape_contract
        match_abuse_cases
        merge_threats
        new_schemas
        orchestration_controller
        pentest_tasks
        qa_arch_coverage
        qa_arch_coverage_coverage
        qa_checks
        qa_checks_cov_band1
        reclassify_components
        recon_signals_schema
        reconcile_role_access
        render_abuse_cases
        render_completion_summary
        render_completion_summary_config
        render_integrity
        requirements_catalog_predicate
        requirements_trace
        requirements_verification
        resolve_actors
        review_threat_model
        run_defect_fixes_2026_07_24
        run_diagnostics_recovery_2026_07_20
        run_ownership
        run_path_guard
        runtime_doc_cli_contract
        severity_policy
        source_auth_scanner
        stage1_context_edge_inventory
        stage1_coverage_recovery_2026_07_20
        stage1_coverage_recovery_2026_08_02
        stride_attempt_writer
        stride_dispatch_waves
        stride_outputs
        team_questions
        threat_fixture
        threats_merged_schema
        triage_compute_ranking
        triage_validate_ratings
        validate_evidence_lines
        validate_intermediate
        weakness_signals
        architect_review
        architect_review_runtime
        build_architect_context
        calibrate_architect_review
        refusal_aware_stride
        multi_repo_exports
    """),
    "scripts/shared/_slug.py": _tests("""
        analysis_version_upgrade
        apply_prose_fixes
        apply_prose_fixes_coverage
        check_target_specificity
        compose_depth_scoped_crossrefs
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        compose_threat_model_cov3
        e2e_pipeline
        enforcement_mutations
        final_render_guards
        gate_preconditions
        p1_renderer_correctness
        p2_structural_determinism
        pregenerate_fragments
        pregenerate_fragments_coverage
        qa_checks
        qa_checks_cov_band1
        qa_checks_cov_band2
        qa_checks_cov_band4
        reference_format
        render_integrity
        render_properties
        repair_self_verification
        requirements_mapping
        requirements_verification
        run_path_guard
        slug
        stride_outputs
        threat_fixture
        walkthrough_renderer
    """),
    "scripts/shared/_source_lex.py": _tests("""
        authz_confirm
        check_target_specificity
        credential_lifecycle_checks
        crypto_path_xxe_checks
        emit_sca_practice
        finding_state
        gate_preconditions
        handler_resolver
        mass_assignment_scanner
        orchestration_controller
        repo_scan
        requirements_verification
        run_path_guard
        scanner_review_regressions
        security_score
        shared_paths
        source_auth_scanner
        source_lex
        stride_outputs
        supply_chain_config
        supply_chain_facts
        threat_fixture
    """),
    "scripts/shared/_supply_chain_config.py": _tests("""
        check_target_specificity
        emit_sca_practice
        foreign_manifest_shapes
        gate_preconditions
        requirements_verification
        run_path_guard
        scanner_review_regressions
        stride_outputs
        supply_chain_config
        build_supply_chain_view
    """),
    "scripts/shared/_threat_model_fields.py": _tests("""
        build_cross_repo_register
        check_target_specificity
        gate_preconditions
        load_related_repos
        requirements_verification
        run_path_guard
        stride_outputs
        threat_fixture
        threat_model_fields
        threat_model_fields_evidence
        multi_repo_exports
    """),
    "scripts/shared/artifact_names.py": _tests("""
        threat_fixture
        artifact_names
        assessment_location
        query_threat_model
        summarize_threat_model
    """),
    "scripts/shared/assessment_location.py": _tests("""
        assessment_location
    """),
    "scripts/runtime/legacy_import.py": _tests("""
        legacy_import
        single_repo_controller
    """),
    "scripts/shared/_remote_url.py": _tests("""
        threat_fixture
        build_threat_model_yaml
        multi_repo_assessment
        remote_url
    """),
    "scripts/shared/_local_time.py": _tests("""
        compose_threat_model
        https_check
        local_time
        platform_security_settings
        threat_fixture
    """),
    "scripts/shared/_url_guard.py": _tests("""
        build_threat_modeling_context
        check_target_specificity
        compose_threat_model_cov3
        fetch_requirements
        gate_preconditions
        preflight_untrusted
        repo_scan
        requirements_verification
        run_path_guard
        security_score
        stride_outputs
        threat_fixture
        url_guard
    """),
    "scripts/validators/abuse_case_gate.py": _tests("""
        abuse_case_gate
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/runtime/acquire_lock.py": _tests("""
        acquire_lock_heartbeat
        assessment_state
        multi_repo_controller
        active_tool_calls
        agent_lifecycle
        agent_logger
        agent_logger_branches
        agent_logger_cov
        agent_logger_run_scope
        budget_watchdog
        check_target_specificity
        completion_relay
        gate_preconditions
        orchestration_controller
        render_completion_summary
        render_completion_summary_config
        render_completion_summary_verdict
        requirements_verification
        run_ownership
        run_path_guard
        stride_outputs
        terminate_run
    """),
    "scripts/runtime/agent_config_checks.py": _tests("""
        iac_resource_checks
        agent_config_checks
        check_target_specificity
        config_iac_scanner
        config_scanner_wireup
        gate_preconditions
        recon_patterns
        repo_scan
        requirements_verification
        run_path_guard
        security_score
        stride_outputs
    """),
    "scripts/runtime/agent_lifecycle.py": _tests("""
        active_tool_calls
        agent_lifecycle
        agent_logger
        agent_logger_branches
        agent_logger_checkpoint_abort
        agent_logger_cov
        agent_logger_run_scope
        budget_watchdog
        check_target_specificity
        completion_relay
        dispatch_model_and_diagnostics
        gate_preconditions
        integration
        model_release_pricing
        orchestration_controller
        refusal_aware_stride
        requirements_verification
        run_defect_fixes_2026_07_24
        run_diagnostics_recovery_2026_07_20
        run_path_guard
        stage1_coverage_recovery_2026_08_02
        stride_attempt_writer
        stride_dispatch_waves
        stride_outputs
        terminate_run
        wait_agent_calls
        write_stride_progress
        stage1_coverage_recovery_2026_07_20
    """),
    "scripts/runtime/agent_logger.py": _tests("""
        active_tool_calls
        agent_lifecycle
        agent_logger
        agent_logger_branches
        agent_logger_checkpoint_abort
        agent_logger_cov
        agent_logger_run_scope
        check_target_specificity
        completion_relay
        dispatch_model_and_diagnostics
        gate_preconditions
        integration
        orchestration_controller
        refusal_aware_stride
        requirements_verification
        run_defect_fixes_2026_07_24
        run_diagnostics_recovery_2026_07_20
        run_path_guard
        stage1_coverage_recovery_2026_08_02
        stride_outputs
        terminate_run
        thin_runtime_regressions_2026_07_20
    """),
    "scripts/model/aggregate_threat_summary.py": _tests("""
        aggregate_threat_summary
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        single_repo_no_cross_repo_regression
        stride_outputs
    """),
    "scripts/renderers/annotate_architecture.py": _tests("""
        annotate_architecture
        check_target_specificity
        e2e_pipeline
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/renderers/annotate_sequences.py": _tests("""
        annotate_sequences
        check_target_specificity
        e2e_pipeline
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/repairs/apply_content_repair.py": _tests("""
        apply_content_repair
        apply_content_repair_coverage
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/runtime/appsec_status.py": _tests("""
        portable_model_readers
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/analyzers/arch_coverage_to_threats.py": _tests("""
        arch_coverage_bridge
        arch_coverage_bridge_coverage
        check_target_specificity
        gate_preconditions
        merge_threats
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/analyzers/architecture_coverage_checks.py": _tests("""
        arch_coverage_bridge
        architecture_coverage_checks
        check_target_specificity
        gate_preconditions
        orchestration_controller
        repo_scan
        requirements_verification
        run_path_guard
        scanner_review_regressions
        security_score
        stride_outputs
        assessment_posture
    """),
    "scripts/validators/assert_completeness.py": _tests("""
        assert_completeness
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/analyzers/authz_confirm.py": _tests("""
        declared_routes
        assessment_scanner_findings
        authnz_report
        authz_confirm
        check_target_specificity
        gate_preconditions
        handler_resolver
        orchestration_controller
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/model/backfill_scanner_remediation.py": _tests("""
        agent_config_checks
        auto_emitter_pass
        backfill_scanner_remediation
        check_target_specificity
        detect_public_repo
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/runtime/budget_watchdog.py": _tests("""
        active_tool_calls
        agent_lifecycle
        agent_logger
        agent_logger_branches
        agent_logger_cov
        agent_logger_run_scope
        aggregate_run_issues
        budget_watchdog
        check_target_specificity
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_issues_pipeline
        run_path_guard
        stride_attempt_writer
        stride_outputs
        terminate_run
        verify_abuse_cases
        refusal_aware_stride
    """),
    "scripts/contexts/build_abuse_case_contexts.py": _tests("""
        build_abuse_case_contexts
        check_target_specificity
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/contexts/build_architecture_analysis_context.py": _tests("""
        aggregate_run_issues
        validate_assessment_architecture review_multi_repo_connections
        build_trust_boundary_assessment_input
        finalize_component_inventory
        fragment_invariant_parity
        build_architecture_analysis_context
        check_target_specificity
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
        topology_workloads
    """),
    "scripts/contexts/build_cross_repo_register.py": _tests("""
        build_cross_repo_register
        build_threat_modeling_context
        check_target_specificity
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        single_repo_no_cross_repo_regression
        stride_outputs
    """),
    "scripts/model/build_posture_verdict.py": _tests("""
        actor_presentation
        build_posture_verdict
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
        threat_fixture
    """),
    "scripts/contexts/build_requirements_contexts.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_trace
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/orchestrator/build_stride_dispatch_manifest.py": _tests("""
        foreign_manifest_shapes
        validate_assessment_architecture review_multi_repo_connections
        topology_workloads
        build_architecture_analysis_context
        build_trust_boundary_assessment_input
        check_target_specificity
        dispatch_manifest
        finalize_component_inventory
        fragment_invariant_parity
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_defect_fixes_2026_07_24
        run_path_guard
        stage1_coverage_recovery_2026_07_20
        stage1_coverage_recovery_2026_08_02
        stride_outputs
    """),
    "scripts/contexts/build_stride_evidence_bundles.py": _tests("""
        build_stride_evidence_bundles
        check_target_specificity
        dispatch_manifest
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
        validate_intermediate
    """),
    "scripts/contexts/build_threat_modeling_context.py": _tests("""
        build_threat_model_yaml
        build_threat_modeling_context
        check_target_specificity
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
        validate_intermediate
    """),
    "scripts/contexts/build_trust_boundary_assessment_input.py": _tests(
        """
        build_trust_boundary_assessment_input
        check_target_specificity
        discover_identity_providers
        fragment_invariant_parity
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
        multi_repo_boundaries
        multi_repo_builder
        multi_repo_controller
        multi_repo_exports
        assessment_declarations
    """
    ),
    "schemas/trust-boundary-assessment-input.schema.json": _tests(
        """
        figure1_security
        fragment_invariant_parity
        orchestration_controller
        schema_integrity
        validate_fragment
        build_trust_boundary_assessment_input
        check_target_specificity
        prepare_trust_boundary_context
        requirements_verification
        schemas
        stride_outputs
        multi_repo_builder
        multi_repo_exports
    """
    ),
    "scripts/repairs/build_verify_diff.py": _tests("""
        build_verify_diff
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/contexts/business_context_preview.py": _tests("""
        business_context_preview
        check_target_specificity
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/canonicalize_component_id.py": _tests("""
        canonicalize_component_id
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/validators/check_fragment_registry.py": _tests("""
        check_fragment_registry
        check_target_specificity
        fragment_registry
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/check_permissions.py": _tests("""
        check_target_specificity
        context_routing
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/validators/check_reference_format.py": _tests("""
        check_target_specificity
        e2e_pipeline
        gate_preconditions
        qa_checks
        qa_checks_cov_band1
        qa_checks_cov_band2
        qa_checks_cov_band4
        reference_format
        render_integrity
        repair_self_verification
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/runtime/check_skill_enabled.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/check_release_meta.py": _tests("""
        check_release_meta
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/check_specs.py": _tests("""
        check_specs
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        run_tests
        stride_outputs
    """),
    "scripts/runtime/check_state.py": _tests("""
        check_state
        check_state_coverage
        check_state_hung_aborted
        check_target_specificity
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
        threat_model_health
    """),
    "scripts/check_target_specificity.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/analyzers/classify_component.py": _tests("""
        check_target_specificity
        classify_component
        dispatch_manifest
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stage1_coverage_recovery_2026_07_20
        stage1_coverage_recovery_2026_08_02
        stride_dispatch_waves
        stride_outputs
        refusal_aware_stride
    """),
    "scripts/runtime/completion_relay.py": _tests("""
        active_tool_calls
        agent_logger
        agent_logger_branches
        agent_logger_cov
        agent_logger_run_scope
        check_target_specificity
        completion_relay
        gate_preconditions
        render_completion_summary
        render_completion_summary_config
        render_completion_summary_verdict
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/contexts/context_routing.py": _tests("""
        build_abuse_case_contexts
        build_architecture_analysis_context
        build_post_stride_contexts
        check_target_specificity
        context_routing
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
        refusal_aware_stride
    """),
    "scripts/runtime/context_window_report.py": _tests("""
        check_target_specificity
        context_window_report
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/runtime/cost_running_total.py": _tests("""
        check_target_specificity
        cost_running_total
        gate_preconditions
        model_release_pricing
        persist_run_baseline
        render_completion_summary
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/runtime/cutoff_cause.py": _tests("""
        active_tool_calls
        agent_logger
        agent_logger_branches
        check_target_specificity
        cutoff_cause
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
        terminate_run
    """),
    "scripts/analyzers/database_privilege_separation.py": _tests("""
        check_target_specificity
        database_privilege_separation
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
        assessment_posture
    """),
    "scripts/analyzers/detect_impl_strategy.py": _tests("""
        check_target_specificity
        detect_impl_strategy
        foreign_manifest_shapes
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
        weakness_signals
    """),
    "scripts/analyzers/detect_open_registration.py": _tests("""
        actor_attribution
        actor_presentation
        analysis_version_upgrade
        auto_emitter_pass
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        compose_threat_model_cov3
        detect_open_registration
        detect_public_repo
        e2e_pipeline
        enforcement_mutations
        export_html
        export_pdf
        figure1_detail
        figure1_dfd
        figure1_layout_harness
        figure1_svg
        figure2_svg
        gate_preconditions
        orchestration_controller
        p1_renderer_correctness
        pregenerate_fragments
        qa_checks
        reference_format
        render_abuse_cases
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        resolve_actors
        run_path_guard
        stride_outputs
        threat_fixture
        figure1b_compose
    """),
    "scripts/analyzers/detect_public_repo.py": _tests("""
        auto_emitter_pass
        check_target_specificity
        detect_public_repo
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/runtime/diagnostic_bundle.py": _tests("""
        script_layout
        check_target_specificity
        diagnostic_bundle
        gate_preconditions
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/analyzers/discover_identity_providers.py": _tests("""
        validate_assessment_architecture review_multi_repo_connections
        check_target_specificity
        discover_identity_providers
        embedded_store_access
        flow_route_auth
        fragment_invariant_parity
        gate_preconditions
        orchestration_controller
        reconcile_role_access
        requirements_verification
        run_path_guard
        stride_outputs
        validate_fragment
    """),
    "scripts/analyzers/embedded_store_access.py": _tests("""
        multi_repo_assessment
        multi_repo_controller
        check_target_specificity
        discover_identity_providers
        embedded_store_access
        flow_route_auth
        fragment_invariant_parity
        gate_preconditions
        orchestration_controller
        reconcile_role_access
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/emit_auth_coverage.py": _tests("""
        auto_emitter_pass
        check_target_specificity
        detect_public_repo
        emit_auth_coverage
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/emit_clean_finding_titles.py": _tests("""
        actor_presentation
        auto_emitter_pass
        build_threat_model_yaml
        check_target_specificity
        detect_public_repo
        emit_clean_finding_titles
        gate_preconditions
        merge_threats
        orchestration_controller
        promote_verified_abuse_cases
        requirements_verification
        run_path_guard
        severity_policy
        stride_outputs
        threat_fixture
        validate_evidence_lines
        architect_review
        architect_review_runtime
        build_architect_context
    """),
    "scripts/model/emit_config_scan_mitigations.py": _tests("""
        agent_config_checks
        auto_emitter_pass
        check_target_specificity
        critical_findings_sync
        detect_public_repo
        emit_config_scan_mitigations
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/emit_dep_update_activity.py": _tests("""
        check_target_specificity
        emit_dep_update_activity
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
        assessment_posture
    """),
    "scripts/model/emit_finding_fix_mitigations.py": _tests("""
        architect_review
        auto_emitter_pass
        check_target_specificity
        critical_findings_sync
        detect_public_repo
        emit_finding_fix_mitigations
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/emit_general_mitigation_titles.py": _tests("""
        auto_emitter_pass
        check_target_specificity
        detect_public_repo
        emit_general_mitigation_titles
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
        architect_review_runtime
    """),
    "scripts/model/emit_known_bad_libs.py": _tests("""
        check_target_specificity
        emit_known_bad_libs
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
        assessment_posture
    """),
    "scripts/model/emit_meta_findings.py": _tests("""
        auto_emitter_pass
        check_target_specificity
        detect_public_repo
        emit_meta_findings
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/emit_requirement_trace_to_model.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_catalog_predicate
        requirements_trace
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/emit_review_mitigations.py": _tests("""
        evidence_follow_up
        architect_review
        auto_emitter_pass
        check_target_specificity
        critical_findings_sync
        detect_public_repo
        emit_review_mitigations
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/emit_sca_practice.py": _tests("""
        check_target_specificity
        emit_sca_practice
        foreign_manifest_shapes
        gate_preconditions
        requirements_verification
        run_defect_fixes_2026_07_24
        run_path_guard
        scanner_review_regressions
        stride_outputs
        assessment_posture
    """),
    "scripts/model/emit_severity_rationale.py": _tests("""
        auto_emitter_pass
        check_target_specificity
        detect_public_repo
        emit_severity_rationale
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        severity_policy
        stride_outputs
        triage_compute_ranking
    """),
    "scripts/model/emit_threat_vektors.py": _tests("""
        actor_attribution
        auto_emitter_pass
        check_target_specificity
        detect_public_repo
        emit_threat_vektors
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/emit_verdict_to_model.py": _tests("""
        check_target_specificity
        compose_threat_model
        emit_verdict_to_model
        enrichment_pass
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/enforce_control_taxonomy.py": _tests("""
        auto_emitter_pass
        check_target_specificity
        detect_public_repo
        enforce_control_taxonomy
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_defect_fixes_2026_07_24
        run_path_guard
        stride_outputs
    """),
    "scripts/model/enforce_yaml_invariants.py": _tests("""
        check_target_specificity
        enforce_yaml_invariants
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/enrich_asset_links.py": _tests("""
        auto_emitter_pass
        check_target_specificity
        detect_public_repo
        enrich_asset_links
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/enrichment_pass.py": _tests("""
        agent_config_checks
        assert_completeness
        auto_emitter_pass
        check_target_specificity
        detect_public_repo
        emit_general_mitigation_titles
        emit_verdict_to_model
        enrichment_pass
        gate_preconditions
        orchestration_controller
        reclassify_components
        redact_known_secrets
        render_abuse_cases
        requirements_trace
        requirements_verification
        run_path_guard
        severity_policy
        stride_outputs
        triage_compute_ranking
        architect_review_runtime
    """),
    "scripts/runtime/ensure_output_gitignore.py": _tests("""
        check_target_specificity
        ensure_output_gitignore
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/validators/eval_threat_model.py": _tests("""
        portable_model_readers
        check_target_specificity
        eval_threat_model
        gate_preconditions
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/validators/ground_truth_recall.py": _tests("""
        check_target_specificity
        ground_truth_recall
    """),
    "scripts/runtime/event_log.py": _tests("""
        render_completion_summary
        architect_review_runtime
        acquire_lock_heartbeat
        active_tool_calls
        actor_attribution
        agent_lifecycle
        agent_logger
        agent_logger_branches
        agent_logger_cov
        agent_logger_run_scope
        aggregate_run_issues
        auto_emitter_pass
        check_target_specificity
        completion_relay
        context_routing
        cutoff_cause
        enforce_control_taxonomy
        enforce_yaml_invariants
        event_log
        flow_route_auth
        gate_preconditions
        guard_evidence_verification
        integration
        log_agent_end
        log_event
        log_shape_contract
        measure_run
        model_release_pricing
        orchestration_controller
        reconcile_role_access
        requirements_verification
        run_diagnostics_recovery_2026_07_20
        run_path_guard
        runtime_cleanup
        stride_attempt_writer
        stride_dispatch_waves
        stride_outputs
        terminate_run
        verify_run_costs
        write_stride_progress
        refusal_aware_stride
    """),
    "scripts/runtime/extract_report_section.py": _tests("""
        check_target_specificity
        extract_report_section
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/requirements/catalog_formats.py": _tests("""
        catalog_formats
        several_catalogs
        fetch_requirements
        requirements_verification
    """),
    "scripts/requirements/fetch_requirements.py": _tests("""
        catalog_formats
        several_catalogs
        check_target_specificity
        fetch_requirements
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/renderers/figure1_detail.py": _tests("""
        actor_presentation
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov2
        e2e_pipeline
        export_html
        export_pdf
        figure1_detail
        figure1_dfd
        gate_preconditions
        p1_renderer_correctness
        requirements_verification
        run_path_guard
        stride_outputs
        threat_fixture
        figure1b_compose
    """),
    "scripts/renderers/figure1_harness.py": _tests("""
        check_target_specificity
        figure1_layout_harness
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/renderers/figure1_security.py": _tests("""
        validate_assessment_architecture review_multi_repo_connections
        architect_review_runtime
        actor_presentation
        analysis_version_upgrade
        build_threat_model_yaml
        build_trust_boundary_assessment_input
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov2
        discover_identity_providers
        e2e_pipeline
        embedded_store_access
        enforcement_mutations
        export_html
        export_pdf
        figure1_detail
        figure1_dfd
        figure1_security
        flow_route_auth
        fragment_invariant_parity
        gate_preconditions
        new_schemas
        orchestration_controller
        p1_renderer_correctness
        reconcile_privileged_roles
        reconcile_role_access
        reference_format
        render_abuse_cases
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        run_path_guard
        severity_policy
        stride_outputs
        threat_fixture
        validate_fragment
        validate_intermediate
        figure1b_compose
    """),
    "scripts/renderers/figure1_svg.py": _tests("""
        check_target_specificity
        compose_threat_model
        e2e_pipeline
        figure1_svg
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
        threat_fixture
    """),
    "scripts/validators/guard_evidence_verification.py": _tests("""
        auto_emitter_pass
        check_target_specificity
        detect_public_repo
        gate_preconditions
        guard_evidence_verification
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/runtime/headless_usage.py": _tests("""
        check_target_specificity
        gate_preconditions
        headless_usage
        measure_run
        persist_run_baseline
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/runtime/hook_payload.py": _tests("""
        active_tool_calls
        agent_lifecycle
        agent_logger
        agent_logger_branches
        agent_logger_checkpoint_abort
        agent_logger_cov
        agent_logger_run_scope
        check_target_specificity
        completion_relay
        dispatch_model_and_diagnostics
        gate_preconditions
        integration
        orchestration_controller
        requirements_verification
        run_defect_fixes_2026_07_24
        run_diagnostics_recovery_2026_07_20
        run_path_guard
        stage1_coverage_recovery_2026_08_02
        stride_outputs
        terminate_run
        refusal_aware_stride
    """),
    "scripts/model/hydrate_mitigation_details.py": _tests("""
        agent_config_checks
        auto_emitter_pass
        check_target_specificity
        detect_public_repo
        gate_preconditions
        hydrate_mitigation_details
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
        architect_review
        architect_review_runtime
    """),
    "scripts/contexts/load_related_repos.py": _tests("""
        build_threat_modeling_context
        check_target_specificity
        gate_preconditions
        load_related_repos
        orchestration_controller
        requirements_verification
        run_path_guard
        single_repo_no_cross_repo_regression
        stride_outputs
    """),
    "scripts/runtime/log_agent_end.py": _tests("""
        check_target_specificity
        gate_preconditions
        log_agent_end
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/runtime/log_event.py": _tests("""
        agent_logger
        agent_logger_cov
        check_target_specificity
        gate_preconditions
        log_event
        refusal_aware_stride
        requirements_verification
        run_path_guard
        stride_attempt_writer
        stride_outputs
        write_stride_progress
    """),
    "scripts/runtime/measure_run.py": _tests("""
        check_target_specificity
        gate_preconditions
        measure_run
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/merge_threats.py": _tests(
        """
        code_proof
        evidence_follow_up
        injection_paths
        injection_depth
        assessment_scanner_findings
        multi_repo_controller
        run_invariants
        actor_attribution
        agent_config_checks
        arch_coverage_bridge
        authz_confirm
        build_threat_model_yaml
        check_target_specificity
        config_iac_checks
        credential_lifecycle_checks
        crypto_path_xxe_checks
        detect_impl_strategy
        gate_preconditions
        merge_threats
        orchestration_controller
        promote_verified_abuse_cases
        requirements_verification
        run_path_guard
        severity_policy
        source_auth_scanner
        stride_attempt_writer
        stride_dispatch_waves
        stride_outputs
        threat_fixture
        validate_evidence_lines
        weakness_signals
        architect_review
        architect_review_runtime
        build_architect_context
        refusal_aware_stride
        run_diagnostics_recovery_2026_07_20
        stage1_coverage_recovery_2026_07_20
        stage1_coverage_recovery_2026_08_02
        write_stride_progress
        multi_repo_builder
        multi_repo_exports
    """
    ),
    "scripts/runtime/model_lineup.py": _tests("""
        check_target_specificity
        gate_preconditions
        model_lineup
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/normalize_security_architecture.py": _tests("""
        analysis_version_upgrade
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov2
        e2e_pipeline
        enforcement_mutations
        gate_preconditions
        normalize_security_architecture
        p1_renderer_correctness
        reference_format
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        run_path_guard
        stride_outputs
        threat_fixture
    """),
    "scripts/analyzers/injection_flow.py": _tests("injection_paths injection_depth multi_repo_analysis"),
    "scripts/analyzers/injection_source.py": _tests("""
        injection_paths
        scanner_review_regressions
        source_auth_scanner
    """),
    "scripts/shared/_injection.py": _tests("""
        injection_paths
        threat_fixture
        injection_depth
        case_analysis
        compose_threat_model
        export_sarif
        multi_repo_analysis
        multi_repo_builder
        severity_policy
        source_auth_scanner
        triage_compute_ranking
        validate_intermediate
    """),
    "scripts/analyzers/php_flow.py": _tests("""
        crypto_path_xxe_checks
        php_flow
        scanner_review_regressions
        source_auth_scanner
    """),
    "scripts/analyzers/perimeter_patterns.py": _tests("""
        apply_prose_fixes
        apply_prose_fixes_coverage
        auto_emitter_pass
        check_target_specificity
        dispatch_manifest
        e2e_pipeline
        fragment_invariant_parity
        gate_preconditions
        prepare_trust_boundary_context
        qa_checks
        qa_checks_cov_band1
        qa_checks_cov_band2
        qa_checks_cov_band4
        requirements_verification
        run_path_guard
        sanitize_perimeter_claims
        stride_outputs
    """),
    "scripts/model/persist_run_baseline.py": _tests("""
        check_target_specificity
        gate_preconditions
        persist_run_baseline
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/runtime/phase_budgets.py": _tests("""
        script_layout
        stride_attempt_writer
        topology_workloads
        architect_review_runtime
        acquire_lock_heartbeat
        active_tool_calls
        actor_attribution
        agent_config_checks
        agent_lifecycle
        agent_logger
        agent_logger_branches
        agent_logger_cov
        agent_logger_run_scope
        aggregate_run_issues
        budget_watchdog
        check_state
        check_state_coverage
        check_state_hung_aborted
        check_target_specificity
        completion_relay
        context_routing
        discover_identity_providers
        dispatch_model_and_diagnostics
        embedded_store_access
        flow_route_auth
        fragment_invariant_parity
        gate_preconditions
        log_shape_contract
        orchestration_controller
        p1_renderer_correctness
        phase_budgets
        reconcile_role_access
        render_completion_summary
        render_completion_summary_config
        render_completion_summary_verdict
        render_integrity
        requirements_verification
        run_diagnostics_recovery_2026_07_20
        run_issues_pipeline
        run_ownership
        run_path_guard
        runtime_doc_cli_contract
        stage1_context_edge_inventory
        stage1_coverage_recovery_2026_07_20
        stride_outputs
        team_questions
        terminate_run
        threat_model_health
        watch_run
        runtime_cleanup
    """),
    "scripts/validators/preflight_untrusted.py": _tests("""
        check_target_specificity
        gate_preconditions
        preflight_untrusted
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/contexts/prepare_trust_boundary_context.py": _tests("""
        architect_review_runtime
        actor_attribution
        actor_presentation
        build_threat_model_yaml
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov2
        dispatch_manifest
        export_sarif
        export_threat_dragon
        figure1_detail
        figure1_dfd
        figure1_svg
        fragment_invariant_parity
        gate_preconditions
        merge_threats
        orchestration_controller
        prepare_trust_boundary_context
        reclassify_components
        render_completion_summary
        requirements_verification
        run_path_guard
        severity_policy
        stride_attempt_writer
        stride_dispatch_waves
        stride_outputs
        threat_fixture
        triage_compute_ranking
        weakness_signals
    """),
    "scripts/model/promote_verified_abuse_cases.py": _tests("""
        code_proof
        evidence_follow_up
        injection_paths
        injection_depth
        check_target_specificity
        gate_preconditions
        promote_verified_abuse_cases
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/validators/qa_arch_coverage.py": _tests("""
        check_target_specificity
        gate_preconditions
        qa_arch_coverage
        qa_arch_coverage_coverage
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/validators/qa_checks.py": _tests("""
        actor_presentation
        analysis_version_upgrade
        check_fragment_registry
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov2
        e2e_pipeline
        enforcement_mutations
        figure_details
        final_render_guards
        fragment_registry
        gate_preconditions
        mermaid_validator
        normalize_security_architecture
        p1_renderer_correctness
        p2_structural_determinism
        p4_cross_reference_coverage
        pregenerate_fragments
        qa_checks
        qa_checks_cov_band1
        qa_checks_cov_band2
        qa_checks_cov_band3
        qa_checks_cov_band4
        reference_format
        render_integrity
        render_properties
        repair_self_verification
        requirements_mapping
        requirements_verification
        run_path_guard
        safe_cond
        stride_outputs
        threat_fixture
    """),
    "scripts/model/query_threat_model.py": _tests("""
        portable_model_readers
        check_target_specificity
        gate_preconditions
        query_threat_model
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/model/reclassify_components.py": _tests("""
        validate_assessment_architecture review_multi_repo_connections serving_units
        run_invariants
        topology_workloads
        architect_review_runtime
        actor_attribution
        auto_emitter_pass
        build_architecture_analysis_context
        build_stride_evidence_bundles
        build_trust_boundary_assessment_input
        check_target_specificity
        detect_public_repo
        discover_identity_providers
        dispatch_manifest
        embedded_store_access
        figure1_security
        finalize_component_inventory
        fragment_invariant_parity
        gate_preconditions
        orchestration_controller
        prepare_trust_boundary_context
        promote_verified_abuse_cases
        reclassify_components
        reconcile_privileged_roles
        render_abuse_cases
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stage1_coverage_recovery_2026_07_20
        stride_outputs
        threat_fixture
        validate_fragment
        validate_intermediate
        assessment_scanner_findings
    """),
    "scripts/analyzers/egress_clients.py": _tests("""
        egress_clients
        build_architecture_analysis_context
        orchestration_controller
    """),
    "scripts/analyzers/recon_patterns.py": _tests("""
        foreign_manifest_shapes
        validate_assessment_architecture review_multi_repo_connections
        check_target_specificity
        discover_identity_providers
        embedded_store_access
        flow_route_auth
        fragment_invariant_parity
        gate_preconditions
        orchestration_controller
        recon_patterns
        reconcile_role_access
        requirements_verification
        run_path_guard
        stride_outputs
        validate_fragment
    """),
    "scripts/validators/redact_known_secrets.py": _tests("""
        check_target_specificity
        enrichment_pass
        gate_preconditions
        redact_known_secrets
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/renderers/render_changelog_audit.py": _tests("""
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov2
        gate_preconditions
        render_changelog_audit
        requirements_verification
        run_path_guard
        stride_outputs
        threat_fixture
        runtime_cleanup
    """),
    "scripts/renderers/render_pentest_tasks.py": _tests("""
        portable_model_readers
        render_completion_summary
        authnz_review_skill
        check_target_specificity
        e2e_pipeline
        export_threat_model_skill
        gate_preconditions
        pentest_tasks
        render_pentest_tasks
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/renderers/render_requirements_banner.py": _tests("""
        check_target_specificity
        gate_preconditions
        render_requirements_banner
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/renderers/render_review_report.py": _tests("""
        check_target_specificity
        gate_preconditions
        render_review_report
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/renderers/render_run_diagnosis.py": _tests("""
        check_target_specificity
        gate_preconditions
        render_run_diagnosis
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/renderers/render_threat_model.py": _tests("""
        check_target_specificity
        gate_preconditions
        render_threat_model
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/analyzers/repo_profile.py": _tests("""
        validate_assessment_architecture review_multi_repo_connections
        topology_workloads
        build_trust_boundary_assessment_input
        check_target_specificity
        finalize_component_inventory
        fragment_invariant_parity
        gate_preconditions
        repo_profile
        repo_scan
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/runtime/assessment_console.py": _tests("assessment_console"),
    "scripts/runtime/live_run_holder.py": _tests("live_run_holder"),
    "scripts/runtime/report_plugin_issue.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/requirements/requirements_gate.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_gate
        requirements_report
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/requirements/requirements_hook.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/requirements/requirements_report.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_report
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/requirements/requirements_state.py": _tests("""
        build_threat_model_yaml
        check_target_specificity
        fetch_requirements
        gate_preconditions
        harvest_requirements
        orchestration_controller
        requirements_source_resolution
        requirements_state
        requirements_trace
        requirements_verification
        requirements_yaml
        run_path_guard
        stride_outputs
        threat_fixture
    """),
    "scripts/requirements/requirements_trace.py": _tests("""
        script_layout
        architect_review_runtime
        actor_presentation
        analysis_version_upgrade
        build_threat_model_yaml
        check_target_specificity
        compose_depth_scoped_crossrefs
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        compose_threat_model_cov3
        e2e_pipeline
        emit_verdict_to_model
        enforcement_mutations
        figure1_dfd
        figure1_layout_harness
        figure2_svg
        figure_details
        fragment_authoring_fidelity
        gate_preconditions
        ms_input_digest
        p1_renderer_correctness
        p3_behavior_tuning
        p4_cross_reference_coverage
        qa_checks
        qa_checks_cov_band1
        qa_checks_cov_band2
        qa_checks_cov_band4
        reference_format
        render_integrity
        render_properties
        requirements_mapping
        requirements_trace
        requirements_verification
        run_path_guard
        run_statistics_appendix
        runtime_doc_cli_contract
        safe_cond
        severity_rollup
        stride_outputs
        taxonomy_coverage
        team_questions
        threat_fixture
        figure1b_compose
    """),
    "scripts/model/reserve_ids.py": _tests("""
        check_target_specificity
        fragment_invariant_parity
        gate_preconditions
        prepare_trust_boundary_context
        requirements_verification
        reserve_ids
        run_path_guard
        stride_outputs
    """),
    "scripts/model/abuse_case_hypothesis.py": _tests("""
        portable_model_readers
        abuse_case_hypothesis
        analyst_cli
    """),
    "scripts/model/resolve_abuse_cases.py": _tests("""
        abuse_case_hypothesis
        build_abuse_case_contexts
        business_abuse_cases
        check_target_specificity
        compose_threat_model_cov2
        gate_preconditions
        match_abuse_cases
        org_profile_schema
        render_abuse_cases
        render_integrity
        requirements_verification
        resolve_abuse_cases
        run_path_guard
        stride_outputs
    """),
    "scripts/model/resolve_actors.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_verification
        resolve_actors
        run_path_guard
        stride_outputs
        assessment_posture
    """),
    "scripts/runtime/resolve_config.py": _tests("""
        portable_model_readers
        multi_repo_config multi_repo_controller
        architect_review_runtime
        agent_config_checks
        agent_logger_cov
        check_target_specificity
        compose_threat_model
        dispatch_manifest
        finalize_component_inventory
        gate_preconditions
        haiku_routing_per_depth
        model_lineup
        orchestration_controller
        p3_behavior_tuning
        prepare_trust_boundary_context
        reasoning_model_resolution
        requirements_verification
        resolve_config
        resolve_config_org_profile
        resolve_config_slug
        run_path_guard
        stride_outputs
        stride_quick_profile
    """),
    "scripts/runtime/resolve_org_profile.py": _tests("""
        analyst_controller
        authnz_review_skill
        check_target_specificity
        gate_preconditions
        orchestration_controller
        requirements_verification
        resolve_config
        resolve_config_org_profile
        resolve_config_slug
        resolve_org_profile
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/requirements/resolve_requirements_source.py": _tests("""
        check_target_specificity
        fetch_requirements
        gate_preconditions
        orchestration_controller
        requirements_source_resolution
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/repairs/restore_preserved_sections.py": _tests("""
        check_target_specificity
        compose_threat_model
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
        threat_fixture
    """),
    "scripts/validators/review_threat_model.py": _tests("""
        portable_model_readers
        check_target_specificity
        gate_preconditions
        requirements_verification
        review_threat_model
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
    """),
    "scripts/analyzers/spring_security.py": _tests("""
        declared_routes
        spring_security
        spring_flows
        route_inventory
        flow_route_auth
        multi_repo_assessment
    """),
    "scripts/analyzers/egress_flows.py": _tests("""
        egress_flows
        multi_repo_controller
        check_target_specificity
    """),
    "scripts/analyzers/iac_surface.py": _tests("""
        agent_config_checks
        assessment_scanner_findings
        check_target_specificity
    """),
    "scripts/contexts/analyst_documents.py": _tests("""
        analyst_documents
        analyzer_distribution
        check_target_specificity
    """),
    "scripts/contexts/case_analysis.py": _tests("""
        case_analysis
        case_postchecks
        check_target_specificity
    """),
    "scripts/model/case_candidates.py": _tests("""
        php_routes
        case_candidates
        case_fixtures
        case_postchecks
        assessment_scanner_findings
        verification_budget
        source_usage
        source_usage_delegated
        test_case_catalog
        check_target_specificity
    """),
    "scripts/model/case_outcomes.py": _tests("""
        injection_depth
        threat_fixture
        case_outcomes
        case_postchecks
        case_candidates
        case_analysis
        assessment_scanner_findings
        source_usage
        source_usage_delegated
        check_target_specificity
    """),
    "scripts/model/case_postchecks.py": _tests("""
        case_postchecks
        case_analysis
        case_candidates
        case_outcomes
        check_target_specificity
    """),
    "scripts/orchestrator/assessment_test_cases.py": _tests("""
        injection_depth
        case_candidates
        case_outcomes
        case_analysis
        console_cost_display
        multi_repo_controller
        test_case_catalog
        verification_budget
        check_target_specificity
    """),
    "scripts/renderers/boundary_conditions.py": _tests("""
        threat_fixture
        boundary_conditions
        compose_threat_model
        check_target_specificity
    """),
    "scripts/renderers/compact_tables.py": _tests("""
        threat_fixture
        compact_tables
        compose_threat_model
        check_target_specificity
    """),
    "scripts/renderers/report_markup.py": _tests("""
        threat_fixture
        report_markup
        figure_theme
        compose_threat_model
        check_target_specificity
    """),
    "scripts/renderers/mermaid_svg.py": _tests("""
        mermaid_svg
        export_html
        public_export_cli
    """),
    "scripts/runtime/assessment_diagnostics.py": _tests("""
        assessment_diagnostics
        failure_debug
        assessment_jobs
        assessment_host
        codex_cli
        analyzer_distribution
        check_target_specificity
    """),
    "scripts/runtime/failure_debug.py": _tests("""
        failure_debug
        assessment_diagnostics
        assessment_jobs
        multi_repo_controller
        check_target_specificity
    """),
    "scripts/runtime/engine_meta.py": _tests("""
        resolve_config
        triage_compute_ranking
        check_target_specificity
    """),
    "scripts/runtime/interactive_budget.py": _tests("""
        interactive_budget
        assessment_state
        assess_depth_prompt
        check_target_specificity
    """),
    "scripts/runtime/plain_directory.py": _tests("""
        plain_directory
        check_target_specificity
    """),
    "scripts/runtime/source_preflight.py": _tests("""
        result_robustness
        startup_preflight
        requirements_audit_cli
        authnz_review_cli
        check_target_specificity
    """),
    "scripts/shared/profile_metadata.py": _tests("""
        threat_fixture
        profiles
        check_target_specificity
    """),
    "scripts/renderers/role_names.py": _tests("""
        role_names
        figure1_dfd
        figure1_detail
        export_threat_dragon
        pregenerate_fragments
        compose_threat_model
    """),
    "scripts/model/emit_role_names.py": _tests("""
        role_names
        auto_emitter_pass
    """),
    "scripts/analyzers/spring_flows.py": _tests("""
        spring_flows
        spring_security
        multi_repo_controller
        figure1_security
    """),
    "scripts/analyzers/route_inventory.py": _tests("""
        declared_routes
        graphql_operations
        connexion_routes
        php_routes
        ruby_routes
        spring_security
        spring_flows
        authentication_uncertainty
        assessment_scanner_findings
        actor_attribution
        arch_coverage_bridge
        architecture_coverage_checks
        check_target_specificity
        flow_route_auth
        gate_preconditions
        handler_resolver
        multi_repo_boundaries
        orchestration_controller
        repo_scan
        requirements_verification
        route_inventory
        run_path_guard
        runtime_doc_cli_contract
        scanner_review_regressions
        security_score
        stride_outputs
        threat_fixture
        assessment_posture
        source_usage
        source_usage_delegated
    """),
    "scripts/analyzers/js_source.py": _tests("""
        declared_routes
        route_inventory
    """),
    "scripts/analyzers/nest_routes.py": _tests("""
        declared_routes
        route_inventory
    """),
    "scripts/analyzers/next_routes.py": _tests("""
        declared_routes
        route_inventory
    """),
    "scripts/analyzers/fastify_routes.py": _tests("""
        declared_routes
        route_inventory
    """),
    "scripts/analyzers/aspnet_routes.py": _tests("""
        declared_routes
        route_inventory
    """),
    "scripts/analyzers/django_routes.py": _tests("""
        declared_routes
        route_inventory
        connexion_routes
    """),
    "scripts/analyzers/spring_declared.py": _tests("""
        declared_routes
        route_inventory
        spring_security
    """),
    "scripts/analyzers/handler_span.py": _tests("""
        declared_routes
        route_inventory
        authz_confirm
        case_candidates
        tech_stack
    """),
    "scripts/analyzers/php_pages.py": _tests("""
        php_routes
    """),
    "scripts/analyzers/php_routes.py": _tests("""
        foreign_manifest_shapes
        php_routes
    """),
    "scripts/analyzers/php_source.py": _tests("""
        php_routes
    """),
    "scripts/analyzers/ruby_routes.py": _tests("""
        ruby_routes
    """),
    "scripts/analyzers/ruby_source.py": _tests("""
        ruby_routes
    """),
    "scripts/analyzers/graphql_js.py": _tests("""
        graphql_operations
        route_inventory
    """),
    "scripts/analyzers/graphql_operations.py": _tests("""
        graphql_operations
        route_inventory
    """),
    "scripts/analyzers/graphql_python.py": _tests("""
        graphql_operations
        route_inventory
    """),
    "scripts/analyzers/graphql_sdl.py": _tests("""
        graphql_operations
        route_inventory
    """),
    "scripts/analyzers/source_handlers.py": _tests("""
        declared_routes
        finding_routes
        graphql_operations
        php_routes
        ruby_routes
        case_candidates
    """),
    "scripts/analyzers/source_route.py": _tests("""
        declared_routes
        php_routes
        ruby_routes
        route_inventory
        handler_resolver
        authz_confirm
    """),
    "scripts/analyzers/connexion_routes.py": _tests("""
        connexion_routes
        route_inventory
        handler_resolver
    """),
    "scripts/analyzers/openapi_spec.py": _tests("""
        connexion_routes
    """),
    "scripts/analyzers/rest_generators.py": _tests("""
        route_inventory
        case_candidates
        case_postchecks
    """),
    "scripts/analyzers/source_usage.py": _tests("""
        foreign_manifest_shapes
        source_usage
        source_usage_delegated
        route_inventory
        case_candidates
        case_postchecks
        handler_resolver
        authz_confirm
    """),
    "scripts/runtime/run_summary.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        run_summary
        stride_outputs
    """),
    "scripts/runtime/run_timing.py": _tests("""
        analysis_version_upgrade
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov2
        e2e_pipeline
        enforcement_mutations
        gate_preconditions
        p1_renderer_correctness
        persist_run_baseline
        reference_format
        render_completion_summary
        render_completion_summary_config
        render_completion_summary_verdict
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        run_path_guard
        run_timing
        stride_outputs
        threat_fixture
    """),
    "scripts/model/sanitize_perimeter_claims.py": _tests("""
        auto_emitter_pass
        check_target_specificity
        detect_public_repo
        dispatch_manifest
        fragment_invariant_parity
        gate_preconditions
        orchestration_controller
        prepare_trust_boundary_context
        requirements_verification
        run_path_guard
        sanitize_perimeter_claims
        stride_outputs
    """),
    "scripts/analyzers/scan_excludes.py": _tests("""
        multi_repo_scope multi_repo_assessment assessment_host multi_repo_discovery
        reconcile_multi_repo_architecture finding_state shared_paths multi_repo_builder
        multi_repo_figures multi_repo_exports
        abuse_case_hypothesis abuse_case_verdicts actor_attribution agent_config_checks analyst_cli
        assessment_context assessment_declarations assessment_jobs assessment_posture assessment_review
        assessment_scanner_findings assessment_sources assessment_stage2 assessment_state authnz_review_skill
        build_architecture_analysis_context build_threat_model_yaml build_trust_boundary_assessment_input
        business_abuse_cases compose_threat_model_cov2 config_iac_scanner config_scanner_wireup
        derive_abuse_cases egress_clients emit_sca_practice emit_threat_vektors enrichment_pass iac_resource_checks
        multi_repo_analysis multi_repo_boundaries multi_repo_controller portable_model_readers supply_chain_facts
        validate_evidence_lines
        validate_assessment_architecture review_multi_repo_connections
        arch_coverage_bridge
        architecture_coverage_checks
        build_abuse_case_contexts
        build_stride_evidence_bundles
        check_target_specificity
        discover_identity_providers
        embedded_store_access
        flow_route_auth
        fragment_invariant_parity
        gate_preconditions
        handler_resolver
        match_abuse_cases
        orchestration_controller
        recon_patterns
        reconcile_role_access
        redact_known_secrets
        repo_scan
        requirements_verification
        route_inventory
        run_defect_fixes_2026_07_24
        run_path_guard
        scan_excludes
        scanner_review_regressions
        security_relevance_filter
        security_score
        stride_outputs
        threat_fixture
        validate_fragment
        build_supply_chain_view
    """),
    "scripts/validators/run_invariants.py": _tests("""
        run_invariants
    """),
    "scripts/validators/secret_scan.py": _tests(
        """
        validate_assessment_architecture review_multi_repo_connections
        multi_repo_discovery
        multi_repo_scope
        assessment_host
        reconcile_multi_repo_architecture
        actor_presentation
        analysis_version_upgrade
        architect_review_runtime
        auto_emitter_pass
        build_analyst_snapshot
        build_architect_context
        build_threat_model_yaml
        build_threat_modeling_context
        business_context_preview
        calibrate_architect_review
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        detect_public_repo
        e2e_pipeline
        enforcement_mutations
        enrichment_pass
        gate_preconditions
        load_business_context
        orchestration_controller
        p1_renderer_correctness
        qa_checks_cov_band1
        qa_checks_cov_band2
        qa_checks_cov_band4
        redact_known_secrets
        reference_format
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        secret_scan
        stride_outputs
        threat_fixture
        multi_repo_builder
        multi_repo_exports
    """
    ),
    "scripts/analyzers/security_relevance_filter.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        security_relevance_filter
        stride_outputs
    """),
    "scripts/analyzers/security_steering.py": _tests("""
        check_target_specificity
        gate_preconditions
        integration
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/runtime/session_banner.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/runtime/skill_policy_gate.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/contexts/slice_actors.py": _tests("""
        check_target_specificity
        dispatch_manifest
        gate_preconditions
        requirements_verification
        run_path_guard
        slice_actors
        stride_outputs
    """),
    "scripts/contexts/slice_cross_repo_for_component.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        single_repo_no_cross_repo_regression
        slice_cross_repo_for_component
        stride_outputs
    """),
    "scripts/spec_guard.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/stamp_threat_model.py": _tests("""
        export_threat_model_skill
        check_target_specificity
        gate_preconditions
        orchestration_controller
        render_completion_summary
        requirements_verification
        run_path_guard
        stamp_threat_model
        stride_outputs
    """),
    "scripts/runtime/stride_outputs.py": _tests("""
        actor_attribution
        aggregate_run_issues
        build_threat_model_yaml
        check_target_specificity
        e2e_pipeline
        gate_preconditions
        merge_threats
        requirements_verification
        run_path_guard
        runtime_helper_batch
        severity_policy
        stride_outputs
        threat_fixture
        write_stride_progress
        actor_presentation
        architect_review_runtime
        refusal_aware_stride
    """),
    "scripts/runtime/terminate_run.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
        terminate_run
    """),
    "scripts/threat_fixture.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
        threat_fixture
    """),
    "scripts/model/threat_model_health.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
        threat_model_health
    """),
    "scripts/validators/triage_validate_ratings.py": _tests("""
        check_target_specificity
        gate_preconditions
        qa_checks
        requirements_verification
        run_path_guard
        stride_outputs
        triage_validate_ratings
    """),
    "scripts/validators/validate_config.py": _tests("""
        check_target_specificity
        gate_preconditions
        integration
        requirements_resolution
        requirements_verification
        run_path_guard
        stride_outputs
        validate_config
    """),
    "scripts/runtime/analyst_state.py": _tests("""
        analyst_controller
        analyst_isolation
        analyst_state
        build_analyst_snapshot
        check_target_specificity
        requirements_verification
    """),
    "scripts/contexts/build_analyst_snapshot.py": _tests("""
        abuse_case_hypothesis
        analyst_controller
        analyst_isolation
        build_analyst_snapshot
        check_target_specificity
        requirements_verification
        finding_state
        gate_preconditions
        shared_paths
        stride_outputs
    """),
    "scripts/contexts/resolve_analyst_catalog.py": _tests("""
        analyst_catalog
        analyst_controller
        check_target_specificity
        requirements_verification
        resolve_analyst_catalog
    """),
    "scripts/contexts/repository_links.py": _tests("""
        foreign_manifest_shapes
        repository_links
        repository_link_check
        multi_repo_assessment
    """),
    "scripts/runtime/model_secrets.py": _tests("""
        model_secrets
        provider_backends
        assessment_host
        analyst_host
        analyst_controller
        multi_repo_scope
        preflight_untrusted
        requirements_audit_cli
        authnz_review_cli
    """),
    "scripts/contexts/build_analyst_context.py": _tests("""
        portable_model_readers
        analyst_controller
        build_analyst_context
        check_target_specificity
        requirements_verification
    """),
    "scripts/validators/eval_analyst.py": _tests("""
        eval_analyst
        check_target_specificity
        requirements_verification
    """),
    "tests/fixtures/analyst-eval/cases.yaml": _tests("""
        eval_analyst
    """),
    "scripts/contexts/select_analyst_context.py": _tests("""
        analyst_controller
        select_analyst_context
        check_target_specificity
        requirements_verification
    """),
    "scripts/contexts/analyst_questions.py": _tests("""
        analyst_controller
        analyst_questions
        check_target_specificity
        requirements_verification
    """),
    "scripts/runtime/analyst_host.py": _tests("""
        multi_repo_discovery
        assessment_host
        controller_e2e
        analyst_controller
        analyst_host
        check_target_specificity
        requirements_verification
        analyst_cli
        finding_state
        gate_preconditions
        shared_paths
        stride_outputs
    """),
    "scripts/orchestrator/analyst_controller.py": _tests("""
        analyst_cli
        analyst_controller
        analyst_isolation
        check_target_specificity
        requirements_verification
        finding_state
        gate_preconditions
        shared_paths
        stride_outputs
    """),
    "scripts/renderers/render_analyst_report.py": _tests("""
        analyst_controller
        check_target_specificity
        render_analyst_report
        requirements_verification
        finding_state
        gate_preconditions
        shared_paths
        stride_outputs
    """),
    "scripts/appsec-analyst-cli": _tests("""
        abuse_case_hypothesis
        analyst_cli
        requirements_verification
    """),
    "skills/analyze-threats/SKILL.md": _tests("""
        org_profile_schema
        check_target_specificity
        lazy_phase_group_loading
        requirements_verification
        runtime_doc_cli_contract
    """),
    "skills/analyze-threats/HELP.txt": _tests("""
        check_target_specificity
        requirements_verification
    """),
    "skills/analyze-threats/references/analysis-contract.md": _tests("""
        analyst_controller
        analyst_host
        check_target_specificity
        lazy_phase_group_loading
        requirements_verification
    """),
    "schemas/analyst-catalog.schema.json": _tests("""
        analyst_catalog
        analyst_controller
        resolve_analyst_catalog
        schemas
    """),
    "schemas/analyst-methodology.schema.json": _tests("""
        analyst_catalog
        analyst_controller
        resolve_analyst_catalog
        schemas
    """),
    "agents/appsec-abuse-case-deriver.md": _tests("""
        orchestration_controller
        stage1_context_edge_inventory
    """),
    "scripts/model/derive_abuse_cases.py": _tests("""
        derive_abuse_cases
        orchestration_controller
    """),
    "schemas/abuse-case-deriver-context.schema.json": _tests("""
        context_routing
        derive_abuse_cases
        orchestration_controller
    """),
    "schemas/abuse-case-deriver-output.schema.json": _tests("""
        orchestration_controller
    """),
    "agents/appsec-abuse-case-verifier.md": _tests("""
        active_tool_calls
        aggregate_run_issues
        budget_watchdog
        completion_contract
        orchestration_controller
        stage1_context_edge_inventory
        thin_runtime_regressions_2026_07_20
    """),
    "schemas/abuse-case-verifier-context.schema.json": _tests("""
        build_abuse_case_contexts
        business_abuse_cases
        orchestration_controller
        schemas
    """),
    "schemas/abuse-cases.schema.yaml": _tests("""
        abuse_cases_schema
        build_abuse_case_contexts
        business_abuse_cases
        match_abuse_cases
        org_profile_schema
        render_abuse_cases
        resolve_abuse_cases
        schemas
    """),
    "schemas/abuse-case-limits.schema.json": _tests("""
        build_abuse_case_contexts
        match_abuse_cases
        resolve_abuse_cases
        schemas
    """),
    "data/abuse-case-limits.yaml": _tests("""
        build_abuse_case_contexts
        match_abuse_cases
        resolve_abuse_cases
    """),
    "data/abuse-cases/business.yaml": _tests("""
        business_abuse_cases
    """),
    "schemas/analyst-limits.schema.json": _tests("""
        analyst_catalog
        resolve_analyst_catalog
        schemas
    """),
    "schemas/analyst-context.schema.json": _tests("""
        analyst_controller
        analyst_host
        analyst_questions
        build_analyst_context
        render_analyst_report
        schemas
        validate_analyst
    """),
    "schemas/analyst-response.schema.json": _tests("""
        analyst_controller
        analyst_host
        analyst_questions
        build_analyst_context
        render_analyst_report
        schemas
        validate_analyst
        check_target_specificity
        requirements_verification
    """),
    "schemas/analyst-result.schema.json": _tests("""
        analyst_controller
        analyst_host
        analyst_questions
        build_analyst_context
        render_analyst_report
        schemas
        validate_analyst
        check_target_specificity
        requirements_verification
    """),
    "schemas/analyst-feature.schema.json": _tests("""
        analyst_controller
        analyst_host
        analyst_questions
        build_analyst_context
        render_analyst_report
        schemas
        validate_analyst
    """),
    "data/analyst-questions.yaml": _tests("""
        analyst_catalog
        analyst_controller
        build_analyst_context
        resolve_analyst_catalog
    """),
    "data/analyst-limits.yaml": _tests("""
        analyst_catalog
        analyst_controller
        build_analyst_context
        resolve_analyst_catalog
    """),
    "data/analyst-methods/threat-modeling-manifesto.yaml": _tests("""
        analyst_catalog
        analyst_controller
        build_analyst_context
        resolve_analyst_catalog
    """),
    "examples/analyst/payments-package.yaml": _tests("""
        analyst_catalog
        analyst_questions
    """),
    "examples/analyst/customer-export-feature.yaml": _tests("""
        analyst_catalog
        analyst_questions
    """),
    "examples/analyst/github-actions.yml": _tests("""
        analyst_cli
    """),
    "examples/analyst/gitlab-ci.yml": _tests("""
        analyst_cli
    """),
    "scripts/validators/validate_analyst.py": _tests("""
        analyst_controller
        analyst_isolation
        analyst_questions
        analyst_state
        build_analyst_context
        build_analyst_snapshot
        check_target_specificity
        render_analyst_report
        requirements_verification
        resolve_analyst_catalog
        validate_analyst
        analyst_cli
        finding_state
        gate_preconditions
        shared_paths
        stride_outputs
    """),
    "scripts/validators/validate_evidence_lines.py": _tests("""
        auto_emitter_pass
        check_target_specificity
        detect_public_repo
        gate_preconditions
        orchestration_controller
        reconcile_privileged_roles
        requirements_verification
        run_path_guard
        stride_outputs
        validate_evidence_lines
        architect_review_runtime
    """),
    "scripts/validators/validate_mitigation_quality.py": _tests("""
        agent_config_checks
        check_target_specificity
        gate_preconditions
        hydrate_mitigation_details
        requirements_verification
        run_path_guard
        stride_outputs
        validate_mitigation_quality
    """),
    "scripts/validators/validate_ms_compactness.py": _tests("""
        check_target_specificity
        gate_preconditions
        pregenerate_fragments
        requirements_verification
        run_path_guard
        stride_outputs
        validate_ms_compactness
    """),
    "scripts/validators/validate_org_profile.py": _tests("""
        analyst_controller
        authnz_review_skill
        check_target_specificity
        gate_preconditions
        org_profile_schema
        requirements_verification
        resolve_config
        resolve_config_org_profile
        resolve_org_profile
        run_path_guard
        stride_outputs
    """),
    "scripts/validators/validate_recon_summary.py": _tests("""
        check_target_specificity
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
        validate_recon_summary
    """),
    "scripts/validators/validate_threat_modeling_context.py": _tests("""
        script_layout
        architect_review_runtime
        agent_logger_cov
        build_threat_modeling_context
        check_target_specificity
        context_routing
        discover_identity_providers
        dispatch_model_and_diagnostics
        embedded_store_access
        flow_route_auth
        fragment_invariant_parity
        gate_preconditions
        orchestration_controller
        reconcile_role_access
        render_completion_summary
        render_completion_summary_config
        requirements_verification
        run_diagnostics_recovery_2026_07_20
        run_ownership
        run_path_guard
        runtime_doc_cli_contract
        stage1_coverage_recovery_2026_07_20
        stride_outputs
        validate_threat_modeling_context
        runtime_cleanup
    """),
    "scripts/validators/verify_abuse_cases.py": _tests("""
        check_target_specificity
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        stride_outputs
        verify_abuse_cases
    """),
    "scripts/orchestrator/wait_agent_calls.py": _tests("""
        agent_lifecycle
        check_target_specificity
        gate_preconditions
        orchestration_controller
        requirements_verification
        run_path_guard
        runtime_doc_cli_contract
        stride_outputs
        thin_runtime_regressions_2026_07_20
        wait_agent_calls
        refusal_aware_stride
        stride_dispatch_waves
    """),
    "scripts/runtime/watch_run.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_outputs
        watch_run
    """),
    "scripts/analyzers/weakness_classifier.py": _tests("""
        actor_attribution
        actor_presentation
        analysis_version_upgrade
        arch_coverage_bridge
        build_posture_verdict
        check_target_specificity
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        compose_threat_model_cov3
        crypto_path_xxe_checks
        detect_impl_strategy
        discover_identity_providers
        e2e_pipeline
        enforcement_mutations
        export_html
        export_pdf
        figure1_detail
        figure1_dfd
        gate_preconditions
        merge_threats
        p1_renderer_correctness
        reference_format
        render_integrity
        render_properties
        requirements_mapping
        requirements_verification
        run_path_guard
        security_score
        severity_policy
        source_auth_scanner
        stride_outputs
        threat_fixture
        weakness_signals
        figure1b_compose
    """),
    "scripts/analyzers/weakness_signals.py": _tests("""
        actor_attribution
        arch_coverage_bridge
        check_target_specificity
        detect_impl_strategy
        gate_preconditions
        merge_threats
        requirements_verification
        run_path_guard
        severity_policy
        stride_outputs
        weakness_signals
    """),
    "scripts/runtime/stride_attempt_writer.py": _tests("""
        stride_attempt_writer
    """),
    "scripts/runtime/write_stride_progress.py": _tests("""
        check_target_specificity
        gate_preconditions
        requirements_verification
        run_path_guard
        stride_attempt_writer
        stride_outputs
        write_stride_progress
    """),
    "scripts/exporters/export_svg.py": _tests("""
        check_target_specificity
        gate_preconditions
        public_export_cli
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/exporters/input_paths.py": _tests("""
        check_target_specificity
        gate_preconditions
        public_export_cli
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/compromise_finding.py": _tests("""
        assessment_sources
        compromise_check
        secret_check
    """),
    "scripts/model/secret_finding.py": _tests("""
        secret_check
    """),
    "scripts/renderers/secret_check.py": _tests("""
        secret_check
    """),
    "scripts/renderers/compromise_check.py": _tests("""
        compromise_check
        secret_check
    """),
    "scripts/model/dependency_finding.py": _tests("""
        assessment_sources
        check_target_specificity
        gate_preconditions
        dependency_check
        compromise_check
        secret_check
        dependency_check_controller
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/deployment_finding.py": _tests("""
        assessment_sources
        check_target_specificity
        gate_preconditions
        dependency_check
        compromise_check
        secret_check
        dependency_check_controller
        https_check
        https_check_controller
        requirements_verification
        run_path_guard
        stride_outputs
    """),
    "scripts/model/emit_source_lines.py": _tests("""
        assessment_checkpoint
        auto_emitter_pass
        check_target_specificity
        codex_cli
        console_cost_display
        controller_e2e
        controller_fixture
        detect_public_repo
        emit_source_lines
        evidence_follow_up
        gate_preconditions
        compromise_check
        secret_check
        dependency_check_controller
        https_check_controller
        multi_repo_assessment
        profiles
        provider_backends
        requirements_verification
        run_path_guard
        single_repo_controller
        stride_outputs
    """),
    "scripts/renderers/dependency_check.py": _tests("""
        actor_presentation
        analysis_version_upgrade
        assessment_checkpoint
        case_outcomes
        check_target_specificity
        code_proof
        codex_cli
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        compose_threat_model_cov3
        console_cost_display
        controller_e2e
        controller_fixture
        e2e_pipeline
        enforcement_mutations
        evidence_follow_up
        gate_preconditions
        dependency_check
        compromise_check
        secret_check
        dependency_check_controller
        injection_depth
        injection_paths
        mitigation_register
        multi_repo_assessment
        p1_renderer_correctness
        platform_security_settings
        profiles
        provider_backends
        public_export_cli
        reference_format
        render_integrity
        render_properties
        report_anatomy
        requirements_mapping
        requirements_verification
        run_path_guard
        single_repo_controller
        stride_outputs
        threat_fixture
    """),
    "scripts/renderers/deployment_check_links.py": _tests("""
        actor_presentation
        analysis_version_upgrade
        assessment_checkpoint
        case_outcomes
        check_target_specificity
        code_proof
        codex_cli
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        compose_threat_model_cov3
        console_cost_display
        controller_e2e
        controller_fixture
        e2e_pipeline
        enforcement_mutations
        evidence_follow_up
        gate_preconditions
        dependency_check
        compromise_check
        secret_check
        dependency_check_controller
        https_check
        https_check_controller
        injection_depth
        injection_paths
        mitigation_register
        multi_repo_assessment
        p1_renderer_correctness
        platform_security_settings
        profiles
        provider_backends
        public_export_cli
        reference_format
        render_integrity
        render_properties
        report_anatomy
        requirements_mapping
        requirements_verification
        run_path_guard
        single_repo_controller
        stride_outputs
        threat_fixture
    """),
    "scripts/renderers/finding_flow.py": _tests("""
        actor_presentation
        analysis_version_upgrade
        assessment_checkpoint
        boundary_interface
        build_threat_model_yaml
        case_outcomes
        check_target_specificity
        code_proof
        codex_cli
        compose_depth_scoped_crossrefs
        compose_threat_model
        compose_threat_model_cov
        compose_threat_model_cov2
        compose_threat_model_cov3
        console_cost_display
        controller_e2e
        controller_fixture
        e2e_pipeline
        emit_verdict_to_model
        enforcement_mutations
        evidence_follow_up
        export_html
        figure1_dfd
        figure1_layout_harness
        figure1b_compose
        figure2_svg
        figure_details
        fragment_authoring_fidelity
        gate_preconditions
        dependency_check
        compromise_check
        secret_check
        dependency_check_controller
        https_check
        https_check_controller
        injection_depth
        injection_paths
        mitigation_register
        ms_input_digest
        multi_repo_assessment
        p1_renderer_correctness
        p3_behavior_tuning
        p4_cross_reference_coverage
        platform_security_settings
        profiles
        provider_backends
        public_export_cli
        qa_checks
        qa_checks_cov_band1
        qa_checks_cov_band2
        qa_checks_cov_band4
        reference_format
        render_integrity
        render_properties
        report_anatomy
        requirements_mapping
        requirements_trace
        requirements_verification
        run_path_guard
        run_statistics_appendix
        safe_cond
        script_layout
        several_catalogs
        severity_rollup
        single_repo_controller
        stride_outputs
        taxonomy_coverage
        team_questions
        threat_fixture
    """),
    "scripts/renderers/platform_deployment_checks.py": _tests("""
        analysis_version_upgrade
        assessment_checkpoint
        check_target_specificity
        code_proof
        codex_cli
        compose_threat_model
        compose_threat_model_cov2
        console_cost_display
        controller_e2e
        controller_fixture
        e2e_pipeline
        enforcement_mutations
        evidence_follow_up
        gate_preconditions
        dependency_check
        compromise_check
        secret_check
        dependency_check_controller
        https_check
        https_check_controller
        injection_paths
        mitigation_register
        multi_repo_assessment
        p1_renderer_correctness
        platform_security_settings
        profiles
        provider_backends
        public_export_cli
        reference_format
        render_integrity
        render_properties
        report_anatomy
        requirements_mapping
        requirements_verification
        run_path_guard
        single_repo_controller
        stride_outputs
        threat_fixture
    """),
    "scripts/renderers/render_result_guide.py": _tests("""
        assessment_checkpoint
        check_target_specificity
        codex_cli
        console_cost_display
        controller_e2e
        controller_fixture
        evidence_follow_up
        gate_preconditions
        compromise_check
        secret_check
        dependency_check_controller
        https_check_controller
        multi_repo_assessment
        profiles
        provider_backends
        requirements_verification
        result_guide
        run_path_guard
        single_repo_controller
        stride_outputs
    """),
}

# Markdown under these directories is a repository document, not runtime input.
# A document without its own route in SOURCE_TESTS selects the tests listed here
# and every test module that names the document's file name.
SOURCE_PREFIX_TESTS = {
    "docs/": _tests("requirements_verification"),
    "tests/fixtures/report-anatomy/": _tests("report_anatomy"),
    "tests/fixtures/test-cases/": _tests("case_fixtures"),
}


def _document_readers(path: str, root: Path, tests: set[str]) -> set[str]:
    name = PurePosixPath(path).name
    return {test for test in tests if _safe_file(test, root) and name in (root / test).read_text(encoding="utf-8")}


def _safe_file(path: str, root: Path) -> bool:
    relative = PurePosixPath(path)
    return (
        not relative.is_absolute()
        and ".." not in relative.parts
        and relative.as_posix() == path
        and (root / path).is_file()
        and (root / path).resolve().is_relative_to(root.resolve())
    )


def select_tests(group: str, root: Path = ROOT) -> list[str]:
    """Resolve exact group membership, rejecting missing or escaped files."""
    if group == "all":
        return ["tests/"]
    if group not in GROUPS:
        raise ValueError(f"unknown test group: {group!r}")
    selected = []
    for path in GROUPS[group]:
        if not _safe_file(path, root):
            raise ValueError(f"test group {group!r} has a missing or unsafe file: {path!r}")
        selected.append(path)
    return list(dict.fromkeys(selected))


def group_problems(root: Path = ROOT) -> list[str]:
    """Check exact inventory, manual exceptions, and reviewed source routes."""
    problems = []
    grouped = set()
    for group, paths in GROUPS.items():
        if not paths or len(paths) != len(set(paths)):
            problems.append(f"empty group or duplicate membership: {group}")
        for path in paths:
            if (
                not path.startswith("tests/")
                or not PurePosixPath(path).name.startswith("test_")
                or not path.endswith(".py")
            ):
                problems.append(f"invalid test path in {group}: {path}")
            if not _safe_file(path, root):
                problems.append(f"missing or unsafe test in {group}: {path}")
            grouped.add(path)
    for path, reason in MANUAL_TESTS.items():
        if not reason.strip() or not _safe_file(path, root) or path in grouped:
            problems.append(f"invalid manual test exception: {path}")
    discovered = {path.relative_to(root).as_posix() for path in (root / "tests").rglob("test_*.py")}
    for path in sorted(discovered - grouped - MANUAL_TESTS.keys()):
        problems.append(f"test needs an explicit group or manual role: {path}")
    for path, tests in SOURCE_TESTS.items():
        if (
            not _safe_file(path, root)
            or not tests
            or len(tests) != len(set(tests))
            or any(test not in grouped or not _safe_file(test, root) for test in tests)
        ):
            problems.append(f"invalid source route: {path}")
    for prefix, tests in SOURCE_PREFIX_TESTS.items():
        if (
            not prefix.endswith("/")
            or not (root / prefix).is_dir()
            or not tests
            or any(test not in grouped or not _safe_file(test, root) for test in tests)
        ):
            problems.append(f"invalid source prefix route: {prefix}")
    return problems


def _git(root: Path, *args: str) -> bytes:
    result = subprocess.run(["git", *args], cwd=root, capture_output=True, check=False)
    if result.returncode:
        raise ValueError(f"cannot determine changed paths: {os.fsdecode(result.stderr).strip()}")
    return result.stdout


def changed_paths(base: str, root: Path = ROOT) -> list[str]:
    """Include branch commits, staged, unstaged, and untracked changes.

    Resolve the base locally and compare branch commits to its merge base.
    Disable rename collapsing to retain both old and new paths. Separate index
    and worktree diffs also retain changes that cancel each other out.
    """
    commit = os.fsdecode(_git(root, "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}")).strip()
    ancestor = os.fsdecode(_git(root, "merge-base", commit, "HEAD")).strip()
    commands = (
        ("diff", "--no-ext-diff", "--no-textconv", "--name-only", "--no-renames", "-z", ancestor, "HEAD", "--"),
        ("diff", "--no-ext-diff", "--no-textconv", "--name-only", "--no-renames", "-z", "--cached", "HEAD", "--"),
        ("diff", "--no-ext-diff", "--no-textconv", "--name-only", "--no-renames", "-z", "--"),
        ("ls-files", "--others", "--exclude-standard", "-z"),
    )
    return sorted({os.fsdecode(path) for args in commands for path in _git(root, *args).split(b"\0") if path})


def requirement_tests(paths: list[str], root: Path = ROOT) -> list[str]:
    """Return the exact pytest selectors for applicable requirement guards."""
    import check_specs
    import yaml

    try:
        document = check_specs.load_binding_document(root / "data/requirement-bindings.yaml")
    except yaml.YAMLError as error:
        raise ValueError(f"invalid requirement bindings: {error}") from error
    problems = check_specs.binding_schema_problems(document, root / "schemas/requirement-bindings.schema.yaml")
    if problems:
        raise ValueError("invalid requirement bindings: " + "; ".join(problems))
    bindings = check_specs.parse_bindings(document)
    selected = set()
    for binding in bindings.values():
        if any(not check_specs.safe_binding_pattern(pattern) for pattern in binding.paths):
            raise ValueError(f"unsafe requirement binding pattern: {binding.rid}")
        if any(
            path == pattern or path in check_specs.path_matches(pattern, root)
            for path in paths
            for pattern in binding.paths
        ):
            selected.update(binding.guards)
    return sorted(selected)


def task_paths(paths: list[str], root: Path = ROOT) -> list[str]:
    """Normalize explicitly named task files to repository-relative POSIX paths."""
    normalized = set()
    for path in paths:
        absolute = Path(os.path.abspath(root / path))
        try:
            normalized.add(absolute.relative_to(root).as_posix())
        except ValueError:
            raise ValueError(f"path outside the repository: {path!r}") from None
    return sorted(normalized)


@dataclass(frozen=True)
class Selection:
    paths: tuple[str, ...]
    reasons: tuple[str, ...]


def select_changed(paths: list[str], root: Path = ROOT) -> Selection:
    """Fail back to the full suite whenever the impact is not bounded."""
    problems = group_problems(root)
    if problems:
        return Selection(("tests/",), ("full suite: group inventory needs review", *problems))
    selected: set[str] = set()
    inventoried = {path for tests in GROUPS.values() for path in tests}
    reasons = []
    fallbacks = []
    for path in paths:
        if not _safe_file(path, root):
            fallbacks.append(f"full suite: deleted, renamed, or unsafe path {path!r}")
            continue
        if path in FULL_SUITE_SOURCES:
            fallbacks.append(f"full suite: {path!r}: {FULL_SUITE_SOURCES[path]}")
            continue
        affected = SOURCE_TESTS.get(path)
        if affected is None and path.endswith(".md"):
            listed = next((tests for prefix, tests in SOURCE_PREFIX_TESTS.items() if path.startswith(prefix)), None)
            if listed is not None:
                affected = tuple(sorted({*listed, *_document_readers(path, root, inventoried)}))
        if affected is None and path.startswith("tests/"):
            if path in inventoried:
                selected.add(path)
                reasons.append(f"{path!r} -> changed test module")
                continue
        if not affected:
            fallbacks.append(f"full suite: no reviewed source/test route for {path!r}")
            continue
        selected.update(affected)
        reasons.append(f"{path!r} -> {len(affected)} reviewed test module(s)")
    if fallbacks:
        return Selection(("tests/",), tuple(fallbacks + reasons))
    guards = requirement_tests(paths, root) if paths else []
    added_guards = 0
    for guard in guards:
        test_path = guard.split("::", 1)[0]
        if test_path not in inventoried or not _safe_file(test_path, root):
            return Selection(("tests/",), (f"full suite: missing, unassigned, or unsafe requirement guard {guard!r}",))
        if test_path not in selected:
            selected.add(guard)
            added_guards += 1
    if guards:
        covered_guards = len(guards) - added_guards
        reasons.append(
            f"requirement guards: {added_guards} exact pytest selector(s) added; "
            f"{covered_guards} covered by selected modules"
        )
    if not paths:
        reasons.append("no changed paths; no tests selected")
    return Selection(tuple(sorted(selected)), tuple(reasons))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="print selected paths without running pytest")
    parser.add_argument("--check-groups", action="store_true", help="validate test inventory and source routes")
    parser.add_argument(
        "--changed-against", metavar="REF", help="select from the merge base plus all local changes; no fetch"
    )
    parser.add_argument(
        "--path",
        action="append",
        metavar="PATH",
        help="select from the named task files only; refuses a full-suite fallback",
    )
    parser.add_argument("group", nargs="?", default="all", choices=["all", *GROUPS])
    parser.add_argument("pytest_args", nargs=argparse.REMAINDER, help="arguments forwarded to pytest")
    args = parser.parse_args(argv)
    if args.changed_against and args.path:
        parser.error("--changed-against cannot be combined with --path")
    if (args.changed_against or args.path) and args.group != "all":
        parser.error("--changed-against and --path cannot be combined with a named group")
    if args.check_groups and (
        args.changed_against or args.path or args.list or args.group != "all" or args.pytest_args
    ):
        parser.error("--check-groups must be used alone")
    try:
        if args.check_groups:
            problems = group_problems()
            if problems:
                print("\n".join(problems), file=sys.stderr)
                return 2
            print("Test inventory and source routes are valid.")
            return 0
        if args.changed_against:
            selection = select_changed(changed_paths(args.changed_against))
            paths = list(selection.paths)
            print("\n".join(selection.reasons), file=sys.stderr)
        elif args.path:
            selection = select_changed(task_paths(args.path))
            print("\n".join(selection.reasons), file=sys.stderr)
            if selection.paths == ("tests/",):
                print(
                    "The named files need the full suite; run `make check` only with a stated reason.", file=sys.stderr
                )
                return 2
            paths = list(selection.paths)
        else:
            paths = select_tests(args.group)
    except (ValueError, OSError) as error:
        print(error, file=sys.stderr)
        return 2
    if args.list:
        print("\n".join(paths))
        return 0
    if not paths:
        return 0
    return subprocess.run([sys.executable, "-m", "pytest", *paths, *args.pytest_args], cwd=ROOT, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
