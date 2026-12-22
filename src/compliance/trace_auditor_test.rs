use super::trace_auditor::TraceAuditor;

#[test]
fn test_trace_auditor_clean_baseline() {
    let findings = TraceAuditor::evaluate_tamper(
        Some(0), // wer_disabled
        Some(0), // wer_logging
        Some(3), // prefetch enabled (3 = standard)
        Some(0), // ntfs_last_access enabled (0 = update last access)
        Some(0), // delete_notify enabled
        Some(1), // audit_base enabled
    );
    assert!(findings.is_empty());
    assert_eq!(findings.total_count(), 0);
    assert_eq!(TraceAuditor::score_findings(&findings), 0);
}

#[test]
fn test_trace_auditor_wer_and_prefetch_tamper() {
    let findings = TraceAuditor::evaluate_tamper(
        Some(1), // WER disabled
        Some(1), // WER logging disabled
        Some(0), // Prefetch disabled
        Some(0),
        Some(0),
        Some(1),
    );
    assert!(!findings.is_empty());
    assert_eq!(findings.total_count(), 3);
    assert!(findings.wer_disabled);
    assert!(findings.wer_logging_disabled);
    assert!(findings.prefetch_disabled);
    // 25 + 20 + 30 = 75
    assert_eq!(TraceAuditor::score_findings(&findings), 75);
}

#[test]
fn test_trace_auditor_ntfs_timeline_tamper() {
    let findings = TraceAuditor::evaluate_tamper(
        None,
        None,
        Some(3),
        Some(1), // ntfs last access update disabled
        Some(1), // delete notify disabled
        Some(0), // audit base objects disabled
    );
    assert_eq!(findings.total_count(), 3);
    assert!(findings.ntfs_last_access_disabled);
    assert!(findings.delete_notify_disabled);
    assert!(findings.audit_base_objects_disabled);
    // 15 + 15 + 15 = 45
    assert_eq!(TraceAuditor::score_findings(&findings), 45);
}

#[test]
fn test_trace_auditor_score_saturation() {
    let findings = TraceAuditor::evaluate_tamper(
        Some(1), // 25
        Some(1), // 20
        Some(0), // 30
        Some(1), // 15
        Some(1), // 15
        Some(0), // 15
    );
    assert_eq!(findings.total_count(), 6);
    // 25 + 20 + 30 + 15 + 15 + 15 = 120 -> saturated to 100
    assert_eq!(TraceAuditor::score_findings(&findings), 100);
}

#[test]
fn test_trace_auditor_scan_runs_without_panic() {
    let (summary, score, status) = TraceAuditor::scan();
    #[cfg(not(windows))]
    {
        assert_eq!(score, 0);
        assert_eq!(status, crate::core::ModuleStatus::Unsupported);
        assert!(summary.contains("not supported"));
    }
    #[cfg(windows)]
    {
        let _ = (summary, score, status);
    }
}

#[test]
fn test_script_block_and_module_logging_disabled() {
    let findings = TraceAuditor::evaluate_tamper_extended(
        Some(0), // WER not disabled
        Some(0), // WER logging not disabled
        Some(3), // Prefetch enabled
        Some(0), // NTFS last access enabled
        Some(0), // Delete notify enabled
        Some(1), // Audit base objects enabled
        Some(0), // Script Block Logging disabled
        Some(0), // Module Logging disabled
        Some(1), // Audit Process Creation enabled
    );
    assert!(findings.script_block_logging_disabled);
    assert!(findings.module_logging_disabled);
    assert!(!findings.audit_process_creation_disabled);
    assert_eq!(findings.total_count(), 2);

    // 20 (script block) + 15 (module) = 35
    let score = TraceAuditor::score_findings(&findings);
    assert_eq!(score, 35);
}

#[test]
fn test_audit_process_creation_disabled() {
    let findings = TraceAuditor::evaluate_tamper_extended(
        Some(0),
        Some(0),
        Some(3),
        Some(0),
        Some(0),
        Some(1),
        Some(1), // Script Block Logging enabled
        Some(1), // Module Logging enabled
        Some(0), // Audit Process Creation DISABLED
    );
    assert!(!findings.script_block_logging_disabled);
    assert!(!findings.module_logging_disabled);
    assert!(findings.audit_process_creation_disabled);
    assert_eq!(findings.total_count(), 1);
    assert_eq!(TraceAuditor::score_findings(&findings), 15);
}

#[test]
fn test_full_anti_forensic_evasion_saturation() {
    let findings = TraceAuditor::evaluate_tamper_extended(
        Some(1), // 25
        Some(1), // 20
        Some(0), // 30
        Some(1), // 15
        Some(1), // 15
        Some(0), // 15
        Some(0), // 20
        Some(0), // 15
        Some(0), // 15
    );
    assert_eq!(findings.total_count(), 9);
    // 25 + 20 + 30 + 15 + 15 + 15 + 20 + 15 + 15 = 170 -> saturated to 100
    assert_eq!(TraceAuditor::score_findings(&findings), 100);
}
