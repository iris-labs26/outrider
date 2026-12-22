use super::credential_auditor::CredentialAuditor;

#[test]
fn test_credential_auditor_clean_baseline() {
    let findings = CredentialAuditor::evaluate_findings(
        Some(0),  // wdigest disabled (clean)
        Some(1),  // run_as_ppl enabled (clean)
        Some(0),  // restricted admin enabled (clean)
        Some(1),  // domain creds disabled (clean)
        Some(10), // cached logons count within normal range
    );
    assert!(findings.is_empty());
    assert_eq!(findings.total_count(), 0);
    assert_eq!(CredentialAuditor::score_findings(&findings), 0);
}

#[test]
fn test_credential_auditor_wdigest_and_ppl_tamper() {
    let findings = CredentialAuditor::evaluate_findings(
        Some(1), // wdigest plaintext caching enabled
        Some(0), // run_as_ppl disabled
        Some(0),
        Some(1),
        Some(10),
    );
    assert!(!findings.is_empty());
    assert_eq!(findings.total_count(), 2);
    assert!(findings.wdigest_downgrade);
    assert!(findings.run_as_ppl_disabled);
    // 40 + 30 = 70
    assert_eq!(CredentialAuditor::score_findings(&findings), 70);
}

#[test]
fn test_credential_auditor_restricted_admin_and_cache() {
    let findings = CredentialAuditor::evaluate_findings(
        Some(0),
        Some(1),
        Some(1),  // restricted admin disabled
        Some(0),  // domain creds enabled
        Some(25), // excessive cached logons
    );
    assert_eq!(findings.total_count(), 3);
    assert!(findings.restricted_admin_disabled);
    assert!(findings.domain_creds_enabled);
    assert!(findings.cached_logons_excessive);
    // 20 + 15 + 15 = 50
    assert_eq!(CredentialAuditor::score_findings(&findings), 50);
}

#[test]
fn test_credential_auditor_score_saturation() {
    let findings = CredentialAuditor::evaluate_findings(
        Some(1),  // 40
        Some(0),  // 30
        Some(1),  // 20
        Some(0),  // 15
        Some(50), // 15
    );
    assert_eq!(findings.total_count(), 5);
    // 40 + 30 + 20 + 15 + 15 = 120 -> saturated to 100
    assert_eq!(CredentialAuditor::score_findings(&findings), 100);
}

#[test]
fn test_credential_auditor_scan_runs_without_panic() {
    let (summary, score, status) = CredentialAuditor::scan();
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
