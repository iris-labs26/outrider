use super::shadow_auditor::ShadowAuditor;
use crate::core::ModuleStatus;

#[test]
fn test_clean_system_evaluates_zero() {
    let findings = ShadowAuditor::evaluate_tamper(
        Some(3), // VSS Start = Manual (normal)
        Some(3), // swprv Start = Manual (normal)
        Some(0), // DisableSR = 0 (normal)
        Some(0), // DisableConfig = 0 (normal)
        Vec::new(),
        Vec::new(),
        Some(1), // CrashDumpEnabled = 1 (normal)
    );

    assert!(findings.is_empty());
    assert_eq!(findings.total_count(), 0);
    assert_eq!(ShadowAuditor::score_findings(&findings), 0);
}

#[test]
fn test_vss_and_recovery_disabled_detected() {
    let findings = ShadowAuditor::evaluate_tamper(
        Some(4), // VSS Start = Disabled (T1490)
        Some(4), // swprv Start = Disabled
        Some(1), // DisableSR = 1
        None,
        Vec::new(),
        Vec::new(),
        None,
    );

    assert!(!findings.is_empty());
    assert!(findings.vss_disabled);
    assert!(findings.swprv_disabled);
    assert!(findings.system_restore_disabled);
    assert_eq!(findings.total_count(), 3);

    // 30 (VSS) + 20 (swprv) + 25 (SR) = 75
    let score = ShadowAuditor::score_findings(&findings);
    assert_eq!(score, 75);
}

#[test]
fn test_channel_blinding_and_throttling_detected() {
    let findings = ShadowAuditor::evaluate_tamper(
        Some(3),
        Some(3),
        Some(0),
        Some(0),
        vec![
            "Channel Blinding: PowerShell/Operational Blinded".to_string(),
            "Channel Blinding: Sysmon/Operational Blinded".to_string(),
        ],
        vec!["Log Throttled: Security MaxSize restricted to 512 KB (< 1MB)".to_string()],
        Some(0), // CrashDumpEnabled = 0
    );

    assert!(!findings.is_empty());
    assert_eq!(findings.blinded_channels.len(), 2);
    assert_eq!(findings.throttled_logs.len(), 1);
    assert!(findings.crash_dump_disabled);
    assert_eq!(findings.total_count(), 4);

    // 2 * 20 (channels: 40) + 1 * 15 (log: 15) + 15 (crash: 15) = 70
    let score = ShadowAuditor::score_findings(&findings);
    assert_eq!(score, 70);
}

#[test]
fn test_cumulative_critical_score_caps_at_100() {
    let findings = ShadowAuditor::evaluate_tamper(
        Some(4), // 30
        Some(4), // 20
        Some(1), // 25
        Some(1),
        vec![
            "Channel 1".to_string(),
            "Channel 2".to_string(),
            "Channel 3".to_string(),
        ], // 40 max
        vec!["Log 1".to_string(), "Log 2".to_string()], // 30 max
        Some(0),                                        // 15
    );

    let score = ShadowAuditor::score_findings(&findings);
    assert_eq!(score, 100);
}

#[test]
fn test_platform_scan_execution() {
    let (_msg, _score, status) = ShadowAuditor::scan();

    #[cfg(not(windows))]
    {
        assert_eq!(status, ModuleStatus::Unsupported);
        assert_eq!(_score, 0);
        assert!(_msg.contains("not supported on this platform"));
    }

    #[cfg(windows)]
    {
        assert!(status == ModuleStatus::Ok || status == ModuleStatus::Error);
    }
}

#[test]
fn test_eventlog_svc_disabled_detection() {
    let findings = ShadowAuditor::evaluate_tamper_extended(
        Some(3),
        Some(3),
        Some(0),
        Some(0),
        Vec::new(),
        Vec::new(),
        Some(1), // CrashDumpEnabled normal
        Some(4), // EventLog Start = Disabled
        None,
        Vec::new(),
        Some(2), // MiniDumpType normal
    );
    assert!(findings.eventlog_svc_disabled);
    assert!(!findings.wevtsvc_dll_hijacked);
    assert!(!findings.minidump_suppressed);
    assert_eq!(findings.total_count(), 1);

    let score = ShadowAuditor::score_findings(&findings);
    assert_eq!(score, 35);
}

#[test]
fn test_wevtsvc_dll_hijack_detection() {
    // Legitimate path should NOT trigger
    assert!(!ShadowAuditor::is_wevtsvc_hijacked(
        r"C:\Windows\System32\wevtsvc.dll"
    ));
    assert!(!ShadowAuditor::is_wevtsvc_hijacked(
        r"%SystemRoot%\system32\wevtsvc.dll"
    ));

    // Hijacked path
    assert!(ShadowAuditor::is_wevtsvc_hijacked(
        r"C:\Users\Public\evil.dll"
    ));
    assert!(ShadowAuditor::is_wevtsvc_hijacked(r"C:\Temp\wevtsvc.dll"));

    // Extended evaluation with hijack
    let findings = ShadowAuditor::evaluate_tamper_extended(
        Some(3),
        Some(3),
        Some(0),
        Some(0),
        Vec::new(),
        Vec::new(),
        Some(1),
        Some(2), // EventLog service running
        Some(r"C:\Users\Public\evil.dll"),
        Vec::new(),
        Some(2),
    );
    assert!(findings.wevtsvc_dll_hijacked);
    assert_eq!(ShadowAuditor::score_findings(&findings), 40);
}

#[test]
fn test_retention_misconfiguration_and_minidump_suppression() {
    let findings = ShadowAuditor::evaluate_tamper_extended(
        Some(3),
        Some(3),
        Some(0),
        Some(0),
        Vec::new(),
        Vec::new(),
        Some(1),
        Some(2), // EventLog service running
        None,    // No DLL hijack
        vec![
            "Retention Weak: Security log set to overwrite without auto-backup archive".to_string(),
            "Retention Weak: System log set to overwrite without auto-backup archive".to_string(),
        ],
        Some(0), // MiniDump suppressed
    );

    assert!(!findings.eventlog_svc_disabled);
    assert!(!findings.wevtsvc_dll_hijacked);
    assert_eq!(findings.retention_misconfigs.len(), 2);
    assert!(findings.minidump_suppressed);
    assert_eq!(findings.total_count(), 3);

    // 2 * 10 (retention: 20) + 10 (minidump: 10) = 30
    let score = ShadowAuditor::score_findings(&findings);
    assert_eq!(score, 30);
}
