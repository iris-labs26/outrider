use super::apc_hunter::{ApcAnomaly, ApcHunter};

#[test]
fn test_clean_apc_synthesis() {
    let anomalies: Vec<ApcAnomaly> = Vec::new();
    let (msg, score) = ApcHunter::synthesize_findings(&anomalies);
    assert_eq!(score, 0);
    assert!(msg.contains("No Early-Bird or APC injection anomalies detected"));
}

#[test]
fn test_early_bird_target_and_suspicious_parent_filters() {
    assert!(ApcHunter::is_early_bird_target("werfault.exe"));
    assert!(ApcHunter::is_early_bird_target(
        r"C:\Windows\System32\svchost.exe"
    ));
    assert!(ApcHunter::is_early_bird_target("notepad.exe"));
    assert!(!ApcHunter::is_early_bird_target("my_custom_service.exe"));

    assert!(ApcHunter::is_suspicious_parent("powershell.exe"));
    assert!(ApcHunter::is_suspicious_parent("cmd.exe"));
    assert!(ApcHunter::is_suspicious_parent(
        r"C:\Program Files\Office\excel.exe"
    ));
    assert!(!ApcHunter::is_suspicious_parent("services.exe"));
    assert!(!ApcHunter::is_suspicious_parent("smss.exe"));
}

#[test]
fn test_evaluate_apc_thread_anomaly() {
    let a1 = ApcHunter::evaluate_apc_thread(
        4200,
        4201,
        "werfault.exe",
        "powershell.exe",
        0x0000_01b2_0000,
        true,
        true, // sole thread = nascent/early-bird
    )
    .expect("early bird thread");

    assert_eq!(a1.score, 95);
    assert_eq!(a1.anomaly_type, "Early-Bird APC Injection");
    assert!(a1.details.contains("werfault.exe"));
    assert!(a1.details.contains("powershell.exe"));

    // Backed thread returns None
    assert!(
        ApcHunter::evaluate_apc_thread(
            4200,
            4201,
            "werfault.exe",
            "powershell.exe",
            0x7fff_1234,
            false,
            true,
        )
        .is_none()
    );
}

#[test]
fn test_evaluate_early_bird_lineage_anomaly() {
    let a1 = ApcHunter::evaluate_early_bird_lineage(5100, "svchost.exe", "cmd.exe", true, 2)
        .expect("lineage anomaly");

    assert_eq!(a1.score, 90);
    assert_eq!(a1.anomaly_type, "Suspicious Early-Bird Spawn Lineage");
    assert!(a1.details.contains("cmd.exe"));
    assert!(a1.details.contains("2 unbacked executable region(s)"));

    // Clean parentage (services.exe -> svchost.exe) returns None
    assert!(
        ApcHunter::evaluate_early_bird_lineage(5100, "svchost.exe", "services.exe", true, 2,)
            .is_none()
    );
}

#[test]
fn test_apc_findings_synthesis() {
    let anomalies = vec![
        ApcAnomaly {
            pid: 4100,
            tid: Some(4101),
            process_name: "werfault.exe".to_string(),
            parent_name: "powershell.exe".to_string(),
            anomaly_type: "Early-Bird APC Injection",
            details: "Win32StartAddress in unbacked memory".to_string(),
            score: 95,
        },
        ApcAnomaly {
            pid: 4100,
            tid: None,
            process_name: "werfault.exe".to_string(),
            parent_name: "powershell.exe".to_string(),
            anomaly_type: "Suspicious Early-Bird Spawn Lineage",
            details: "spawned by powershell.exe".to_string(),
            score: 90,
        },
    ];

    let (msg, score) = ApcHunter::synthesize_findings(&anomalies);
    assert_eq!(score, 95);
    assert!(msg.contains("2 anomaly item(s) found"));
    assert!(msg.contains("Early-Bird APC Injection"));
}
