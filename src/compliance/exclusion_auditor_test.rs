use super::exclusion_auditor::{ExclusionAnomaly, ExclusionAuditor};

#[test]
fn test_clean_exclusions_synthesis() {
    let anomalies: Vec<ExclusionAnomaly> = Vec::new();
    let (msg, score) = ExclusionAuditor::synthesize_findings(&anomalies);
    assert_eq!(score, 0);
    assert!(msg.contains("No unauthorized exclusions"));
}

#[test]
fn test_wildcard_and_root_path_exclusions() {
    let a1 = ExclusionAuditor::evaluate_exclusion_entry("Path", "*").expect("wildcard");
    assert_eq!(a1.score, 100);
    assert_eq!(a1.reason, "Wildcard/Root Directory Exclusion");

    let a2 = ExclusionAuditor::evaluate_exclusion_entry("Path", r"C:\").expect("c root");
    assert_eq!(a2.score, 100);

    let a3 = ExclusionAuditor::evaluate_exclusion_entry("Path", r"c:\*").expect("c star");
    assert_eq!(a3.score, 100);

    let a4 = ExclusionAuditor::evaluate_exclusion_entry("Path (Policy)", r"D:\*").expect("d star");
    assert_eq!(a4.score, 100);
}

#[test]
fn test_staging_directory_exclusions() {
    let a1 = ExclusionAuditor::evaluate_exclusion_entry("Path", r"C:\Users\Public\Downloads")
        .expect("public downloads");
    assert_eq!(a1.score, 80);
    assert_eq!(a1.reason, "User/Staging Directory Exclusion");

    let a2 = ExclusionAuditor::evaluate_exclusion_entry("Path", r"C:\Windows\Temp\payload")
        .expect("temp");
    assert_eq!(a2.score, 80);

    let a3 =
        ExclusionAuditor::evaluate_exclusion_entry("Path", r"C:\Users\John\AppData\Local\Temp")
            .expect("appdata");
    assert_eq!(a3.score, 80);
}

#[test]
fn test_extension_exclusions() {
    let a1 = ExclusionAuditor::evaluate_exclusion_entry("Extension", ".exe").expect("exe");
    assert_eq!(a1.score, 85);
    assert_eq!(a1.reason, "Executable/Script Extension Exclusion");

    let a2 = ExclusionAuditor::evaluate_exclusion_entry("Extension", "ps1").expect("ps1");
    assert_eq!(a2.score, 85);

    let a3 = ExclusionAuditor::evaluate_exclusion_entry("Extension", "dll").expect("dll");
    assert_eq!(a3.score, 85);

    let a4 = ExclusionAuditor::evaluate_exclusion_entry("Extension", ".txt").expect("txt");
    assert_eq!(a4.score, 35);
    assert_eq!(a4.reason, "Custom Extension Exclusion");
}

#[test]
fn test_lolbin_process_exclusions() {
    let a1 = ExclusionAuditor::evaluate_exclusion_entry("Process", "powershell.exe")
        .expect("powershell");
    assert_eq!(a1.score, 90);
    assert_eq!(a1.reason, "Living-off-the-Land Process Exclusion");

    let a2 = ExclusionAuditor::evaluate_exclusion_entry("Process", r"C:\Windows\System32\cmd.exe")
        .expect("cmd");
    assert_eq!(a2.score, 90);

    let a3 = ExclusionAuditor::evaluate_exclusion_entry("Process", "mshta.exe").expect("mshta");
    assert_eq!(a3.score, 90);

    let a4 =
        ExclusionAuditor::evaluate_exclusion_entry("Process", "custom_tool.exe").expect("custom");
    assert_eq!(a4.score, 50);
}

#[test]
fn test_asr_rules_tampering() {
    // 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 = Block credential stealing from LSASS
    let a1 = ExclusionAuditor::evaluate_asr_rule("{9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2}", 0)
        .expect("disabled lsass asr");
    assert_eq!(a1.score, 85);
    assert!(a1.target.contains("LSASS"));
    assert_eq!(a1.reason, "ASR Rule Explicitly Disabled (Tampering)");

    // Enabled state (1 = Block, 2 = Audit) should return None
    assert!(
        ExclusionAuditor::evaluate_asr_rule("{9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2}", 1).is_none()
    );
    assert!(
        ExclusionAuditor::evaluate_asr_rule("{9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2}", 2).is_none()
    );
}

#[test]
fn test_anomaly_synthesis_scoring() {
    let anomalies = vec![
        ExclusionAnomaly {
            category: "Path",
            target: r"C:\*".to_string(),
            reason: "Wildcard/Root Directory Exclusion",
            score: 100,
        },
        ExclusionAnomaly {
            category: "Process",
            target: "powershell.exe".to_string(),
            reason: "Living-off-the-Land Process Exclusion",
            score: 90,
        },
    ];

    let (msg, score) = ExclusionAuditor::synthesize_findings(&anomalies);
    assert_eq!(score, 100);
    assert!(msg.contains("2 suspicious exclusion/ASR items found"));
    assert!(msg.contains("Wildcard/Root Directory Exclusion"));
}

#[test]
fn test_ip_exclusions_all_asr_guids_and_overflow_synthesis() {
    let ip = ExclusionAuditor::evaluate_exclusion_entry("IpAddresses", "10.0.0.1").unwrap();
    assert_eq!(ip.category, "IpAddress");
    assert_eq!(ip.score, 50);

    let custom_proc =
        ExclusionAuditor::evaluate_exclusion_entry("Processes", "custom_agent.exe").unwrap();
    assert_eq!(custom_proc.score, 50);

    for guid in [
        "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4",
        "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84",
        "3b5764aa-aed0-4df0-b3f7-1115b73d80cf",
        "d3e037e1-3eb8-44c8-a917-57927947596d",
        "56a863a9-875e-4185-98a7-b882c60b5ce5",
        "01443614-cd74-433a-b99e-2ecdc07bfc25",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
    ] {
        let hit = ExclusionAuditor::evaluate_asr_rule(guid, 0).unwrap();
        assert_eq!(hit.score, 85);
    }

    let many: Vec<ExclusionAnomaly> = (0..7)
        .map(|i| ExclusionAnomaly {
            category: "IpAddress",
            target: format!("192.168.1.{i}"),
            reason: "Network IP Exclusion",
            score: 50,
        })
        .collect();
    let (msg, score) = ExclusionAuditor::synthesize_findings(&many);
    assert_eq!(score, 50);
    assert!(msg.contains("(+2 additional entries)"));
}
