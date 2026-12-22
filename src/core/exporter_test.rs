#[cfg(test)]
mod tests {
    use crate::core::exporter::ThreatExporter;
    use crate::core::verdict_engine::{ModuleResult, ModuleStatus, OutriderVerdict};

    #[test]
    fn test_generate_report_structure() {
        let results = vec![ModuleResult {
            name: "Test Scout".into(),
            message: "All good".into(),
            score: 0,
            weight: 1.0,
            status: ModuleStatus::Ok,
        }];
        let verdict = OutriderVerdict::Clean;
        let score = 0;

        let json = ThreatExporter::generate_report(&verdict, score, results);

        // Basic JSON sanity checks
        assert!(json.contains("\"final_verdict\": \"Clean\""));
        assert!(json.contains("\"threat_score\": 0"));
        assert!(json.contains("\"name\": \"Test Scout\""));
        assert!(json.contains("\"sentinel_sync\""));
        assert!(json.contains("\"schema_version\": 3"));
        #[cfg(target_os = "linux")]
        assert!(json.contains("\"host_kind\": \"linux\""));
        #[cfg(windows)]
        assert!(json.contains("\"host_kind\": \"windows\""));
        assert!(json.contains("\"clusters\""));
        assert!(json.contains("\"outrider_version\": \"1.0.0\""));
        assert!(json.contains("\"scan_id\""));
        assert!(json.contains("\"body_sha256\""));
        let schema_at = json.find("\"schema_version\"").unwrap();
        let findings_at = json.find("\"findings\"").unwrap();
        let sync_at = json.find("\"sentinel_sync\"").unwrap();
        let clusters_at = json.find("\"clusters\"").unwrap();
        let hash_at = json.find("\"body_sha256\"").unwrap();
        assert!(schema_at < findings_at);
        assert!(findings_at < sync_at);
        assert!(sync_at < clusters_at);
        assert!(clusters_at < hash_at);
        assert!(!json.contains("Windows 10/11"));
        #[cfg(not(any(windows, target_os = "linux")))]
        assert!(json.contains("\"os_version\": \"unknown\""));
    }

    #[test]
    fn reports_land_only_in_the_named_temp_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rows = vec![
            ModuleResult::from_scan("Token Scout", 0.95, "Quiet", 10, ModuleStatus::Ok),
            ModuleResult::from_scan(
                "Policy Auditor",
                0.4,
                "not\nhere",
                90,
                ModuleStatus::Unsupported,
            ),
            ModuleResult::from_scan("Blind", 0.9, "fail\rhard", 100, ModuleStatus::Error),
        ];

        let text_path = dir.path().join("summary.txt");
        let text_name = text_path.to_string_lossy().to_string();
        ThreatExporter::write_text_report(&text_name, 10, &rows).expect("text report");
        let text = std::fs::read_to_string(&text_path).expect("read text");
        assert!(text.contains("Token Scout"));
        assert!(text.contains("Policy Auditor"));
        assert!(text.contains("UNSUPPORTED"));
        assert!(text.contains("ERROR"));
        assert!(text.contains("not here"));
        assert!(!text.contains("not\nhere"));
        assert!(text.contains("fail hard"));
        assert!(text.contains("Module weights"));
        assert!(text.contains("VERDICT: SYSTEM LIKELY CLEAN"));

        let json = ThreatExporter::generate_report(&OutriderVerdict::Clean, 10, rows);
        let json_path = dir.path().join("report.json");
        let json_name = json_path.to_string_lossy().to_string();
        ThreatExporter::export_to_file(&json, &json_name).expect("json report");
        assert_eq!(
            std::fs::read_to_string(&json_path).expect("read json"),
            json
        );

        let parsed: serde_json::Value = serde_json::from_str(&json).expect("json");
        let scan_id = parsed["scan_id"].as_str().expect("scan id");
        assert!(!scan_id.is_empty());
        assert!(
            scan_id
                .chars()
                .all(|ch| ch.is_ascii_hexdigit() || ch == '-')
        );
        assert!(scan_id.contains('-'));
    }

    #[test]
    fn a_blank_computername_is_an_unknown_host() {
        struct Restore {
            computername: Option<String>,
            #[cfg(target_os = "linux")]
            hostname: Option<String>,
        }
        impl Drop for Restore {
            fn drop(&mut self) {
                match &self.computername {
                    Some(value) => unsafe { std::env::set_var("COMPUTERNAME", value) },
                    None => unsafe { std::env::remove_var("COMPUTERNAME") },
                }
                #[cfg(target_os = "linux")]
                match &self.hostname {
                    Some(value) => unsafe { std::env::set_var("HOSTNAME", value) },
                    None => unsafe { std::env::remove_var("HOSTNAME") },
                }
            }
        }
        let _restore = Restore {
            computername: std::env::var("COMPUTERNAME").ok(),
            #[cfg(target_os = "linux")]
            hostname: std::env::var("HOSTNAME").ok(),
        };

        unsafe { std::env::remove_var("COMPUTERNAME") };
        #[cfg(target_os = "linux")]
        unsafe {
            std::env::remove_var("HOSTNAME")
        };
        let _cleared = ThreatExporter::generate_report(&OutriderVerdict::Clean, 0, Vec::new());
        // On Linux, /proc/sys/kernel/hostname still provides a hostname;
        // on other non-Windows platforms, hostname falls back to "unknown".
        #[cfg(not(any(windows, target_os = "linux")))]
        assert!(_cleared.contains("\"hostname\": \"unknown\""));
        #[cfg(target_os = "linux")]
        assert!(!_cleared.contains("\"hostname\": \"unknown\""));
        #[cfg(not(any(windows, target_os = "linux")))]
        assert!(_cleared.contains("\"os_version\": \"unknown\""));

        unsafe { std::env::set_var("COMPUTERNAME", "   ") };
        let _blank = ThreatExporter::generate_report(&OutriderVerdict::Clean, 0, Vec::new());
        #[cfg(not(any(windows, target_os = "linux")))]
        assert!(_blank.contains("\"hostname\": \"unknown\""));
        #[cfg(target_os = "linux")]
        assert!(!_blank.contains("\"hostname\": \"unknown\""));
        #[cfg(not(any(windows, target_os = "linux")))]
        assert!(_blank.contains("\"os_version\": \"unknown\""));
    }

    #[test]
    fn test_render_markdown_report() {
        let results = vec![
            ModuleResult {
                name: "Patch Auditor".into(),
                message: "AmsiScanBuffer patched".into(),
                score: 80,
                weight: 0.9,
                status: ModuleStatus::Ok,
            },
            ModuleResult {
                name: "Driver Scout".into(),
                message: "Clean drivers".into(),
                score: 0,
                weight: 0.6,
                status: ModuleStatus::Ok,
            },
        ];
        let verdict = OutriderVerdict::Critical;
        let md = ThreatExporter::render_markdown_report(&verdict, 80, &results);

        assert!(md.contains("# OUTRIDER // FORENSIC TRIAGE REPORT"));
        assert!(md.contains("| **Patch Auditor** | `CRITICAL` | 80 | AmsiScanBuffer patched |"));
        assert!(md.contains("| **Driver Scout** | `CLEAN` | 0 | Clean drivers |"));
        assert!(md.contains("## 2. Findings Matrix"));
    }

    #[test]
    fn test_format_ndjson_events() {
        let result = ModuleResult {
            name: "Token Scout".into(),
            message: "SeImpersonate enabled".into(),
            score: 75,
            weight: 0.8,
            status: ModuleStatus::Ok,
        };
        let event_line = ThreatExporter::format_module_event(&result, 15);
        let parsed: serde_json::Value = serde_json::from_str(&event_line).expect("valid json");
        assert_eq!(parsed["event"], "module_result");
        assert_eq!(parsed["module"], "Token Scout");
        assert_eq!(parsed["score"], 75);
        assert_eq!(parsed["duration_ms"], 15);

        let summary_line =
            ThreatExporter::format_sweep_summary(75, &OutriderVerdict::Critical, 19, 250);
        let parsed_summary: serde_json::Value =
            serde_json::from_str(&summary_line).expect("valid json");
        assert_eq!(parsed_summary["event"], "sweep_summary");
        assert_eq!(parsed_summary["score"], 75);
        assert_eq!(parsed_summary["verdict"], "Critical");
        assert_eq!(parsed_summary["modules_run"], 19);
    }

    #[test]
    fn test_generate_report_with_carved_specimens() {
        use crate::core::exporter::CarvedSpecimen;

        let specimen = CarvedSpecimen {
            pid: 1337,
            source: "/proc/1337/exe".into(),
            target: "/memfd:c2_drop (deleted)".into(),
            sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
            size_bytes: 4096,
            elf_class: "ELF64".into(),
            elf_type: "ET_EXEC".into(),
            elf_machine: "x86_64".into(),
            entry_point: 0x401000,
            header_hex: "7f454c4602010100".into(),
            content_b64: "f0VMRgIBAQAAAAAAAAAAAA==".into(),
        };

        let json = ThreatExporter::generate_report_with_specimens(
            &OutriderVerdict::Critical,
            85,
            vec![ModuleResult {
                name: "Memfd Hunter".into(),
                message: "pid 1337 memfd executable: /memfd:c2_drop (deleted)".into(),
                score: 85,
                weight: 0.95,
                status: ModuleStatus::Ok,
            }],
            vec![specimen],
        );

        assert!(json.contains("\"carved_specimens\":"));
        assert!(json.contains("\"pid\": 1337"));
        assert!(json.contains("\"elf_class\": \"ELF64\""));
        assert!(json.contains("\"elf_machine\": \"x86_64\""));
        assert!(json.contains("\"entry_point\": 4198400")); // 0x401000 in dec
        assert!(json.contains("\"body_sha256\":"));
    }

    #[test]
    fn test_quantum_readiness_summary_export() {
        let json = ThreatExporter::generate_report(
            &OutriderVerdict::Clean,
            0,
            vec![ModuleResult {
                name: "Quantum Scout".into(),
                message: "Quantum-Ready [Stage 2: Hybrid PQC Enabled]".into(),
                score: 0,
                weight: 0.55,
                status: ModuleStatus::Ok,
            }],
        );
        assert!(json.contains("\"quantum_readiness\":"));
        assert!(json.contains("\"quantum_safe\": true"));
        assert!(json.contains("\"Stage 2: Hybrid PQC Enabled\""));
        assert!(json.contains("\"NIST FIPS 203 (ML-KEM)\""));
    }
}
