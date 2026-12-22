#[cfg(test)]
mod tests {
    use crate::core::sentinel_sync::SentinelSync;
    use crate::core::verdict_engine::{ModuleResult, ModuleStatus, OutriderVerdict};

    #[test]
    fn test_sync_data_priorities() {
        let results = vec![];

        let meta_clean = SentinelSync::generate_sync_data(&results, &OutriderVerdict::Clean);
        assert_eq!(meta_clean.target_priority, "ROUTINE");

        let meta_suspicious =
            SentinelSync::generate_sync_data(&results, &OutriderVerdict::Suspicious);
        assert_eq!(meta_suspicious.target_priority, "ELEVATED");

        let meta_critical = SentinelSync::generate_sync_data(&results, &OutriderVerdict::Critical);
        assert_eq!(meta_critical.target_priority, "IMMEDIATE");
    }

    #[test]
    fn test_sync_artifact_mapping() {
        let results = vec![
            ModuleResult {
                name: "RWX Hunter".into(),
                message: "Bad".into(),
                score: 80,
                weight: 1.0,
                status: ModuleStatus::Ok,
            },
            ModuleResult {
                name: "Registry Scout".into(),
                message: "Bad".into(),
                score: 60,
                weight: 1.0,
                status: ModuleStatus::Ok,
            },
            ModuleResult {
                name: "Socket Ghost".into(),
                message: "Bad".into(),
                score: 70,
                weight: 1.0,
                status: ModuleStatus::Ok,
            },
            ModuleResult {
                name: "Event Gap Detector".into(),
                message: "Bad".into(),
                score: 90,
                weight: 1.0,
                status: ModuleStatus::Ok,
            },
        ];

        let meta = SentinelSync::generate_sync_data(&results, &OutriderVerdict::Critical);
        let domains: Vec<&str> = meta
            .critical_artifacts
            .iter()
            .map(|row| row.domain.as_str())
            .collect();
        assert!(domains.contains(&"Memory/Process"));
        assert!(domains.contains(&"Persistence/Registry"));
        assert!(domains.contains(&"Network/Volatile"));
        assert!(domains.contains(&"EventLogs/FileSystem"));
        assert_eq!(meta.critical_artifacts[0].score, 80);
    }

    #[test]
    fn every_live_module_has_a_domain_and_repeats_collapse() {
        let names = [
            "Token Scout",
            "Syscall Auditor",
            "Driver Scout",
            "RWX Hunter",
            "PEB Walker",
            "Lineage Scout",
            "Socket Ghost",
            "DNS Interrogator",
            "Pipe Audit",
            "Hijack Auditor",
            "WMI Whisperer",
            "Task Triage",
            "BITS Phantom",
            "Registry Scout",
            "Service Scout",
            "Event Gap Detector",
            "Policy Auditor",
            "Time Stomp Finder",
            "Execution Scout",
        ];
        let mut results: Vec<ModuleResult> = names
            .iter()
            .map(|name| ModuleResult {
                name: (*name).into(),
                message: "Hit".into(),
                score: 51,
                weight: 0.5,
                status: ModuleStatus::Ok,
            })
            .collect();
        results.push(ModuleResult {
            name: "RWX Hunter".into(),
            message: "Again".into(),
            score: 99,
            weight: 1.0,
            status: ModuleStatus::Ok,
        });
        results.push(ModuleResult {
            name: "Future Module".into(),
            message: "Hit".into(),
            score: 80,
            weight: 1.0,
            status: ModuleStatus::Ok,
        });

        let meta = SentinelSync::generate_sync_data(&results, &OutriderVerdict::Suspicious);
        assert_eq!(meta.critical_artifacts.len(), names.len() + 1);
        assert!(
            meta.critical_artifacts
                .iter()
                .all(|row| row.score == 51 || row.module == "Future Module")
        );
        assert!(
            meta.critical_artifacts
                .iter()
                .any(|row| row.module == "Token Scout" && row.domain == "Identity")
        );
        assert!(
            meta.critical_artifacts
                .iter()
                .any(|row| row.module == "Driver Scout" && row.domain == "Integrity/Drivers")
        );
        assert!(
            meta.critical_artifacts
                .iter()
                .any(|row| row.module == "Policy Auditor" && row.domain == "Compliance/Policy")
        );
        assert!(
            meta.critical_artifacts
                .iter()
                .any(|row| row.module == "Pipe Audit" && row.domain == "IPC/Pipes")
        );
        assert!(
            meta.critical_artifacts
                .iter()
                .any(|row| row.module == "Service Scout" && row.domain == "Persistence/Services")
        );
        assert!(
            meta.critical_artifacts
                .iter()
                .any(|row| row.module == "Execution Scout" && row.domain == "Execution/Amcache")
        );
        assert!(
            meta.critical_artifacts
                .iter()
                .any(|row| row.module == "Lineage Scout" && row.domain == "Memory/Lineage")
        );
        assert!(
            meta.critical_artifacts
                .iter()
                .any(|row| row.module == "Future Module" && row.domain == "Unmapped")
        );
        assert_eq!(
            meta.critical_artifacts
                .iter()
                .filter(|row| row.module == "RWX Hunter")
                .count(),
            1
        );
    }

    #[test]
    fn a_low_score_and_an_error_stay_in_the_sync_block() {
        let results = vec![
            ModuleResult {
                name: "RWX Hunter".into(),
                message: "Meh".into(),
                score: 10,
                weight: 1.0,
                status: ModuleStatus::Ok,
            },
            ModuleResult {
                name: "DNS Interrogator".into(),
                message: "Failed".into(),
                score: 0,
                weight: 0.6,
                status: ModuleStatus::Error,
            },
        ];

        let meta = SentinelSync::generate_sync_data(&results, &OutriderVerdict::Clean);
        assert_eq!(meta.critical_artifacts.len(), 2);
        assert_eq!(meta.critical_artifacts[0].score, 10);
        assert_eq!(meta.critical_artifacts[0].status, ModuleStatus::Ok);
        assert_eq!(meta.critical_artifacts[1].status, ModuleStatus::Error);
    }

    #[test]
    fn the_sweep_table_is_the_sync_map() {
        use crate::core::sentinel_sync::SWEEP_MODULES;

        let results: Vec<ModuleResult> = SWEEP_MODULES
            .iter()
            .map(|(name, weight)| ModuleResult {
                name: (*name).into(),
                message: "ok".into(),
                score: 10,
                weight: *weight,
                status: ModuleStatus::Ok,
            })
            .collect();
        let meta = SentinelSync::generate_sync_data(&results, &OutriderVerdict::Clean);
        assert_eq!(meta.critical_artifacts.len(), SWEEP_MODULES.len());
        for (row, (name, weight)) in meta.critical_artifacts.iter().zip(SWEEP_MODULES.iter()) {
            assert_eq!(row.module, *name);
            assert_eq!(row.score, 10);
            assert_eq!(row.status, ModuleStatus::Ok);
            assert_eq!(
                results
                    .iter()
                    .find(|item| item.name == *name)
                    .unwrap()
                    .weight,
                *weight
            );
            assert!(!row.domain.is_empty());
        }
    }
}
