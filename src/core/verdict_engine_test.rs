#[cfg(test)]
mod tests {
    use crate::core::verdict_engine::{ModuleResult, ModuleStatus, OutriderVerdict, VerdictEngine};

    #[test]
    fn score_10_renders_as_clean() {
        let row = ModuleResult {
            name: "Token Scout".into(),
            message: "Quiet".into(),
            score: 10,
            weight: 0.95,
            status: ModuleStatus::Ok,
        };
        assert_eq!(row.row_label(), "CLEAN");
        assert_eq!(VerdictEngine::get_verdict(10), OutriderVerdict::Clean);
    }

    #[test]
    fn test_calculate_empty_results() {
        let results = vec![];
        assert_eq!(VerdictEngine::calculate(&results), 0);
    }

    #[test]
    fn test_calculate_weighted_average() {
        let results = vec![
            ModuleResult {
                name: "Test1".into(),
                message: "Clean".into(),
                score: 0,
                weight: 0.5,
                status: ModuleStatus::Ok,
            },
            ModuleResult {
                name: "Test2".into(),
                message: "Suspicious".into(),
                score: 50,
                weight: 0.5,
                status: ModuleStatus::Ok,
            },
        ];
        // (0*0.5 + 50*0.5) / 1.0 = 25
        assert_eq!(VerdictEngine::calculate(&results), 25);
    }

    #[test]
    fn test_high_weight_below_floor_stays_average() {
        let results = vec![
            ModuleResult {
                name: "LowWeight".into(),
                message: "Clean".into(),
                score: 0,
                weight: 0.1,
                status: ModuleStatus::Ok,
            },
            ModuleResult {
                name: "HighWeight".into(),
                message: "Anomalies".into(),
                score: 60,
                weight: 0.9,
                status: ModuleStatus::Ok,
            },
        ];
        // (0*0.1 + 60*0.9) / 1.0 = 54. Score 60 does not meet the floor of 90.
        assert_eq!(VerdictEngine::calculate(&results), 54);
    }

    #[test]
    fn test_floor_requires_score_90_and_weight_0_8() {
        let results = vec![
            ModuleResult {
                name: "Quiet".into(),
                message: "Clean".into(),
                score: 0,
                weight: 0.5,
                status: ModuleStatus::Ok,
            },
            ModuleResult {
                name: "Heavy".into(),
                message: "Confirmed".into(),
                score: 95,
                weight: 0.9,
                status: ModuleStatus::Ok,
            },
        ];
        // Average is well below 95. The floor applies.
        assert_eq!(VerdictEngine::calculate(&results), 95);
    }

    #[test]
    fn test_high_score_under_weight_does_not_floor() {
        let results = vec![
            ModuleResult {
                name: "Quiet".into(),
                message: "Clean".into(),
                score: 0,
                weight: 0.2,
                status: ModuleStatus::Ok,
            },
            ModuleResult {
                name: "Light".into(),
                message: "Confirmed".into(),
                score: 100,
                weight: 0.7,
                status: ModuleStatus::Ok,
            },
        ];
        // (0*0.2 + 100*0.7) / 0.9 = 77.7, rounds to 78. Weight 0.7 cannot floor.
        assert_eq!(VerdictEngine::calculate(&results), 78);
    }

    #[test]
    fn test_error_rows_are_omitted_from_the_host_score() {
        let results = vec![
            ModuleResult {
                name: "Ran".into(),
                message: "Clean".into(),
                score: 0,
                weight: 1.0,
                status: ModuleStatus::Ok,
            },
            ModuleResult {
                name: "Blind".into(),
                message: "Failed".into(),
                score: 100,
                weight: 1.0,
                status: ModuleStatus::Error,
            },
            ModuleResult {
                name: "Skip".into(),
                message: "No platform".into(),
                score: 90,
                weight: 1.0,
                status: ModuleStatus::Unsupported,
            },
        ];
        assert_eq!(VerdictEngine::calculate(&results), 0);
        assert_eq!(VerdictEngine::not_run_count(&results), 2);
        assert_eq!(
            VerdictEngine::host_banner(0, 0),
            "VERDICT: NO MODULE COMPLETED"
        );
    }

    #[test]
    fn test_verdict_categories() {
        assert_eq!(VerdictEngine::get_verdict(10), OutriderVerdict::Clean);
        assert_eq!(VerdictEngine::get_verdict(30), OutriderVerdict::Clean);
        assert_eq!(VerdictEngine::get_verdict(31), OutriderVerdict::Suspicious);
        assert_eq!(VerdictEngine::get_verdict(70), OutriderVerdict::Suspicious);
        assert_eq!(VerdictEngine::get_verdict(71), OutriderVerdict::Critical);
        assert_eq!(VerdictEngine::get_verdict(100), OutriderVerdict::Critical);
    }

    #[test]
    fn test_risk_labels() {
        assert_eq!(VerdictEngine::get_risk_label(95), "IMMINENT THREAT");
        assert_eq!(VerdictEngine::get_risk_label(75), "HIGH RISK");
        assert_eq!(VerdictEngine::get_risk_label(45), "ELEVATED ANOMALIES");
        assert_eq!(VerdictEngine::get_risk_label(20), "MINOR IRREGULARITIES");
        assert_eq!(VerdictEngine::get_risk_label(5), "STABLE");
    }

    #[test]
    fn test_action_plans() {
        assert!(VerdictEngine::get_action_plan(&OutriderVerdict::Clean).contains("MONITOR"));
        assert!(VerdictEngine::get_action_plan(&OutriderVerdict::Suspicious).contains("TRIAGE"));
        assert!(VerdictEngine::get_action_plan(&OutriderVerdict::Critical).contains("RESPOND"));
    }

    #[test]
    fn row_labels_and_the_weight_table_follow_status() {
        let error = ModuleResult::from_scan("Blind", 0.9, "Failed", 100, ModuleStatus::Error);
        let skipped = ModuleResult::from_scan("Skip", 0.4, "Absent", 90, ModuleStatus::Unsupported);
        let suspect = ModuleResult::from_scan("Maybe", 0.5, "Odd", 40, ModuleStatus::Ok);
        let critical = ModuleResult::from_scan("Hot", 0.95, "Confirmed", 95, ModuleStatus::Ok);
        assert_eq!(error.row_label(), "ERROR");
        assert_eq!(error.score, 0);
        assert_eq!(skipped.row_label(), "UNSUPPORTED");
        assert_eq!(suspect.row_label(), "SUSPECT");
        assert_eq!(critical.row_label(), "CRITICAL");

        let rows = [error, skipped, suspect, critical];
        let table = VerdictEngine::weight_table(&rows);
        assert!(table.contains("Blind"));
        assert!(table.contains("Modules that did not run: 2"));
        assert_eq!(VerdictEngine::not_run_count(&rows), 2);
        assert_eq!(
            VerdictEngine::host_banner(10, 2),
            "VERDICT: SYSTEM LIKELY CLEAN"
        );
        assert_eq!(
            VerdictEngine::host_banner(50, 2),
            "VERDICT: SUSPICIOUS ANOMALIES DETECTED"
        );
        assert_eq!(
            VerdictEngine::host_banner(95, 2),
            "VERDICT: HOST COMPROMISED / HIGH RISK"
        );
    }
}
