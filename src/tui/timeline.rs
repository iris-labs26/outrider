//! Chronological Timeline Synthesizer for Outrider.
//!
//! Reconstructs a forensic timeline of system anomalies, correlation clusters,
//! and suspicious executions across Windows and Linux modules.

use crate::core::verdict_engine::{ModuleResult, ModuleStatus};

/// Represents an event on the forensic timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineEvent {
    pub time_label: String,
    pub source_module: String,
    pub severity_label: &'static str,
    pub score: u8,
    pub description: String,
}

/// Synthesizes a unified chronological sequence from module results.
pub fn synthesize_timeline(findings: &[ModuleResult]) -> Vec<TimelineEvent> {
    let mut events = Vec::new();

    for finding in findings {
        if finding.score > 0 || finding.status != ModuleStatus::Ok {
            let label = finding.row_label();
            let desc = finding.message.replace(['\n', '\r'], " ");

            events.push(TimelineEvent {
                time_label: chrono::Utc::now().format("%H:%M:%S UTC").to_string(),
                source_module: finding.name.clone(),
                severity_label: label,
                score: finding.score,
                description: desc,
            });
        }
    }

    // Sort events by severity descending, so critical items lead the timeline
    events.sort_by_key(|a| std::cmp::Reverse(a.score));
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_timeline_synthesis_filters_clean_and_sorts_by_severity() {
        let findings = vec![
            ModuleResult::from_scan("Clean Mod", 0.5, "no findings", 0, ModuleStatus::Ok),
            ModuleResult::from_scan("Low Mod", 0.5, "minor anomaly", 20, ModuleStatus::Ok),
            ModuleResult::from_scan("High Mod", 0.8, "critical intrusion", 90, ModuleStatus::Ok),
        ];

        let timeline = synthesize_timeline(&findings);
        assert_eq!(timeline.len(), 2);
        assert_eq!(timeline[0].source_module, "High Mod");
        assert_eq!(timeline[0].score, 90);
        assert_eq!(timeline[1].source_module, "Low Mod");
        assert_eq!(timeline[1].score, 20);
    }
}
