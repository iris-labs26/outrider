//! Verdict Engine: The analytical brain of Outrider.
//!
//! This module processes findings from all scanning modules, applying a weighted
//! scoring algorithm and high-impact overrides to produce a final system-wide
//! threat assessment.

use serde::{Deserialize, Serialize};

/// Represents the final categorical assessment of the system's security state.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum OutriderVerdict {
    /// No significant anomalies detected. Standard baseline.
    Clean,
    /// Heuristics indicate potential staging, reconnaissance, or minor anomalies.
    Suspicious,
    /// Confirmed indicators of compromise (IoC) or active anti-forensics detected.
    Critical,
}

/// Whether a module produced a score the host verdict may use.
///
/// `Error` and `Unsupported` are not threat scores. A failed read must not
/// look like a clean module.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModuleStatus {
    /// The module finished and `score` is a finding score.
    Ok,
    /// The module does not run on this host.
    Unsupported,
    /// The module did not finish. `score` is ignored.
    Error,
}

/// The standardized output structure for every scanning module in Outrider.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ModuleResult {
    /// The display name of the scanning module.
    pub name: String,
    /// A human-readable summary of the specific findings.
    pub message: String,
    /// The raw threat score (0-100) assigned by the module.
    /// Ignored unless `status` is `Ok`.
    pub score: u8,
    /// The relative importance of this module in the final calculation (0.0 - 1.0).
    pub weight: f32,
    /// Completion state. Error and Unsupported rows stay out of the host score.
    pub status: ModuleStatus,
}

impl ModuleResult {
    /// Builds a row from a module return. Non-ok rows keep score 0 so a
    /// leftover number cannot enter the host score or the sync block.
    pub fn from_scan(
        name: impl Into<String>,
        weight: f32,
        message: impl Into<String>,
        score: u8,
        status: ModuleStatus,
    ) -> Self {
        let score = if status == ModuleStatus::Ok { score } else { 0 };
        Self {
            name: name.into(),
            message: message.into(),
            score,
            weight,
            status,
        }
    }

    /// Dashboard and text-report label for this row.
    pub fn row_label(&self) -> &'static str {
        match self.status {
            ModuleStatus::Error => "ERROR",
            ModuleStatus::Unsupported => "UNSUPPORTED",
            ModuleStatus::Ok => match self.score {
                0..=10 => "CLEAN",
                11..=60 => "SUSPECT",
                _ => "CRITICAL",
            },
        }
    }
}

/// A stateless engine responsible for aggregating and interpreting module results.
pub struct VerdictEngine;

impl VerdictEngine {
    /// Host score is the weighted average of rows with status `Ok`.
    ///
    /// A single module raises that average only when its own score is at
    /// least 90 and its weight is at least 0.8. Error and Unsupported rows
    /// are omitted. An empty scored set is 0, which is not a clean sweep:
    /// the dashboard states that no module completed.
    pub fn calculate(results: &[ModuleResult]) -> u8 {
        let scored: Vec<&ModuleResult> = results
            .iter()
            .filter(|r| r.status == ModuleStatus::Ok)
            .collect();
        if scored.is_empty() {
            return 0;
        }

        // Floor: weight >= 0.8 and score >= 90. A 35 from a heavy module
        // stays a module score and does not become the host score.
        let floor = scored
            .iter()
            .filter(|r| r.weight >= 0.8 && r.score >= 90)
            .map(|r| r.score)
            .max()
            .unwrap_or(0);

        let mut total_weighted_score = 0.0;
        let mut total_weights = 0.0;

        for res in &scored {
            total_weighted_score += (res.score as f32) * res.weight;
            total_weights += res.weight;
        }

        let base_score = if total_weights > 0.0 {
            (total_weighted_score / total_weights).round() as u8
        } else {
            0
        };

        base_score.max(floor)
    }

    /// How many modules finished and contributed a score.
    pub fn completed_count(results: &[ModuleResult]) -> usize {
        results
            .iter()
            .filter(|r| r.status == ModuleStatus::Ok)
            .count()
    }

    /// How many modules did not produce a score.
    pub fn not_run_count(results: &[ModuleResult]) -> usize {
        results.len() - Self::completed_count(results)
    }

    /// Host line. A sweep where every module failed is not "likely clean".
    pub fn host_banner(score: u8, completed: usize) -> &'static str {
        if completed == 0 {
            "VERDICT: NO MODULE COMPLETED"
        } else {
            match score {
                0..=30 => "VERDICT: SYSTEM LIKELY CLEAN",
                31..=70 => "VERDICT: SUSPICIOUS ANOMALIES DETECTED",
                _ => "VERDICT: HOST COMPROMISED / HIGH RISK",
            }
        }
    }

    /// Weight table printed beside the dashboard so a module score is not
    /// read as the host score.
    pub fn weight_table(results: &[ModuleResult]) -> String {
        let mut lines = String::from("Module weights (floor: score >= 90 and weight >= 0.8)\n");
        for res in results {
            lines.push_str(&format!("  {:<20} {:>4.2}\n", res.name, res.weight));
        }
        lines.push_str(&format!(
            "Modules that did not run: {}\n",
            Self::not_run_count(results)
        ));
        lines
    }

    /// Determines the categorical verdict based on the calculated score.
    pub fn get_verdict(score: u8) -> OutriderVerdict {
        match score {
            0..=30 => OutriderVerdict::Clean,
            31..=70 => OutriderVerdict::Suspicious,
            _ => OutriderVerdict::Critical,
        }
    }

    /// Dashboard line for the same next step as `SentinelSync`.
    ///
    /// The scout prints this. It does not launch a collector and it does not
    /// isolate the host.
    pub fn get_action_plan(verdict: &OutriderVerdict) -> &'static str {
        match verdict {
            OutriderVerdict::Clean => {
                "MONITOR: No immediate action required. Sync priority is ROUTINE: Snapshot Only."
            }
            OutriderVerdict::Suspicious => {
                "TRIAGE: Anomalies detected. Sync priority is ELEVATED: Targeted Artifact Collection."
            }
            OutriderVerdict::Critical => {
                "RESPOND: HIGH RISK. Sync priority is IMMEDIATE: Full Forensic Dump & MFT Analysis. The operator decides containment."
            }
        }
    }

    /// Returns a human-readable summary of the risk level.
    #[allow(dead_code)]
    pub fn get_risk_label(score: u8) -> &'static str {
        if score > 90 {
            "IMMINENT THREAT"
        } else if score > 70 {
            "HIGH RISK"
        } else if score > 40 {
            "ELEVATED ANOMALIES"
        } else if score > 15 {
            "MINOR IRREGULARITIES"
        } else {
            "STABLE"
        }
    }
}
