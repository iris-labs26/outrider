//! Sentinel Sync: Cross-Agent Forensic Data Interoperability.
//!
//! This module facilitates communication between Outrider (the scout) and
//! SENTINEL (the deep-forensics collector). It translates high-level threat
//! scores into actionable forensic priorities.

use crate::core::verdict_engine::{ModuleResult, ModuleStatus, OutriderVerdict};
use serde::{Deserialize, Serialize};

/// Metadata structure used to pass forensic context to subsequent analysis agents.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SentinelMetadata {
    /// The urgency level for the follow-up investigation (e.g., IMMEDIATE, ELEVATED).
    pub target_priority: String,
    /// The high-level action suggested by Outrider (e.g., Full Forensic Dump).
    pub recommended_action: String,
    /// One row per module the sweep ran, including a low score and an error.
    pub critical_artifacts: Vec<SyncArtifact>,
    /// The version of the Ghost Protocol being utilized for tracking.
    pub ghost_protocol_version: String,
}

/// One module from the sweep. Sentinel filters on `score` and `status`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SyncArtifact {
    /// Display name from `SWEEP_MODULES`. Covered by `body_sha256` through `sentinel_sync`.
    pub module: String,
    /// Domain from `module_domain`. An unknown name is `Unmapped`.
    pub domain: String,
    /// Module score. Zero when `status` is not `Ok`.
    pub score: u8,
    /// `Ok`, `Error`, or `Unsupported`. A low score and an error are both rows.
    pub status: ModuleStatus,
}

/// Names and weights `main` runs, in sweep order.
pub const SWEEP_MODULES: &[(&str, f32)] = &[
    ("Token Scout", 0.95),
    ("Syscall Auditor", 1.0),
    ("Driver Scout", 0.9),
    ("RWX Hunter", 1.0),
    ("PEB Walker", 0.85),
    ("Lineage Scout", 0.7),
    ("Ghost Hunter", 0.95),
    ("APC Hunter", 0.95),
    ("Socket Ghost", 0.8),
    ("DNS Interrogator", 0.6),
    ("Pipe Audit", 0.75),
    ("Hijack Auditor", 0.95),
    ("WMI Whisperer", 0.9),
    ("Task Triage", 0.75),
    ("BITS Phantom", 0.8),
    ("Registry Scout", 0.7),
    ("Service Scout", 0.75),
    ("Event Gap Detector", 0.85),
    ("Policy Auditor", 0.90),
    ("Exclusion Auditor", 0.90),
    ("Patch Auditor", 0.90),
    ("Foothold Scout", 0.90),
    ("Beacon Hunter", 0.85),
    ("Shadow Auditor", 0.90),
    ("Trace Auditor", 0.85),
    ("Credential Auditor", 0.95),
    ("Time Stomp Finder", 0.75),
    ("Execution Scout", 0.7),
    ("Quantum Auditor", 0.55),
];

/// Linux process scouts. Weights stay under 0.8 so one row cannot floor the host.
#[cfg(target_os = "linux")]
pub const LINUX_SWEEP_MODULES: &[(&str, f32)] = &[
    ("Capability Scout", 0.75),
    ("Map Scout", 0.75),
    ("Parent Scout", 0.75),
    ("Socket Scout", 0.75),
    ("Module Scout", 0.75),
    ("Preload Scout", 0.75),
    ("Cron Scout", 0.75),
    ("Login Scout", 0.75),
    ("Unit Scout", 0.75),
    ("Memfd Hunter", 0.75),
    ("eBPF Auditor", 0.75),
    ("PAM Scout", 0.75),
    ("Breakout Scout", 0.75),
    ("Packet Scout", 0.75),
    ("Audit Auditor", 0.75),
    ("Relocation Scout", 0.75),
    ("Kmod Scout", 0.85),
    ("Quantum Scout", 0.55),
];

/// Weight for a module in [`SWEEP_MODULES`].
pub fn sweep_weight(name: &str) -> f32 {
    SWEEP_MODULES
        .iter()
        .find(|(module, _)| *module == name)
        .map(|(_, weight)| *weight)
        .unwrap_or(0.0)
}

/// Weight for a module in [`LINUX_SWEEP_MODULES`].
#[cfg(target_os = "linux")]
pub fn linux_sweep_weight(name: &str) -> f32 {
    LINUX_SWEEP_MODULES
        .iter()
        .find(|(module, _)| *module == name)
        .map(|(_, weight)| *weight)
        .unwrap_or(0.0)
}

/// Orchestrates the synchronization metadata emitted for downstream forensic triage pipelines.
pub struct SentinelSync;

impl SentinelSync {
    /// Generates a "Sync Block" that allows SENTINEL to ingest Outrider's findings
    /// and adjust its forensic depth accordingly.
    ///
    /// # Parameters
    /// * `results` - The full list of module findings.
    /// * `verdict` - The final system verdict.
    pub fn generate_sync_data(
        results: &[ModuleResult],
        verdict: &OutriderVerdict,
    ) -> SentinelMetadata {
        let mut critical_artifacts = Vec::new();
        let mut seen = std::collections::HashSet::new();

        // Every module in the sweep has a domain, including a low score and an error.
        // A repeat of the same module is one row.
        for res in results {
            if !seen.insert(res.name.clone()) {
                continue;
            }
            critical_artifacts.push(SyncArtifact {
                module: res.name.clone(),
                domain: module_domain(&res.name).to_string(),
                score: res.score,
                status: res.status,
            });
        }

        // Determine the overall priority and recommended follow-up action based on the verdict.
        let (priority, action) = match verdict {
            OutriderVerdict::Critical => ("IMMEDIATE".into(), "Full Forensic Dump & MFT Analysis"),
            OutriderVerdict::Suspicious => ("ELEVATED".into(), "Targeted Artifact Collection"),
            OutriderVerdict::Clean => ("ROUTINE".into(), "Snapshot Only"),
        };

        SentinelMetadata {
            target_priority: priority,
            recommended_action: action.into(),
            critical_artifacts,
            ghost_protocol_version: "2026.1-STABLE".into(),
        }
    }
}

/// One domain per module that `main` runs. An unknown name stays visible as `Unmapped`.
fn module_domain(name: &str) -> &'static str {
    match name {
        "Token Scout" | "Capability Scout" | "Credential Auditor" => "Identity",
        "Map Scout" => "Memory/Process",
        "Parent Scout" => "Memory/Lineage",
        "Socket Scout" => "Network/Volatile",
        "Syscall Auditor" | "RWX Hunter" | "PEB Walker" | "Memfd Hunter" | "Patch Auditor"
        | "Ghost Hunter" | "APC Hunter" => "Memory/Process",
        "Lineage Scout" | "Breakout Scout" => "Memory/Lineage",
        "Driver Scout" | "Module Scout" | "eBPF Auditor" | "Kmod Scout" => "Integrity/Drivers",
        "Socket Ghost" | "DNS Interrogator" | "BITS Phantom" | "Beacon Hunter" | "Packet Scout" => {
            "Network/Volatile"
        }
        "Pipe Audit" => "IPC/Pipes",
        "Registry Scout" | "Hijack Auditor" | "Task Triage" | "WMI Whisperer" | "Preload Scout"
        | "Cron Scout" | "Login Scout" | "PAM Scout" => "Persistence/Registry",
        "Service Scout" | "Unit Scout" => "Persistence/Services",
        "Foothold Scout" | "Relocation Scout" => "Persistence/Subsystems",
        "Execution Scout" => "Execution/Amcache",
        "Event Gap Detector" | "Time Stomp Finder" => "EventLogs/FileSystem",
        "Policy Auditor" | "Exclusion Auditor" => "Compliance/Policy",
        "Quantum Auditor" | "Quantum Scout" => "Compliance/Cryptography",
        "Shadow Auditor" | "Trace Auditor" | "Audit Auditor" => "Compliance/AntiForensics",
        _ => "Unmapped",
    }
}
