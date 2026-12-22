//! Compliance & Anti-Forensic Module
//!
//! This module provides capabilities for detecting evidence of anti-forensic
//! activity, policy tampering, and timeline manipulation. It ensures the target
//! system adheres to security standards and flags attempts to hide malicious tracks.

pub mod event_gap_detector;
pub mod exclusion_auditor;
pub mod execution_scout;
pub mod policy_auditor;
pub mod quantum_auditor;
pub mod shadow_auditor;
pub mod time_stomp_finder;
pub mod trace_auditor;

// Re-exporting for ergonomic access in the main orchestrator.
pub use event_gap_detector::EventGapDetector;
pub use exclusion_auditor::ExclusionAuditor;
pub use execution_scout::ExecutionScout;
pub use policy_auditor::PolicyAuditor;
pub use quantum_auditor::QuantumAuditor;
pub use shadow_auditor::ShadowAuditor;
pub use time_stomp_finder::TimeStompFinder;
pub use trace_auditor::TraceAuditor;

#[cfg(test)]
mod event_gap_detector_test;
#[cfg(test)]
mod exclusion_auditor_test;
#[cfg(test)]
mod quantum_auditor_test;
#[cfg(test)]
mod shadow_auditor_test;
#[cfg(test)]
mod time_stomp_finder_test;
#[cfg(test)]
mod trace_auditor_test;
