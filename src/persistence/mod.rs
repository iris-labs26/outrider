//! Persistence Forensic Module
//!
//! This module contains scouts designed to detect common and advanced persistence mechanisms
//! used by malware and APTs, including Registry Run keys, COM Hijacking, BITS jobs,
//! Scheduled Tasks, and WMI Event Consumers.

pub mod bits_phantom;
pub mod foothold_scout;
pub mod hijack_auditor;
pub mod registry_scout;
pub mod service_scout;
pub mod task_triage;
pub mod wmi_whisperer;

// Re-exporting for ergonomic access in the main orchestrator.
pub use bits_phantom::BitsPhantom;
pub use foothold_scout::FootholdScout;
pub use hijack_auditor::HijackAuditor;
pub use registry_scout::RegistryScout;
pub use service_scout::ServiceScout;
pub use task_triage::TaskTriage;
pub use wmi_whisperer::WmiWhisperer;

#[cfg(test)]
mod bits_phantom_test;
#[cfg(test)]
mod foothold_scout_test;
#[cfg(test)]
mod hijack_auditor_test;
#[cfg(test)]
mod registry_scout_test;
