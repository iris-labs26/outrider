//! Identity & Privilege Forensic Module
//!
//! This module provides capabilities for auditing process token privileges.
//! It identifies non-system processes that possess high-impact rights (e.g., SeDebugPrivilege)
//! which are often used by malware for credential dumping or kernel-level tampering.

pub mod credential_auditor;
pub mod token_scout;

// Re-exporting for ergonomic access in the main orchestrator.
pub use credential_auditor::CredentialAuditor;
pub use token_scout::TokenScout;

#[cfg(test)]
mod credential_auditor_test;
#[cfg(test)]
mod token_scout_test;
