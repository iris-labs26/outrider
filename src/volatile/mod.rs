//! Volatile Data Forensic Module
//!
//! This module provides capabilities for inspecting volatile system state that is
//! lost upon reboot, including active network connections, the DNS resolver cache,
//! and the local Named Pipe namespace.

pub mod beacon_hunter;
pub mod dns_interrogator;
pub mod pipe_audit;
pub mod socket_ghost;

// Re-exporting for ergonomic access in the main orchestrator.
pub use beacon_hunter::BeaconHunter;
pub use dns_interrogator::DnsInterrogator;
pub use pipe_audit::PipeAudit;
pub use socket_ghost::SocketGhost;

#[cfg(test)]
mod beacon_hunter_test;
#[cfg(test)]
mod dns_interrogator_test;
#[cfg(test)]
mod socket_ghost_test;
