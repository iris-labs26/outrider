//! Memory Forensic Module
//!
//! This module provides capabilities for inspecting the memory space of running processes
//! to detect shellcode injection, process masquerading, and RWX anomalies.

pub mod apc_hunter;
#[cfg(test)]
mod apc_hunter_test;
pub mod ghost_hunter;
#[cfg(test)]
mod ghost_hunter_test;
pub mod lineage_scout;
pub mod payload_carver;
pub mod peb_walker;
pub mod rwx_hunter;

// Re-exporting for ergonomic access in the main orchestrator.
pub use apc_hunter::ApcHunter;
pub use ghost_hunter::GhostHunter;
pub use lineage_scout::LineageScout;
pub use peb_walker::PebWalker;
pub use rwx_hunter::RwxHunter;
