//! Integrity scouts: syscall prologues and loaded drivers.
//!
//! `unhooker` is compiled in and is not on the default sweep.

pub mod driver_scout;
pub mod patch_auditor;
pub mod syscall_auditor;
pub mod unhooker;

pub use driver_scout::DriverScout;
pub use patch_auditor::PatchAuditor;
pub use syscall_auditor::SyscallAuditor;
// Not called by the default sweep. Kept so the overlay stays in the crate.
#[allow(unused_imports)]
pub use unhooker::Unhooker;

#[cfg(test)]
mod driver_scout_test;
#[cfg(test)]
mod patch_auditor_test;
#[cfg(test)]
mod syscall_auditor_test;
