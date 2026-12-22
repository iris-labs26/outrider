//! Project Outrider: Core Logic
//! Centralizing threat calculation, reporting, and elevation enforcement.

// Internal module declarations
pub mod base64;
pub mod clusters;
#[cfg(windows)]
pub mod com_session;
pub mod crypto_envelope;
pub mod error;
pub mod exporter;
pub mod offline_evtx;
pub mod offline_hive;
pub mod offline_source;
pub mod outrider_ui;
pub mod privilege_gate;
#[cfg(any(windows, test))]
pub mod process_enum;
pub mod sentinel_sync;
pub(crate) mod sha256;
pub mod terminal_guard;
pub mod verdict_engine;
#[cfg(any(windows, target_os = "linux", test))]
pub mod whitelist;

// Re-exporting key components for a flattened, ergonomic API surface.

#[allow(unused_imports)]
pub use base64::{base64_decode, base64_encode};
#[cfg(any(windows, test))]
#[allow(unused_imports)]
pub use error::{OutriderError, Result};
#[allow(unused_imports)]
pub use exporter::{CarvedSpecimen, ThreatExporter};
#[allow(unused_imports)]
pub use offline_evtx::{EvtxRecord, OfflineEvtx};
#[allow(unused_imports)]
pub use offline_hive::{HiveKey, HiveValue, OfflineHive};
pub use outrider_ui::OutriderUI;
pub use privilege_gate::PrivilegeGate;
pub use sentinel_sync::{SentinelMetadata, SentinelSync};
pub use terminal_guard::TerminalGuard;
pub use verdict_engine::{ModuleResult, ModuleStatus, OutriderVerdict, VerdictEngine};
#[cfg(any(windows, target_os = "linux", test))]
pub use whitelist::Whitelist;

#[cfg(test)]
mod exporter_test;
#[cfg(test)]
mod sentinel_sync_test;
#[cfg(test)]
mod synthetic_adversary_test;
#[cfg(test)]
mod verdict_engine_test;
