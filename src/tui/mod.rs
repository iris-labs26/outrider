//! TUI Module: Interactive Tactical Forensic Interface.
//!
//! Provides a responsive, Elm/MVU multi-pane terminal interface for hands-on
//! operator inspection, finding drill-down, and real-time triage navigation.

pub mod app;
pub mod hex_view;
pub mod scanning;
pub mod state;
pub mod timeline;
pub mod ui;

pub use app::LiveTuiSession;
pub use state::TuiState;
