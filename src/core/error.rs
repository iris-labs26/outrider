//! Failures a scout returns when a read does not complete.
//!
//! Callers turn these into `ModuleStatus::Error` and score 0. This type does not retry and does not write the target.

use thiserror::Error;

/// Centralized error type for the Outrider engine.
/// Categorizes failures to enable structured triage and downstream correlation.
#[allow(dead_code)]
#[derive(Error, Debug)]
pub enum OutriderError {
    #[error("Access Denied: Elevation required for this forensic operation.")]
    AccessDenied,

    #[cfg(windows)]
    #[error("Registry Failure: Could not access or enumerate key '{0}'.")]
    RegistryError(String),

    #[cfg(windows)]
    #[error("COM Failure: Initialization or object creation failed ({0}).")]
    ComError(String),

    #[error("PE Parsing Failure: The system DLL on disk is malformed or inaccessible ({0}).")]
    MalformedPe(String),

    #[error("Memory Interrogation Failure: Failed to query or read remote process memory.")]
    MemoryError,

    #[cfg(windows)]
    #[error("WMI Failure: Could not connect to namespace or execute query.")]
    WmiError,

    #[cfg(windows)]
    #[error("Event Log Failure: Security log is inaccessible or event rendering failed.")]
    EventLogError,

    #[cfg(windows)]
    #[error("Windows API Error: {0}")]
    WinApiError(#[from] windows::core::Error),

    #[error("IO Error: {0}")]
    IoError(#[from] std::io::Error),

    #[error("Internal Logic Error: {0}")]
    Internal(String),
}

/// A specialized Result type for Outrider operations.
#[allow(dead_code)]
pub type Result<T> = std::result::Result<T, OutriderError>;
