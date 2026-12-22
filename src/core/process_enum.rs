//! Shared process-id enumeration.
//!
//! `EnumProcesses` does not fail when the buffer is short. If `cbNeeded`
//! equals the buffer size, the list may be incomplete, so the caller doubles
//! the buffer up to a hard cap and records truncation when the cap is hit.

#[cfg(windows)]
use crate::core::{OutriderError, Result as OutriderResult};

/// First `EnumProcesses` slot count.
#[cfg_attr(not(windows), allow(dead_code))]
pub const PROCESS_ENUM_START: usize = 1024;
/// Hard cap on process slots. Past this the list is marked truncated.
pub const PROCESS_ENUM_CAP: usize = 16_384;

/// PIDs from one completed enumeration.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PidSnapshot {
    pub pids: Vec<u32>,
    pub truncated: bool,
}

/// What one `EnumProcesses` result means for the buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessEnumStep {
    /// `count` slots are valid. `truncated` is set only at the hard cap.
    Done { count: usize, truncated: bool },
    /// Call again with this many slots.
    Grow { next: usize },
}

/// `cb_needed` is the byte count written. Equality with the buffer means grow.
pub fn process_enum_step(capacity: usize, cb_needed: u32) -> ProcessEnumStep {
    let buf_bytes = capacity.saturating_mul(std::mem::size_of::<u32>());
    let needed = cb_needed as usize;
    if needed < buf_bytes {
        ProcessEnumStep::Done {
            count: needed / std::mem::size_of::<u32>(),
            truncated: false,
        }
    } else if capacity >= PROCESS_ENUM_CAP {
        ProcessEnumStep::Done {
            count: capacity.min(needed / std::mem::size_of::<u32>()),
            truncated: true,
        }
    } else {
        ProcessEnumStep::Grow {
            next: capacity.saturating_mul(2).min(PROCESS_ENUM_CAP),
        }
    }
}

/// Appends the truncation sentence when the process list hit the cap.
pub fn note_truncation(message: &str, truncated: bool) -> String {
    if truncated {
        format!("{message} Process list truncated.")
    } else {
        message.to_string()
    }
}

/// Enumerates process ids, growing the buffer until it fits or the cap is hit.
#[cfg(windows)]
pub unsafe fn enumerate_pids() -> OutriderResult<PidSnapshot> {
    use windows::Win32::System::ProcessStatus::EnumProcesses;

    let mut capacity = PROCESS_ENUM_START;
    loop {
        let mut pids = vec![0u32; capacity];
        let mut cb_needed = 0u32;
        let bytes = (capacity * std::mem::size_of::<u32>()) as u32;
        unsafe {
            EnumProcesses(pids.as_mut_ptr(), bytes, &mut cb_needed)
                .map_err(|_| OutriderError::Internal("Failed to enumerate processes".into()))?;
        }
        match process_enum_step(capacity, cb_needed) {
            ProcessEnumStep::Done { count, truncated } => {
                pids.truncate(count);
                return Ok(PidSnapshot { pids, truncated });
            }
            ProcessEnumStep::Grow { next } => capacity = next,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_buffer_grows_until_the_cap() {
        let first = process_enum_step(1024, (1024 * 4) as u32);
        assert_eq!(first, ProcessEnumStep::Grow { next: 2048 });

        let at_cap = process_enum_step(PROCESS_ENUM_CAP, (PROCESS_ENUM_CAP * 4) as u32);
        assert_eq!(
            at_cap,
            ProcessEnumStep::Done {
                count: PROCESS_ENUM_CAP,
                truncated: true,
            }
        );
    }

    #[test]
    fn a_smaller_result_is_complete() {
        let step = process_enum_step(1024, 12);
        assert_eq!(
            step,
            ProcessEnumStep::Done {
                count: 3,
                truncated: false,
            }
        );
    }

    #[test]
    fn truncation_is_written_into_the_message() {
        assert_eq!(
            note_truncation("Clean.", true),
            "Clean. Process list truncated."
        );
        assert_eq!(note_truncation("Clean.", false), "Clean.");
    }
}
