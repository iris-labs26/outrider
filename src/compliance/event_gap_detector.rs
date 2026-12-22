//! Security-log continuity.
//!
//! Scores a cleared log (1102), an event-log service stop (1100), a record-id
//! drop, and a gap that sits beside those anchors. An idle gap alone is
//! reported and not scored. Does not write the log.

#[cfg(any(windows, target_os = "linux", test))]
use chrono::{DateTime, Utc};
#[cfg(any(windows, target_os = "linux", test))]
use regex::Regex;
#[cfg(any(windows, target_os = "linux", test))]
use std::sync::OnceLock;
#[cfg(windows)]
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
    EvtRender, EvtRenderEventXml,
};
#[cfg(windows)]
use windows::core::{PCWSTR, w};

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::{OutriderError, Result as OutriderResult};

/// Security log event: the audit log was cleared.
#[cfg(any(windows, target_os = "linux", test))]
const EVENT_LOG_CLEARED: u32 = 1102;
/// Security log event: the event log service shut down.
#[cfg(any(windows, target_os = "linux", test))]
const EVENT_SERVICE_STOPPED: u32 = 1100;
#[cfg(any(windows, target_os = "linux", test))]
const IDLE_GAP_SECS: i64 = 3600;
/// Missing record ids between two retained events.
#[cfg(any(windows, target_os = "linux", test))]
const RECORD_HOLE: u64 = 100;
/// Cap on one rendered event. Larger XML is skipped, not allocated.
#[cfg(windows)]
const MAX_EVENT_XML: u32 = 65_536;

/// The Event Gap Detector forensic tool.
///
/// A time gap is context. It is scored only when it sits beside a cleared-log
/// event (1102) or an event-log service stop (1100). A sudden drop in record
/// ids is scored on its own. An idle workstation is not anti-forensic.
pub struct EventGapDetector;

/// One Security event used by the scorer. Newest-first once sorted.
#[cfg(any(windows, target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LogObservation {
    pub system_time: DateTime<Utc>,
    pub event_id: u32,
    pub record_id: Option<u64>,
}

#[cfg(any(windows, target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GapAssessment {
    pub score: u8,
    pub summary: String,
}

impl EventGapDetector {
    /// Checks the Security log for a clear, a service stop, or a record-id drop.
    /// The live Security channel, unless the operator named an export.
    pub fn scan_with(evtx: Option<&str>, follow: &[String]) -> (String, u8, ModuleStatus) {
        if let Some(path) = evtx {
            return export_scan(path, follow);
        }
        Self::scan()
    }

    /// Live Security channel. A failed read is `Error` and score 0.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("Event Log Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Event log analysis is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Reads the newest contiguous Security events, then separately checks for any Security
    /// log clear (`1102`) outside the newest window without splicing sparse events into gap math.
    ///
    /// Does not clear or write the log. A failed channel open is `Err`.
    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let events = unsafe { Self::collect(w!("*"), 100)? };
        let events = merge_observations(events);
        let mut assessment = Self::assess_log(&events);

        // Only query outside the newest 100 events for 1102 (Security log cleared);
        // never mix sparse older events into contiguous gap / record-id-hole math, and
        // do not alert on historical normal shutdown 1100 events.
        if !events.iter().any(|e| e.event_id == EVENT_LOG_CLEARED)
            && let Ok(clears) = unsafe { Self::collect(w!("*[System[(EventID=1102)]]"), 5) }
            && !clears.is_empty()
        {
            assessment.score = assessment.score.max(90);
            assessment.summary = format!("Security log cleared (1102) | {}", assessment.summary);
        }
        Ok((assessment.summary, assessment.score))
    }

    /// `EvtQuery` on the Security channel, newest first, capped at `limit`.
    ///
    /// Closes the query and event handles. Read-only.
    #[cfg(windows)]
    unsafe fn collect(query: PCWSTR, limit: usize) -> OutriderResult<Vec<LogObservation>> {
        let channel = w!("Security");
        let query_handle = unsafe {
            EvtQuery(
                None,
                channel,
                query,
                EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
            )
            .map_err(|_| OutriderError::EventLogError)?
        };

        let mut slots = vec![0isize; limit.max(1)];
        let mut returned = 0u32;
        let mut observations = Vec::new();

        if unsafe { EvtNext(query_handle, &mut slots[..], 2000, 0, &mut returned).is_ok() } {
            let count = (returned as usize).min(slots.len());
            for slot in slots.iter().take(count) {
                let event_handle = EVT_HANDLE(*slot);
                if let Ok(xml) = unsafe { Self::render_event_xml(event_handle) }
                    && let Some(observation) = Self::observation_from_xml(&xml)
                {
                    observations.push(observation);
                }
                let _ = unsafe { EvtClose(event_handle) };
            }
        }
        let _ = unsafe { EvtClose(query_handle) };
        Ok(observations)
    }

    /// Renders an event handle into XML, refusing buffers above [`MAX_EVENT_XML`].
    #[cfg(windows)]
    unsafe fn render_event_xml(event: EVT_HANDLE) -> OutriderResult<String> {
        let mut buffer_used = 0;
        let mut property_count = 0;

        let _ = unsafe {
            EvtRender(
                None,
                event,
                EvtRenderEventXml.0,
                0,
                None,
                &mut buffer_used,
                &mut property_count,
            )
        };

        if buffer_used == 0 || buffer_used > MAX_EVENT_XML {
            return Err(OutriderError::EventLogError);
        }

        let mut buffer = vec![0u16; (buffer_used / 2) as usize];
        unsafe {
            EvtRender(
                None,
                event,
                EvtRenderEventXml.0,
                buffer_used,
                Some(buffer.as_mut_ptr() as *mut _),
                &mut buffer_used,
                &mut property_count,
            )
            .map_err(|_| OutriderError::EventLogError)?
        };

        Ok(String::from_utf16_lossy(&buffer)
            .trim_matches(char::from(0))
            .to_string())
    }

    /// Extracts log observations from an exported XML string or raw binary EVTX (`ElfFile\0`).
    #[cfg(any(windows, target_os = "linux", test))]
    pub(crate) fn observations_from_export(bytes: &[u8]) -> Result<Vec<LogObservation>, String> {
        if bytes.starts_with(b"ElfFile\0") {
            let evtx = crate::core::OfflineEvtx::parse(bytes).map_err(|e| e.to_string())?;
            let records = evtx.extract_records().map_err(|e| e.to_string())?;
            let mut observations = Vec::new();
            for r in records {
                observations.push(LogObservation {
                    system_time: r.system_time,
                    event_id: r.event_id,
                    record_id: Some(r.record_id),
                });
            }
            return Ok(merge_observations(observations));
        }
        let text = export_text(bytes)?;
        let trimmed = text.trim_start_matches('\u{feff}').trim();
        if !trimmed.starts_with('<') {
            return Err("unknown EVTX header".to_string());
        }
        let mut events = Vec::new();
        let mut rest = trimmed;
        while events.len() < 256 {
            let Some(start) = rest.find("<Event") else {
                break;
            };
            let after = &rest[start..];
            let Some(end) = after.find("</Event>") else {
                break;
            };
            let chunk = &after[..end + "</Event>".len()];
            if let Some(observation) = Self::observation_from_xml(chunk) {
                events.push(observation);
            }
            rest = &after[end + "</Event>".len()..];
        }
        if events.is_empty() {
            return Err("export contained no timed events".to_string());
        }
        Ok(merge_observations(events))
    }

    /// Pulls the SystemTime attribute from Windows Event XML.
    #[cfg(any(windows, target_os = "linux", test))]
    pub(crate) fn extract_timestamp(xml: &str) -> Option<DateTime<Utc>> {
        let re = system_time_pattern();
        let caps = re.captures(xml)?;
        let dt = DateTime::parse_from_rfc3339(&caps[1]).ok()?;
        Some(dt.with_timezone(&Utc))
    }

    /// Parses one rendered event. A missing timestamp cannot be ordered, so it is dropped.
    #[cfg(any(windows, target_os = "linux", test))]
    pub(crate) fn observation_from_xml(xml: &str) -> Option<LogObservation> {
        let system_time = Self::extract_timestamp(xml)?;
        let event_id = event_id_pattern()
            .captures(xml)
            .and_then(|caps| caps[1].parse().ok())
            .unwrap_or(0);
        let record_id = record_id_pattern()
            .captures(xml)
            .and_then(|caps| caps[1].parse().ok());
        Some(LogObservation {
            system_time,
            event_id,
            record_id,
        })
    }

    /// Scores clears, service stops, and record-id drops. Idle gaps stay context.
    #[cfg(any(windows, target_os = "linux", test))]
    pub(crate) fn assess_log(events_newest_first: &[LogObservation]) -> GapAssessment {
        let mut findings = Vec::new();
        let mut context = Vec::new();

        let has_clear = events_newest_first
            .iter()
            .any(|event| event.event_id == EVENT_LOG_CLEARED);
        let has_stop = events_newest_first
            .iter()
            .any(|event| event.event_id == EVENT_SERVICE_STOPPED);

        let mut continuity_findings = Vec::new();
        let mut time_gaps = Vec::new();
        for pair in events_newest_first.windows(2) {
            let newer = &pair[0];
            let older = &pair[1];
            let gap = newer
                .system_time
                .signed_duration_since(older.system_time)
                .num_seconds()
                .abs();
            if gap > IDLE_GAP_SECS {
                let line = format!("{}s gap at {}", gap, older.system_time.to_rfc3339());
                if is_anchor(newer.event_id) || is_anchor(older.event_id) {
                    time_gaps.push(line);
                } else {
                    context.push(line);
                }
            }
            if let (Some(newer_id), Some(older_id)) = (newer.record_id, older.record_id) {
                if newer_id < older_id {
                    continuity_findings.push(format!(
                        "record id dropped from {} to {}",
                        older_id, newer_id
                    ));
                } else if newer_id > older_id.saturating_add(RECORD_HOLE) {
                    continuity_findings.push(format!(
                        "record id hole of {} between {} and {}",
                        newer_id - older_id,
                        newer_id,
                        older_id
                    ));
                }
            }
        }

        // Event ID 1100 is emitted on every normal Windows shutdown/reboot. Score it as
        // anti-forensic tampering only when paired with a record-id anomaly or log clear (1102).
        let stop_suspicious = has_stop && (has_clear || !continuity_findings.is_empty());
        if has_clear {
            findings.push("Security log cleared (1102)".to_string());
        }
        if stop_suspicious {
            findings.push("Event log service stopped (1100)".to_string());
        }
        if has_clear || stop_suspicious {
            findings.extend(time_gaps);
        } else {
            context.extend(time_gaps);
        }
        findings.extend(continuity_findings);

        let mut score: u16 = 0;
        if has_clear {
            score = 90;
        } else if stop_suspicious {
            score = 40;
        }
        let drops = findings
            .iter()
            .filter(|line| line.contains("record id"))
            .count();
        if drops > 0 && score < 90 {
            score += 35;
        }
        let scored_gaps = findings.iter().filter(|line| line.contains("gap")).count();
        if scored_gaps > 0 && score < 90 {
            score += 20;
        }

        let score = score.min(100) as u8;
        let summary = if score == 0 && context.is_empty() {
            "Security Event Log continuity verified. No significant gaps found.".to_string()
        } else if score == 0 {
            format!(
                "No log-clear or service-stop event. Unscored idle gaps: {}",
                join_capped(&context)
            )
        } else {
            format!("Anti-forensic indicators: {}", join_capped(&findings))
        };

        GapAssessment { score, summary }
    }
}

#[cfg(any(windows, target_os = "linux", test))]
fn is_anchor(event_id: u32) -> bool {
    event_id == EVENT_LOG_CLEARED || event_id == EVENT_SERVICE_STOPPED
}

#[cfg(any(windows, target_os = "linux", test))]
fn join_capped(lines: &[String]) -> String {
    const CAP: usize = 8;
    if lines.len() <= CAP {
        lines.join(" | ")
    } else {
        format!("{} | …", lines[..CAP].join(" | "))
    }
}

fn export_scan(path: &str, follow: &[String]) -> (String, u8, ModuleStatus) {
    let followed = crate::core::offline_source::path_is_followed(path, follow);
    let bytes = match crate::core::offline_source::read_capped(path, followed) {
        Ok(bytes) => bytes,
        Err(err) => {
            return (
                format!("Event Log Analysis Failed: {err}"),
                0,
                ModuleStatus::Error,
            );
        }
    };
    #[cfg(any(windows, target_os = "linux", test))]
    {
        match EventGapDetector::observations_from_export(&bytes) {
            Ok(events) => {
                let assessed = EventGapDetector::assess_log(&events);
                (assessed.summary, assessed.score, ModuleStatus::Ok)
            }
            Err(err) => (
                format!("Event Log Analysis Failed: {err}"),
                0,
                ModuleStatus::Error,
            ),
        }
    }
    #[cfg(not(any(windows, target_os = "linux", test)))]
    {
        let _ = bytes;
        (
            "Event log analysis is not supported on this platform.".to_string(),
            0,
            ModuleStatus::Unsupported,
        )
    }
}

#[cfg(any(windows, target_os = "linux", test))]
fn export_text(bytes: &[u8]) -> Result<String, String> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        if !bytes.len().is_multiple_of(2) {
            return Err("unknown EVTX header".to_string());
        }
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        return String::from_utf16(&units).map_err(|_| "unknown EVTX header".to_string());
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8(bytes.to_vec()).map_err(|_| "unknown EVTX header".to_string())
}

#[cfg(any(windows, target_os = "linux", test))]
fn merge_observations(mut events: Vec<LogObservation>) -> Vec<LogObservation> {
    events.sort_by(|left, right| {
        right
            .system_time
            .cmp(&left.system_time)
            .then(right.record_id.cmp(&left.record_id))
    });
    let mut seen = std::collections::HashSet::new();
    events.retain(|event| match event.record_id {
        Some(id) => seen.insert(id),
        None => true,
    });
    events
}

#[cfg(any(windows, target_os = "linux", test))]
fn system_time_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| Regex::new(r"SystemTime='([^']+)'").expect("timestamp pattern"))
}

#[cfg(any(windows, target_os = "linux", test))]
fn event_id_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN
        .get_or_init(|| Regex::new(r"(?i)<EventID[^>]*>(\d+)</EventID>").expect("event id pattern"))
}

#[cfg(any(windows, target_os = "linux", test))]
fn record_id_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(r"(?i)<EventRecordID>(\d+)</EventRecordID>").expect("record id pattern")
    })
}
