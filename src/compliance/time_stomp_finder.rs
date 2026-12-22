//! `$STANDARD_INFORMATION` versus `$FILE_NAME` times.
//!
//! Reads NTFS file records. Does not set a timestamp.

#[cfg(windows)]
use crate::core::process_enum::{enumerate_pids, note_truncation};
#[cfg(any(windows, test))]
use std::fs;
#[cfg(any(windows, test))]
use std::time::{Duration, SystemTime};
#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, MAX_PATH};
#[cfg(windows)]
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    GetFileInformationByHandle, OPEN_EXISTING,
};
#[cfg(windows)]
use windows::Win32::System::IO::DeviceIoControl;
#[cfg(windows)]
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
#[cfg(windows)]
use windows::core::PCWSTR;

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::Result as OutriderResult;

/// `$STANDARD_INFORMATION` earlier than `$FILE_NAME` by more than this is a stomp.
/// One hour avoids treating a rename or a clock step as a backdated MACE set.
#[cfg(any(windows, test))]
const FILETIME_HOUR: u64 = 3_600 * 10_000_000;
#[cfg(windows)]
const FSCTL_GET_NTFS_FILE_RECORD: u32 = 0x0009_0068;

/// The Time Stomp Finder forensic tool.
///
/// It compares `$STANDARD_INFORMATION` with `$FILE_NAME` on the resolved
/// executable, and it flags a modification time more than one hour ahead.
/// A whole-second FILETIME is not, by itself, a timestomp.
pub struct TimeStompFinder;

/// The two timestamps a timestomp tool rewrites, and the two it usually cannot.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NtfsTimes {
    pub si_created: u64,
    pub si_modified: u64,
    pub fn_created: u64,
    pub fn_modified: u64,
}

impl TimeStompFinder {
    /// Audits running processes for anti-forensic timestamp anomalies.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("Timestomp Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Timestomp analysis is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Opens each process image with `PROCESS_QUERY_LIMITED_INFORMATION` and
    /// compares `$STANDARD_INFORMATION` with `$FILE_NAME`.
    ///
    /// Does not set a timestamp. PID 0 through 4 are skipped.
    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let mut anomalies = Vec::new();

        // Grow the process list when the first buffer is full, and say so at the cap.
        let processes = unsafe { enumerate_pids()? };

        for pid in processes.pids {
            if pid <= 4 {
                continue;
            }

            if let Ok(h_process) =
                unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            {
                let mut buffer = [0u16; MAX_PATH as usize];
                let mut size = buffer.len() as u32;

                if unsafe {
                    QueryFullProcessImageNameW(
                        h_process,
                        PROCESS_NAME_FORMAT(0),
                        windows::core::PWSTR(buffer.as_mut_ptr()),
                        &mut size,
                    )
                    .is_ok()
                } {
                    let dos_path = String::from_utf16_lossy(&buffer[..size as usize]);
                    if let Some(reason) = Self::analyze_timestamps(&dos_path) {
                        let filename = dos_path.split('\\').next_back().unwrap_or("Unknown");
                        anomalies.push(format!("PID {} ({}) [{}]", pid, filename, reason));
                    }
                }
                let _ = unsafe { CloseHandle(h_process) };
            }
        }

        if anomalies.is_empty() {
            Ok((
                note_truncation(
                    "No timeline tampering detected in active processes.",
                    processes.truncated,
                ),
                0,
            ))
        } else {
            let score = (anomalies.len() as u8 * 30).min(100);
            Ok((
                note_truncation(
                    &format!(
                        "Detected timestamp anomalies (Time Stomping): {}",
                        anomalies.join(" | ")
                    ),
                    processes.truncated,
                ),
                score,
            ))
        }
    }

    /// Future modification time, then `$SI` versus `$FILE_NAME` on Windows.
    /// Does not write the file. A whole-second stamp is not a finding.
    #[cfg(any(windows, test))]
    pub(crate) fn analyze_timestamps(file_path: &str) -> Option<&'static str> {
        let meta = fs::metadata(file_path).ok()?;
        if let Ok(modified) = meta.modified()
            && modified_in_the_future(modified, SystemTime::now())
        {
            return Some("Future Timestamp");
        }
        #[cfg(windows)]
        {
            if let Some(times) = read_ntfs_times(file_path)
                && let Some(reason) = si_before_fn(&times)
            {
                return Some(reason);
            }
        }
        None
    }
}

/// True when `modified` is more than one hour after `now`.
#[cfg(any(windows, test))]
pub(crate) fn modified_in_the_future(modified: SystemTime, now: SystemTime) -> bool {
    match modified.duration_since(now) {
        Ok(ahead) => ahead > Duration::from_secs(3600),
        Err(_) => false,
    }
}

/// Both SI creation and SI modification were moved earlier than the file-name times.
#[cfg(any(windows, test))]
pub(crate) fn si_before_fn(times: &NtfsTimes) -> Option<&'static str> {
    let created = times.fn_created > times.si_created.saturating_add(FILETIME_HOUR);
    let modified = times.fn_modified > times.si_modified.saturating_add(FILETIME_HOUR);
    if created && modified {
        Some("$STANDARD_INFORMATION earlier than $FILE_NAME")
    } else {
        None
    }
}

/// Applies the NTFS update sequence, then reads resident `$SI` and `$FILE_NAME` times.
/// Read-only. A record that does not parse is not a timestomp.
#[cfg(any(windows, test))]
pub(crate) fn ntfs_times_from_record(raw: &[u8]) -> Option<NtfsTimes> {
    let mut record = raw.to_vec();
    if !apply_update_sequence(&mut record) {
        return None;
    }
    let mut offset = read_u16(&record, 0x14)? as usize;
    let mut si = None;
    let mut fn_win32 = None;
    let mut fn_any = None;

    while offset + 8 <= record.len() {
        let attr_type = read_u32(&record, offset)?;
        if attr_type == 0xFFFF_FFFF || attr_type == 0 {
            break;
        }
        let attr_len = read_u32(&record, offset + 4)? as usize;
        if attr_len < 24 || offset + attr_len > record.len() {
            break;
        }
        let non_resident = record[offset + 8];
        if non_resident == 0 {
            let value_len = read_u32(&record, offset + 16)? as usize;
            let value_off = read_u16(&record, offset + 20)? as usize;
            if value_off.saturating_add(value_len) <= attr_len {
                let start = offset + value_off;
                let value = &record[start..start + value_len];
                if attr_type == 0x10 && value.len() >= 16 {
                    si = Some((read_u64(value, 0)?, read_u64(value, 8)?));
                } else if attr_type == 0x30 && value.len() >= 24 {
                    let created = read_u64(value, 8)?;
                    let modified = read_u64(value, 16)?;
                    let name_type = if value.len() >= 66 { value[65] } else { 0xFF };
                    if fn_any.is_none() {
                        fn_any = Some((created, modified));
                    }
                    if name_type == 1 || name_type == 3 {
                        fn_win32 = Some((created, modified));
                    }
                }
            }
        }
        offset += attr_len;
    }

    let (si_created, si_modified) = si?;
    let (fn_created, fn_modified) = fn_win32.or(fn_any)?;
    Some(NtfsTimes {
        si_created,
        si_modified,
        fn_created,
        fn_modified,
    })
}

#[cfg(any(windows, test))]
pub(crate) fn apply_update_sequence(record: &mut [u8]) -> bool {
    if record.len() < 22 || &record[0..4] != b"FILE" {
        return false;
    }
    let Some(usa_off) = read_u16(record, 4) else {
        return false;
    };
    let Some(usa_count) = read_u16(record, 6) else {
        return false;
    };
    let usa_off = usa_off as usize;
    let usa_count = usa_count as usize;
    if usa_count < 2 {
        return true;
    }
    let sectors = usa_count - 1;
    if usa_off.saturating_add(usa_count.saturating_mul(2)) > record.len() {
        return false;
    }
    if sectors.saturating_mul(512) > record.len() {
        return false;
    }
    let Some(signature) = read_u16(record, usa_off) else {
        return false;
    };
    for sector in 0..sectors {
        let pos = (sector + 1) * 512 - 2;
        let Some(found) = read_u16(record, pos) else {
            return false;
        };
        if found != signature {
            return false;
        }
        let Some(replacement) = read_u16(record, usa_off + (sector + 1) * 2) else {
            return false;
        };
        record[pos] = replacement as u8;
        record[pos + 1] = (replacement >> 8) as u8;
    }
    true
}

#[cfg(any(windows, test))]
fn read_u16(buf: &[u8], offset: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

#[cfg(any(windows, test))]
fn read_u32(buf: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

#[cfg(any(windows, test))]
fn read_u64(buf: &[u8], offset: usize) -> Option<u64> {
    let bytes: [u8; 8] = buf.get(offset..offset + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// Opens the file and its volume read-only and parses the MFT record.
/// Failure is absence of a comparison, not a finding and not a module error.
#[cfg(windows)]
fn read_ntfs_times(file_path: &str) -> Option<NtfsTimes> {
    let wide = wide_path(file_path)?;
    let file = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_MODE(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0),
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        .ok()?
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let info_ok = unsafe { GetFileInformationByHandle(file, &mut info).is_ok() };
    let _ = unsafe { CloseHandle(file) };
    if !info_ok {
        return None;
    }

    let volume = volume_device(file_path)?;
    let volume_wide = wide_path(&volume)?;
    let volume_handle = unsafe {
        CreateFileW(
            PCWSTR(volume_wide.as_ptr()),
            0x8000_0000,
            FILE_SHARE_MODE(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0),
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        .ok()?
    };

    let reference = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
    let input = reference.to_le_bytes();
    let mut output = vec![0u8; 16 + 4096];
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            volume_handle,
            FSCTL_GET_NTFS_FILE_RECORD,
            Some(input.as_ptr() as *const _),
            input.len() as u32,
            Some(output.as_mut_ptr() as *mut _),
            output.len() as u32,
            Some(&mut returned),
            None,
        )
        .is_ok()
    };
    let _ = unsafe { CloseHandle(volume_handle) };
    if !ok || returned < 16 {
        return None;
    }
    let record_len = u32::from_le_bytes(output.get(8..12)?.try_into().ok()?) as usize;
    let start = 12usize;
    let end = start.saturating_add(record_len).min(output.len());
    if end <= start {
        return None;
    }
    ntfs_times_from_record(&output[start..end])
}

#[cfg(windows)]
fn wide_path(path: &str) -> Option<Vec<u16>> {
    if path.is_empty() {
        return None;
    }
    Some(path.encode_utf16().chain(std::iter::once(0)).collect())
}

#[cfg(windows)]
fn volume_device(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        Some(format!(r"\\.\{}:", bytes[0] as char))
    } else {
        None
    }
}
