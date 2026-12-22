//! Service and Startup scout.
//!
//! Run keys are covered by Registry Scout. This module reads service
//! `ImagePath` values and the common Startup folders. It does not hash files.

#[cfg(windows)]
use std::path::PathBuf;
#[cfg(windows)]
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
};
#[cfg(windows)]
use windows::core::{PCWSTR, PWSTR, w};

use crate::core::ModuleStatus;
#[cfg(any(windows, test))]
use crate::core::Whitelist as PathWhitelist;
#[cfg(windows)]
use crate::core::{OutriderError, Result as OutriderResult, Whitelist};

/// Findings kept in the message. The score uses the same cap.
#[cfg(any(windows, test))]
const FINDING_CAP: u32 = 32;

/// Service and Startup-folder scout. Read-only.
pub struct ServiceScout;

impl ServiceScout {
    /// Flags service images outside Windows and Program Files, and lists Startup files.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("Service Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Service scout is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Count of findings, capped so a long OEM list cannot reach the host floor.
    #[cfg(any(windows, test))]
    pub(crate) fn score_services(findings: u32) -> u8 {
        findings.min(FINDING_CAP).saturating_mul(15).min(75) as u8
    }

    /// True for a Startup entry worth recording. `desktop.ini` is not one.
    #[cfg(any(windows, test))]
    pub(crate) fn startup_worth_recording(name: &str) -> bool {
        let name = name.trim().to_lowercase();
        !name.is_empty() && name != "desktop.ini" && name != "thumbs.db"
    }

    /// The executable a service will start, with `\SystemRoot` rewritten.
    #[cfg(any(windows, test))]
    pub(crate) fn prepare_service_image(image: &str) -> String {
        let trimmed = image.trim();
        let token = if let Some(rest) = trimmed.strip_prefix('"') {
            rest.find('"')
                .map(|end| rest[..end].to_string())
                .unwrap_or_else(|| trimmed.to_string())
        } else {
            let lower = trimmed.to_lowercase();
            if let Some(index) = lower.find(".exe") {
                trimmed[..index + 4].trim().to_string()
            } else if let Some(index) = lower.find(".sys") {
                trimmed[..index + 4].trim().to_string()
            } else {
                trimmed.split_whitespace().next().unwrap_or("").to_string()
            }
        };
        let lower = token.replace('/', "\\").to_lowercase();
        if let Some(rest) = lower.strip_prefix(r"\systemroot\") {
            format!(r"c:\windows\{rest}")
        } else if let Some(rest) = lower.strip_prefix(r"\??\") {
            rest.to_string()
        } else if lower.starts_with(r"system32\") || lower.starts_with(r"syswow64\") {
            format!(r"c:\windows\{lower}")
        } else {
            lower
        }
    }

    /// An image is a finding when it is outside the IFEO allowlist.
    /// An empty `ImagePath` is not a finding.
    #[cfg(any(windows, test))]
    pub(crate) fn service_image_reason(image: &str) -> Option<&'static str> {
        let prepared = Self::prepare_service_image(image);
        if prepared.is_empty() {
            return None;
        }
        if PathWhitelist::is_trusted_app_path(&prepared) {
            None
        } else {
            Some("Untrusted service image")
        }
    }

    /// Reads `SYSTEM\CurrentControlSet\Services` with `KEY_READ`.
    ///
    /// A failed open is `Err`, which the caller turns into `Error` and score 0.
    /// Does not create a service. Also lists Startup-folder names.
    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let mut findings = Vec::new();
        let mut services = 0u32;
        let mut startup_files = 0u32;
        let mut capped = false;

        let mut services_key = HKEY::default();
        let opened = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                w!(r"SYSTEM\CurrentControlSet\Services"),
                Some(0),
                KEY_READ | KEY_WOW64_64KEY,
                &mut services_key,
            )
        };
        if opened.is_err() {
            return Err(OutriderError::AccessDenied);
        }

        let mut index = 0u32;
        loop {
            let mut name_buf = [0u16; 256];
            let mut name_len = name_buf.len() as u32;
            let enum_res = unsafe {
                RegEnumKeyExW(
                    services_key,
                    index,
                    Some(PWSTR(name_buf.as_mut_ptr())),
                    &mut name_len,
                    None,
                    Some(PWSTR::null()),
                    None,
                    None,
                )
            };
            if enum_res.is_err() {
                break;
            }
            index += 1;
            services += 1;
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let Some(image) = (unsafe { read_image_path(services_key, &name) }) else {
                continue;
            };
            let image = Whitelist::expand_percent_vars(&image);
            if Self::service_image_reason(&image).is_none() {
                continue;
            }
            if findings.len() as u32 >= FINDING_CAP {
                capped = true;
                continue;
            }
            let start = unsafe { read_start(services_key, &name) };
            let start_label = start
                .map(|value| value.to_string())
                .unwrap_or_else(|| "unknown".into());
            findings.push(format!(
                "Service {name} -> {} [Untrusted service image] Start={start_label}",
                Self::prepare_service_image(&image)
            ));
        }
        let _ = unsafe { RegCloseKey(services_key) };

        for dir in startup_dirs() {
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(_) => continue,
            };
            for entry in entries.flatten() {
                let file_name = entry.file_name().to_string_lossy().to_string();
                if !Self::startup_worth_recording(&file_name) {
                    continue;
                }
                if entry.path().is_dir() {
                    continue;
                }
                if entry
                    .path()
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("lnk"))
                {
                    continue;
                }
                startup_files += 1;
                if findings.len() as u32 >= FINDING_CAP {
                    capped = true;
                    continue;
                }
                let modified = entry
                    .metadata()
                    .and_then(|meta| meta.modified())
                    .map(format_mtime)
                    .unwrap_or_else(|_| "unknown".into());
                findings.push(format!("Startup {file_name} modified {modified}"));
            }
        }

        let score = Self::score_services(findings.len() as u32 + u32::from(capped));
        let cap_note = if capped {
            format!(" Findings capped at {FINDING_CAP}.")
        } else {
            String::new()
        };
        if findings.is_empty() {
            Ok((
                format!(
                    "Checked {services} services and {startup_files} startup files. No untrusted images.{cap_note}"
                ),
                0,
            ))
        } else {
            Ok((
                format!(
                    "Found {} service or startup items: {}.{}",
                    findings.len(),
                    findings.join(" | "),
                    cap_note
                ),
                score,
            ))
        }
    }
}

/// `ImagePath` under one service key. `None` when the value is missing. Read-only.
#[cfg(windows)]
unsafe fn read_image_path(parent: HKEY, subkey: &str) -> Option<String> {
    unsafe { read_sz(parent, subkey, w!("ImagePath")) }
}

/// `Start` DWORD. Closes the key. Read-only. `None` on failure.
#[cfg(windows)]
unsafe fn read_start(parent: HKEY, subkey: &str) -> Option<u32> {
    let mut key = HKEY::default();
    let wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    if unsafe { RegOpenKeyExW(parent, PCWSTR(wide.as_ptr()), Some(0), KEY_READ, &mut key) }.is_err()
    {
        return None;
    }
    let mut data = 0u32;
    let mut size = 4u32;
    let mut kind = REG_VALUE_TYPE::default();
    let result = unsafe {
        RegQueryValueExW(
            key,
            w!("Start"),
            None,
            Some(&mut kind),
            Some(&mut data as *mut u32 as *mut u8),
            Some(&mut size),
        )
    };
    let _ = unsafe { RegCloseKey(key) };
    if result.is_ok() { Some(data) } else { None }
}

/// One `REG_SZ` under `subkey`. Closes the key. Values over 4096 bytes are skipped.
#[cfg(windows)]
unsafe fn read_sz(parent: HKEY, subkey: &str, value: PCWSTR) -> Option<String> {
    let mut key = HKEY::default();
    let wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    if unsafe { RegOpenKeyExW(parent, PCWSTR(wide.as_ptr()), Some(0), KEY_READ, &mut key) }.is_err()
    {
        return None;
    }
    let mut size = 0u32;
    let _ = unsafe { RegQueryValueExW(key, value, None, None, None, Some(&mut size)) };
    if size == 0 || size > 4096 {
        let _ = unsafe { RegCloseKey(key) };
        return None;
    }
    let mut buffer = vec![0u8; size as usize];
    let mut kind = REG_VALUE_TYPE::default();
    let result = unsafe {
        RegQueryValueExW(
            key,
            value,
            None,
            Some(&mut kind),
            Some(buffer.as_mut_ptr()),
            Some(&mut size),
        )
    };
    let _ = unsafe { RegCloseKey(key) };
    if result.is_err() || (kind != REG_SZ && kind != REG_EXPAND_SZ) {
        return None;
    }
    let units: Vec<u16> = buffer
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_ne_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    let text = String::from_utf16_lossy(&units);
    if text.trim().is_empty() {
        None
    } else {
        Some(text)
    }
}

#[cfg(windows)]
fn startup_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(programdata) = std::env::var("PROGRAMDATA") {
        dirs.push(
            PathBuf::from(programdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
        );
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        dirs.push(PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    dirs.push(PathBuf::from(
        r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
    ));
    dirs.sort();
    dirs.dedup();
    dirs
}

#[cfg(windows)]
fn format_mtime(time: std::time::SystemTime) -> String {
    use chrono::{DateTime, Utc};
    let dt: DateTime<Utc> = time.into();
    dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

#[cfg(test)]
mod tests {
    use super::ServiceScout;

    #[test]
    fn a_public_folder_service_is_a_finding_and_svchost_is_not() {
        assert_eq!(
            ServiceScout::service_image_reason(r"C:\Users\Public\evil.exe"),
            Some("Untrusted service image")
        );
        assert_eq!(
            ServiceScout::service_image_reason(r"C:\Windows\Temp\svc.exe"),
            Some("Untrusted service image")
        );
        assert!(
            ServiceScout::service_image_reason(r"\SystemRoot\System32\svchost.exe -k netsvcs")
                .is_none()
        );
        assert!(ServiceScout::service_image_reason(r"system32\drivers\tcpip.sys").is_none());
        assert!(ServiceScout::service_image_reason("").is_none());
    }

    #[test]
    fn startup_names_skip_desktop_ini_and_the_score_stays_under_the_floor() {
        assert!(!ServiceScout::startup_worth_recording("desktop.ini"));
        assert!(ServiceScout::startup_worth_recording("update.lnk"));
        assert_eq!(ServiceScout::score_services(1), 15);
        assert_eq!(ServiceScout::score_services(100), 75);
        assert!(ServiceScout::score_services(100) < 90);
    }
}
