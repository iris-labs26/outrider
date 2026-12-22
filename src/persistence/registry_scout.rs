//! Run keys, Winlogon, and IFEO.
//!
//! Reads registry values. Does not create keys. An offline hive is used only
//! when the operator passed `--hive`.

#[cfg(windows)]
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ,
    RegCloseKey, RegEnumValueW, RegOpenKeyExW,
};
#[cfg(windows)]
use windows::core::w;

use crate::core::ModuleStatus;
#[cfg(any(windows, target_os = "linux", test))]
use crate::core::Whitelist;
#[cfg(windows)]
use crate::core::{OutriderError, Result as OutriderResult};
#[cfg(windows)]
use crate::integrity::driver_scout::DriverScout;

/// The Registry Scout forensic tool.
///
/// It scans primary Windows startup and deep-persistence keys for malicious payloads.
/// It detects LOLBin usage, obfuscated commands, and execution from untrusted paths.
pub struct RegistryScout;

fn offline_hive(path: &str, follow: &[String]) -> (String, u8, ModuleStatus) {
    let followed = crate::core::offline_source::path_is_followed(path, follow);
    let bytes = match crate::core::offline_source::read_capped(path, followed) {
        Err(err) => {
            return (
                format!("Registry Analysis Failed: {err}"),
                0,
                ModuleStatus::Error,
            );
        }
        Ok(bytes) => bytes,
    };

    let hive = match crate::core::OfflineHive::parse(&bytes) {
        Err(err) => {
            return (
                format!("Registry Analysis Failed: {err}"),
                0,
                ModuleStatus::Error,
            );
        }
        Ok(hive) => hive,
    };

    // Target persistence keys commonly populated across SYSTEM, SOFTWARE, and NTUSER hives
    let target_suffixes = [
        "Run",
        "RunOnce",
        "Winlogon",
        "Session Manager",
        "Windows",
        "User Shell Folders",
        "Shell Folders",
    ];

    let matches = hive.find_keys_by_suffix(&target_suffixes);
    let mut findings = Vec::new();

    for (key_path, values) in matches {
        let lower_key = key_path.to_ascii_lowercase();
        let is_shell_folder_key =
            lower_key.ends_with(r"\user shell folders") || lower_key.ends_with(r"\shell folders");
        if lower_key.ends_with(r"\shell folders") && !lower_key.ends_with(r"\user shell folders") {
            continue;
        }
        for val in values {
            if is_shell_folder_key && !is_startup_value(&val.name) {
                continue;
            }
            if let Some(data) = &val.string_data
                && let Some(reason) = RegistryScout::review_value(&val.name, data)
            {
                findings.push(format!("{key_path} -> {} [{reason}]: {data}", val.name));
            }
        }
    }

    if findings.is_empty() {
        (
            "Verified offline registry hive. No anomalies detected.".to_string(),
            0,
            ModuleStatus::Ok,
        )
    } else {
        let score = (findings.len() as u8 * 20).min(100);
        (
            format!(
                "CRITICAL: Offline Registry Persistence: {}",
                findings.join(" | ")
            ),
            score,
            ModuleStatus::Ok,
        )
    }
}

impl RegistryScout {
    /// Scans primary Windows startup and deep-persistence keys for malicious payloads.
    /// Live keys, unless the operator named a hive file.
    pub fn scan_with(hive: Option<&str>, follow: &[String]) -> (String, u8, ModuleStatus) {
        if let Some(path) = hive {
            return offline_hive(path, follow);
        }
        Self::scan()
    }

    /// Live registry scan. A failed open is `Error` and score 0.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("Registry Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Registry scanning is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    #[cfg(windows)]
    fn perform_scan() -> OutriderResult<(String, u8)> {
        let mut findings = Vec::new();

        // 1. Expanded Scope: Moving beyond basic Run keys to catch advanced persistence.
        // includes Winlogon shell/userinit and Session Manager boot execution.
        let keys_to_check: [(HKEY, windows::core::PCWSTR, bool); 13] = [
            (
                HKEY_CURRENT_USER,
                w!(r"Software\Microsoft\Windows\CurrentVersion\Run"),
                false,
            ),
            (
                HKEY_CURRENT_USER,
                w!(r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
                false,
            ),
            (
                HKEY_LOCAL_MACHINE,
                w!(r"Software\Microsoft\Windows\CurrentVersion\Run"),
                false,
            ),
            (
                HKEY_LOCAL_MACHINE,
                w!(r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
                false,
            ),
            // Advanced Persistence Locations:
            (
                HKEY_LOCAL_MACHINE,
                w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"),
                false,
            ),
            (
                HKEY_LOCAL_MACHINE,
                w!(r"SYSTEM\CurrentControlSet\Control\Session Manager"),
                false,
            ),
            (
                HKEY_LOCAL_MACHINE,
                w!(r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
                false,
            ),
            (
                HKEY_LOCAL_MACHINE,
                w!(r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
                false,
            ),
            (
                HKEY_LOCAL_MACHINE,
                w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"),
                false,
            ),
            (
                HKEY_LOCAL_MACHINE,
                w!(r"SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows"),
                false,
            ),
            (
                HKEY_CURRENT_USER,
                w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"),
                false,
            ),
            (
                HKEY_CURRENT_USER,
                w!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"),
                true,
            ),
            (
                HKEY_LOCAL_MACHINE,
                w!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"),
                true,
            ),
        ];

        for (root, path, shell_folder_only) in keys_to_check {
            unsafe {
                if let Ok(detected) = Self::audit_key(root, path, shell_folder_only) {
                    findings.extend(detected);
                }
            }
        }

        if findings.is_empty() {
            Ok((
                "Verified startup and persistence registry keys. No anomalies detected."
                    .to_string(),
                0,
            ))
        } else {
            // Registry persistence is a significant indicator of potential breach.
            let score = (findings.len() as u8 * 20).min(100);
            Ok((
                format!("CRITICAL: Registry Persistence: {}", findings.join(" | ")),
                score,
            ))
        }
    }

    /// Internal logic to enumerate values within a specific registry key.
    #[cfg(windows)]
    unsafe fn audit_key(
        hkey: HKEY,
        sub_key: windows::core::PCWSTR,
        shell_folder_only: bool,
    ) -> OutriderResult<Vec<String>> {
        let mut h_open_key = HKEY::default();
        let mut suspicious = Vec::new();

        unsafe {
            // Open key with read-only access.
            if RegOpenKeyExW(hkey, sub_key, Some(0), KEY_READ, &mut h_open_key).is_err() {
                return Err(OutriderError::RegistryError("Failed to open key".into()));
            }

            let mut index = 0;
            loop {
                let mut name_buffer = [0u16; 260];
                let mut name_size = name_buffer.len() as u32;
                let mut data_buffer = [0u8; 2048]; // Buffer for strings/multi-strings.
                let mut data_size = data_buffer.len() as u32;
                let mut type_id = 0u32;

                // Enumerate registry values.
                let result = RegEnumValueW(
                    h_open_key,
                    index,
                    Some(windows::core::PWSTR(name_buffer.as_mut_ptr())),
                    &mut name_size,
                    None,
                    Some(&mut type_id),
                    Some(data_buffer.as_mut_ptr()),
                    Some(&mut data_size),
                );

                if result.is_err() {
                    break;
                }

                // 2. Multi-Type Support: Support for SZ, EXPAND_SZ (Winlogon), and MULTI_SZ (Session Manager).
                if type_id == REG_SZ.0 || type_id == REG_EXPAND_SZ.0 || type_id == REG_MULTI_SZ.0 {
                    let valid_bytes = &data_buffer[..(data_size as usize).min(data_buffer.len())];
                    let raw_string = String::from_utf16_lossy(
                        &valid_bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|c| u16::from_ne_bytes([c[0], c[1]]))
                            .collect::<Vec<u16>>(),
                    );

                    // Replace null bytes with spaces to flatten MULTI_SZ for analysis.
                    let data_str = raw_string.replace('\0', " ").trim().to_string();
                    let name = String::from_utf16_lossy(&name_buffer[..name_size as usize]);

                    if shell_folder_only {
                        if is_startup_value(&name) {
                            suspicious.extend(Self::audit_startup_folder(&data_str));
                        }
                    } else if let Some(reason) = Self::review_value(&name, &data_str) {
                        let skip_signed_autostart = reason == "Untrusted Path" && {
                            let expanded = Whitelist::expand_percent_vars(&data_str);
                            let exe = extract_cmd_executable(&expanded);
                            let exe_lower = exe.to_ascii_lowercase();
                            let temp_or_public = exe_lower.contains(r"\temp\")
                                || exe_lower.contains(r"\users\public\");
                            !temp_or_public && DriverScout::is_signed_pe(&exe)
                        };
                        if !skip_signed_autostart {
                            suspicious.push(format!("{} [{}]", name, reason));
                        }
                    }
                }
                index += 1;
            }
            let _ = RegCloseKey(h_open_key);
        }
        Ok(suspicious)
    }

    /// Lists files in a Startup folder. The folder path itself is not a payload.
    #[cfg(windows)]
    fn audit_startup_folder(folder: &str) -> Vec<String> {
        let folder = Whitelist::expand_percent_vars(folder);
        let mut findings = Vec::new();
        let entries = match std::fs::read_dir(&folder) {
            Ok(entries) => entries,
            Err(_) => return findings,
        };
        for entry in entries.take(64).flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if file_name.eq_ignore_ascii_case("desktop.ini")
                || file_name.eq_ignore_ascii_case("thumbs.db")
                || path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("lnk"))
            {
                continue;
            }
            let display = path.display().to_string();
            if !Whitelist::is_trusted_app_path(&display) {
                findings.push(format!("Startup [{}]", display));
            }
        }
        findings
    }

    /// Named persistence is reported even when the string begins in System32.
    /// Other values use the command heuristic and the directory allowlist.
    #[cfg(any(windows, target_os = "linux", test))]
    pub(crate) fn review_value(name: &str, data: &str) -> Option<&'static str> {
        let data = Whitelist::expand_percent_vars(data);
        if Self::is_known_good(name, &data) {
            return None;
        }
        let name_lower = name.to_lowercase();
        if name_lower == "userinit" {
            return Some("Userinit command");
        }
        if name_lower == "bootexecute" {
            return Some("BootExecute command");
        }
        if name_lower == "appinit_dlls" {
            return Some("AppInit_DLLs");
        }
        let reason = Self::is_suspicious(&data)?;
        if Whitelist::is_trusted_app_path(&data) {
            return None;
        }
        Some(reason)
    }

    /// Heuristic engine for detecting malicious registry command patterns.
    #[cfg(any(windows, target_os = "linux", test))]
    pub(crate) fn is_suspicious(cmd: &str) -> Option<&'static str> {
        let cmd_lower = cmd.to_lowercase();

        // 1. Obfuscated PowerShell or LOLBin (Living-off-the-Land) usage.
        if cmd_lower.contains("powershell")
            && (cmd_lower.contains("-enc") || cmd_lower.contains("-e "))
        {
            return Some("Encoded PowerShell");
        }
        if cmd_lower.contains("mshta.exe")
            && (cmd_lower.contains("javascript:") || cmd_lower.contains("vbscript:"))
        {
            return Some("MSHTA Protocol Handler Execution");
        }
        if cmd_lower.contains("regsvr32.exe")
            && cmd_lower.contains("/s")
            && cmd_lower.contains("/u")
        {
            return Some("Squiblydoo / Regsvr32 Bypass");
        }

        // 2. Execution from untrusted or user-writable paths.
        let bad_paths = [r"\temp\", r"\appdata\local\", r"\users\public\"];
        if bad_paths.iter().any(|path| cmd_lower.contains(path)) {
            return Some("Untrusted Path");
        }

        // 3. Scripting engine hosts (WScript/CScript) direct execution.
        if cmd_lower.contains("wscript.exe") || cmd_lower.contains("cscript.exe") {
            return Some("Script Engine Host");
        }

        None
    }

    /// Whitelist for legitimate system default registry entries.
    #[cfg(any(windows, target_os = "linux", test))]
    pub(crate) fn is_known_good(value_name: &str, data: &str) -> bool {
        let name_lower = value_name.to_lowercase();
        let data_lower = data.to_lowercase();

        // Standard Session Manager BootExecute: `autocheck autochk [* | /flags... *]`.
        if name_lower == "bootexecute" {
            let tokens: Vec<&str> = data_lower.split_whitespace().collect();
            if tokens.is_empty() {
                return true;
            }
            return tokens.len() >= 3
                && tokens[0] == "autocheck"
                && tokens[1] == "autochk"
                && tokens[tokens.len() - 1] == "*"
                && tokens[2..tokens.len() - 1]
                    .iter()
                    .all(|flag| flag.starts_with('/'));
        }

        // Standard Windows maintenance key.
        if name_lower == "pendingfilerenameoperations" {
            return true;
        }

        if name_lower == "appinit_dlls" && data_lower.trim().is_empty() {
            return true;
        }

        // Standard Winlogon entries.
        if name_lower == "shell" && data_lower.trim() == "explorer.exe" {
            return true;
        }
        if name_lower == "userinit" {
            return Whitelist::is_known_userinit(&data_lower);
        }

        false
    }
}

#[cfg(any(windows, target_os = "linux", test))]
fn is_startup_value(name: &str) -> bool {
    let name = name.to_lowercase();
    name == "startup" || name == "common startup"
}

#[cfg(windows)]
fn extract_cmd_executable(cmd: &str) -> String {
    let trimmed = cmd.trim();
    if let Some(rest) = trimmed.strip_prefix('"')
        && let Some(end) = rest.find('"')
    {
        return rest[..end].to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    for ext in [".exe", ".dll", ".bat", ".cmd", ".ps1"] {
        if let Some(idx) = lower.find(ext) {
            return trimmed[..idx + ext.len()].trim().to_string();
        }
    }
    trimmed.split_whitespace().next().unwrap_or("").to_string()
}
