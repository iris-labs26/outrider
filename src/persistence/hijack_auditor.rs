//! Image File Execution Options and COM inproc/localserver hijacking.
//!
//! Evaluates:
//! 1. IFEO (Image File Execution Options) Debugger and GlobalFlag/MonitorProcess injection.
//! 2. Advanced COM Hijacking & Shadowing:
//!    - User-over-Machine Shadowing (HKCU\Software\Classes\CLSID overriding HKLM)
//!    - InprocServer32 & LocalServer32 overrides pointing to untrusted or user-writable paths
//!    - TreatAs CLSID Redirection (redirection to rogue CLSIDs)
//!    - Scrobj.dll ScriptletURL COM scriptlet execution
//!
//! Reads registry values passively via `KEY_READ`. Zero registry writes, zero object instantiation.

#[cfg(windows)]
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
    REG_VALUE_TYPE, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
};
#[cfg(windows)]
use windows::core::{PCWSTR, PWSTR, w};

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::Result as OutriderResult;
#[cfg(any(windows, test))]
use crate::core::Whitelist;
#[cfg(windows)]
use crate::integrity::driver_scout::DriverScout;

/// Represents a detected COM hijack or shadowing anomaly.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct ComAnomaly {
    pub clsid: String,
    pub subkey: String,
    pub target_path: String,
    pub anomaly_type: &'static str,
    pub is_shadowing_hklm: bool,
}

/// The Hijack Auditor forensic tool.
///
/// It scans for "Image File Execution Options" (IFEO) hijacks and COM hijacking.
/// These mechanisms are commonly leveraged by attackers to hijack legitimate process execution
/// or achieve persistence via user-mode COM components.
pub struct HijackAuditor;

impl HijackAuditor {
    /// Scans for Image File Execution Options (IFEO) and COM Hijacking.
    ///
    /// # Returns
    /// A tuple containing:
    /// - An evidence summary string detailing any detected hijacks.
    /// - A threat score (0-100) reflecting the severity of the findings.
    /// - The module operational status (`Clean`, `Warning`, `Suspect`, `Error`).
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((details, score)) => (details, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("Hijack Auditor Error: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "IFEO and COM hijack auditing is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Reads IFEO and per-user COM `InprocServer32` / `LocalServer32` / `TreatAs` values with `KEY_READ`.
    ///
    /// Does not set a debugger or a server path.
    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let mut hijacks = Vec::new();

        // 1. Audit IFEO Hijacks (HKLM) - Often used for debugger/silent exit hijacks.
        unsafe { Self::audit_ifeo(&mut hijacks) };

        // 2. Audit COM Hijacks & Shadowing (HKCU vs HKLM).
        unsafe { Self::audit_com_hijacks(&mut hijacks) };

        if hijacks.is_empty() {
            Ok(("No IFEO or COM hijacks detected.".to_string(), 0))
        } else {
            let score = (hijacks.len() as u8 * 40).min(100);
            Ok((
                format!("CRITICAL: Hijacking detected: {}", hijacks.join(" | ")),
                score,
            ))
        }
    }

    /// Scans the IFEO registry key for 'Debugger' or 'MonitorProcess' overrides.
    #[cfg(windows)]
    unsafe fn audit_ifeo(hijacks: &mut Vec<String>) {
        let ifeo_path =
            w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options");
        let mut h_key = HKEY::default();

        let open_res =
            unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, ifeo_path, Some(0), KEY_READ, &mut h_key) };
        if open_res.is_ok() {
            let mut index = 0;
            loop {
                let mut name_buffer = [0u16; 260];
                let mut name_size = name_buffer.len() as u32;

                let enum_res = unsafe {
                    RegEnumKeyExW(
                        h_key,
                        index,
                        Some(PWSTR(name_buffer.as_mut_ptr())),
                        &mut name_size,
                        None,
                        Some(PWSTR::null()),
                        None,
                        None,
                    )
                };
                if enum_res.is_err() {
                    break;
                }

                let subkey_name = String::from_utf16_lossy(&name_buffer[..name_size as usize]);

                // Check for 'Debugger' redirector.
                if let Some(debugger) =
                    unsafe { Self::read_string_val(h_key, &subkey_name, w!("Debugger")) }
                    && Self::is_suspicious_path(&debugger)
                {
                    hijacks.push(format!("IFEO Debugger: {} -> {}", subkey_name, debugger));
                }

                // Check for Silent Process Exit monitoring injection.
                let silent_exit_path = format!("{}\\SilentProcessExit", subkey_name);
                let silent_exit_wide: Vec<u16> = silent_exit_path
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();

                let mut h_silent = HKEY::default();
                let silent_open_res = unsafe {
                    RegOpenKeyExW(
                        h_key,
                        PCWSTR(silent_exit_wide.as_ptr()),
                        Some(0),
                        KEY_READ,
                        &mut h_silent,
                    )
                };
                if silent_open_res.is_ok() {
                    if let Some(monitor) =
                        unsafe { Self::read_string_from_open_key(h_silent, w!("MonitorProcess")) }
                        && Self::is_suspicious_path(&monitor)
                    {
                        hijacks.push(format!(
                            "SilentProcessExit Monitor: {} -> {}",
                            subkey_name, monitor
                        ));
                    }
                    let _ = unsafe { RegCloseKey(h_silent) };
                }

                // Check GlobalFlag (0x200 = FLG_MONITOR_SILENT_PROCESS_EXIT).
                if let Some(global_flag) =
                    unsafe { Self::read_dword_val(h_key, &subkey_name, w!("GlobalFlag")) }
                    && (global_flag & 0x200) != 0
                {
                    hijacks.push(format!(
                        "IFEO GlobalFlag SilentProcessExit Enabled: {}",
                        subkey_name
                    ));
                }

                index += 1;
            }
            let _ = unsafe { RegCloseKey(h_key) };
        }
    }

    /// Scans User Classes (HKCU) for 'InprocServer32', 'LocalServer32', and 'TreatAs' hijacks/shadowing of system COM objects.
    #[cfg(windows)]
    unsafe fn audit_com_hijacks(hijacks: &mut Vec<String>) {
        let clsid_path = w!(r"Software\Classes\CLSID");
        let mut h_key = HKEY::default();

        let open_res =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, clsid_path, Some(0), KEY_READ, &mut h_key) };
        if open_res.is_ok() {
            let mut index = 0;
            loop {
                let mut name_buffer = [0u16; 260];
                let mut name_size = name_buffer.len() as u32;

                let enum_res = unsafe {
                    RegEnumKeyExW(
                        h_key,
                        index,
                        Some(PWSTR(name_buffer.as_mut_ptr())),
                        &mut name_size,
                        None,
                        Some(PWSTR::null()),
                        None,
                        None,
                    )
                };
                if enum_res.is_err() {
                    break;
                }

                let guid = String::from_utf16_lossy(&name_buffer[..name_size as usize]);

                // 1. Audit InprocServer32
                unsafe { Self::check_com_server_type(h_key, &guid, "InprocServer32", hijacks) };

                // 2. Audit LocalServer32
                unsafe { Self::check_com_server_type(h_key, &guid, "LocalServer32", hijacks) };

                // 3. Audit TreatAs Redirection
                unsafe { Self::check_com_treat_as(h_key, &guid, hijacks) };

                index += 1;
            }
            let _ = unsafe { RegCloseKey(h_key) };
        }
    }

    /// Checks InprocServer32 or LocalServer32 subkey under HKCU\Software\Classes\CLSID\{guid}.
    #[cfg(windows)]
    unsafe fn check_com_server_type(
        h_clsid: HKEY,
        guid: &str,
        server_type: &str,
        hijacks: &mut Vec<String>,
    ) {
        let subkey_path = format!("{}\\{}", guid, server_type);
        let subkey_wide: Vec<u16> = subkey_path
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let mut h_server = HKEY::default();
        let open_res = unsafe {
            RegOpenKeyExW(
                h_clsid,
                PCWSTR(subkey_wide.as_ptr()),
                Some(0),
                KEY_READ,
                &mut h_server,
            )
        };
        if open_res.is_ok() {
            if let Some(path) = unsafe { Self::read_string_from_open_key(h_server, PCWSTR::null()) }
            {
                let is_scriptlet = Self::is_scrobj_scriptlet(&path);
                let resolved = if is_scriptlet {
                    path.clone()
                } else {
                    Whitelist::resolve_bare_system_dll(&Self::extract_com_executable(&path))
                };
                let is_shadowing = unsafe { Self::is_clsid_in_hklm(guid) };
                let is_suspicious = Self::is_suspicious_path(&resolved);
                let is_temp_or_public = resolved.to_ascii_lowercase().contains(r"\temp\")
                    || resolved.to_ascii_lowercase().contains(r"\users\public\");
                let signed_user_addin = !is_shadowing
                    && !is_scriptlet
                    && !is_temp_or_public
                    && DriverScout::is_signed_pe(&resolved);

                if (is_shadowing || is_suspicious || is_scriptlet)
                    && (is_scriptlet || !Whitelist::is_trusted_app_path(&resolved))
                    && !signed_user_addin
                {
                    let reason = if is_scriptlet {
                        "ScriptletURL (scrobj.dll)"
                    } else if is_shadowing && is_suspicious {
                        "HKLM Shadow + Untrusted Path"
                    } else if is_shadowing {
                        "User-over-Machine Shadowing (HKCU overrides HKLM)"
                    } else {
                        "Untrusted User Path"
                    };

                    hijacks.push(format!(
                        "COM Hijack [{}]: {} -> {} ({})",
                        server_type, guid, path, reason
                    ));
                }
            }
            let _ = unsafe { RegCloseKey(h_server) };
        }
    }

    /// Checks TreatAs subkey under HKCU\Software\Classes\CLSID\{guid}.
    #[cfg(windows)]
    unsafe fn check_com_treat_as(h_clsid: HKEY, guid: &str, hijacks: &mut Vec<String>) {
        let treatas_path = format!("{}\\{}", guid, "TreatAs");
        let treatas_wide: Vec<u16> = treatas_path
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let mut h_treatas = HKEY::default();
        let open_res = unsafe {
            RegOpenKeyExW(
                h_clsid,
                PCWSTR(treatas_wide.as_ptr()),
                Some(0),
                KEY_READ,
                &mut h_treatas,
            )
        };
        if open_res.is_ok() {
            if let Some(target_guid) =
                unsafe { Self::read_string_from_open_key(h_treatas, PCWSTR::null()) }
                && !target_guid.is_empty()
                && !unsafe { Self::is_benign_treat_as(guid, &target_guid) }
            {
                hijacks.push(format!(
                    "COM TreatAs Redirection: {} -> {}",
                    guid, target_guid
                ));
            }
            let _ = unsafe { RegCloseKey(h_treatas) };
        }
    }

    /// True when a `TreatAs` CLSID mapping is a known built-in Windows OLE alias (e.g. PBrush -> Paint.Picture)
    /// or resolves in HKLM (unshadowed by HKCU) to a trusted system/Program Files server.
    #[cfg(windows)]
    unsafe fn is_benign_treat_as(guid: &str, target_guid: &str) -> bool {
        // Built-in Windows OLE PBrush -> Paint.Picture mapping
        if guid.eq_ignore_ascii_case("{0003000A-0000-0000-C000-000000000046}")
            && target_guid.eq_ignore_ascii_case("{D3E34B21-9D75-101A-8C3D-00AA001A1652}")
        {
            return true;
        }
        // If target_guid is itself shadowed under HKCU, treat as suspicious
        if unsafe { Self::is_clsid_in_hklm(target_guid) } {
            for server_type in ["InprocServer32", "LocalServer32"] {
                let hklm_srv = format!(r"Software\Classes\CLSID\{}\{}", target_guid, server_type);
                if let Some(srv_path) =
                    unsafe { Self::read_string_val(HKEY_LOCAL_MACHINE, &hklm_srv, PCWSTR::null()) }
                {
                    let resolved = Whitelist::resolve_bare_system_dll(&srv_path);
                    if !Self::is_scrobj_scriptlet(&srv_path)
                        && Whitelist::is_trusted_app_path(&resolved)
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Cross-references if a given CLSID exists in HKLM\Software\Classes\CLSID.
    #[cfg(windows)]
    unsafe fn is_clsid_in_hklm(guid: &str) -> bool {
        let hklm_clsid_path = format!(r"Software\Classes\CLSID\{}", guid);
        let path_wide: Vec<u16> = hklm_clsid_path
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let mut h_check = HKEY::default();
        let open_res = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(path_wide.as_ptr()),
                Some(0),
                KEY_READ,
                &mut h_check,
            )
        };
        if open_res.is_ok() {
            let _ = unsafe { RegCloseKey(h_check) };
            true
        } else {
            false
        }
    }

    /// Evaluates if a binary path is loading a scriptlet via scrobj.dll.
    #[cfg(any(windows, test))]
    pub(crate) fn is_scrobj_scriptlet(path: &str) -> bool {
        let p_lower = path.to_ascii_lowercase();
        p_lower.contains("scrobj.dll") || p_lower.contains(".sct")
    }

    /// Evaluates if a CLSID represents a high-risk or commonly hijacked COM component.
    #[cfg(any(windows, test))]
    #[allow(dead_code)]
    pub(crate) fn is_known_hijack_target(guid: &str) -> bool {
        let target = guid.trim_matches(|c| c == '{' || c == '}');
        matches!(
            target.to_ascii_uppercase().as_str(),
            // CAccPropServicesClass (Elevation / UI)
            "B5F8350B-0548-48B1-A6EE-88BD00B4A5E7" |
            // Task Scheduler Silent Process / Disk Cleanup
            "F56F6FDD-5346-4584-8349-2E0E970220FD" |
            // MMDeviceEnumerator (Audio / Browser persistence)
            "BCDE0395-E52F-467C-8E3D-C4579291692E" |
            // ShellFolder / Explorer Context Menu
            "11111111-2222-3333-4444-555555555555"
        )
    }

    /// Utility to read a string value from a registry subkey.
    #[cfg(windows)]
    unsafe fn read_string_val(
        parent_key: HKEY,
        subkey_name: &str,
        value_name: PCWSTR,
    ) -> Option<String> {
        let mut h_subkey = HKEY::default();
        let subkey_wide: Vec<u16> = subkey_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let open_res = unsafe {
            RegOpenKeyExW(
                parent_key,
                PCWSTR(subkey_wide.as_ptr()),
                Some(0),
                KEY_READ,
                &mut h_subkey,
            )
        };
        if open_res.is_ok() {
            let result = unsafe { Self::read_string_from_open_key(h_subkey, value_name) };
            let _ = unsafe { RegCloseKey(h_subkey) };
            return result;
        }
        None
    }

    /// Reads a string value from an already open registry key.
    #[cfg(windows)]
    unsafe fn read_string_from_open_key(h_key: HKEY, value_name: PCWSTR) -> Option<String> {
        let mut data_size = 0u32;
        let v_name = if value_name.is_null() {
            PCWSTR::null()
        } else {
            value_name
        };

        let _ = unsafe { RegQueryValueExW(h_key, v_name, None, None, None, Some(&mut data_size)) };

        if data_size > 0 && data_size < 2048 {
            let mut buffer = vec![0u8; data_size as usize];
            let mut type_id = REG_VALUE_TYPE::default();
            let query_res = unsafe {
                RegQueryValueExW(
                    h_key,
                    v_name,
                    None,
                    Some(&mut type_id),
                    Some(buffer.as_mut_ptr()),
                    Some(&mut data_size),
                )
            };
            if query_res.is_ok() && (type_id == REG_SZ || type_id == REG_EXPAND_SZ) {
                let text = String::from_utf16_lossy(
                    &buffer
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_ne_bytes([c[0], c[1]]))
                        .collect::<Vec<u16>>(),
                )
                .trim_matches(char::from(0))
                .to_string();
                return Some(Whitelist::expand_percent_vars(&text));
            }
        }
        None
    }

    /// Utility to read a DWORD value from a registry subkey.
    #[cfg(windows)]
    unsafe fn read_dword_val(
        parent_key: HKEY,
        subkey_name: &str,
        value_name: PCWSTR,
    ) -> Option<u32> {
        let mut h_subkey = HKEY::default();
        let subkey_wide: Vec<u16> = subkey_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let open_res = unsafe {
            RegOpenKeyExW(
                parent_key,
                PCWSTR(subkey_wide.as_ptr()),
                Some(0),
                KEY_READ,
                &mut h_subkey,
            )
        };
        if open_res.is_ok() {
            let mut data: u32 = 0;
            let mut data_size = std::mem::size_of::<u32>() as u32;
            let mut type_id = REG_VALUE_TYPE::default();

            let res = unsafe {
                RegQueryValueExW(
                    h_subkey,
                    value_name,
                    None,
                    Some(&mut type_id),
                    Some(&mut data as *mut u32 as *mut u8),
                    Some(&mut data_size),
                )
            };

            let _ = unsafe { RegCloseKey(h_subkey) };

            if res.is_ok() && type_id == REG_DWORD {
                return Some(data);
            }
        }
        None
    }

    /// Extracts the executable path from a COM InprocServer32/LocalServer32 command string
    /// (stripping surrounding quotes and CLI switches such as `/cci /client=Personal`).
    #[cfg(any(windows, test))]
    pub(crate) fn extract_com_executable(raw: &str) -> String {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix('"')
            && let Some(end) = rest.find('"')
        {
            return rest[..end].trim().to_string();
        }
        let lower = trimmed.to_ascii_lowercase();
        for ext in [".exe", ".dll", ".ocx", ".cpl", ".scr", ".bat", ".cmd"] {
            if let Some(idx) = lower.find(ext) {
                let end = idx + ext.len();
                let next_char = trimmed[end..].chars().next();
                if next_char.is_none() || next_char.is_some_and(char::is_whitespace) {
                    return trimmed[..end].trim().to_string();
                }
            }
        }
        trimmed.to_string()
    }

    /// True when the executable is outside Windows, Program Files, and the
    /// operator directory list. `Windows\Temp` stays outside that list.
    #[cfg(any(windows, test))]
    pub(crate) fn is_suspicious_path(path: &str) -> bool {
        !Whitelist::is_trusted_app_path(path)
    }
}
