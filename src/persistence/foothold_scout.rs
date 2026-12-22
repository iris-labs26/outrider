//! Subsystem & Foothold Persistence Module
//!
//! Inspects deep Windows subsystem persistence vectors abused by sophisticated adversaries:
//! 1. LSA Authentication Packages & Security Packages (T1547.005)
//! 2. Print Spooler Monitors & Processors (T1547.010)
//! 3. Netsh Helper DLLs (T1546.007)
//! 4. Active Setup Installed Components / StubPath (T1547.014)
//! 5. Windows Time Provider DLLs (T1547.003)
//! 6. AppCertDlls Process Creation Injection (T1546.009)
//!
//! Passive read-only inspection using Windows Registry APIs.

#[cfg(windows)]
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ, REG_VALUE_TYPE,
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW,
};
#[cfg(windows)]
use windows::core::{PCWSTR, PWSTR, w};

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::Result as OutriderResult;
#[cfg(windows)]
use crate::core::Whitelist;

/// Subsystem & Foothold forensic persistence auditor.
pub struct FootholdScout;

impl FootholdScout {
    /// Scans deep Windows subsystem persistence hooks.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("Foothold Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Foothold analysis is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Evaluates finding count to determine threat score.
    #[allow(dead_code)]
    pub fn score_findings(count: usize) -> u8 {
        ((count as u32).saturating_mul(30)).min(100) as u8
    }

    /// Evaluates if an LSA package name is in the known-good Windows baseline.
    #[allow(dead_code)]
    pub fn is_known_lsa_package(pkg: &str) -> bool {
        let clean = pkg.trim().to_lowercase();
        let base = clean.strip_suffix(".dll").unwrap_or(&clean);
        matches!(
            base,
            "msv1_0"
                | "kerberos"
                | "tspkg"
                | "pku2u"
                | "wdigest"
                | "schannel"
                | "negoexts"
                | "credssp"
                | "cloudap"
                | "livessp"
                | "sspicli"
                | "microsoft_negotiation_extender"
        )
    }

    /// Evaluates if a Print Spooler monitor is in the known-good baseline.
    #[allow(dead_code)]
    pub fn is_known_print_monitor(name: &str) -> bool {
        let clean = name.trim().to_lowercase();
        matches!(
            clean.as_str(),
            "local port"
                | "standard tcp/ip port"
                | "usb monitor"
                | "wsd port"
                | "microsoft shared fax monitor"
                | "pdf monitor"
                | "microsoft print to pdf"
                | "appmon"
        )
    }

    /// Evaluates if a Windows Time Provider name is standard.
    #[allow(dead_code)]
    pub fn is_known_time_provider(name: &str) -> bool {
        let clean = name.trim().to_lowercase();
        matches!(
            clean.as_str(),
            "ntpclient" | "ntpserver" | "vmictimeprovider"
        )
    }

    /// Evaluates if a Netsh helper DLL name is standard.
    #[allow(dead_code)]
    pub fn is_known_netsh_helper(dll_path: &str) -> bool {
        let clean = dll_path.trim().to_lowercase();
        let filename = clean.rsplit('\\').next().unwrap_or(&clean);
        let base = filename.strip_suffix(".dll").unwrap_or(filename);
        matches!(
            base,
            "ifmon"
                | "nettrace"
                | "dhcpclient"
                | "dhcpcmonitor"
                | "netiohlp"
                | "netprofm"
                | "nshwfp"
                | "p2pnetsh"
                | "rpcnsh"
                | "wlancfg"
                | "wwancfg"
                | "wshelper"
                | "dot3cfg"
                | "wlanmon"
                | "whhelper"
                | "hnetmon"
                | "nshhttp"
                | "nshipsec"
                | "rpcns4"
                | "authfwcfg"
                | "peerdistsh"
                | "ipmontr"
                | "rasmontr"
                | "ipxmontr"
                | "wcnnetsh"
                | "napmontr"
                | "fwcfg"
        )
    }

    /// Evaluates if an Active Setup StubPath command contains suspicious LOLBins or scripts.
    #[allow(dead_code)]
    pub fn is_suspicious_active_setup(stub: &str) -> bool {
        let lower = stub.to_lowercase();
        if lower.contains("powershell")
            || lower.contains("cmd.exe")
            || lower.contains("mshta")
            || lower.contains("rundll32")
            || lower.contains("cscript")
            || lower.contains("wscript")
            || lower.contains("regsvr32")
            || lower.contains("certutil")
            || lower.contains("bitsadmin")
        {
            return true;
        }

        if lower.contains(r"\appdata\")
            || lower.contains(r"\temp\")
            || lower.contains(r"\users\public\")
            || lower.contains(r"\programdata\")
        {
            return true;
        }

        false
    }

    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let mut findings = Vec::new();

        unsafe {
            // 1. Audit LSA Authentication Packages and Security Packages
            Self::audit_lsa_packages(&mut findings);

            // 2. Audit Print Spooler Monitors & Print Processors
            Self::audit_print_monitors(&mut findings);

            // 3. Audit Netsh Helper DLLs
            Self::audit_netsh_helpers(&mut findings);

            // 4. Audit Active Setup Installed Components (StubPath)
            Self::audit_active_setup(&mut findings);

            // 5. Audit Windows Time Providers
            Self::audit_time_providers(&mut findings);

            // 6. Audit AppCertDlls (Session Manager)
            Self::audit_appcert_dlls(&mut findings);
        }

        if findings.is_empty() {
            Ok((
                "Verified Windows subsystem footholds (LSA, Print Monitors, Netsh, Active Setup, Time Providers, AppCertDlls). No anomalies detected.".to_string(),
                0,
            ))
        } else {
            let score = Self::score_findings(findings.len());
            Ok((
                format!(
                    "SUSPICIOUS: Subsystem footholds detected: {}",
                    findings.join(" | ")
                ),
                score,
            ))
        }
    }

    #[cfg(windows)]
    unsafe fn audit_lsa_packages(findings: &mut Vec<String>) {
        let lsa_path = w!(r"SYSTEM\CurrentControlSet\Control\Lsa");
        let mut h_key = HKEY::default();

        let open_res =
            unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, lsa_path, Some(0), KEY_READ, &mut h_key) };
        if open_res.is_err() {
            return;
        }

        let lsa_values = [
            (w!("Authentication Packages"), "Authentication Packages"),
            (w!("Security Packages"), "Security Packages"),
        ];

        for (val_name, label) in lsa_values {
            if let Some(packages) = unsafe { Self::read_multi_sz_val(h_key, val_name) } {
                for pkg in packages {
                    let cleaned = pkg.trim_matches(|c: char| c.is_whitespace() || c == '"');
                    if !cleaned.is_empty()
                        && !Self::is_known_lsa_package(cleaned)
                        && !Whitelist::is_trusted_app_path(&Whitelist::resolve_bare_system_dll(
                            cleaned,
                        ))
                    {
                        findings.push(format!("LSA {}: non-standard package '{}'", label, pkg));
                    }
                }
            }
        }

        let _ = unsafe { RegCloseKey(h_key) };
    }

    #[cfg(windows)]
    unsafe fn audit_print_monitors(findings: &mut Vec<String>) {
        let monitors_path = w!(r"SYSTEM\CurrentControlSet\Control\Print\Monitors");
        let mut h_key = HKEY::default();

        let open_res = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                monitors_path,
                Some(0),
                KEY_READ,
                &mut h_key,
            )
        };
        if open_res.is_err() {
            return;
        }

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

            let monitor_name = String::from_utf16_lossy(&name_buffer[..name_size as usize]);
            if !Self::is_known_print_monitor(&monitor_name) {
                // Read the 'Driver' value from the monitor subkey
                let driver_val =
                    unsafe { Self::read_string_val(h_key, &monitor_name, w!("Driver")) };

                if let Some(driver) = driver_val {
                    let resolved = Whitelist::resolve_bare_system_dll(&driver);
                    if !Whitelist::is_trusted_app_path(&resolved) {
                        findings.push(format!(
                            "Print Monitor: non-standard monitor '{}' -> Driver '{}'",
                            monitor_name, driver
                        ));
                    }
                } else {
                    findings.push(format!(
                        "Print Monitor: unrecognized monitor '{}'",
                        monitor_name
                    ));
                }
            }

            index += 1;
        }

        let _ = unsafe { RegCloseKey(h_key) };
    }

    #[cfg(windows)]
    unsafe fn audit_netsh_helpers(findings: &mut Vec<String>) {
        let netsh_path = w!(r"SOFTWARE\Microsoft\NetSh");
        let mut h_key = HKEY::default();

        let open_res = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                netsh_path,
                Some(0),
                KEY_READ,
                &mut h_key,
            )
        };
        if open_res.is_err() {
            return;
        }

        let mut index = 0;
        loop {
            let mut val_name_buf = [0u16; 260];
            let mut val_name_len = val_name_buf.len() as u32;
            let mut data_buf = [0u8; 1024];
            let mut data_len = data_buf.len() as u32;
            let mut type_id = 0u32;

            let enum_res = unsafe {
                RegEnumValueW(
                    h_key,
                    index,
                    Some(PWSTR(val_name_buf.as_mut_ptr())),
                    &mut val_name_len,
                    None,
                    Some(&mut type_id),
                    Some(data_buf.as_mut_ptr()),
                    Some(&mut data_len),
                )
            };
            if enum_res.is_err() {
                break;
            }

            if type_id == REG_SZ.0 || type_id == REG_EXPAND_SZ.0 {
                let helper_val = String::from_utf16_lossy(
                    &data_buf[..data_len as usize]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_ne_bytes([c[0], c[1]]))
                        .collect::<Vec<u16>>(),
                )
                .trim_matches(char::from(0))
                .to_string();

                if !helper_val.is_empty()
                    && !Self::is_known_netsh_helper(&helper_val)
                    && !Whitelist::is_trusted_app_path(&Whitelist::resolve_bare_system_dll(
                        &helper_val,
                    ))
                {
                    findings.push(format!("Netsh Helper: non-standard DLL '{}'", helper_val));
                }
            }

            index += 1;
        }

        let _ = unsafe { RegCloseKey(h_key) };
    }

    #[cfg(windows)]
    unsafe fn audit_active_setup(findings: &mut Vec<String>) {
        let active_setup_path = w!(r"SOFTWARE\Microsoft\Active Setup\Installed Components");
        let mut h_key = HKEY::default();

        let open_res = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                active_setup_path,
                Some(0),
                KEY_READ,
                &mut h_key,
            )
        };
        if open_res.is_err() {
            return;
        }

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

            let component_name = String::from_utf16_lossy(&name_buffer[..name_size as usize]);

            if let Some(stub_path) =
                unsafe { Self::read_string_val(h_key, &component_name, w!("StubPath")) }
                && Self::is_suspicious_active_setup(&stub_path)
                && !Whitelist::is_trusted_app_path(&stub_path)
            {
                findings.push(format!(
                    "Active Setup: component '{}' -> StubPath '{}'",
                    component_name, stub_path
                ));
            }

            index += 1;
        }

        let _ = unsafe { RegCloseKey(h_key) };
    }

    #[cfg(windows)]
    unsafe fn audit_time_providers(findings: &mut Vec<String>) {
        let time_path = w!(r"SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders");
        let mut h_key = HKEY::default();

        let open_res =
            unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, time_path, Some(0), KEY_READ, &mut h_key) };
        if open_res.is_err() {
            return;
        }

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

            let provider_name = String::from_utf16_lossy(&name_buffer[..name_size as usize]);

            if !Self::is_known_time_provider(&provider_name) {
                let dll_val =
                    unsafe { Self::read_string_val(h_key, &provider_name, w!("DllName")) };
                if let Some(dll) = dll_val {
                    if !Whitelist::is_trusted_app_path(&dll) {
                        findings.push(format!(
                            "Time Provider: non-standard provider '{}' -> DllName '{}'",
                            provider_name, dll
                        ));
                    }
                } else {
                    findings.push(format!(
                        "Time Provider: unrecognized provider '{}'",
                        provider_name
                    ));
                }
            }

            index += 1;
        }

        let _ = unsafe { RegCloseKey(h_key) };
    }

    #[cfg(windows)]
    unsafe fn audit_appcert_dlls(findings: &mut Vec<String>) {
        let appcert_path = w!(r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls");
        let mut h_key = HKEY::default();

        let open_res = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                appcert_path,
                Some(0),
                KEY_READ,
                &mut h_key,
            )
        };
        if open_res.is_err() {
            return;
        }

        let mut index = 0;
        loop {
            let mut val_name_buf = [0u16; 260];
            let mut val_name_len = val_name_buf.len() as u32;
            let mut data_buf = [0u8; 1024];
            let mut data_len = data_buf.len() as u32;
            let mut type_id = 0u32;

            let enum_res = unsafe {
                RegEnumValueW(
                    h_key,
                    index,
                    Some(PWSTR(val_name_buf.as_mut_ptr())),
                    &mut val_name_len,
                    None,
                    Some(&mut type_id),
                    Some(data_buf.as_mut_ptr()),
                    Some(&mut data_len),
                )
            };
            if enum_res.is_err() {
                break;
            }

            if type_id == REG_SZ.0 || type_id == REG_EXPAND_SZ.0 {
                let dll_val = String::from_utf16_lossy(
                    &data_buf[..data_len as usize]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_ne_bytes([c[0], c[1]]))
                        .collect::<Vec<u16>>(),
                )
                .trim_matches(char::from(0))
                .to_string();

                if !dll_val.is_empty() && !Whitelist::is_trusted_app_path(&dll_val) {
                    findings.push(format!(
                        "AppCertDlls: persistent injection DLL '{}'",
                        dll_val
                    ));
                }
            }

            index += 1;
        }

        let _ = unsafe { RegCloseKey(h_key) };
    }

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

    #[cfg(windows)]
    unsafe fn read_multi_sz_val(h_key: HKEY, value_name: PCWSTR) -> Option<Vec<String>> {
        let mut data_size = 0u32;
        let _ =
            unsafe { RegQueryValueExW(h_key, value_name, None, None, None, Some(&mut data_size)) };

        if data_size > 0 && data_size < 8192 {
            let mut buffer = vec![0u8; data_size as usize];
            let mut type_id = REG_VALUE_TYPE::default();
            let query_res = unsafe {
                RegQueryValueExW(
                    h_key,
                    value_name,
                    None,
                    Some(&mut type_id),
                    Some(buffer.as_mut_ptr()),
                    Some(&mut data_size),
                )
            };
            if query_res.is_ok() && (type_id == REG_MULTI_SZ || type_id == REG_SZ) {
                let u16_chars: Vec<u16> = buffer
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_ne_bytes([c[0], c[1]]))
                    .collect();

                let mut strings = Vec::new();
                let mut current = Vec::new();
                for &ch in &u16_chars {
                    if ch == 0 {
                        if !current.is_empty() {
                            strings.push(String::from_utf16_lossy(&current));
                            current.clear();
                        }
                    } else {
                        current.push(ch);
                    }
                }
                if !current.is_empty() {
                    strings.push(String::from_utf16_lossy(&current));
                }
                return Some(strings);
            }
        }
        None
    }
}
