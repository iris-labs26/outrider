//! Process tokens that hold high-impact privileges.
//!
//! Reads token privileges. Does not adjust a token or impersonate.

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, HANDLE, LUID};
#[cfg(windows)]
use windows::Win32::Security::{
    GetTokenInformation, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, TOKEN_PRIVILEGES,
    TOKEN_QUERY, TokenPrivileges,
};
#[cfg(windows)]
use windows::Win32::System::ProcessStatus::GetProcessImageFileNameW;
#[cfg(windows)]
use windows::Win32::System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_INFORMATION};

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::Result as OutriderResult;
#[cfg(windows)]
use crate::core::Whitelist;
#[cfg(windows)]
use crate::core::process_enum::{enumerate_pids, note_truncation};
#[cfg(windows)]
use crate::integrity::driver_scout::DriverScout;

/// The Token Scout forensic tool.
///
/// It audits all running processes to identify suspicious token privilege holders.
/// Legitimate processes with high-impact privileges (like SeDebugPrivilege) are
/// typically system-level services. Malware often attempts to enable these
/// privileges in user-mode processes to facilitate credential theft (mimikatz style)
/// or process injection.
pub struct TokenScout;

impl TokenScout {
    /// Audits running processes for high-impact privileges often abused by malware.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("Token Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Token analysis is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Reads enabled privileges on each process token.
    ///
    /// Opens the process and the token, then closes both. Does not adjust a token.
    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let mut privileged_anomalies = Vec::new();

        // Resolve LUIDs for critical privileges we want to audit.
        let se_debug = Self::get_privilege_luid("SeDebugPrivilege");
        let se_tcb = Self::get_privilege_luid("SeTcbPrivilege");
        let se_load_driver = Self::get_privilege_luid("SeLoadDriverPrivilege");
        let se_backup = Self::get_privilege_luid("SeBackupPrivilege");
        let se_impersonate = Self::get_privilege_luid("SeImpersonatePrivilege");
        let se_assign_primary = Self::get_privilege_luid("SeAssignPrimaryTokenPrivilege");

        // Grow the process list when the first buffer is full, and say so at the cap.
        let processes = unsafe { enumerate_pids()? };
        let volumes = unsafe { DriverScout::dos_volumes() };
        let volume_refs: Vec<(&str, &str)> = volumes
            .iter()
            .map(|(device, dos)| (device.as_str(), dos.as_str()))
            .collect();
        let self_pid = std::process::id();
        let mut severe_priv_present = false;

        for pid in processes.pids {
            if pid <= 4 || pid == self_pid {
                continue;
            } // Skip System Idle, System, and self.

            // Open process to query its security token.
            if let Ok(h_process) = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, false, pid) } {
                let mut h_token = HANDLE::default();
                if unsafe { OpenProcessToken(h_process, TOKEN_QUERY, &mut h_token).is_ok() } {
                    // Extract the list of enabled/present privileges from the token.
                    let privileges = unsafe { Self::get_token_privileges(h_token) };
                    let raw_image = unsafe { Self::get_process_image_path(h_process) };
                    let normalized_path =
                        DriverScout::normalize_path_with_volumes(&raw_image, &volume_refs);
                    let process_name = normalized_path
                        .rsplit(['\\', '/'])
                        .next()
                        .unwrap_or("Unknown")
                        .to_string();

                    let mut flagged_privs = Vec::new();

                    // Check for the presence of our target high-impact privileges.
                    if Self::has_enabled_privilege(&privileges, &se_debug) {
                        flagged_privs.push("SeDebug");
                    }
                    if Self::has_enabled_privilege(&privileges, &se_tcb) {
                        flagged_privs.push("SeTcb");
                    }
                    if Self::has_enabled_privilege(&privileges, &se_load_driver) {
                        flagged_privs.push("SeLoadDriver");
                    }
                    if Self::has_enabled_privilege(&privileges, &se_backup) {
                        flagged_privs.push("SeBackup");
                    }
                    if Self::has_enabled_privilege(&privileges, &se_impersonate) {
                        flagged_privs.push("SeImpersonate");
                    }
                    if Self::has_enabled_privilege(&privileges, &se_assign_primary) {
                        flagged_privs.push("SeAssignPrimaryToken");
                    }

                    let trusted_dir = Whitelist::is_trusted_app_path(&normalized_path);
                    let only_impersonate =
                        flagged_privs.len() == 1 && flagged_privs[0] == "SeImpersonate";
                    let suppress_expected_impersonate = only_impersonate && trusted_dir;

                    // If a non-system process holds these privileges unexpectedly, record it.
                    if !flagged_privs.is_empty()
                        && Self::is_suspicious_holder(&process_name)
                        && !suppress_expected_impersonate
                    {
                        if !only_impersonate || !trusted_dir {
                            severe_priv_present = severe_priv_present
                                || flagged_privs.iter().any(|p| {
                                    matches!(
                                        *p,
                                        "SeDebug"
                                            | "SeTcb"
                                            | "SeLoadDriver"
                                            | "SeAssignPrimaryToken"
                                    )
                                });
                        }
                        privileged_anomalies.push(format!(
                            "{}({}): [{}]",
                            process_name,
                            pid,
                            flagged_privs.join(",")
                        ));
                    }

                    let _ = unsafe { CloseHandle(h_token) };
                }
                let _ = unsafe { CloseHandle(h_process) };
            }
        }

        if privileged_anomalies.is_empty() {
            Ok((
                note_truncation(
                    "No suspicious token privileges detected in non-system processes.",
                    processes.truncated,
                ),
                0,
            ))
        } else {
            let cap = if severe_priv_present { 100 } else { 75 };
            let score = (privileged_anomalies.len() as u16 * 30).min(cap) as u8;
            Ok((
                note_truncation(
                    &format!(
                        "Detected high-privilege anomalies: {}",
                        privileged_anomalies.join(" | ")
                    ),
                    processes.truncated,
                ),
                score,
            ))
        }
    }

    /// Internal logic to retrieve the full list of privileges for a given token handle.
    #[cfg(windows)]
    unsafe fn get_token_privileges(h_token: HANDLE) -> Vec<(LUID, u32)> {
        let mut len = 0;
        // Query size required for the privilege buffer.
        let _ = unsafe { GetTokenInformation(h_token, TokenPrivileges, None, 0, &mut len) };

        let mut buffer = vec![0u8; len as usize];
        if unsafe {
            GetTokenInformation(
                h_token,
                TokenPrivileges,
                Some(buffer.as_mut_ptr() as *mut c_void),
                len,
                &mut len,
            )
            .is_ok()
        } {
            let tp = unsafe { &*(buffer.as_ptr() as *const TOKEN_PRIVILEGES) };
            let mut results = Vec::with_capacity(tp.PrivilegeCount as usize);

            let privs_ptr = tp.Privileges.as_ptr();
            for i in 0..tp.PrivilegeCount {
                let laa = unsafe { *privs_ptr.add(i as usize) };
                results.push((laa.Luid, laa.Attributes.0));
            }
            return results;
        }
        vec![]
    }

    /// Resolves the LUID for a privilege name (e.g., "SeDebugPrivilege").
    #[cfg(windows)]
    fn get_privilege_luid(name: &str) -> Option<LUID> {
        let mut luid = LUID::default();
        let name_wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        if unsafe {
            LookupPrivilegeValueW(None, windows::core::PCWSTR(name_wide.as_ptr()), &mut luid)
                .is_ok()
        } {
            return Some(luid);
        }
        None
    }

    /// Checks if a specific LUID is present and enabled in a privilege list.
    #[cfg(windows)]
    pub(crate) fn has_enabled_privilege(privileges: &[(LUID, u32)], target: &Option<LUID>) -> bool {
        if let Some(target_luid) = target {
            privileges.iter().any(|(luid, attr)| {
                luid.LowPart == target_luid.LowPart
                    && luid.HighPart == target_luid.HighPart
                    && (attr & SE_PRIVILEGE_ENABLED.0 != 0)
            })
        } else {
            false
        }
    }

    /// Stub for non-Windows platforms.
    #[cfg(not(windows))]
    #[allow(dead_code)]
    pub(crate) fn has_enabled_privilege(_privileges: &[(u32, u32)], _target: &Option<u32>) -> bool {
        false
    }

    /// Resolves the full image path for a given process handle.
    #[cfg(windows)]
    unsafe fn get_process_image_path(h_process: HANDLE) -> String {
        let mut buffer = [0u16; 260];
        let size = unsafe { GetProcessImageFileNameW(h_process, &mut buffer) };
        if size > 0 {
            String::from_utf16_lossy(&buffer[..size as usize])
        } else {
            "Unknown".to_string()
        }
    }

    /// Forensic heuristic to distinguish legitimate system processes from potential malware.
    #[cfg(any(windows, test))]
    pub(crate) fn is_suspicious_holder(process_name: &str) -> bool {
        let p_lower = process_name.to_lowercase();
        // Whitelist of legitimate system processes that frequently hold high privileges.
        let allowed_list = [
            "lsass.exe",
            "csrss.exe",
            "services.exe",
            "wininit.exe",
            "svchost.exe",
            "winlogon.exe",
            "msmpeng.exe",
        ];
        !allowed_list.contains(&p_lower.as_str())
    }
}
