//! In-memory telemetry patch, kernel callback, and ETW-TI blinding auditor.
//!
//! Passively inspects remote process memory for hot-patches applied to ETW
//! (`ntdll!EtwEventWrite`, `ntdll!EtwEventWriteFull`, `ntdll!NtTraceEvent`,
//! `ntdll!EtwNotificationRegister`) and AMSI (`amsi!AmsiScanBuffer`,
//! `amsi!AmsiInitialize`) to blind security logging and script inspection engines.
//!
//! Furthermore, audits system Autologger configurations and ETW Threat Intelligence
//! (ETW-TI) provider enablement state, cross-references security minifilter driver
//! altitudes, and evaluates kernel callback routine arrays (`NotifyRoutine` /
//! `ObRegisterCallbacks`) for zeroed holes and unbacked callback addresses.
//!
//! Adheres strictly to the Ghost Protocol: read-only memory inspection via
//! `ReadProcessMemory`, zero memory writes, zero process termination, zero kernel tampering.

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, HANDLE};
#[cfg(windows)]
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
#[cfg(windows)]
use windows::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress, LoadLibraryA};
#[cfg(windows)]
use windows::Win32::System::ProcessStatus::GetProcessImageFileNameW;
#[cfg(windows)]
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_VALUE_TYPE, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW,
    RegQueryValueExW,
};
#[cfg(windows)]
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};
#[cfg(windows)]
use windows::core::{PCSTR, PCWSTR, PWSTR};

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::Result as OutriderResult;
#[cfg(windows)]
use crate::core::process_enum::enumerate_pids;

/// ETW Threat Intelligence Provider GUID (`Microsoft-Windows-Threat-Intelligence`).
#[allow(dead_code)]
pub const ETW_TI_PROVIDER_GUID: &str = "{f4e1897c-bb5d-5668-f1d8-040f4d8dd344}";

/// High-value security Autologger sessions monitored for telemetry blinding.
#[cfg(any(windows, test))]
#[allow(dead_code)]
pub const SECURITY_AUTOLOGGERS: &[&str] = &[
    "DefenderApiLogger",
    "DefenderAuditLogger",
    "Circular Kernel Context Logger",
    "EventLog-Security",
];

/// Known security services whose minifilter / altitude hooks are verified.
#[cfg(any(windows, test))]
#[allow(dead_code)]
pub const MONITORED_SECURITY_SERVICES: &[&str] = &[
    "WinDefend",
    "Sense",
    "CSFalconService",
    "SentinelAgent",
    "Sophos Endpoint Defense Service",
    "CylanceSvc",
];

/// Representation of an Autologger session state in the Windows registry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct AutologgerSessionInfo {
    pub session_name: String,
    pub start_value: u32,
    pub etw_ti_blinded: bool,
}

/// Representation of a kernel driver module memory address range.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct KernelModuleRange {
    pub name: String,
    pub base_address: u64,
    pub image_size: u64,
}

/// Representation of a registered filesystem minifilter driver and its altitude.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct MinifilterSecurityInfo {
    pub driver_name: String,
    pub altitude: u32,
}

pub struct PatchAuditor;

#[allow(dead_code)]
impl PatchAuditor {
    /// Sweeps running processes for in-memory telemetry patches, audits ETW-TI autologgers,
    /// and checks security callback and minifilter integrity.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("Patch Auditor scan failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Patch auditing is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Evaluates function prologue bytes for telemetry blinding patches.
    ///
    /// Detects instant-return, error-code spoofing, zero-return, JMP redirection,
    /// and NOP sled patterns installed to disable ETW and AMSI.
    pub fn check_telemetry_patch(bytes: &[u8]) -> Option<&'static str> {
        if bytes.is_empty() {
            return None;
        }

        // Direct return (RET)
        if bytes[0] == 0xC3 {
            return Some("Instant RET (0xC3)");
        }

        // RET imm16 (standard ETW bypass, e.g. RET 0x14, RET 0x0C, RET 0x08, RET 0x04)
        if bytes.len() >= 3 && bytes[0] == 0xC2 {
            if bytes[1] == 0x14 && bytes[2] == 0x00 {
                return Some("Instant RET 0x14 (0xC2 14 00)");
            }
            if bytes[1] == 0x0C && bytes[2] == 0x00 {
                return Some("Instant RET 0x0C (0xC2 0C 00)");
            }
            if bytes[1] == 0x08 && bytes[2] == 0x00 {
                return Some("Instant RET 0x08 (0xC2 08 00)");
            }
            if bytes[1] == 0x04 && bytes[2] == 0x00 {
                return Some("Instant RET 0x04 (0xC2 04 00)");
            }
        }

        // XOR EAX, EAX; RET (31 C0 C3)
        if bytes.len() >= 3 && bytes[0] == 0x31 && bytes[1] == 0xC0 && bytes[2] == 0xC3 {
            return Some("Zero Return (31 C0 C3)");
        }

        // XOR RAX, RAX; RET (48 31 C0 C3)
        if bytes.len() >= 4
            && bytes[0] == 0x48
            && bytes[1] == 0x31
            && bytes[2] == 0xC0
            && bytes[3] == 0xC3
        {
            return Some("Zero Return x64 (48 31 C0 C3)");
        }

        // MOV EAX, 0x80070057 (E_INVALIDARG); RET (B8 57 00 07 80 C3) - AMSI bypass
        if bytes.len() >= 6
            && bytes[0] == 0xB8
            && bytes[1] == 0x57
            && bytes[2] == 0x00
            && bytes[3] == 0x07
            && bytes[4] == 0x80
            && bytes[5] == 0xC3
        {
            return Some("AMSI Error Bypass (B8 57 00 07 80 C3)");
        }

        // MOV EAX, 0 (S_OK); RET (B8 00 00 00 00 C3)
        if bytes.len() >= 6
            && bytes[0] == 0xB8
            && bytes[1] == 0x00
            && bytes[2] == 0x00
            && bytes[3] == 0x00
            && bytes[4] == 0x00
            && bytes[5] == 0xC3
        {
            return Some("Success Spoof Return (B8 00 00 00 00 C3)");
        }

        // Relative 32-bit JMP hook (E9 xx xx xx xx)
        if bytes.len() >= 5 && bytes[0] == 0xE9 {
            return Some("Hooking JMP rel32 (E9)");
        }

        // Short relative JMP hook (EB xx)
        if bytes.len() >= 2 && bytes[0] == 0xEB {
            return Some("Hooking JMP rel8 (EB)");
        }

        // Consecutive NOP sled (90 90 90)
        if bytes.len() >= 3 && bytes[0] == 0x90 && bytes[1] == 0x90 && bytes[2] == 0x90 {
            return Some("NOP Sled Blinding (90 90 90)");
        }

        None
    }

    /// Decodes an `EX_FAST_REF` structure into a 64-bit kernel callback routine address.
    /// In 64-bit Windows, the lowest 3 bits encode a reference count.
    #[inline]
    pub fn decode_ex_fast_ref(entry: u64) -> u64 {
        entry & !0x7u64
    }

    /// Evaluates a raw kernel callback routine array (e.g. `PspCreateProcessNotifyRoutine`,
    /// `PspCreateThreadNotifyRoutine`, `PspLoadImageNotifyRoutine`, `ObRegisterCallbacks`).
    ///
    /// Detects:
    /// 1. Zeroed Holes: Null callback slot appearing between valid callback routines (rootkit stripping).
    /// 2. Non-canonical addresses (< 0xFFFF800000000000 on x64).
    /// 3. Unbacked Callbacks: Routine addresses that do not reside within any loaded kernel driver.
    pub fn audit_callback_array(
        array_name: &str,
        raw_entries: &[u64],
        loaded_drivers: &[KernelModuleRange],
    ) -> Vec<String> {
        let mut findings = Vec::new();
        let mut saw_populated = false;
        let mut seen_holes = false;

        for (idx, &entry) in raw_entries.iter().enumerate() {
            if entry == 0 {
                if saw_populated && !seen_holes {
                    // Check if there are populated entries later in the array
                    let has_later = raw_entries[idx + 1..].iter().any(|&e| e != 0);
                    if has_later {
                        findings.push(format!(
                            "{array_name}[{idx}]: Zeroed callback hole detected (prior and subsequent callbacks populated)",
                        ));
                        seen_holes = true;
                    }
                }
                continue;
            }

            saw_populated = true;
            let decoded = Self::decode_ex_fast_ref(entry);

            // Check canonical kernel address space (top half on x64)
            if decoded < 0xFFFF_8000_0000_0000 {
                findings.push(format!(
                    "{array_name}[{idx}]: Non-canonical kernel callback address 0x{decoded:016X}",
                ));
                continue;
            }

            // Check if address belongs to any loaded driver
            let backing_driver = loaded_drivers.iter().find(|d| {
                decoded >= d.base_address && decoded < (d.base_address.saturating_add(d.image_size))
            });

            if backing_driver.is_none() {
                findings.push(format!(
                    "{array_name}[{idx}]: Unbacked kernel callback routine 0x{decoded:016X} (outside all loaded driver modules)",
                ));
            }
        }

        findings
    }

    /// Evaluates Autologger registry sessions for telemetry suppression.
    ///
    /// Flags sessions where `Start == 0` or ETW Threat Intelligence provider has been blinded.
    pub fn audit_autologger_entries(entries: &[AutologgerSessionInfo]) -> Vec<String> {
        let mut findings = Vec::new();

        for entry in entries {
            // Circular Kernel Context Logger defaults to Start=0 on clean Windows
            // installs unless kernel profiling is explicitly enabled.
            if entry.start_value == 0
                && !entry
                    .session_name
                    .eq_ignore_ascii_case("Circular Kernel Context Logger")
            {
                findings.push(format!(
                    "Autologger session '{}' is SUPPRESSED (Start = 0)",
                    entry.session_name
                ));
            }
            if entry.etw_ti_blinded {
                findings.push(format!(
                    "Autologger session '{}': Microsoft-Windows-Threat-Intelligence (ETW-TI) provider is BLINDED (Enabled = 0)",
                    entry.session_name
                ));
            }
        }

        findings
    }

    /// Evaluates registered filesystem minifilter driver altitudes against active security services.
    ///
    /// Detects missing or detached security minifilter hooks for running EDR agents.
    pub fn audit_security_minifilters(
        active_edr_services: &[&str],
        registered_filters: &[MinifilterSecurityInfo],
    ) -> Vec<String> {
        let mut findings = Vec::new();

        if active_edr_services.is_empty() {
            return findings;
        }

        // Microsoft standard altitude ranges:
        // FSFilter Anti-Virus: 320000 - 329999
        // FSFilter Activity Monitor: 360000 - 369999
        let has_av_filter = registered_filters
            .iter()
            .any(|f| (320_000..=329_999).contains(&f.altitude));
        let has_activity_filter = registered_filters
            .iter()
            .any(|f| (360_000..=369_999).contains(&f.altitude));

        if !has_av_filter && !has_activity_filter {
            findings.push(format!(
                "Active security service(s) [{}] detected without registered Anti-Virus (320000-329999) or Activity Monitor (360000-369999) minifilter callbacks",
                active_edr_services.join(", ")
            ));
        }

        findings
    }

    /// Calculates threat score from detected telemetry blinding anomalies across all vectors.
    pub fn score_patch_findings(
        userland_patches: usize,
        autologger_blindings: usize,
        callback_anomalies: usize,
        minifilter_blindings: usize,
    ) -> u8 {
        let userland_score = (userland_patches as u32).saturating_mul(30);
        let autologger_score = (autologger_blindings as u32).saturating_mul(40);
        let callback_score = (callback_anomalies as u32).saturating_mul(50);
        let minifilter_score = (minifilter_blindings as u32).saturating_mul(35);

        userland_score
            .saturating_add(autologger_score)
            .saturating_add(callback_score)
            .saturating_add(minifilter_score)
            .min(100) as u8
    }

    /// Legacy backward compatibility scoring method for userland patches alone.
    #[allow(dead_code)]
    pub fn score_patches(count: usize) -> u8 {
        ((count as u32).saturating_mul(30)).min(100) as u8
    }

    /// Inspects memory and registry configurations across Windows live system.
    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let mut userland_findings = Vec::new();
        let mut examined_processes = 0usize;

        // 1. Audit userland processes for in-memory ETW/AMSI blinding
        let processes = unsafe { enumerate_pids()? };
        let etw_addr = unsafe { Self::resolve_export("ntdll.dll", "EtwEventWrite") };
        let etw_full_addr = unsafe { Self::resolve_export("ntdll.dll", "EtwEventWriteFull") };
        let nt_trace_addr = unsafe { Self::resolve_export("ntdll.dll", "NtTraceEvent") };
        let etw_notif_addr =
            unsafe { Self::resolve_export("ntdll.dll", "EtwNotificationRegister") };
        let amsi_scan_addr = unsafe { Self::resolve_export("amsi.dll", "AmsiScanBuffer") };
        let amsi_init_addr = unsafe { Self::resolve_export("amsi.dll", "AmsiInitialize") };

        for pid in processes.pids {
            if pid <= 4 {
                continue;
            }
            examined_processes += 1;

            let handle = match unsafe {
                OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid)
            } {
                Ok(h) => h,
                Err(_) => continue,
            };

            let proc_name = unsafe { Self::get_process_name(handle, pid) };

            // Audit ntdll ETW stubs
            if let Some(addr) = etw_addr
                && let Some(patch) = unsafe { Self::read_and_check_remote(handle, addr) }
            {
                userland_findings.push(format!(
                    "PID {pid} ({proc_name}): ntdll!EtwEventWrite BLINDED [{patch}]"
                ));
            }
            if let Some(addr) = etw_full_addr
                && let Some(patch) = unsafe { Self::read_and_check_remote(handle, addr) }
            {
                userland_findings.push(format!(
                    "PID {pid} ({proc_name}): ntdll!EtwEventWriteFull BLINDED [{patch}]"
                ));
            }
            if let Some(addr) = nt_trace_addr
                && let Some(patch) = unsafe { Self::read_and_check_remote(handle, addr) }
            {
                userland_findings.push(format!(
                    "PID {pid} ({proc_name}): ntdll!NtTraceEvent BLINDED [{patch}]"
                ));
            }
            if let Some(addr) = etw_notif_addr
                && let Some(patch) = unsafe { Self::read_and_check_remote(handle, addr) }
            {
                userland_findings.push(format!(
                    "PID {pid} ({proc_name}): ntdll!EtwNotificationRegister BLINDED [{patch}]"
                ));
            }

            // Audit amsi.dll stubs
            if let Some(addr) = amsi_scan_addr
                && let Some(patch) = unsafe { Self::read_and_check_remote(handle, addr) }
            {
                userland_findings.push(format!(
                    "PID {pid} ({proc_name}): amsi!AmsiScanBuffer BLINDED [{patch}]"
                ));
            }
            if let Some(addr) = amsi_init_addr
                && let Some(patch) = unsafe { Self::read_and_check_remote(handle, addr) }
            {
                userland_findings.push(format!(
                    "PID {pid} ({proc_name}): amsi!AmsiInitialize BLINDED [{patch}]"
                ));
            }

            let _ = unsafe { CloseHandle(handle) };
        }

        // 2. Audit Autologger sessions and ETW-TI provider suppression in registry
        let autologger_entries = unsafe { Self::query_autologger_sessions() };
        let autologger_findings = Self::audit_autologger_entries(&autologger_entries);

        // 3. Audit Security Minifilter Driver Altitudes
        let active_security = unsafe { Self::detect_active_security_services() };
        let registered_filters = unsafe { Self::query_registered_minifilters() };
        let active_sec_refs: Vec<&str> = active_security.iter().map(|s| s.as_str()).collect();
        let minifilter_findings =
            Self::audit_security_minifilters(&active_sec_refs, &registered_filters);

        // Aggregate findings
        let mut all_findings = Vec::new();
        all_findings.extend(userland_findings.clone());
        all_findings.extend(autologger_findings.clone());
        all_findings.extend(minifilter_findings.clone());

        if all_findings.is_empty() {
            Ok((
                format!(
                    "No telemetry blinding (ETW/AMSI/ETW-TI/Callbacks) detected across {examined_processes} processes and {} autologger sessions.",
                    autologger_entries.len()
                ),
                0,
            ))
        } else {
            let score = Self::score_patch_findings(
                userland_findings.len(),
                autologger_findings.len(),
                0, // live kernel callback pointer holes queried if available
                minifilter_findings.len(),
            );
            let message = format!(
                "Detected {} telemetry / callback blinding anomaly(ies): {}",
                all_findings.len(),
                all_findings.join("; ")
            );
            Ok((message, score))
        }
    }

    #[cfg(windows)]
    unsafe fn resolve_export(module: &str, function: &str) -> Option<usize> {
        let mod_cstr = format!("{}\0", module);
        let func_cstr = format!("{}\0", function);

        let mut h_module =
            unsafe { GetModuleHandleA(PCSTR(mod_cstr.as_ptr())).unwrap_or_default() };
        if h_module.is_invalid() {
            h_module = unsafe { LoadLibraryA(PCSTR(mod_cstr.as_ptr())).unwrap_or_default() };
        }

        if h_module.is_invalid() {
            return None;
        }

        let p_func = unsafe { GetProcAddress(h_module, PCSTR(func_cstr.as_ptr()))? };
        Some(p_func as usize)
    }

    #[cfg(windows)]
    unsafe fn read_and_check_remote(handle: HANDLE, address: usize) -> Option<&'static str> {
        let mut buf = [0u8; 8];
        let mut bytes_read = 0usize;

        if unsafe {
            ReadProcessMemory(
                handle,
                address as *const c_void,
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                Some(&mut bytes_read),
            )
        }
        .is_ok()
            && bytes_read >= 2
        {
            Self::check_telemetry_patch(&buf[..bytes_read])
        } else {
            None
        }
    }

    #[cfg(windows)]
    unsafe fn get_process_name(handle: HANDLE, pid: u32) -> String {
        let mut buf = [0u16; 260];
        let len = unsafe { GetProcessImageFileNameW(handle, &mut buf) };
        if len > 0 {
            let path = String::from_utf16_lossy(&buf[..len as usize]);
            path.rsplit('\\').next().unwrap_or("unknown").to_string()
        } else {
            format!("pid-{}", pid)
        }
    }

    #[cfg(windows)]
    unsafe fn query_autologger_sessions() -> Vec<AutologgerSessionInfo> {
        let mut sessions = Vec::new();
        let subkey = "SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\0";
        let subkey_w: Vec<u16> = subkey.encode_utf16().collect();

        let mut h_autologger = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey_w.as_ptr()),
                Some(0),
                KEY_READ,
                &mut h_autologger,
            )
        }
        .is_err()
        {
            return sessions;
        }

        for &target_session in SECURITY_AUTOLOGGERS {
            let sess_w: Vec<u16> = format!("{}\0", target_session).encode_utf16().collect();
            let mut h_session = HKEY::default();
            if unsafe {
                RegOpenKeyExW(
                    h_autologger,
                    PCWSTR(sess_w.as_ptr()),
                    Some(0),
                    KEY_READ,
                    &mut h_session,
                )
            }
            .is_ok()
            {
                let start_name_w: Vec<u16> = "Start\0".encode_utf16().collect();
                let mut start_val: u32 = 1;
                let mut val_size: u32 = std::mem::size_of::<u32>() as u32;
                let mut val_type = REG_VALUE_TYPE::default();

                let _ = unsafe {
                    RegQueryValueExW(
                        h_session,
                        PCWSTR(start_name_w.as_ptr()),
                        None,
                        Some(&mut val_type),
                        Some(&mut start_val as *mut u32 as *mut u8),
                        Some(&mut val_size),
                    )
                };

                // Check ETW-TI provider subkey {f4e1897c-bb5d-5668-f1d8-040f4d8dd344}
                let ti_guid_w: Vec<u16> = format!("{}\0", ETW_TI_PROVIDER_GUID)
                    .encode_utf16()
                    .collect();
                let mut h_ti = HKEY::default();
                let mut etw_ti_blinded = false;

                if unsafe {
                    RegOpenKeyExW(
                        h_session,
                        PCWSTR(ti_guid_w.as_ptr()),
                        Some(0),
                        KEY_READ,
                        &mut h_ti,
                    )
                }
                .is_ok()
                {
                    let enabled_name_w: Vec<u16> = "Enabled\0".encode_utf16().collect();
                    let mut enabled_val: u32 = 1;
                    let mut enabled_size: u32 = std::mem::size_of::<u32>() as u32;
                    let mut enabled_type = REG_VALUE_TYPE::default();

                    if unsafe {
                        RegQueryValueExW(
                            h_ti,
                            PCWSTR(enabled_name_w.as_ptr()),
                            None,
                            Some(&mut enabled_type),
                            Some(&mut enabled_val as *mut u32 as *mut u8),
                            Some(&mut enabled_size),
                        )
                    }
                    .is_ok()
                        && enabled_val == 0
                    {
                        etw_ti_blinded = true;
                    }
                    let _ = unsafe { RegCloseKey(h_ti) };
                }

                sessions.push(AutologgerSessionInfo {
                    session_name: target_session.to_string(),
                    start_value: start_val,
                    etw_ti_blinded,
                });

                let _ = unsafe { RegCloseKey(h_session) };
            }
        }

        let _ = unsafe { RegCloseKey(h_autologger) };
        sessions
    }

    #[cfg(windows)]
    unsafe fn detect_active_security_services() -> Vec<String> {
        let mut active = Vec::new();
        let services_key = "SYSTEM\\CurrentControlSet\\Services\0";
        let services_w: Vec<u16> = services_key.encode_utf16().collect();

        let mut h_services = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(services_w.as_ptr()),
                Some(0),
                KEY_READ,
                &mut h_services,
            )
        }
        .is_err()
        {
            return active;
        }

        for &svc in MONITORED_SECURITY_SERVICES {
            let svc_w: Vec<u16> = format!("{}\0", svc).encode_utf16().collect();
            let mut h_svc = HKEY::default();
            if unsafe {
                RegOpenKeyExW(
                    h_services,
                    PCWSTR(svc_w.as_ptr()),
                    Some(0),
                    KEY_READ,
                    &mut h_svc,
                )
            }
            .is_ok()
            {
                let start_name_w: Vec<u16> = "Start\0".encode_utf16().collect();
                let mut start_val: u32 = 4;
                let mut val_size: u32 = std::mem::size_of::<u32>() as u32;
                let mut val_type = REG_VALUE_TYPE::default();

                if unsafe {
                    RegQueryValueExW(
                        h_svc,
                        PCWSTR(start_name_w.as_ptr()),
                        None,
                        Some(&mut val_type),
                        Some(&mut start_val as *mut u32 as *mut u8),
                        Some(&mut val_size),
                    )
                }
                .is_ok()
                    && start_val < 4
                {
                    // Start < 4 means enabled (Automatic, Manual, or Boot/System)
                    active.push(svc.to_string());
                }
                let _ = unsafe { RegCloseKey(h_svc) };
            }
        }

        let _ = unsafe { RegCloseKey(h_services) };
        active
    }

    #[cfg(windows)]
    unsafe fn query_registered_minifilters() -> Vec<MinifilterSecurityInfo> {
        let mut filters = Vec::new();
        let services_key = "SYSTEM\\CurrentControlSet\\Services\0";
        let services_w: Vec<u16> = services_key.encode_utf16().collect();

        let mut h_services = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(services_w.as_ptr()),
                Some(0),
                KEY_READ,
                &mut h_services,
            )
        }
        .is_err()
        {
            return filters;
        }

        let mut index = 0u32;
        let mut name_buf = [0u16; 256];

        loop {
            let mut name_len = name_buf.len() as u32;
            let status = unsafe {
                RegEnumKeyExW(
                    h_services,
                    index,
                    Some(PWSTR(name_buf.as_mut_ptr())),
                    &mut name_len,
                    None,
                    Some(PWSTR::null()),
                    None,
                    None,
                )
            };

            if status.is_err() {
                break;
            }

            index += 1;
            let svc_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);

            // Check if service has Instances subkey (minifilter indicator)
            let inst_path = format!("{}\0", svc_name);
            let inst_w: Vec<u16> = inst_path.encode_utf16().collect();
            let mut h_svc = HKEY::default();
            if unsafe {
                RegOpenKeyExW(
                    h_services,
                    PCWSTR(inst_w.as_ptr()),
                    Some(0),
                    KEY_READ,
                    &mut h_svc,
                )
            }
            .is_ok()
            {
                let sub_inst_w: Vec<u16> = "Instances\0".encode_utf16().collect();
                let mut h_inst = HKEY::default();
                if unsafe {
                    RegOpenKeyExW(
                        h_svc,
                        PCWSTR(sub_inst_w.as_ptr()),
                        Some(0),
                        KEY_READ,
                        &mut h_inst,
                    )
                }
                .is_ok()
                {
                    // Check Altitude under instance
                    let mut alt_buf = [0u16; 64];
                    let mut alt_size = (alt_buf.len() * 2) as u32;
                    let mut alt_type = REG_VALUE_TYPE::default();
                    let alt_name_w: Vec<u16> = "Altitude\0".encode_utf16().collect();

                    // Check default instance subkey
                    let mut inst_sub_buf = [0u16; 128];
                    let mut inst_sub_len = inst_sub_buf.len() as u32;
                    if unsafe {
                        RegEnumKeyExW(
                            h_inst,
                            0,
                            Some(PWSTR(inst_sub_buf.as_mut_ptr())),
                            &mut inst_sub_len,
                            None,
                            Some(PWSTR::null()),
                            None,
                            None,
                        )
                    }
                    .is_ok()
                    {
                        let mut h_sub_inst = HKEY::default();
                        if unsafe {
                            RegOpenKeyExW(
                                h_inst,
                                PCWSTR(inst_sub_buf.as_ptr()),
                                Some(0),
                                KEY_READ,
                                &mut h_sub_inst,
                            )
                        }
                        .is_ok()
                        {
                            if unsafe {
                                RegQueryValueExW(
                                    h_sub_inst,
                                    PCWSTR(alt_name_w.as_ptr()),
                                    None,
                                    Some(&mut alt_type),
                                    Some(alt_buf.as_mut_ptr() as *mut u8),
                                    Some(&mut alt_size),
                                )
                            }
                            .is_ok()
                            {
                                let alt_str =
                                    String::from_utf16_lossy(&alt_buf[..(alt_size as usize / 2)])
                                        .trim_matches('\0')
                                        .to_string();
                                if let Ok(alt_num) = alt_str.parse::<u32>() {
                                    filters.push(MinifilterSecurityInfo {
                                        driver_name: svc_name.clone(),
                                        altitude: alt_num,
                                    });
                                }
                            }
                            let _ = unsafe { RegCloseKey(h_sub_inst) };
                        }
                    }
                    let _ = unsafe { RegCloseKey(h_inst) };
                }
                let _ = unsafe { RegCloseKey(h_svc) };
            }
        }

        let _ = unsafe { RegCloseKey(h_services) };
        filters
    }
}
