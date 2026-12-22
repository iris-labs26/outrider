//! Shadow Auditor: Anti-Forensic Tampering & Recovery Blinding Scout.
//!
//! Audits critical Windows subsystem controls for anti-forensic tampering,
//! including Volume Shadow Copy (VSS) suppression, forensic event log channel
//! blinding, log retention/size throttling, and crash dump suppression.
//!
//! Passive read-only inspection using KEY_READ. Adheres to Ghost Protocol.

#[cfg(windows)]
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW,
    RegQueryValueExW,
};
#[cfg(windows)]
use windows::core::{PCWSTR, w};

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::Result as OutriderResult;

/// Findings structure grouping evaluated anti-forensics indicators.
#[allow(dead_code)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShadowAuditFindings {
    pub vss_disabled: bool,
    pub swprv_disabled: bool,
    pub system_restore_disabled: bool,
    pub blinded_channels: Vec<String>,
    pub throttled_logs: Vec<String>,
    pub crash_dump_disabled: bool,
    pub eventlog_svc_disabled: bool,
    pub wevtsvc_dll_hijacked: bool,
    pub retention_misconfigs: Vec<String>,
    pub minidump_suppressed: bool,
}

#[allow(dead_code)]
impl ShadowAuditFindings {
    pub fn is_empty(&self) -> bool {
        !self.vss_disabled
            && !self.swprv_disabled
            && !self.system_restore_disabled
            && self.blinded_channels.is_empty()
            && self.throttled_logs.is_empty()
            && !self.crash_dump_disabled
            && !self.eventlog_svc_disabled
            && !self.wevtsvc_dll_hijacked
            && self.retention_misconfigs.is_empty()
            && !self.minidump_suppressed
    }

    pub fn total_count(&self) -> usize {
        let mut count = 0;
        if self.vss_disabled {
            count += 1;
        }
        if self.swprv_disabled {
            count += 1;
        }
        if self.system_restore_disabled {
            count += 1;
        }
        count += self.blinded_channels.len();
        count += self.throttled_logs.len();
        if self.crash_dump_disabled {
            count += 1;
        }
        if self.eventlog_svc_disabled {
            count += 1;
        }
        if self.wevtsvc_dll_hijacked {
            count += 1;
        }
        count += self.retention_misconfigs.len();
        if self.minidump_suppressed {
            count += 1;
        }
        count
    }
}

/// The Shadow Auditor forensic engine.
pub struct ShadowAuditor;

impl ShadowAuditor {
    /// Audits Volume Shadow Copy integrity, forensic event channels, and anti-forensics tampering.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("Shadow Auditor Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Shadow Auditor is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let findings = unsafe { Self::inspect_subsystems() };
        let score = Self::score_findings(&findings);

        if findings.is_empty() {
            Ok((
                "Volume Shadow Copy, Event Log service, channel integrity, and retention policies verified clean.".to_string(),
                0,
            ))
        } else {
            let mut summary_items = Vec::new();
            if findings.vss_disabled {
                summary_items.push("VSS Service Disabled (T1490)");
            }
            if findings.swprv_disabled {
                summary_items.push("Software Shadow Copy Provider Disabled");
            }
            if findings.system_restore_disabled {
                summary_items.push("System Restore Disabled (DisableSR/DisableConfig)");
            }
            for ch in &findings.blinded_channels {
                summary_items.push(ch.as_str());
            }
            for log in &findings.throttled_logs {
                summary_items.push(log.as_str());
            }
            if findings.crash_dump_disabled {
                summary_items.push("Crash Dump / Triage Capture Disabled");
            }
            if findings.eventlog_svc_disabled {
                summary_items.push("Windows Event Log Service Disabled (T1562.002)");
            }
            if findings.wevtsvc_dll_hijacked {
                summary_items
                    .push("CRITICAL: wevtsvc.dll search-order hijack detected (T1574.001)");
            }
            for rm in &findings.retention_misconfigs {
                summary_items.push(rm.as_str());
            }
            if findings.minidump_suppressed {
                summary_items.push("Mini-dump Generation Suppressed (MiniDumpWithFullMemory=0)");
            }

            Ok((
                format!(
                    "CRITICAL: Anti-Forensics Tampering Detected [{}]: {}",
                    findings.total_count(),
                    summary_items.join(" | ")
                ),
                score,
            ))
        }
    }

    /// Evaluates subsystem registry configurations.
    #[cfg(windows)]
    unsafe fn inspect_subsystems() -> ShadowAuditFindings {
        let mut findings = ShadowAuditFindings::default();

        // 1. Volume Shadow Copy (VSS) Service Start Type (4 = Disabled)
        let vss_start = unsafe {
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                w!(r"SYSTEM\CurrentControlSet\Services\VSS"),
                w!("Start"),
            )
        };
        if vss_start == Some(4) {
            findings.vss_disabled = true;
        }

        // 2. Software Shadow Copy Provider (swprv) Start Type (4 = Disabled)
        let swprv_start = unsafe {
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                w!(r"SYSTEM\CurrentControlSet\Services\swprv"),
                w!("Start"),
            )
        };
        if swprv_start == Some(4) {
            findings.swprv_disabled = true;
        }

        // 3. System Restore Disablement
        let sr_key = w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore");
        let disable_sr = unsafe { Self::read_dword(HKEY_LOCAL_MACHINE, sr_key, w!("DisableSR")) };
        let disable_cfg =
            unsafe { Self::read_dword(HKEY_LOCAL_MACHINE, sr_key, w!("DisableConfig")) };
        if disable_sr == Some(1) || disable_cfg == Some(1) {
            findings.system_restore_disabled = true;
        }

        // 4. Critical Event Log Channel Blinding (Enabled == 0)
        let critical_channels: &[(&str, PCWSTR)] = &[
            (
                "PowerShell/Operational Blinded",
                w!(
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-PowerShell/Operational"
                ),
            ),
            (
                "Sysmon/Operational Blinded",
                w!(
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-Sysmon/Operational"
                ),
            ),
            (
                "RDP-LocalSessionManager Blinded",
                w!(
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
                ),
            ),
            (
                "RDP-RemoteConnectionManager Blinded",
                w!(
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"
                ),
            ),
            (
                "CodeIntegrity/Operational Blinded",
                w!(
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-CodeIntegrity/Operational"
                ),
            ),
            (
                "BITS-Client/Operational Blinded",
                w!(
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-Bits-Client/Operational"
                ),
            ),
            (
                "Defender/Operational Blinded",
                w!(
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-Windows Defender/Operational"
                ),
            ),
        ];

        for (desc, key_path) in critical_channels {
            let enabled = unsafe { Self::read_dword(HKEY_LOCAL_MACHINE, *key_path, w!("Enabled")) };
            if let Some(enabled) = enabled
                && enabled == 0
            {
                findings
                    .blinded_channels
                    .push(format!("Channel Blinding: {}", desc));
            }
        }

        // 5. Event Log MaxSize Throttling (< 1MB = 1048576 bytes)
        let log_specs: &[(&str, PCWSTR)] = &[
            (
                "Security",
                w!(r"SYSTEM\CurrentControlSet\Services\EventLog\Security"),
            ),
            (
                "System",
                w!(r"SYSTEM\CurrentControlSet\Services\EventLog\System"),
            ),
            (
                "Application",
                w!(r"SYSTEM\CurrentControlSet\Services\EventLog\Application"),
            ),
        ];

        for (name, key_path) in log_specs {
            let max_size =
                unsafe { Self::read_dword(HKEY_LOCAL_MACHINE, *key_path, w!("MaxSize")) };
            if let Some(max_size) = max_size
                && max_size < 1_048_576
                && max_size > 0
            {
                findings.throttled_logs.push(format!(
                    "Log Throttled: {} MaxSize restricted to {} KB (< 1MB)",
                    name,
                    max_size / 1024
                ));
            }
        }

        // 6. Crash Dump / Triage Suppression
        let crash_ctrl = w!(r"SYSTEM\CurrentControlSet\Control\CrashControl");
        let crash_dump =
            unsafe { Self::read_dword(HKEY_LOCAL_MACHINE, crash_ctrl, w!("CrashDumpEnabled")) };
        if crash_dump == Some(0) {
            findings.crash_dump_disabled = true;
        }

        // 7. Windows Event Log Service Operational State (Start == 4 means Disabled)
        let eventlog_start = unsafe {
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                w!(r"SYSTEM\CurrentControlSet\Services\EventLog"),
                w!("Start"),
            )
        };
        if eventlog_start == Some(4) {
            findings.eventlog_svc_disabled = true;
        }

        // 8. wevtsvc.dll search-order hijack detection (T1574.001)
        //    The legitimate path is %SystemRoot%\System32\wevtsvc.dll
        //    If ServiceDll is overridden to a non-System32 location, it's a hijack.
        if let Some(svc_dll) = unsafe {
            Self::read_string(
                HKEY_LOCAL_MACHINE,
                w!(r"SYSTEM\CurrentControlSet\Services\EventLog\Parameters"),
                w!("ServiceDll"),
            )
        } {
            let lower = svc_dll.to_lowercase();
            if !lower.is_empty()
                && !lower.contains(r"system32\wevtsvc.dll")
                && !lower.contains(r"syswow64\wevtsvc.dll")
            {
                findings.wevtsvc_dll_hijacked = true;
            }
        }

        // 9. Security Event Log Retention Mode & AutoBackupLogFiles
        //    (Note: Application log defaults to Retention=0 / AutoBackupLogFiles=0 on stock Windows)
        let retention_specs: &[(&str, PCWSTR)] = &[
            (
                "Security",
                w!(r"SYSTEM\CurrentControlSet\Services\EventLog\Security"),
            ),
            (
                "System",
                w!(r"SYSTEM\CurrentControlSet\Services\EventLog\System"),
            ),
        ];

        for (name, key_path) in retention_specs {
            let retention =
                unsafe { Self::read_dword(HKEY_LOCAL_MACHINE, *key_path, w!("Retention")) };
            let auto_backup = unsafe {
                Self::read_dword(HKEY_LOCAL_MACHINE, *key_path, w!("AutoBackupLogFiles"))
            };
            if retention == Some(0) && auto_backup == Some(0) {
                findings.retention_misconfigs.push(format!(
                    "Retention Weak: {} log set to overwrite without auto-backup archive",
                    name
                ));
            }
        }

        // 10. MiniDump type suppression (CrashControl\MinidumpDir or MiniDumpType == 0)
        let minidump_type =
            unsafe { Self::read_dword(HKEY_LOCAL_MACHINE, crash_ctrl, w!("MiniDumpType")) };
        if minidump_type == Some(0) {
            findings.minidump_suppressed = true;
        }

        findings
    }

    /// Read a DWORD value from the Windows Registry safely with KEY_READ.
    #[cfg(windows)]
    unsafe fn read_dword(root: HKEY, sub_key: PCWSTR, value_name: PCWSTR) -> Option<u32> {
        let mut h_key = HKEY::default();
        let res = unsafe { RegOpenKeyExW(root, sub_key, None, KEY_READ, &mut h_key) };
        if res.is_ok() {
            let mut data = 0u32;
            let mut data_size = std::mem::size_of::<u32>() as u32;
            let mut type_id = REG_VALUE_TYPE::default();

            let query_res = unsafe {
                RegQueryValueExW(
                    h_key,
                    value_name,
                    None,
                    Some(&mut type_id),
                    Some(&mut data as *mut u32 as *mut u8),
                    Some(&mut data_size),
                )
            };

            let _ = unsafe { RegCloseKey(h_key) };

            if query_res.is_ok() && type_id == REG_DWORD {
                return Some(data);
            }
        }
        None
    }

    /// Read a string value from the Windows Registry safely with KEY_READ.
    #[cfg(windows)]
    unsafe fn read_string(root: HKEY, sub_key: PCWSTR, value_name: PCWSTR) -> Option<String> {
        use windows::Win32::System::Registry::{REG_EXPAND_SZ, REG_SZ};

        let mut h_key = HKEY::default();
        let res = unsafe { RegOpenKeyExW(root, sub_key, None, KEY_READ, &mut h_key) };
        if res.is_err() {
            return None;
        }

        let mut data_size = 0u32;
        let _ =
            unsafe { RegQueryValueExW(h_key, value_name, None, None, None, Some(&mut data_size)) };
        if data_size == 0 || data_size > 2048 {
            let _ = unsafe { RegCloseKey(h_key) };
            return None;
        }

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
        let _ = unsafe { RegCloseKey(h_key) };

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
            return Some(text);
        }
        None
    }

    /// Scores anti-forensic findings based on impact and cumulative evasion indicators.
    #[allow(dead_code)]
    pub fn score_findings(findings: &ShadowAuditFindings) -> u8 {
        if findings.is_empty() {
            return 0;
        }

        let mut score = 0u8;

        // VSS service disabled directly inhibits volume rollback and shadow forensic analysis
        if findings.vss_disabled {
            score = score.saturating_add(30);
        }
        if findings.swprv_disabled {
            score = score.saturating_add(20);
        }
        if findings.system_restore_disabled {
            score = score.saturating_add(25);
        }

        // Blinded critical channels indicate targeted telemetry suppression
        if !findings.blinded_channels.is_empty() {
            let ch_score = (findings.blinded_channels.len() as u8 * 20).min(40);
            score = score.saturating_add(ch_score);
        }

        // Throttled log files indicate forced log overflow / wrapping
        if !findings.throttled_logs.is_empty() {
            let log_score = (findings.throttled_logs.len() as u8 * 15).min(30);
            score = score.saturating_add(log_score);
        }

        // Crash dump suppression
        if findings.crash_dump_disabled {
            score = score.saturating_add(15);
        }

        // Event Log service disabled is a critical anti-forensic indicator
        if findings.eventlog_svc_disabled {
            score = score.saturating_add(35);
        }

        // wevtsvc.dll hijack is a critical persistence + evasion vector
        if findings.wevtsvc_dll_hijacked {
            score = score.saturating_add(40);
        }

        // Retention misconfigurations silently discard forensic evidence
        if !findings.retention_misconfigs.is_empty() {
            let r_score = (findings.retention_misconfigs.len() as u8 * 10).min(25);
            score = score.saturating_add(r_score);
        }

        // Mini-dump suppression hides crash artifacts
        if findings.minidump_suppressed {
            score = score.saturating_add(10);
        }

        score.min(100)
    }

    /// Pure evaluation logic helper for unit test coverage.
    #[allow(dead_code)]
    pub fn evaluate_tamper(
        vss_start: Option<u32>,
        swprv_start: Option<u32>,
        disable_sr: Option<u32>,
        disable_cfg: Option<u32>,
        blinded_channels: Vec<String>,
        throttled_logs: Vec<String>,
        crash_dump_enabled: Option<u32>,
    ) -> ShadowAuditFindings {
        ShadowAuditFindings {
            vss_disabled: vss_start == Some(4),
            swprv_disabled: swprv_start == Some(4),
            system_restore_disabled: disable_sr == Some(1) || disable_cfg == Some(1),
            blinded_channels,
            throttled_logs,
            crash_dump_disabled: crash_dump_enabled == Some(0),
            eventlog_svc_disabled: false,
            wevtsvc_dll_hijacked: false,
            retention_misconfigs: Vec::new(),
            minidump_suppressed: false,
        }
    }

    /// Extended evaluation helper that includes Phase 26 fields.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub fn evaluate_tamper_extended(
        vss_start: Option<u32>,
        swprv_start: Option<u32>,
        disable_sr: Option<u32>,
        disable_cfg: Option<u32>,
        blinded_channels: Vec<String>,
        throttled_logs: Vec<String>,
        crash_dump_enabled: Option<u32>,
        eventlog_svc_start: Option<u32>,
        wevtsvc_dll_path: Option<&str>,
        retention_misconfigs: Vec<String>,
        minidump_type: Option<u32>,
    ) -> ShadowAuditFindings {
        let wevtsvc_hijacked = if let Some(path) = wevtsvc_dll_path {
            let lower = path.to_lowercase();
            !lower.is_empty()
                && !lower.contains(r"system32\wevtsvc.dll")
                && !lower.contains(r"syswow64\wevtsvc.dll")
        } else {
            false
        };

        ShadowAuditFindings {
            vss_disabled: vss_start == Some(4),
            swprv_disabled: swprv_start == Some(4),
            system_restore_disabled: disable_sr == Some(1) || disable_cfg == Some(1),
            blinded_channels,
            throttled_logs,
            crash_dump_disabled: crash_dump_enabled == Some(0),
            eventlog_svc_disabled: eventlog_svc_start == Some(4),
            wevtsvc_dll_hijacked: wevtsvc_hijacked,
            retention_misconfigs,
            minidump_suppressed: minidump_type == Some(0),
        }
    }

    /// Checks if a wevtsvc.dll path indicates a search-order hijack.
    #[allow(dead_code)]
    pub fn is_wevtsvc_hijacked(dll_path: &str) -> bool {
        let lower = dll_path.to_lowercase();
        !lower.is_empty()
            && !lower.contains(r"system32\wevtsvc.dll")
            && !lower.contains(r"syswow64\wevtsvc.dll")
    }
}
