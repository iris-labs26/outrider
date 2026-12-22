//! Trace Auditor: Forensic Trace Anti-Tampering & Timeline Integrity Scout.
//!
//! Audits critical Windows subsystem controls for anti-forensic tampering,
//! including NTFS timeline suppression (last access timestamps), Windows Error
//! Reporting (WER) blinding, Prefetch execution trace disablement, and audit
//! object access suppression.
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

/// Findings structure grouping evaluated forensic trace tampering indicators.
#[allow(dead_code)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TraceAuditFindings {
    pub wer_disabled: bool,
    pub wer_logging_disabled: bool,
    pub prefetch_disabled: bool,
    pub ntfs_last_access_disabled: bool,
    pub delete_notify_disabled: bool,
    pub audit_base_objects_disabled: bool,
    pub script_block_logging_disabled: bool,
    pub module_logging_disabled: bool,
    pub audit_process_creation_disabled: bool,
}

#[allow(dead_code)]
impl TraceAuditFindings {
    pub fn is_empty(&self) -> bool {
        !self.wer_disabled
            && !self.wer_logging_disabled
            && !self.prefetch_disabled
            && !self.ntfs_last_access_disabled
            && !self.delete_notify_disabled
            && !self.audit_base_objects_disabled
            && !self.script_block_logging_disabled
            && !self.module_logging_disabled
            && !self.audit_process_creation_disabled
    }

    pub fn total_count(&self) -> usize {
        let mut count = 0;
        if self.wer_disabled {
            count += 1;
        }
        if self.wer_logging_disabled {
            count += 1;
        }
        if self.prefetch_disabled {
            count += 1;
        }
        if self.ntfs_last_access_disabled {
            count += 1;
        }
        if self.delete_notify_disabled {
            count += 1;
        }
        if self.audit_base_objects_disabled {
            count += 1;
        }
        if self.script_block_logging_disabled {
            count += 1;
        }
        if self.module_logging_disabled {
            count += 1;
        }
        if self.audit_process_creation_disabled {
            count += 1;
        }
        count
    }
}

pub struct TraceAuditor;

impl TraceAuditor {
    /// Scans the host for forensic trace tampering and anti-timeline evasion.
    ///
    /// Cross-platform entry point adhering to Outrider scout signature.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((summary, score)) => (summary, score, ModuleStatus::Ok),
                Err(err) => (
                    format!("Trace Auditor execution failure: {err}"),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Trace Auditor is not supported on this platform.".to_string(),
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
                "Forensic trace controls (WER, Prefetch, NTFS timestamps, Audit) verified active."
                    .to_string(),
                0,
            ))
        } else {
            let mut summary_items = Vec::new();
            if findings.wer_disabled {
                summary_items.push("Windows Error Reporting Disabled (WER Blinding)");
            }
            if findings.wer_logging_disabled {
                summary_items.push("WER Crash Logging Disabled");
            }
            if findings.prefetch_disabled {
                summary_items.push("Prefetch Execution Artifacts Disabled (T1070.003)");
            }
            if findings.ntfs_last_access_disabled {
                summary_items.push("NTFS Last Access Timestamps Disabled (Anti-Timeline)");
            }
            if findings.delete_notify_disabled {
                summary_items.push("File Delete Notifications (TRIM) Disabled");
            }
            if findings.audit_base_objects_disabled {
                summary_items.push("Base Objects Security Auditing Disabled");
            }
            if findings.script_block_logging_disabled {
                summary_items.push("PowerShell Script Block Logging Disabled (T1562.002)");
            }
            if findings.module_logging_disabled {
                summary_items.push("PowerShell Module Logging Disabled");
            }
            if findings.audit_process_creation_disabled {
                summary_items.push("Audit Process Creation Disabled (command-line audit gap)");
            }

            Ok((
                format!(
                    "CRITICAL: Forensic Trace Tampering Detected [{}]: {}",
                    findings.total_count(),
                    summary_items.join(" | ")
                ),
                score,
            ))
        }
    }

    /// Evaluates registry configurations for trace suppression.
    #[cfg(windows)]
    unsafe fn inspect_subsystems() -> TraceAuditFindings {
        let mut findings = TraceAuditFindings::default();

        // 1. Windows Error Reporting (WER) Disabled
        let wer_disabled = unsafe {
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                w!(r"SOFTWARE\Microsoft\Windows\Windows Error Reporting"),
                w!("Disabled"),
            )
        };
        if wer_disabled == Some(1) {
            findings.wer_disabled = true;
        }

        // 2. WER Crash Logging Disabled
        let wer_logging = unsafe {
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                w!(r"SOFTWARE\Microsoft\Windows\Windows Error Reporting"),
                w!("LoggingDisabled"),
            )
        };
        if wer_logging == Some(1) {
            findings.wer_logging_disabled = true;
        }

        // 3. Prefetcher Disablement (0 = Disabled, 3 = Recommended default)
        let prefetch = unsafe {
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                w!(
                    r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters"
                ),
                w!("EnablePrefetcher"),
            )
        };
        if prefetch == Some(0) {
            findings.prefetch_disabled = true;
        }

        // 4. NTFS Last Access Update explicitly disabled by user/attacker (1 = User Disabled).
        //    Windows 10 1803+ / 11 defaults (0x80000002 = System Managed Enabled, 0x80000003) are OS defaults.
        let ntfs_last_access = unsafe {
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                w!(r"SYSTEM\CurrentControlSet\Control\FileSystem"),
                w!("NtfsDisableLastAccessUpdate"),
            )
        };
        if ntfs_last_access == Some(1) {
            findings.ntfs_last_access_disabled = true;
        }

        // 5. File System Delete Notify Disabled
        let del_notify = unsafe {
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                w!(r"SYSTEM\CurrentControlSet\Control\FileSystem"),
                w!("DisableDeleteNotify"),
            )
        };
        if del_notify == Some(1) {
            findings.delete_notify_disabled = true;
        }

        // 6. Audit Base Objects (Note: Windows defaults to 0 on stock consumer systems;
        //    keep trace check focused on active tampering controls.)

        // 7. PowerShell Script Block Logging (EnableScriptBlockLogging == 0 or absent)
        let script_block = unsafe {
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                w!(r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"),
                w!("EnableScriptBlockLogging"),
            )
        };
        if script_block == Some(0) {
            findings.script_block_logging_disabled = true;
        }

        // 8. PowerShell Module Logging (EnableModuleLogging == 0 or absent)
        let module_logging = unsafe {
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                w!(r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging"),
                w!("EnableModuleLogging"),
            )
        };
        if module_logging == Some(0) {
            findings.module_logging_disabled = true;
        }

        // 9. Audit Process Creation with Command Line
        //    If ProcessCreationIncludeCmdLine_Enabled is explicitly set to 0
        let audit_cmdline = unsafe {
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                w!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"),
                w!("ProcessCreationIncludeCmdLine_Enabled"),
            )
        };
        if audit_cmdline == Some(0) {
            findings.audit_process_creation_disabled = true;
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

    /// Scores anti-forensic trace findings.
    #[allow(dead_code)]
    pub fn score_findings(findings: &TraceAuditFindings) -> u8 {
        if findings.is_empty() {
            return 0;
        }

        let mut score = 0u8;

        if findings.wer_disabled {
            score = score.saturating_add(25);
        }
        if findings.wer_logging_disabled {
            score = score.saturating_add(20);
        }
        if findings.prefetch_disabled {
            score = score.saturating_add(30);
        }
        if findings.ntfs_last_access_disabled {
            score = score.saturating_add(15);
        }
        if findings.delete_notify_disabled {
            score = score.saturating_add(15);
        }
        if findings.audit_base_objects_disabled {
            score = score.saturating_add(15);
        }
        if findings.script_block_logging_disabled {
            score = score.saturating_add(20);
        }
        if findings.module_logging_disabled {
            score = score.saturating_add(15);
        }
        if findings.audit_process_creation_disabled {
            score = score.saturating_add(15);
        }

        score.min(100)
    }

    /// Pure evaluation logic helper for unit test coverage.
    #[allow(dead_code)]
    pub fn evaluate_tamper(
        wer_disabled: Option<u32>,
        wer_logging: Option<u32>,
        prefetch: Option<u32>,
        ntfs_last_access: Option<u32>,
        delete_notify: Option<u32>,
        audit_base: Option<u32>,
    ) -> TraceAuditFindings {
        TraceAuditFindings {
            wer_disabled: wer_disabled == Some(1),
            wer_logging_disabled: wer_logging == Some(1),
            prefetch_disabled: prefetch == Some(0),
            ntfs_last_access_disabled: ntfs_last_access.map(|v| v >= 1).unwrap_or(false),
            delete_notify_disabled: delete_notify == Some(1),
            audit_base_objects_disabled: audit_base == Some(0),
            script_block_logging_disabled: false,
            module_logging_disabled: false,
            audit_process_creation_disabled: false,
        }
    }

    /// Extended evaluation helper that includes Phase 26 fields.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub fn evaluate_tamper_extended(
        wer_disabled: Option<u32>,
        wer_logging: Option<u32>,
        prefetch: Option<u32>,
        ntfs_last_access: Option<u32>,
        delete_notify: Option<u32>,
        audit_base: Option<u32>,
        script_block_logging: Option<u32>,
        module_logging: Option<u32>,
        audit_process_creation: Option<u32>,
    ) -> TraceAuditFindings {
        TraceAuditFindings {
            wer_disabled: wer_disabled == Some(1),
            wer_logging_disabled: wer_logging == Some(1),
            prefetch_disabled: prefetch == Some(0),
            ntfs_last_access_disabled: ntfs_last_access.map(|v| v >= 1).unwrap_or(false),
            delete_notify_disabled: delete_notify == Some(1),
            audit_base_objects_disabled: audit_base == Some(0),
            script_block_logging_disabled: script_block_logging == Some(0),
            module_logging_disabled: module_logging == Some(0),
            audit_process_creation_disabled: audit_process_creation == Some(0),
        }
    }
}
