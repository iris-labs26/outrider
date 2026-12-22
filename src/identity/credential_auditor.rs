//! Credential Auditor: Advanced Credential Access & Hive Protection Scout.
//!
//! Audits critical Windows authentication and credential subsystem configurations
//! for credential exposure, LSASS protection bypasses, and security downgrades:
//! - WDigest credential caching downgrade (UseLogonCredential == 1)
//! - LSASS Protected Process Light (RunAsPPL == 0 / disabled)
//! - Remote Desktop RestrictedAdminMode suppression (DisableRestrictedAdmin == 1)
//! - Credential Manager domain credential persistence (DisableDomainCreds == 0)
//! - LSA cached logons anomalies
//!
//! Passive read-only inspection using KEY_READ. Adheres to Ghost Protocol.

#[cfg(windows)]
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
};
#[cfg(windows)]
use windows::core::{PCWSTR, w};

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::Result as OutriderResult;

/// Findings structure grouping evaluated credential security indicators.
#[allow(dead_code)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CredentialAuditFindings {
    pub wdigest_downgrade: bool,
    pub run_as_ppl_disabled: bool,
    pub restricted_admin_disabled: bool,
    pub domain_creds_enabled: bool,
    pub cached_logons_excessive: bool,
}

#[allow(dead_code)]
impl CredentialAuditFindings {
    pub fn is_empty(&self) -> bool {
        !self.wdigest_downgrade
            && !self.run_as_ppl_disabled
            && !self.restricted_admin_disabled
            && !self.domain_creds_enabled
            && !self.cached_logons_excessive
    }

    pub fn total_count(&self) -> usize {
        let mut count = 0;
        if self.wdigest_downgrade {
            count += 1;
        }
        if self.run_as_ppl_disabled {
            count += 1;
        }
        if self.restricted_admin_disabled {
            count += 1;
        }
        if self.domain_creds_enabled {
            count += 1;
        }
        if self.cached_logons_excessive {
            count += 1;
        }
        count
    }
}

pub struct CredentialAuditor;

impl CredentialAuditor {
    /// Scans the host for credential caching downgrades and LSASS exposure.
    ///
    /// Cross-platform entry point adhering to Outrider scout signature.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((summary, score)) => (summary, score, ModuleStatus::Ok),
                Err(err) => (
                    format!("Credential Auditor execution failure: {err}"),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Credential Auditor is not supported on this platform.".to_string(),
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
                "Credential protection controls (WDigest, RunAsPPL, RestrictedAdmin) verified secure.".to_string(),
                0,
            ))
        } else {
            let mut summary_items = Vec::new();
            if findings.wdigest_downgrade {
                summary_items.push("WDigest Plaintext Caching Enabled (T1003.001)");
            }
            if findings.run_as_ppl_disabled {
                summary_items.push("LSASS RunAsPPL Protection Disabled (T1562.001)");
            }
            if findings.restricted_admin_disabled {
                summary_items.push("RDP RestrictedAdminMode Suppressed (DisableRestrictedAdmin=1)");
            }
            if findings.domain_creds_enabled {
                summary_items.push("Domain Credentials Persistence Allowed (DisableDomainCreds=0)");
            }
            if findings.cached_logons_excessive {
                summary_items.push("Excessive Cached Logons Retained (>10)");
            }

            Ok((
                format!(
                    "CRITICAL: Credential Subsystem Weakness Detected [{}]: {}",
                    findings.total_count(),
                    summary_items.join(" | ")
                ),
                score,
            ))
        }
    }

    /// Evaluates registry configurations for credential exposure.
    #[cfg(windows)]
    unsafe fn inspect_subsystems() -> CredentialAuditFindings {
        let mut findings = CredentialAuditFindings::default();

        // 1. WDigest Plaintext Credential Caching Downgrade
        let wdigest = unsafe {
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                w!(r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"),
                w!("UseLogonCredential"),
            )
        };
        if wdigest == Some(1) {
            findings.wdigest_downgrade = true;
        }

        // 2. LSASS RunAsPPL Protection (0 = explicitly disabled)
        let ppl = unsafe {
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                w!(r"SYSTEM\CurrentControlSet\Control\Lsa"),
                w!("RunAsPPL"),
            )
        };
        if ppl == Some(0) {
            findings.run_as_ppl_disabled = true;
        }

        // 3. RDP DisableRestrictedAdmin (1 = forces full credentials)
        let restricted = unsafe {
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                w!(r"SYSTEM\CurrentControlSet\Control\Lsa"),
                w!("DisableRestrictedAdmin"),
            )
        };
        if restricted == Some(1) {
            findings.restricted_admin_disabled = true;
        }

        // 4. DisableDomainCreds (0 = allows domain creds saved to vault)
        let domain_creds = unsafe {
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                w!(r"SYSTEM\CurrentControlSet\Control\Lsa"),
                w!("DisableDomainCreds"),
            )
        };
        if domain_creds == Some(0) {
            findings.domain_creds_enabled = true;
        }

        // 5. Cached Logons Count (stored in Windows registry as REG_SZ string e.g. "10")
        let cached = unsafe {
            Self::read_dword_or_sz(
                HKEY_LOCAL_MACHINE,
                w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"),
                w!("CachedLogonsCount"),
            )
        };
        if let Some(val) = cached
            && val > 10
        {
            findings.cached_logons_excessive = true;
        }

        findings
    }

    /// Reads either a `REG_DWORD` or a numeric `REG_SZ`/`REG_EXPAND_SZ` registry value.
    #[cfg(windows)]
    unsafe fn read_dword_or_sz(root: HKEY, sub_key: PCWSTR, value_name: PCWSTR) -> Option<u32> {
        let mut h_key = HKEY::default();
        let res = unsafe { RegOpenKeyExW(root, sub_key, None, KEY_READ, &mut h_key) };
        if res.is_err() {
            return None;
        }
        let mut data_size = 0u32;
        let mut type_id = REG_VALUE_TYPE::default();
        let _ = unsafe {
            RegQueryValueExW(
                h_key,
                value_name,
                None,
                Some(&mut type_id),
                None,
                Some(&mut data_size),
            )
        };
        let result = if type_id == REG_DWORD && data_size >= 4 {
            let mut data = 0u32;
            let mut sz = std::mem::size_of::<u32>() as u32;
            let q = unsafe {
                RegQueryValueExW(
                    h_key,
                    value_name,
                    None,
                    Some(&mut type_id),
                    Some(&mut data as *mut u32 as *mut u8),
                    Some(&mut sz),
                )
            };
            if q.is_ok() { Some(data) } else { None }
        } else if (type_id == REG_SZ || type_id == REG_EXPAND_SZ)
            && data_size > 0
            && data_size < 128
        {
            let mut buf = vec![0u8; data_size as usize];
            let q = unsafe {
                RegQueryValueExW(
                    h_key,
                    value_name,
                    None,
                    Some(&mut type_id),
                    Some(buf.as_mut_ptr()),
                    Some(&mut data_size),
                )
            };
            if q.is_ok() {
                let units: Vec<u16> = buf
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_ne_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&units)
                    .trim_matches(char::from(0))
                    .trim()
                    .parse::<u32>()
                    .ok()
            } else {
                None
            }
        } else {
            None
        };
        let _ = unsafe { RegCloseKey(h_key) };
        result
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

    /// Scores credential exposure findings.
    #[allow(dead_code)]
    pub fn score_findings(findings: &CredentialAuditFindings) -> u8 {
        if findings.is_empty() {
            return 0;
        }

        let mut score = 0u8;

        if findings.wdigest_downgrade {
            score = score.saturating_add(40);
        }
        if findings.run_as_ppl_disabled {
            score = score.saturating_add(30);
        }
        if findings.restricted_admin_disabled {
            score = score.saturating_add(20);
        }
        if findings.domain_creds_enabled {
            score = score.saturating_add(15);
        }
        if findings.cached_logons_excessive {
            score = score.saturating_add(15);
        }

        score.min(100)
    }

    /// Pure evaluation logic helper for unit test coverage.
    #[allow(dead_code)]
    pub fn evaluate_findings(
        wdigest: Option<u32>,
        run_as_ppl: Option<u32>,
        disable_restricted_admin: Option<u32>,
        disable_domain_creds: Option<u32>,
        cached_logons_count: Option<u32>,
    ) -> CredentialAuditFindings {
        CredentialAuditFindings {
            wdigest_downgrade: wdigest == Some(1),
            run_as_ppl_disabled: run_as_ppl == Some(0),
            restricted_admin_disabled: disable_restricted_admin == Some(1),
            domain_creds_enabled: disable_domain_creds == Some(0),
            cached_logons_excessive: cached_logons_count.map(|v| v > 10).unwrap_or(false),
        }
    }
}
