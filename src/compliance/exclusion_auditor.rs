//! Windows Defender Exclusion and Attack Surface Reduction (ASR) rule auditor.
//!
//! Passive read-only audit of Defender exclusion lists and Exploit Guard ASR rule policies.
//! Adversaries and ransomware operators frequently register wildcard exclusions or disable
//! ASR rules to prevent payload detection and blocking.
//!
//! Adheres strictly to the Ghost Protocol: read-only registry inspection via KEY_READ,
//! zero modifications, zero external dependencies.

#[cfg(windows)]
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegEnumValueW, RegOpenKeyExW,
};
#[cfg(windows)]
use windows::core::w;

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::Result as OutriderResult;

/// Audits Windows Defender exclusion entries and Exploit Guard ASR policies.
pub struct ExclusionAuditor;

/// Classification of a detected Defender exclusion anomaly.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExclusionAnomaly {
    pub category: &'static str,
    pub target: String,
    pub reason: &'static str,
    pub score: u8,
}

impl ExclusionAuditor {
    /// Live audit of Windows Defender exclusions and ASR rules.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("Defender Exclusion Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Defender exclusion auditing is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let mut anomalies = Vec::new();

        // 1. Enumerate standard and policy Defender exclusion branches
        let exclusion_targets: [(&'static str, windows::core::PCWSTR); 8] = [
            (
                "Path",
                w!(r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths"),
            ),
            (
                "Extension",
                w!(r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions"),
            ),
            (
                "Process",
                w!(r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes"),
            ),
            (
                "IpAddress",
                w!(r"SOFTWARE\Microsoft\Windows Defender\Exclusions\IpAddresses"),
            ),
            (
                "Path (Policy)",
                w!(r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths"),
            ),
            (
                "Extension (Policy)",
                w!(r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Extensions"),
            ),
            (
                "Process (Policy)",
                w!(r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes"),
            ),
            (
                "IpAddress (Policy)",
                w!(r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\IpAddresses"),
            ),
        ];

        for (category, subkey) in exclusion_targets {
            let mut hkey = HKEY::default();
            if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, Some(0), KEY_READ, &mut hkey) }
                .is_ok()
            {
                let mut index = 0;
                loop {
                    let mut name_buffer = [0u16; 512];
                    let mut name_size = name_buffer.len() as u32;
                    let mut type_id = 0u32;

                    let ret = unsafe {
                        RegEnumValueW(
                            hkey,
                            index,
                            Some(windows::core::PWSTR(name_buffer.as_mut_ptr())),
                            &mut name_size,
                            None,
                            Some(&mut type_id),
                            None,
                            None,
                        )
                    };

                    if ret.is_err() {
                        break;
                    }

                    let val_name = String::from_utf16_lossy(&name_buffer[..name_size as usize]);
                    if let Some(anomaly) = Self::evaluate_exclusion_entry(category, &val_name) {
                        anomalies.push(anomaly);
                    }
                    index += 1;
                }
                let _ = unsafe { RegCloseKey(hkey) };
            }
        }

        // 2. Audit Exploit Guard Attack Surface Reduction (ASR) rules
        let asr_key = w!(
            r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules"
        );
        let mut h_asr = HKEY::default();
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, asr_key, Some(0), KEY_READ, &mut h_asr) }
            .is_ok()
        {
            let mut index = 0;
            loop {
                let mut name_buffer = [0u16; 128];
                let mut name_size = name_buffer.len() as u32;
                let mut data_buffer = [0u8; 16];
                let mut data_size = data_buffer.len() as u32;
                let mut type_id = 0u32;

                let ret = unsafe {
                    RegEnumValueW(
                        h_asr,
                        index,
                        Some(windows::core::PWSTR(name_buffer.as_mut_ptr())),
                        &mut name_size,
                        None,
                        Some(&mut type_id),
                        Some(data_buffer.as_mut_ptr()),
                        Some(&mut data_size),
                    )
                };

                if ret.is_err() {
                    break;
                }

                let rule_guid = String::from_utf16_lossy(&name_buffer[..name_size as usize]);
                let state_val = if type_id == 4 && data_size >= 4 {
                    // REG_DWORD
                    u32::from_ne_bytes([
                        data_buffer[0],
                        data_buffer[1],
                        data_buffer[2],
                        data_buffer[3],
                    ])
                } else if type_id == 1 && data_size >= 2 {
                    // REG_SZ
                    String::from_utf16_lossy(
                        &data_buffer[..data_size as usize]
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|c| u16::from_ne_bytes([c[0], c[1]]))
                            .collect::<Vec<u16>>(),
                    )
                    .trim_matches('\0')
                    .parse::<u32>()
                    .unwrap_or(1)
                } else {
                    1
                };

                if let Some(anomaly) = Self::evaluate_asr_rule(&rule_guid, state_val) {
                    anomalies.push(anomaly);
                }
                index += 1;
            }
            let _ = unsafe { RegCloseKey(h_asr) };
        }

        Ok(Self::synthesize_findings(&anomalies))
    }

    /// Pure logic evaluating a single exclusion path, extension, process, or IP.
    #[cfg(any(windows, test))]
    pub fn evaluate_exclusion_entry(category: &str, target: &str) -> Option<ExclusionAnomaly> {
        let clean = target.trim();
        if clean.is_empty() {
            return None;
        }
        let lower = clean.to_lowercase();

        // 1. Wildcard and drive root path exclusions (Critical)
        if category.starts_with("Path") {
            if lower == "*"
                || lower == r"c:\"
                || lower == r"c:\*"
                || lower == r"d:\"
                || lower == r"d:\*"
                || lower.starts_with(r"\\*")
                || lower == r"*"
            {
                return Some(ExclusionAnomaly {
                    category: "Path",
                    target: clean.to_string(),
                    reason: "Wildcard/Root Directory Exclusion",
                    score: 100,
                });
            }

            // Suspicious user staging paths
            let suspicious_staging = [
                r"\users\",
                r"\appdata\",
                r"\temp\",
                r"\public\",
                r"\programdata\",
                r"\downloads\",
                r"\windows\temp\",
            ];
            for needle in suspicious_staging {
                if lower.contains(needle) {
                    return Some(ExclusionAnomaly {
                        category: "Path",
                        target: clean.to_string(),
                        reason: "User/Staging Directory Exclusion",
                        score: 80,
                    });
                }
            }

            // General path exclusion (Medium)
            return Some(ExclusionAnomaly {
                category: "Path",
                target: clean.to_string(),
                reason: "Custom Folder Exclusion",
                score: 40,
            });
        }

        // 2. Dangerous executable and script extension exclusions (High/Critical)
        if category.starts_with("Extension") {
            let ext = lower.strip_prefix('.').unwrap_or(&lower);
            let high_risk_exts = [
                "exe", "dll", "ps1", "bat", "vbs", "bin", "scr", "cmd", "sys", "com", "hta", "js",
            ];
            if high_risk_exts.contains(&ext) {
                return Some(ExclusionAnomaly {
                    category: "Extension",
                    target: clean.to_string(),
                    reason: "Executable/Script Extension Exclusion",
                    score: 85,
                });
            }
            return Some(ExclusionAnomaly {
                category: "Extension",
                target: clean.to_string(),
                reason: "Custom Extension Exclusion",
                score: 35,
            });
        }

        // 3. Living-off-the-Land and scripting engine process exclusions (Critical)
        if category.starts_with("Process") {
            let lolbins = [
                "powershell.exe",
                "powershell_ise.exe",
                "cmd.exe",
                "mshta.exe",
                "wscript.exe",
                "cscript.exe",
                "rundll32.exe",
                "regsvr32.exe",
                "certutil.exe",
                "bitsadmin.exe",
                "msbuild.exe",
                "csc.exe",
                "wmic.exe",
            ];
            for bin in lolbins {
                if lower.ends_with(bin) {
                    return Some(ExclusionAnomaly {
                        category: "Process",
                        target: clean.to_string(),
                        reason: "Living-off-the-Land Process Exclusion",
                        score: 90,
                    });
                }
            }
            return Some(ExclusionAnomaly {
                category: "Process",
                target: clean.to_string(),
                reason: "Custom Process Exclusion",
                score: 50,
            });
        }

        // 4. IP Address exclusions
        if category.starts_with("IpAddress") {
            return Some(ExclusionAnomaly {
                category: "IpAddress",
                target: clean.to_string(),
                reason: "Network IP Exclusion",
                score: 50,
            });
        }

        None
    }

    /// Pure logic evaluating ASR rules for disabled state (0).
    #[cfg(any(windows, test))]
    pub fn evaluate_asr_rule(rule_guid: &str, state: u32) -> Option<ExclusionAnomaly> {
        if state != 0 {
            // State 1 = Block, 2 = Audit, 6 = Warn. 0 = Disabled.
            return None;
        }

        let clean_guid = rule_guid
            .trim()
            .trim_matches(|c| c == '{' || c == '}')
            .to_lowercase();
        let rule_name = match clean_guid.as_str() {
            "be9ba2d9-53ea-44a7-a4cb-560ece4b3d07" => "Block executable content from email client",
            "d4f940ab-401b-4efc-aadc-ad5f3c50688a" => {
                "Block Office apps from creating child processes"
            }
            "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2" => "Block credential stealing from LSASS",
            "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4" => "Block untrusted executable running from USB",
            "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84" => {
                "Block Office apps from injecting code into other processes"
            }
            "3b5764aa-aed0-4df0-b3f7-1115b73d80cf" => {
                "Block Office comms apps from creating child processes"
            }
            "d3e037e1-3eb8-44c8-a917-57927947596d" => {
                "Block JS/VBS from launching downloaded executable"
            }
            "56a863a9-875e-4185-98a7-b882c60b5ce5" => {
                "Block executable files unless meeting prevalence/age criteria"
            }
            "01443614-cd74-433a-b99e-2ecdc07bfc25" => {
                "Block executable abuse of exploited vulnerable drivers"
            }
            _ => "Attack Surface Reduction Rule",
        };

        Some(ExclusionAnomaly {
            category: "ASR",
            target: format!("{clean_guid} ({rule_name})"),
            reason: "ASR Rule Explicitly Disabled (Tampering)",
            score: 85,
        })
    }

    /// Synthesizes list of anomalies into standard Outrider verdict message and score.
    #[cfg(any(windows, test))]
    pub fn synthesize_findings(anomalies: &[ExclusionAnomaly]) -> (String, u8) {
        if anomalies.is_empty() {
            return (
                "Verified Windows Defender configuration. No unauthorized exclusions or disabled ASR rules detected.".to_string(),
                0,
            );
        }

        let max_score = anomalies.iter().map(|a| a.score).max().unwrap_or(0);
        let count = anomalies.len();
        let descriptions: Vec<String> = anomalies
            .iter()
            .take(5)
            .map(|a| format!("[{}] {} -> {}", a.category, a.target, a.reason))
            .collect();

        let extra = if count > 5 {
            format!(" (+{} additional entries)", count - 5)
        } else {
            String::new()
        };

        let message = format!(
            "CRITICAL: Defender Tampering Detected: {} suspicious exclusion/ASR items found: {}{}",
            count,
            descriptions.join("; "),
            extra
        );

        (message, max_score)
    }
}
