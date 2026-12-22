//! Windows Quantum-Safe Cryptography (PQC) Readiness Auditor.
//!
//! Performs passive, read-only (`KEY_READ`) inspection of Windows OS build
//! capabilities, Schannel TLS 1.3 configuration, hybrid ML-KEM ECC curve
//! prioritization, and legacy protocol exposure aligned with NIST FIPS 203/204,
//! NIST IR 8547, and NSA CNSA 2.0. Never mutates registry keys or spawns
//! active network probes.

#[cfg(windows)]
use windows::Win32::Foundation::ERROR_SUCCESS;
#[cfg(windows)]
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_MULTI_SZ, REG_SZ, REG_VALUE_TYPE, RegCloseKey,
    RegOpenKeyExW, RegQueryValueExW,
};
#[cfg(windows)]
use windows::core::PCWSTR;

use crate::core::ModuleStatus;

/// Minimum Windows build number with native SymCrypt/Schannel ML-KEM support (Win 11 24H2 / Server 2025).
#[cfg(any(windows, test))]
pub const MIN_PQC_WINDOWS_BUILD: u32 = 26100;

/// Snapshot of Windows cryptographic posture relevant to Post-Quantum readiness.
#[derive(Debug, Clone, Default)]
#[cfg(any(windows, test))]
pub struct WindowsQuantumPosture {
    pub os_build: Option<u32>,
    pub pqc_groups_configured: Vec<String>,
    pub tls13_explicitly_disabled: bool,
    pub legacy_protocols_enabled: Vec<String>,
}

/// Pure-Rust Windows Quantum-Safe Readiness Auditor.
pub struct QuantumAuditor;

impl QuantumAuditor {
    /// Audits Windows PQC / quantum-safe cryptographic readiness.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        {
            let posture = unsafe { Self::collect_posture() };
            let (msg, score) = Self::evaluate_quantum_posture(&posture);
            (msg, score, ModuleStatus::Ok)
        }
        #[cfg(not(windows))]
        {
            (
                "Quantum-safe auditing is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Evaluates collected Windows cryptographic posture into a readiness message and non-flooring posture score.
    ///
    /// Scoring bands (weight 0.55, non-flooring):
    /// - `0`: Quantum-Ready (Hybrid ML-KEM groups configured on PQC-capable OS build, TLS 1.3 enabled)
    /// - `25`: PQC-Capable (OS supports native SymCrypt ML-KEM, but PQC groups are not yet enabled)
    /// - `50–60`: Classical-Only / HNDL Exposed (older OS build, TLS 1.3 disabled, or legacy SSL/TLS enabled)
    #[cfg(any(windows, test))]
    pub fn evaluate_quantum_posture(posture: &WindowsQuantumPosture) -> (String, u8) {
        let build = posture.os_build.unwrap_or(0);
        let os_capable = build >= MIN_PQC_WINDOWS_BUILD;
        let has_pqc_groups = !posture.pqc_groups_configured.is_empty();

        let mut gaps: Vec<String> = Vec::new();
        let mut score: u8 = 0;

        if !os_capable {
            gaps.push(format!(
                "OS build {} lacks native SymCrypt ML-KEM/ML-DSA (requires >= {MIN_PQC_WINDOWS_BUILD})",
                if build > 0 {
                    build.to_string()
                } else {
                    "unknown".to_string()
                }
            ));
            score = score.saturating_add(35);
        }

        if !has_pqc_groups {
            gaps.push(
                "No hybrid ML-KEM groups (e.g. X25519_MLKEM768) configured in Schannel ECC order"
                    .to_string(),
            );
            score = score.saturating_add(25);
        }

        if posture.tls13_explicitly_disabled {
            gaps.push(
                "TLS 1.3 explicitly disabled in SCHANNEL\\Protocols (required for hybrid ML-KEM)"
                    .to_string(),
            );
            score = score.saturating_add(15);
        }

        if !posture.legacy_protocols_enabled.is_empty() {
            gaps.push(format!(
                "Legacy quantum-vulnerable protocols enabled: {}",
                posture.legacy_protocols_enabled.join(", ")
            ));
            score = score.saturating_add(15);
        }

        let capped_score = score.min(60);

        if has_pqc_groups
            && os_capable
            && !posture.tls13_explicitly_disabled
            && posture.legacy_protocols_enabled.is_empty()
        {
            (
                format!(
                    "Quantum-Ready [Stage 2: Hybrid PQC Enabled]: build {build}, groups=[{}], TLS 1.3 active.",
                    posture.pqc_groups_configured.join(", ")
                ),
                0,
            )
        } else if os_capable && !has_pqc_groups && !posture.tls13_explicitly_disabled {
            (
                format!(
                    "PQC-Capable (Disabled) [Stage 1]: build {build} supports ML-KEM, but hybrid groups are not enabled; {}. Run: Enable-TlsEccCurve -Name X25519_MLKEM768 -Position 0",
                    gaps.join("; ")
                ),
                capped_score,
            )
        } else {
            let stage = if has_pqc_groups {
                "Stage 2 (Partial/Degraded)"
            } else {
                "Stage 0: Classical-Only / HNDL Exposed"
            };
            (
                format!("Quantum-Safe Gap [{stage}]: {}", gaps.join("; ")),
                capped_score,
            )
        }
    }

    #[cfg(windows)]
    unsafe fn collect_posture() -> WindowsQuantumPosture {
        let mut posture = WindowsQuantumPosture {
            os_build: unsafe {
                Self::read_reg_string(
                    HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                    "CurrentBuildNumber",
                )
            }
            .and_then(|s| s.trim().parse::<u32>().ok()),
            ..Default::default()
        };

        let mut candidates = Vec::new();
        if let Some(local_funcs) = unsafe {
            Self::read_reg_multi_sz(
                HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002",
                "Functions",
            )
        } {
            candidates.extend(local_funcs);
        }
        if let Some(policy_curves) = unsafe {
            Self::read_reg_multi_sz(
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002",
                "EccCurves",
            )
        } {
            candidates.extend(policy_curves);
        }

        for item in candidates {
            let upper = item.to_uppercase();
            if (upper.contains("MLKEM") || upper.contains("ML-KEM") || upper.contains("KYBER"))
                && !posture.pqc_groups_configured.contains(&item)
            {
                posture.pqc_groups_configured.push(item);
            }
        }

        let tls13_client = unsafe {
            Self::read_reg_dword(
                HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.3\Client",
                "Enabled",
            )
        };
        let tls13_server = unsafe {
            Self::read_reg_dword(
                HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.3\Server",
                "Enabled",
            )
        };
        if tls13_client == Some(0) || tls13_server == Some(0) {
            posture.tls13_explicitly_disabled = true;
        }

        for proto in ["SSL 3.0", "TLS 1.0", "TLS 1.1"] {
            let client_path = format!(
                r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\{proto}\Client"
            );
            let server_path = format!(
                r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\{proto}\Server"
            );
            let c_en = unsafe { Self::read_reg_dword(HKEY_LOCAL_MACHINE, &client_path, "Enabled") };
            let s_en = unsafe { Self::read_reg_dword(HKEY_LOCAL_MACHINE, &server_path, "Enabled") };
            if c_en == Some(1) || s_en == Some(1) {
                posture.legacy_protocols_enabled.push(proto.to_string());
            }
        }

        posture
    }

    #[cfg(windows)]
    unsafe fn open_key(root: HKEY, subkey: &str) -> Option<HKEY> {
        let wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey = HKEY::default();
        let status =
            unsafe { RegOpenKeyExW(root, PCWSTR(wide.as_ptr()), Some(0), KEY_READ, &mut hkey) };
        if status == ERROR_SUCCESS {
            Some(hkey)
        } else {
            None
        }
    }

    #[cfg(windows)]
    unsafe fn read_reg_dword(root: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
        let hkey = unsafe { Self::open_key(root, subkey)? };
        let val_wide: Vec<u16> = value_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut data: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        let mut reg_type = REG_VALUE_TYPE::default();
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(val_wide.as_ptr()),
                None,
                Some(&mut reg_type),
                Some(&mut data as *mut u32 as *mut u8),
                Some(&mut size),
            )
        };
        let _ = unsafe { RegCloseKey(hkey) };
        if status == ERROR_SUCCESS {
            Some(data)
        } else {
            None
        }
    }

    #[cfg(windows)]
    unsafe fn read_reg_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
        let hkey = unsafe { Self::open_key(root, subkey)? };
        let val_wide: Vec<u16> = value_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut buf = vec![0u8; 512];
        let mut size = buf.len() as u32;
        let mut reg_type = REG_VALUE_TYPE::default();
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(val_wide.as_ptr()),
                None,
                Some(&mut reg_type),
                Some(buf.as_mut_ptr()),
                Some(&mut size),
            )
        };
        let _ = unsafe { RegCloseKey(hkey) };
        if status != ERROR_SUCCESS || reg_type != REG_SZ || size < 2 {
            return None;
        }
        let u16_slice: Vec<u16> = buf[..size as usize]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(
            String::from_utf16_lossy(&u16_slice)
                .trim_end_matches('\0')
                .to_string(),
        )
    }

    #[cfg(windows)]
    unsafe fn read_reg_multi_sz(root: HKEY, subkey: &str, value_name: &str) -> Option<Vec<String>> {
        let hkey = unsafe { Self::open_key(root, subkey)? };
        let val_wide: Vec<u16> = value_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut size = 0u32;
        let mut reg_type = REG_VALUE_TYPE::default();
        let probe = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(val_wide.as_ptr()),
                None,
                Some(&mut reg_type),
                None,
                Some(&mut size),
            )
        };
        if probe != ERROR_SUCCESS || size == 0 || reg_type != REG_MULTI_SZ {
            let _ = unsafe { RegCloseKey(hkey) };
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(val_wide.as_ptr()),
                None,
                Some(&mut reg_type),
                Some(buf.as_mut_ptr()),
                Some(&mut size),
            )
        };
        let _ = unsafe { RegCloseKey(hkey) };
        if status != ERROR_SUCCESS {
            return None;
        }
        let u16s: Vec<u16> = buf[..size as usize]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let full = String::from_utf16_lossy(&u16s);
        Some(
            full.split('\0')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect(),
        )
    }
}
