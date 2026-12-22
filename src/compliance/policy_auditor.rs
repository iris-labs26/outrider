//! Security-policy registry values.
//!
//! Reads policy keys. Does not write them.

#[cfg(windows)]
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_VALUE_TYPE, RegCloseKey,
    RegOpenKeyExW, RegQueryValueExW,
};
#[cfg(windows)]
use windows::core::w;

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::Result as OutriderResult;

/// The Policy Auditor forensic tool.
///
/// It audits critical Windows Security Policies for indicators of tampering.
/// Attackers often disable Windows Defender, the Firewall, or UAC notifications
/// to facilitate their lateral movement and payload execution.
pub struct PolicyAuditor;

impl PolicyAuditor {
    /// Audits critical Windows Security Policies for signs of administrative tampering.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("Policy Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Policy auditing is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Reads policy DWORDs, including Defender, Firewall profiles, and Tamper Protection.
    ///
    /// Uses `KEY_READ`. Does not write a policy value.
    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let defender_policies = w!(r"SOFTWARE\Policies\Microsoft\Windows Defender");
        let defender_realtime =
            w!(r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection");
        let defender_features = w!(r"SOFTWARE\Microsoft\Windows Defender\Features");
        let fw_standard = w!(
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile"
        );
        let fw_domain = w!(
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile"
        );
        let fw_public = w!(
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile"
        );
        let uac_key = w!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
        let ui_key = w!(r"Software\Microsoft\Windows\CurrentVersion\Policies\System");
        let cmd_key = w!(r"Software\Policies\Microsoft\Windows\System");
        let device_guard = w!(r"SYSTEM\CurrentControlSet\Control\DeviceGuard");
        let hvci_key = w!(
            r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity"
        );
        let secure_boot = w!(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State");

        let vulnerabilities = Self::evaluate_tamper(
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                defender_policies,
                w!("DisableAntiSpyware"),
            ),
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                defender_realtime,
                w!("DisableRealtimeMonitoring"),
            ),
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                defender_realtime,
                w!("DisableBehaviorMonitoring"),
            ),
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                defender_realtime,
                w!("DisableIOAVProtection"),
            ),
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                defender_realtime,
                w!("DisableScriptScanning"),
            ),
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                defender_features,
                w!("TamperProtection"),
            ),
            Self::read_dword(HKEY_LOCAL_MACHINE, fw_standard, w!("EnableFirewall")),
            Self::read_dword(HKEY_LOCAL_MACHINE, fw_domain, w!("EnableFirewall")),
            Self::read_dword(HKEY_LOCAL_MACHINE, fw_public, w!("EnableFirewall")),
            Self::read_dword(HKEY_LOCAL_MACHINE, uac_key, w!("EnableLUA")),
            Self::read_dword(HKEY_CURRENT_USER, ui_key, w!("DisableTaskMgr")),
            Self::read_dword(HKEY_CURRENT_USER, ui_key, w!("DisableRegistryTools")),
            Self::read_dword(HKEY_CURRENT_USER, cmd_key, w!("DisableCMD")),
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                device_guard,
                w!("EnableVirtualizationBasedSecurity"),
            ),
            Self::read_dword(HKEY_LOCAL_MACHINE, hvci_key, w!("Enabled")),
            Self::read_dword(HKEY_LOCAL_MACHINE, secure_boot, w!("UEFISecureBootEnabled")),
            Self::read_dword(
                HKEY_LOCAL_MACHINE,
                device_guard,
                w!("KernelDMAProtectionEnabled"),
            ),
        );

        if vulnerabilities.is_empty() {
            Ok(("Security policies are strictly enforced.".to_string(), 0))
        } else {
            // Tampered policies are a high-fidelity indicator of a compromised administrative session.
            let score = (vulnerabilities.len() as u8 * 25).min(100);
            Ok((
                format!(
                    "CRITICAL: Policy Tampering: {}",
                    vulnerabilities.join(" | ")
                ),
                score,
            ))
        }
    }

    /// Pure logic mapping from registry query results to security alerts.
    #[cfg(any(windows, test))]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_tamper(
        defender_antispyware: Option<u32>,
        defender_realtime: Option<u32>,
        defender_behavior: Option<u32>,
        defender_ioav: Option<u32>,
        defender_script_scan: Option<u32>,
        defender_tamper_protection: Option<u32>,
        firewall_standard: Option<u32>,
        firewall_domain: Option<u32>,
        firewall_public: Option<u32>,
        uac_lua: Option<u32>,
        taskmgr_disabled: Option<u32>,
        regedit_disabled: Option<u32>,
        cmd_disabled: Option<u32>,
        vbs_enabled: Option<u32>,
        hvci_enabled: Option<u32>,
        secure_boot_enabled: Option<u32>,
        kernel_dma_enabled: Option<u32>,
    ) -> Vec<&'static str> {
        let mut vulnerabilities = Vec::new();

        if defender_antispyware.unwrap_or(0) == 1 {
            vulnerabilities.push("Defender: AntiSpyware Disabled");
        }
        if defender_realtime.unwrap_or(0) == 1 {
            vulnerabilities.push("Defender: Real-Time Monitoring Killed");
        }
        if defender_behavior.unwrap_or(0) == 1 {
            vulnerabilities.push("Defender: Behavior Monitoring Disabled");
        }
        if defender_ioav.unwrap_or(0) == 1 {
            vulnerabilities.push("Defender: IOAV Protection Disabled");
        }
        if defender_script_scan.unwrap_or(0) == 1 {
            vulnerabilities.push("Defender: Script Scanning Disabled");
        }
        if defender_tamper_protection == Some(0) {
            vulnerabilities.push("Defender: Tamper Protection Disabled");
        }
        if firewall_standard.unwrap_or(1) == 0 {
            vulnerabilities.push("Firewall: Standard Profile Disabled");
        }
        if firewall_domain.unwrap_or(1) == 0 {
            vulnerabilities.push("Firewall: Domain Profile Disabled");
        }
        if firewall_public.unwrap_or(1) == 0 {
            vulnerabilities.push("Firewall: Public Profile Disabled");
        }
        if uac_lua.unwrap_or(1) == 0 {
            vulnerabilities.push("UAC: Silent Elevation Enabled (LUA Off)");
        }
        if taskmgr_disabled.unwrap_or(0) == 1 {
            vulnerabilities.push("Task Manager Locked");
        }
        if regedit_disabled.unwrap_or(0) == 1 {
            vulnerabilities.push("Registry Editor Locked");
        }
        if cmd_disabled.unwrap_or(0) == 1 {
            vulnerabilities.push("Command Prompt Disabled");
        }
        if vbs_enabled == Some(0) {
            vulnerabilities.push("VBS: Virtualization-Based Security Disabled");
        }
        if hvci_enabled == Some(0) {
            vulnerabilities.push("VBS: Hypervisor-Enforced Code Integrity (HVCI) Disabled");
        }
        if secure_boot_enabled == Some(0) {
            vulnerabilities.push("UEFI: Secure Boot Disabled (Pre-Boot Integrity Compromised)");
        }
        if kernel_dma_enabled == Some(0) {
            vulnerabilities.push(
                "Hardware: Kernel DMA Protection Disabled (Vulnerable to Physical Bus Tampering)",
            );
        }

        vulnerabilities
    }

    /// Helper function to safely read a DWORD value from the Windows Registry.
    #[cfg(windows)]
    fn read_dword(
        root: HKEY,
        subkey: windows::core::PCWSTR,
        value_name: windows::core::PCWSTR,
    ) -> Option<u32> {
        let mut h_key = HKEY::default();
        // Open the registry key with minimal READ rights.
        if unsafe { RegOpenKeyExW(root, subkey, Some(0), KEY_READ, &mut h_key).is_ok() } {
            let mut data: u32 = 0;
            let mut data_size = std::mem::size_of::<u32>() as u32;
            let mut type_id = REG_VALUE_TYPE::default();

            // Query the specific DWORD value.
            let res = unsafe {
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

            if res.is_ok() {
                return Some(data);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::PolicyAuditor;

    #[test]
    fn clean_system_policies_report_no_tampering() {
        let findings = PolicyAuditor::evaluate_tamper(
            Some(0), // AntiSpyware
            Some(0), // Realtime
            Some(0), // Behavior
            Some(0), // IOAV
            Some(0), // ScriptScan
            Some(5), // TamperProtection enabled (5)
            Some(1), // Firewall Standard
            Some(1), // Firewall Domain
            Some(1), // Firewall Public
            Some(1), // UAC LUA
            Some(0), // TaskMgr
            Some(0), // Regedit
            Some(0), // CMD
            Some(1), // VBS enabled
            Some(1), // HVCI enabled
            Some(1), // Secure Boot enabled
            Some(1), // Kernel DMA protection enabled
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn disabled_firewall_profiles_are_detected() {
        let findings = PolicyAuditor::evaluate_tamper(
            None,
            None,
            None,
            None,
            None,
            None,
            Some(0), // Standard off
            Some(1),
            Some(0), // Public off
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        );
        assert_eq!(
            findings,
            vec![
                "Firewall: Standard Profile Disabled",
                "Firewall: Public Profile Disabled",
            ]
        );
    }

    #[test]
    fn defender_tampering_is_detected() {
        let findings = PolicyAuditor::evaluate_tamper(
            Some(1), // AntiSpyware killed
            None,
            Some(1), // Behavior monitoring off
            Some(1), // IOAV off
            None,
            Some(0), // Tamper protection off
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        );
        assert!(findings.contains(&"Defender: AntiSpyware Disabled"));
        assert!(findings.contains(&"Defender: Behavior Monitoring Disabled"));
        assert!(findings.contains(&"Defender: IOAV Protection Disabled"));
        assert!(findings.contains(&"Defender: Tamper Protection Disabled"));
    }

    #[test]
    fn vbs_and_hvci_tampering_is_detected() {
        let findings = PolicyAuditor::evaluate_tamper(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(0), // VBS Disabled
            Some(0), // HVCI Disabled
            None,
            None,
        );
        assert!(findings.contains(&"VBS: Virtualization-Based Security Disabled"));
        assert!(findings.contains(&"VBS: Hypervisor-Enforced Code Integrity (HVCI) Disabled"));
    }

    #[test]
    fn test_secure_boot_and_kernel_dma_protection_tampering() {
        let findings = PolicyAuditor::evaluate_tamper(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(0), // Secure Boot Disabled
            Some(0), // Kernel DMA Protection Disabled
        );
        assert!(findings.contains(&"UEFI: Secure Boot Disabled (Pre-Boot Integrity Compromised)"));
        assert!(findings.contains(
            &"Hardware: Kernel DMA Protection Disabled (Vulnerable to Physical Bus Tampering)"
        ));
    }
}
