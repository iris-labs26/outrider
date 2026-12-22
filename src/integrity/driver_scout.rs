//! Driver Scout: Kernel-Land Driver Integrity & Object Forensic Auditing.
//!
//! This module enumerates all loaded device drivers in the kernel, audits
//! Object Manager `\Driver` objects for unlinked/DKOM rootkits, verifies digital
//! signatures, detects Bring Your Own Vulnerable Driver (BYOVD) exploits, and
//! cross-references active drivers against the Windows Service Control Manager.

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, NTSTATUS, UNICODE_STRING};
#[cfg(windows)]
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_PROVIDER_FLAGS,
    WINTRUST_DATA_REVOCATION_CHECKS, WINTRUST_DATA_UICONTEXT, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
    WTD_REVOCATION_CHECK_NONE, WTD_STATEACTION_IGNORE, WTD_UI_NONE, WinVerifyTrust,
};
#[cfg(windows)]
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING, QueryDosDeviceW,
};
#[cfg(windows)]
use windows::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
#[cfg(windows)]
use windows::Win32::System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverFileNameW};
#[cfg(windows)]
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE, RegCloseKey,
    RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
};
#[cfg(windows)]
use windows::core::{PCWSTR, PWSTR, s};

use crate::core::ModuleStatus;
#[cfg(any(windows, test))]
use crate::core::Whitelist;
#[cfg(any(windows, test))]
use crate::core::sha256::sha256_hex;
#[cfg(windows)]
use crate::core::{OutriderError, Result as OutriderResult};

/// Catalog-signed images that often have no embedded Authenticode signature.
/// Match is the final file name, and only directly under a Windows driver directory.
#[cfg(any(windows, test))]
const CATALOG_FILES: &[&str] = &["ntoskrnl.exe", "hal.dll", "pci.sys"];

#[cfg(any(windows, test))]
const CATALOG_DIRS: &[&str] = &[
    r"\windows\system32\drivers\",
    r"\windows\syswow64\drivers\",
    r"\windows\system32\",
    r"\windows\syswow64\",
];

/// Known internal Windows kernel driver objects that do not directly correspond to a single `.sys` image file.
#[cfg(any(windows, test))]
const BUILTIN_SYSTEM_DRIVER_OBJECTS: &[&str] = &[
    "acpi",
    "afdx",
    "beep",
    "clfs",
    "cnfc",
    "disk",
    "fvevol",
    "hal",
    "ksecdd",
    "mountmgr",
    "mup",
    "ndis",
    "nsiproxy",
    "null",
    "partmgr",
    "pci",
    "raw",
    "storflt",
    "tcpip",
    "vmbus",
    "volmgr",
    "volmgrx",
    "wmilib",
    "fltmgr",
    "fileinfo",
    "iorate",
    "werkernel",
    "wdf01000",
    "pnpmanager",
    "softwaredevice",
    "wmixwdm",
    "wscvreg",
    "psched",
    "pptpminiport",
    "nativewifip",
    "bthleenum",
    "gpioclx0101",
    "registryhivecachedriver",
    "microsoft_bluetooth_avrcptransport",
];

/// Entry in the curated catalog of known-vulnerable drivers abused in BYOVD attacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub struct VulnerableDriverEntry {
    pub name: &'static str,
    pub cve: &'static str,
    pub description: &'static str,
}

/// Curated catalog of known-vulnerable drivers abused in Bring Your Own Vulnerable Driver (BYOVD) attacks.
/// Matches against the driver's filename (e.g. from LOLDrivers database).
#[cfg(any(windows, test))]
pub const VULNERABLE_DRIVERS_CATALOG: &[VulnerableDriverEntry] = &[
    VulnerableDriverEntry {
        name: "rtcore64.sys",
        cve: "CVE-2019-16098",
        description: "MSI Afterburner Arbitrary Kernel Memory R/W",
    },
    VulnerableDriverEntry {
        name: "gdrv.sys",
        cve: "CVE-2018-19320",
        description: "GIGABYTE Driver Kernel Elevation / Ring0 Execution",
    },
    VulnerableDriverEntry {
        name: "gdrv2.sys",
        cve: "CVE-2018-19320",
        description: "GIGABYTE Driver v2 Ring0 Execution",
    },
    VulnerableDriverEntry {
        name: "dbutil_2_3.sys",
        cve: "CVE-2021-21551",
        description: "Dell Firmware Update Driver Arbitrary Memory Overwrite",
    },
    VulnerableDriverEntry {
        name: "dbutildrv2.sys",
        cve: "CVE-2021-21551",
        description: "Dell DBUtil v2 Driver",
    },
    VulnerableDriverEntry {
        name: "mhyprot2.sys",
        cve: "LOLDrivers-001",
        description: "miHoYo Anti-Cheat Kernel Killer",
    },
    VulnerableDriverEntry {
        name: "procexp.sys",
        cve: "LOLDrivers-002",
        description: "Sysinternals Process Explorer Driver",
    },
    VulnerableDriverEntry {
        name: "procexp152.sys",
        cve: "LOLDrivers-003",
        description: "Sysinternals Process Explorer v15.2",
    },
    VulnerableDriverEntry {
        name: "echo_driver.sys",
        cve: "LOLDrivers-004",
        description: "Anti-Cheat EDR Killer Driver",
    },
    VulnerableDriverEntry {
        name: "iqvm64.sys",
        cve: "CVE-2015-2291",
        description: "Intel Network Adapter Diagnostic Kernel Execution",
    },
    VulnerableDriverEntry {
        name: "cpuz141.sys",
        cve: "CVE-2017-15308",
        description: "CPU-Z Physical Memory Access Driver",
    },
    VulnerableDriverEntry {
        name: "speedfan.sys",
        cve: "CVE-2007-5633",
        description: "SpeedFan Arbitrary Kernel Memory Access",
    },
    VulnerableDriverEntry {
        name: "asrrdrv.sys",
        cve: "CVE-2020-15368",
        description: "ASRock Driver MSR/IO Unchecked Execution",
    },
    VulnerableDriverEntry {
        name: "atsiv.sys",
        cve: "LOLDrivers-005",
        description: "Atsiv DSE Bypass Driver Loader",
    },
    VulnerableDriverEntry {
        name: "kprocesshacker.sys",
        cve: "LOLDrivers-006",
        description: "Process Hacker Kernel Driver",
    },
    VulnerableDriverEntry {
        name: "zam64.sys",
        cve: "LOLDrivers-007",
        description: "Zemana Anti-Malware Driver",
    },
    VulnerableDriverEntry {
        name: "zamguard64.sys",
        cve: "LOLDrivers-008",
        description: "Zemana Anti-Malware Driver Variant",
    },
    VulnerableDriverEntry {
        name: "ene.sys",
        cve: "CVE-2020-12440",
        description: "ENE RGB Physical Memory R/W",
    },
    VulnerableDriverEntry {
        name: "aswsnx.sys",
        cve: "LOLDrivers-009",
        description: "Avast Rootkit Driver",
    },
    VulnerableDriverEntry {
        name: "truesight.sys",
        cve: "LOLDrivers-010",
        description: "Sophos TrueSight Rootkit Killer Driver",
    },
    VulnerableDriverEntry {
        name: "viragt64.sys",
        cve: "LOLDrivers-011",
        description: "TGSoft Vir.IT eScan Driver",
    },
    VulnerableDriverEntry {
        name: "msi_driver.sys",
        cve: "LOLDrivers-012",
        description: "MSI Diagnostic Hardware Driver",
    },
    VulnerableDriverEntry {
        name: "pcdrconservice.sys",
        cve: "LOLDrivers-013",
        description: "PC-Doctor Diagnostic Driver",
    },
    VulnerableDriverEntry {
        name: "winring0x64.sys",
        cve: "CVE-2020-14979",
        description: "WinRing0 Direct Hardware Access Driver",
    },
    VulnerableDriverEntry {
        name: "glckio2.sys",
        cve: "LOLDrivers-014",
        description: "AIDA64 / CPUID Direct I/O Driver",
    },
    VulnerableDriverEntry {
        name: "physmem.sys",
        cve: "LOLDrivers-015",
        description: "Physical Memory Direct Access Driver",
    },
];

/// Legacy slice of filenames for backward compatibility.
#[cfg(any(windows, test))]
const KNOWN_VULNERABLE_DRIVERS: &[&str] = &[
    "rtcore64.sys",
    "gdrv.sys",
    "dbutil_2_3.sys",
    "mhyprot2.sys",
    "procexp.sys",
    "echo_driver.sys",
    "iqvm64.sys",
    "cpuz141.sys",
    "speedfan.sys",
    "asrrdrv.sys",
    "atsiv.sys",
    "kprocesshacker.sys",
    "zam64.sys",
    "ene.sys",
    "gdrv2.sys",
    "dbutildrv2.sys",
    "procexp152.sys",
    "zamguard64.sys",
    "aswsnx.sys",
    "truesight.sys",
    "viragt64.sys",
    "msi_driver.sys",
    "pcdrconservice.sys",
    "winring0x64.sys",
    "glckio2.sys",
    "physmem.sys",
];

/// Hard cap on driver slots. A larger `cbNeeded` after this is a failed enumeration.
#[cfg(windows)]
const DRIVER_ENUM_CAP: usize = 8192;

/// Windows NT Object Attributes structure.
#[cfg(windows)]
#[repr(C)]
struct OBJECT_ATTRIBUTES {
    length: u32,
    root_directory: HANDLE,
    object_name: *mut UNICODE_STRING,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

/// Windows NT Object Directory Information structure.
#[cfg(windows)]
#[repr(C)]
struct OBJECT_DIRECTORY_INFORMATION {
    name: UNICODE_STRING,
    type_name: UNICODE_STRING,
}

/// Representation of a kernel driver service extracted from the Windows registry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct DriverServiceInfo {
    pub service_name: String,
    pub image_path: String,
    pub service_type: u32,
    pub start_type: u32,
}

/// An engine for scanning and verifying the integrity of loaded kernel drivers and kernel objects.
pub struct DriverScout;

impl DriverScout {
    /// Enumerates all loaded drivers, checks paths, verifies digital signatures,
    /// audits `\Driver` kernel objects, and cross-references kernel driver services.
    ///
    /// # Returns
    /// A tuple containing a summary message, threat score (0-100), and ModuleStatus.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("Driver Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Driver scanning is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Enumerates loaded drivers, checks paths, signatures, Object Manager objects, and services.
    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let (drivers, count) = unsafe { Self::enumerate_drivers()? };
        let volumes = unsafe { Self::dos_volumes() };
        let volume_refs: Vec<(&str, &str)> = volumes
            .iter()
            .map(|(device, dos)| (device.as_str(), dos.as_str()))
            .collect();

        let mut suspicious_findings = Vec::new();
        let mut loaded_driver_paths = Vec::new();
        let mut loaded_driver_basenames = Vec::new();
        let mut max_severity_score: u8 = 0;

        // 1. Audit loaded drivers via EnumDeviceDrivers
        for base in drivers.iter().take(count) {
            let mut buffer = [0u16; 512];
            let len = unsafe { GetDeviceDriverFileNameW(*base, &mut buffer) };

            if len > 0 {
                let path = String::from_utf16_lossy(&buffer[..len as usize]);
                let normalized_path = Self::normalize_path_with_volumes(&path, &volume_refs);

                if let Some(filename) = normalized_path.rsplit('\\').next() {
                    loaded_driver_basenames.push(filename.to_lowercase());
                }
                loaded_driver_paths.push(normalized_path.clone());

                let sig_ok = Self::is_virtual_dump_driver(&normalized_path)
                    || Self::is_signed(&normalized_path);
                let signed_program_files =
                    sig_ok && Whitelist::is_trusted_app_path(&normalized_path);
                if !signed_program_files && Self::should_report(&normalized_path, sig_ok) {
                    let hash_str = Self::compute_driver_hash(&normalized_path)
                        .map(|h| format!(" [SHA-256: {}]", &h[..16]))
                        .unwrap_or_default();

                    if let Some(vuln) = Self::get_vulnerable_driver_info(&normalized_path) {
                        suspicious_findings.push(format!(
                            "{} [KNOWN BYOVD: {} - {}]{}",
                            normalized_path, vuln.cve, vuln.description, hash_str
                        ));
                        max_severity_score = max_severity_score.max(90);
                    } else if !sig_ok {
                        suspicious_findings.push(format!(
                            "{} [UNSIGNED KERNEL DRIVER]{}",
                            normalized_path, hash_str
                        ));
                        max_severity_score = max_severity_score.max(85);
                    } else if Self::is_suspicious(&normalized_path) {
                        suspicious_findings.push(format!(
                            "{} [NON-STANDARD PATH]{}",
                            normalized_path, hash_str
                        ));
                        max_severity_score = max_severity_score.max(85);
                    }
                }
            }
        }

        // 2. Enumerate SCM Kernel Driver Services once for both Object Manager and service audits
        let services = unsafe { Self::enumerate_driver_services() };

        // 3. Audit Object Manager \Driver Directory for Unbacked Driver Objects (Rootkits)
        let driver_objects = unsafe { Self::enumerate_object_directory(r"\Driver") };
        let unbacked_objects = Self::audit_unbacked_driver_objects_with_services(
            &driver_objects,
            &loaded_driver_basenames,
            &services,
        );
        for unbacked in unbacked_objects {
            suspicious_findings.push(unbacked);
            max_severity_score = max_severity_score.max(95);
        }

        // 4. Double-Blind Audit: SCM Kernel Driver Services
        let service_anomalies =
            Self::audit_driver_services_entries(&services, &loaded_driver_paths);
        let mut unloaded_svc_count = 0u8;
        for anomaly in service_anomalies {
            let is_critical_svc = anomaly.contains("known BYOVD")
                || anomaly.contains("Start-and-Delete Stealth")
                || anomaly.contains("[Active/Auto]");
            if is_critical_svc {
                max_severity_score = max_severity_score.max(85);
            } else {
                unloaded_svc_count = unloaded_svc_count.saturating_add(1);
                max_severity_score = max_severity_score.max(35);
            }
            suspicious_findings.push(anomaly);
        }

        if suspicious_findings.is_empty() {
            Ok((
                "All loaded drivers are signed and in standard locations.".to_string(),
                0,
            ))
        } else {
            let msg = format!(
                "CRITICAL: Found {} kernel driver or object anomalies: {}",
                suspicious_findings.len(),
                suspicious_findings.join("; ")
            );
            let active_count = suspicious_findings
                .len()
                .saturating_sub(unloaded_svc_count as usize) as u8;
            let unloaded_bonus = unloaded_svc_count.saturating_mul(5).min(20);
            let score = max_severity_score
                .max(active_count.saturating_mul(25))
                .max(35u8.saturating_add(unloaded_bonus))
                .min(100);
            Ok((msg, score))
        }
    }

    /// Grows the driver array when `cbNeeded` is larger than the buffer.
    #[cfg(any(windows, test))]
    pub(crate) fn driver_retry(
        current: usize,
        cb_needed: u32,
        pointer_bytes: usize,
        cap: usize,
    ) -> std::result::Result<usize, bool> {
        let have = current.saturating_mul(pointer_bytes) as u32;
        if cb_needed <= have {
            return Err(false);
        }
        if current >= cap {
            return Err(true);
        }
        let needed_slots = (cb_needed as usize / pointer_bytes.max(1)).saturating_add(1);
        let next = needed_slots.max(current.saturating_mul(2)).min(cap);
        if next <= current { Err(true) } else { Ok(next) }
    }

    /// Converts kernel device paths to Win32 paths.
    #[cfg(any(windows, test))]
    pub(crate) fn normalize_path(path: &str) -> String {
        Self::normalize_path_with_volumes(path, &[])
    }

    /// `volumes` maps a lowercase device prefix (`\device\harddiskvolume2`) to a DOS drive (`d:`).
    #[cfg(any(windows, test))]
    pub(crate) fn normalize_path_with_volumes(path: &str, volumes: &[(&str, &str)]) -> String {
        let mut p = path.to_lowercase().replace('/', "\\");
        if let Some(rest) = p.strip_prefix(r"\systemroot\") {
            p = format!(r"c:\windows\{rest}");
        } else if let Some(rest) = p.strip_prefix(r"\??\") {
            p = rest.to_string();
        } else if p.starts_with(r"\windows\") {
            p = format!("c:{p}");
        } else if p.starts_with(r"system32\") {
            p = format!(r"c:\windows\{p}");
        } else if let Some(resolved) = split_harddisk_volume(&p).and_then(|(device, rest)| {
            volumes
                .iter()
                .find(|(name, _)| *name == device)
                .map(|(_, dos)| format!("{dos}{rest}"))
        }) {
            p = resolved;
        }
        p.replace('/', "\\")
    }

    /// A finding is a non-driver directory, a failed signature, or a known vulnerable driver.
    #[cfg(any(windows, test))]
    pub(crate) fn should_report(path: &str, signature_ok: bool) -> bool {
        if Self::is_catalog_exception(path) {
            return false;
        }
        Self::is_known_vulnerable(path) || Self::is_suspicious(path) || !signature_ok
    }

    /// True when the driver filename matches a known vulnerable driver abused for BYOVD.
    #[cfg(any(windows, test))]
    pub(crate) fn is_known_vulnerable(path: &str) -> bool {
        let path = path.to_lowercase().replace('/', "\\");
        let Some(name) = path.rsplit('\\').next() else {
            return false;
        };
        KNOWN_VULNERABLE_DRIVERS.contains(&name)
            || VULNERABLE_DRIVERS_CATALOG.iter().any(|e| e.name == name)
    }

    /// Returns detailed vulnerability and CVE metadata if driver is in the BYOVD catalog.
    #[cfg(any(windows, test))]
    pub(crate) fn get_vulnerable_driver_info(path: &str) -> Option<&'static VulnerableDriverEntry> {
        let path = path.to_lowercase().replace('/', "\\");
        let name = path.rsplit('\\').next()?;
        VULNERABLE_DRIVERS_CATALOG.iter().find(|e| e.name == name)
    }

    /// True only for an exact catalog file name sitting directly in a Windows driver directory.
    #[cfg(any(windows, test))]
    pub(crate) fn is_catalog_exception(path: &str) -> bool {
        let path = path.to_lowercase().replace('/', "\\");
        let Some(name) = path.rsplit('\\').next() else {
            return false;
        };
        if !CATALOG_FILES.contains(&name) {
            return false;
        }
        CATALOG_DIRS.iter().any(|dir| {
            path.strip_suffix(name)
                .is_some_and(|parent| parent.ends_with(dir))
        })
    }

    /// Detects drivers loaded from non-standard or "sneaky" locations.
    #[cfg(any(windows, test))]
    pub(crate) fn is_suspicious(path: &str) -> bool {
        !Whitelist::is_legitimate_driver(path)
    }

    /// Computes SHA-256 hash of a driver file if accessible.
    #[cfg(any(windows, test))]
    pub(crate) fn compute_driver_hash(path: &str) -> Option<String> {
        std::fs::read(path).ok().map(|bytes| sha256_hex(&bytes))
    }

    /// Cross-references Object Manager `\Driver` objects against loaded kernel driver image files.
    /// Flags driver objects that have no backing file in `EnumDeviceDrivers`.
    #[cfg(any(windows, test))]
    #[allow(dead_code)]
    pub(crate) fn audit_unbacked_driver_objects(
        driver_objects: &[String],
        loaded_driver_basenames: &[String],
    ) -> Vec<String> {
        Self::audit_unbacked_driver_objects_with_services(
            driver_objects,
            loaded_driver_basenames,
            &[],
        )
    }

    /// Service-aware Object Manager `\Driver` cross-reference. Matches `\Driver\<ServiceName>`
    /// objects (e.g. `MEIx64` -> `TeeDriverW10x64.sys`, `VBoxNetAdp` -> `VBoxNetAdp6.sys`) via SCM
    /// service registrations so inbox/OEM WDF/NDIS miniports are not misreported as rootkits.
    #[cfg(any(windows, test))]
    pub(crate) fn audit_unbacked_driver_objects_with_services(
        driver_objects: &[String],
        loaded_driver_basenames: &[String],
        services: &[DriverServiceInfo],
    ) -> Vec<String> {
        let mut unbacked = Vec::new();
        let loaded_set: Vec<String> = loaded_driver_basenames
            .iter()
            .map(|s| {
                s.trim_end_matches(".sys")
                    .trim_end_matches(".exe")
                    .to_lowercase()
            })
            .collect();

        for obj in driver_objects {
            let clean_obj = obj.to_lowercase();
            if clean_obj.is_empty() || BUILTIN_SYSTEM_DRIVER_OBJECTS.contains(&clean_obj.as_str()) {
                continue;
            }
            let backed_by_image = loaded_set
                .iter()
                .any(|loaded| loaded == &clean_obj || clean_obj.contains(loaded));
            let backed_by_scm = services.iter().any(|svc| {
                if !svc.service_name.eq_ignore_ascii_case(obj) {
                    return false;
                }
                let norm = Self::normalize_path(&svc.image_path);
                let svc_stem = norm
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or("")
                    .trim_end_matches(".sys")
                    .trim_end_matches(".exe")
                    .to_string();
                (!svc_stem.is_empty() && loaded_set.iter().any(|l| l == &svc_stem))
                    || Whitelist::is_legitimate_driver(&norm)
                    || Whitelist::is_trusted_app_path(&norm)
            });
            if !backed_by_image && !backed_by_scm {
                unbacked.push(format!(
                    "Unlinked Driver Object: \\Driver\\{} (no loaded kernel image)",
                    obj
                ));
            }
        }
        unbacked
    }

    /// Cross-references kernel driver services against loaded drivers and checks for non-standard paths.
    #[cfg(any(windows, test))]
    pub(crate) fn audit_driver_services_entries(
        services: &[DriverServiceInfo],
        loaded_driver_basenames: &[String],
    ) -> Vec<String> {
        let mut findings = Vec::new();
        let mut registered_sys_files = Vec::new();

        for svc in services {
            let path = Self::normalize_path(&svc.image_path);
            if path.is_empty() {
                continue;
            }

            if let Some(filename) = path.rsplit('\\').next() {
                registered_sys_files.push(filename.to_lowercase());
            }

            if Self::is_known_vulnerable(&path) {
                if let Some(vuln) = Self::get_vulnerable_driver_info(&path) {
                    findings.push(format!(
                        "Driver Service '{}' ({}) matches known BYOVD: {}",
                        svc.service_name, svc.image_path, vuln.cve
                    ));
                }
            } else if Self::is_suspicious(&path) && !Whitelist::is_trusted_app_path(&path) {
                let tag = if svc.start_type <= 2 {
                    " [Active/Auto]"
                } else {
                    ""
                };
                findings.push(format!(
                    "Driver Service '{}' registered with non-standard path: {}{}",
                    svc.service_name, svc.image_path, tag
                ));
            }
        }

        // Check for stealth "Start-and-Delete" drivers:
        // Only evaluate full normalized paths (bare filenames cannot satisfy directory prefixes)
        // and ignore virtual crash-dump drivers (`dump_*.sys`) and `win32k*.sys`.
        for loaded in loaded_driver_basenames {
            let clean = loaded.to_lowercase();
            let basename = clean.rsplit(['\\', '/']).next().unwrap_or(&clean);
            let has_full_path = clean.contains('\\') || clean.contains('/');
            let is_win32k = clean.starts_with(r"c:\windows\system32\win32k")
                || clean.starts_with(r"c:\windows\system32\dxg");
            if has_full_path
                && basename.ends_with(".sys")
                && !basename.starts_with("dump_")
                && !is_win32k
                && !BUILTIN_SYSTEM_DRIVER_OBJECTS.contains(&basename.trim_end_matches(".sys"))
                && !registered_sys_files.iter().any(|r| r == basename)
                && Self::is_suspicious(&clean)
                && !Whitelist::is_trusted_app_path(&clean)
            {
                findings.push(format!(
                    "Unregistered / Deleted Service Kernel Driver: {} (Start-and-Delete Stealth)",
                    loaded
                ));
            }
        }

        findings
    }

    /// Enumerates named objects in a Windows Object Manager directory (e.g. `\Driver`).
    #[cfg(windows)]
    unsafe fn enumerate_object_directory(dir_name: &str) -> Vec<String> {
        let mut object_names = Vec::new();
        let ntdll = match unsafe { GetModuleHandleA(s!("ntdll.dll")) } {
            Ok(h) => h,
            Err(_) => return object_names,
        };

        type PfnNtOpenDirectoryObject =
            unsafe extern "system" fn(*mut HANDLE, u32, *mut OBJECT_ATTRIBUTES) -> NTSTATUS;

        type PfnNtQueryDirectoryObject = unsafe extern "system" fn(
            HANDLE,
            *mut c_void,
            u32,
            u8,
            u8,
            *mut u32,
            *mut u32,
        ) -> NTSTATUS;

        let p_open: PfnNtOpenDirectoryObject = match unsafe {
            GetProcAddress(ntdll, s!("NtOpenDirectoryObject"))
        } {
            Some(f) => unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, PfnNtOpenDirectoryObject>(
                    f,
                )
            },
            None => return object_names,
        };

        let p_query: PfnNtQueryDirectoryObject = match unsafe {
            GetProcAddress(ntdll, s!("NtQueryDirectoryObject"))
        } {
            Some(f) => unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, PfnNtQueryDirectoryObject>(
                    f,
                )
            },
            None => return object_names,
        };

        let wide_dir: Vec<u16> = dir_name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut unicode_dir = UNICODE_STRING {
            Length: ((wide_dir.len() - 1) * 2) as u16,
            MaximumLength: (wide_dir.len() * 2) as u16,
            Buffer: PWSTR(wide_dir.as_ptr() as *mut u16),
        };

        let mut oa = OBJECT_ATTRIBUTES {
            length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            root_directory: HANDLE::default(),
            object_name: &mut unicode_dir,
            attributes: 0x00000040, // OBJ_CASE_INSENSITIVE
            security_descriptor: std::ptr::null_mut(),
            security_quality_of_service: std::ptr::null_mut(),
        };

        let mut dir_handle = HANDLE::default();
        let status = unsafe { p_open(&mut dir_handle, 0x0001 | 0x0002, &mut oa) }; // DIRECTORY_QUERY | DIRECTORY_TRAVERSE
        if status.is_err() || dir_handle.is_invalid() {
            return object_names;
        }

        let mut buffer = vec![0u8; 8192];
        let mut context = 0u32;
        let mut return_len = 0u32;
        let mut restart_scan = 1u8;

        loop {
            let q_status = unsafe {
                p_query(
                    dir_handle,
                    buffer.as_mut_ptr() as *mut c_void,
                    buffer.len() as u32,
                    0, // Return multiple entries
                    restart_scan,
                    &mut context,
                    &mut return_len,
                )
            };
            restart_scan = 0;

            if q_status.is_err() || return_len == 0 {
                break;
            }

            let mut offset = 0usize;
            while offset + std::mem::size_of::<OBJECT_DIRECTORY_INFORMATION>()
                <= return_len as usize
            {
                let entry_ptr =
                    unsafe { buffer.as_ptr().add(offset) as *const OBJECT_DIRECTORY_INFORMATION };
                let entry = unsafe { &*entry_ptr };

                if entry.name.Buffer.is_null() || entry.name.Length == 0 {
                    break;
                }

                let name_len = (entry.name.Length / 2) as usize;
                let name_slice =
                    unsafe { std::slice::from_raw_parts(entry.name.Buffer.0, name_len) };
                let name = String::from_utf16_lossy(name_slice);
                if !name.is_empty() {
                    object_names.push(name);
                }

                offset += std::mem::size_of::<OBJECT_DIRECTORY_INFORMATION>();
            }

            if q_status.0 == 0x8000001Au32 as i32 {
                // STATUS_NO_MORE_ENTRIES
                break;
            }
        }

        let _ = unsafe { CloseHandle(dir_handle) };
        object_names
    }

    /// Enumerate kernel driver services registered in HKLM\SYSTEM\CurrentControlSet\Services.
    #[cfg(windows)]
    unsafe fn enumerate_driver_services() -> Vec<DriverServiceInfo> {
        let mut services = Vec::new();
        let subkey = windows::core::w!("SYSTEM\\CurrentControlSet\\Services");
        let mut h_services = HKEY::default();

        if unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey,
                Some(0),
                KEY_READ,
                &mut h_services,
            )
        }
        .is_err()
        {
            return services;
        }

        let mut index = 0u32;
        loop {
            let mut name_buf = [0u16; 260];
            let mut name_len = name_buf.len() as u32;

            if unsafe {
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
            }
            .is_err()
            {
                break;
            }

            let svc_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let svc_wide: Vec<u16> = svc_name.encode_utf16().chain(std::iter::once(0)).collect();

            let mut h_svc = HKEY::default();
            if unsafe {
                RegOpenKeyExW(
                    h_services,
                    PCWSTR(svc_wide.as_ptr()),
                    Some(0),
                    KEY_READ,
                    &mut h_svc,
                )
            }
            .is_ok()
            {
                let mut svc_type = 0u32;
                let mut type_size = std::mem::size_of::<u32>() as u32;
                let type_ok = unsafe {
                    RegQueryValueExW(
                        h_svc,
                        windows::core::w!("Type"),
                        None,
                        None,
                        Some(&mut svc_type as *mut _ as *mut u8),
                        Some(&mut type_size),
                    )
                }
                .is_ok();

                // Focus strictly on kernel drivers (Type 1) and file system drivers (Type 2)
                if type_ok && (svc_type == 1 || svc_type == 2) {
                    let mut start_type = 0u32;
                    let mut start_size = std::mem::size_of::<u32>() as u32;
                    let _ = unsafe {
                        RegQueryValueExW(
                            h_svc,
                            windows::core::w!("Start"),
                            None,
                            None,
                            Some(&mut start_type as *mut _ as *mut u8),
                            Some(&mut start_size),
                        )
                    };

                    let mut image_path_buf = [0u8; 1024];
                    let mut path_size = image_path_buf.len() as u32;
                    let mut path_type = REG_VALUE_TYPE::default();

                    let path_ok = unsafe {
                        RegQueryValueExW(
                            h_svc,
                            windows::core::w!("ImagePath"),
                            None,
                            Some(&mut path_type),
                            Some(image_path_buf.as_mut_ptr()),
                            Some(&mut path_size),
                        )
                    }
                    .is_ok();

                    let image_path =
                        if path_ok && (path_type == REG_SZ || path_type == REG_EXPAND_SZ) {
                            let path_u16: Vec<u16> = image_path_buf[..path_size as usize]
                                .as_chunks::<2>()
                                .0
                                .iter()
                                .map(|c| u16::from_ne_bytes([c[0], c[1]]))
                                .collect();
                            String::from_utf16_lossy(&path_u16)
                                .trim_matches('\0')
                                .to_string()
                        } else {
                            String::new()
                        };

                    if !image_path.is_empty() {
                        services.push(DriverServiceInfo {
                            service_name: svc_name,
                            image_path,
                            service_type: svc_type,
                            start_type,
                        });
                    }
                }
                let _ = unsafe { RegCloseKey(h_svc) };
            }

            index += 1;
            if index >= 4096 {
                break;
            }
        }

        let _ = unsafe { RegCloseKey(h_services) };
        services
    }

    /// Lists loaded drivers, doubling the buffer when the API asks for more space.
    #[cfg(windows)]
    unsafe fn enumerate_drivers() -> OutriderResult<(Vec<*mut c_void>, usize)> {
        let mut capacity = 1024usize;
        loop {
            let mut drivers = vec![std::ptr::null_mut(); capacity];
            let mut cb_needed = 0u32;
            let bytes = (capacity * std::mem::size_of::<*mut c_void>()) as u32;
            match unsafe { EnumDeviceDrivers(drivers.as_mut_ptr(), bytes, &mut cb_needed) } {
                Ok(()) if cb_needed <= bytes => {
                    let count =
                        (cb_needed as usize / std::mem::size_of::<*mut c_void>()).min(capacity);
                    return Ok((drivers, count));
                }
                Ok(()) | Err(_) => {
                    match Self::driver_retry(
                        capacity,
                        cb_needed,
                        std::mem::size_of::<*mut c_void>(),
                        DRIVER_ENUM_CAP,
                    ) {
                        Ok(next) => capacity = next,
                        Err(true) => {
                            return Err(OutriderError::Internal(format!(
                                "driver enumeration truncated at {DRIVER_ENUM_CAP}"
                            )));
                        }
                        Err(false) => {
                            return Err(OutriderError::Internal(
                                "Failed to enumerate drivers".into(),
                            ));
                        }
                    }
                }
            }
        }
    }

    /// Maps `\Device\HarddiskVolumeN` to a DOS drive letter via `QueryDosDevice`.
    #[cfg(windows)]
    pub(crate) unsafe fn dos_volumes() -> Vec<(String, String)> {
        let mut map = Vec::new();
        for letter in b'a'..=b'z' {
            let dos = format!("{}:", letter as char);
            let wide: Vec<u16> = dos.encode_utf16().chain(std::iter::once(0)).collect();
            let mut buf = vec![0u16; 1024];
            let written = unsafe { QueryDosDeviceW(PCWSTR(wide.as_ptr()), Some(&mut buf)) };
            if written < 2 {
                continue;
            }
            let end = (written as usize).min(buf.len());
            let text = String::from_utf16_lossy(&buf[..end]);
            let device = text
                .split('\u{0}')
                .next()
                .unwrap_or("")
                .trim_end_matches('\\')
                .to_lowercase();
            if device.starts_with(r"\device\harddiskvolume") {
                map.push((device, dos));
            }
        }
        map
    }

    /// True for Windows virtual crash-dump drivers (`dump_*.sys`) synthesized in kernel memory
    /// with no backing file on disk.
    #[cfg(any(windows, test))]
    pub(crate) fn is_virtual_dump_driver(path: &str) -> bool {
        let norm = path.to_lowercase().replace('/', "\\");
        let Some(name) = norm.rsplit('\\').next() else {
            return false;
        };
        name.starts_with("dump_")
            && name.ends_with(".sys")
            && norm.starts_with(r"c:\windows\system32\drivers\dump_")
    }

    /// Verifies embedded Authenticode PE signatures (`WinVerifyTrust`), Windows security
    /// catalog signatures (`CryptCATAdmin*`), and known catalog exceptions.
    #[cfg(windows)]
    fn is_signed(path: &str) -> bool {
        if Self::is_catalog_exception(path) || Self::is_virtual_dump_driver(path) {
            return true;
        }
        if unsafe { Self::verify_pe_signature(path) } {
            return true;
        }
        unsafe { Self::verify_catalog_signature(path) }
    }

    /// Verifies embedded Authenticode PE signatures (`WinVerifyTrust`) for executables/DLLs.
    #[cfg(windows)]
    pub(crate) fn is_signed_pe(path: &str) -> bool {
        unsafe { Self::verify_pe_signature(path) }
    }

    /// Checks embedded Authenticode signature on a PE file via `WinVerifyTrust`.
    #[cfg(windows)]
    pub(crate) unsafe fn verify_pe_signature(path: &str) -> bool {
        let path_wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();

        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(path_wide.as_ptr()),
            hFile: HANDLE::default(),
            pgKnownSubject: std::ptr::null_mut(),
        };

        let mut trust_data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            pPolicyCallbackData: std::ptr::null_mut(),
            pSIPClientData: std::ptr::null_mut(),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WINTRUST_DATA_REVOCATION_CHECKS(WTD_REVOCATION_CHECK_NONE.0),
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: windows::Win32::Security::WinTrust::WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
            dwStateAction: WTD_STATEACTION_IGNORE,
            hWVTStateData: HANDLE::default(),
            pwszURLReference: PWSTR::null(),
            dwProvFlags: WINTRUST_DATA_PROVIDER_FLAGS(0),
            dwUIContext: WINTRUST_DATA_UICONTEXT(0),
            pSignatureSettings: std::ptr::null_mut(),
        };

        let mut action_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = unsafe {
            WinVerifyTrust(
                HWND::default(),
                &mut action_guid,
                &mut trust_data as *mut _ as *mut c_void,
            )
        };
        status == 0
    }

    /// Checks Windows security catalog signatures (`CatRoot`) for inbox/WHQL drivers.
    #[cfg(windows)]
    unsafe fn verify_catalog_signature(path: &str) -> bool {
        #[repr(C)]
        struct CatalogInfo {
            cb_struct: u32,
            wsz_catalog_file: [u16; 260],
        }

        #[link(name = "wintrust")]
        unsafe extern "system" {
            fn CryptCATAdminAcquireContext(
                ph_cat_admin: *mut *mut c_void,
                pg_subsystem: *const c_void,
                dw_flags: u32,
            ) -> i32;
            fn CryptCATAdminReleaseContext(h_cat_admin: *mut c_void, dw_flags: u32) -> i32;
            fn CryptCATAdminCalcHashFromFileHandle(
                h_file: HANDLE,
                pcb_hash: *mut u32,
                pb_hash: *mut u8,
                dw_flags: u32,
            ) -> i32;
            fn CryptCATAdminEnumCatalogFromHash(
                h_cat_admin: *mut c_void,
                pb_hash: *const u8,
                cb_hash: u32,
                dw_flags: u32,
                ph_prev_cat_info: *mut *mut c_void,
            ) -> *mut c_void;
            fn CryptCATAdminReleaseCatalogContext(
                h_cat_admin: *mut c_void,
                h_cat_info: *mut c_void,
                dw_flags: u32,
            ) -> i32;
            fn CryptCATCatalogInfoFromContext(
                h_cat_info: *mut c_void,
                ps_cat_info: *mut CatalogInfo,
                dw_flags: u32,
            ) -> i32;
        }

        let path_wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        let Ok(file_handle) = (unsafe {
            CreateFileW(
                PCWSTR(path_wide.as_ptr()),
                0x8000_0000, // GENERIC_READ
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }) else {
            return false;
        };

        let mut h_cat_admin: *mut c_void = std::ptr::null_mut();
        if unsafe { CryptCATAdminAcquireContext(&mut h_cat_admin, std::ptr::null(), 0) } == 0
            || h_cat_admin.is_null()
        {
            let _ = unsafe { CloseHandle(file_handle) };
            return false;
        }

        let mut hash = [0u8; 64];
        let mut hash_len = hash.len() as u32;
        let hashed = unsafe {
            CryptCATAdminCalcHashFromFileHandle(file_handle, &mut hash_len, hash.as_mut_ptr(), 0)
        } != 0;
        let _ = unsafe { CloseHandle(file_handle) };

        let mut verified = false;
        if hashed && hash_len > 0 {
            let h_cat_info = unsafe {
                CryptCATAdminEnumCatalogFromHash(
                    h_cat_admin,
                    hash.as_ptr(),
                    hash_len,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if !h_cat_info.is_null() {
                let mut cat_info = CatalogInfo {
                    cb_struct: std::mem::size_of::<CatalogInfo>() as u32,
                    wsz_catalog_file: [0u16; 260],
                };
                if unsafe { CryptCATCatalogInfoFromContext(h_cat_info, &mut cat_info, 0) } != 0 {
                    let end = cat_info
                        .wsz_catalog_file
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(cat_info.wsz_catalog_file.len());
                    let cat_path = String::from_utf16_lossy(&cat_info.wsz_catalog_file[..end]);
                    verified = unsafe { Self::verify_pe_signature(&cat_path) };
                }
                let _ = unsafe { CryptCATAdminReleaseCatalogContext(h_cat_admin, h_cat_info, 0) };
            }
        }

        let _ = unsafe { CryptCATAdminReleaseContext(h_cat_admin, 0) };
        verified
    }
}

/// Splits `\device\harddiskvolume2\windows\...` into the device and the remainder.
#[cfg(any(windows, test))]
fn split_harddisk_volume(path: &str) -> Option<(&str, &str)> {
    const PREFIX: &str = r"\device\harddiskvolume";
    let rest = path.strip_prefix(PREFIX)?;
    let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let device_len = PREFIX.len() + digits;
    Some((&path[..device_len], &path[device_len..]))
}
