//! Syscall Auditor: API Hooking & Integrity Verification.
//!
//! This module specializes in detecting user-land API hooks in critical system
//! libraries like `ntdll.dll`. It uses a combination of prologue analysis and
//! opcode inspection to identify redirections used by both malware (to hide)
//! and security software (to monitor).

#[cfg(windows)]
use windows::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
#[cfg(windows)]
use windows::core::PCSTR;

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::{OutriderError, Result as OutriderResult};

/// An engine dedicated to auditing the integrity of system call stubs.
pub struct SyscallAuditor;

impl SyscallAuditor {
    /// Audits critical functions in ntdll.dll to detect active hooks.
    ///
    /// # Returns
    /// A tuple containing a summary message and a threat score (0-100).
    #[cfg(windows)]
    pub fn audit_ntdll() -> (String, u8, ModuleStatus) {
        // Critical functions frequently targeted for hooking by rootkits and EDRs.
        let critical_functions = vec![
            "NtQuerySystemInformation", // Targeted to hide processes/threads.
            "NtQueryDirectoryFile",     // Targeted to hide files/directories.
            "NtReadVirtualMemory",      // Targeted to detect or block memory scanners.
            "NtOpenProcess",            // Targeted to protect specific PIDs from access.
        ];

        let mut hook_count = 0;
        let mut error_count = 0;
        let mut detailed_msg = Vec::new();

        for func in &critical_functions {
            match Self::check_for_hook("ntdll.dll", func) {
                Ok(is_hooked) => {
                    if is_hooked {
                        hook_count += 1;
                        detailed_msg.push(format!("{} [HOOKED]", func));
                    }
                }
                Err(_) => {
                    error_count += 1;
                    detailed_msg.push(format!("{} [ERR]", func));
                }
            }
        }

        if error_count == critical_functions.len() {
            return (
                format!("Syscall audit failed: {}", detailed_msg.join(" | ")),
                0,
                ModuleStatus::Error,
            );
        }

        let diff_regions = Self::audit_text_diff().unwrap_or(0);
        if diff_regions > 0 {
            detailed_msg.push(format!(".text Diff [{} modified region(s)]", diff_regions));
        }

        let telemetry_patches = Self::audit_telemetry_stubs();
        for patch in &telemetry_patches {
            detailed_msg.push(patch.clone());
        }

        let total_anomalies = hook_count + diff_regions + telemetry_patches.len();
        if total_anomalies == 0 {
            let mut message =
                "No API hooks, telemetry patches, or .text modifications detected in ntdll."
                    .to_string();
            if error_count > 0 {
                message.push_str(" Unreadable exports: ");
                message.push_str(&detailed_msg.join(" | "));
            }
            (message, 0, ModuleStatus::Ok)
        } else {
            let score = ((total_anomalies as u8).saturating_mul(25)).min(100);
            (
                format!(
                    "Detected {} integrity anomalies ({} hooks, {} .text diffs, {} telemetry patches): {}",
                    total_anomalies,
                    hook_count,
                    diff_regions,
                    telemetry_patches.len(),
                    detailed_msg.join(" | ")
                ),
                score,
                ModuleStatus::Ok,
            )
        }
    }

    /// Linux stub for ntdll auditing (not supported).
    #[cfg(not(windows))]
    pub fn audit_ntdll() -> (String, u8, ModuleStatus) {
        (
            "Syscall auditing is not supported on this platform.".to_string(),
            0,
            ModuleStatus::Unsupported,
        )
    }

    /// Read-only diff between live loaded ntdll .text section and on-disk image.
    #[cfg(windows)]
    fn audit_text_diff() -> OutriderResult<usize> {
        let ntdll_name = windows::core::w!("ntdll.dll");
        let module_handle = unsafe {
            windows::Win32::System::LibraryLoader::GetModuleHandleW(ntdll_name)
                .map_err(|_| OutriderError::Internal("Failed to get ntdll handle".to_string()))?
        };

        let disk_path = "C:\\Windows\\System32\\ntdll.dll";
        let disk_buffer = std::fs::read(disk_path)?;

        let (virt_addr, virt_size, disk_text) =
            crate::integrity::unhooker::Unhooker::extract_text_section(&disk_buffer)?;
        let mem_addr = (module_handle.0 as usize)
            .checked_add(virt_addr as usize)
            .ok_or_else(|| {
                OutriderError::MalformedPe("Integer overflow in target address".into())
            })? as *const u8;

        let compare_len = (virt_size as usize).min(disk_text.len());
        let mem_text = unsafe { std::slice::from_raw_parts(mem_addr, compare_len) };

        Ok(Self::count_modified_regions(
            &disk_text[..compare_len],
            mem_text,
        ))
    }

    /// Counts distinct contiguous modified regions between disk and memory .text sections.
    #[cfg(any(windows, test))]
    pub(crate) fn count_modified_regions(disk: &[u8], mem: &[u8]) -> usize {
        let len = disk.len().min(mem.len());
        let mut regions = 0;
        let mut in_diff = false;

        for i in 0..len {
            if disk[i] != mem[i] {
                if !in_diff {
                    regions += 1;
                    in_diff = true;
                }
            } else {
                in_diff = false;
            }
        }

        if disk.len() != mem.len() {
            regions += 1;
        }

        regions
    }

    /// Inspects the memory of a specific exported function for signs of tampering.
    ///
    /// This function performs live memory analysis of the module's export table.
    #[cfg(windows)]
    fn check_for_hook(module: &str, function_name: &str) -> OutriderResult<bool> {
        // Prepare null-terminated strings for Win32 API compatibility.
        let module_cstr = format!("{}\0", module);
        let func_cstr = format!("{}\0", function_name);

        // Get the base address of the loaded module.
        let module_handle = unsafe { GetModuleHandleA(PCSTR(module_cstr.as_ptr()))? };
        // Locate the function address in the process's virtual address space.
        let func_addr = unsafe {
            GetProcAddress(module_handle, PCSTR(func_cstr.as_ptr()))
                .ok_or(OutriderError::Internal("Failed to get proc address".into()))?
        };

        // Read the first 5 bytes of the function (the standard prologue size).
        let mem_bytes = unsafe { std::slice::from_raw_parts(func_addr as *const u8, 5) };

        Ok(Self::analyze_bytes(mem_bytes))
    }

    /// Forensic analysis of function prologue bytes.
    ///
    /// Identifies common redirection patterns like JMP instructions or
    /// deviations from the standard Windows x64 syscall stub prologue.
    #[cfg(any(windows, test))]
    pub(crate) fn analyze_bytes(bytes: &[u8]) -> bool {
        if bytes.len() < 3 {
            return false;
        }

        // HEURISTIC 1: Immediate Redirection (JMP Check)
        // Checks for 0xE9 (Relative JMP), 0xEB (Short JMP), or 0xFF (Indirect JMP).
        // These indicate the function has been detoured to another location.
        if bytes[0] == 0xE9 || bytes[0] == 0xEB || bytes[0] == 0xFF {
            return true;
        }

        // HEURISTIC 2: Prologue Anomaly Check
        // Clean x64 ntdll syscalls almost universally start with 'mov r10, rcx'.
        // Opcode: 4C 8B D1
        let ntdll_prologue = [0x4C, 0x8B, 0xD1];
        if bytes[0..3] != ntdll_prologue {
            // Deviation from this pattern is a high-confidence indicator of tampering.
            return true;
        }

        false
    }

    /// Forensic analysis of telemetry function prologues (ETW / AMSI).
    ///
    /// Identifies byte-level patches placed by malware to blind event tracing or script scanning.
    #[cfg(any(windows, test))]
    pub(crate) fn check_telemetry_patch(bytes: &[u8]) -> Option<&'static str> {
        if bytes.is_empty() {
            return None;
        }

        // Direct return (RET)
        if bytes[0] == 0xC3 {
            return Some("Instant RET (0xC3)");
        }
        // RET 0x14 (standard ETW bypass)
        if bytes.len() >= 3 && bytes[0] == 0xC2 && bytes[1] == 0x14 && bytes[2] == 0x00 {
            return Some("Instant RET 0x14 (0xC2 14 00)");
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

        None
    }

    /// Audits critical ETW and AMSI telemetry stubs in the current process space.
    #[cfg(windows)]
    fn audit_telemetry_stubs() -> Vec<String> {
        let mut findings = Vec::new();

        // 1. Audit ETW stubs in ntdll.dll
        let etw_stubs = ["EtwEventWrite", "EtwEventWriteFull", "NtTraceEvent"];
        for stub in etw_stubs {
            if let Ok(bytes) = Self::read_export_prologue("ntdll.dll", stub)
                && let Some(reason) = Self::check_telemetry_patch(&bytes)
            {
                findings.push(format!("ntdll!{stub} BLINDED [{reason}]"));
            }
        }

        // 2. Audit AMSI stubs if amsi.dll is loaded in process memory
        let amsi_stubs = ["AmsiScanBuffer", "AmsiInitialize"];
        for stub in amsi_stubs {
            if let Ok(bytes) = Self::read_export_prologue("amsi.dll", stub)
                && let Some(reason) = Self::check_telemetry_patch(&bytes)
            {
                findings.push(format!("amsi!{stub} BLINDED [{reason}]"));
            }
        }

        findings
    }

    /// Safely reads the first 8 bytes of an exported module function.
    #[cfg(windows)]
    fn read_export_prologue(module: &str, function_name: &str) -> OutriderResult<[u8; 8]> {
        let module_cstr = format!("{}\0", module);
        let func_cstr = format!("{}\0", function_name);

        let module_handle = unsafe { GetModuleHandleA(PCSTR(module_cstr.as_ptr()))? };
        let func_addr = unsafe {
            GetProcAddress(module_handle, PCSTR(func_cstr.as_ptr()))
                .ok_or(OutriderError::Internal("Failed to get proc address".into()))?
        };

        let mut buf = [0u8; 8];
        unsafe {
            std::ptr::copy_nonoverlapping(func_addr as *const u8, buf.as_mut_ptr(), 8);
        }
        Ok(buf)
    }
}
