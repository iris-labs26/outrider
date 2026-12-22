//! Process image path versus the PEB image path, and `BeingDebugged`.
//!
//! Opens processes for query and read. Does not write a PEB.

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, HANDLE, NTSTATUS, UNICODE_STRING};
#[cfg(windows)]
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
#[cfg(windows)]
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
#[cfg(windows)]
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    QueryFullProcessImageNameW,
};
#[cfg(windows)]
use windows::core::w;

/// Internal representation of the Process Environment Block (PEB).
/// Used to extract process metadata that EDRs often fail to hook.
#[cfg(windows)]
#[allow(clippy::upper_case_acronyms)]
#[repr(C)]
struct PEB {
    _reserved1: [u8; 2],
    being_debugged: u8,
    _reserved2: [u8; 13],
    image_base_address: *mut c_void,
    loader_data: *mut c_void,
    process_parameters: *mut RTL_USER_PROCESS_PARAMETERS,
}

#[cfg(windows)]
#[repr(C)]
struct ImageDosHeader {
    e_magic: u16,
    _reserved: [u16; 29],
    e_lfanew: i32,
}

#[cfg(windows)]
#[repr(C)]
struct ImageFileHeader {
    machine: u16,
    number_of_sections: u16,
    time_date_stamp: u32,
    pointer_to_symbol_table: u32,
    number_of_symbols: u32,
    size_of_optional_header: u16,
    characteristics: u16,
}

#[cfg(windows)]
#[repr(C)]
struct ImageOptionalHeader64 {
    magic: u16,
    major_linker_version: u8,
    minor_linker_version: u8,
    size_of_code: u32,
    size_of_initialized_data: u32,
    size_of_uninitialized_data: u32,
    address_of_entry_point: u32,
    base_of_code: u32,
    image_base: u64,
    section_alignment: u32,
    file_alignment: u32,
}

#[cfg(windows)]
#[repr(C)]
struct ImageNtHeaders64 {
    signature: u32,
    file_header: ImageFileHeader,
    optional_header: ImageOptionalHeader64,
}

/// Internal Windows structure containing process execution parameters.
#[cfg(windows)]
#[repr(C)]
struct RTL_USER_PROCESS_PARAMETERS {
    _reserved1: [u8; 16],
    _reserved2: [*mut c_void; 10],
    image_path_name: UNICODE_STRING,
    command_line: UNICODE_STRING,
}

/// Metadata structure returned by NtQueryInformationProcess.
#[cfg(windows)]
#[repr(C)]
struct PROCESS_BASIC_INFORMATION {
    exit_status: NTSTATUS,
    peb_base_address: *mut c_void,
    affinity_mask: usize,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

/// Function signature for the undocumented NtQueryInformationProcess.
#[cfg(windows)]
type NtQueryInformationProcessFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_information_class: i32,
    process_information: *mut c_void,
    process_information_length: u32,
    return_length: *mut u32,
) -> NTSTATUS;

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::process_enum::{enumerate_pids, note_truncation};
#[cfg(windows)]
use crate::core::{OutriderError, Result as OutriderResult};

/// How many processes the PEB walk opens. The rest are reported as a cap.
#[cfg(windows)]
const PEB_WALK_CAP: usize = 256;

/// The PEB Walker forensic tool.
///
/// It detects "Process Masquerading" (MASQ) by comparing the image path reported
/// by the Windows Kernel against the path stored in the process's own memory (PEB).
pub struct PebWalker;

/// One process's PEB compared with the kernel image path.
#[cfg(windows)]
struct PebObservation {
    masquerade: Option<(String, String)>,
    being_debugged: bool,
    ghosting_or_herpaderping: Option<String>,
}

impl PebWalker {
    /// Identifies Process Herpaderping where the on-disk binary was altered after section creation.
    #[cfg(any(windows, test))]
    pub(crate) fn detect_herpaderping(
        on_disk_sections: u16,
        in_mem_sections: u16,
        on_disk_ep: u32,
        in_mem_ep: u32,
    ) -> Option<&'static str> {
        if on_disk_sections != in_mem_sections {
            return Some(
                "PE section count mismatch between disk and memory (Process Herpaderping)",
            );
        }
        if on_disk_ep != in_mem_ep {
            return Some(
                "PE entry point RVA mismatch between disk and memory (Process Herpaderping)",
            );
        }
        None
    }

    /// Identifies Process Ghosting (unlinked/deleted backing file) or Process Doppelgänging (entry point in unbacked/private memory).
    #[cfg(any(windows, test))]
    pub(crate) fn detect_ghosting_or_doppelganging(
        ep_mem_type: u32,
        ep_protect: u32,
        file_accessible: bool,
    ) -> Option<&'static str> {
        const MEM_IMAGE: u32 = 0x1000000;
        const PAGE_NOACCESS: u32 = 0x01;

        if !file_accessible {
            return Some("Backing executable unreadable or delete-pending (Process Ghosting)");
        }
        if ep_mem_type != MEM_IMAGE {
            return Some("Entry point resides in unbacked/private memory (Process Doppelganging)");
        }
        if (ep_protect & PAGE_NOACCESS) != 0 || ep_protect == 0 {
            return Some("Entry point memory protection is non-accessible");
        }
        None
    }
    /// Walks the same process list as the other scouts and records mismatches only.
    ///
    /// Access denied on a process stays score 0. `BeingDebugged` is a separate
    /// low observation and does not count as a masquerade.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_sweep() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(OutriderError::AccessDenied) => {
                    ("Access Denied".to_string(), 0, ModuleStatus::Error)
                }
                Err(e) => (
                    format!("PEB Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "PEB analysis is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Masquerade dominates the score. Debug-only stays well under the host floor.
    #[cfg(any(windows, test))]
    pub(crate) fn score_peb(masquerades: u32, debugged: u32) -> u8 {
        if masquerades > 0 {
            return (70u32 + masquerades.saturating_mul(15)).min(100) as u8;
        }
        (debugged.saturating_mul(10)).min(25) as u8
    }

    /// Walks process PEBs for a mismatched image path and `BeingDebugged`.
    ///
    /// Opens each process for query and read, then closes it. Does not write a PEB.
    /// PID 0 through 4 are skipped.
    #[cfg(windows)]
    unsafe fn perform_sweep() -> OutriderResult<(String, u8)> {
        let processes = unsafe { enumerate_pids()? };
        let mut masquerades = Vec::new();
        let mut debugged = Vec::new();
        let mut read_ok = 0u32;
        let mut denied = 0u32;
        let mut examined = 0usize;
        let mut capped = false;

        for pid in processes.pids {
            if pid <= 4 {
                continue;
            }
            if examined >= PEB_WALK_CAP {
                capped = true;
                break;
            }
            examined += 1;

            let handle = match unsafe {
                OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid)
            } {
                Ok(handle) => handle,
                Err(_) => {
                    denied += 1;
                    continue;
                }
            };
            match unsafe { Self::analyze_peb(handle) } {
                Ok(obs) => {
                    read_ok += 1;
                    if let Some((kernel, peb)) = obs.masquerade {
                        masquerades.push(format!("MASQ detected: Kernel[{kernel}] != PEB[{peb}]"));
                    }
                    if let Some(anomaly) = obs.ghosting_or_herpaderping {
                        masquerades
                            .push(format!("CRITICAL: Process Evasion [PID {pid}]: {anomaly}"));
                    }
                    if obs.being_debugged {
                        debugged.push(pid);
                    }
                }
                Err(OutriderError::AccessDenied) => denied += 1,
                Err(_) => {}
            }
            let _ = unsafe { CloseHandle(handle) };
        }

        if read_ok == 0 && masquerades.is_empty() {
            if denied > 0 {
                return Err(OutriderError::AccessDenied);
            }
            return Err(OutriderError::Internal("PEB walk read no processes".into()));
        }

        let score = Self::score_peb(masquerades.len() as u32, debugged.len() as u32);
        let mut parts = Vec::new();
        if masquerades.is_empty() && debugged.is_empty() {
            parts.push(format!(
                "PEB integrity verified across {read_ok} processes."
            ));
        } else {
            parts.extend(masquerades);
            if !debugged.is_empty() {
                let ids: Vec<String> = debugged.iter().map(|pid| pid.to_string()).collect();
                parts.push(format!("BeingDebugged: {}", ids.join(", ")));
            }
        }
        if denied > 0 {
            parts.push(format!("Skipped {denied} processes (access denied)."));
        }
        if capped {
            parts.push(format!("PEB walk capped at {PEB_WALK_CAP}."));
        }
        let message = note_truncation(&parts.join(" "), processes.truncated);
        Ok((message, score))
    }

    /// Internal logic to perform the cross-reference between Kernel and PEB data.
    #[cfg(windows)]
    unsafe fn analyze_peb(handle: HANDLE) -> OutriderResult<PebObservation> {
        // 1. Get the "Ground Truth" path from the Kernel.
        // This path is maintained by the kernel and is harder for user-mode malware to spoof.
        // 1024 wide chars handles extended Win32 paths beyond standard MAX_PATH without truncation.
        let mut kernel_path_buf = [0u16; 1024];
        let mut size = kernel_path_buf.len() as u32;
        let kernel_path = if unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                windows::core::PWSTR(kernel_path_buf.as_mut_ptr()),
                &mut size,
            )
            .is_ok()
        } {
            String::from_utf16_lossy(&kernel_path_buf[..size as usize]).to_lowercase()
        } else {
            return Err(OutriderError::MemoryError);
        };

        // 2. Resolve NtQueryInformationProcess dynamically for stealth.
        // Static imports of NT APIs are often flagged by EDR heuristics.
        let ntdll = unsafe {
            GetModuleHandleW(w!("ntdll.dll"))
                .map_err(|_| OutriderError::Internal("ntdll not found".into()))?
        };
        let nt_query_ptr = unsafe {
            GetProcAddress(ntdll, windows::core::s!("NtQueryInformationProcess")).ok_or(
                OutriderError::Internal("NtQueryInformationProcess not found".into()),
            )?
        };
        let nt_query: NtQueryInformationProcessFn = unsafe { std::mem::transmute(nt_query_ptr) };

        let mut pbi = PROCESS_BASIC_INFORMATION {
            exit_status: NTSTATUS(0),
            peb_base_address: std::ptr::null_mut(),
            affinity_mask: 0,
            base_priority: 0,
            unique_process_id: 0,
            inherited_from_unique_process_id: 0,
        };
        let mut return_len = 0;

        let status = unsafe {
            nt_query(
                handle,
                0, // ProcessBasicInformation
                &mut pbi as *mut _ as *mut c_void,
                std::mem::size_of::<PROCESS_BASIC_INFORMATION>() as u32,
                &mut return_len,
            )
        };

        if status.is_err() || pbi.peb_base_address.is_null() {
            return Err(OutriderError::MemoryError);
        }

        // 3. Read the PEB structure from the target process's memory.
        let mut peb = PEB {
            _reserved1: [0; 2],
            being_debugged: 0,
            _reserved2: [0; 13],
            image_base_address: std::ptr::null_mut(),
            loader_data: std::ptr::null_mut(),
            process_parameters: std::ptr::null_mut(),
        };

        unsafe {
            ReadProcessMemory(
                handle,
                pbi.peb_base_address as *const c_void,
                &mut peb as *mut _ as *mut c_void,
                std::mem::size_of::<PEB>(),
                None,
            )
            .map_err(|_| OutriderError::MemoryError)?
        };

        // 4. Read Process Parameters (which contains the spoofable ImagePathName).
        let mut params = RTL_USER_PROCESS_PARAMETERS {
            _reserved1: [0; 16],
            _reserved2: [std::ptr::null_mut(); 10],
            image_path_name: UNICODE_STRING::default(),
            command_line: UNICODE_STRING::default(),
        };

        if peb.process_parameters.is_null() {
            return Err(OutriderError::MemoryError);
        }

        unsafe {
            ReadProcessMemory(
                handle,
                peb.process_parameters as *const c_void,
                &mut params as *mut _ as *mut c_void,
                std::mem::size_of::<RTL_USER_PROCESS_PARAMETERS>(),
                None,
            )
            .map_err(|_| OutriderError::MemoryError)?
        };

        // 5. Extract and Compare the ImagePathName from PEB.
        // If they differ, it indicates the process is likely masquerading as a legitimate system utility.
        let peb_path =
            unsafe { Self::read_unicode_string(handle, &params.image_path_name).to_lowercase() };
        let masquerade = if !peb_path.is_empty()
            && !kernel_path.contains(&peb_path)
            && !peb_path.contains(&kernel_path)
        {
            Some((kernel_path.clone(), peb_path))
        } else {
            None
        };

        let mut ghosting_or_herpaderping = None;

        // Verify PE section and entry point integrity against on-disk image
        if !peb.image_base_address.is_null() {
            let mut dos_header = ImageDosHeader {
                e_magic: 0,
                _reserved: [0; 29],
                e_lfanew: 0,
            };
            if unsafe {
                ReadProcessMemory(
                    handle,
                    peb.image_base_address as *const c_void,
                    &mut dos_header as *mut _ as *mut c_void,
                    std::mem::size_of::<ImageDosHeader>(),
                    None,
                )
                .is_ok()
            } && dos_header.e_magic == 0x5A4D
                && dos_header.e_lfanew > 0
                && dos_header.e_lfanew < 4096
            {
                let nt_addr =
                    (peb.image_base_address as usize).wrapping_add(dos_header.e_lfanew as usize);
                let mut nt_header = ImageNtHeaders64 {
                    signature: 0,
                    file_header: ImageFileHeader {
                        machine: 0,
                        number_of_sections: 0,
                        time_date_stamp: 0,
                        pointer_to_symbol_table: 0,
                        number_of_symbols: 0,
                        size_of_optional_header: 0,
                        characteristics: 0,
                    },
                    optional_header: ImageOptionalHeader64 {
                        magic: 0,
                        major_linker_version: 0,
                        minor_linker_version: 0,
                        size_of_code: 0,
                        size_of_initialized_data: 0,
                        size_of_uninitialized_data: 0,
                        address_of_entry_point: 0,
                        base_of_code: 0,
                        image_base: 0,
                        section_alignment: 0,
                        file_alignment: 0,
                    },
                };

                if unsafe {
                    ReadProcessMemory(
                        handle,
                        nt_addr as *const c_void,
                        &mut nt_header as *mut _ as *mut c_void,
                        std::mem::size_of::<ImageNtHeaders64>(),
                        None,
                    )
                    .is_ok()
                } && nt_header.signature == 0x00004550
                {
                    let ep_va = (peb.image_base_address as usize)
                        .wrapping_add(nt_header.optional_header.address_of_entry_point as usize);
                    let mut mbi =
                        windows::Win32::System::Memory::MEMORY_BASIC_INFORMATION::default();
                    let vq_res = unsafe {
                        windows::Win32::System::Memory::VirtualQueryEx(
                            handle,
                            Some(ep_va as *const c_void),
                            &mut mbi,
                            std::mem::size_of::<
                                windows::Win32::System::Memory::MEMORY_BASIC_INFORMATION,
                            >(),
                        )
                    };

                    let disk_path = std::path::Path::new(&kernel_path);
                    let file_res = std::fs::File::open(disk_path);
                    let file_accessible = file_res.is_ok();

                    if vq_res != 0
                        && let Some(anomaly) = Self::detect_ghosting_or_doppelganging(
                            mbi.Type.0,
                            mbi.Protect.0,
                            file_accessible,
                        )
                    {
                        ghosting_or_herpaderping = Some(anomaly.to_string());
                    }

                    if let Ok(mut file) = file_res {
                        use std::io::Read;
                        let mut file_buf = [0u8; 4096];
                        if let Ok(bytes_read) = file.read(&mut file_buf)
                            && bytes_read >= 512
                        {
                            let disk_dos =
                                unsafe { &*(file_buf.as_ptr() as *const ImageDosHeader) };
                            if disk_dos.e_magic == 0x5A4D
                                && disk_dos.e_lfanew > 0
                                && (disk_dos.e_lfanew as usize
                                    + std::mem::size_of::<ImageNtHeaders64>())
                                    <= bytes_read
                            {
                                let disk_nt = unsafe {
                                    &*(file_buf.as_ptr().add(disk_dos.e_lfanew as usize)
                                        as *const ImageNtHeaders64)
                                };
                                if disk_nt.signature == 0x00004550
                                    && let Some(anomaly) = Self::detect_herpaderping(
                                        disk_nt.file_header.number_of_sections,
                                        nt_header.file_header.number_of_sections,
                                        disk_nt.optional_header.address_of_entry_point,
                                        nt_header.optional_header.address_of_entry_point,
                                    )
                                {
                                    ghosting_or_herpaderping = Some(anomaly.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(PebObservation {
            masquerade,
            being_debugged: peb.being_debugged != 0,
            ghosting_or_herpaderping,
        })
    }

    /// Safely reads a UNICODE_STRING structure from a remote process's memory.
    #[cfg(windows)]
    unsafe fn read_unicode_string(handle: HANDLE, u_str: &UNICODE_STRING) -> String {
        let len = u_str.Length as usize;
        if len == 0 || len > 2048 || u_str.Buffer.is_null() {
            return String::new();
        }

        let mut buffer = vec![0u16; len / 2];
        let rpm_res = unsafe {
            ReadProcessMemory(
                handle,
                u_str.Buffer.0 as *const c_void,
                buffer.as_mut_ptr() as *mut c_void,
                len,
                None,
            )
        };
        if rpm_res.is_ok() {
            return String::from_utf16_lossy(&buffer);
        }
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::PebWalker;

    #[test]
    fn a_masquerade_scores_high_and_debug_alone_does_not() {
        assert_eq!(PebWalker::score_peb(1, 0), 85);
        assert_eq!(PebWalker::score_peb(0, 1), 10);
        assert_eq!(PebWalker::score_peb(0, 8), 25);
        assert!(PebWalker::score_peb(0, 8) < 90);
    }

    #[test]
    fn test_detect_herpaderping() {
        // Matching disk and memory headers -> No anomaly
        assert!(PebWalker::detect_herpaderping(5, 5, 0x1000, 0x1000).is_none());

        // Section count tampered on disk -> Detected
        assert_eq!(
            PebWalker::detect_herpaderping(4, 5, 0x1000, 0x1000),
            Some("PE section count mismatch between disk and memory (Process Herpaderping)")
        );

        // Entry point RVA tampered on disk -> Detected
        assert_eq!(
            PebWalker::detect_herpaderping(5, 5, 0x2000, 0x1000),
            Some("PE entry point RVA mismatch between disk and memory (Process Herpaderping)")
        );
    }

    #[test]
    fn test_detect_ghosting_or_doppelganging() {
        const MEM_IMAGE: u32 = 0x1000000;
        const MEM_PRIVATE: u32 = 0x20000;
        const PAGE_EXECUTE_READ: u32 = 0x20;
        const PAGE_NOACCESS: u32 = 0x01;

        // Normal clean mapped binary
        assert!(
            PebWalker::detect_ghosting_or_doppelganging(MEM_IMAGE, PAGE_EXECUTE_READ, true)
                .is_none()
        );

        // Process Ghosting: file was deleted / unlinked / delete-pending
        assert_eq!(
            PebWalker::detect_ghosting_or_doppelganging(MEM_IMAGE, PAGE_EXECUTE_READ, false),
            Some("Backing executable unreadable or delete-pending (Process Ghosting)")
        );

        // Process Doppelganging / Hollowed: entry point in MEM_PRIVATE instead of MEM_IMAGE
        assert_eq!(
            PebWalker::detect_ghosting_or_doppelganging(MEM_PRIVATE, PAGE_EXECUTE_READ, true),
            Some("Entry point resides in unbacked/private memory (Process Doppelganging)")
        );

        // Non-accessible entry point protection
        assert_eq!(
            PebWalker::detect_ghosting_or_doppelganging(MEM_IMAGE, PAGE_NOACCESS, true),
            Some("Entry point memory protection is non-accessible")
        );
    }
}
