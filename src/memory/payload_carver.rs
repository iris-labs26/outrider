//! In-Memory Payload & Shellcode Carver for Windows
//!
//! Passively discovers, extracts, and catalogues unbacked executable memory regions,
//! injected PE binaries (MZ/PE), reflective DLLs, and unbacked RWX shellcode buffers.
//!
//! # Architecture & Ghost Doctrine
//! - **Read-Only Non-Invasive**: Uses `VirtualQueryEx` and `ReadProcessMemory` only.
//!   Zero memory writes, zero page permission alterations, zero thread injection.
//! - **JIT Whitelisting**: Automatically skips JIT runtimes (Chrome, Java, .NET JIT)
//!   to avoid capturing benign dynamic code generation buffers.
//! - **Resource Guards**:
//!   - `CARVE_MAX_BYTES` (8 MB): Maximum individual specimen size.
//!   - `CARVE_TOTAL_MAX` (32 MB): Maximum aggregate payload size per sweep.
//!   - `CARVE_MAX_SPECIMENS` (32): Cap on total carved specimens.
//! - **Forensic Packaging**: Each carved artifact is packaged into a `CarvedSpecimen`
//!   record with SHA-256 integrity hash, PE/shellcode classification metadata,
//!   and RFC 4648 Base64 content encoding.

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, HANDLE};
#[cfg(windows)]
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
#[cfg(windows)]
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_PRIVATE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, VirtualQueryEx,
};
#[cfg(windows)]
use windows::Win32::System::ProcessStatus::GetProcessImageFileNameW;
#[cfg(windows)]
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

#[cfg(windows)]
use crate::core::Whitelist;
use crate::core::base64::base64_encode;
pub use crate::core::exporter::CarvedSpecimen;
#[cfg(windows)]
use crate::core::process_enum::enumerate_pids;
use crate::core::sha256::sha256_hex;

/// Maximum size of a single carved payload specimen (8 MB).
#[allow(dead_code)]
pub const CARVE_MAX_BYTES: usize = 8 * 1024 * 1024;

/// Maximum total carved payload size across all specimens (32 MB).
#[allow(dead_code)]
pub const CARVE_TOTAL_MAX: usize = 32 * 1024 * 1024;

/// Maximum number of specimens to carve in a single sweep session.
#[allow(dead_code)]
pub const CARVE_MAX_SPECIMENS: usize = 32;

/// Carves unbacked in-memory PE payloads, reflective DLLs, and RWX shellcode buffers.
///
/// On Windows, queries running processes and extracts unbacked executable memory.
/// On non-Windows platforms (or cross-compilation targets), returns an empty vector.
pub fn carve_windows_specimens() -> Vec<CarvedSpecimen> {
    #[cfg(windows)]
    unsafe {
        perform_carve()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// Windows implementation: scans processes and extracts unbacked executable memory.
#[cfg(windows)]
unsafe fn perform_carve() -> Vec<CarvedSpecimen> {
    let mut specimens = Vec::new();
    let mut total_bytes: usize = 0;

    let pids = match unsafe { enumerate_pids() } {
        Ok(proc_snapshot) => proc_snapshot.pids,
        Err(_) => return Vec::new(),
    };

    for pid in pids {
        if pid <= 4 {
            continue; // Skip System Idle (0) and System (4)
        }
        if total_bytes >= CARVE_TOTAL_MAX || specimens.len() >= CARVE_MAX_SPECIMENS {
            break;
        }

        let handle =
            match unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) } {
                Ok(h) => h,
                Err(_) => continue,
            };

        let image_path = unsafe { get_process_image_name(handle) };
        if Whitelist::is_jit_process(&image_path) {
            let _ = unsafe { CloseHandle(handle) };
            continue;
        }

        let file_name = std::path::Path::new(&image_path)
            .file_name()
            .map(|f| f.to_string_lossy().to_string())
            .unwrap_or_else(|| format!("pid_{pid}"));

        unsafe {
            carve_process_memory(handle, pid, &file_name, &mut specimens, &mut total_bytes);
            let _ = CloseHandle(handle);
        }
    }

    specimens
}

/// Inspects virtual memory regions of a target process and carves detected specimens.
#[cfg(windows)]
unsafe fn carve_process_memory(
    handle: HANDLE,
    pid: u32,
    file_name: &str,
    specimens: &mut Vec<CarvedSpecimen>,
    total_bytes: &mut usize,
) {
    let mut address: *const c_void = std::ptr::null();
    let mut mem_info = MEMORY_BASIC_INFORMATION::default();

    while unsafe {
        VirtualQueryEx(
            handle,
            Some(address),
            &mut mem_info,
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        ) != 0
    } {
        if *total_bytes >= CARVE_TOTAL_MAX || specimens.len() >= CARVE_MAX_SPECIMENS {
            break;
        }

        let is_unbacked_executable = mem_info.State == MEM_COMMIT
            && mem_info.Type == MEM_PRIVATE
            && (mem_info.Protect == PAGE_EXECUTE_READWRITE
                || mem_info.Protect == PAGE_EXECUTE_READ
                || mem_info.Protect == PAGE_EXECUTE);

        if is_unbacked_executable && mem_info.RegionSize > 0 {
            let base_addr = mem_info.BaseAddress as usize;
            let region_size = mem_info.RegionSize;
            let remaining_budget = CARVE_TOTAL_MAX.saturating_sub(*total_bytes);
            let max_read = CARVE_MAX_BYTES.min(remaining_budget);

            if max_read >= 64 {
                // Peek first 512 bytes to identify header type
                let peek_len = 512.min(region_size).min(max_read);
                if let Some(peek_buf) = read_process_memory_raw(handle, base_addr, peek_len) {
                    if is_pe_header(&peek_buf) {
                        // Injected PE image or reflective DLL!
                        let target_size = parse_pe_size_of_image(&peek_buf)
                            .unwrap_or(region_size)
                            .min(max_read);
                        let read_size = target_size.max(peek_buf.len());

                        let payload_bytes = if read_size > peek_buf.len() {
                            read_process_memory_raw(handle, base_addr, read_size)
                                .unwrap_or(peek_buf)
                        } else {
                            peek_buf
                        };

                        if !is_all_zero(&payload_bytes) {
                            let specimen = build_specimen_from_bytes(
                                pid,
                                base_addr,
                                file_name,
                                payload_bytes,
                                true, // is_pe
                            );
                            *total_bytes += specimen.size_bytes;
                            specimens.push(specimen);
                        }
                    } else if mem_info.Protect == PAGE_EXECUTE_READWRITE {
                        // Unbacked RWX shellcode buffer
                        let carve_len = region_size.min(64 * 1024).min(max_read);
                        let payload_bytes = if carve_len > peek_buf.len() {
                            read_process_memory_raw(handle, base_addr, carve_len)
                                .unwrap_or(peek_buf)
                        } else {
                            peek_buf
                        };

                        if !is_all_zero(&payload_bytes) {
                            let specimen = build_specimen_from_bytes(
                                pid,
                                base_addr,
                                file_name,
                                payload_bytes,
                                false, // is_shellcode
                            );
                            *total_bytes += specimen.size_bytes;
                            specimens.push(specimen);
                        }
                    }
                }
            }
        }

        let next_addr = (mem_info.BaseAddress as usize).saturating_add(mem_info.RegionSize);
        if mem_info.RegionSize == 0 || next_addr <= mem_info.BaseAddress as usize {
            break;
        }
        address = next_addr as *const c_void;
    }
}

/// Reads raw memory bytes from target process via `ReadProcessMemory`.
#[cfg(windows)]
fn read_process_memory_raw(handle: HANDLE, address: usize, size: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; size];
    let mut bytes_read = 0usize;

    let success = unsafe {
        ReadProcessMemory(
            handle,
            address as *const c_void,
            buf.as_mut_ptr() as *mut c_void,
            buf.len(),
            Some(&mut bytes_read),
        )
    };

    if success.is_ok() && bytes_read > 0 {
        buf.truncate(bytes_read);
        Some(buf)
    } else {
        None
    }
}

/// Retrieves the full image name of a process handle using `GetProcessImageFileNameW`.
#[cfg(windows)]
unsafe fn get_process_image_name(handle: HANDLE) -> String {
    let mut buf = [0u16; 1024];
    let len = unsafe { GetProcessImageFileNameW(handle, &mut buf) };
    if len > 0 {
        String::from_utf16_lossy(&buf[..len as usize])
    } else {
        String::new()
    }
}

/// Checks if buffer begins with DOS magic "MZ".
#[allow(dead_code)]
pub fn is_pe_header(data: &[u8]) -> bool {
    data.len() >= 64 && data[0] == b'M' && data[1] == b'Z'
}

/// Checks if byte slice is completely zeroed (unallocated or sparse page).
#[allow(dead_code)]
pub fn is_all_zero(data: &[u8]) -> bool {
    data.iter().all(|&b| b == 0)
}

/// Constructs a `CarvedSpecimen` record from raw in-memory payload bytes.
#[allow(dead_code)]
pub fn build_specimen_from_bytes(
    pid: u32,
    base_addr: usize,
    file_name: &str,
    data: Vec<u8>,
    is_pe: bool,
) -> CarvedSpecimen {
    let sha256 = sha256_hex(&data);
    let size_bytes = data.len();
    let header_len = data.len().min(128);
    let header_hex: String = data[..header_len]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let content_b64 = base64_encode(&data);

    let (elf_class, elf_type, elf_machine, entry_point) = if is_pe {
        parse_pe_header(&data)
    } else {
        (
            "shellcode".to_string(),
            "raw".to_string(),
            std::env::consts::ARCH.to_string(),
            base_addr as u64,
        )
    };

    let target = if is_pe {
        format!("Injected PE at 0x{:016x} in {}", base_addr, file_name)
    } else {
        format!(
            "RWX shellcode at 0x{:016x} ({} bytes) in {}",
            base_addr, size_bytes, file_name
        )
    };

    let source = format!("VirtualQueryEx(0x{:016x})", base_addr);

    CarvedSpecimen {
        pid,
        source,
        target,
        sha256,
        size_bytes,
        elf_class,
        elf_type,
        elf_machine,
        entry_point,
        header_hex,
        content_b64,
    }
}

/// Parses the PE header (DOS Header + NT Headers) to extract classification metadata.
///
/// Returns `(class, type, machine, entry_point)`:
/// - `class`: `"PE32"`, `"PE32+"`, or `"unknown"`
/// - `type`: `"IMAGE_FILE_DLL"`, `"IMAGE_FILE_EXECUTABLE_IMAGE"`, or `"unknown"`
/// - `machine`: `"IMAGE_FILE_MACHINE_AMD64"`, `"IMAGE_FILE_MACHINE_I386"`, etc.
/// - `entry_point`: Absolute virtual address or RVA of `AddressOfEntryPoint`.
#[allow(dead_code)]
pub fn parse_pe_header(data: &[u8]) -> (String, String, String, u64) {
    if data.len() < 64 || data[0] != b'M' || data[1] != b'Z' {
        return ("unknown".into(), "unknown".into(), "unknown".into(), 0);
    }

    // Offset 0x3C in DOS header contains e_lfanew (pointer to NT headers)
    let e_lfanew = u32::from_le_bytes(data[0x3C..0x40].try_into().unwrap_or([0; 4])) as usize;
    if e_lfanew < 64 || e_lfanew.saturating_add(24) > data.len() {
        return ("PE".into(), "unknown".into(), "unknown".into(), 0);
    }

    // Verify NT Signature: "PE\0\0"
    if &data[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return ("PE".into(), "unknown".into(), "unknown".into(), 0);
    }

    let file_header_offset = e_lfanew + 4;
    let machine_raw = u16::from_le_bytes(
        data[file_header_offset..file_header_offset + 2]
            .try_into()
            .unwrap_or([0; 2]),
    );
    let characteristics = u16::from_le_bytes(
        data[file_header_offset + 18..file_header_offset + 20]
            .try_into()
            .unwrap_or([0; 2]),
    );

    let is_dll = (characteristics & 0x2000) != 0;
    let type_str = if is_dll {
        "IMAGE_FILE_DLL"
    } else {
        "IMAGE_FILE_EXECUTABLE_IMAGE"
    };

    let machine_str = match machine_raw {
        0x014c => "IMAGE_FILE_MACHINE_I386".to_string(),
        0x8664 => "IMAGE_FILE_MACHINE_AMD64".to_string(),
        0xaa64 => "IMAGE_FILE_MACHINE_ARM64".to_string(),
        0x0200 => "IMAGE_FILE_MACHINE_IA64".to_string(),
        m => format!("IMAGE_FILE_MACHINE_{:#06x}", m),
    };

    let optional_header_offset = file_header_offset + 20;
    if optional_header_offset + 2 > data.len() {
        return ("PE".into(), type_str.into(), machine_str, 0);
    }

    let opt_magic = u16::from_le_bytes(
        data[optional_header_offset..optional_header_offset + 2]
            .try_into()
            .unwrap_or([0; 2]),
    );

    let class_str = match opt_magic {
        0x010b => "PE32".to_string(),
        0x020b => "PE32+".to_string(),
        _ => "PE".to_string(),
    };

    let entry_point = if optional_header_offset + 20 <= data.len() {
        u32::from_le_bytes(
            data[optional_header_offset + 16..optional_header_offset + 20]
                .try_into()
                .unwrap_or([0; 4]),
        ) as u64
    } else {
        0
    };

    (class_str, type_str.to_string(), machine_str, entry_point)
}

/// Parses the `SizeOfImage` field from the PE Optional Header.
///
/// In both PE32 and PE32+, `SizeOfImage` is located at offset 56 from the start
/// of the Optional Header (`e_lfanew + 24 + 56 = e_lfanew + 80`).
#[allow(dead_code)]
pub fn parse_pe_size_of_image(data: &[u8]) -> Option<usize> {
    if data.len() < 64 || data[0] != b'M' || data[1] != b'Z' {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(data[0x3C..0x40].try_into().ok()?) as usize;
    if e_lfanew < 64 || e_lfanew.saturating_add(84) > data.len() {
        return None;
    }
    if &data[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }

    let size_of_image = u32::from_le_bytes(data[e_lfanew + 80..e_lfanew + 84].try_into().ok()?);
    if size_of_image > 0 && (size_of_image as usize) <= CARVE_MAX_BYTES {
        Some(size_of_image as usize)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Constructs a minimal valid synthetic 64-bit PE (PE32+) DLL header for testing.
    fn make_synthetic_pe64_dll(size_of_image: u32, entry_point: u32) -> Vec<u8> {
        let mut pe = vec![0u8; 512];
        // DOS Header
        pe[0] = b'M';
        pe[1] = b'Z';
        // e_lfanew at 0x3C points to 0x80 (128)
        let e_lfanew = 128u32;
        pe[0x3C..0x40].copy_from_slice(&e_lfanew.to_le_bytes());

        let nt = e_lfanew as usize;
        // NT Signature: "PE\0\0"
        pe[nt..nt + 4].copy_from_slice(b"PE\0\0");

        // File Header at nt + 4
        // Machine: AMD64 (0x8664)
        pe[nt + 4..nt + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        // Characteristics at nt + 22: IMAGE_FILE_DLL (0x2000)
        pe[nt + 22..nt + 24].copy_from_slice(&0x2000u16.to_le_bytes());

        // Optional Header at nt + 24
        // Magic: PE32+ (0x020b)
        pe[nt + 24..nt + 26].copy_from_slice(&0x020bu16.to_le_bytes());
        // AddressOfEntryPoint at nt + 24 + 16 (nt + 40)
        pe[nt + 40..nt + 44].copy_from_slice(&entry_point.to_le_bytes());
        // SizeOfImage at nt + 80
        pe[nt + 80..nt + 84].copy_from_slice(&size_of_image.to_le_bytes());

        pe
    }

    /// Constructs a minimal valid synthetic 32-bit PE (PE32) EXE header for testing.
    fn make_synthetic_pe32_exe(size_of_image: u32, entry_point: u32) -> Vec<u8> {
        let mut pe = vec![0u8; 512];
        pe[0] = b'M';
        pe[1] = b'Z';
        let e_lfanew = 128u32;
        pe[0x3C..0x40].copy_from_slice(&e_lfanew.to_le_bytes());

        let nt = e_lfanew as usize;
        pe[nt..nt + 4].copy_from_slice(b"PE\0\0");
        // Machine: I386 (0x014c)
        pe[nt + 4..nt + 6].copy_from_slice(&0x014cu16.to_le_bytes());
        // Characteristics: Executable image (0x0002)
        pe[nt + 22..nt + 24].copy_from_slice(&0x0002u16.to_le_bytes());

        // Magic: PE32 (0x010b)
        pe[nt + 24..nt + 26].copy_from_slice(&0x010bu16.to_le_bytes());
        // AddressOfEntryPoint
        pe[nt + 40..nt + 44].copy_from_slice(&entry_point.to_le_bytes());
        // SizeOfImage
        pe[nt + 80..nt + 84].copy_from_slice(&size_of_image.to_le_bytes());

        pe
    }

    #[test]
    fn test_parse_pe64_dll_header() {
        let pe_data = make_synthetic_pe64_dll(0x10000, 0x1234);
        let (class, ptype, machine, entry) = parse_pe_header(&pe_data);

        assert_eq!(class, "PE32+");
        assert_eq!(ptype, "IMAGE_FILE_DLL");
        assert_eq!(machine, "IMAGE_FILE_MACHINE_AMD64");
        assert_eq!(entry, 0x1234);

        let size = parse_pe_size_of_image(&pe_data);
        assert_eq!(size, Some(0x10000));
    }

    #[test]
    fn test_parse_pe32_exe_header() {
        let pe_data = make_synthetic_pe32_exe(0x8000, 0x5678);
        let (class, ptype, machine, entry) = parse_pe_header(&pe_data);

        assert_eq!(class, "PE32");
        assert_eq!(ptype, "IMAGE_FILE_EXECUTABLE_IMAGE");
        assert_eq!(machine, "IMAGE_FILE_MACHINE_I386");
        assert_eq!(entry, 0x5678);

        let size = parse_pe_size_of_image(&pe_data);
        assert_eq!(size, Some(0x8000));
    }

    #[test]
    fn test_parse_non_pe_and_truncated() {
        let empty = b"";
        let (c, t, m, e) = parse_pe_header(empty);
        assert_eq!(c, "unknown");
        assert_eq!(t, "unknown");
        assert_eq!(m, "unknown");
        assert_eq!(e, 0);

        let non_pe = b"\x7fELF\x02\x01\x01\x00";
        let (c, _, _, _) = parse_pe_header(non_pe);
        assert_eq!(c, "unknown");

        let truncated_mz = b"MZ\x00\x00";
        let (c, _, _, _) = parse_pe_header(truncated_mz);
        assert_eq!(c, "unknown");
    }

    #[test]
    fn test_build_specimen_from_shellcode() {
        let shellcode = vec![0x90, 0x90, 0xcc, 0xc3];
        let specimen =
            build_specimen_from_bytes(1337, 0x7ffe0000, "beacon.exe", shellcode.clone(), false);

        assert_eq!(specimen.pid, 1337);
        assert_eq!(specimen.elf_class, "shellcode");
        assert_eq!(specimen.elf_type, "raw");
        assert_eq!(specimen.entry_point, 0x7ffe0000);
        assert_eq!(specimen.size_bytes, 4);
        assert!(
            specimen
                .target
                .contains("RWX shellcode at 0x000000007ffe0000")
        );
        assert!(specimen.source.contains("0x000000007ffe0000"));
        assert_eq!(specimen.header_hex, "9090ccc3");

        // Verify Base64 decode roundtrip
        let decoded =
            crate::core::base64::base64_decode(&specimen.content_b64).expect("valid base64");
        assert_eq!(decoded, shellcode);
    }

    #[test]
    fn test_build_specimen_from_pe() {
        let pe_data = make_synthetic_pe64_dll(0x4000, 0x1000);
        let specimen =
            build_specimen_from_bytes(4242, 0x180000000, "svchost.exe", pe_data.clone(), true);

        assert_eq!(specimen.pid, 4242);
        assert_eq!(specimen.elf_class, "PE32+");
        assert_eq!(specimen.elf_type, "IMAGE_FILE_DLL");
        assert_eq!(specimen.elf_machine, "IMAGE_FILE_MACHINE_AMD64");
        assert_eq!(specimen.entry_point, 0x1000);
        assert!(
            specimen
                .target
                .contains("Injected PE at 0x0000000180000000 in svchost.exe")
        );

        let decoded =
            crate::core::base64::base64_decode(&specimen.content_b64).expect("valid base64");
        assert_eq!(decoded, pe_data);
    }

    #[test]
    fn test_non_windows_carve_stub() {
        #[cfg(not(windows))]
        {
            let specimens = carve_windows_specimens();
            assert!(specimens.is_empty());
        }
    }
}
