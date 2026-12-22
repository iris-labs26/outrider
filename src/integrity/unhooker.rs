//! On-disk `ntdll` overlay.
//!
//! Not called by `run_sweep`. Rewriting the loaded `.text` section would
//! change the process this scout is measuring.

#[cfg(windows)]
use std::fs::File;
#[cfg(windows)]
use std::io::Read;
#[cfg(windows)]
use windows::Win32::Foundation::HMODULE;
#[cfg(windows)]
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
#[cfg(windows)]
use windows::Win32::System::Memory::{
    PAGE_EXECUTE_READWRITE, PAGE_PROTECTION_FLAGS, VirtualProtect,
};
#[cfg(windows)]
use windows::core::w;

/// Internal DOS Header structure for PE parsing.
#[cfg(any(windows, test))]
#[derive(Clone, Copy)]
#[repr(C)]
struct ImageDosHeader {
    e_magic: u16,
    e_cblp: u16,
    e_cp: u16,
    e_crlc: u16,
    e_cparhdr: u16,
    e_minalloc: u16,
    e_maxalloc: u16,
    e_ss: u16,
    e_sp: u16,
    e_csum: u16,
    e_ip: u16,
    e_cs: u16,
    e_lfarlc: u16,
    e_ovno: u16,
    e_res: [u16; 4],
    e_oemid: u16,
    e_oeminfo: u16,
    e_res2: [u16; 10],
    e_lfanew: i32,
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy)]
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

#[cfg(any(windows, test))]
#[derive(Clone, Copy)]
#[repr(C)]
struct ImageNtHeaders64 {
    signature: u32,
    file_header: ImageFileHeader,
    optional_header: [u8; 240], // Simplified representation of Optional Header
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy)]
#[repr(C)]
struct ImageSectionHeader {
    name: [u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
    pointer_to_relocations: u32,
    pointer_to_linenumbers: u32,
    number_of_relocations: u16,
    number_of_linenumbers: u16,
    characteristics: u32,
}

#[cfg(any(windows, test))]
use crate::core::{OutriderError, Result as OutriderResult};

/// Disk-to-memory `ntdll` overlay.
///
/// Not part of the default sweep. `main` must not call [`Unhooker::restore_ntdll`].
/// Rewriting the loaded `.text` section changes the process the scout is measuring.
#[allow(dead_code)]
pub struct Unhooker;

#[allow(dead_code)]
impl Unhooker {
    /// Overlays the on-disk `ntdll` `.text` section onto the loaded module.
    ///
    /// Retained so the routine stays reviewable. The default sweep does not call it.
    pub fn restore_ntdll() -> (String, u8) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_unhooking() {
                Ok(_) => ("Ntdll integrity restored (hooks bypassed).".to_string(), 0),
                Err(e) => (format!("Unhooking failed: {}", e), 20),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Unhooking is not supported on this platform.".to_string(),
                0,
            )
        }
    }

    /// Resolves the loaded `ntdll` and overlays its on-disk `.text`.
    ///
    /// This writes the scout's own process. `run_sweep` does not call it.
    #[cfg(windows)]
    unsafe fn perform_unhooking() -> OutriderResult<()> {
        let ntdll_name = w!("ntdll.dll");
        // Get the handle to the ntdll module already loaded in our process.
        let module_handle = unsafe {
            GetModuleHandleW(ntdll_name)
                .map_err(|_| OutriderError::Internal("Failed to get ntdll handle".to_string()))?
        };

        // Attempt to unhook the module using the standard system path.
        unsafe { Self::unhook_module(module_handle, "C:\\Windows\\System32\\ntdll.dll") }
    }

    /// Internal logic to perform the manual PE section overlay.
    #[cfg(windows)]
    unsafe fn unhook_module(module_handle: HMODULE, disk_path: &str) -> OutriderResult<()> {
        let mut file = File::open(disk_path)?;
        let mut disk_buffer = Vec::new();
        file.read_to_end(&mut disk_buffer)?;

        let (virtual_address, size, text_bytes) = Self::extract_text_section(&disk_buffer)?;
        let target_addr = (module_handle.0 as usize)
            .checked_add(virtual_address as usize)
            .ok_or_else(|| {
                OutriderError::MalformedPe("Integer overflow in target address".into())
            })? as *mut std::ffi::c_void;

        let mut old_protect = PAGE_PROTECTION_FLAGS::default();
        unsafe {
            VirtualProtect(
                target_addr,
                size as usize,
                PAGE_EXECUTE_READWRITE,
                &mut old_protect,
            )?;
            std::ptr::copy_nonoverlapping(
                text_bytes.as_ptr(),
                target_addr as *mut u8,
                size as usize,
            );
            VirtualProtect(target_addr, size as usize, old_protect, &mut old_protect)?;
        }
        Ok(())
    }

    /// Extracts the relative virtual address, virtual size, and raw bytes of the `.text` section.
    #[cfg(any(windows, test))]
    pub(crate) fn extract_text_section(disk_buffer: &[u8]) -> OutriderResult<(u32, u32, &[u8])> {
        if disk_buffer.len() < std::mem::size_of::<ImageDosHeader>() {
            return Err(OutriderError::MalformedPe(
                "File too small for DOS header".into(),
            ));
        }

        let dos_header =
            unsafe { std::ptr::read_unaligned(disk_buffer.as_ptr() as *const ImageDosHeader) };
        if dos_header.e_magic != 0x5A4D {
            // Check for "MZ" magic.
            return Err(OutriderError::MalformedPe("Invalid DOS signature".into()));
        }

        let nt_header_off = dos_header.e_lfanew;
        if nt_header_off < 0
            || (nt_header_off as usize) + std::mem::size_of::<ImageNtHeaders64>()
                > disk_buffer.len()
        {
            return Err(OutriderError::MalformedPe(
                "Invalid PE header offset".into(),
            ));
        }
        let nt_header_off = nt_header_off as usize;

        let nt_headers = unsafe {
            std::ptr::read_unaligned(
                disk_buffer.as_ptr().add(nt_header_off) as *const ImageNtHeaders64
            )
        };
        if nt_headers.signature != 0x4550 {
            // Check for "PE\0\0" signature.
            return Err(OutriderError::MalformedPe("Invalid NT signature".into()));
        }

        // 3. Locate the section headers.
        let section_header_offset = nt_header_off
            .checked_add(4)
            .and_then(|h| h.checked_add(std::mem::size_of::<ImageFileHeader>()))
            .and_then(|h| h.checked_add(nt_headers.file_header.size_of_optional_header as usize))
            .ok_or_else(|| {
                OutriderError::MalformedPe("Integer overflow in section header offset".into())
            })?;

        let num_sections = nt_headers.file_header.number_of_sections as usize;

        let total_section_headers_size = num_sections
            .checked_mul(std::mem::size_of::<ImageSectionHeader>())
            .ok_or_else(|| {
                OutriderError::MalformedPe("Integer overflow in section headers size".into())
            })?;

        if section_header_offset + total_section_headers_size > disk_buffer.len() {
            return Err(OutriderError::MalformedPe(
                "Section headers exceed file bounds".into(),
            ));
        }

        // 4. Iterate through sections to find the ".text" section.
        for i in 0..num_sections {
            let offset = section_header_offset + i * std::mem::size_of::<ImageSectionHeader>();
            let section = unsafe {
                std::ptr::read_unaligned(
                    disk_buffer.as_ptr().add(offset) as *const ImageSectionHeader
                )
            };
            let name = std::str::from_utf8(&section.name)
                .map_err(|_| OutriderError::MalformedPe("Invalid section name encoding".into()))?
                .trim_matches('\0');

            if name == ".text" {
                let size = section.virtual_size as usize;
                let raw_data_off = section.pointer_to_raw_data as usize;

                if raw_data_off
                    .checked_add(size)
                    .is_none_or(|end| end > disk_buffer.len())
                {
                    return Err(OutriderError::MalformedPe(
                        "Section data exceeds file bounds".into(),
                    ));
                }

                let text_bytes = &disk_buffer[raw_data_off..raw_data_off + size];
                return Ok((section.virtual_address, section.virtual_size, text_bytes));
            }
        }

        Err(OutriderError::MalformedPe(
            "Could not find .text section in disk image".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_pe(
        has_text: bool,
        raw_offset: usize,
        raw_size: usize,
        buf_len: usize,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; buf_len.max(512)];

        // 1. DOS Header
        let dos = ImageDosHeader {
            e_magic: 0x5A4D, // MZ
            e_cblp: 0,
            e_cp: 0,
            e_crlc: 0,
            e_cparhdr: 0,
            e_minalloc: 0,
            e_maxalloc: 0,
            e_ss: 0,
            e_sp: 0,
            e_csum: 0,
            e_ip: 0,
            e_cs: 0,
            e_lfarlc: 0,
            e_ovno: 0,
            e_res: [0; 4],
            e_oemid: 0,
            e_oeminfo: 0,
            e_res2: [0; 10],
            e_lfanew: 64, // offset 64
        };
        unsafe {
            std::ptr::copy_nonoverlapping(
                &dos as *const _ as *const u8,
                buf.as_mut_ptr(),
                std::mem::size_of::<ImageDosHeader>(),
            );
        }

        // 2. NT Headers (at offset 64)
        let file_header = ImageFileHeader {
            machine: 0x8664,
            number_of_sections: 1,
            time_date_stamp: 0,
            pointer_to_symbol_table: 0,
            number_of_symbols: 0,
            size_of_optional_header: 240,
            characteristics: 0x0022,
        };
        let nt_headers = ImageNtHeaders64 {
            signature: 0x4550, // PE\0\0
            file_header,
            optional_header: [0u8; 240],
        };
        unsafe {
            std::ptr::copy_nonoverlapping(
                &nt_headers as *const _ as *const u8,
                buf.as_mut_ptr().add(64),
                std::mem::size_of::<ImageNtHeaders64>(),
            );
        }

        // 3. Section Header at 64 + 4 + 20 + 240 = 328
        let section_offset = 64 + 4 + std::mem::size_of::<ImageFileHeader>() + 240;
        let mut name = [0u8; 8];
        if has_text {
            name[..5].copy_from_slice(b".text");
        } else {
            name[..5].copy_from_slice(b".data");
        }

        let section = ImageSectionHeader {
            name,
            virtual_size: raw_size as u32,
            virtual_address: 0x1000,
            size_of_raw_data: raw_size as u32,
            pointer_to_raw_data: raw_offset as u32,
            pointer_to_relocations: 0,
            pointer_to_linenumbers: 0,
            number_of_relocations: 0,
            number_of_linenumbers: 0,
            characteristics: 0x60000020,
        };

        unsafe {
            std::ptr::copy_nonoverlapping(
                &section as *const _ as *const u8,
                buf.as_mut_ptr().add(section_offset),
                std::mem::size_of::<ImageSectionHeader>(),
            );
        }

        // Fill raw data with marker
        if raw_offset + raw_size <= buf.len() {
            for b in &mut buf[raw_offset..raw_offset + raw_size] {
                *b = 0x90; // NOP
            }
        }

        buf
    }

    #[test]
    fn test_restore_ntdll_status() {
        let (msg, score) = Unhooker::restore_ntdll();
        #[cfg(not(windows))]
        {
            assert_eq!(score, 0);
            assert!(msg.contains("not supported"));
        }
        #[cfg(windows)]
        {
            let _ = (msg, score);
        }
    }

    #[test]
    fn test_extract_text_section_valid() {
        let buf = build_synthetic_pe(true, 400, 64, 512);
        let res = Unhooker::extract_text_section(&buf);
        assert!(res.is_ok());
        let (va, sz, bytes) = res.unwrap();
        assert_eq!(va, 0x1000);
        assert_eq!(sz, 64);
        assert_eq!(bytes.len(), 64);
        assert_eq!(bytes[0], 0x90);
    }

    #[test]
    fn test_extract_text_section_errors() {
        // 1. Too small for DOS header
        let small = vec![0u8; 10];
        assert!(
            matches!(Unhooker::extract_text_section(&small), Err(OutriderError::MalformedPe(msg)) if msg.contains("File too small"))
        );

        // 2. Invalid DOS magic
        let mut bad_magic = vec![0u8; 128];
        assert!(
            matches!(Unhooker::extract_text_section(&bad_magic), Err(OutriderError::MalformedPe(msg)) if msg.contains("Invalid DOS signature"))
        );

        // 3. Invalid PE header offset
        bad_magic[0] = 0x4D;
        bad_magic[1] = 0x5A; // "MZ"
        bad_magic[60] = 0xFF;
        bad_magic[61] = 0xFF; // lfanew = -1 or huge
        assert!(
            matches!(Unhooker::extract_text_section(&bad_magic), Err(OutriderError::MalformedPe(msg)) if msg.contains("Invalid PE header offset"))
        );

        // 4. Invalid NT signature
        let mut bad_nt = build_synthetic_pe(true, 400, 64, 512);
        bad_nt[64] = 0x00; // corrupt "PE\0\0"
        assert!(
            matches!(Unhooker::extract_text_section(&bad_nt), Err(OutriderError::MalformedPe(msg)) if msg.contains("Invalid NT signature"))
        );

        // 5. Section headers exceed bounds
        let truncated = build_synthetic_pe(true, 400, 64, 340);
        assert!(
            matches!(Unhooker::extract_text_section(&truncated[..330]), Err(OutriderError::MalformedPe(msg)) if msg.contains("Section headers exceed file bounds"))
        );

        // 6. Section data exceeds bounds
        let bad_raw = build_synthetic_pe(true, 1000, 64, 512);
        assert!(
            matches!(Unhooker::extract_text_section(&bad_raw), Err(OutriderError::MalformedPe(msg)) if msg.contains("Section data exceeds file bounds"))
        );

        // 7. No .text section
        let no_text = build_synthetic_pe(false, 400, 64, 512);
        assert!(
            matches!(Unhooker::extract_text_section(&no_text), Err(OutriderError::MalformedPe(msg)) if msg.contains("Could not find .text section"))
        );
    }
}
