//! Private pages that are writable and executable.
//!
//! Reads page protections. Does not change them. `PAGE_EXECUTE_READ` belongs
//! to Lineage Scout.

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, HANDLE};
#[cfg(windows)]
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32,
};
#[cfg(windows)]
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_PRIVATE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE, VirtualQueryEx,
};
#[cfg(windows)]
use windows::Win32::System::ProcessStatus::GetProcessImageFileNameW;
#[cfg(windows)]
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    QueryFullProcessImageNameW,
};
#[cfg(windows)]
use windows::core::PWSTR;

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::Result as OutriderResult;
#[cfg(any(windows, test))]
use crate::core::Whitelist;
#[cfg(windows)]
use crate::core::process_enum::{enumerate_pids, note_truncation};
#[cfg(windows)]
use crate::integrity::driver_scout::DriverScout;

/// The RWX Hunter forensic tool.
///
/// It identifies processes with "PAGE_EXECUTE_READWRITE" (RWX) memory regions.
/// RWX memory is a strong indicator of unpacked malware, shellcode injection,
/// or self-modifying code, as legitimate applications rarely require such permissions
/// in private committed memory.
pub struct RwxHunter;

impl RwxHunter {
    /// Sweeps all running processes for PAGE_EXECUTE_READWRITE memory anomalies.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("RWX Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "RWX analysis is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Scales with private RWX region count and total bytes.
    /// One 4 KiB region stays well under the host-score floor of 90.
    #[cfg(any(windows, test))]
    pub(crate) fn score_rwx(region_count: u32, total_bytes: u64) -> u8 {
        if region_count == 0 || total_bytes == 0 {
            return 0;
        }
        let from_regions = region_count.saturating_mul(20).min(60) as u8;
        let pages = (total_bytes / 4096).min(40) as u8;
        from_regions.saturating_add(pages).min(100)
    }

    /// True when `dll_name` belongs to a legitimate CLR/WebEngine/QML/JVM/V8/XAML JIT runtime.
    #[cfg(any(windows, test))]
    pub(crate) fn is_jit_runtime_dll(dll_name: &str) -> bool {
        let lower = dll_name.trim().to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "clr.dll"
                | "coreclr.dll"
                | "clrjit.dll"
                | "hostfxr.dll"
                | "hostpolicy.dll"
                | "mscorwks.dll"
                | "mscorjit.dll"
                | "wpfgfx_cor3.dll"
                | "wpfgfx_v0400.dll"
                | "libcef.dll"
                | "node.dll"
                | "v8.dll"
                | "nw.dll"
                | "webview2loader.dll"
                | "embeddedbrowserwebview.dll"
                | "qt5webenginecore.dll"
                | "qt6webenginecore.dll"
                | "qt5qml.dll"
                | "qt6qml.dll"
                | "jvm.dll"
                | "luajit.dll"
                | "chakra.dll"
                | "jscript9.dll"
                | "mshtml.dll"
                | "windows.ui.xaml.dll"
                | "microsoft.ui.xaml.dll"
                | "winui.dll"
        )
    }

    /// True for Windows scripting/LOLBin/system host executables that must never be JIT-exempted.
    #[cfg(any(windows, test))]
    pub(crate) fn is_scripting_lolbin(file_name: &str) -> bool {
        let lower = file_name.trim().to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "notepad.exe"
                | "svchost.exe"
                | "lsass.exe"
                | "csrss.exe"
                | "spoolsv.exe"
                | "cmd.exe"
                | "conhost.exe"
                | "rundll32.exe"
                | "regsvr32.exe"
                | "mshta.exe"
                | "cscript.exe"
                | "wscript.exe"
                | "powershell.exe"
                | "pwsh.exe"
                | "msbuild.exe"
                | "installutil.exe"
                | "regasm.exe"
                | "regsvcs.exe"
        )
    }

    /// Checks whether a non-LOLBin process loads a recognized JIT/runtime engine DLL,
    /// or whether a trusted Windows PowerShell host (`powershell.exe` / `pwsh.exe` under a
    /// trusted system/Program Files directory) loads the .NET CLR JIT runtime (`clr.dll`,
    /// `coreclr.dll`, `clrjit.dll`).
    #[cfg(windows)]
    pub(crate) unsafe fn has_jit_runtime_module(
        pid: u32,
        file_name: &str,
        image_path: &str,
    ) -> bool {
        let is_trusted_ps_host = Self::is_trusted_powershell_host(file_name, image_path);
        if Self::is_scripting_lolbin(file_name) && !is_trusted_ps_host {
            return false;
        }
        let Ok(snapshot) =
            (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) })
        else {
            return false;
        };
        let mut entry = MODULEENTRY32W {
            dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };
        let mut found = false;
        if unsafe { Module32FirstW(snapshot, &mut entry) }.is_ok() {
            loop {
                let len = entry
                    .szModule
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szModule.len());
                let dll = String::from_utf16_lossy(&entry.szModule[..len]);
                let matches = if is_trusted_ps_host {
                    matches!(
                        dll.trim().to_ascii_lowercase().as_str(),
                        "clr.dll" | "coreclr.dll" | "clrjit.dll"
                    )
                } else {
                    Self::is_jit_runtime_dll(&dll)
                };
                if matches {
                    found = true;
                    break;
                }
                if unsafe { Module32NextW(snapshot, &mut entry) }.is_err() {
                    break;
                }
            }
        }
        let _ = unsafe { CloseHandle(snapshot) };
        found
    }

    #[cfg(any(windows, test))]
    pub(crate) fn is_trusted_powershell_host(file_name: &str, image_path: &str) -> bool {
        let lower = file_name.trim().to_ascii_lowercase();
        matches!(lower.as_str(), "powershell.exe" | "pwsh.exe")
            && Whitelist::is_trusted_app_path(image_path)
    }

    #[cfg(windows)]
    pub(crate) unsafe fn get_win32_image_path(handle: HANDLE) -> Option<String> {
        let mut buf = vec![0u16; 512];
        let mut size = buf.len() as u32;
        if unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut size,
            )
        }
        .is_ok()
            && size > 0
        {
            Some(String::from_utf16_lossy(&buf[..size as usize]))
        } else {
            None
        }
    }

    /// Walks private RWX regions in processes other than PID 0 through 4.
    ///
    /// Opens each process for query, reads `VirtualQueryEx` output, and closes
    /// the handle. Does not change page protection.
    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let mut rwx_detections = Vec::new();
        let mut total_scanned = 0;

        // Grow the process list when the first buffer is full, and say so at the cap.
        let processes = unsafe { enumerate_pids()? };
        let self_pid = std::process::id();

        for pid in processes.pids {
            if pid <= 4 || pid == self_pid {
                continue;
            } // Skip System Idle, System, and self.

            // Open with minimal rights required for memory interrogation.
            if let Ok(handle) =
                unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) }
            {
                total_scanned += 1;

                // Full image path. The JIT check uses the final path component.
                let win32_path = unsafe { Self::get_win32_image_path(handle) };
                let image_path = win32_path
                    .clone()
                    .unwrap_or_else(|| unsafe { Self::get_process_name(handle) });
                let file_name = image_path.rsplit(['\\', '/']).next().unwrap_or(&image_path);

                if !Whitelist::is_jit_process(&image_path) {
                    // Walk the virtual memory address space of the process.
                    let (regions, total_bytes) = unsafe { Self::walk_memory(handle) };

                    if regions > 0 {
                        let skip_jit =
                            unsafe { Self::has_jit_runtime_module(pid, file_name, &image_path) };
                        let skip_signed_thunk = !skip_jit
                            && !Self::is_scripting_lolbin(file_name)
                            && regions <= 16
                            && total_bytes <= 256 * 1024
                            && win32_path.as_deref().is_some_and(DriverScout::is_signed_pe);

                        if !skip_jit && !skip_signed_thunk {
                            rwx_detections.push((
                                regions,
                                total_bytes,
                                format!(
                                    "pid {} {} ({} regions, {} bytes)",
                                    pid, file_name, regions, total_bytes
                                ),
                            ));
                        }
                    }
                }
                let _ = unsafe { CloseHandle(handle) };
            }
        }

        if rwx_detections.is_empty() {
            Ok((
                note_truncation(
                    &format!("Clean. Scanned {total_scanned} processes with no RWX anomalies."),
                    processes.truncated,
                ),
                0,
            ))
        } else {
            let score = rwx_detections
                .iter()
                .map(|(count, bytes, _)| Self::score_rwx(*count, *bytes))
                .max()
                .unwrap_or(0);
            let detail: Vec<&str> = rwx_detections
                .iter()
                .map(|(_, _, text)| text.as_str())
                .collect();
            Ok((
                note_truncation(
                    &format!("Found private RWX memory in: {}", detail.join(" | ")),
                    processes.truncated,
                ),
                score,
            ))
        }
    }

    /// Iteratively queries memory regions focusing on Private Committed memory.
    /// Returns the region count and the sum of those region sizes.
    #[cfg(windows)]
    unsafe fn walk_memory(process_handle: HANDLE) -> (u32, u64) {
        let mut rwx_pages = 0;
        let mut total_bytes = 0u64;
        let mut address: *const c_void = std::ptr::null();
        let mut mem_info = MEMORY_BASIC_INFORMATION::default();

        // Continue walking until we reach the end of the address space.
        while unsafe {
            VirtualQueryEx(
                process_handle,
                Some(address),
                &mut mem_info,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            ) != 0
        } {
            // Focus: MEM_COMMIT (active) AND PAGE_EXECUTE_READWRITE AND MEM_PRIVATE.
            // MEM_PRIVATE is key: shared memory (e.g., DLLs) might legitimately have
            // executable code, but private heap/stack memory should not be writable AND executable.
            if mem_info.State == MEM_COMMIT
                && mem_info.Protect == PAGE_EXECUTE_READWRITE
                && mem_info.Type == MEM_PRIVATE
            {
                rwx_pages += 1;
                total_bytes = total_bytes.saturating_add(mem_info.RegionSize as u64);
            }

            // Move to the next memory region.
            let next_addr = (mem_info.BaseAddress as usize).saturating_add(mem_info.RegionSize);
            address = next_addr as *const c_void;

            if address.is_null() {
                break;
            }
        }
        (rwx_pages, total_bytes)
    }

    /// Resolves the full image path for a process handle.
    #[cfg(windows)]
    unsafe fn get_process_name(h_process: HANDLE) -> String {
        let mut buffer = [0u16; 260];
        let size = unsafe { GetProcessImageFileNameW(h_process, &mut buffer) };
        if size > 0 {
            String::from_utf16_lossy(&buffer[..size as usize])
        } else {
            "Unknown".to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RwxHunter;

    #[test]
    fn one_page_does_not_reach_the_host_floor() {
        assert_eq!(RwxHunter::score_rwx(1, 4096), 21);
        assert!(RwxHunter::score_rwx(1, 4096) < 90);
    }

    #[test]
    fn many_large_regions_can_reach_the_floor() {
        assert_eq!(RwxHunter::score_rwx(4, 40 * 4096), 100);
    }

    #[test]
    fn empty_rwx_is_zero() {
        assert_eq!(RwxHunter::score_rwx(0, 4096), 0);
        assert_eq!(RwxHunter::score_rwx(2, 0), 0);
    }

    #[test]
    fn jit_runtime_dlls_and_scripting_lolbins_are_classified() {
        assert!(RwxHunter::is_jit_runtime_dll("coreclr.dll"));
        assert!(RwxHunter::is_jit_runtime_dll("Qt5WebEngineCore.dll"));
        assert!(RwxHunter::is_jit_runtime_dll("libcef.dll"));
        assert!(!RwxHunter::is_jit_runtime_dll("kernel32.dll"));

        assert!(RwxHunter::is_scripting_lolbin("powershell.exe"));
        assert!(RwxHunter::is_scripting_lolbin("notepad.exe"));
        assert!(!RwxHunter::is_scripting_lolbin("ProtonVPN.Client.exe"));
        assert!(!RwxHunter::is_scripting_lolbin("Viber.exe"));

        assert!(RwxHunter::is_trusted_powershell_host(
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        ));
        assert!(!RwxHunter::is_trusted_powershell_host(
            "powershell.exe",
            r"C:\Users\Public\powershell.exe"
        ));
    }
}
