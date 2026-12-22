//! Process lineage and unbacked execute.
//!
//! Private committed pages that are executable and not writable are a
//! different signal from RWX. A parent missing from the process snapshot is
//! recorded only when it is not PID 4 and not a same-second exit without a
//! second signal. This module does not write process memory.

#[cfg(windows)]
use std::collections::HashSet;
#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, NTSTATUS};
#[cfg(windows)]
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
#[cfg(windows)]
use windows::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, VirtualQueryEx};
#[cfg(windows)]
use windows::Win32::System::ProcessStatus::GetProcessImageFileNameW;
#[cfg(windows)]
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};
#[cfg(windows)]
use windows::core::w;

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::process_enum::{enumerate_pids, note_truncation};
#[cfg(windows)]
use crate::core::{OutriderError, Result as OutriderResult, Whitelist};
#[cfg(windows)]
use crate::integrity::driver_scout::DriverScout;
#[cfg(windows)]
use crate::memory::rwx_hunter::RwxHunter;

/// Processes opened in one sweep. The rest are named as a cap.
#[cfg(windows)]
const LINEAGE_CAP: usize = 256;

/// Findings kept in the message. The score uses the same cap.
#[cfg(any(windows, test))]
const FINDING_CAP: u32 = 32;

/// A parent younger than this, with no second signal, is not a finding.
#[cfg(any(windows, test))]
const SAME_SECOND_MS: u128 = 1000;

/// Read-only lineage and unbacked-execute scout. Weight stays under 0.8.
pub struct LineageScout;

impl LineageScout {
    /// Reads parent PIDs and private execute-without-write pages.
    ///
    /// Access denied on every process is `Error` with score 0.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("Lineage analysis failed: {e}"),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Lineage scout is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Fifteen points per finding, capped so the module cannot floor the host.
    #[cfg(any(windows, test))]
    pub(crate) fn score_lineage(findings: u32) -> u8 {
        findings.min(FINDING_CAP).saturating_mul(15).min(75) as u8
    }

    /// Private or mapped committed memory that can execute and cannot be written.
    ///
    /// `PAGE_EXECUTE_READWRITE` stays with RWX Hunter. Mapped executable memory
    /// (`MEM_MAPPED`) catches section hollowing and section-based injection without
    /// image backing (`MEM_IMAGE`).
    #[cfg(any(windows, test))]
    pub(crate) fn is_unbacked_execute(state: u32, protect: u32, mem_type: u32) -> bool {
        const COMMIT: u32 = 0x1000;
        const PRIVATE: u32 = 0x20000;
        const MAPPED: u32 = 0x40000;
        const EXECUTE: u32 = 0x10;
        const EXECUTE_READ: u32 = 0x20;
        state == COMMIT
            && (mem_type == PRIVATE || mem_type == MAPPED)
            && matches!(protect & 0xFF, EXECUTE | EXECUTE_READ)
    }

    /// A missing parent is a finding except PID 4 and a same-second exit
    /// that has no second signal.
    #[cfg(any(windows, test))]
    pub(crate) fn lineage_reason(
        parent_pid: u32,
        parent_in_snapshot: bool,
        age_ms: Option<u128>,
        second_signal: bool,
    ) -> Option<&'static str> {
        if parent_pid <= 4 || parent_in_snapshot {
            return None;
        }
        let same_second = matches!(age_ms, Some(age) if age < SAME_SECOND_MS);
        if same_second && !second_signal {
            return None;
        }
        if same_second {
            Some("Parent left in the same second")
        } else {
            Some("Parent is not in the process snapshot")
        }
    }

    /// Multi-source cross-referencing: discovers DKOM ghost processes whose
    /// threads, desktop windows, or subsystem handles exist while being unlinked from the OS process table.
    #[cfg(any(windows, test))]
    pub(crate) fn find_dkom_ghost_pids(
        known_pids: &[u32],
        thread_pids: &[u32],
        window_pids: &[u32],
        handle_pids: &[u32],
    ) -> Vec<u32> {
        let known: std::collections::HashSet<u32> = known_pids.iter().copied().collect();
        let mut ghost_set = std::collections::BTreeSet::new();

        for &pid in thread_pids {
            if pid > 4 && !known.contains(&pid) {
                ghost_set.insert(pid);
            }
        }

        for &pid in window_pids {
            if pid > 4 && !known.contains(&pid) {
                ghost_set.insert(pid);
            }
        }

        for &pid in handle_pids {
            if pid > 4 && !known.contains(&pid) {
                ghost_set.insert(pid);
            }
        }

        ghost_set.into_iter().collect()
    }

    /// Sleeping beacon triage: checks if a thread start address is located in unbacked memory
    /// (MEM_PRIVATE or MEM_MAPPED without image backing).
    #[cfg(any(windows, test))]
    pub(crate) fn is_unbacked_thread_start(state: u32, protect: u32, mem_type: u32) -> bool {
        const COMMIT: u32 = 0x1000;
        const PRIVATE: u32 = 0x20000;
        const MAPPED: u32 = 0x40000;
        const EXECUTE: u32 = 0x10;
        const EXECUTE_READ: u32 = 0x20;
        const EXECUTE_READWRITE: u32 = 0x40;
        const EXECUTE_WRITECOPY: u32 = 0x80;

        let is_executable =
            (protect & (EXECUTE | EXECUTE_READ | EXECUTE_READWRITE | EXECUTE_WRITECOPY)) != 0;
        state == COMMIT && (mem_type == PRIVATE || mem_type == MAPPED) && is_executable
    }

    /// Call-stack spoofing triage: identifies return addresses on thread stack pointing
    /// directly to unbacked executable memory regions (common in reflective loaders and sleeping beacons).
    #[cfg(any(windows, test))]
    pub(crate) fn is_spoofed_stack_frame(ret_addr: usize, is_unbacked_mem: bool) -> bool {
        if ret_addr < 0x10000 {
            return false;
        }
        is_unbacked_mem
    }
}

#[cfg(windows)]
#[repr(C)]
struct ClientId {
    unique_process: usize,
    unique_thread: usize,
}

#[cfg(windows)]
#[repr(C)]
struct ThreadBasicInformation {
    exit_status: NTSTATUS,
    teb_base_address: *mut c_void,
    client_id: ClientId,
    affinity_mask: usize,
    priority: i32,
    base_priority: i32,
}

#[cfg(windows)]
#[repr(C)]
struct NtTib {
    exception_list: *mut c_void,
    stack_base: *mut c_void,
    stack_limit: *mut c_void,
}

#[cfg(windows)]
type NtQueryInformationThreadFn = unsafe extern "system" fn(
    thread_handle: HANDLE,
    thread_information_class: u32,
    thread_information: *mut c_void,
    thread_information_length: u32,
    return_length: *mut u32,
) -> NTSTATUS;

#[cfg(windows)]
#[repr(C)]
struct ProcessBasicInformation {
    exit_status: NTSTATUS,
    peb_base_address: *mut c_void,
    affinity_mask: usize,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

#[cfg(windows)]
type NtQueryInformationProcessFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_information_class: i32,
    process_information: *mut c_void,
    process_information_length: u32,
    return_length: *mut u32,
) -> NTSTATUS;

/// Parent PID plus private executable pages that are not writable.
///
/// Opens each process for query and read, then closes it. Does not write
/// process memory. PID 0 through 4 are skipped.
#[cfg(windows)]
unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
    let processes = unsafe { enumerate_pids()? };
    let alive: HashSet<u32> = processes.pids.iter().copied().collect();
    let query = unsafe { nt_query()? };

    let mut findings = Vec::new();
    let mut total_findings = 0u32;
    let mut read_ok = 0u32;
    let mut denied = 0u32;
    let mut examined = 0usize;
    let mut capped = false;

    // Multi-source DKOM cross-referencing: match thread owner PIDs, window PIDs, and subsystem handles
    let (thread_pids, thread_entries) = unsafe { collect_thread_entries() };
    let window_pids = unsafe { collect_window_pids() };
    let handle_pids = unsafe { collect_subsystem_handle_pids(&processes.pids) };
    let dkom_ghosts = LineageScout::find_dkom_ghost_pids(
        &processes.pids,
        &thread_pids,
        &window_pids,
        &handle_pids,
    );
    let query_thread_fn = unsafe { nt_query_thread().ok() };

    for ghost_pid in &dkom_ghosts {
        total_findings = total_findings.saturating_add(2);
        push_finding(
            &mut findings,
            format!(
                "CRITICAL: DKOM Process Hiding Detected [PID {ghost_pid}] (unlinked from process table)"
            ),
        );
    }

    let self_pid = std::process::id();

    for pid in &processes.pids {
        let pid = *pid;
        if pid <= 4 || pid == self_pid {
            continue;
        }
        if examined >= LINEAGE_CAP {
            capped = true;
            break;
        }
        examined += 1;

        let handle =
            match unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) } {
                Ok(handle) => handle,
                Err(_) => {
                    denied += 1;
                    continue;
                }
            };
        read_ok += 1;
        let win32_path = unsafe { RwxHunter::get_win32_image_path(handle) };
        let image = win32_path
            .clone()
            .unwrap_or_else(|| unsafe { image_name(handle) });
        let file_name = image.rsplit(['\\', '/']).next().unwrap_or(&image);
        let jit = Whitelist::is_jit_process(&image)
            || unsafe { RwxHunter::has_jit_runtime_module(pid, file_name, &image) };
        let (regions, bytes) = if jit {
            (0u32, 0u64)
        } else {
            unsafe { walk_unbacked(handle) }
        };
        // Skip small W^X/mapped JIT caches in signed non-LOLBin desktop/system apps
        // (e.g. XAML SystemApps, Electron, Qt, self-contained .NET apps).
        let signed_non_lolbin = !RwxHunter::is_scripting_lolbin(file_name)
            && win32_path.as_deref().is_some_and(DriverScout::is_signed_pe);
        let unbacked = regions > 0 && !(jit || signed_non_lolbin);
        if unbacked {
            total_findings = total_findings.saturating_add(1);
            push_finding(
                &mut findings,
                format!("pid {pid} {file_name} unbacked RX ({regions} regions, {bytes} bytes)"),
            );
        }
        let mut stack_anomalous = false;
        if !jit
            && !signed_non_lolbin
            && let Some(query_thread) = query_thread_fn
        {
            let proc_threads: Vec<u32> = thread_entries
                .iter()
                .filter(|(owner, _)| *owner == pid)
                .map(|(_, tid)| *tid)
                .take(8)
                .collect();

            for tid in proc_threads {
                if let Some(anomaly) = unsafe { audit_thread_call_stack(query_thread, handle, tid) }
                {
                    stack_anomalous = true;
                    total_findings = total_findings.saturating_add(1);
                    push_finding(&mut findings, format!("pid {pid} {file_name} {anomaly}"));
                    break;
                }
            }
        }
        let benign_exited_launcher = file_name.eq_ignore_ascii_case("explorer.exe")
            || (!unbacked
                && !stack_anomalous
                && (Whitelist::is_trusted_app_path(&image) || signed_non_lolbin));
        if !benign_exited_launcher && let Some(parent) = unsafe { parent_pid(query, handle) } {
            let age = unsafe { process_age_ms(handle) };
            if let Some(reason) =
                LineageScout::lineage_reason(parent, alive.contains(&parent), age, unbacked)
            {
                total_findings = total_findings.saturating_add(1);
                push_finding(
                    &mut findings,
                    format!("pid {pid} {file_name} parent {parent} [{reason}]"),
                );
            }
        }
        let _ = unsafe { CloseHandle(handle) };
    }

    if read_ok == 0 {
        if denied > 0 {
            return Err(OutriderError::AccessDenied);
        }
        return Err(OutriderError::Internal(
            "Lineage walk read no processes".into(),
        ));
    }

    let score = LineageScout::score_lineage(total_findings);
    let mut parts = Vec::new();
    if findings.is_empty() {
        parts.push(format!(
            "Checked {read_ok} processes. No unbacked execute and no orphaned parents."
        ));
    } else {
        parts.push(format!(
            "Found {total_findings} lineage or unbacked items: {}.",
            findings.join(" | ")
        ));
        if total_findings > findings.len() as u32 {
            parts.push(format!("Findings capped at {FINDING_CAP}."));
        }
    }
    if denied > 0 {
        parts.push(format!("Skipped {denied} processes (access denied)."));
    }
    if capped {
        parts.push(format!("Lineage walk capped at {LINEAGE_CAP}."));
    }
    Ok((
        note_truncation(&parts.join(" "), processes.truncated),
        score,
    ))
}

#[cfg(windows)]
fn push_finding(findings: &mut Vec<String>, line: String) {
    if findings.len() as u32 >= FINDING_CAP {
        return;
    }
    findings.push(line);
}

/// `NtQueryInformationProcess` from the already loaded `ntdll`. Does not write it.
#[cfg(windows)]
unsafe fn nt_query() -> OutriderResult<NtQueryInformationProcessFn> {
    let ntdll = unsafe {
        GetModuleHandleW(w!("ntdll.dll"))
            .map_err(|_| OutriderError::Internal("ntdll not found".into()))?
    };
    let nt_query_ptr = unsafe {
        GetProcAddress(ntdll, windows::core::s!("NtQueryInformationProcess"))
            .ok_or_else(|| OutriderError::Internal("NtQueryInformationProcess not found".into()))?
    };
    Ok(unsafe {
        std::mem::transmute::<unsafe extern "system" fn() -> isize, NtQueryInformationProcessFn>(
            nt_query_ptr,
        )
    })
}

/// Inherited-from PID via process information class 0. `None` when the query fails.
#[cfg(windows)]
unsafe fn parent_pid(query: NtQueryInformationProcessFn, handle: HANDLE) -> Option<u32> {
    let mut info = ProcessBasicInformation {
        exit_status: NTSTATUS(0),
        peb_base_address: std::ptr::null_mut(),
        affinity_mask: 0,
        base_priority: 0,
        unique_process_id: 0,
        inherited_from_unique_process_id: 0,
    };
    let mut returned = 0u32;
    let status = unsafe {
        query(
            handle,
            0,
            &mut info as *mut _ as *mut c_void,
            std::mem::size_of::<ProcessBasicInformation>() as u32,
            &mut returned,
        )
    };
    if status.is_err() {
        return None;
    }
    u32::try_from(info.inherited_from_unique_process_id).ok()
}

/// Age in milliseconds from `GetProcessTimes` creation time. `None` on failure.
#[cfg(windows)]
unsafe fn process_age_ms(handle: HANDLE) -> Option<u128> {
    let mut creation = FILETIME::default();
    let mut exit_time = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    if unsafe {
        GetProcessTimes(
            handle,
            &mut creation,
            &mut exit_time,
            &mut kernel,
            &mut user,
        )
    }
    .is_err()
    {
        return None;
    }
    let ticks = ((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64;
    let created_100ns = ticks.saturating_sub(116_444_736_000_000_000);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    let now_100ns = now.as_nanos() / 100;
    let age_100ns = now_100ns.saturating_sub(u128::from(created_100ns));
    Some(age_100ns / 10_000)
}

/// Counts private execute-without-write regions via `VirtualQueryEx`. Read-only.
#[cfg(windows)]
unsafe fn walk_unbacked(handle: HANDLE) -> (u32, u64) {
    let mut regions = 0u32;
    let mut total_bytes = 0u64;
    let mut address: *const c_void = std::ptr::null();
    let mut info = MEMORY_BASIC_INFORMATION::default();
    while unsafe {
        VirtualQueryEx(
            handle,
            Some(address),
            &mut info,
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        ) != 0
    } {
        if LineageScout::is_unbacked_execute(info.State.0, info.Protect.0, info.Type.0) {
            regions = regions.saturating_add(1);
            total_bytes = total_bytes.saturating_add(info.RegionSize as u64);
        }
        let next = (info.BaseAddress as usize).saturating_add(info.RegionSize);
        address = next as *const c_void;
        if address.is_null() {
            break;
        }
    }
    (regions, total_bytes)
}

/// Image path from `GetProcessImageFileNameW`, or `Unknown`.
#[cfg(windows)]
unsafe fn image_name(handle: HANDLE) -> String {
    let mut buffer = [0u16; 260];
    let size = unsafe { GetProcessImageFileNameW(handle, &mut buffer) };
    if size > 0 {
        String::from_utf16_lossy(&buffer[..size as usize])
    } else {
        "Unknown".to_string()
    }
}

/// Enumerates all active thread owner PIDs and entries via Toolhelp32 snapshot.
#[cfg(windows)]
unsafe fn collect_thread_entries() -> (Vec<u32>, Vec<(u32, u32)>) {
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };

    let mut pids = Vec::new();
    let mut entries = Vec::new();
    let snapshot = match unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) } {
        Ok(handle) => handle,
        Err(_) => return (pids, entries),
    };

    let mut entry = THREADENTRY32 {
        dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };

    if unsafe { Thread32First(snapshot, &mut entry) }.is_ok() {
        loop {
            if entry.th32OwnerProcessID > 4 {
                pids.push(entry.th32OwnerProcessID);
                entries.push((entry.th32OwnerProcessID, entry.th32ThreadID));
            }
            if unsafe { Thread32Next(snapshot, &mut entry) }.is_err() {
                break;
            }
        }
    }

    let _ = unsafe { CloseHandle(snapshot) };
    (pids, entries)
}

#[cfg(windows)]
unsafe fn nt_query_thread() -> OutriderResult<NtQueryInformationThreadFn> {
    let ntdll = unsafe {
        GetModuleHandleW(w!("ntdll.dll"))
            .map_err(|_| OutriderError::Internal("ntdll not found".into()))?
    };
    let nt_ptr = unsafe {
        GetProcAddress(ntdll, windows::core::s!("NtQueryInformationThread"))
            .ok_or_else(|| OutriderError::Internal("NtQueryInformationThread not found".into()))?
    };
    Ok(unsafe {
        std::mem::transmute::<unsafe extern "system" fn() -> isize, NtQueryInformationThreadFn>(
            nt_ptr,
        )
    })
}

/// Passively inspects thread start address and top stack frames for unbacked execution.
#[cfg(windows)]
unsafe fn audit_thread_call_stack(
    query_thread: NtQueryInformationThreadFn,
    process_handle: HANDLE,
    thread_id: u32,
) -> Option<String> {
    use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows::Win32::System::Threading::{OpenThread, THREAD_QUERY_INFORMATION};

    let thread_handle = unsafe { OpenThread(THREAD_QUERY_INFORMATION, false, thread_id) }.ok()?;

    // 1. Check Win32StartAddress (Class 9)
    let mut start_addr: usize = 0;
    let mut ret_len = 0u32;
    let status = unsafe {
        query_thread(
            thread_handle,
            9, // ThreadQuerySetWin32StartAddress
            &mut start_addr as *mut _ as *mut c_void,
            std::mem::size_of::<usize>() as u32,
            &mut ret_len,
        )
    };

    if status.is_ok() && start_addr > 0x10000 {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        if unsafe {
            VirtualQueryEx(
                process_handle,
                Some(start_addr as *const c_void),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        } != 0
            && LineageScout::is_unbacked_thread_start(mbi.State.0, mbi.Protect.0, mbi.Type.0)
        {
            let _ = unsafe { CloseHandle(thread_handle) };
            return Some(format!(
                "thread {thread_id} start {start_addr:#x} unbacked (Reflective Beacon)"
            ));
        }
    }

    // 2. Passively read TEB to get StackBase and StackLimit
    let mut tbi = ThreadBasicInformation {
        exit_status: NTSTATUS(0),
        teb_base_address: std::ptr::null_mut(),
        client_id: ClientId {
            unique_process: 0,
            unique_thread: 0,
        },
        affinity_mask: 0,
        priority: 0,
        base_priority: 0,
    };
    let tbi_status = unsafe {
        query_thread(
            thread_handle,
            0, // ThreadBasicInformation
            &mut tbi as *mut _ as *mut c_void,
            std::mem::size_of::<ThreadBasicInformation>() as u32,
            &mut ret_len,
        )
    };

    if tbi_status.is_ok() && !tbi.teb_base_address.is_null() {
        let mut tib = NtTib {
            exception_list: std::ptr::null_mut(),
            stack_base: std::ptr::null_mut(),
            stack_limit: std::ptr::null_mut(),
        };
        if unsafe {
            ReadProcessMemory(
                process_handle,
                tbi.teb_base_address as *const c_void,
                &mut tib as *mut _ as *mut c_void,
                std::mem::size_of::<NtTib>(),
                None,
            )
            .is_ok()
        } && !tib.stack_limit.is_null()
            && !tib.stack_base.is_null()
        {
            let stack_base = tib.stack_base as usize;
            let stack_limit = tib.stack_limit as usize;
            if stack_base > stack_limit && (stack_base - stack_limit) <= 0x1000000 {
                let sample_size = (stack_base - stack_limit).min(128);
                let mut stack_buf = [0usize; 16];
                if unsafe {
                    ReadProcessMemory(
                        process_handle,
                        tib.stack_limit as *const c_void,
                        stack_buf.as_mut_ptr() as *mut c_void,
                        sample_size,
                        None,
                    )
                    .is_ok()
                } {
                    for &candidate_ptr in &stack_buf {
                        if candidate_ptr > 0x10000 {
                            let mut mbi = MEMORY_BASIC_INFORMATION::default();
                            if unsafe {
                                VirtualQueryEx(
                                    process_handle,
                                    Some(candidate_ptr as *const c_void),
                                    &mut mbi,
                                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                                )
                            } != 0
                            {
                                let is_unbacked = LineageScout::is_unbacked_execute(
                                    mbi.State.0,
                                    mbi.Protect.0,
                                    mbi.Type.0,
                                );
                                if LineageScout::is_spoofed_stack_frame(candidate_ptr, is_unbacked)
                                {
                                    let _ = unsafe { CloseHandle(thread_handle) };
                                    return Some(format!(
                                        "thread {thread_id} stack frame {candidate_ptr:#x} unbacked (Call-Stack Spoofing)"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let _ = unsafe { CloseHandle(thread_handle) };
    None
}

/// Enumerates all active desktop window owner PIDs.
#[cfg(windows)]
unsafe fn collect_window_pids() -> Vec<u32> {
    use windows::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowThreadProcessId};

    unsafe extern "system" fn enum_window_callback(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let pids = unsafe { &mut *(lparam.0 as *mut Vec<u32>) };
        let mut pid = 0u32;
        let _ = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
        if pid > 4 {
            pids.push(pid);
        }
        BOOL(1)
    }

    let mut pids = Vec::new();
    let ptr = &mut pids as *mut Vec<u32> as isize;
    let _ = unsafe { EnumWindows(Some(enum_window_callback), LPARAM(ptr)) };
    pids
}

/// Enumerates open process handle targets in critical Win32 subsystems (csrss.exe and lsass.exe)
/// to detect unlinked DKOM ghost processes.
#[cfg(windows)]
unsafe fn collect_subsystem_handle_pids(processes: &[u32]) -> Vec<u32> {
    use windows::Win32::Foundation::DuplicateHandle;
    use windows::Win32::System::Threading::{
        GetCurrentProcess, GetProcessId, OpenProcess, PROCESS_DUP_HANDLE,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut target_pids = Vec::new();
    let current_proc = unsafe { GetCurrentProcess() };

    for &pid in processes {
        if pid <= 4 {
            continue;
        }
        let handle = match unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_DUP_HANDLE,
                false,
                pid,
            )
        } {
            Ok(h) => h,
            Err(_) => continue,
        };

        let image = unsafe { image_name(handle) };
        let file_name = image.rsplit(['\\', '/']).next().unwrap_or(&image);
        if file_name.eq_ignore_ascii_case("csrss.exe")
            || file_name.eq_ignore_ascii_case("lsass.exe")
        {
            // Probe handle table entries (multiples of 4 up to 2048)
            for raw_handle in (4..=2048).step_by(4) {
                let source_handle = HANDLE(raw_handle as _);
                let mut dup_handle = HANDLE::default();
                if unsafe {
                    DuplicateHandle(
                        handle,
                        source_handle,
                        current_proc,
                        &mut dup_handle,
                        PROCESS_QUERY_LIMITED_INFORMATION.0,
                        false,
                        windows::Win32::Foundation::DUPLICATE_SAME_ACCESS,
                    )
                }
                .is_ok()
                {
                    let target_pid = unsafe { GetProcessId(dup_handle) };
                    let _ = unsafe { CloseHandle(dup_handle) };
                    if target_pid > 4 {
                        target_pids.push(target_pid);
                    }
                }
            }
        }
        let _ = unsafe { CloseHandle(handle) };
    }

    target_pids.sort_unstable();
    target_pids.dedup();
    target_pids
}

#[cfg(test)]
mod tests {
    use super::LineageScout;

    #[test]
    fn unbacked_execute_is_private_and_mapped_rx_and_not_rwx() {
        assert!(LineageScout::is_unbacked_execute(0x1000, 0x20, 0x20000));
        assert!(LineageScout::is_unbacked_execute(0x1000, 0x10, 0x20000));
        assert!(LineageScout::is_unbacked_execute(0x1000, 0x20, 0x40000));
        assert!(LineageScout::is_unbacked_execute(
            0x1000,
            0x20 | 0x100,
            0x20000
        ));
        assert!(!LineageScout::is_unbacked_execute(0x1000, 0x40, 0x20000));
        assert!(!LineageScout::is_unbacked_execute(0x1000, 0x20, 0x1000000));
        assert!(!LineageScout::is_unbacked_execute(0x2000, 0x20, 0x20000));
    }

    #[test]
    fn a_missing_parent_needs_a_second_signal_in_the_same_second() {
        assert!(LineageScout::lineage_reason(4, false, Some(60_000), false).is_none());
        assert!(LineageScout::lineage_reason(100, true, Some(60_000), true).is_none());
        assert!(LineageScout::lineage_reason(100, false, Some(200), false).is_none());
        assert_eq!(
            LineageScout::lineage_reason(100, false, Some(200), true),
            Some("Parent left in the same second")
        );
        assert_eq!(
            LineageScout::lineage_reason(100, false, Some(5_000), false),
            Some("Parent is not in the process snapshot")
        );
        assert_eq!(
            LineageScout::lineage_reason(100, false, None, false),
            Some("Parent is not in the process snapshot")
        );
        assert_eq!(LineageScout::score_lineage(1), 15);
        assert_eq!(LineageScout::score_lineage(100), 75);
        assert!(LineageScout::score_lineage(100) < 90);
    }

    #[test]
    fn the_module_weight_stays_under_the_host_floor() {
        assert_eq!(
            crate::core::sentinel_sync::sweep_weight("Lineage Scout"),
            0.7
        );
        assert!(crate::core::sentinel_sync::sweep_weight("Lineage Scout") < 0.8);
    }

    #[test]
    fn test_find_dkom_ghost_pids() {
        let known = [4, 100, 200, 300];
        // Clean snapshot: all thread, window, and handle PIDs are in known list
        let clean_threads = [100, 200, 300];
        let clean_windows = [100];
        let clean_handles = [200, 300];
        assert!(
            LineageScout::find_dkom_ghost_pids(
                &known,
                &clean_threads,
                &clean_windows,
                &clean_handles
            )
            .is_empty()
        );

        // DKOM Ghost Process (PID 666) unlinked from process table but active thread exists
        let ghost_threads = [100, 200, 666];
        assert_eq!(
            LineageScout::find_dkom_ghost_pids(
                &known,
                &ghost_threads,
                &clean_windows,
                &clean_handles
            ),
            vec![666]
        );

        // DKOM Ghost Process (PID 777) with active desktop window
        let ghost_windows = [777];
        assert_eq!(
            LineageScout::find_dkom_ghost_pids(
                &known,
                &clean_threads,
                &ghost_windows,
                &clean_handles
            ),
            vec![777]
        );

        // DKOM Ghost Process (PID 888) with active CSRSS subsystem handle
        let ghost_handles = [888];
        assert_eq!(
            LineageScout::find_dkom_ghost_pids(
                &known,
                &clean_threads,
                &clean_windows,
                &ghost_handles
            ),
            vec![888]
        );

        // System PID 0 and 4 are ignored
        let system_threads = [0, 4, 100];
        assert!(LineageScout::find_dkom_ghost_pids(&known, &system_threads, &[], &[]).is_empty());
    }

    #[test]
    fn test_is_unbacked_thread_start() {
        const COMMIT: u32 = 0x1000;
        const PRIVATE: u32 = 0x20000;
        const IMAGE: u32 = 0x1000000;
        const PAGE_EXECUTE_READ: u32 = 0x20;
        const PAGE_READONLY: u32 = 0x02;

        // Thread start in MEM_PRIVATE executable memory -> Alert
        assert!(LineageScout::is_unbacked_thread_start(
            COMMIT,
            PAGE_EXECUTE_READ,
            PRIVATE
        ));

        // Thread start in MEM_IMAGE -> Clean
        assert!(!LineageScout::is_unbacked_thread_start(
            COMMIT,
            PAGE_EXECUTE_READ,
            IMAGE
        ));

        // Non-executable memory -> Not unbacked execute
        assert!(!LineageScout::is_unbacked_thread_start(
            COMMIT,
            PAGE_READONLY,
            PRIVATE
        ));
    }

    #[test]
    fn test_is_spoofed_stack_frame() {
        // Return address in unbacked memory -> Spoofed
        assert!(LineageScout::is_spoofed_stack_frame(0x7fff_1234_0000, true));

        // Return address in backed image memory -> Clean
        assert!(!LineageScout::is_spoofed_stack_frame(
            0x7fff_1234_0000,
            false
        ));

        // Low / null pointer -> Ignored
        assert!(!LineageScout::is_spoofed_stack_frame(0x0, true));
        assert!(!LineageScout::is_spoofed_stack_frame(0x100, true));
    }
}
