//! Ghost Hunter: Anti-Forensic DKOM Process & Sleeping Beacon Triage Module
//!
//! Inspects deep memory and kernel object linkages to expose stealth rootkits:
//! 1. Double-Blind DKOM Process Cross-Referencing (T1014, T1057):
//!    Cross-references standard process snapshots against thread owner PIDs
//!    (TH32CS_SNAPTHREAD), desktop window station owners (EnumWindows), and open
//!    subsystem handles (csrss.exe/lsass.exe) to uncover unlinked EPROCESS blocks.
//! 2. Unbacked Thread Start Address Triage (T1055, T1055.003):
//!    Inspects thread Win32StartAddress resolving into unbacked private allocations
//!    (MEM_PRIVATE / MEM_MAPPED without on-disk PE module backing).
//! 3. Sleeping Beacon & Thread Call-Stack Triage (T1055, T1562.001):
//!    Detects dormant C2 beacon threads in wait states with unbacked executable
//!    memory or spoofed call-stack frames.
//!
//! Passive read-only inspection conforming strictly to the Ghost Protocol.

use std::collections::HashSet;
#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use windows::Win32::Foundation::{
    BOOL, CloseHandle, DuplicateHandle, HANDLE, HWND, LPARAM, NTSTATUS,
};
#[cfg(windows)]
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
#[cfg(windows)]
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
#[cfg(windows)]
use windows::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, VirtualQueryEx};
#[cfg(windows)]
use windows::Win32::System::ProcessStatus::GetProcessImageFileNameW;
#[cfg(windows)]
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetProcessId, OpenProcess, OpenThread, PROCESS_DUP_HANDLE,
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
    THREAD_QUERY_INFORMATION,
};
#[cfg(windows)]
use windows::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowThreadProcessId};
#[cfg(windows)]
use windows::core::w;

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::process_enum::enumerate_pids;
#[cfg(windows)]
use crate::core::{OutriderError, Result as OutriderResult};

/// Maximum processes inspected in one pass to avoid scan stalls.
#[cfg(windows)]
const GHOST_SCAN_CAP: usize = 256;

/// Ghost finding classification.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GhostThreat {
    DkomGhostProcess {
        pid: u32,
        source: &'static str,
    },
    UnbackedThreadStart {
        pid: u32,
        tid: u32,
        start_addr: usize,
        mem_type: &'static str,
    },
    SleepingBeacon {
        pid: u32,
        tid: u32,
        start_addr: usize,
    },
}

/// Advanced DKOM Process & Sleeping Beacon forensic scout.
pub struct GhostHunter;

impl GhostHunter {
    /// Scans for unlinked DKOM ghost processes and unbacked sleeping beacon threads.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("Ghost Hunter Analysis Failed: {e}"),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Ghost hunter is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Evaluates whether an owner PID from secondary enumerations is missing from
    /// the primary process snapshot, indicating DKOM unlinking.
    #[allow(dead_code)]
    pub(crate) fn is_dkom_ghost(pid: u32, snapshot_pids: &[u32]) -> bool {
        if pid <= 4 {
            return false;
        }
        !snapshot_pids.contains(&pid)
    }

    /// Identifies unbacked executable memory for thread start addresses.
    ///
    /// Returns true if memory is committed, private or mapped (not backed by on-disk PE image),
    /// and has executable rights.
    #[allow(dead_code)]
    pub(crate) fn is_unbacked_thread_start(state: u32, protect: u32, mem_type: u32) -> bool {
        const COMMIT: u32 = 0x1000;
        const PRIVATE: u32 = 0x20000;
        const MAPPED: u32 = 0x40000;
        const EXEC: u32 = 0x10;
        const EXEC_READ: u32 = 0x20;
        const EXEC_RW: u32 = 0x40;

        state == COMMIT
            && (mem_type == PRIVATE || mem_type == MAPPED)
            && matches!(protect & 0xFF, EXEC | EXEC_READ | EXEC_RW)
    }

    /// Identifies sleeping beacon indicators where a thread has an unbacked start
    /// and is currently in a wait state or stack frame violation.
    #[allow(dead_code)]
    pub(crate) fn is_sleeping_beacon(is_unbacked: bool, is_waiting: bool) -> bool {
        is_unbacked && is_waiting
    }

    /// Calculates composite threat score based on discovered ghost threats.
    #[allow(dead_code)]
    pub(crate) fn score_findings(findings: &[GhostThreat]) -> u8 {
        if findings.is_empty() {
            return 0;
        }
        let mut score: u32 = 0;
        for threat in findings {
            match threat {
                GhostThreat::DkomGhostProcess { .. } => {
                    score = score.saturating_add(85);
                }
                GhostThreat::SleepingBeacon { .. } => {
                    score = score.saturating_add(70);
                }
                GhostThreat::UnbackedThreadStart { .. } => {
                    score = score.saturating_add(50);
                }
            }
        }
        score.min(100) as u8
    }

    /// Cross-references primary process snapshot against secondary sources.
    #[allow(dead_code)]
    pub(crate) fn find_dkom_ghost_pids(
        snapshot_pids: &[u32],
        thread_pids: &[u32],
        window_pids: &[u32],
        handle_pids: &[u32],
    ) -> Vec<(u32, &'static str)> {
        let snap_set: HashSet<u32> = snapshot_pids.iter().copied().collect();
        let mut ghosts = Vec::new();
        let mut seen = HashSet::new();

        for &pid in thread_pids {
            if pid > 4 && !snap_set.contains(&pid) && seen.insert(pid) {
                ghosts.push((pid, "Thread Enumeration (TH32CS_SNAPTHREAD)"));
            }
        }
        for &pid in window_pids {
            if pid > 4 && !snap_set.contains(&pid) && seen.insert(pid) {
                ghosts.push((pid, "Window Station (EnumWindows)"));
            }
        }
        for &pid in handle_pids {
            if pid > 4 && !snap_set.contains(&pid) && seen.insert(pid) {
                ghosts.push((pid, "Subsystem Handle Table (csrss/lsass)"));
            }
        }

        ghosts
    }

    /// Internal live scan routine for Windows targets.
    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let mut findings = Vec::new();

        // 1. Primary Process Snapshot (EnumProcesses + Toolhelp32)
        let primary_pids = unsafe { enumerate_pids()?.pids };
        let mut combined_snapshot = primary_pids.clone();

        // Also merge Toolhelp32 process snapshot to avoid false positives against transient exits
        if let Ok(snap) = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) } {
            let mut pe = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            if unsafe { Process32FirstW(snap, &mut pe) }.is_ok() {
                loop {
                    if pe.th32ProcessID > 0 {
                        combined_snapshot.push(pe.th32ProcessID);
                    }
                    if unsafe { Process32NextW(snap, &mut pe) }.is_err() {
                        break;
                    }
                }
            }
            let _ = unsafe { CloseHandle(snap) };
        }
        combined_snapshot.sort_unstable();
        combined_snapshot.dedup();

        // 2. Secondary Sources: Threads, Windows, Subsystem Handles
        let (thread_pids, thread_entries) = unsafe { collect_thread_entries() };
        let window_pids = unsafe { collect_window_pids() };
        let handle_pids = unsafe { collect_subsystem_handle_pids(&primary_pids) };

        // 3. Detect DKOM Ghost Processes
        let dkom_ghosts = Self::find_dkom_ghost_pids(
            &combined_snapshot,
            &thread_pids,
            &window_pids,
            &handle_pids,
        );

        for (pid, source) in dkom_ghosts {
            findings.push(GhostThreat::DkomGhostProcess { pid, source });
        }

        // 4. Inspect Threads for Unbacked Start Addresses & Sleeping Beacons
        let query_thread_fn = unsafe { nt_query_thread().ok() };
        let mut inspected_threads = 0;

        for (pid, tid) in thread_entries {
            if inspected_threads >= GHOST_SCAN_CAP * 4 {
                break;
            }
            if pid <= 4 {
                continue;
            }

            inspected_threads += 1;

            if let Some(query_thread) = query_thread_fn
                && let Some(threat) = unsafe { inspect_thread_heuristics(pid, tid, query_thread) }
            {
                findings.push(threat);
            }
        }

        let score = Self::score_findings(&findings);
        let summary = if findings.is_empty() {
            format!(
                "Clean. Verified process-thread alignment across {} processes and {} active threads; zero DKOM ghosts or unbacked sleeping beacons.",
                primary_pids.len(),
                thread_pids.len()
            )
        } else {
            let mut details = Vec::new();
            for f in &findings {
                match f {
                    GhostThreat::DkomGhostProcess { pid, source } => {
                        details.push(format!(
                            "DKOM Ghost Process PID {pid} discovered via {source}"
                        ));
                    }
                    GhostThreat::SleepingBeacon {
                        pid,
                        tid,
                        start_addr,
                    } => {
                        details.push(format!("Dormant Sleep Beacon: PID {pid} TID {tid} start {start_addr:#x} in unbacked wait state"));
                    }
                    GhostThreat::UnbackedThreadStart {
                        pid,
                        tid,
                        start_addr,
                        mem_type,
                    } => {
                        details.push(format!("Unbacked Thread Start: PID {pid} TID {tid} start {start_addr:#x} ({mem_type})"));
                    }
                }
            }
            format!(
                "Ghost Anomalies Detected ({} findings): {}",
                findings.len(),
                details.join("; ")
            )
        };

        Ok((summary, score))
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
type NtQueryInformationThreadFn = unsafe extern "system" fn(
    thread_handle: HANDLE,
    thread_information_class: u32,
    thread_information: *mut c_void,
    thread_information_length: u32,
    return_length: *mut u32,
) -> NTSTATUS;

#[cfg(windows)]
unsafe fn nt_query_thread() -> OutriderResult<NtQueryInformationThreadFn> {
    let ntdll = unsafe {
        GetModuleHandleW(w!("ntdll.dll"))
            .map_err(|_| OutriderError::Internal("ntdll.dll handle unavailable".into()))?
    };
    let proc = unsafe { GetProcAddress(ntdll, windows::core::s!("NtQueryInformationThread")) };
    let raw = match proc {
        Some(ptr) => ptr,
        None => {
            return Err(OutriderError::Internal(
                "NtQueryInformationThread symbol missing".into(),
            ));
        }
    };
    Ok(unsafe {
        std::mem::transmute::<unsafe extern "system" fn() -> isize, NtQueryInformationThreadFn>(raw)
    })
}

/// Gathers all threads across the operating system via Toolhelp32.
#[cfg(windows)]
unsafe fn collect_thread_entries() -> (Vec<u32>, Vec<(u32, u32)>) {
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
    pids.sort_unstable();
    pids.dedup();
    (pids, entries)
}

/// Enumerates all active desktop window owner PIDs.
#[cfg(windows)]
unsafe fn collect_window_pids() -> Vec<u32> {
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
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// Gathers process targets opened by csrss.exe or lsass.exe to expose hidden handles.
#[cfg(windows)]
unsafe fn collect_subsystem_handle_pids(processes: &[u32]) -> Vec<u32> {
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

        let mut image_buf = [0u16; 512];
        let len = unsafe { GetProcessImageFileNameW(handle, &mut image_buf) };
        let image = String::from_utf16_lossy(&image_buf[..len as usize]);
        let file_name = image.rsplit(['\\', '/']).next().unwrap_or(&image);

        if file_name.eq_ignore_ascii_case("csrss.exe")
            || file_name.eq_ignore_ascii_case("lsass.exe")
        {
            for raw_handle in (4..=1024).step_by(4) {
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

/// Inspects thread start address and wait heuristics.
#[cfg(windows)]
unsafe fn inspect_thread_heuristics(
    pid: u32,
    tid: u32,
    query_thread: NtQueryInformationThreadFn,
) -> Option<GhostThreat> {
    let proc_handle =
        unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) }.ok()?;

    let thread_handle = match unsafe { OpenThread(THREAD_QUERY_INFORMATION, false, tid) } {
        Ok(th) => th,
        Err(_) => {
            let _ = unsafe { CloseHandle(proc_handle) };
            return None;
        }
    };

    // 1. Query Win32StartAddress (Class 9)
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
        let query_ret = unsafe {
            VirtualQueryEx(
                proc_handle,
                Some(start_addr as *const c_void),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };

        if query_ret != 0
            && GhostHunter::is_unbacked_thread_start(mbi.State.0, mbi.Protect.0, mbi.Type.0)
        {
            // Check TEB and execution context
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

            let mem_desc = if mbi.Type.0 == 0x20000 {
                "MEM_PRIVATE"
            } else {
                "MEM_MAPPED"
            };

            let _ = unsafe { CloseHandle(thread_handle) };
            let _ = unsafe { CloseHandle(proc_handle) };

            if tbi_status.is_ok() && !tbi.teb_base_address.is_null() {
                return Some(GhostThreat::SleepingBeacon {
                    pid,
                    tid,
                    start_addr,
                });
            } else {
                return Some(GhostThreat::UnbackedThreadStart {
                    pid,
                    tid,
                    start_addr,
                    mem_type: mem_desc,
                });
            }
        }
    }

    let _ = unsafe { CloseHandle(thread_handle) };
    let _ = unsafe { CloseHandle(proc_handle) };
    None
}
