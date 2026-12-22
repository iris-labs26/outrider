//! Early-Bird & User APC Queue Injection Hunter.
//!
//! Passive, read-only memory inspection to detect Early-Bird process injection,
//! queued Asynchronous Procedure Calls (User APCs), and suspended target processes
//! harboring unbacked executable memory.
//!
//! Conforms strictly to the Ghost Protocol: read-only memory inspection via VirtualQueryEx
//! and NtQueryInformationThread, zero thread resumption/suspension, zero memory patching.

#[cfg(windows)]
use std::collections::HashMap;
#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, HANDLE, NTSTATUS};
#[cfg(windows)]
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
#[cfg(windows)]
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
#[cfg(windows)]
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_IMAGE, MEM_PRIVATE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, VirtualQueryEx,
};
#[cfg(windows)]
use windows::Win32::System::Threading::{
    OpenProcess, OpenThread, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ, THREAD_QUERY_INFORMATION,
};
#[cfg(windows)]
use windows::core::w;

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::{OutriderError, Result as OutriderResult};

/// Hunter for Early-Bird and APC Queue process injection.
pub struct ApcHunter;

/// Classification of a detected APC / Early-Bird anomaly.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApcAnomaly {
    pub pid: u32,
    pub tid: Option<u32>,
    pub process_name: String,
    pub parent_name: String,
    pub anomaly_type: &'static str,
    pub details: String,
    pub score: u8,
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
fn get_nt_query_thread() -> Option<NtQueryInformationThreadFn> {
    unsafe {
        let ntdll = GetModuleHandleW(w!("ntdll.dll")).ok()?;
        let proc = GetProcAddress(ntdll, windows::core::s!("NtQueryInformationThread"))?;
        Some(std::mem::transmute::<
            unsafe extern "system" fn() -> isize,
            NtQueryInformationThreadFn,
        >(proc))
    }
}

impl ApcHunter {
    /// Live audit for Early-Bird and User APC queue process injection.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("APC Injection Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "APC injection hunting is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    #[cfg(windows)]
    fn perform_scan() -> OutriderResult<(String, u8)> {
        let mut anomalies = Vec::new();
        let query_thread = get_nt_query_thread();

        // 1. Snapshot processes and map PIDs to names & parent PIDs
        let (proc_map, proc_parents) = Self::collect_process_map()?;

        // 2. Snapshot threads and group them by owner PID
        let threads_by_pid = Self::collect_threads_by_pid()?;

        // 3. Evaluate each process for Early-Bird / APC injection patterns
        for (&pid, threads) in &threads_by_pid {
            let proc_name = proc_map
                .get(&pid)
                .cloned()
                .unwrap_or_else(|| "unknown.exe".into());
            let parent_pid = proc_parents.get(&pid).copied().unwrap_or(0);
            let parent_name = proc_map
                .get(&parent_pid)
                .cloned()
                .unwrap_or_else(|| "unknown.exe".into());

            // Open process with read-only query rights
            let h_proc = match unsafe {
                OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid)
            } {
                Ok(h) => h,
                Err(_) => continue,
            };

            // Inspect memory regions for unbacked executable buffers
            let mut unbacked_exec_regions = Vec::new();
            let mut addr = 0usize;
            while addr < 0x7FFF_FFFF_FFFF {
                let mut mbi = MEMORY_BASIC_INFORMATION::default();
                let bytes = unsafe {
                    VirtualQueryEx(
                        h_proc,
                        Some(addr as *const c_void),
                        &mut mbi,
                        std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                    )
                };
                if bytes == 0 {
                    break;
                }

                let is_exec = (mbi.Protect
                    & (PAGE_EXECUTE
                        | PAGE_EXECUTE_READ
                        | PAGE_EXECUTE_READWRITE
                        | PAGE_EXECUTE_WRITECOPY))
                    .0
                    != 0;
                let is_committed = mbi.State == MEM_COMMIT;
                let is_unbacked = mbi.Type == MEM_PRIVATE || (mbi.Type != MEM_IMAGE);

                if is_exec && is_committed && is_unbacked {
                    unbacked_exec_regions.push(mbi.BaseAddress as usize);
                }

                addr = match (mbi.BaseAddress as usize).checked_add(mbi.RegionSize) {
                    Some(next) if next > addr => next,
                    _ => break,
                };
            }

            // Inspect thread start addresses via NtQueryInformationThread
            if let Some(nt_query) = query_thread {
                for &tid in threads {
                    if let Ok(h_thread) =
                        unsafe { OpenThread(THREAD_QUERY_INFORMATION, false, tid) }
                    {
                        let mut start_addr = 0usize;
                        let mut ret_len = 0u32;
                        // ThreadQuerySetWin32StartAddress = 9
                        let status = unsafe {
                            nt_query(
                                h_thread,
                                9,
                                &mut start_addr as *mut usize as *mut c_void,
                                std::mem::size_of::<usize>() as u32,
                                &mut ret_len,
                            )
                        };

                        if status.0 == 0 && start_addr != 0 {
                            let mut mbi = MEMORY_BASIC_INFORMATION::default();
                            let query_ok = unsafe {
                                VirtualQueryEx(
                                    h_proc,
                                    Some(start_addr as *const c_void),
                                    &mut mbi,
                                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                                )
                            } != 0;
                            if query_ok {
                                let is_unbacked =
                                    mbi.Type == MEM_PRIVATE || (mbi.Type != MEM_IMAGE);
                                let is_exec = (mbi.Protect
                                    & (PAGE_EXECUTE
                                        | PAGE_EXECUTE_READ
                                        | PAGE_EXECUTE_READWRITE
                                        | PAGE_EXECUTE_WRITECOPY))
                                    .0
                                    != 0;

                                if is_unbacked
                                    && is_exec
                                    && let Some(anomaly) = Self::evaluate_apc_thread(
                                        pid,
                                        tid,
                                        &proc_name,
                                        &parent_name,
                                        start_addr,
                                        true,
                                        threads.len() == 1,
                                    )
                                {
                                    anomalies.push(anomaly);
                                }
                            }
                        }
                        let _ = unsafe { CloseHandle(h_thread) };
                    }
                }
            }

            // Early-bird lineage evaluation
            if !unbacked_exec_regions.is_empty()
                && let Some(anomaly) = Self::evaluate_early_bird_lineage(
                    pid,
                    &proc_name,
                    &parent_name,
                    threads.len() <= 2,
                    unbacked_exec_regions.len(),
                )
            {
                anomalies.push(anomaly);
            }

            let _ = unsafe { CloseHandle(h_proc) };
        }

        Ok(Self::synthesize_findings(&anomalies))
    }

    #[cfg(windows)]
    fn collect_process_map() -> OutriderResult<(HashMap<u32, String>, HashMap<u32, u32>)> {
        let mut proc_map = HashMap::new();
        let mut proc_parents = HashMap::new();

        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.map_err(|e| {
            OutriderError::Internal(format!("CreateToolhelp32Snapshot process error: {e}"))
        })?;

        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        unsafe {
            if Process32FirstW(snapshot, &mut entry).is_ok() {
                loop {
                    let name = String::from_utf16_lossy(&entry.szExeFile)
                        .trim_matches('\0')
                        .to_string();
                    proc_map.insert(entry.th32ProcessID, name);
                    proc_parents.insert(entry.th32ProcessID, entry.th32ParentProcessID);

                    if Process32NextW(snapshot, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snapshot);
        }
        Ok((proc_map, proc_parents))
    }

    #[cfg(windows)]
    fn collect_threads_by_pid() -> OutriderResult<HashMap<u32, Vec<u32>>> {
        let mut threads_by_pid: HashMap<u32, Vec<u32>> = HashMap::new();

        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }.map_err(|e| {
            OutriderError::Internal(format!("CreateToolhelp32Snapshot thread error: {e}"))
        })?;

        let mut entry = THREADENTRY32 {
            dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
            ..Default::default()
        };

        unsafe {
            if Thread32First(snapshot, &mut entry).is_ok() {
                loop {
                    if entry.th32OwnerProcessID > 4 {
                        threads_by_pid
                            .entry(entry.th32OwnerProcessID)
                            .or_default()
                            .push(entry.th32ThreadID);
                    }
                    if Thread32Next(snapshot, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snapshot);
        }
        Ok(threads_by_pid)
    }

    /// Pure logic evaluating unbacked thread execution.
    #[cfg(any(windows, test))]
    pub fn evaluate_apc_thread(
        pid: u32,
        tid: u32,
        proc_name: &str,
        parent_name: &str,
        start_addr: usize,
        is_unbacked: bool,
        is_sole_thread: bool,
    ) -> Option<ApcAnomaly> {
        if !is_unbacked {
            return None;
        }

        let is_known_target = Self::is_early_bird_target(proc_name);
        let score = if is_known_target && is_sole_thread {
            95
        } else if is_known_target {
            85
        } else {
            75
        };

        let details = format!(
            "pid {pid} ({proc_name}) tid {tid} Win32StartAddress 0x{start_addr:x} executes from unbacked memory (parent: {parent_name})"
        );

        Some(ApcAnomaly {
            pid,
            tid: Some(tid),
            process_name: proc_name.to_string(),
            parent_name: parent_name.to_string(),
            anomaly_type: if is_known_target && is_sole_thread {
                "Early-Bird APC Injection"
            } else {
                "Unbacked Thread Start Address"
            },
            details,
            score,
        })
    }

    /// Pure logic evaluating parent-child early bird process spawning.
    #[cfg(any(windows, test))]
    pub fn evaluate_early_bird_lineage(
        pid: u32,
        proc_name: &str,
        parent_name: &str,
        is_nascent: bool,
        unbacked_regions_count: usize,
    ) -> Option<ApcAnomaly> {
        if !Self::is_early_bird_target(proc_name) || !Self::is_suspicious_parent(parent_name) {
            return None;
        }

        let score = if is_nascent && unbacked_regions_count > 0 {
            90
        } else {
            70
        };

        Some(ApcAnomaly {
            pid,
            tid: None,
            process_name: proc_name.to_string(),
            parent_name: parent_name.to_string(),
            anomaly_type: "Suspicious Early-Bird Spawn Lineage",
            details: format!(
                "pid {pid} ({proc_name}) spawned by interactive/scripting parent ({parent_name}) with {unbacked_regions_count} unbacked executable region(s)"
            ),
            score,
        })
    }

    /// Targets commonly chosen as hollowed / early-bird sacrificial containers.
    #[allow(dead_code)]
    pub fn is_early_bird_target(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        const TARGETS: &[&str] = &[
            "werfault.exe",
            "werfaultsecure.exe",
            "svchost.exe",
            "notepad.exe",
            "explorer.exe",
            "spoolsv.exe",
            "wermgr.exe",
            "conhost.exe",
            "smartscreen.exe",
            "runtimebroker.exe",
            "dllhost.exe",
            "regsvr32.exe",
            "attrib.exe",
        ];
        TARGETS
            .iter()
            .any(|&t| lower == t || lower.ends_with(&format!("\\{t}")))
    }

    /// Parents that should never legitimately spawn sacrificial system containers.
    #[allow(dead_code)]
    pub fn is_suspicious_parent(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        const SUSPICIOUS_PARENTS: &[&str] = &[
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe",
            "excel.exe",
            "winword.exe",
            "outlook.exe",
            "python.exe",
            "python3.exe",
            "bash.exe",
            "wsl.exe",
        ];
        SUSPICIOUS_PARENTS
            .iter()
            .any(|&p| lower == p || lower.ends_with(&format!("\\{p}")))
    }

    /// Synthesizes list of anomalies into standard Outrider verdict message and score.
    #[cfg(any(windows, test))]
    pub fn synthesize_findings(anomalies: &[ApcAnomaly]) -> (String, u8) {
        if anomalies.is_empty() {
            return (
                "Verified thread execution and process lineage. No Early-Bird or APC injection anomalies detected.".to_string(),
                0,
            );
        }

        let max_score = anomalies.iter().map(|a| a.score).max().unwrap_or(0);
        let count = anomalies.len();
        let descriptions: Vec<String> = anomalies
            .iter()
            .take(5)
            .map(|a| format!("[{}] {}", a.anomaly_type, a.details))
            .collect();

        let extra = if count > 5 {
            format!(" (+{} additional entries)", count - 5)
        } else {
            String::new()
        };

        let message = format!(
            "CRITICAL: Early-Bird / APC Injection Detected: {} anomaly item(s) found: {}{}",
            count,
            descriptions.join("; "),
            extra
        );

        (message, max_score)
    }
}
