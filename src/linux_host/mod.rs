//! Linux scouts. They read files and `/proc` text. They do not shell out
//! or `ptrace`.
//!
//! The `carve_memfd_specimens` function passively reads `/proc/<pid>/exe`
//! and `/proc/<pid>/fd/<n>` for fileless in-memory ELF binaries, computing
//! SHA-256 hashes and ELF header metadata for the encrypted forensic vault.
//!
//! A missing proc root is `Error` and score 0. A persistence directory that
//! is not present is `Unsupported` for that one check.

mod deep_audit;
mod persist;
pub mod quantum_scout;

pub use deep_audit::{scan_auditd, scan_kmod, scan_packet, scan_relocations};
#[cfg(test)]
#[allow(unused_imports)]
pub use deep_audit::{scan_auditd_root, scan_kmod_root, scan_packet_root, scan_relocations_root};
pub use persist::{scan_cron, scan_login, scan_modules, scan_pam, scan_preload, scan_units};
pub use quantum_scout::scan_quantum;

use std::fs;
use std::path::{Path, PathBuf};

use crate::core::sha256::sha256_hex;
use crate::core::verdict_engine::ModuleStatus;

pub(crate) const POINTS: u16 = 15;
pub(crate) const CAP: u16 = 75;
pub(crate) const MAX_FINDINGS: usize = 32;

/// Effective capabilities that can change other users' state or compromise kernel/container integrity.
/// Includes DAC_OVERRIDE (1), SETUID (7), NET_ADMIN (12), SYS_MODULE (16), SYS_PTRACE (19), SYS_ADMIN (21), and BPF (38).
const HIGH_CAPS: u64 =
    (1 << 1) | (1 << 7) | (1 << 12) | (1 << 16) | (1 << 19) | (1 << 21) | (1u64 << 38);

/// Live `/proc` scan for processes that hold a high-impact capability
/// outside the package directories.
pub fn scan_capabilities() -> (String, u8, ModuleStatus) {
    scan_capabilities_root(Path::new("/proc"))
}

/// Live `/proc` scan for anonymous writable-and-executable mappings.
pub fn scan_maps() -> (String, u8, ModuleStatus) {
    scan_maps_root(Path::new("/proc"))
}

/// Live `/proc` scan for a deleted executable or a missing parent.
pub fn scan_parents() -> (String, u8, ModuleStatus) {
    scan_parents_root(Path::new("/proc"))
}

/// Live `/proc` scan for TCP inodes with no owning process.
pub fn scan_sockets() -> (String, u8, ModuleStatus) {
    scan_sockets_root(Path::new("/proc"))
}

/// Live `/proc` scan for fileless memfd execution and anonymous memory file descriptors.
pub fn scan_memfd() -> (String, u8, ModuleStatus) {
    scan_memfd_root(Path::new("/proc"))
}

/// Live scan for pinned eBPF objects, tracepoint hooks, and active BPF file handles.
pub fn scan_ebpf() -> (String, u8, ModuleStatus) {
    scan_ebpf_root(Path::new("/"))
}

/// Live `/proc` scan for container namespace divergence and breakout vectors.
pub fn scan_breakout() -> (String, u8, ModuleStatus) {
    scan_breakout_root(Path::new("/proc"))
}

pub fn scan_capabilities_root(root: &Path) -> (String, u8, ModuleStatus) {
    let pids = match list_pids(root) {
        Ok(pids) => pids,
        Err(err) => return (err, 0, ModuleStatus::Error),
    };
    let mut findings = Vec::new();
    let mut unread = 0u32;
    for pid in pids {
        match read_to_string(&root.join(pid.to_string()).join("status")) {
            Ok(status) => {
                let exe = read_link_text(&root.join(pid.to_string()).join("exe"));
                if let Some(line) = capability_finding(pid, &status, &exe) {
                    findings.push(line);
                }
            }
            Err(_) => unread += 1,
        }
    }
    if let Some(breakout) = check_container_namespace_divergence(root) {
        findings.push(breakout);
    }
    if let Some(lockdown_alert) = audit_linux_kernel_lockdown(root) {
        findings.push(lockdown_alert);
    }
    finish("capability", findings, unread)
}

pub fn scan_maps_root(root: &Path) -> (String, u8, ModuleStatus) {
    let pids = match list_pids(root) {
        Ok(pids) => pids,
        Err(err) => return (err, 0, ModuleStatus::Error),
    };
    let mut findings = Vec::new();
    let mut unread = 0u32;
    for pid in pids {
        match read_to_string(&root.join(pid.to_string()).join("maps")) {
            Ok(text) => {
                for addr in anonymous_wx(&text) {
                    findings.push(format!("pid {pid} anonymous {addr}"));
                }
                for desc in fileless_mappings(&text) {
                    findings.push(format!("pid {pid} fileless map {desc}"));
                }
                let stat =
                    read_to_string(&root.join(pid.to_string()).join("stat")).unwrap_or_default();
                let wchan =
                    read_to_string(&root.join(pid.to_string()).join("wchan")).unwrap_or_default();
                if let Some(beacon) = detect_sleeping_fileless_beacon(&stat, &wchan, &text) {
                    findings.push(format!("pid {pid} {beacon}"));
                }
            }
            Err(_) => unread += 1,
        }
    }
    finish("map", findings, unread)
}

pub fn scan_parents_root(root: &Path) -> (String, u8, ModuleStatus) {
    let pids = match list_pids(root) {
        Ok(pids) => pids,
        Err(err) => return (err, 0, ModuleStatus::Error),
    };
    let known: std::collections::HashSet<u32> = pids.iter().copied().collect();
    let mut findings = Vec::new();
    let mut unread = 0u32;
    for pid in pids {
        if pid <= 2 {
            continue;
        }
        let dir = root.join(pid.to_string());
        let stat = match read_to_string(&dir.join("stat")) {
            Ok(text) => text,
            Err(_) => {
                unread += 1;
                continue;
            }
        };
        let exe = read_link_text(&dir.join("exe"));
        if let Some(line) = parent_finding(pid, &stat, &exe, &known) {
            findings.push(line);
        }
    }
    for hidden_tid in find_hidden_proc_tasks(&known, root) {
        findings.push(format!(
            "CRITICAL: DKOM hidden task {hidden_tid} (unlinked from proc directory)"
        ));
    }
    finish("parent", findings, unread)
}

pub fn scan_sockets_root(root: &Path) -> (String, u8, ModuleStatus) {
    if !root.exists() {
        return (
            format!("cannot read {}", root.display()),
            0,
            ModuleStatus::Error,
        );
    }
    let mut inodes = Vec::new();
    let mut saw_table = false;
    for name in ["tcp", "tcp6"] {
        if let Ok(text) = read_to_string(&root.join("net").join(name)) {
            saw_table = true;
            inodes.extend(tcp_inodes(&text));
        }
    }
    if !saw_table {
        return (
            "cannot read proc net tcp".to_string(),
            0,
            ModuleStatus::Error,
        );
    }
    let owned = match owned_socket_inodes(root) {
        Ok(set) => set,
        Err(err) => return (err, 0, ModuleStatus::Error),
    };
    let mut findings = Vec::new();
    for inode in inodes {
        if inode != 0 && !owned.contains(&inode) {
            findings.push(format!("tcp inode {inode} has no process"));
        }
    }
    let unpriv_bpf_path = root.join("sys/kernel/unprivileged_bpf_disabled");
    if let Ok(bpf_disabled) = read_to_string(&unpriv_bpf_path)
        && bpf_disabled.trim() == "0"
    {
        findings.push("unprivileged eBPF enabled (unprivileged_bpf_disabled=0)".to_string());
    }
    finish("socket", findings, 0)
}

fn finish(kind: &str, mut findings: Vec<String>, unread: u32) -> (String, u8, ModuleStatus) {
    findings.truncate(MAX_FINDINGS);
    if findings.is_empty() && unread > 0 {
        return (
            format!("{unread} {kind} reads were not readable"),
            0,
            ModuleStatus::Error,
        );
    }
    if findings.is_empty() {
        return (format!("no {kind} findings"), 0, ModuleStatus::Ok);
    }
    let score = score_of(findings.len());
    let mut message = findings.join("; ");
    if unread > 0 {
        message.push_str(&format!("; {unread} {kind} reads were not readable"));
    }
    (message, score, ModuleStatus::Ok)
}

fn score_of(count: usize) -> u8 {
    ((count as u16) * POINTS).min(CAP) as u8
}

pub(crate) fn list_pids_pub(root: &Path) -> Result<Vec<u32>, String> {
    list_pids(root)
}

fn list_pids(root: &Path) -> Result<Vec<u32>, String> {
    let entries = fs::read_dir(root).map_err(|_| format!("cannot read {}", root.display()))?;
    let mut pids = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(text) = name.to_str() else { continue };
        if let Ok(pid) = text.parse::<u32>()
            && pid > 0
        {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    Ok(pids)
}

fn read_to_string(path: &Path) -> Result<String, ()> {
    fs::read_to_string(path).map_err(|_| ())
}

fn read_link_text(path: &Path) -> String {
    fs::read_link(path)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn capability_finding(pid: u32, status: &str, exe: &str) -> Option<String> {
    let eff = cap_eff(status)?;
    if eff & HIGH_CAPS == 0 || trusted_exe(exe) || exe.is_empty() {
        return None;
    }
    Some(format!("pid {pid} CapEff {eff:#x} exe {exe}"))
}

fn cap_eff(status: &str) -> Option<u64> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            return u64::from_str_radix(rest.trim(), 16).ok();
        }
    }
    None
}

fn trusted_exe(path: &str) -> bool {
    let path = path.strip_suffix(" (deleted)").unwrap_or(path);
    ["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"]
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

/// Addresses of private anonymous mappings that are writable and executable.
pub fn anonymous_wx(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(addr) = parts.next() else { continue };
        let Some(perms) = parts.next() else { continue };
        if !(perms.contains('w') && perms.contains('x')) {
            continue;
        }
        let _offset = parts.next();
        let _dev = parts.next();
        let _inode = parts.next();
        let path = parts.next().unwrap_or("");
        if path.is_empty() || path.starts_with('[') {
            out.push(addr.to_string());
        }
    }
    out
}

/// Finds executable memory mappings backed by anonymous memory files (memfd, /dev/shm).
pub fn fileless_mappings(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(addr) = parts.next() else { continue };
        let Some(perms) = parts.next() else { continue };
        if !perms.contains('x') {
            continue;
        }
        let _offset = parts.next();
        let _dev = parts.next();
        let _inode = parts.next();
        let path = parts.next().unwrap_or("");
        if path.contains("memfd:") || path.starts_with("/dev/shm") {
            out.push(format!("{addr} {path}"));
        }
    }
    out
}

/// Checks for container/mount namespace divergence between /proc/self/mountinfo and /proc/1/mountinfo.
pub fn check_container_namespace_divergence(root: &Path) -> Option<String> {
    let self_mount = read_to_string(&root.join("self/mountinfo")).ok()?;
    let init_mount = read_to_string(&root.join("1/mountinfo")).ok()?;
    let self_root = extract_root_mount_target(&self_mount)?;
    let init_root = extract_root_mount_target(&init_mount)?;
    if self_root != init_root {
        Some(format!(
            "container namespace divergence (self {self_root} vs init {init_root})"
        ))
    } else {
        None
    }
}

pub fn extract_root_mount_target(mountinfo: &str) -> Option<String> {
    for line in mountinfo.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 5 && parts[4] == "/" {
            return Some(format!(
                "dev {} root {} on {}",
                parts[2], parts[3], parts[4]
            ));
        }
    }
    None
}

/// Audits Linux kernel lockdown state via /sys/kernel/security/lockdown.
pub(crate) fn audit_linux_kernel_lockdown(root: &Path) -> Option<String> {
    let lockdown_path = root.join("sys/kernel/security/lockdown");
    if let Ok(text) = fs::read_to_string(&lockdown_path) {
        let trimmed = text.trim();
        if trimmed.starts_with("[none]") {
            return Some("Kernel lockdown disabled ([none])".to_string());
        }
    }
    None
}

fn parent_finding(
    pid: u32,
    stat: &str,
    exe: &str,
    known: &std::collections::HashSet<u32>,
) -> Option<String> {
    if exe.contains("memfd:") || exe.starts_with("/dev/shm") {
        return Some(format!("pid {pid} fileless execution {exe}"));
    }
    if exe.ends_with(" (deleted)") {
        return Some(format!("pid {pid} exe {exe}"));
    }
    let ppid = ppid_from_stat(stat)?;
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    if open < close {
        let comm = &stat[open + 1..close];
        if let Some(anomaly) = detect_kernel_thread_masquerade(comm, ppid) {
            return Some(format!("pid {pid} {anomaly}"));
        }
    }
    if ppid > 1 && !known.contains(&ppid) {
        return Some(format!("pid {pid} parent {ppid} is not in proc"));
    }
    None
}

/// Detects user-space processes masquerading as kernel threads (e.g. kworker, ksoftirqd)
/// whose parent is not kthreadd (PID 2).
pub(crate) fn detect_kernel_thread_masquerade(comm: &str, ppid: u32) -> Option<String> {
    let clean = comm.trim().trim_matches('[').trim_matches(']');
    let is_kthread = clean.starts_with("kworker/")
        || clean.starts_with("ksoftirqd/")
        || clean.starts_with("migration/")
        || clean.starts_with("rcu_")
        || clean == "kcompactd0"
        || clean == "kswapd0";
    if is_kthread && ppid != 2 {
        Some(format!(
            "kernel thread masquerade (comm \"{comm}\" with PPID {ppid} != 2)"
        ))
    } else {
        None
    }
}

/// Detects sleeping beacons: processes in sleep/wait state whose memory mappings contain
/// anonymous or fileless executable segments (e.g. memfd, /dev/shm).
pub(crate) fn detect_sleeping_fileless_beacon(
    stat: &str,
    wchan: &str,
    maps: &str,
) -> Option<String> {
    let state = process_state_from_stat(stat)?;
    if state != 'S' && state != 'D' {
        return None;
    }
    let wchan_clean = wchan.trim();
    let is_sleep = wchan_clean.contains("nanosleep")
        || wchan_clean.contains("futex")
        || wchan_clean.contains("poll")
        || wchan_clean.contains("epoll")
        || wchan_clean.contains("select");
    if !is_sleep {
        return None;
    }
    for line in maps.lines() {
        if (line.contains("memfd:") || line.starts_with("/dev/shm")) && line.contains('x') {
            return Some(format!(
                "sleeping fileless beacon (wchan \"{wchan_clean}\")"
            ));
        }
    }
    None
}

fn process_state_from_stat(text: &str) -> Option<char> {
    let close = text.rfind(')')?;
    let mut parts = text[close + 1..].split_whitespace();
    let state_str = parts.next()?;
    state_str.chars().next()
}

/// Discovers processes/threads whose task entries exist or direct `/proc/<tid>/stat` exists
/// but which are omitted from directory listing (e.g. rootkit getdents64 hooking).
fn is_visible_thread_group_member(
    root: &Path,
    tid: u32,
    known: &std::collections::HashSet<u32>,
) -> bool {
    let Ok(status) = fs::read_to_string(root.join(tid.to_string()).join("status")) else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Tgid:")
            && let Ok(tgid) = rest.trim().parse::<u32>()
        {
            return tgid != tid && known.contains(&tgid);
        }
    }
    false
}

pub(crate) fn find_hidden_proc_tasks(
    known: &std::collections::HashSet<u32>,
    root: &Path,
) -> Vec<u32> {
    let mut hidden = Vec::new();
    for &pid in known {
        let task_dir = root.join(pid.to_string()).join("task");
        if let Ok(entries) = fs::read_dir(task_dir) {
            for entry in entries.flatten() {
                if let Some(text) = entry.file_name().to_str()
                    && let Ok(tid) = text.parse::<u32>()
                    && tid > 2
                    && !known.contains(&tid)
                    && root.join(tid.to_string()).join("stat").exists()
                    && !is_visible_thread_group_member(root, tid, known)
                {
                    hidden.push(tid);
                }
            }
        }
    }
    hidden.sort_unstable();
    hidden.dedup();
    hidden
}

fn ppid_from_stat(text: &str) -> Option<u32> {
    let close = text.rfind(')')?;
    let mut parts = text[close + 1..].split_whitespace();
    let _state = parts.next()?;
    parts.next()?.parse().ok()
}

fn tcp_inodes(text: &str) -> Vec<u64> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let mut parts = line.split_whitespace();
        let inode = parts.nth(9);
        if let Some(inode) = inode.and_then(|v| v.parse().ok()) {
            out.push(inode);
        }
    }
    out
}

fn owned_socket_inodes(root: &Path) -> Result<std::collections::HashSet<u64>, String> {
    let mut owned = std::collections::HashSet::new();
    for pid in list_pids(root)? {
        let fd_dir = root.join(pid.to_string()).join("fd");
        let Ok(entries) = fs::read_dir(&fd_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(target) = fs::read_link(entry.path()) else {
                continue;
            };
            if let Some(inode) = socket_inode(&target) {
                owned.insert(inode);
            }
        }
    }
    Ok(owned)
}

fn socket_inode(target: &Path) -> Option<u64> {
    let text = target.to_string_lossy();
    let rest = text.strip_prefix("socket:[")?.strip_suffix(']')?;
    rest.parse().ok()
}

pub fn scan_memfd_root(root: &Path) -> (String, u8, ModuleStatus) {
    let pids = match list_pids(root) {
        Ok(pids) => pids,
        Err(err) => return (err, 0, ModuleStatus::Error),
    };
    let mut findings = Vec::new();
    let mut unread = 0u32;
    for pid in pids {
        let pid_dir = root.join(pid.to_string());

        // 1. Inspect exe symlink
        let exe = read_link_text(&pid_dir.join("exe"));
        if is_memfd_target(&exe) {
            findings.push(format!("pid {pid} memfd executable: {exe}"));
        } else if exe.contains("/dev/shm/") || exe.starts_with("/dev/shm") {
            findings.push(format!("pid {pid} shm execution: {exe}"));
        } else if is_proc_fd_exec(&exe) {
            findings.push(format!("pid {pid} fexecve descriptor execution: {exe}"));
        }

        // 2. Inspect fd directory
        let fd_dir = pid_dir.join("fd");
        if let Ok(entries) = fs::read_dir(&fd_dir) {
            for entry in entries.flatten() {
                if let Ok(target) = fs::read_link(entry.path()) {
                    let target_str = target.to_string_lossy();
                    if is_memfd_target(&target_str) {
                        let fd_name = entry.file_name();
                        findings.push(format!(
                            "pid {pid} memfd fd {}: {}",
                            fd_name.to_string_lossy(),
                            target_str
                        ));
                    }
                }
            }
        } else if pid_dir.exists() {
            unread += 1;
        }

        // 3. Inspect maps for memfd references
        if let Ok(maps_text) = read_to_string(&pid_dir.join("maps")) {
            for line in maps_text.lines() {
                if line.contains("memfd:")
                    && line.contains('x')
                    && let Some(desc) = line.split_whitespace().last()
                {
                    findings.push(format!("pid {pid} executable memfd map: {desc}"));
                }
            }
        }
    }
    findings.sort();
    findings.dedup();
    finish("memfd", findings, unread)
}

fn is_memfd_target(target: &str) -> bool {
    target.starts_with("memfd:") || target.contains("/memfd:")
}

fn is_proc_fd_exec(exe: &str) -> bool {
    (exe.contains("/proc/") && exe.contains("/fd/")) || exe.starts_with("/dev/fd/")
}

/// Maximum size of a single carved ELF specimen (8 MB).
const CARVE_MAX_BYTES: usize = 8 * 1024 * 1024;
/// Maximum total carved payload across all specimens (32 MB).
const CARVE_TOTAL_MAX: usize = 32 * 1024 * 1024;

pub use crate::core::exporter::CarvedSpecimen;

/// Passively carves in-memory ELF specimens from live `/proc` on Linux.
///
/// Reads from `/proc/<pid>/exe`, `/proc/<pid>/fd/<n>`, and `/proc/<pid>/mem` for
/// processes detected as fileless memfd or `/dev/shm` executables. This is strictly
/// read-only: no `ptrace`, no `process_vm_readv`, no memory writes, no shell-outs.
///
/// # Safety
/// Reading `/proc/<pid>/exe` and `/proc/<pid>/fd/<n>` requires either:
/// - Running as root (UID 0), or
/// - `CAP_SYS_PTRACE` / same-UID ownership of the target process
///
/// Processes that cannot be read are silently skipped.
pub fn carve_memfd_specimens() -> Vec<CarvedSpecimen> {
    carve_memfd_specimens_root(Path::new("/proc"))
}

/// Testable inner function accepting a root path.
pub fn carve_memfd_specimens_root(root: &Path) -> Vec<CarvedSpecimen> {
    let pids = match list_pids(root) {
        Ok(pids) => pids,
        Err(_) => return Vec::new(),
    };

    let mut specimens = Vec::new();
    let mut total_bytes: usize = 0;

    for pid in pids {
        if total_bytes >= CARVE_TOTAL_MAX {
            break;
        }
        let pid_dir = root.join(pid.to_string());

        // 1. Check exe symlink for memfd / shm targets
        let exe_path = pid_dir.join("exe");
        let exe_target = read_link_text(&exe_path);

        if (is_memfd_target(&exe_target) || exe_target.starts_with("/dev/shm"))
            && let Some(specimen) = carve_one(
                pid,
                &exe_path.to_string_lossy(),
                &exe_target,
                CARVE_MAX_BYTES.min(CARVE_TOTAL_MAX - total_bytes),
            )
        {
            total_bytes += specimen.size_bytes;
            specimens.push(specimen);
        }

        // 2. Check fd directory for memfd descriptors
        if total_bytes >= CARVE_TOTAL_MAX {
            break;
        }
        let fd_dir = pid_dir.join("fd");
        if let Ok(entries) = fs::read_dir(&fd_dir) {
            for entry in entries.flatten() {
                if total_bytes >= CARVE_TOTAL_MAX {
                    break;
                }
                if let Ok(target) = fs::read_link(entry.path()) {
                    let target_str = target.to_string_lossy().to_string();
                    if is_memfd_target(&target_str) {
                        let source = entry.path().to_string_lossy().to_string();
                        // Avoid duplicating if we already carved from exe
                        if specimens
                            .iter()
                            .any(|s| s.pid == pid && s.target == target_str)
                        {
                            continue;
                        }
                        if let Some(specimen) = carve_one(
                            pid,
                            &source,
                            &target_str,
                            CARVE_MAX_BYTES.min(CARVE_TOTAL_MAX - total_bytes),
                        ) {
                            total_bytes += specimen.size_bytes;
                            specimens.push(specimen);
                        }
                    }
                }
            }
        }

        // 3. Check maps for memfd references and carve via /proc/<pid>/mem
        if total_bytes < CARVE_TOTAL_MAX
            && let Ok(maps_text) = read_to_string(&pid_dir.join("maps"))
        {
            for line in maps_text.lines() {
                if total_bytes >= CARVE_TOTAL_MAX {
                    break;
                }
                if (line.contains("memfd:") || line.starts_with("/dev/shm")) && line.contains('x') {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 5 {
                        let target_str = parts.last().unwrap_or(&"memfd:anon").to_string();
                        if specimens
                            .iter()
                            .any(|s| s.pid == pid && s.target == target_str)
                        {
                            continue;
                        }
                        if let Some(addr_range) = parts.first()
                            && let Some(start_hex) = addr_range.split('-').next()
                            && let Ok(base_addr) = u64::from_str_radix(start_hex, 16)
                            && let Some(data) = carve_from_proc_mem(
                                &pid_dir,
                                base_addr,
                                CARVE_MAX_BYTES.min(CARVE_TOTAL_MAX - total_bytes),
                            )
                        {
                            let source = format!("{}/mem@{:#x}", pid_dir.display(), base_addr);
                            let sha256 = sha256_hex(&data);
                            let (elf_class, elf_type, elf_machine, entry_point) =
                                parse_elf_header(&data);
                            let header_len = data.len().min(128);
                            let header_hex: String = data[..header_len]
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect();
                            let content_b64 = base64_encode(&data);
                            let specimen = CarvedSpecimen {
                                pid,
                                source,
                                target: target_str,
                                sha256,
                                size_bytes: data.len(),
                                elf_class,
                                elf_type,
                                elf_machine,
                                entry_point,
                                header_hex,
                                content_b64,
                            };
                            total_bytes += specimen.size_bytes;
                            specimens.push(specimen);
                        }
                    }
                }
            }
        }
    }

    specimens
}

/// Passively carves an in-memory ELF image directly from `/proc/<pid>/mem`.
fn carve_from_proc_mem(pid_dir: &Path, base_addr: u64, max_bytes: usize) -> Option<Vec<u8>> {
    use std::fs::File;
    use std::io::{Read, Seek, SeekFrom};

    let mem_path = pid_dir.join("mem");
    let mut file = File::open(&mem_path).ok()?;
    file.seek(SeekFrom::Start(base_addr)).ok()?;

    let mut hdr = [0u8; 64];
    file.read_exact(&mut hdr).ok()?;
    if &hdr[0..4] != b"\x7fELF" {
        return None;
    }

    let is_64 = hdr[4] == 2;
    let is_le = hdr[5] == 1;

    let mut max_offset: u64 = 64;

    if is_64 {
        let e_phoff = if is_le {
            u64::from_le_bytes(hdr[32..40].try_into().unwrap_or([0; 8]))
        } else {
            u64::from_be_bytes(hdr[32..40].try_into().unwrap_or([0; 8]))
        };
        let e_phentsize = if is_le {
            u16::from_le_bytes(hdr[54..56].try_into().unwrap_or([0; 2])) as u64
        } else {
            u16::from_be_bytes(hdr[54..56].try_into().unwrap_or([0; 2])) as u64
        };
        let e_phnum = if is_le {
            u16::from_le_bytes(hdr[56..58].try_into().unwrap_or([0; 2])) as u64
        } else {
            u16::from_be_bytes(hdr[56..58].try_into().unwrap_or([0; 2])) as u64
        };

        if e_phoff > 0 && e_phentsize >= 40 && e_phnum > 0 && e_phnum < 256 {
            let ph_table_end = e_phoff.saturating_add(e_phnum.saturating_mul(e_phentsize));
            if ph_table_end > max_offset {
                max_offset = ph_table_end;
            }
            for i in 0..e_phnum {
                let phdr_addr = base_addr
                    .saturating_add(e_phoff)
                    .saturating_add(i * e_phentsize);
                if file.seek(SeekFrom::Start(phdr_addr)).is_ok() {
                    let mut phdr = [0u8; 56];
                    if file.read_exact(&mut phdr).is_ok() {
                        let p_offset = if is_le {
                            u64::from_le_bytes(phdr[8..16].try_into().unwrap_or([0; 8]))
                        } else {
                            u64::from_be_bytes(phdr[8..16].try_into().unwrap_or([0; 8]))
                        };
                        let p_filesz = if is_le {
                            u64::from_le_bytes(phdr[32..40].try_into().unwrap_or([0; 8]))
                        } else {
                            u64::from_be_bytes(phdr[32..40].try_into().unwrap_or([0; 8]))
                        };
                        let seg_end = p_offset.saturating_add(p_filesz);
                        if seg_end > max_offset {
                            max_offset = seg_end;
                        }
                    }
                }
            }
        }

        let e_shoff = if is_le {
            u64::from_le_bytes(hdr[40..48].try_into().unwrap_or([0; 8]))
        } else {
            u64::from_be_bytes(hdr[40..48].try_into().unwrap_or([0; 8]))
        };
        let e_shentsize = if is_le {
            u16::from_le_bytes(hdr[58..60].try_into().unwrap_or([0; 2])) as u64
        } else {
            u16::from_be_bytes(hdr[58..60].try_into().unwrap_or([0; 2])) as u64
        };
        let e_shnum = if is_le {
            u16::from_le_bytes(hdr[60..62].try_into().unwrap_or([0; 2])) as u64
        } else {
            u16::from_be_bytes(hdr[60..62].try_into().unwrap_or([0; 2])) as u64
        };
        if e_shoff > 0 && e_shnum > 0 && e_shentsize > 0 && e_shnum < 1024 {
            let sh_end = e_shoff.saturating_add(e_shnum.saturating_mul(e_shentsize));
            if sh_end > max_offset {
                max_offset = sh_end;
            }
        }
    }

    let read_len = (max_offset as usize).min(max_bytes);
    if read_len < 64 {
        return None;
    }

    file.seek(SeekFrom::Start(base_addr)).ok()?;
    let mut buf = vec![0u8; read_len];
    file.read_exact(&mut buf).ok()?;
    Some(buf)
}

/// Reads a single binary from a `/proc` path and produces a `CarvedSpecimen`.
fn carve_one(pid: u32, source: &str, target: &str, max_bytes: usize) -> Option<CarvedSpecimen> {
    let data = fs::read(source).ok()?;
    if data.is_empty() || data.len() > max_bytes {
        return None;
    }

    let sha256 = sha256_hex(&data);

    let (elf_class, elf_type, elf_machine, entry_point) = parse_elf_header(&data);

    let header_len = data.len().min(128);
    let header_hex: String = data[..header_len]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let content_b64 = base64_encode(&data);

    Some(CarvedSpecimen {
        pid,
        source: source.to_string(),
        target: target.to_string(),
        sha256,
        size_bytes: data.len(),
        elf_class,
        elf_type,
        elf_machine,
        entry_point,
        header_hex,
        content_b64,
    })
}

/// Parses the first 64 bytes of an ELF binary for classification metadata.
fn parse_elf_header(data: &[u8]) -> (String, String, String, u64) {
    if data.len() < 16 || &data[0..4] != b"\x7fELF" {
        return ("unknown".into(), "unknown".into(), "unknown".into(), 0);
    }

    let class = match data[4] {
        1 => "ELF32".to_string(),
        2 => "ELF64".to_string(),
        x => format!("ELF-class-{x}"),
    };

    let is_le = data[5] == 1; // 1 = little-endian, 2 = big-endian

    let (etype, machine, entry) = if data[4] == 2 && data.len() >= 64 {
        // 64-bit ELF
        let et = if is_le {
            u16::from_le_bytes([data[16], data[17]])
        } else {
            u16::from_be_bytes([data[16], data[17]])
        };
        let em = if is_le {
            u16::from_le_bytes([data[18], data[19]])
        } else {
            u16::from_be_bytes([data[18], data[19]])
        };
        let ep = if is_le {
            u64::from_le_bytes(data[24..32].try_into().unwrap_or([0; 8]))
        } else {
            u64::from_be_bytes(data[24..32].try_into().unwrap_or([0; 8]))
        };
        (et, em, ep)
    } else if data[4] == 1 && data.len() >= 52 {
        // 32-bit ELF
        let et = if is_le {
            u16::from_le_bytes([data[16], data[17]])
        } else {
            u16::from_be_bytes([data[16], data[17]])
        };
        let em = if is_le {
            u16::from_le_bytes([data[18], data[19]])
        } else {
            u16::from_be_bytes([data[18], data[19]])
        };
        let ep = if is_le {
            u32::from_le_bytes(data[24..28].try_into().unwrap_or([0; 4])) as u64
        } else {
            u32::from_be_bytes(data[24..28].try_into().unwrap_or([0; 4])) as u64
        };
        (et, em, ep)
    } else {
        (0, 0, 0)
    };

    let type_str = match etype {
        1 => "ET_REL",
        2 => "ET_EXEC",
        3 => "ET_DYN",
        4 => "ET_CORE",
        _ => "",
    };
    let type_out = if type_str.is_empty() {
        format!("ET_{etype}")
    } else {
        type_str.to_string()
    };

    let machine_str = match machine {
        0x03 => "i386",
        0x08 => "MIPS",
        0x14 => "PowerPC",
        0x28 => "ARM",
        0x32 => "IA-64",
        0x3E => "x86_64",
        0xB7 => "aarch64",
        0xF3 => "RISC-V",
        _ => "",
    };
    let machine_out = if machine_str.is_empty() {
        format!("EM_{machine}")
    } else {
        machine_str.to_string()
    };

    (class, type_out, machine_out, entry)
}

#[allow(unused_imports)]
use crate::core::base64::{base64_decode, base64_encode};

pub fn scan_ebpf_root(root: &Path) -> (String, u8, ModuleStatus) {
    let mut findings = Vec::new();
    let mut unread = 0u32;

    // 1. Audit /sys/fs/bpf for pinned BPF programs, maps, links
    let bpf_fs = root.join("sys/fs/bpf");
    if bpf_fs.is_dir() && audit_pinned_bpf(&bpf_fs, &mut findings).is_err() {
        unread += 1;
    }

    // 2. Audit /sys/kernel/tracing/kprobe_events and debug tracing
    let kprobe_paths = [
        root.join("sys/kernel/tracing/kprobe_events"),
        root.join("sys/kernel/debug/tracing/kprobe_events"),
    ];
    for kp in &kprobe_paths {
        if let Ok(content) = fs::read_to_string(kp) {
            for line in content.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    findings.push(format!("kprobe event hook: {trimmed}"));
                }
            }
        }
    }

    // 3. Audit /proc/<pid>/fdinfo/ for BPF handles
    let proc_dir = root.join("proc");
    if let Ok(pids) = list_pids(&proc_dir) {
        for pid in pids {
            let fdinfo_dir = proc_dir.join(pid.to_string()).join("fdinfo");
            if let Ok(entries) = fs::read_dir(&fdinfo_dir) {
                for entry in entries.flatten() {
                    if let Ok(content) = fs::read_to_string(entry.path())
                        && let Some(bpf_info) = parse_bpf_fdinfo(&content)
                    {
                        let fd_num = entry.file_name();
                        let exe = read_link_text(&proc_dir.join(pid.to_string()).join("exe"));
                        if !trusted_exe(&exe) {
                            findings.push(format!(
                                "pid {pid} ({exe}) BPF fd {}: {bpf_info}",
                                fd_num.to_string_lossy()
                            ));
                        }
                    }
                }
            }
        }
    }

    // 4. Audit unprivileged_bpf_disabled
    let unpriv_path = root.join("proc/sys/kernel/unprivileged_bpf_disabled");
    if let Ok(content) = fs::read_to_string(&unpriv_path)
        && content.trim() == "0"
    {
        findings.push("unprivileged eBPF enabled (unprivileged_bpf_disabled=0)".to_string());
    }

    findings.sort();
    findings.dedup();
    finish("ebpf", findings, unread)
}

fn parse_bpf_fdinfo(content: &str) -> Option<String> {
    let mut prog_type = None;
    let mut map_type = None;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("prog_type:\t") {
            prog_type = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("map_type:\t") {
            map_type = Some(rest.trim().to_string());
        }
    }
    if let Some(pt) = prog_type {
        Some(format!("prog_type {pt}"))
    } else {
        map_type.map(|mt| format!("map_type {mt}"))
    }
}

fn audit_pinned_bpf(dir: &Path, findings: &mut Vec<String>) -> Result<(), ()> {
    let mut stack = vec![dir.to_path_buf()];
    let mut seen = 0usize;
    while let Some(current) = stack.pop() {
        let entries = fs::read_dir(&current).map_err(|_| ())?;
        for entry in entries.flatten() {
            seen += 1;
            if seen > 1000 {
                return Ok(());
            }
            let path = entry.path();
            if path.is_dir() {
                let name = entry.file_name();
                if name != "systemd" {
                    stack.push(path);
                }
            } else {
                let rel = path.strip_prefix(dir).unwrap_or(&path);
                findings.push(format!("pinned BPF object: {}", rel.display()));
            }
        }
    }
    Ok(())
}

pub fn scan_breakout_root(root: &Path) -> (String, u8, ModuleStatus) {
    if !root.exists() {
        return (
            format!("cannot read {}", root.display()),
            0,
            ModuleStatus::Error,
        );
    }
    let mut findings = Vec::new();
    let unread = 0u32;

    // 1. Check PID 1 vs self namespace divergence
    let ns_types = ["pid", "mnt", "net", "ipc", "uts", "user"];
    for ns in &ns_types {
        let p1_link = read_link_text(&root.join("1/ns").join(ns));
        let self_link = read_link_text(&root.join("self/ns").join(ns));
        if !p1_link.is_empty() && !self_link.is_empty() && p1_link != self_link {
            findings.push(format!(
                "namespace divergence {ns}: self {self_link} != init {p1_link}"
            ));
        }
    }

    // 2. Check mountinfo root target divergence
    if let Some(divergence) = check_container_namespace_divergence(root) {
        findings.push(divergence);
    }

    // 3. Scan process list for PID namespace crossing or container processes
    let pids = list_pids(root).unwrap_or_default();

    let p1_pid_ns = read_link_text(&root.join("1/ns/pid"));
    for pid in &pids {
        if *pid <= 2 {
            continue;
        }
        let pid_ns = read_link_text(&root.join(pid.to_string()).join("ns/pid"));
        if !pid_ns.is_empty() && !p1_pid_ns.is_empty() && pid_ns != p1_pid_ns {
            let exe = read_link_text(&root.join(pid.to_string()).join("exe"));
            if !trusted_exe(&exe) && !exe.is_empty() {
                findings.push(format!(
                    "pid {pid} ({exe}) in isolated PID namespace {pid_ns}"
                ));
            }
        }
    }

    // 4. Check for exposure of high-risk container breakout escape vectors
    let release_agent_candidates = [
        root.join("../sys/fs/cgroup/release_agent"),
        PathBuf::from("/sys/fs/cgroup/release_agent"),
    ];
    for ra in &release_agent_candidates {
        if let Ok(meta) = fs::metadata(ra) {
            let perms = meta.permissions();
            if !perms.readonly() {
                findings
                    .push("cgroup v1 release_agent writable (container escape vector)".to_string());
                break;
            }
        }
    }

    // Exposure of sensitive raw host device nodes
    let host_devs = ["/dev/mem", "/dev/kmem", "/dev/port"];
    for dev in &host_devs {
        if Path::new(dev).exists() {
            findings.push(format!("dangerous raw host device node accessible: {dev}"));
        }
    }

    // Exposure of host container management socket
    let container_sockets = [
        "/var/run/docker.sock",
        "/run/containerd/containerd.sock",
        "/run/crio/crio.sock",
    ];
    for sock in &container_sockets {
        if Path::new(sock).exists() {
            findings.push(format!("host container engine socket exposed: {sock}"));
        }
    }

    // Core pattern check
    let core_pattern_path = root.join("sys/kernel/core_pattern");
    if let Ok(core_pattern) = fs::read_to_string(&core_pattern_path) {
        let trimmed = core_pattern.trim();
        if let Some(hook_raw) = trimmed.strip_prefix('|') {
            let hook = hook_raw.trim_start();
            if !trusted_exe(hook) {
                findings.push(format!(
                    "kernel core_pattern pipe handler outside system dirs: {trimmed}"
                ));
            }
        }
    }

    findings.sort();
    findings.dedup();
    finish("breakout", findings, unread)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    #[test]
    fn one_anonymous_rwxp_scores_and_file_rx_does_not() {
        let text = "\
00400000-00401000 r-xp 00000000 08:01 1 /usr/bin/true
7f000000-7f001000 rwxp 00000000 00:00 0
";
        let hit = anonymous_wx(text);
        assert_eq!(hit, vec!["7f000000-7f001000".to_string()]);
        assert_eq!(score_of(hit.len()), 15);

        let clean = "00400000-00401000 r-xp 00000000 08:01 1 /usr/bin/true\n";
        assert!(anonymous_wx(clean).is_empty());
        assert_eq!(score_of(0), 0);
    }

    #[test]
    fn missing_proc_is_an_error() {
        let dir =
            std::env::temp_dir().join(format!("outrider-missing-proc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (message, score, status) = scan_maps_root(&dir);
        assert_eq!(status, ModuleStatus::Error);
        assert_eq!(score, 0);
        assert!(message.contains("cannot read"));
    }

    #[test]
    fn map_fixture_scores_fifteen() {
        let dir = fixture_proc(&[(
            "42",
            &[("maps", "7f000000-7f001000 rwxp 00000000 00:00 0\n")],
        )]);
        let (message, score, status) = scan_maps_root(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(status, ModuleStatus::Ok);
        assert_eq!(score, 15);
        assert!(message.contains("pid 42"));
    }

    #[test]
    fn file_backed_map_scores_zero() {
        let dir = fixture_proc(&[(
            "42",
            &[(
                "maps",
                "00400000-00401000 r-xp 00000000 08:01 1 /usr/bin/true\n",
            )],
        )]);
        let (message, score, status) = scan_maps_root(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(status, ModuleStatus::Ok);
        assert_eq!(score, 0);
        assert!(message.contains("no map findings"));
    }

    #[test]
    fn untrusted_cap_sys_admin_scores() {
        let status = "CapEff:\t0000000000200000\n";
        let line = capability_finding(9, status, "/tmp/agent").expect("finding");
        assert!(line.contains("pid 9"));
        assert!(capability_finding(9, status, "/usr/bin/true").is_none());
        assert!(capability_finding(9, "CapEff:\t0000000000000000\n", "/tmp/agent").is_none());
        // CAP_BPF (1 << 38 = 0x4000000000)
        let bpf_status = "CapEff:\t0000004000000000\n";
        assert!(capability_finding(9, bpf_status, "/tmp/agent").is_some());
    }

    #[test]
    fn fileless_memfd_and_dev_shm_detected() {
        let maps_text = "\
00400000-00401000 r-xp 00000000 08:01 1 /usr/bin/true
7f000000-7f002000 r-xp 00000000 00:01 99 /memfd:payload (deleted)
7f002000-7f004000 r-xp 00000000 00:01 100 /dev/shm/beacon
";
        let findings = fileless_mappings(maps_text);
        assert_eq!(findings.len(), 2);
        assert!(findings[0].contains("/memfd:payload"));
        assert!(findings[1].contains("/dev/shm/beacon"));

        // parent_finding also flags memfd
        let mut known = std::collections::HashSet::new();
        known.insert(9);
        let stat = "9 (agent) S 1 9 9 0 -1";
        let hit = parent_finding(9, stat, "/memfd:drop (deleted)", &known).expect("hit");
        assert!(hit.contains("fileless execution"));
    }

    #[test]
    fn container_mount_namespace_divergence() {
        let self_info = "30 20 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n";
        let init_info = "30 20 8:2 / / rw,relatime - ext4 /dev/sdb1 rw\n";
        assert_ne!(
            extract_root_mount_target(self_info),
            extract_root_mount_target(init_info)
        );
    }

    #[test]
    fn test_audit_linux_kernel_lockdown() {
        let dir = std::env::temp_dir().join(format!("outrider-lockdown-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sec_dir = dir.join("sys/kernel/security");
        fs::create_dir_all(&sec_dir).unwrap();

        // Lockdown disabled -> Alerts
        fs::write(
            sec_dir.join("lockdown"),
            "[none] integrity confidentiality\n",
        )
        .unwrap();
        let alert = audit_linux_kernel_lockdown(&dir);
        assert!(alert.is_some());
        assert!(alert.unwrap().contains("lockdown disabled"));

        // Lockdown enabled -> Clean
        fs::write(
            sec_dir.join("lockdown"),
            "none [integrity] confidentiality\n",
        )
        .unwrap();
        assert!(audit_linux_kernel_lockdown(&dir).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deleted_exe_and_missing_parent() {
        let mut known = std::collections::HashSet::new();
        known.insert(9);
        let stat = "9 (agent) S 1 9 9 0 -1";
        assert!(parent_finding(9, stat, "/usr/bin/true", &known).is_none());
        let deleted = parent_finding(9, stat, "/tmp/agent (deleted)", &known).expect("deleted");
        assert!(deleted.contains("(deleted)"));
        let orphan = parent_finding(9, "9 (agent) S 40 9 9", "/tmp/agent", &known).expect("parent");
        assert!(orphan.contains("parent 40"));

        // Kernel thread masquerade: comm "kworker/u:0" with ppid 1 != 2
        let masq =
            parent_finding(9, "9 (kworker/u:0) S 1 9 9", "/usr/bin/python3", &known).expect("masq");
        assert!(masq.contains("kernel thread masquerade"));

        // Genuine kernel thread with ppid 2 (kthreadd present in process table) -> Clean
        known.insert(2);
        assert!(parent_finding(9, "9 (kworker/u:0) S 2 9 9", "", &known).is_none());
    }

    #[test]
    fn test_detect_sleeping_fileless_beacon() {
        let stat_sleeping = "100 (beacon) S 1 100 100";
        let stat_running = "100 (beacon) R 1 100 100";
        let wchan = "do_nanosleep\n";
        let maps_fileless = "00400000-00401000 r-xp 00000000 00:01 1234 /memfd:payload (deleted)\n";
        let maps_clean = "00400000-00401000 r-xp 00000000 08:01 5678 /usr/bin/cat\n";

        // Sleeping thread in nanosleep with memfd executable mapping -> Detected
        let detected = detect_sleeping_fileless_beacon(stat_sleeping, wchan, maps_fileless);
        assert!(detected.is_some());
        assert!(detected.unwrap().contains("sleeping fileless beacon"));

        // Running thread with memfd -> Not detected by sleeping beacon heuristic (handled by fileless map)
        assert!(detect_sleeping_fileless_beacon(stat_running, wchan, maps_fileless).is_none());

        // Sleeping thread with clean disk binary -> Clean
        assert!(detect_sleeping_fileless_beacon(stat_sleeping, wchan, maps_clean).is_none());
    }

    #[test]
    fn test_find_hidden_proc_tasks() {
        let dir =
            std::env::temp_dir().join(format!("outrider-hidden-tasks-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        // Visible process 10 with task 10, normal worker thread 11 (Tgid: 10), and hidden task 99
        let p10_task = dir.join("10/task");
        fs::create_dir_all(&p10_task).unwrap();
        fs::create_dir_all(p10_task.join("10")).unwrap();
        fs::create_dir_all(p10_task.join("11")).unwrap();
        fs::create_dir_all(p10_task.join("99")).unwrap();

        fs::create_dir_all(dir.join("11")).unwrap();
        fs::write(dir.join("11/stat"), "11 (tokio-worker) S 1 10 10\n").unwrap();
        fs::write(
            dir.join("11/status"),
            "Name:\ttokio-worker\nTgid:\t10\nPid:\t11\n",
        )
        .unwrap();

        // Also create /proc/99/stat so it's a real hidden process on disk
        fs::create_dir_all(dir.join("99")).unwrap();
        fs::write(dir.join("99/stat"), "99 (hidden_rootkit) S 1 99 99\n").unwrap();
        fs::write(
            dir.join("99/status"),
            "Name:\thidden_rootkit\nTgid:\t99\nPid:\t99\n",
        )
        .unwrap();

        let mut known = std::collections::HashSet::new();
        known.insert(10); // Process 99 was omitted from directory enumeration!

        let hidden = find_hidden_proc_tasks(&known, &dir);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(hidden, vec![99]);
    }

    #[test]
    fn tcp_inode_without_an_fd_scores() {
        let dir = std::env::temp_dir().join(format!("outrider-tcp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("net")).unwrap();
        fs::write(
            dir.join("net/tcp"),
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0\n",
        )
        .unwrap();
        fs::create_dir_all(dir.join("7/fd")).unwrap();
        let _ = symlink("socket:[99]", dir.join("7/fd/3"));
        let (message, score, status) = scan_sockets_root(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(status, ModuleStatus::Ok);
        assert_eq!(score, 15);
        assert!(message.contains("12345"));
    }

    #[test]
    fn test_scan_parents_root_and_maps() {
        let dir = std::env::temp_dir().join(format!("outrider-del-maps-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let p12 = dir.join("12");
        fs::create_dir_all(&p12).unwrap();
        let _ = symlink("/tmp/deleted_binary (deleted)", p12.join("exe"));
        fs::write(p12.join("cmdline"), "/tmp/deleted_binary\0--daemon\0").unwrap();
        fs::write(p12.join("stat"), "12 (deleted_binary) S 1 12 12\n").unwrap();
        fs::write(
            p12.join("maps"),
            "00400000-00450000 rwxp 00000000 00:00 0 [anon:rwx_payload]\n",
        )
        .unwrap();

        let (del_msg, del_score, del_status) = scan_parents_root(&dir);
        assert_eq!(del_status, ModuleStatus::Ok);
        assert!(del_score > 0);
        assert!(del_msg.contains("deleted"));

        let (map_msg, map_score, map_status) = scan_maps_root(&dir);
        assert_eq!(map_status, ModuleStatus::Ok);
        assert!(map_score > 0);
        assert!(map_msg.contains("rwx") || map_msg.contains("12"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_linux_host_live_scans() {
        // Exercise live root wrappers on host system
        let _ = scan_capabilities();
        let _ = scan_maps();
        let _ = scan_parents();
        let _ = scan_sockets();
        let _ = scan_memfd();
        let _ = scan_ebpf();
        let _ = scan_breakout();
    }

    #[test]
    fn test_scan_memfd_root() {
        let dir = fixture_proc(&[
            (
                "42",
                &[(
                    "maps",
                    "00400000-00401000 r-xp 00000000 08:01 1 /usr/bin/true\n",
                )],
            ),
            (
                "99",
                &[(
                    "maps",
                    "7f000000-7f001000 r-xp 00000000 00:00 0 /memfd:payload (deleted)\n",
                )],
            ),
        ]);
        // Create fd symlink for pid 99
        let fd_dir = dir.join("99/fd");
        fs::create_dir_all(&fd_dir).unwrap();
        let _ = symlink(Path::new("memfd:evil"), fd_dir.join("3"));

        let (msg, score, status) = scan_memfd_root(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(status, ModuleStatus::Ok);
        assert!(score > 0);
        assert!(msg.contains("pid 99 memfd fd 3") || msg.contains("memfd map"));
    }

    #[test]
    fn test_scan_ebpf_root() {
        let dir = std::env::temp_dir().join(format!("outrider-ebpf-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        // Pinned BPF file
        let bpf_dir = dir.join("sys/fs/bpf");
        fs::create_dir_all(&bpf_dir).unwrap();
        fs::write(bpf_dir.join("stealth_filter"), b"bpf_bytecode").unwrap();

        // Kprobe hook
        let kp_dir = dir.join("sys/kernel/tracing");
        fs::create_dir_all(&kp_dir).unwrap();
        fs::write(kp_dir.join("kprobe_events"), "p:sys_execve sys_execve\n").unwrap();

        // Unprivileged BPF enabled
        let unpriv_dir = dir.join("proc/sys/kernel");
        fs::create_dir_all(&unpriv_dir).unwrap();
        fs::write(unpriv_dir.join("unprivileged_bpf_disabled"), "0\n").unwrap();

        let (msg, score, status) = scan_ebpf_root(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(status, ModuleStatus::Ok);
        assert!(score > 0);
        assert!(msg.contains("pinned BPF object"));
        assert!(msg.contains("kprobe event hook"));
        assert!(msg.contains("unprivileged eBPF enabled"));
    }

    #[test]
    fn test_scan_breakout_root() {
        let dir = std::env::temp_dir().join(format!("outrider-breakout-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        // Create namespaces for init (1) and self
        let ns1 = dir.join("1/ns");
        let nsself = dir.join("self/ns");
        fs::create_dir_all(&ns1).unwrap();
        fs::create_dir_all(&nsself).unwrap();

        let _ = symlink(Path::new("pid:[4026531836]"), ns1.join("pid"));
        let _ = symlink(Path::new("pid:[4026532200]"), nsself.join("pid"));

        let (msg, score, status) = scan_breakout_root(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(status, ModuleStatus::Ok);
        assert!(score > 0);
        assert!(msg.contains("namespace divergence pid"));
    }

    #[test]
    fn test_carve_memfd_specimens_root_and_base64() {
        // 1. Test base64 encode/decode roundtrip
        let sample = b"GHOST-PROTOCOL-MEMFD-CARVE-2026-\x00\xff\xfe\x01\x02\x03";
        let encoded = base64_encode(sample);
        let decoded = base64_decode(&encoded).expect("base64 decode succeeds");
        assert_eq!(sample.as_slice(), decoded.as_slice());

        // 2. Build synthetic 64-bit ELF binary
        let mut elf_data = vec![0u8; 128];
        // e_ident: \x7fELF, ELFCLASS64 (2), ELFDATA2LSB (1), EV_CURRENT (1)
        elf_data[0..4].copy_from_slice(b"\x7fELF");
        elf_data[4] = 2; // 64-bit
        elf_data[5] = 1; // Little-endian
        elf_data[6] = 1; // Version
        // e_type = ET_EXEC (2)
        elf_data[16..18].copy_from_slice(&2u16.to_le_bytes());
        // e_machine = EM_X86_64 (0x3e = 62)
        elf_data[18..20].copy_from_slice(&62u16.to_le_bytes());
        // e_entry = 0x401000
        elf_data[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
        // e_phoff = 64
        elf_data[32..40].copy_from_slice(&64u64.to_le_bytes());
        // e_phentsize = 56
        elf_data[54..56].copy_from_slice(&56u16.to_le_bytes());
        // e_phnum = 1
        elf_data[56..58].copy_from_slice(&1u16.to_le_bytes());

        // Setup proc fixture with pid 101 having memfd exe and pid 102 having memfd in mem
        let dir = fixture_proc(&[(
            "101",
            &[(
                "maps",
                "00400000-00401000 r-xp 00000000 00:00 0 /memfd:payload (deleted)\n",
            )],
        )]);

        let p101_fd = dir.join("101/fd");
        fs::create_dir_all(&p101_fd).unwrap();
        let payload_file = dir.join("101/memfd:payload (deleted)");
        fs::write(&payload_file, &elf_data).unwrap();
        let _ = symlink(&payload_file, p101_fd.join("3"));
        let _ = symlink(&payload_file, dir.join("101/exe"));

        let specimens = carve_memfd_specimens_root(&dir);
        let _ = fs::remove_dir_all(&dir);

        // Verify carving results
        assert!(!specimens.is_empty(), "Carved specimen should be found");
        let sp = &specimens[0];
        assert_eq!(sp.pid, 101);
        assert_eq!(sp.elf_class, "ELF64");
        assert_eq!(sp.elf_type, "ET_EXEC");
        assert_eq!(sp.elf_machine, "x86_64");
        assert_eq!(sp.entry_point, 0x401000);
        assert_eq!(sp.size_bytes, 128);
        assert!(!sp.sha256.is_empty());
        assert!(!sp.content_b64.is_empty());
    }

    #[test]
    fn carves_memfd_specimens_from_proc_mem_elf64_and_elf32() {
        let mut elf64 = vec![0u8; 192];
        elf64[0..4].copy_from_slice(b"\x7fELF");
        elf64[4] = 2; // ELF64
        elf64[5] = 1; // LE
        elf64[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        elf64[18..20].copy_from_slice(&183u16.to_le_bytes()); // aarch64
        elf64[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        elf64[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf64[40..48].copy_from_slice(&128u64.to_le_bytes()); // e_shoff
        elf64[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf64[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        elf64[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        elf64[60..62].copy_from_slice(&1u16.to_le_bytes()); // e_shnum
        // PHDR p_offset=0, p_filesz=192
        elf64[64 + 32..64 + 40].copy_from_slice(&192u64.to_le_bytes());

        let mut elf32 = vec![0u8; 128];
        elf32[0..4].copy_from_slice(b"\x7fELF");
        elf32[4] = 1; // ELF32
        elf32[5] = 2; // BE
        elf32[16..18].copy_from_slice(&2u16.to_be_bytes()); // ET_EXEC
        elf32[18..20].copy_from_slice(&3u16.to_be_bytes()); // x86
        elf32[24..28].copy_from_slice(&0x8048000u32.to_be_bytes());
        elf32[28..32].copy_from_slice(&52u32.to_be_bytes()); // e_phoff
        elf32[42..44].copy_from_slice(&32u16.to_be_bytes()); // e_phentsize
        elf32[44..46].copy_from_slice(&1u16.to_be_bytes()); // e_phnum
        elf32[52 + 16..52 + 20].copy_from_slice(&128u32.to_be_bytes()); // p_filesz

        let dir = fixture_proc(&[
            (
                "201",
                &[(
                    "maps",
                    "00000000-00001000 r-xp 00000000 00:00 0 /memfd:stage2 (deleted)\n",
                )],
            ),
            (
                "202",
                &[(
                    "maps",
                    "00000000-00001000 r-xp 00000000 00:00 0 /memfd:stage3 (deleted)\n",
                )],
            ),
        ]);
        fs::write(dir.join("201/mem"), &elf64).unwrap();
        fs::write(dir.join("202/mem"), &elf32).unwrap();

        let specimens = carve_memfd_specimens_root(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(specimens.len(), 2);
        assert_eq!(specimens[0].elf_class, "ELF64");
        assert_eq!(specimens[1].elf_class, "ELF32");
    }

    fn fixture_proc(pids: &[(&str, &[(&str, &str)])]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "outrider-proc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        for (pid, files) in pids {
            let base = dir.join(pid);
            fs::create_dir_all(&base).unwrap();
            for (name, body) in *files {
                fs::write(base.join(name), body).unwrap();
            }
        }
        dir
    }
}
