//! Linux deep forensic audits (Vector 2).
//!
//! Adheres strictly to Ghost Protocol:
//! - 100% read-only filesystem and `/proc` text parsing
//! - No `ptrace`, no shell-outs, no `/proc/<pid>/mem` reads
//! - Isolated fixture testing using temporary directories
//!
//! Modules:
//! 1. `Packet Scout` (`scan_packet`): Unlinked raw packet sockets (AF_PACKET) and promiscuous network sniffing
//! 2. `Audit Auditor` (`scan_auditd`): Audit daemon tampering, audit rules clearing, and logging suppression
//! 3. `Relocation Scout` (`scan_relocations`): Dynamic relocation table tampering, rogue ld.so.conf paths, and library hijacking

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use super::{CAP, MAX_FINDINGS, POINTS};
use crate::core::verdict_engine::ModuleStatus;

const TRUSTED_PATHS: &[&str] = &["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"];

fn is_trusted_path(path: &str) -> bool {
    let clean = path.strip_suffix(" (deleted)").unwrap_or(path);
    TRUSTED_PATHS.iter().any(|prefix| clean.starts_with(prefix))
        || crate::core::Whitelist::is_operator_linux_dir(clean)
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
    let score = ((findings.len() as u16) * POINTS).min(CAP) as u8;
    let mut message = findings.join("; ");
    if unread > 0 {
        message.push_str(&format!("; {unread} {kind} reads were not readable"));
    }
    (message, score, ModuleStatus::Ok)
}

fn list_pids(proc_dir: &Path) -> Vec<u32> {
    let Ok(entries) = fs::read_dir(proc_dir) else {
        return Vec::new();
    };
    let mut pids = Vec::new();
    for entry in entries.flatten() {
        if let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>()
            && pid > 0
        {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids
}

fn get_socket_owners(proc_root: &Path) -> HashMap<u64, (u32, String)> {
    let mut owners = HashMap::new();
    for pid in list_pids(proc_root) {
        let exe = fs::read_link(proc_root.join(pid.to_string()).join("exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let fd_dir = proc_root.join(pid.to_string()).join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            let target_str = target.to_string_lossy();
            if let Some(rest) = target_str
                .strip_prefix("socket:[")
                .and_then(|s| s.strip_suffix(']'))
                && let Ok(inode) = rest.parse::<u64>()
            {
                owners.insert(inode, (pid, exe.clone()));
            }
        }
    }
    owners
}

fn is_known_sniffer(exe: &str) -> bool {
    let name = Path::new(exe)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    matches!(
        name,
        "tcpdump"
            | "wireshark"
            | "tshark"
            | "dumpcap"
            | "dhclient"
            | "dhcpcd"
            | "wpa_supplicant"
            | "NetworkManager"
            | "systemd-networkd"
            | "avahi-daemon"
            | "lldpd"
            | "arping"
            | "suricata"
            | "zeek"
            | "snort"
    )
}

// ----------------------------------------------------------------------------
// 1. Packet Scout (AF_PACKET Sockets & Promiscuous Sniffing)
// ----------------------------------------------------------------------------

pub fn scan_packet() -> (String, u8, ModuleStatus) {
    scan_packet_root(Path::new("/"))
}

pub fn scan_packet_root(root: &Path) -> (String, u8, ModuleStatus) {
    let mut findings = Vec::new();
    let unread = 0u32;

    let proc_dir = if root.join("proc").is_dir() {
        root.join("proc")
    } else {
        root.to_path_buf()
    };

    let owners = get_socket_owners(&proc_dir);

    // 1. Audit /proc/net/packet
    let mut packet_paths = vec![proc_dir.join("net/packet"), root.join("net/packet")];
    if root == Path::new("/") {
        packet_paths.push(PathBuf::from("/proc/net/packet"));
    }

    let mut packet_table_found = false;
    for pp in &packet_paths {
        if pp.is_file()
            && let Ok(content) = fs::read_to_string(pp)
        {
            packet_table_found = true;
            let mut lines = content.lines();
            let _header = lines.next();
            for line in lines {
                let tokens: Vec<&str> = line.split_whitespace().collect();
                if tokens.len() >= 9 {
                    let proto = tokens[3];
                    let inode_str = tokens[8];
                    if let Ok(inode) = inode_str.parse::<u64>() {
                        if inode == 0 {
                            continue;
                        }
                        if let Some((pid, exe)) = owners.get(&inode) {
                            if !is_trusted_path(exe) {
                                findings.push(format!(
                                        "pid {pid} ({exe}) untrusted raw packet socket (inode {inode}, proto 0x{proto})"
                                    ));
                            } else if proto == "0003" && !is_known_sniffer(exe) {
                                findings.push(format!(
                                        "pid {pid} ({exe}) promiscuous packet capture socket ETH_P_ALL (inode {inode})"
                                    ));
                            } else if exe.contains("(deleted)") {
                                findings.push(format!(
                                    "pid {pid} (deleted exe) raw packet socket (inode {inode})"
                                ));
                            }
                        } else {
                            findings.push(format!(
                                    "unlinked raw packet socket (inode {inode}, proto 0x{proto}) with no owning process"
                                ));
                        }
                    }
                }
            }
            break;
        }
    }

    if !packet_table_found && root != Path::new("/") {
        // Mock root without packet table is benign in unit tests unless testing packet specifically
    }

    // 2. Audit promiscuous mode on network interfaces
    let sys_net = root.join("sys/class/net");
    if sys_net.is_dir()
        && let Ok(entries) = fs::read_dir(&sys_net)
    {
        for entry in entries.flatten() {
            let iface_name = entry.file_name().to_string_lossy().into_owned();
            // Filter out standard loopback, virtual containers, bridge interfaces
            if iface_name == "lo"
                || iface_name.starts_with("br-")
                || iface_name.starts_with("docker")
                || iface_name.starts_with("veth")
                || iface_name.starts_with("virbr")
                || iface_name.starts_with("cni")
                || iface_name.starts_with("flannel")
            {
                continue;
            }
            let flags_file = entry.path().join("flags");
            if let Ok(flags_str) = fs::read_to_string(&flags_file) {
                let cleaned = flags_str.trim().trim_start_matches("0x");
                if let Ok(flags) = u32::from_str_radix(cleaned, 16) {
                    // Bit 0x100 is IFF_PROMISC
                    if flags & 0x100 != 0 {
                        findings.push(format!(
                                "interface {iface_name} in promiscuous sniffing mode (flags 0x{flags:x})"
                            ));
                    }
                }
            }
        }
    }

    finish("packet socket", findings, unread)
}

// ----------------------------------------------------------------------------
// 2. Audit Auditor (Auditd Suppression & Tampering)
// ----------------------------------------------------------------------------

pub fn scan_auditd() -> (String, u8, ModuleStatus) {
    scan_auditd_root(Path::new("/"))
}

pub fn scan_auditd_root(root: &Path) -> (String, u8, ModuleStatus) {
    let mut findings = Vec::new();

    // 1. Audit daemon configuration tampering (/etc/audit/auditd.conf)
    let conf_path = root.join("etc/audit/auditd.conf");
    if conf_path.is_file()
        && let Ok(content) = fs::read_to_string(&conf_path)
    {
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') || trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_lowercase();
            if lower.starts_with("write_logs") && lower.contains("no") {
                findings.push("auditd logging disabled (write_logs = no)".to_string());
            } else if lower.starts_with("log_file")
                && let Some((_, val)) = trimmed.split_once('=')
            {
                let val = val.trim();
                if val == "/dev/null" || val.is_empty() {
                    findings.push("auditd log_file redirected to /dev/null".to_string());
                }
            }
        }
    }

    // 2. Audit log tampering (/var/log/audit/audit.log)
    let log_path = root.join("var/log/audit/audit.log");
    if let Ok(meta) = fs::symlink_metadata(&log_path) {
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&log_path)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "unknown".to_string());
            findings.push(format!("audit log symlinked to {target}"));
        } else if meta.is_file() && meta.len() == 0 && root.join("etc/audit").exists() {
            findings
                .push("audit log zero-length / truncated (/var/log/audit/audit.log)".to_string());
        }
    }

    // 3. Audit rules clearing & suppression (/etc/audit/audit.rules and /etc/audit/rules.d/*.rules)
    let mut rule_files = Vec::new();
    let main_rules = root.join("etc/audit/audit.rules");
    if main_rules.is_file() {
        rule_files.push(main_rules);
    }
    let rules_d = root.join("etc/audit/rules.d");
    if rules_d.is_dir()
        && let Ok(entries) = fs::read_dir(&rules_d)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("rules") {
                rule_files.push(p);
            }
        }
    }

    for rf in &rule_files {
        let fname = rf
            .file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default();
        if let Ok(content) = fs::read_to_string(rf) {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with('#') || trimmed.is_empty() {
                    continue;
                }
                if trimmed == "-D" || trimmed.starts_with("-D ") || trimmed.starts_with("-D\t") {
                    findings.push(format!(
                        "audit rules contain global deletion (-D) in {fname}"
                    ));
                } else if trimmed == "-e 0"
                    || trimmed.starts_with("-e 0 ")
                    || trimmed.starts_with("-e 0\t")
                {
                    findings.push(format!(
                        "audit rules disable audit subsystem (-e 0) in {fname}"
                    ));
                } else if trimmed == "-b 0"
                    || trimmed.starts_with("-b 0 ")
                    || trimmed.starts_with("-b 0\t")
                {
                    findings.push(format!("audit buffer size set to 0 (-b 0) in {fname}"));
                }
            }
        }
    }

    // 4. Kernel boot parameter audit suppression (/proc/cmdline)
    let cmdline_paths = [root.join("proc/cmdline"), root.join("cmdline")];
    for cp in &cmdline_paths {
        if cp.is_file()
            && let Ok(content) = fs::read_to_string(cp)
            && content.contains("audit=0")
        {
            findings.push("kernel audit disabled via boot parameter (audit=0)".to_string());
        }
    }

    finish("audit", findings, 0)
}

// ----------------------------------------------------------------------------
// 3. Relocation Scout (Dynamic Linker & Relocation Hijacking)
// ----------------------------------------------------------------------------

pub fn scan_relocations() -> (String, u8, ModuleStatus) {
    scan_relocations_root(Path::new("/"))
}

pub fn scan_relocations_root(root: &Path) -> (String, u8, ModuleStatus) {
    let mut findings = Vec::new();
    let mut unread = 0u32;

    // 1. Audit /etc/ld.so.conf and /etc/ld.so.conf.d/*.conf
    let mut conf_files = Vec::new();
    let main_conf = root.join("etc/ld.so.conf");
    if main_conf.is_file() {
        conf_files.push(main_conf);
    }
    let conf_d = root.join("etc/ld.so.conf.d");
    if conf_d.is_dir()
        && let Ok(entries) = fs::read_dir(&conf_d)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("conf") {
                conf_files.push(p);
            }
        }
    }

    for cf in &conf_files {
        if let Ok(content) = fs::read_to_string(cf) {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with('#') || trimmed.is_empty() || trimmed.starts_with("include ")
                {
                    continue;
                }
                if trimmed.starts_with("/tmp")
                    || trimmed.starts_with("/dev/shm")
                    || trimmed.starts_with("/var/tmp")
                    || trimmed.starts_with("/home")
                    || trimmed.starts_with("/root")
                    || trimmed.starts_with("./")
                    || !trimmed.starts_with('/')
                {
                    findings.push(format!(
                        "ld.so.conf untrusted library search path: {trimmed}"
                    ));
                }
            }
        }
    }

    // 2. Audit running process environments (/proc/<pid>/environ) and maps (/proc/<pid>/maps)
    let proc_dir = if root.join("proc").is_dir() {
        root.join("proc")
    } else {
        root.to_path_buf()
    };

    for pid in list_pids(&proc_dir) {
        let pid_dir = proc_dir.join(pid.to_string());
        let exe = fs::read_link(pid_dir.join("exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();

        // 2a. Inspect /proc/<pid>/environ
        let env_path = pid_dir.join("environ");
        if let Ok(bytes) = fs::read(&env_path) {
            for var_bytes in bytes.split(|b| *b == 0) {
                if let Ok(var_str) = std::str::from_utf8(var_bytes)
                    && (var_str.starts_with("LD_LIBRARY_PATH=")
                        || var_str.starts_with("LD_AUDIT=")
                        || var_str.starts_with("LD_PRELOAD=")
                        || var_str.starts_with("LD_ORIGIN_PATH="))
                    && let Some((_, val)) = var_str.split_once('=')
                    && (val.contains("/tmp")
                        || val.contains("/dev/shm")
                        || val.contains("/var/tmp")
                        || val.contains("/home"))
                {
                    findings.push(format!(
                        "pid {pid} ({exe}) suspicious linker env: {var_str}"
                    ));
                }
            }
        }

        // 2b. Inspect /proc/<pid>/maps for suspicious library origins
        let maps_path = pid_dir.join("maps");
        if let Ok(content) = fs::read_to_string(&maps_path) {
            for line in content.lines() {
                if line.contains(".so") {
                    let mut parts = line.split_whitespace();
                    let _addr = parts.next();
                    let _perms = parts.next();
                    let _offset = parts.next();
                    let _dev = parts.next();
                    let _inode = parts.next();
                    if let Some(path) = parts.next()
                        && (path.starts_with("/tmp/")
                            || path.starts_with("/dev/shm/")
                            || path.starts_with("/var/tmp/")
                            || path.starts_with("/dev/"))
                    {
                        findings.push(format!(
                            "pid {pid} ({exe}) shared library loaded from untrusted path: {path}"
                        ));
                    }
                }
            }
        } else {
            unread += 1;
        }
    }

    finish("relocation", findings, unread)
}

// ----------------------------------------------------------------------------
// 4. Kmod Scout (DKOM Hidden Kernel Module & Syscall Hook Auditing)
// ----------------------------------------------------------------------------

pub fn scan_kmod() -> (String, u8, ModuleStatus) {
    scan_kmod_root(Path::new("/"))
}

pub fn scan_kmod_root(root: &Path) -> (String, u8, ModuleStatus) {
    let mut findings = Vec::new();
    let mut unread = 0;

    // 1. Double-blind comparison: /proc/modules vs /sys/module/*
    let proc_modules_path = if root.join("proc/modules").is_file() {
        root.join("proc/modules")
    } else {
        root.join("modules")
    };

    let mut loaded_modules = std::collections::HashSet::new();
    if let Ok(content) = fs::read_to_string(&proc_modules_path) {
        for line in content.lines() {
            if let Some(name) = line.split_whitespace().next() {
                loaded_modules.insert(name.replace('-', "_"));
            }
        }
    } else if root == Path::new("/") {
        unread += 1;
    }

    let sys_module_dir = root.join("sys/module");
    if sys_module_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&sys_module_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_dir() {
                    continue;
                }
                let raw_name = entry.file_name().to_string_lossy().into_owned();
                let norm_name = raw_name.replace('-', "_");

                // In Linux, loadable dynamic modules have an `initstate` file (e.g. "live\n")
                // or a `sections` subdirectory or `refcnt` file. Built-in kernel code does not.
                let is_loadable = p.join("initstate").exists()
                    || p.join("sections").is_dir()
                    || p.join("refcnt").exists();

                if is_loadable && !loaded_modules.is_empty() && !loaded_modules.contains(&norm_name)
                {
                    findings.push(format!(
                        "DKOM unlinked hidden kernel module in /sys/module/{raw_name} missing from /proc/modules (Rootkit T1014)"
                    ));
                }
            }
        }
    } else if root == Path::new("/") {
        unread += 1;
    }

    // 2. Syscall & kernel symbol hook detection in /proc/kallsyms
    let kallsyms_path = if root.join("proc/kallsyms").is_file() {
        root.join("proc/kallsyms")
    } else {
        root.join("kallsyms")
    };

    if let Ok(content) = fs::read_to_string(&kallsyms_path) {
        const ROOTKIT_SYMBOLS: &[&str] = &[
            "reptile_",
            "diamorphine_",
            "hook_sys_",
            "fh_install_hook",
            "sys_call_hook",
            "hijacked_sys_call_table",
            "orig_sys_call_table",
            "rootkit_",
            "rk_sys_",
        ];

        for (idx, line) in content.lines().enumerate() {
            if idx >= 50_000 {
                break;
            }
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if tokens.len() >= 3 {
                let sym_name = tokens[2];
                let sym_lower = sym_name.to_lowercase();
                for &marker in ROOTKIT_SYMBOLS {
                    if sym_lower.starts_with(marker) || sym_lower.contains(marker) {
                        findings.push(format!(
                            "suspicious rootkit symbol in /proc/kallsyms: {sym_name} [matches {marker}]"
                        ));
                        break;
                    }
                }
            }
        }
    }

    finish("kmod", findings, unread)
}

// ----------------------------------------------------------------------------
// Tests
// ----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn test_scan_packet_clean() {
        let dir = std::env::temp_dir().join(format!("outrider-pkt-clean-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let proc_net = dir.join("proc/net");
        fs::create_dir_all(&proc_net).unwrap();
        fs::write(
            proc_net.join("packet"),
            "sk       RefCnt Type Proto  Iface R Rmem   User   Inode\n",
        )
        .unwrap();

        let (msg, score, status) = scan_packet_root(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(status, ModuleStatus::Ok);
        assert_eq!(score, 0);
        assert!(msg.contains("no packet socket findings"));
    }

    #[test]
    fn test_scan_packet_threats() {
        let dir = std::env::temp_dir().join(format!("outrider-pkt-threat-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let proc_net = dir.join("proc/net");
        fs::create_dir_all(&proc_net).unwrap();

        // Write /proc/net/packet with an untrusted process socket and an unlinked socket
        let packet_content = "sk       RefCnt Type Proto  Iface R Rmem   User   Inode\n\
                              ffff8801 2      3    0003   2     1 0      0      99001\n\
                              ffff8802 2      3    0800   2     1 0      0      99002\n";
        fs::write(proc_net.join("packet"), packet_content).unwrap();

        // Process 4410 owns socket 99001 and runs from /tmp/malicious_sniffer
        let p4410_fd = dir.join("proc/4410/fd");
        fs::create_dir_all(&p4410_fd).unwrap();
        let _ = symlink(Path::new("socket:[99001]"), p4410_fd.join("3"));
        let _ = symlink(
            Path::new("/tmp/malicious_sniffer"),
            dir.join("proc/4410/exe"),
        );

        // Promiscuous interface on eth0
        let eth0 = dir.join("sys/class/net/eth0");
        fs::create_dir_all(&eth0).unwrap();
        fs::write(eth0.join("flags"), "0x1103\n").unwrap(); // 0x100 set

        let (msg, score, status) = scan_packet_root(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(status, ModuleStatus::Ok);
        assert!(score > 0);
        assert!(msg.contains("pid 4410 (/tmp/malicious_sniffer) untrusted raw packet socket"));
        assert!(msg.contains("unlinked raw packet socket (inode 99002, proto 0x0800)"));
        assert!(msg.contains("interface eth0 in promiscuous sniffing mode"));
    }

    #[test]
    fn test_scan_auditd_clean() {
        let dir = std::env::temp_dir().join(format!("outrider-audit-clean-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let etc_audit = dir.join("etc/audit");
        fs::create_dir_all(&etc_audit).unwrap();
        fs::write(
            etc_audit.join("auditd.conf"),
            "write_logs = yes\nlog_file = /var/log/audit/audit.log\n",
        )
        .unwrap();

        let (msg, score, status) = scan_auditd_root(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(status, ModuleStatus::Ok);
        assert_eq!(score, 0);
        assert!(msg.contains("no audit findings"));
    }

    #[test]
    fn test_scan_auditd_tampering() {
        let dir =
            std::env::temp_dir().join(format!("outrider-audit-tamper-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        // 1. Tampered auditd.conf
        let etc_audit = dir.join("etc/audit");
        fs::create_dir_all(&etc_audit).unwrap();
        fs::write(
            etc_audit.join("auditd.conf"),
            "write_logs = no\nlog_file = /dev/null\n",
        )
        .unwrap();

        // 2. Truncated audit log
        let var_log = dir.join("var/log/audit");
        fs::create_dir_all(&var_log).unwrap();
        fs::write(var_log.join("audit.log"), "").unwrap();

        // 3. Suppression in audit rules
        let rules_d = etc_audit.join("rules.d");
        fs::create_dir_all(&rules_d).unwrap();
        fs::write(rules_d.join("99-disable.rules"), "-D\n-e 0\n-b 0\n").unwrap();

        // 4. Kernel boot suppression
        let proc = dir.join("proc");
        fs::create_dir_all(&proc).unwrap();
        fs::write(
            proc.join("cmdline"),
            "BOOT_IMAGE=/vmlinuz root=/dev/sda1 audit=0 ro\n",
        )
        .unwrap();

        let (msg, score, status) = scan_auditd_root(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(status, ModuleStatus::Ok);
        assert!(score >= 60);
        assert!(msg.contains("auditd logging disabled (write_logs = no)"));
        assert!(msg.contains("auditd log_file redirected to /dev/null"));
        assert!(msg.contains("audit log zero-length / truncated"));
        assert!(msg.contains("audit rules contain global deletion (-D) in 99-disable.rules"));
        assert!(msg.contains("audit rules disable audit subsystem (-e 0) in 99-disable.rules"));
        assert!(msg.contains("audit buffer size set to 0 (-b 0) in 99-disable.rules"));
        assert!(msg.contains("kernel audit disabled via boot parameter (audit=0)"));
    }

    #[test]
    fn test_scan_relocations_clean() {
        let dir = std::env::temp_dir().join(format!("outrider-reloc-clean-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let etc = dir.join("etc");
        fs::create_dir_all(&etc).unwrap();
        fs::write(etc.join("ld.so.conf"), "/usr/lib\n/lib\n").unwrap();

        let (msg, score, status) = scan_relocations_root(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(status, ModuleStatus::Ok);
        assert_eq!(score, 0);
        assert!(msg.contains("no relocation findings"));
    }

    #[test]
    fn test_scan_relocations_threats() {
        let dir =
            std::env::temp_dir().join(format!("outrider-reloc-threat-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        // 1. Rogue ld.so.conf.d path
        let conf_d = dir.join("etc/ld.so.conf.d");
        fs::create_dir_all(&conf_d).unwrap();
        fs::write(
            conf_d.join("rogue.conf"),
            "/tmp/injected_libs\n/dev/shm/payload\n",
        )
        .unwrap();

        // 2. Process with LD_LIBRARY_PATH in environ and rogue .so mapping
        let p5200 = dir.join("proc/5200");
        fs::create_dir_all(&p5200).unwrap();
        let _ = symlink(Path::new("/usr/bin/python3"), p5200.join("exe"));

        let env_content = b"USER=root\0LD_LIBRARY_PATH=/tmp/payload\0PATH=/bin\0";
        fs::write(p5200.join("environ"), env_content).unwrap();

        let maps_content = "7f1234000-7f1235000 r-xp 00000000 00:01 1234 /tmp/payload/libhook.so\n\
                            7f1235000-7f1236000 r-xp 00000000 00:01 1235 /usr/lib/libc.so.6\n";
        fs::write(p5200.join("maps"), maps_content).unwrap();

        let (msg, score, status) = scan_relocations_root(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(status, ModuleStatus::Ok);
        assert!(score > 0);
        assert!(msg.contains("ld.so.conf untrusted library search path: /tmp/injected_libs"));
        assert!(msg.contains(
            "pid 5200 (/usr/bin/python3) suspicious linker env: LD_LIBRARY_PATH=/tmp/payload"
        ));
        assert!(msg.contains("pid 5200 (/usr/bin/python3) shared library loaded from untrusted path: /tmp/payload/libhook.so"));
    }

    #[test]
    fn test_scan_kmod_clean() {
        let dir = std::env::temp_dir().join(format!("outrider-kmod-clean-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let proc_dir = dir.join("proc");
        let sys_module = dir.join("sys/module");
        fs::create_dir_all(&proc_dir).unwrap();
        fs::create_dir_all(&sys_module).unwrap();

        // Legitimate loaded modules
        fs::write(
            proc_dir.join("modules"),
            "ext4 100000 1 - Live 0xffffffff\njbd2 50000 1 ext4, Live 0xffffffff\n",
        )
        .unwrap();

        // Matching sysfs entries
        let ext4_dir = sys_module.join("ext4");
        fs::create_dir_all(&ext4_dir).unwrap();
        fs::write(ext4_dir.join("initstate"), "live\n").unwrap();

        let jbd2_dir = sys_module.join("jbd2");
        fs::create_dir_all(&jbd2_dir).unwrap();
        fs::write(jbd2_dir.join("initstate"), "live\n").unwrap();

        let (msg, score, status) = scan_kmod_root(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(status, ModuleStatus::Ok);
        assert_eq!(score, 0);
        assert!(msg.contains("no kmod findings"));
    }

    #[test]
    fn test_scan_kmod_threats() {
        let dir = std::env::temp_dir().join(format!("outrider-kmod-threat-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let proc_dir = dir.join("proc");
        let sys_module = dir.join("sys/module");
        fs::create_dir_all(&proc_dir).unwrap();
        fs::create_dir_all(&sys_module).unwrap();

        // /proc/modules has only clean modules
        fs::write(
            proc_dir.join("modules"),
            "ext4 100000 1 - Live 0xffffffff\n",
        )
        .unwrap();

        // /sys/module has ext4 (legit) and reptile_rootkit (unlinked from /proc/modules)
        let ext4_dir = sys_module.join("ext4");
        fs::create_dir_all(&ext4_dir).unwrap();
        fs::write(ext4_dir.join("initstate"), "live\n").unwrap();

        let rk_dir = sys_module.join("reptile_rootkit");
        fs::create_dir_all(&rk_dir).unwrap();
        fs::write(rk_dir.join("initstate"), "live\n").unwrap();

        // /proc/kallsyms has hooked symbol
        let kallsyms_content = "ffffffff81000000 T startup_64\n\
                                ffffffff81010000 t reptile_hook_sys_read\n";
        fs::write(proc_dir.join("kallsyms"), kallsyms_content).unwrap();

        let (msg, score, status) = scan_kmod_root(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(status, ModuleStatus::Ok);
        assert!(score > 0);
        assert!(msg.contains("DKOM unlinked hidden kernel module in /sys/module/reptile_rootkit"));
        assert!(msg.contains("suspicious rootkit symbol in /proc/kallsyms: reptile_hook_sys_read"));
    }

    #[test]
    fn test_deep_audit_finish_sniffer_promisc_and_auditd_symlink() {
        // 1. finish() with unread > 0 and empty vs non-empty findings
        let (msg_err, score_err, status_err) = finish("relocation", Vec::new(), 3);
        assert_eq!(status_err, ModuleStatus::Error);
        assert_eq!(score_err, 0);
        assert!(msg_err.contains("3 relocation reads were not readable"));

        let (msg_ok, score_ok, status_ok) = finish("relocation", vec!["hit1".into()], 2);
        assert_eq!(status_ok, ModuleStatus::Ok);
        assert!(score_ok > 0);
        assert!(msg_ok.contains("2 relocation reads were not readable"));

        // 2. is_known_sniffer helper
        assert!(is_known_sniffer("/usr/sbin/tcpdump"));
        assert!(is_known_sniffer("/usr/bin/wireshark"));
        assert!(!is_known_sniffer("/usr/bin/python3"));

        // 3. scan_packet_root with trusted non-sniffer on ETH_P_ALL (0003) + IFF_PROMISC iface
        let dir = std::env::temp_dir().join(format!("outrider-deep-pkt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let proc_dir = dir.join("proc");
        let pid_fd = proc_dir.join("1234/fd");
        fs::create_dir_all(&pid_fd).unwrap();
        fs::create_dir_all(proc_dir.join("net")).unwrap();
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink("/usr/bin/python3", proc_dir.join("1234/exe"));
            let _ = std::os::unix::fs::symlink("socket:[9999]", pid_fd.join("3"));
        }
        fs::write(
            proc_dir.join("net/packet"),
            "sk RefCnt Type Proto Iface R Rmem User Inode\n\
             0000 1 3 0003 2 1 0 0 9999\n\
             0000 1 3 0003 2 1 0 0 0\n",
        )
        .unwrap();

        let net_dir = dir.join("sys/class/net");
        fs::create_dir_all(net_dir.join("lo")).unwrap();
        fs::write(net_dir.join("lo/flags"), "0x109\n").unwrap(); // lo ignored
        fs::create_dir_all(net_dir.join("eth0")).unwrap();
        fs::write(net_dir.join("eth0/flags"), "0x1103\n").unwrap(); // IFF_PROMISC (0x100)

        let (pkt_msg, pkt_score, pkt_status) = scan_packet_root(&dir);
        assert_eq!(pkt_status, ModuleStatus::Ok);
        assert!(pkt_score > 0);
        assert!(pkt_msg.contains("promiscuous packet capture socket ETH_P_ALL"));
        assert!(pkt_msg.contains("interface eth0 in promiscuous sniffing mode"));

        // 4. scan_auditd_root with symlinked audit.log and /etc/audit/audit.rules (-b 0)
        fs::create_dir_all(dir.join("etc/audit")).unwrap();
        fs::create_dir_all(dir.join("var/log/audit")).unwrap();
        fs::write(dir.join("etc/audit/audit.rules"), "# comment\n-b 0\n").unwrap();
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink("/dev/null", dir.join("var/log/audit/audit.log"));
        }
        let (aud_msg, aud_score, aud_status) = scan_auditd_root(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(aud_status, ModuleStatus::Ok);
        assert!(aud_score > 0);
        assert!(aud_msg.contains("audit log symlinked to /dev/null"));
        assert!(aud_msg.contains("audit buffer size set to 0 (-b 0)"));
    }
}
