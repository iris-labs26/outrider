//! Linux persistence reads. Fixed paths only. No shell and no `systemctl`.
//!
//! A directory that is not present is `Unsupported` for that one check.
//! A path under `/usr/`, `/bin/`, `/sbin/`, `/lib/`, or `/lib64/` is the
//! package boundary. `ExecStart=/usr/bin/true` does not score.
//! `ExecStart=/tmp/x` does.

use std::fs;
use std::path::{Path, PathBuf};

use crate::core::verdict_engine::ModuleStatus;

use super::{CAP, MAX_FINDINGS, POINTS};

const TRUSTED: &[&str] = &["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"];
const WALK_CAP: usize = 20_000;

pub fn scan_modules() -> (String, u8, ModuleStatus) {
    scan_modules_root(Path::new("/"))
}

pub fn scan_preload() -> (String, u8, ModuleStatus) {
    scan_preload_root(Path::new("/"))
}

pub fn scan_cron() -> (String, u8, ModuleStatus) {
    scan_cron_root(Path::new("/"))
}

pub fn scan_login() -> (String, u8, ModuleStatus) {
    scan_login_root(Path::new("/"))
}

pub fn scan_units() -> (String, u8, ModuleStatus) {
    scan_units_root(Path::new("/"))
}

pub fn scan_pam() -> (String, u8, ModuleStatus) {
    scan_pam_root(Path::new("/"))
}

pub fn scan_modules_root(root: &Path) -> (String, u8, ModuleStatus) {
    let modules_path = root.join("proc/modules");
    let text = match fs::read_to_string(&modules_path) {
        Ok(text) => text,
        Err(_) => {
            return (
                format!("cannot read {}", modules_path.display()),
                0,
                ModuleStatus::Error,
            );
        }
    };
    let release_path = root.join("proc/sys/kernel/osrelease");
    let release = match fs::read_to_string(&release_path) {
        Ok(text) => text.trim().to_string(),
        Err(_) => {
            return (
                format!("cannot read {}", release_path.display()),
                0,
                ModuleStatus::Error,
            );
        }
    };
    if release.is_empty() || release.contains('/') || release.contains("..") {
        return ("kernel release is empty".into(), 0, ModuleStatus::Error);
    }
    let tree = root.join("lib/modules").join(&release);
    if !tree.is_dir() {
        return (
            format!("module directory {} is not present", tree.display()),
            0,
            ModuleStatus::Unsupported,
        );
    }
    let index = match index_module_tree(&tree) {
        ModuleTreeIndex::Ready(map) => map,
        ModuleTreeIndex::Truncated => {
            return (
                "module tree exceeded 50000 entries".into(),
                0,
                ModuleStatus::Error,
            );
        }
    };

    let mut findings = Vec::new();
    for name in module_names(&text) {
        match index.get(&normalize_mod_name(&name)) {
            Some(None) => {}
            Some(Some(path)) => findings.push(format!("module {name} at {}", path.display())),
            None => findings.push(format!("module {name} has no file under lib/modules")),
        }
    }

    let tainted_path = root.join("proc/sys/kernel/tainted");
    if let Ok(text) = fs::read_to_string(&tainted_path)
        && let Ok(taint_val) = text.trim().parse::<u64>()
    {
        for taint_desc in parse_kernel_taint(taint_val) {
            findings.push(format!("kernel taint: {taint_desc}"));
        }
    }

    scored("module", findings)
}

/// Parses Linux kernel taint flags into forensic diagnostic indicators.
pub fn parse_kernel_taint(taint: u64) -> Vec<&'static str> {
    let mut flags = Vec::new();
    if taint & (1 << 0) != 0 {
        flags.push("Proprietary module (P)");
    }
    if taint & (1 << 1) != 0 {
        flags.push("Forced module load (F)");
    }
    if taint & (1 << 12) != 0 {
        flags.push("Out-of-tree module (O)");
    }
    if taint & (1 << 13) != 0 {
        flags.push("Unsigned module (E)");
    }
    flags
}

pub fn scan_preload_root(root: &Path) -> (String, u8, ModuleStatus) {
    let mut findings = Vec::new();
    let preload = root.join("etc/ld.so.preload");
    if preload.is_file() {
        match fs::read_to_string(&preload) {
            Ok(text) => findings.extend(preload_file_findings(&text)),
            Err(_) => {
                return (
                    format!("cannot read {}", preload.display()),
                    0,
                    ModuleStatus::Error,
                );
            }
        }
    }
    let proc = root.join("proc");
    if proc.is_dir()
        && let Ok(pids) = super::list_pids_pub(&proc)
    {
        for pid in pids {
            let path = proc.join(pid.to_string()).join("environ");
            if let Ok(bytes) = fs::read(&path) {
                let text = String::from_utf8_lossy(&bytes);
                for value in ld_preload_values(&text) {
                    if !trusted_path(&value) {
                        findings.push(format!("pid {pid} LD_PRELOAD {value}"));
                    }
                }
            }
        }
    }
    let core_pattern = root.join("proc/sys/kernel/core_pattern");
    if core_pattern.is_file()
        && let Ok(text) = fs::read_to_string(&core_pattern)
    {
        let text = text.trim();
        if let Some(cmd) = text.strip_prefix('|') {
            let cmd = cmd.trim();
            if let Some(first) = cmd.split_whitespace().next()
                && !trusted_path(first)
            {
                findings.push(format!("core_pattern pipe {first}"));
            }
        }
    }
    scored("preload", findings)
}

pub fn scan_cron_root(root: &Path) -> (String, u8, ModuleStatus) {
    let files = [
        root.join("etc/crontab"),
        root.join("etc/cron.d"),
        root.join("var/spool/cron"),
        root.join("var/spool/cron/crontabs"),
    ];
    if files.iter().all(|path| !path.exists()) {
        return (
            "cron directories are not present".into(),
            0,
            ModuleStatus::Unsupported,
        );
    }
    let mut findings = Vec::new();
    for path in &files {
        collect_text_paths(path, &mut findings);
    }
    scored("cron", findings)
}

pub fn scan_login_root(root: &Path) -> (String, u8, ModuleStatus) {
    let files = [root.join("etc/profile"), root.join("etc/bash.bashrc")];
    if files.iter().all(|path| !path.exists()) {
        return (
            "login scripts are not present".into(),
            0,
            ModuleStatus::Unsupported,
        );
    }
    let mut findings = Vec::new();
    for path in &files {
        if path.is_file() {
            match fs::read_to_string(path) {
                Ok(text) => findings.extend(untrusted_absolute_paths(&text)),
                Err(_) => {
                    return (
                        format!("cannot read {}", path.display()),
                        0,
                        ModuleStatus::Error,
                    );
                }
            }
        }
    }
    scored("login", findings)
}

pub fn scan_units_root(root: &Path) -> (String, u8, ModuleStatus) {
    let dirs = [
        root.join("etc/systemd/system"),
        root.join("run/systemd/system"),
    ];
    if dirs.iter().all(|path| !path.is_dir()) {
        return (
            "systemd unit directories are not present".into(),
            0,
            ModuleStatus::Unsupported,
        );
    }
    let mut findings = Vec::new();
    for dir in &dirs {
        if !dir.is_dir() {
            continue;
        }
        match unit_findings(dir) {
            Ok(lines) => findings.extend(lines),
            Err(err) => return (err, 0, ModuleStatus::Error),
        }
    }
    let gen_dirs = [
        root.join("etc/systemd/system-generators"),
        root.join("run/systemd/system-generators"),
    ];
    for dir in &gen_dirs {
        if dir.is_dir()
            && let Ok(entries) = fs::read_dir(dir)
        {
            for entry in entries.flatten() {
                let path = entry.path();
                let path_str = path.to_string_lossy();
                if path.is_file() && !trusted_path(&path_str) {
                    findings.push(format!("generator {}", path.display()));
                }
            }
        }
    }
    scored("unit", findings)
}

/// `ExecStart` program paths from a unit file.
pub fn exec_start_paths(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some(rest) = line.strip_prefix("ExecStart=") else {
            continue;
        };
        let mut rest = rest.trim();
        while rest.starts_with(['-', '@', '+', '!', ':']) {
            rest = rest[1..].trim_start();
        }
        if let Some(path) = first_token(rest)
            && path.starts_with('/')
        {
            out.push(path);
        }
    }
    out
}

fn scored(kind: &str, mut findings: Vec<String>) -> (String, u8, ModuleStatus) {
    findings.truncate(MAX_FINDINGS);
    if findings.is_empty() {
        return (format!("no {kind} findings"), 0, ModuleStatus::Ok);
    }
    let score = ((findings.len() as u16) * POINTS).min(CAP) as u8;
    (findings.join("; "), score, ModuleStatus::Ok)
}

fn module_names(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| !name.is_empty())
        .map(|name| name.to_string())
        .collect()
}

const MODULE_WALK_CAP: usize = 50_000;

enum ModuleTreeIndex {
    Ready(std::collections::HashMap<String, Option<PathBuf>>),
    Truncated,
}

fn normalize_mod_name(name: &str) -> String {
    name.replace('-', "_")
}

fn strip_ko_suffix(file: &str) -> Option<&str> {
    file.strip_suffix(".ko")
        .or_else(|| file.strip_suffix(".ko.xz"))
        .or_else(|| file.strip_suffix(".ko.zst"))
        .or_else(|| file.strip_suffix(".ko.gz"))
}

/// Walks `/lib/modules/<release>` once (skipping symlinks such as `build/` and `source/`)
/// and indexes normalized `.ko*` module stems in O(tree) time.
fn index_module_tree(tree: &Path) -> ModuleTreeIndex {
    let mut index: std::collections::HashMap<String, Option<PathBuf>> =
        std::collections::HashMap::new();
    let mut stack = vec![tree.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > MODULE_WALK_CAP {
                return ModuleTreeIndex::Truncated;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if ft.is_dir() {
                stack.push(path);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let Some(file) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let Some(stem) = strip_ko_suffix(file) else {
                continue;
            };
            let key = normalize_mod_name(stem);
            if path_under_kernel(&path, tree) {
                index.insert(key, None);
            } else {
                index.entry(key).or_insert_with(|| Some(path));
            }
        }
    }
    ModuleTreeIndex::Ready(index)
}

fn path_under_kernel(path: &Path, tree: &Path) -> bool {
    path.strip_prefix(tree)
        .ok()
        .and_then(|rel| rel.components().next())
        .is_some_and(|part| part.as_os_str() == "kernel")
}

fn preload_file_findings(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !trusted_path(line) {
            out.push(format!("ld.so.preload {line}"));
        }
    }
    out
}

fn ld_preload_values(environ: &str) -> Vec<String> {
    let mut out = Vec::new();
    for entry in environ.split('\0') {
        let Some(value) = entry.strip_prefix("LD_PRELOAD=") else {
            continue;
        };
        for part in value.split([':', ' ']) {
            if !part.is_empty() {
                out.push(part.to_string());
            }
        }
    }
    out
}

fn is_benign_abs_token(token: &str) -> bool {
    if token == "/" || token.starts_with("//") {
        return true;
    }
    if trusted_path(token) {
        return true;
    }
    const BENIGN_PREFIXES: &[&str] = &["/etc/", "/dev/null", "/run/", "/var/run/"];
    BENIGN_PREFIXES
        .iter()
        .any(|prefix| token == prefix.trim_end_matches('/') || token.starts_with(prefix))
}

fn untrusted_absolute_paths(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let trimmed = raw_line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        for raw_token in trimmed.split_whitespace() {
            if raw_token.starts_with('#') {
                break;
            }
            let token = raw_token.trim_matches(|c| matches!(c, '"' | '\'' | ';' | '(' | ')' | ','));
            if token.starts_with('/') && !is_benign_abs_token(token) {
                out.push(token.to_string());
            }
        }
    }
    out
}

fn trusted_path(path: &str) -> bool {
    TRUSTED.iter().any(|prefix| path.starts_with(prefix))
        || crate::core::Whitelist::is_operator_linux_dir(path)
}

fn first_token(text: &str) -> Option<String> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if let Some(rest) = text.strip_prefix('"') {
        let end = rest.find('"').unwrap_or(rest.len());
        return Some(rest[..end].to_string());
    }
    Some(text.split_whitespace().next()?.to_string())
}

fn collect_text_paths(path: &Path, findings: &mut Vec<String>) {
    if path.is_file() {
        if let Ok(text) = fs::read_to_string(path) {
            findings.extend(untrusted_absolute_paths(&text));
        }
        return;
    }
    if !path.is_dir() {
        return;
    }
    let mut stack = vec![path.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > WALK_CAP {
                return;
            }
            let child = entry.path();
            if child.is_dir() {
                stack.push(child);
            } else if let Ok(text) = fs::read_to_string(&child) {
                findings.extend(untrusted_absolute_paths(&text));
            }
        }
    }
}

fn unit_findings(dir: &Path) -> Result<Vec<String>, String> {
    let mut findings = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    let mut seen = 0usize;
    while let Some(current) = stack.pop() {
        let entries =
            fs::read_dir(&current).map_err(|_| format!("cannot read {}", current.display()))?;
        for entry in entries.flatten() {
            seen += 1;
            if seen > WALK_CAP {
                return Err("unit tree exceeded 20000 entries".into());
            }
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            for program in exec_start_paths(&text) {
                if !trusted_path(&program) {
                    findings.push(format!("ExecStart {program}"));
                }
            }
        }
    }
    Ok(findings)
}

pub fn scan_pam_root(root: &Path) -> (String, u8, ModuleStatus) {
    let pam_d = root.join("etc/pam.d");
    let pam_conf = root.join("etc/pam.conf");
    if !pam_d.is_dir() && !pam_conf.is_file() {
        return (
            format!("PAM config {} is not present", pam_d.display()),
            0,
            ModuleStatus::Unsupported,
        );
    }

    let mut findings = Vec::new();

    // 1. Audit /etc/pam.d/ files
    if let Ok(entries) = fs::read_dir(&pam_d) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file()
                && let Ok(text) = fs::read_to_string(&path)
            {
                let file_name = entry.file_name();
                let file_str = file_name.to_string_lossy();
                for line in text.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    if let Some(finding) = audit_pam_line(&file_str, line) {
                        findings.push(finding);
                    }
                }
            }
        }
    }

    // 2. Audit /etc/pam.conf if present
    if let Ok(text) = fs::read_to_string(&pam_conf) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(finding) = audit_pam_line("pam.conf", line) {
                findings.push(finding);
            }
        }
    }

    // 3. Audit SSH authorized_keys files for backdoor directives
    audit_ssh_authorized_keys(root, &mut findings);

    // 4. Audit /etc/security/pam_env.conf or environment overrides for preload / audit hooks
    let pam_env = root.join("etc/security/pam_env.conf");
    if let Ok(text) = fs::read_to_string(&pam_env) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.contains("LD_PRELOAD")
                || line.contains("LD_AUDIT")
                || line.contains("LD_LIBRARY_PATH")
            {
                findings.push(format!("pam_env dangerous override: {line}"));
            }
        }
    }

    findings.sort();
    findings.dedup();
    scored("pam", findings)
}

fn audit_pam_line(file: &str, line: &str) -> Option<String> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 3 {
        return None;
    }
    let module_idx = if tokens[1].starts_with('[') {
        let mut idx = 1;
        while idx < tokens.len() && !tokens[idx].ends_with(']') {
            idx += 1;
        }
        idx + 1
    } else {
        2
    };

    if module_idx >= tokens.len() {
        return None;
    }

    let mod_path = tokens[module_idx];
    if mod_path.starts_with('/') {
        let is_standard_pam = mod_path.starts_with("/lib/security/")
            || mod_path.starts_with("/lib64/security/")
            || mod_path.starts_with("/usr/lib/security/")
            || mod_path.starts_with("/usr/lib64/security/")
            || mod_path.starts_with("/usr/lib/x86_64-linux-gnu/security/")
            || mod_path.starts_with("/usr/lib/aarch64-linux-gnu/security/");
        if !is_standard_pam {
            return Some(format!("pam.d/{file} non-standard module path: {mod_path}"));
        }
    }

    if mod_path.ends_with("pam_exec.so") {
        let args = tokens[module_idx + 1..].join(" ");
        for token in &tokens[module_idx + 1..] {
            if token.starts_with('/') && !trusted_path(token) {
                return Some(format!("pam.d/{file} pam_exec untrusted binary: {token}"));
            }
        }
        if args.contains("expose_authtok") {
            return Some(format!(
                "pam.d/{file} pam_exec exposes authentication token"
            ));
        }
    }

    if mod_path.ends_with("pam_userdb.so") {
        for token in &tokens[module_idx + 1..] {
            if let Some(db) = token.strip_prefix("db=")
                && db.starts_with('/')
                && !trusted_path(db)
            {
                return Some(format!("pam.d/{file} pam_userdb untrusted db: {db}"));
            }
        }
    }

    None
}

fn audit_ssh_authorized_keys(root: &Path, findings: &mut Vec<String>) {
    let mut key_files = Vec::new();
    let root_ssh = root.join("root/.ssh/authorized_keys");
    if root_ssh.is_file() {
        key_files.push(root_ssh);
    }
    let etc_ssh_keys = root.join("etc/ssh/authorized_keys");
    if etc_ssh_keys.is_file() {
        key_files.push(etc_ssh_keys);
    }
    let home_dir = root.join("home");
    if let Ok(entries) = fs::read_dir(&home_dir) {
        for entry in entries.flatten() {
            let ak = entry.path().join(".ssh/authorized_keys");
            if ak.is_file() {
                key_files.push(ak);
            }
        }
    }

    for kf in key_files {
        if let Ok(text) = fs::read_to_string(&kf) {
            let rel = kf.strip_prefix(root).unwrap_or(&kf);
            for (line_no, line) in text.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if trimmed.starts_with("command=") || trimmed.contains(" command=") {
                    findings.push(format!(
                        "ssh authorized_keys {}:{} forced command hook",
                        rel.display(),
                        line_no + 1
                    ));
                }
                if trimmed.starts_with("environment=") || trimmed.contains(" environment=") {
                    findings.push(format!(
                        "ssh authorized_keys {}:{} environment injection",
                        rel.display(),
                        line_no + 1
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_start_tmp_scores_and_usr_bin_does_not() {
        let text = "\
[Service]
ExecStart=/usr/bin/true
ExecStart=/tmp/x --flag
ExecStart=-/usr/bin/true
# ExecStart=/tmp/ignored
";
        let paths = exec_start_paths(text);
        assert!(paths.contains(&"/usr/bin/true".to_string()));
        assert!(paths.contains(&"/tmp/x".to_string()));
        let untrusted: Vec<_> = paths.into_iter().filter(|p| !trusted_path(p)).collect();
        assert_eq!(untrusted, vec!["/tmp/x".to_string()]);
    }

    #[test]
    fn unit_fixture_scores_fifteen() {
        let dir = std::env::temp_dir().join(format!("outrider-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let unit_dir = dir.join("etc/systemd/system");
        fs::create_dir_all(&unit_dir).unwrap();
        fs::write(
            unit_dir.join("lab.service"),
            "[Service]\nExecStart=/tmp/x\nExecStart=/usr/bin/true\n",
        )
        .unwrap();
        let (message, score, status) = scan_units_root(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(status, ModuleStatus::Ok);
        assert_eq!(score, 15);
        assert!(message.contains("/tmp/x"));
        assert!(!message.contains("/usr/bin/true"));
    }

    #[test]
    fn missing_unit_directory_is_unsupported() {
        let dir = std::env::temp_dir().join(format!("outrider-no-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (message, score, status) = scan_units_root(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(status, ModuleStatus::Unsupported);
        assert_eq!(score, 0);
        assert!(message.contains("not present"));
    }

    #[test]
    fn unpackaged_module_scores() {
        let dir = std::env::temp_dir().join(format!("outrider-kmod-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/sys/kernel")).unwrap();
        fs::write(dir.join("proc/sys/kernel/osrelease"), "1.0.0-test\n").unwrap();
        fs::write(dir.join("proc/modules"), "labmod 1 0 - Live 0x1\n").unwrap();
        let extra = dir.join("lib/modules/1.0.0-test/extra");
        fs::create_dir_all(&extra).unwrap();
        fs::write(extra.join("labmod.ko"), b"").unwrap();
        let (message, score, status) = scan_modules_root(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(status, ModuleStatus::Ok);
        assert_eq!(score, 15);
        assert!(message.contains("labmod"));
    }

    #[test]
    fn core_pattern_pipe_untrusted_scores() {
        let dir = std::env::temp_dir().join(format!("outrider-core-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let kernel_dir = dir.join("proc/sys/kernel");
        fs::create_dir_all(&kernel_dir).unwrap();
        fs::write(
            kernel_dir.join("core_pattern"),
            "|/tmp/crash_handler.sh %p\n",
        )
        .unwrap();
        let (message, score, status) = scan_preload_root(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(status, ModuleStatus::Ok);
        assert_eq!(score, 15);
        assert!(message.contains("core_pattern pipe /tmp/crash_handler.sh"));
    }

    #[test]
    fn generator_script_untrusted_scores() {
        let dir = std::env::temp_dir().join(format!("outrider-gen-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let gen_dir = dir.join("etc/systemd/system-generators");
        fs::create_dir_all(&gen_dir).unwrap();
        fs::create_dir_all(dir.join("etc/systemd/system")).unwrap();
        fs::write(gen_dir.join("evil-gen"), "#!/bin/sh\n").unwrap();
        let (message, score, status) = scan_units_root(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(status, ModuleStatus::Ok);
        assert_eq!(score, 15);
        assert!(message.contains("generator"));
        assert!(message.contains("evil-gen"));
    }

    #[test]
    fn test_parse_kernel_taint() {
        assert!(parse_kernel_taint(0).is_empty());
        let flags = parse_kernel_taint((1 << 0) | (1 << 1) | (1 << 12) | (1 << 13));
        assert!(flags.contains(&"Proprietary module (P)"));
        assert!(flags.contains(&"Forced module load (F)"));
        assert!(flags.contains(&"Out-of-tree module (O)"));
        assert!(flags.contains(&"Unsigned module (E)"));
    }

    #[test]
    fn test_scan_preload_environ_and_file() {
        let dir = std::env::temp_dir().join(format!("outrider-preload-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        // 1. ld.so.preload with untrusted path
        let etc = dir.join("etc");
        fs::create_dir_all(&etc).unwrap();
        fs::write(
            etc.join("ld.so.preload"),
            "/tmp/injected.so\n/usr/lib/clean.so\n",
        )
        .unwrap();

        // 2. proc/<pid>/environ with LD_PRELOAD
        let proc_10 = dir.join("proc/10");
        fs::create_dir_all(&proc_10).unwrap();
        let mut environ_bytes = Vec::new();
        environ_bytes.extend_from_slice(b"USER=root\0LD_PRELOAD=/opt/malware.so\0HOME=/root\0");
        fs::write(proc_10.join("environ"), environ_bytes).unwrap();

        let (message, score, status) = scan_preload_root(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(status, ModuleStatus::Ok);
        assert!(score > 0);
        assert!(message.contains("/tmp/injected.so"));
        assert!(message.contains("/opt/malware.so"));
    }

    #[test]
    fn test_scan_cron_and_login_scripts() {
        let dir = std::env::temp_dir().join(format!("outrider-cron-login-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        // 1. Cron test
        let etc = dir.join("etc");
        fs::create_dir_all(&etc).unwrap();
        fs::write(etc.join("crontab"), "* * * * * root /tmp/evil_cron.sh\n").unwrap();
        let (cron_msg, cron_score, cron_status) = scan_cron_root(&dir);
        assert_eq!(cron_status, ModuleStatus::Ok);
        assert!(cron_score > 0);
        assert!(cron_msg.contains("/tmp/evil_cron.sh"));

        // 2. Login script test (comments, `/`, `/etc/...`, `/dev/null`, `/run/...` must not false-positive)
        fs::write(
            etc.join("profile"),
            "# /etc/profile header comment with /tmp/comment_only\n\
             [ -d / ] && [ -d /run/systemd/system ] && . /etc/bash.bashrc > /dev/null\n\
             export PATH=$PATH\n\
             /tmp/login_stealer.sh\n",
        )
        .unwrap();
        let (login_msg, login_score, login_status) = scan_login_root(&dir);
        assert_eq!(login_status, ModuleStatus::Ok);
        assert!(login_score > 0);
        assert!(login_msg.contains("/tmp/login_stealer.sh"));
        assert!(!login_msg.contains("/tmp/comment_only"));
        assert!(!login_msg.contains("/etc/bash.bashrc"));
        assert!(!login_msg.contains("/dev/null"));
        assert!(!login_msg.contains("/run/systemd"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_scan_pam_root() {
        let dir = std::env::temp_dir().join(format!("outrider-pam-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        // Missing pam dir is Unsupported
        let (msg, score, status) = scan_pam_root(&dir);
        assert_eq!(status, ModuleStatus::Unsupported);
        assert_eq!(score, 0);
        assert!(msg.contains("not present"));

        let pam_d = dir.join("etc/pam.d");
        fs::create_dir_all(&pam_d).unwrap();

        // Standard line -> no findings
        fs::write(
            pam_d.join("common-auth"),
            "auth [success=1 default=ignore] pam_unix.so nullok_secure\nauth requisite pam_deny.so\n",
        ).unwrap();

        let (msg, score, status) = scan_pam_root(&dir);
        assert_eq!(status, ModuleStatus::Ok);
        assert_eq!(score, 0);
        assert!(msg.contains("no pam findings"));

        // Malicious lines: non-standard path and pam_exec untrusted
        fs::write(
            pam_d.join("sshd"),
            "auth required /tmp/backdoor_pam.so\nauth optional pam_exec.so /tmp/pwn.sh expose_authtok\n",
        ).unwrap();

        // SSH backdoor authorized_keys
        let root_ssh = dir.join("root/.ssh");
        fs::create_dir_all(&root_ssh).unwrap();
        fs::write(
            root_ssh.join("authorized_keys"),
            "command=\"/tmp/evil_shell\" ssh-rsa AAAA... admin@host\n",
        )
        .unwrap();

        let (msg, score, status) = scan_pam_root(&dir);
        assert_eq!(status, ModuleStatus::Ok);
        assert!(score > 0);
        assert!(msg.contains("non-standard module path"));
        assert!(msg.contains("pam_exec untrusted binary"));
        assert!(msg.contains("forced command hook"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_scan_live_entrypoints() {
        // Exercise live system root wrappers
        let _ = scan_modules();
        let _ = scan_preload();
        let _ = scan_cron();
        let _ = scan_login();
        let _ = scan_units();
        let _ = scan_pam();
    }

    #[test]
    fn test_persist_edge_cases_and_taint_flags() {
        let dir =
            std::env::temp_dir().join(format!("outrider-persist-edge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/sys/kernel")).unwrap();

        // Missing /proc/modules -> Error
        let (msg, _, status) = scan_modules_root(&dir);
        assert_eq!(status, ModuleStatus::Error);
        assert!(msg.contains("cannot read"));

        // Missing osrelease -> Error
        fs::write(dir.join("proc/modules"), "evilmod 16384 0 - Live 0x0\n").unwrap();
        let (msg, _, status) = scan_modules_root(&dir);
        assert_eq!(status, ModuleStatus::Error);
        assert!(msg.contains("cannot read"));

        // Invalid osrelease -> Error
        fs::write(dir.join("proc/sys/kernel/osrelease"), "../bad\n").unwrap();
        let (msg, _, status) = scan_modules_root(&dir);
        assert_eq!(status, ModuleStatus::Error);
        assert!(msg.contains("kernel release is empty"));

        // Missing /lib/modules/<rel> -> Unsupported
        fs::write(dir.join("proc/sys/kernel/osrelease"), "6.8.0-test\n").unwrap();
        let (msg, _, status) = scan_modules_root(&dir);
        assert_eq!(status, ModuleStatus::Unsupported);
        assert!(msg.contains("not present"));

        // Present /lib/modules/<rel> + missing module + tainted kernel
        fs::create_dir_all(dir.join("lib/modules/6.8.0-test")).unwrap();
        fs::write(dir.join("proc/sys/kernel/tainted"), "8193\n").unwrap(); // bits 0 and 13
        let (msg, score, status) = scan_modules_root(&dir);
        assert_eq!(status, ModuleStatus::Ok);
        assert!(score > 0);
        assert!(msg.contains("has no file under lib/modules"));
        assert!(msg.contains("kernel taint:"));

        // All taint bits
        let all_taints = parse_kernel_taint(u64::MAX);
        assert_eq!(all_taints.len(), 4);

        // Hyphen/underscore normalization + symlinked build/ directory should not hit WALK_CAP or mismatch
        let norm_dir =
            std::env::temp_dir().join(format!("outrider-mod-norm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&norm_dir);
        fs::create_dir_all(norm_dir.join("proc/sys/kernel")).unwrap();
        fs::create_dir_all(norm_dir.join("lib/modules/6.8.0-norm/kernel/sound")).unwrap();
        fs::write(
            norm_dir.join("proc/modules"),
            "snd_hda_intel 16384 0 - Live 0x0\n",
        )
        .unwrap();
        fs::write(norm_dir.join("proc/sys/kernel/osrelease"), "6.8.0-norm\n").unwrap();
        fs::write(
            norm_dir.join("lib/modules/6.8.0-norm/kernel/sound/snd-hda-intel.ko.zst"),
            b"fake",
        )
        .unwrap();
        #[cfg(unix)]
        {
            let big_headers = norm_dir.join("usr_headers_symlink_target");
            fs::create_dir_all(&big_headers).unwrap();
            fs::write(big_headers.join("header.h"), b"fake").unwrap();
            std::os::unix::fs::symlink(&big_headers, norm_dir.join("lib/modules/6.8.0-norm/build"))
                .unwrap();
        }
        let (nmsg, nscore, nstat) = scan_modules_root(&norm_dir);
        assert_eq!(nstat, ModuleStatus::Ok);
        assert_eq!(nscore, 0, "unexpected module findings: {nmsg}");
        let _ = fs::remove_dir_all(&norm_dir);

        // Missing cron & login -> Unsupported
        let (cmsg, _, cstat) = scan_cron_root(&dir);
        assert_eq!(cstat, ModuleStatus::Unsupported);
        assert!(cmsg.contains("not present"));

        let (lmsg, _, lstat) = scan_login_root(&dir);
        assert_eq!(lstat, ModuleStatus::Unsupported);
        assert!(lmsg.contains("not present"));

        let _ = fs::remove_dir_all(&dir);
    }
}
