//! Whitelist: Forensic Baseline Management
//!
//! Default matches are Windows directory boundaries and a few browser file
//! names. OEM and lab names belong in the optional operator file, not in
//! this binary. File names match the last path component.

#[cfg(any(windows, target_os = "linux", test))]
use std::path::Path;
use std::sync::RwLock;

/// A set of patterns and rules for identifying legitimate system artifacts.
#[cfg(any(windows, target_os = "linux", test))]
pub struct Whitelist;

/// Entries from the operator's local allowlist file.
#[cfg(any(windows, target_os = "linux", test))]
#[derive(Clone, Debug, Default)]
pub struct OperatorAllowlist {
    dirs: Vec<String>,
    jit: Vec<String>,
    tasks: Vec<String>,
    pipes: Vec<String>,
    drivers: Vec<String>,
    userinit: Vec<String>,
}

#[cfg(any(windows, target_os = "linux", test))]
static EXTRA: RwLock<OperatorAllowlist> = RwLock::new(OperatorAllowlist {
    dirs: Vec::new(),
    jit: Vec::new(),
    tasks: Vec::new(),
    pipes: Vec::new(),
    drivers: Vec::new(),
    userinit: Vec::new(),
});

#[cfg(any(windows, target_os = "linux", test))]
const DRIVER_DIRS: &[&str] = &[
    r"c:\windows\system32\drivers\",
    r"c:\windows\system32\driverstore\",
    r"c:\windows\syswow64\drivers\",
];

#[cfg(any(windows, target_os = "linux", test))]
const TRUSTED_DIRS: &[&str] = &[
    r"c:\windows\",
    r"c:\program files\",
    r"c:\program files (x86)\",
    r"c:\programdata\microsoft\windows defender\platform\",
];

/// Writable locations that stay findings even though they sit under Windows.
#[cfg(any(windows, target_os = "linux", test))]
const UNTRUSTED_DIRS: &[&str] = &[r"c:\windows\temp\", r"c:\windows\systemtemp\"];

#[cfg(any(windows, target_os = "linux", test))]
const JIT_FILES: &[&str] = &[
    "msedge.exe",
    "msedgewebview2.exe",
    "chrome.exe",
    "firefox.exe",
    "runtimebroker.exe",
    "virtualbox.exe",
    "virtualboxvm.exe",
    "vboxheadless.exe",
    "vmware-vmx.exe",
];

#[cfg(any(windows, target_os = "linux", test))]
const WINDOWS_PIPES: &[&str] = &[
    "lsass", "spoolss", "wininit", "epmapper", "atsvc", "ntsvcs", "scerpc",
];

#[cfg(any(windows, target_os = "linux", test))]
const USERINIT_FILES: &[&str] = &["userinit.exe"];

#[cfg(any(windows, target_os = "linux", test))]
const SYSTEM32_DIRS: &[&str] = &[r"c:\windows\system32\", r"c:\windows\syswow64\"];

#[cfg(any(windows, target_os = "linux", test))]
impl Whitelist {
    /// Loads the operator file. Later checks see these entries beside the defaults.
    pub fn install_from_path(path: &Path) -> Result<(), String> {
        let text = std::fs::read_to_string(path).map_err(|err| err.to_string())?;
        let parsed = Self::parse_allowlist(&text);
        match EXTRA.write() {
            Ok(mut guard) => {
                *guard = parsed;
                Ok(())
            }
            Err(_) => Err("allowlist lock was poisoned".into()),
        }
    }

    /// Parses `kind: value` lines. `#` comments and blank lines are ignored.
    ///
    /// Kinds: `dir`, `jit`, `task`, `pipe`, `driver`, `userinit`.
    /// A `dir` or `driver` value must be a directory prefix ending in a slash.
    pub fn parse_allowlist(text: &str) -> OperatorAllowlist {
        let mut parsed = OperatorAllowlist::default();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((kind, value)) = line.split_once(':') else {
                continue;
            };
            let kind = kind.trim().to_lowercase();
            let value = normalize_path(value.trim());
            if value.is_empty() {
                continue;
            }
            match kind.as_str() {
                "dir" if value.ends_with('\\') => parsed.dirs.push(value),
                "driver" if value.ends_with('\\') => parsed.drivers.push(value),
                "jit" => parsed.jit.push(final_component(&value)),
                "task" => parsed.tasks.push(value),
                "pipe" => parsed.pipes.push(final_component(&value)),
                "userinit" => parsed.userinit.push(value),
                _ => {}
            }
        }
        parsed
    }

    /// Replaces `%NAME%` from the process environment. An unknown name stays put.
    #[cfg(any(windows, target_os = "linux", test))]
    pub fn expand_percent_vars(data: &str) -> String {
        expand_with(data, |name| std::env::var(name).ok())
    }

    /// True when `path` is under a Windows driver directory, or an operator
    /// driver prefix. A vendor token in the middle of a user path does not match.
    #[cfg(any(windows, target_os = "linux", test))]
    #[allow(dead_code)]
    pub fn is_legitimate_driver(path: &str) -> bool {
        let path = normalize_path(path);
        DRIVER_DIRS.iter().any(|prefix| path.starts_with(prefix))
            || extra(|list| list.drivers.iter().any(|prefix| path.starts_with(prefix)))
    }

    /// True when the image path's final component is a known JIT executable.
    #[cfg(any(windows, target_os = "linux", test))]
    #[allow(dead_code)]
    pub fn is_jit_process(image_path: &str) -> bool {
        let name = final_component(&normalize_path(image_path));
        JIT_FILES.contains(&name.as_str())
            || extra(|list| list.jit.iter().any(|file| file == &name))
    }

    /// True for a task under `\Microsoft\Windows`, or an operator task prefix.
    #[cfg(any(windows, target_os = "linux", test))]
    #[allow(dead_code)]
    pub fn is_standard_task(task_path: &str) -> bool {
        let path = normalize_path(task_path);
        path_is_boundary(&path, r"\microsoft\windows")
            || extra(|list| {
                list.tasks
                    .iter()
                    .any(|prefix| path_is_boundary(&path, prefix))
            })
    }

    /// True when the pipe's final component is a Windows service pipe name,
    /// or an operator pipe name. Substrings do not match.
    #[cfg(any(windows, target_os = "linux", test))]
    #[allow(dead_code)]
    pub fn is_legitimate_pipe(pipe_name: &str) -> bool {
        let name = final_component(&normalize_path(pipe_name));
        WINDOWS_PIPES.contains(&name.as_str())
            || extra(|list| list.pipes.iter().any(|pipe| pipe == &name))
    }

    /// True when the executable is under Windows or Program Files, and not
    /// under a writable Windows directory such as `Windows\Temp`.
    #[cfg(any(windows, target_os = "linux", test))]
    #[allow(dead_code)]
    pub fn is_trusted_app_path(path: &str) -> bool {
        let path = normalize_path(&executable_token(path));
        if UNTRUSTED_DIRS.iter().any(|prefix| path.starts_with(prefix)) {
            return false;
        }
        TRUSTED_DIRS.iter().any(|prefix| path.starts_with(prefix))
            || extra(|list| list.dirs.iter().any(|prefix| path.starts_with(prefix)))
    }

    /// Resolves bare System32 filenames (e.g. `mscoree.dll`, `AppMon.dll`) to
    /// `c:\windows\system32\<file>` when the binary actually exists in System32.
    #[cfg(any(windows, target_os = "linux", test))]
    #[allow(dead_code)]
    pub fn resolve_bare_system_dll(path: &str) -> String {
        let trimmed = path.trim().trim_matches('"');
        if trimmed.is_empty() || trimmed.contains('\\') || trimmed.contains('/') {
            return trimmed.to_string();
        }
        let sys32_candidate = format!(r"C:\Windows\System32\{trimmed}");
        if Path::new(&sys32_candidate).is_file() {
            return sys32_candidate;
        }
        let syswow_candidate = format!(r"C:\Windows\SysWOW64\{trimmed}");
        if Path::new(&syswow_candidate).is_file() {
            return syswow_candidate;
        }
        trimmed.to_string()
    }

    /// True when every non-empty userinit token is `userinit.exe` directly
    /// in System32 or SysWOW64, or an operator `userinit` path.
    #[cfg(any(windows, target_os = "linux", test))]
    pub fn is_known_userinit(data: &str) -> bool {
        let tokens: Vec<&str> = data
            .split(',')
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .collect();
        !tokens.is_empty() && tokens.iter().all(|token| userinit_token_ok(token))
    }

    /// True when `path` is covered by an operator `dir` prefix on Linux.
    #[allow(dead_code)]
    pub fn is_operator_linux_dir(path: &str) -> bool {
        let norm_target = normalize_path(path);
        extra(|list| {
            list.dirs
                .iter()
                .any(|prefix| norm_target.starts_with(prefix))
        })
    }
}

#[cfg(any(windows, target_os = "linux", test))]
fn userinit_token_ok(token: &str) -> bool {
    let path = normalize_path(token);
    if extra(|list| list.userinit.iter().any(|allowed| allowed == &path)) {
        return true;
    }
    let file = final_component(&path);
    if !USERINIT_FILES.contains(&file.as_str()) {
        return false;
    }
    SYSTEM32_DIRS
        .iter()
        .any(|dir| path == format!("{dir}{file}"))
}

#[cfg(any(windows, target_os = "linux", test))]
fn extra(check: impl FnOnce(&OperatorAllowlist) -> bool) -> bool {
    match EXTRA.read() {
        Ok(guard) => check(&guard),
        Err(poisoned) => check(&poisoned.into_inner()),
    }
}

#[cfg(any(windows, target_os = "linux", test))]
pub(crate) fn expand_with(data: &str, lookup: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut rest = data;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('%') {
            let name = &after[..end];
            if !name.is_empty()
                && let Some(value) = lookup(name)
            {
                out.push_str(&value);
                rest = &after[end + 1..];
                continue;
            }
            out.push('%');
            out.push_str(name);
            out.push('%');
            rest = &after[end + 1..];
            continue;
        }
        out.push('%');
        rest = after;
    }
    out.push_str(rest);
    out
}

#[cfg(any(windows, target_os = "linux", test))]
fn normalize_path(path: &str) -> String {
    let trimmed = path.trim().trim_matches('"');
    let mut normalized = trimmed.to_lowercase().replace('/', "\\");
    if let Some(rest) = normalized.strip_prefix(r"\\?\") {
        normalized = rest.to_string();
    }
    normalized
}

#[cfg(any(windows, target_os = "linux", test))]
fn final_component(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
}

/// The executable portion of a registry command, without trailing arguments.
#[cfg(any(windows, target_os = "linux", test))]
fn executable_token(value: &str) -> String {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('"')
        && let Some(end) = rest.find('"')
    {
        return rest[..end].to_string();
    }
    let lower = value.to_lowercase();
    for extension in [
        ".exe", ".dll", ".sys", ".ocx", ".r0", ".drv", ".efi", ".cpl", ".scr",
    ] {
        if let Some(index) = lower.find(extension) {
            return value[..index + extension.len()].trim().to_string();
        }
    }
    value
        .split_whitespace()
        .next()
        .unwrap_or(value)
        .trim_matches('"')
        .to_string()
}

/// `path` equals `prefix`, or continues as `prefix\...`.
#[cfg(any(windows, target_os = "linux", test))]
fn path_is_boundary(path: &str, prefix: &str) -> bool {
    let prefix = prefix.trim_end_matches('\\');
    path == prefix || path.starts_with(&format!("{prefix}\\"))
}

#[cfg(test)]
mod tests {
    use super::Whitelist;

    #[test]
    fn jit_matches_the_final_path_component() {
        assert!(Whitelist::is_jit_process(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        ));
        assert!(!Whitelist::is_jit_process(r"C:\Users\Public\notchrome.exe"));
        assert!(!Whitelist::is_jit_process(r"C:\temp\chrome.exe.bak"));
        assert!(!Whitelist::is_jit_process(
            r"C:\Program Files\Oracle\VirtualBox\vboxservice.exe"
        ));
    }

    #[test]
    fn driver_prefix_is_a_directory_boundary() {
        assert!(Whitelist::is_legitimate_driver(
            r"C:\Windows\System32\drivers\tcpip.sys"
        ));
        assert!(!Whitelist::is_legitimate_driver(
            r"C:\Users\Public\notsystem32\drivers\evil.sys"
        ));
        assert!(!Whitelist::is_legitimate_driver(
            r"C:\Program Files\VMware\vmci.sys"
        ));
    }

    #[test]
    fn task_and_pipe_names_do_not_use_contains() {
        assert!(Whitelist::is_standard_task(
            r"\Microsoft\Windows\UpdateOrchestrator\Schedule"
        ));
        assert!(!Whitelist::is_standard_task(
            r"\Custom\notmicrosoft\windows\evil"
        ));
        assert!(!Whitelist::is_standard_task(r"\Vendor\vbox-updater"));
        assert!(Whitelist::is_legitimate_pipe("scerpc"));
        assert!(!Whitelist::is_legitimate_pipe("notscerpc"));
        assert!(!Whitelist::is_legitimate_pipe(r"\\.\pipe\vbox-tray"));
    }

    #[test]
    fn trusted_dirs_exclude_windows_temp() {
        assert!(Whitelist::is_trusted_app_path(
            r"C:\Windows\System32\ntdll.dll"
        ));
        assert!(Whitelist::is_trusted_app_path(
            r"C:\Program Files\Outrider\outrider.exe"
        ));
        assert!(Whitelist::is_trusted_app_path(
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.10-0\MsMpEng.exe"
        ));
        assert!(Whitelist::is_trusted_app_path(
            r"c:\program files\oracle\virtualbox\vmmr0.r0"
        ));
        assert!(!Whitelist::is_trusted_app_path(
            r"C:\ProgramData\Custom\payload.exe"
        ));
        assert!(!Whitelist::is_trusted_app_path(
            r"C:\Windows\Temp\ghost.dll"
        ));
        assert!(!Whitelist::is_trusted_app_path(r"C:\Users\alice\app.exe"));
        assert!(!Whitelist::is_trusted_app_path(
            r"C:\Users\Public\intel\update.exe"
        ));
    }

    #[test]
    fn operator_file_adds_boundaries_without_substring_match() {
        let parsed = Whitelist::parse_allowlist(
            "\
# lab image
dir: C:\\Program Files\\Contoso\\
jit: contoso.exe
task: \\Contoso\\Updater
pipe: contoso-rpc
driver: C:\\Program Files\\Contoso\\drivers\\
userinit: C:\\Windows\\System32\\contoso.exe
intel
",
        );
        assert_eq!(parsed.dirs, vec![r"c:\program files\contoso\"]);
        assert_eq!(parsed.jit, vec!["contoso.exe"]);
        assert_eq!(parsed.tasks, vec![r"\contoso\updater"]);
        assert_eq!(parsed.pipes, vec!["contoso-rpc"]);
        assert_eq!(parsed.drivers, vec![r"c:\program files\contoso\drivers\"]);
        assert_eq!(parsed.userinit, vec![r"c:\windows\system32\contoso.exe"]);
    }

    #[test]
    fn userinit_rejects_a_second_non_system_token() {
        assert!(Whitelist::is_known_userinit(
            r"C:\Windows\System32\userinit.exe,"
        ));
        assert!(!Whitelist::is_known_userinit(
            r"C:\Windows\System32\userinit.exe,C:\ProgramData\update.exe"
        ));
        assert!(!Whitelist::is_known_userinit(
            r"C:\Windows\System32\notuserinit.exe"
        ));
    }

    #[test]
    fn a_missing_allowlist_file_is_an_error_and_unknown_percents_stay() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing.txt");
        let err = Whitelist::install_from_path(&missing).expect_err("missing file");
        assert!(!err.is_empty());

        let loaded = dir.path().join("allow.txt");
        std::fs::write(
            &loaded,
            "\
# lab image
dir: C:\\Program Files\\Contoso\\
jit: contoso-c2.exe
task: \\Contoso\\Updater
pipe: contoso-rpc
driver: C:\\Program Files\\Contoso\\drivers\\
userinit: C:\\Windows\\System32\\contoso.exe
dir: noslash
jit:
intel
",
        )
        .expect("write allowlist");
        Whitelist::install_from_path(&loaded).expect("load allowlist");
        assert!(Whitelist::is_jit_process(r"C:\lab\contoso-c2.exe"));
        assert!(!Whitelist::is_jit_process(r"C:\lab\notcontoso.exe"));

        let empty = dir.path().join("empty.txt");
        std::fs::write(&empty, "# cleared\n").expect("clear");
        Whitelist::install_from_path(&empty).expect("clear allowlist");
        assert!(!Whitelist::is_jit_process(r"C:\lab\contoso-c2.exe"));

        assert_eq!(
            Whitelist::expand_percent_vars(r"C:\Windows\notepad.exe"),
            r"C:\Windows\notepad.exe"
        );
        assert_eq!(
            Whitelist::expand_percent_vars(r"%OUTRIDER_C2_ABSENT%\evil.exe"),
            r"%OUTRIDER_C2_ABSENT%\evil.exe"
        );
        assert_eq!(Whitelist::expand_percent_vars("100%"), "100%");
        assert_eq!(Whitelist::expand_percent_vars("%%"), "%%");
    }
}
