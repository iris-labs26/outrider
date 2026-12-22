//! Privilege Gate: Elevation Enforcement & UAC Handling.
//!
//! This module ensures that Outrider runs with the necessary administrative
//! privileges required for low-level system auditing, such as reading process
//! memory, inspecting kernel drivers, and querying protected registry keys.

#[cfg(windows)]
use std::process::exit;

#[cfg(windows)]
use std::env;
#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, HANDLE};
#[cfg(windows)]
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
#[cfg(windows)]
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
#[cfg(windows)]
use windows::Win32::UI::Shell::ShellExecuteW;
#[cfg(windows)]
use windows::Win32::UI::WindowsAndMessaging::SW_NORMAL;
#[cfg(windows)]
use windows::core::PCWSTR;

/// A gatekeeper that verifies and enforces administrative execution.
pub struct PrivilegeGate;

impl PrivilegeGate {
    /// Enforces administrative privileges.
    ///
    /// On Windows, a process that is not elevated relaunches with `runas`.
    /// On Linux, `main` exits 2 before this function. There is no `sudo` relaunch.
    #[allow(dead_code)]
    pub fn enforce() {
        Self::enforce_with_quiet(false);
    }

    /// Enforces administrative privileges while allowing callers (such as TUI/GUI
    /// or `--quiet` mode) to suppress the affirmative stdout banner line.
    pub fn enforce_with_quiet(quiet: bool) {
        if Self::is_elevated() {
            if !quiet {
                println!("[+] PrivilegeGate: Running with Administrator privileges.");
            }
            return;
        }

        #[cfg(windows)]
        {
            if !quiet {
                println!("[!] PrivilegeGate: Standard user detected. Requesting Elevation...");
            }

            if Self::relaunch_as_admin() {
                // Exit the current non-elevated process as the new elevated one starts.
                exit(0);
            } else {
                eprintln!(
                    "[-] PrivilegeGate Failed: The user denied the UAC prompt or an error occurred."
                );
                eprintln!(
                    "[-] Outrider requires low-level kernel and memory access to function. Exiting."
                );
                exit(1);
            }
        }

        #[cfg(not(windows))]
        {
            // Linux `main` exits 2 before `run_sweep`. Returning here keeps
            // the report tests able to call `run_sweep_from` without root.
            // LIN-2 decides what a non-root Linux sweep does.
        }
    }

    /// Checks if the current process token has elevation enabled.
    #[cfg(windows)]
    pub(crate) fn is_elevated() -> bool {
        let mut token: HANDLE = HANDLE::default();
        // Open the access token associated with the current process.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() } {
            return false;
        }

        let mut elevation = TOKEN_ELEVATION::default();
        let mut size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;

        // Retrieve the elevation information from the token.
        let result = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                Some(&mut elevation as *mut _ as *mut std::ffi::c_void),
                size,
                &mut size,
            )
        };

        // Close the token handle to avoid resource leaks (Ghost Protocol hygiene).
        let _ = unsafe { CloseHandle(token) };

        if result.is_ok() {
            elevation.TokenIsElevated != 0
        } else {
            false
        }
    }

    /// Linux elevation is effective uid 0, read from `/proc/self/status`.
    ///
    /// A missing status file is not root. This function does not relaunch
    /// through sudo.
    #[cfg(target_os = "linux")]
    pub(crate) fn is_elevated() -> bool {
        let Ok(text) = std::fs::read_to_string("/proc/self/status") else {
            return false;
        };
        for line in text.lines() {
            let Some(rest) = line.strip_prefix("Uid:") else {
                continue;
            };
            // real, effective, saved, filesystem
            return rest.split_whitespace().nth(1) == Some("0");
        }
        false
    }

    /// A host that is neither Windows nor Linux is not an elevated scout.
    #[cfg(not(any(windows, target_os = "linux")))]
    pub(crate) fn is_elevated() -> bool {
        false
    }

    /// Re-executes the current binary with administrative privileges.
    #[cfg(windows)]
    fn relaunch_as_admin() -> bool {
        let exe_path = match env::current_exe() {
            Ok(path) => path,
            Err(_) => return false,
        };

        // Helper to convert Rust strings to null-terminated wide strings (UTF-16) for Windows API.
        let to_wide =
            |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };

        let operation = to_wide("runas");
        let file = to_wide(&exe_path.to_string_lossy());

        // Preserve any command-line arguments passed to the original process.
        // Properly quote each argument to prevent injection or misinterpretation of spaces.
        let args: Vec<String> = env::args()
            .skip(1)
            .map(|arg| quote_windows_arg(&arg))
            .collect();
        let args_str = args.join(" ");
        let parameters = to_wide(&args_str);

        // ShellExecuteW with the "runas" verb triggers the Windows UAC dialog.
        let result = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(operation.as_ptr()),
                PCWSTR(file.as_ptr()),
                PCWSTR(parameters.as_ptr()),
                None,
                SW_NORMAL,
            )
        };

        // On success, ShellExecuteW returns a value greater than 32.
        result.0 as isize > 32
    }
}

/// Quotes a single CLI argument according to Windows `CommandLineToArgvW` rules so paths
/// with spaces, embedded quotes, or trailing backslashes survive UAC `ShellExecuteW` relaunch.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"'))
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::{PrivilegeGate, quote_windows_arg};

    #[test]
    fn windows_arg_quoting_preserves_spaces_quotes_and_trailing_backslashes() {
        assert_eq!(quote_windows_arg("--no-wait"), "--no-wait");
        assert_eq!(quote_windows_arg(""), "\"\"");
        assert_eq!(quote_windows_arg(r"C:\Dir Name\"), r#""C:\Dir Name\\""#);
        assert_eq!(quote_windows_arg(r#"foo\"bar baz"#), r#""foo\\\"bar baz""#);
    }

    #[test]
    fn elevation_is_read_without_leaving_the_suite() {
        let elevated = PrivilegeGate::is_elevated();
        // `enforce` exits the process when the token is not elevated.
        // Call it only on the path that returns.
        #[cfg(target_os = "linux")]
        {
            let text = std::fs::read_to_string("/proc/self/status").expect("status");
            let mut expected = false;
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    expected = rest.split_whitespace().nth(1) == Some("0");
                }
            }
            assert_eq!(elevated, expected);
            if elevated {
                PrivilegeGate::enforce();
            }
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            assert!(!elevated);
        }
        #[cfg(windows)]
        {
            let _ = elevated;
        }
    }
}
