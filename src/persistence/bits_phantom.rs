//! BITS job display names and remote URLs.
//!
//! Enumerates jobs. Does not add, resume, or cancel a job.

#[cfg(windows)]
use windows::Win32::Networking::BackgroundIntelligentTransferService::{
    BG_JOB_ENUM_ALL_USERS, BackgroundCopyManager, IBackgroundCopyManager,
};
#[cfg(windows)]
use windows::Win32::System::Com::{CLSCTX_LOCAL_SERVER, CoCreateInstance};

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::PrivilegeGate;
#[cfg(windows)]
use crate::core::com_session::ComSession;
#[cfg(windows)]
use crate::core::{OutriderError, Result as OutriderResult};

/// Files read from one job. A longer list is reported as capped.
#[cfg(windows)]
const BITS_FILE_CAP: usize = 32;

/// The BITS Phantom forensic tool.
///
/// It audits the "Background Intelligent Transfer Service" (BITS) queue for suspicious jobs.
/// Malware often uses BITS to download additional payloads or exfiltrate data, as BITS jobs
/// are managed by a system service and can persist across reboots even if the malware is killed.
pub struct BitsPhantom;

impl BitsPhantom {
    /// Audits the BITS queue for suspicious transfer jobs and remote URLs.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("BITS Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "BITS auditing is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Enumerates BITS jobs. Elevated runs ask for every user first.
    ///
    /// `ComSession` releases COM on drop. Does not add, resume, or cancel a job.
    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let mut suspicious_jobs = Vec::new();
        let mut total_jobs = 0;
        let mut files_capped = false;

        // COM is released when this guard drops, after the BITS objects.
        let _com = unsafe { ComSession::enter()? };

        // 2. Instantiate the BITS Manager object.
        let manager: IBackgroundCopyManager = unsafe {
            CoCreateInstance(&BackgroundCopyManager, None, CLSCTX_LOCAL_SERVER)
                .map_err(|_| OutriderError::ComError("Failed to connect to BITS Manager".into()))?
        };

        // 3. Elevated sweeps ask for every user. A failed all-user call is said so, then the current user is tried.
        let elevated = PrivilegeGate::is_elevated();
        let (enumerator, scope) = if elevated {
            match unsafe { manager.EnumJobs(BG_JOB_ENUM_ALL_USERS) } {
                Ok(jobs) => (jobs, "all users"),
                Err(_) => match unsafe { manager.EnumJobs(0) } {
                    Ok(jobs) => (jobs, "current user; all-user enumeration failed"),
                    Err(_) => {
                        return Err(OutriderError::ComError(
                            "All-user BITS enumeration failed".into(),
                        ));
                    }
                },
            }
        } else {
            match unsafe { manager.EnumJobs(0) } {
                Ok(jobs) => (jobs, "current user"),
                Err(_) => {
                    return Err(OutriderError::ComError(
                        "Current-user BITS enumeration failed".into(),
                    ));
                }
            }
        };

        loop {
            let mut jobs = [None; 1];
            let mut fetched = 0;
            let next_result = unsafe { enumerator.Next(&mut jobs, &mut fetched) };
            if next_result.is_err() || fetched == 0 {
                break;
            }

            if let Some(job) = &jobs[0] {
                total_jobs += 1;
                let job_name = unsafe {
                    job.GetDisplayName()
                        .map(|pwstr| pwstr.to_string().unwrap_or_default())
                        .unwrap_or_default()
                };

                let mut urls = Vec::new();
                if let Ok(files_enum) = unsafe { job.EnumFiles() } {
                    loop {
                        if urls.len() >= BITS_FILE_CAP {
                            files_capped = true;
                            break;
                        }
                        let mut file_obj = [None; 1];
                        let mut file_fetched = 0;
                        let file_next =
                            unsafe { files_enum.Next(&mut file_obj, &mut file_fetched) };
                        if file_next.is_err() || file_fetched == 0 {
                            break;
                        }
                        if let Some(file) = &file_obj[0] {
                            let remote_url = unsafe {
                                file.GetRemoteName()
                                    .map(|pwstr| pwstr.to_string().unwrap_or_default())
                                    .unwrap_or_default()
                            };
                            urls.push(remote_url);
                        }
                    }
                }
                suspicious_jobs.extend(Self::suspicious_files(&job_name, &urls));
            }
        }

        let cap_note = if files_capped {
            format!(" File list capped at {BITS_FILE_CAP}.")
        } else {
            String::new()
        };
        if suspicious_jobs.is_empty() {
            Ok((
                format!(
                    "Checked {total_jobs} BITS jobs ({scope}). No phantoms detected.{cap_note}"
                ),
                0,
            ))
        } else {
            // Suspicious BITS activity is a high-confidence indicator of persistence.
            let score = (suspicious_jobs.len() as u8 * 35).min(100);
            Ok((
                format!(
                    "Detected {} suspicious BITS jobs ({scope}): {}.{}",
                    suspicious_jobs.len(),
                    suspicious_jobs.join(" | "),
                    cap_note
                ),
                score,
            ))
        }
    }

    /// Every URL in the job is checked. The first clean Microsoft URL does not hide a later one.
    #[cfg(any(windows, test))]
    pub(crate) fn suspicious_files(name: &str, urls: &[String]) -> Vec<String> {
        if urls.is_empty() {
            return Self::is_suspicious(name, "")
                .map(|reason| format!("{name} [{reason}]"))
                .into_iter()
                .collect();
        }
        urls.iter()
            .filter_map(|url| {
                Self::is_suspicious(name, url).map(|reason| format!("{name} -> {url} [{reason}]"))
            })
            .collect()
    }

    /// Heuristic engine for detecting malicious BITS patterns.
    #[cfg(any(windows, test))]
    pub(crate) fn is_suspicious(name: &str, url: &str) -> Option<&'static str> {
        let n_lower = name.to_lowercase();
        let u_lower = url.to_lowercase();

        // 1. Malicious TLDs or IP-based downloads (bypassing DNS heuristics).
        if u_lower.contains(".xyz") || u_lower.contains(".top") || u_lower.contains(".pw") {
            return Some("Malicious TLD");
        }

        // 2. Direct IP downloads (uncommon for standard system updates).
        if ip_download(&u_lower) {
            return Some("Direct IP Download");
        }

        // 3. High-entropy or alphanumeric job names (common for randomized malware filenames).
        if n_lower.len() > 20 && n_lower.chars().all(|c| c.is_alphanumeric()) {
            return Some("High-Entropy Job Name");
        }

        // 4. Unsigned executable/script downloads outside of Microsoft domains.
        if (u_lower.ends_with(".exe") || u_lower.ends_with(".ps1") || u_lower.ends_with(".bat"))
            && !u_lower.contains("microsoft.com")
            && !u_lower.contains("windowsupdate.com")
        {
            return Some("Unsigned Executable Download");
        }

        None
    }
}

/// Compiled once. A new expression per job was the previous cost.
#[cfg(any(windows, test))]
fn ip_download(url: &str) -> bool {
    static IP: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let pattern = IP.get_or_init(|| {
        regex::Regex::new(r"http://\d{1,3}\.\d{1,3}\.")
            .expect("BITS IP pattern is a valid expression")
    });
    pattern.is_match(url)
}
