//! DNS resolver cache.
//!
//! Reads cache entries and frees them with `DnsFree`. Does not send a query.

#[cfg(any(windows, test))]
use regex::Regex;
#[cfg(windows)]
use std::collections::HashSet;
#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use windows::Win32::NetworkManagement::Dns::{DnsFree, DnsFreeFlat};
#[cfg(windows)]
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
#[cfg(windows)]
use windows::core::{PCWSTR, s, w};

/// Entries read from one cache walk. The rest are freed and reported as a cap.
#[cfg(windows)]
const DNS_ENTRY_CAP: usize = 4096;

/// Internal Windows structure for DNS Cache entries (Undocumented API).
/// Outrider uses this to bypass the standard DNS API which doesn't expose the cache directly.
#[cfg(windows)]
#[repr(C)]
struct DnsCacheEntry {
    next: *mut DnsCacheEntry,
    name: PCWSTR,
    entry_type: u16,
    data_length: u16,
    flags: u32,
}

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::{OutriderError, Result as OutriderResult};

/// The DNS Interrogator forensic tool.
///
/// It inspects the OS-level DNS Resolver Cache to find evidence of past connections
/// to malicious domains, C2 infrastructure, or DGA-generated beacon targets.
pub struct DnsInterrogator;

impl DnsInterrogator {
    /// Inspects the local DNS Resolver Cache for indicators of C2 beaconing or DGAs.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("DNS Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "DNS interrogation is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Reads the DNS cache through `DnsGetCacheDataTable`.
    ///
    /// `LoadLibraryW` brings in `dnsapi.dll` when it is not already mapped.
    /// Each cache node is released with `DnsFree`. This does not send a query.
    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let mut suspicious_count = 0;
        let mut total_entries = 0;
        let mut findings = Vec::new();

        // 1. Resolve the undocumented function DnsGetCacheDataTable from dnsapi.dll.
        // Forensic tools often rely on undocumented exports to get deep system visibility.
        // Use LoadLibraryW to ensure the DLL is available in the process space.
        let dns_api = unsafe {
            LoadLibraryW(w!("dnsapi.dll"))
                .map_err(|_| OutriderError::Internal("dnsapi.dll not found".into()))?
        };
        let symbol = unsafe {
            GetProcAddress(dns_api, s!("DnsGetCacheDataTable")).ok_or(OutriderError::Internal(
                "DnsGetCacheDataTable symbol not found".into(),
            ))?
        };

        let dns_cache_fn = unsafe {
            std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                extern "system" fn(*mut *mut DnsCacheEntry) -> i32,
            >(symbol)
        };

        let mut entry_ptr: *mut DnsCacheEntry = std::ptr::null_mut();
        let status = dns_cache_fn(&mut entry_ptr);
        let mut strong = 0u32;
        let mut dga_only = 0u32;
        let mut truncated = false;
        let mut cycled = false;
        if !entry_ptr.is_null() {
            let walked = unsafe { Self::walk_and_free(entry_ptr) };
            total_entries = walked.total;
            strong = walked.strong;
            dga_only = walked.dga_only;
            findings = walked.findings;
            truncated = walked.truncated;
            cycled = walked.cycled;
            suspicious_count = strong + dga_only;
        }
        if status != 0 && total_entries == 0 {
            return Err(OutriderError::Internal(
                "DnsGetCacheDataTable failed".into(),
            ));
        }

        let mut notes = Vec::new();
        if truncated {
            notes.push(format!("DNS cache truncated at {DNS_ENTRY_CAP}."));
        }
        if cycled {
            notes.push("DNS cache walk stopped on a repeated pointer.".to_string());
        }
        let note = if notes.is_empty() {
            String::new()
        } else {
            format!(" {}", notes.join(" "))
        };

        if suspicious_count == 0 {
            Ok((
                format!("Clean. Verified {total_entries} DNS cache entries.{note}"),
                0,
            ))
        } else {
            let score = Self::score_dns(strong, dga_only);
            let label = if strong == 0 { "Noted" } else { "Found" };
            Ok((
                format!(
                    "{label} {} suspicious domains: {}.{}",
                    suspicious_count,
                    findings.join(" | "),
                    note
                ),
                score,
            ))
        }
    }

    /// Reads names, then frees each node with `DnsFree`. A repeated pointer stops the walk.
    #[cfg(windows)]
    unsafe fn walk_and_free(head: *mut DnsCacheEntry) -> DnsWalk {
        let mut current = head;
        let mut seen = HashSet::new();
        let mut walked = DnsWalk::default();
        while !current.is_null() {
            if !seen.insert(current as usize) {
                walked.cycled = true;
                break;
            }
            let next = unsafe { (*current).next };
            if walked.total < DNS_ENTRY_CAP {
                walked.total += 1;
                let domain = unsafe { Self::decode_pcwstr((*current).name) };
                if let Some(reason) = Self::analyze_domain(&domain) {
                    if reason == "DGA Pattern Detected" {
                        walked.dga_only += 1;
                    } else {
                        walked.strong += 1;
                    }
                    walked.findings.push(format!("{domain} [{reason}]"));
                }
            } else {
                walked.truncated = true;
            }
            unsafe { DnsFree(Some(current as *const c_void), DnsFreeFlat) };
            current = next;
        }
        walked
    }

    /// Strong hits score 25. DGA alone stays low until another signal is present.
    #[cfg(any(windows, test))]
    pub(crate) fn score_dns(strong: u32, dga_only: u32) -> u8 {
        let base = strong.saturating_mul(25).min(100) as u8;
        let dga = dga_only.saturating_mul(5).min(15) as u8;
        if strong == 0 {
            return dga;
        }
        base.saturating_add(dga).min(100)
    }

    /// Heuristic engine for detecting malicious domain patterns.
    #[cfg(any(windows, test))]
    pub(crate) fn analyze_domain(domain: &str) -> Option<&'static str> {
        let domain_lower = domain.to_lowercase();

        // 1. Whitelist common system domains to eliminate noise.
        let whitelist = [
            ".microsoft.com",
            ".windows.com",
            ".google.com",
            ".akamai.net",
            ".local",
        ];
        if whitelist.iter().any(|&w| domain_lower.ends_with(w)) {
            return None;
        }

        // 2. High-Risk TLD Check. `.cc` is a country code and is not in this list.
        let bad_tlds = [".top", ".xyz", ".bit", ".pw", ".icu", ".ga", ".tk", ".ml"];
        if bad_tlds.iter().any(|tld| domain_lower.ends_with(tld)) {
            return Some("High-Risk TLD");
        }

        // 3. DGA on the longest label. Dots are not part of the vowel ratio.
        let label = longest_label(&domain_lower);
        if dga_pattern().is_match(label) {
            let vowel_count = label.chars().filter(|c| "aeiou".contains(*c)).count();
            let total_len = label.chars().count().max(1);
            if (vowel_count as f32 / total_len as f32) < 0.15 {
                return Some("DGA Pattern Detected");
            }
        }

        // 4. Double Extensions or embedded file extensions in DNS (e.g., invoice.pdf.exe, backup.zip).
        // Uses exact label matching to eliminate false positives on words starting with 'exe' (exercise, exempt).
        let labels: Vec<&str> = domain_lower.split('.').collect();
        if labels.len() >= 2 {
            if labels
                .iter()
                .any(|&l| l == "exe" || l == "scr" || l == "bat" || l == "ps1")
            {
                return Some("Embedded File Extension");
            }
            if labels
                .windows(2)
                .any(|w| (w[1] == "zip" || w[1] == "7z") && w[0].len() > 3)
            {
                return Some("Embedded File Extension");
            }
        }

        None
    }

    /// Safely decodes a null-terminated UTF-16 PCWSTR to a Rust String.
    #[cfg(windows)]
    unsafe fn decode_pcwstr(pcwstr: PCWSTR) -> String {
        if pcwstr.is_null() {
            return String::new();
        }
        let mut len = 0;
        // Safety limit: DNS names are typically < 255 chars, but we allow 1024.
        while len < 1024 && unsafe { *pcwstr.0.add(len) != 0 } {
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(pcwstr.0, len) };
        String::from_utf16_lossy(slice)
    }
}

#[cfg(windows)]
#[derive(Default)]
struct DnsWalk {
    total: usize,
    strong: u32,
    dga_only: u32,
    findings: Vec<String>,
    truncated: bool,
    cycled: bool,
}

#[cfg(any(windows, test))]
fn longest_label(domain: &str) -> &str {
    domain
        .split('.')
        .max_by_key(|label| label.len())
        .unwrap_or(domain)
}

#[cfg(any(windows, test))]
fn dga_pattern() -> &'static Regex {
    static PATTERN: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    PATTERN.get_or_init(|| Regex::new(r"[a-z0-9]{15,}").expect("DGA pattern is a valid expression"))
}
