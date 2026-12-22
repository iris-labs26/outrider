//! Named-pipe namespace.
//!
//! Enumerates `\\.\pipe\*`. Does not create or connect a pipe.

#[cfg(windows)]
use windows::Win32::Storage::FileSystem::{
    FindClose, FindFirstFileW, FindNextFileW, WIN32_FIND_DATAW,
};
#[cfg(windows)]
use windows::core::w;

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::{OutriderError, Result as OutriderResult, Whitelist};

/// The Pipe Audit forensic tool.
///
/// It scans the global Named Pipe namespace (`\\.\pipe\`) for indicators of
/// malware frameworks like Cobalt Strike or Metasploit, which use pipes
/// for Inter-Process Communication (IPC) and C2 beaconing.
pub struct PipeAudit;
impl PipeAudit {
    /// Scans the \\.\pipe\ namespace for suspicious patterns.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("Pipe Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Pipe auditing is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Enumerates `\\.\pipe\*` with `FindFirstFileW`.
    ///
    /// Closes the find handle. Does not create or connect a pipe.
    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let mut total_pipes = 0;
        let mut suspicious_pipes = Vec::new();

        let mut find_data = WIN32_FIND_DATAW::default();
        // Target the root of the local pipe namespace using standard Win32 file enumeration.
        let handle = unsafe {
            FindFirstFileW(w!(r"\\.\pipe\*"), &mut find_data)
                .map_err(|_| OutriderError::Internal("Could not access pipe namespace".into()))?
        };

        loop {
            total_pipes += 1;
            let name = Self::decode_name(&find_data.cFileName);

            // Cross-reference pipe name against known framework signatures and the global whitelist.
            if let Some(threat_type) = Self::is_suspicious(&name)
                && !Whitelist::is_legitimate_pipe(&name)
            {
                suspicious_pipes.push(format!("{} [{}]", name, threat_type));
            }

            if unsafe { FindNextFileW(handle, &mut find_data).is_err() } {
                break;
            }
        }
        let _ = unsafe { FindClose(handle) };

        if suspicious_pipes.is_empty() {
            Ok((
                format!("Checked {} pipes. All appear standard.", total_pipes),
                0,
            ))
        } else {
            // Identifying malware-specific pipes is a critical IOC for lateral movement or C2.
            let score = (suspicious_pipes.len() as u8 * 25).min(100);
            Ok((
                format!(
                    "Detected {} suspicious pipes: {}",
                    suspicious_pipes.len(),
                    suspicious_pipes.join(", ")
                ),
                score,
            ))
        }
    }

    /// Heuristic engine for identifying malware-specific named pipes.
    #[cfg(any(windows, test))]
    pub(crate) fn is_suspicious(pipe_name: &str) -> Option<&'static str> {
        let name = pipe_name.to_lowercase();

        // 1. Cobalt Strike Beacon & Post-Exploitation defaults.
        if (name.starts_with("msse-") && name.contains("-server")) || name.starts_with("postex_") {
            return Some("Possible Cobalt Strike Beacon");
        }

        // 2. Modern C2 framework defaults (Mythic, Sliver, Havoc, Metasploit, PoshC2).
        let c2_markers = [
            ("sliver", "Sliver C2 Pipe"),
            ("mythic", "Mythic C2 Pipe"),
            ("apollo", "Mythic Apollo Pipe"),
            ("havoc", "Havoc C2 Pipe"),
            ("demon_", "Havoc Demon Pipe"),
            ("meterpreter", "Metasploit Meterpreter Pipe"),
            ("poshc2", "PoshC2 Pipe"),
        ];
        for (marker, threat) in c2_markers {
            if name.contains(marker) {
                return Some(threat);
            }
        }

        // 3. Framework markers that are not also Windows service pipe names.
        // `ntsvcs` and `scerpc` are real service pipes. A name match alone
        // cannot tell a planted impostor from the service, so they are not
        // listed here and are not a substring allowlist either.
        let framework_markers = ["status_", "mypipe"];
        for marker in framework_markers {
            if name.contains(marker) && !name.contains("microsoft") {
                return Some("Known Framework Pattern");
            }
        }

        // 4. High-entropy or randomized pipe names.
        // Ignore canonical UUID/GUID and Windows-SID scoped pipes used by COM/RPC/Electron/VPNs.
        if name.len() > 30
            && !Self::is_standard_uuid(&name)
            && name.chars().all(|c| c.is_alphanumeric() || c == '-')
        {
            return Some("High-Entropy Random Pipe");
        }

        None
    }

    /// True when `name` matches or ends with a canonical UUID (`8-4-4-4-12` hex or 32-hex `"N"` format),
    /// or pairs a UUID with a Windows security identifier (`S-1-5-...` / `S-1-16-...`).
    #[cfg(any(windows, test))]
    fn is_standard_uuid(name: &str) -> bool {
        let stripped = name
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .unwrap_or(name);

        if Self::is_exact_uuid(stripped) || Self::is_hex_guid32(stripped) {
            return true;
        }

        // Prefix-UUID or Prefix-32HexGUID (e.g. `ProtonVPN-<32hex>`, `aTrustCore-<uuid>`)
        if let Some((_, tail)) = stripped.split_once(['-', '_'])
            && (Self::is_exact_uuid(tail) || Self::is_hex_guid32(tail))
        {
            return true;
        }

        // UUID + Windows SID (e.g. `FDE8C8BF-2449-450F-AE70-B7E4C66101D7S-1-5-21-...`)
        let lower = stripped.to_ascii_lowercase();
        if let Some(sid_idx) = lower.find("s-1-5-").or_else(|| lower.find("s-1-16-")) {
            let sid_part = &lower[sid_idx + 2..];
            let sid_ok = !sid_part.is_empty()
                && sid_part
                    .split('-')
                    .all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit()));
            let prefix = lower[..sid_idx].trim_end_matches(['-', '_', '}']);
            if sid_ok
                && (prefix.is_empty() || Self::is_exact_uuid(prefix) || Self::is_hex_guid32(prefix))
            {
                return true;
            }
        }

        false
    }

    #[cfg(any(windows, test))]
    fn is_exact_uuid(s: &str) -> bool {
        let parts: Vec<&str> = s.split('-').collect();
        if parts.len() != 5 {
            return false;
        }
        let expected_lens = [8, 4, 4, 4, 12];
        parts
            .iter()
            .zip(expected_lens)
            .all(|(p, len)| p.len() == len && p.chars().all(|c| c.is_ascii_hexdigit()))
    }

    #[cfg(any(windows, test))]
    fn is_hex_guid32(s: &str) -> bool {
        s.len() == 32 && s.chars().all(|c| c.is_ascii_hexdigit())
    }

    /// Decodes the cFileName fixed-size buffer from WIN32_FIND_DATAW into a Rust String.
    #[cfg(windows)]
    fn decode_name(data: &[u16; 260]) -> String {
        let len = data.iter().position(|&c| c == 0).unwrap_or(260);
        String::from_utf16_lossy(&data[..len])
    }
}

#[cfg(test)]
mod tests {
    use super::PipeAudit;
    use crate::core::Whitelist;

    #[test]
    fn service_pipe_names_are_not_framework_hits() {
        assert!(PipeAudit::is_suspicious("ntsvcs").is_none());
        assert!(PipeAudit::is_suspicious("scerpc").is_none());
        assert!(Whitelist::is_legitimate_pipe("ntsvcs"));
        assert!(Whitelist::is_legitimate_pipe("scerpc"));
        assert!(!Whitelist::is_legitimate_pipe("notscerpc"));
    }

    #[test]
    fn framework_markers_still_alert() {
        assert_eq!(
            PipeAudit::is_suspicious("msse-deadbeef-server"),
            Some("Possible Cobalt Strike Beacon")
        );
        assert!(PipeAudit::is_suspicious("1617A0A5-A727-4999-A0B6-B91188BE0F91").is_none());
        assert_eq!(
            PipeAudit::is_suspicious("a8f9k2m4p7q1z3x5v8b2n4m6c9r1t3w5"),
            Some("High-Entropy Random Pipe")
        );
        assert_eq!(
            PipeAudit::is_suspicious("postex_ssh_9981"),
            Some("Possible Cobalt Strike Beacon")
        );
        assert_eq!(
            PipeAudit::is_suspicious("sliver-pivot-listener"),
            Some("Sliver C2 Pipe")
        );
        assert_eq!(
            PipeAudit::is_suspicious("mythic_smb_agent"),
            Some("Mythic C2 Pipe")
        );
        assert_eq!(
            PipeAudit::is_suspicious("apollo-agent-pipe"),
            Some("Mythic Apollo Pipe")
        );
        assert_eq!(
            PipeAudit::is_suspicious("havoc-pipe-test"),
            Some("Havoc C2 Pipe")
        );
        assert_eq!(
            PipeAudit::is_suspicious("demon_smb_transport"),
            Some("Havoc Demon Pipe")
        );
        assert_eq!(
            PipeAudit::is_suspicious("meterpreter_pipe_reverse"),
            Some("Metasploit Meterpreter Pipe")
        );
        assert_eq!(PipeAudit::is_suspicious("poshc2_pipe"), Some("PoshC2 Pipe"));
        assert_eq!(
            PipeAudit::is_suspicious("status_42"),
            Some("Known Framework Pattern")
        );
        assert_eq!(
            PipeAudit::is_suspicious("mypipe"),
            Some("Known Framework Pattern")
        );
        // Benign GUID/SID VPN and Windows Runtime pipes
        assert!(
            PipeAudit::is_suspicious("aTrustDaemon-66a25a8c-75ca-4671-8b5e-38a8cea626a3").is_none()
        );
        assert!(PipeAudit::is_suspicious("ProtonVPN-8B3EA1D28F6484144D08B1E129A65571").is_none());
        assert!(
            PipeAudit::is_suspicious(
                "FDE8C8BF-2449-450F-AE70-B7E4C66101D7S-1-5-21-2275880472-1938646485-3397530170-1001"
            )
            .is_none()
        );
    }
}
