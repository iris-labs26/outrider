//! Advanced Network & Volatile C2 Triage Module
//!
//! Inspects volatile network configuration, evasion, and stealth egress channels:
//! 1. WinINet / WinHTTP Proxy & AutoConfigURL (WPAD) hijacking (T1090.004)
//! 2. Rogue Inbound Firewall Rules & Port Punching (T1562.004)
//! 3. Host IP Routing & Forwarding Pivoting (T1090.001)
//! 4. DNS-over-HTTPS (DoH) & Encrypted Resolver Overrides (T1572)
//!
//! Passive read-only inspection using Windows Registry APIs.

#[cfg(windows)]
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
    REG_VALUE_TYPE, RegCloseKey, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW,
};
#[cfg(windows)]
use windows::core::{PCWSTR, PWSTR, w};

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::Result as OutriderResult;
#[cfg(any(windows, target_os = "linux", test))]
use crate::core::Whitelist;
#[cfg(windows)]
use crate::integrity::driver_scout::DriverScout;

/// Fingerprint definition for known C2 framework TLS negotiation profiles.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct C2Fingerprint {
    pub framework: &'static str,
    pub default_transport: &'static str,
    pub notes: &'static str,
}

/// Cadence profile resulting from statistical jitter analysis over connection intervals.
#[derive(Debug, Clone, PartialEq)]
#[allow(dead_code)]
pub struct BeaconCadence {
    pub mean_interval_secs: f64,
    pub coefficient_of_variation: f64,
    pub jitter_pct: f64,
    pub confidence: &'static str,
    pub threat_type: &'static str,
}

/// Curated catalog of known C2 framework JA3 TLS fingerprints.
#[allow(dead_code)]
pub const KNOWN_JA3_C2_CATALOG: &[(&str, C2Fingerprint)] = &[
    (
        "a0e9f5d64349fb13191bc781f81f42e1",
        C2Fingerprint {
            framework: "Cobalt Strike",
            default_transport: "HTTPS Malleable C2",
            notes: "Cobalt Strike default Java/WinINet TLS profile",
        },
    ),
    (
        "b32309a26951912be7dba376398abc3b",
        C2Fingerprint {
            framework: "Metasploit",
            default_transport: "Meterpreter reverse_https",
            notes: "Metasploit standard Windows reverse_https payload",
        },
    ),
    (
        "51c64c77e60f3980eea90869b68c58a8",
        C2Fingerprint {
            framework: "Sliver",
            default_transport: "HTTPS / mTLS Beacon",
            notes: "Sliver Go-based HTTPS beacon client hello",
        },
    ),
    (
        "72a589da586844d7f0818ce684948eea",
        C2Fingerprint {
            framework: "Mythic",
            default_transport: "HTTPS (Apollo / Athena)",
            notes: "Mythic C2 agent standard HTTPS egress profile",
        },
    ),
    (
        "12d2165cd601053ea637ef89a0cbba88",
        C2Fingerprint {
            framework: "Brute Ratel C4",
            default_transport: "HTTPS Badger Beacon",
            notes: "Brute Ratel C4 badger WinHTTP/WinINet profile",
        },
    ),
    (
        "37f463bf4616ecd445d4a1937da06e19",
        C2Fingerprint {
            framework: "Empire / Starkiller",
            default_transport: "HTTPS Agent",
            notes: "PowerShell Empire / Starkiller default listener profile",
        },
    ),
    (
        "2d46e969018c66e2c34bc14d59a2249c",
        C2Fingerprint {
            framework: "PoshC2",
            default_transport: "HTTPS Daisy Egress",
            notes: "PoshC2 Sharp / Python implant TLS profile",
        },
    ),
    (
        "eb1d94de9e3f310f637775f0a0c64a35",
        C2Fingerprint {
            framework: "Havoc",
            default_transport: "Demon HTTPS",
            notes: "Havoc C2 Demon agent custom TLS handshake",
        },
    ),
];

/// Curated catalog of known C2 framework JA4 TLS fingerprints.
#[allow(dead_code)]
pub const KNOWN_JA4_C2_CATALOG: &[(&str, C2Fingerprint)] = &[
    (
        "t13d1516h2_8daaf6152771_e8f1e7e78f70",
        C2Fingerprint {
            framework: "Cobalt Strike",
            default_transport: "HTTPS Malleable C2",
            notes: "Cobalt Strike TLS 1.3 malleable profile",
        },
    ),
    (
        "t12d190800_2b7b7fa8acf2_d5d070198656",
        C2Fingerprint {
            framework: "Metasploit",
            default_transport: "Meterpreter reverse_https",
            notes: "Meterpreter TLS 1.2 legacy handshake",
        },
    ),
    (
        "t13d190900_90c010b98762_c777477546ef",
        C2Fingerprint {
            framework: "Sliver",
            default_transport: "HTTPS / mTLS Beacon",
            notes: "Sliver TLS 1.3 client hello signature",
        },
    ),
    (
        "t13d1715h2_5b21901b08b3_951056a29792",
        C2Fingerprint {
            framework: "Mythic",
            default_transport: "HTTPS (Apollo / Athena)",
            notes: "Mythic C2 agent TLS 1.3 profile",
        },
    ),
    (
        "t13d2013h2_02663b65d171_2c3b29092497",
        C2Fingerprint {
            framework: "Brute Ratel C4",
            default_transport: "HTTPS Badger Beacon",
            notes: "Brute Ratel C4 TLS 1.3 badger signature",
        },
    ),
    (
        "t13d1517h2_8daaf6152771_010203040506",
        C2Fingerprint {
            framework: "Havoc",
            default_transport: "Demon HTTPS",
            notes: "Havoc Demon TLS 1.3 signature",
        },
    ),
];

/// Advanced Network & Volatile C2 forensic auditor.
pub struct BeaconHunter;

impl BeaconHunter {
    /// Scans network evasion, rogue firewall rules, proxy hijacking, and C2 routing channels.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("Beacon Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Beacon analysis is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Evaluates finding count to determine threat score.
    #[allow(dead_code)]
    pub fn score_findings(count: usize) -> u8 {
        ((count as u32).saturating_mul(30)).min(100) as u8
    }

    /// Evaluates whether an AutoConfigURL (PAC) or ProxyServer is suspicious.
    #[allow(dead_code)]
    pub fn is_suspicious_proxy_target(target: &str) -> bool {
        let clean = target.trim().to_lowercase();
        if clean.is_empty() {
            return false;
        }

        // Loopback or raw IP proxying
        if clean.contains("127.0.0.1")
            || clean.contains("localhost")
            || clean.contains("0.0.0.0")
            || clean.contains("::1")
        {
            return true;
        }

        // Public paste / staging / suspicious domains often used for malicious PAC delivery
        if clean.contains("pastebin")
            || clean.contains("raw.githubusercontent")
            || clean.contains("ngrok")
            || clean.contains("duckdns")
            || clean.contains(".onion")
            || clean.contains("temp.sh")
            || clean.contains("transfer.sh")
        {
            return true;
        }

        // High-risk ports commonly used for local C2 relays/proxies
        let suspicious_ports = [
            ":8080", ":8888", ":1080", ":3128", ":4444", ":1337", ":9050",
        ];
        for port in suspicious_ports {
            if clean.contains(port) {
                return true;
            }
        }

        false
    }

    /// Extracts the `App=<path>` field from a `|`-delimited Windows Firewall rule string.
    #[allow(dead_code)]
    pub fn extract_firewall_app_path(rule: &str) -> Option<String> {
        for field in rule.split('|') {
            let trimmed = field.trim();
            if trimmed.len() >= 4 && trimmed[..4].eq_ignore_ascii_case("app=") {
                return Some(trimmed[4..].trim().to_string());
            }
        }
        None
    }

    /// True if the firewall rule opens a known high-risk reverse/bind shell port.
    #[allow(dead_code)]
    pub fn has_high_risk_firewall_port(rule: &str) -> bool {
        let lower = rule.to_lowercase();
        let high_risk_ports = [
            "lport=4444",
            "lport=1337",
            "lport=8888",
            "lport=7777",
            "lport=9999",
            "lport=5555",
            "lport=6666",
            "lport=31337",
        ];
        high_risk_ports.iter().any(|port| lower.contains(port))
    }

    /// Evaluates whether a firewall rule string allows inbound traffic to suspicious locations.
    #[allow(dead_code)]
    pub fn is_suspicious_firewall_rule(rule: &str) -> bool {
        let lower = rule.to_lowercase();

        // Must be an active inbound allow rule
        if !lower.contains("dir=in") || !lower.contains("action=allow") {
            return false;
        }

        // Disabled rules are not active threats
        if lower.contains("active=false") {
            return false;
        }

        // Inspect only the actual executable target (`App=...`) rather than rule metadata/Name=
        if let Some(app_path) = Self::extract_firewall_app_path(rule) {
            let app_lower = app_path.to_lowercase();
            if (app_lower.contains(r"\appdata\")
                || app_lower.contains(r"\temp\")
                || app_lower.contains(r"\users\public\")
                || app_lower.contains(r"\programdata\"))
                && !Whitelist::is_trusted_app_path(&app_path)
            {
                return true;
            }
        }

        // Check for rules allowing inbound listening on common reverse shell/bind ports
        if Self::has_high_risk_firewall_port(&lower) {
            return true;
        }

        false
    }

    /// Evaluates TLS Server Name Indication (SNI) and target port for anomalous C2 characteristics.
    #[allow(dead_code)]
    pub fn evaluate_tls_sni_anomaly(sni: &str, remote_port: u16) -> bool {
        let clean = sni.trim().to_lowercase();
        if clean.is_empty() {
            // Missing SNI on non-standard TLS is suspicious
            return remote_port != 443;
        }

        // Direct IP as SNI (RFC violating, frequent in direct IP C2 beacons)
        if clean.chars().all(|c| c.is_ascii_digit() || c == '.') || clean.contains(':') {
            return true;
        }

        // Suspicious dynamic DNS / free C2 redirector domains
        let suspicious_suffixes = [
            ".ddns.net",
            ".duckdns.org",
            ".hopto.org",
            ".zapto.org",
            ".no-ip.biz",
            ".no-ip.org",
            ".bounceme.net",
            ".myftp.org",
            ".ngrok.io",
            ".ngrok-free.app",
            ".loca.lt",
            ".serveo.net",
        ];
        for suffix in suspicious_suffixes {
            if clean.ends_with(suffix) {
                return true;
            }
        }

        // Non-standard TLS egress port combined with high entropy or generic CDN staging
        let high_risk_tls_ports = [8443, 8080, 4443, 2083, 2087, 2096, 1337, 4444];
        if high_risk_tls_ports.contains(&remote_port)
            && (clean.contains("cloudfront")
                || clean.contains("azureedge")
                || clean.contains("fastly")
                || clean.contains("workers.dev"))
        {
            return true;
        }

        false
    }

    /// Performs statistical interval jitter analysis over a sequence of observed connection intervals (in seconds).
    ///
    /// Identifies regular heartbeats and randomized sleep jitter typical of C2 implants
    /// (e.g. Cobalt Strike, Mythic, Sliver).
    #[allow(dead_code)]
    pub fn evaluate_beacon_intervals(intervals: &[f64]) -> Option<BeaconCadence> {
        if intervals.len() < 3 {
            return None;
        }

        let valid_intervals: Vec<f64> = intervals.iter().copied().filter(|&x| x > 0.05).collect();
        if valid_intervals.len() < 3 {
            return None;
        }

        let n = valid_intervals.len() as f64;
        let mean = valid_intervals.iter().sum::<f64>() / n;

        // Skip rapid bursts (< 0.2s) which represent data streaming rather than beacon cadence
        if mean < 0.2 {
            return None;
        }

        let variance = valid_intervals
            .iter()
            .map(|&x| (x - mean).powi(2))
            .sum::<f64>()
            / n;
        let std_dev = variance.sqrt();
        let cv = std_dev / mean;

        // Approximate uniform jitter range: for uniform [-J, +J], std_dev = J / sqrt(3) -> J = std_dev * sqrt(3)
        let jitter_pct = (cv * 100.0 * 1.732_050_8).min(100.0);

        if cv <= 0.05 {
            Some(BeaconCadence {
                mean_interval_secs: mean,
                coefficient_of_variation: cv,
                jitter_pct,
                confidence: "High",
                threat_type: "Deterministic Heartbeat (Zero Jitter)",
            })
        } else if cv <= 0.35 && mean >= 1.0 {
            Some(BeaconCadence {
                mean_interval_secs: mean,
                coefficient_of_variation: cv,
                jitter_pct,
                confidence: "High",
                threat_type: "Low-Jitter C2 Beacon",
            })
        } else if cv <= 0.50 && mean >= 5.0 {
            Some(BeaconCadence {
                mean_interval_secs: mean,
                coefficient_of_variation: cv,
                jitter_pct,
                confidence: "Moderate",
                threat_type: "Suspicious Cadence",
            })
        } else {
            None
        }
    }

    /// Helper that returns true if the intervals represent a suspicious beacon cadence.
    #[allow(dead_code)]
    pub fn is_beacon_cadence(intervals: &[f64]) -> bool {
        Self::evaluate_beacon_intervals(intervals).is_some()
    }

    /// Looks up a JA3 hash string in the known C2 fingerprint catalog.
    #[allow(dead_code)]
    pub fn match_ja3_fingerprint(hash: &str) -> Option<&'static C2Fingerprint> {
        let clean = hash.trim().to_lowercase();
        for (known_hash, fp) in KNOWN_JA3_C2_CATALOG {
            if clean == *known_hash {
                return Some(fp);
            }
        }
        None
    }

    /// Looks up a JA4 hash string in the known C2 fingerprint catalog.
    #[allow(dead_code)]
    pub fn match_ja4_fingerprint(hash: &str) -> Option<&'static C2Fingerprint> {
        let clean = hash.trim().to_lowercase();
        for (known_hash, fp) in KNOWN_JA4_C2_CATALOG {
            if clean == *known_hash {
                return Some(fp);
            }
        }
        None
    }

    /// True if the hash matches either JA3 or JA4 catalog.
    #[allow(dead_code)]
    pub fn is_known_c2_fingerprint(hash: &str) -> bool {
        Self::match_ja3_fingerprint(hash).is_some() || Self::match_ja4_fingerprint(hash).is_some()
    }

    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let mut findings = Vec::new();

        unsafe {
            // 1. Audit WinINet & WinHTTP Proxy / AutoConfigURL Settings
            Self::audit_proxy_settings(&mut findings);

            // 2. Audit Windows Firewall Inbound Rules (Port Punching)
            Self::audit_firewall_rules(&mut findings);

            // 3. Audit IP Routing & Forwarding Backdoors
            Self::audit_ip_routing(&mut findings);

            // 4. Audit DNS-over-HTTPS (DoH) / DNS Cache overrides
            Self::audit_doh_settings(&mut findings);

            // 5. Audit SChannel / TLS Protocol Downgrade Tampering
            Self::audit_schannel_tampering(&mut findings);
        }

        if findings.is_empty() {
            Ok((
                "Verified volatile network configuration (Proxy/PAC, Firewall Rules, IP Forwarding, DoH, SChannel TLS). No C2 egress or redirection anomalies detected.".to_string(),
                0,
            ))
        } else {
            let score = Self::score_findings(findings.len());
            Ok((
                format!(
                    "SUSPICIOUS: Network/C2 anomalies detected: {}",
                    findings.join(" | ")
                ),
                score,
            ))
        }
    }

    #[cfg(windows)]
    unsafe fn audit_proxy_settings(findings: &mut Vec<String>) {
        let settings_path = w!(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");

        let roots = [(HKEY_CURRENT_USER, "HKCU"), (HKEY_LOCAL_MACHINE, "HKLM")];

        for (root, root_name) in roots {
            let mut h_key = HKEY::default();
            let open_res =
                unsafe { RegOpenKeyExW(root, settings_path, Some(0), KEY_READ, &mut h_key) };
            if open_res.is_err() {
                continue;
            }

            // Check ProxyEnable
            let proxy_enable = unsafe { Self::read_dword_val(h_key, w!("ProxyEnable")) };
            if proxy_enable == Some(1)
                && let Some(proxy_server) =
                    unsafe { Self::read_string_val(h_key, w!("ProxyServer")) }
                && Self::is_suspicious_proxy_target(&proxy_server)
                && !Whitelist::is_trusted_app_path(&proxy_server)
            {
                findings.push(format!(
                    "Proxy Hijack ({}\\Internet Settings): ProxyServer='{}'",
                    root_name, proxy_server
                ));
            }

            // Check AutoConfigURL (WPAD / PAC script)
            if let Some(autoconfig) = unsafe { Self::read_string_val(h_key, w!("AutoConfigURL")) }
                && !autoconfig.trim().is_empty()
                && Self::is_suspicious_proxy_target(&autoconfig)
                && !Whitelist::is_trusted_app_path(&autoconfig)
            {
                findings.push(format!(
                    "WPAD/PAC Hijack ({}\\Internet Settings): AutoConfigURL='{}'",
                    root_name, autoconfig
                ));
            }

            let _ = unsafe { RegCloseKey(h_key) };
        }
    }

    #[cfg(windows)]
    unsafe fn audit_firewall_rules(findings: &mut Vec<String>) {
        let rules_path = w!(
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
        );
        let mut h_key = HKEY::default();

        let open_res = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                rules_path,
                Some(0),
                KEY_READ,
                &mut h_key,
            )
        };
        if open_res.is_err() {
            return;
        }

        let mut index = 0;
        let mut checked = 0;
        const MAX_RULES_AUDIT: usize = 2000;

        loop {
            if checked >= MAX_RULES_AUDIT {
                break;
            }

            let mut val_name_buf = [0u16; 512];
            let mut val_name_len = val_name_buf.len() as u32;
            let mut data_buf = [0u8; 4096];
            let mut data_len = data_buf.len() as u32;
            let mut type_id = 0u32;

            let enum_res = unsafe {
                RegEnumValueW(
                    h_key,
                    index,
                    Some(PWSTR(val_name_buf.as_mut_ptr())),
                    &mut val_name_len,
                    None,
                    Some(&mut type_id),
                    Some(data_buf.as_mut_ptr()),
                    Some(&mut data_len),
                )
            };
            if enum_res.is_err() {
                break;
            }

            if type_id == REG_SZ.0 || type_id == REG_EXPAND_SZ.0 {
                let rule_val = String::from_utf16_lossy(
                    &data_buf[..data_len as usize]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_ne_bytes([c[0], c[1]]))
                        .collect::<Vec<u16>>(),
                )
                .trim_matches(char::from(0))
                .to_string();

                let rule_name = String::from_utf16_lossy(&val_name_buf[..val_name_len as usize]);

                if Self::is_suspicious_firewall_rule(&rule_val) {
                    let app_trusted_or_signed = Self::extract_firewall_app_path(&rule_val)
                        .map(|raw_app| Whitelist::expand_percent_vars(&raw_app))
                        .is_some_and(|app| {
                            let app_lower = app.to_ascii_lowercase();
                            let temp_or_public = app_lower.contains(r"\temp\")
                                || app_lower.contains(r"\users\public\");
                            Whitelist::is_trusted_app_path(&app)
                                || (!temp_or_public
                                    && !Self::has_high_risk_firewall_port(&rule_val)
                                    && DriverScout::is_signed_pe(&app))
                        });
                    if !app_trusted_or_signed {
                        findings.push(format!(
                            "Firewall Port-Punch: rule '{}' allows suspicious inbound egress/bind",
                            rule_name
                        ));
                    }
                }
            }

            index += 1;
            checked += 1;
        }

        let _ = unsafe { RegCloseKey(h_key) };
    }

    #[cfg(windows)]
    unsafe fn audit_ip_routing(findings: &mut Vec<String>) {
        let tcpip_path = w!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters");
        let mut h_key = HKEY::default();

        let open_res = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                tcpip_path,
                Some(0),
                KEY_READ,
                &mut h_key,
            )
        };
        if open_res.is_err() {
            return;
        }

        // Check if IP routing/forwarding is active (pivoting indicator)
        let ip_routing = unsafe { Self::read_dword_val(h_key, w!("IPEnableRouter")) };
        if ip_routing == Some(1) {
            findings.push(
                "Network Pivot: IPEnableRouter is enabled (host configured as router/pivot)"
                    .to_string(),
            );
        }

        let _ = unsafe { RegCloseKey(h_key) };
    }

    #[cfg(windows)]
    unsafe fn audit_doh_settings(findings: &mut Vec<String>) {
        let dnscache_path = w!(r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters");
        let mut h_key = HKEY::default();

        let open_res = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                dnscache_path,
                Some(0),
                KEY_READ,
                &mut h_key,
            )
        };
        if open_res.is_err() {
            return;
        }

        // Check for DoH server overrides or custom resolution servers
        if let Some(doh_override) = unsafe { Self::read_string_val(h_key, w!("DohGlobalServer")) }
            && !doh_override.trim().is_empty()
            && Self::is_suspicious_proxy_target(&doh_override)
        {
            findings.push(format!(
                "DoH Override: custom encrypted DNS resolver '{}'",
                doh_override
            ));
        }

        let _ = unsafe { RegCloseKey(h_key) };
    }

    #[cfg(windows)]
    unsafe fn audit_schannel_tampering(findings: &mut Vec<String>) {
        let protocols_path =
            w!(r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols");
        let mut h_protocols = HKEY::default();

        let open_res = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                protocols_path,
                Some(0),
                KEY_READ,
                &mut h_protocols,
            )
        };
        if open_res.is_err() {
            return;
        }

        // Check for obsolete/insecure protocols intentionally re-enabled for downgrade C2
        let legacy_protocols = [
            (w!(r"SSL 2.0\Client"), "SSL 2.0"),
            (w!(r"SSL 3.0\Client"), "SSL 3.0"),
            (w!(r"TLS 1.0\Client"), "TLS 1.0"),
            (w!(r"TLS 1.1\Client"), "TLS 1.1"),
        ];

        for (subpath, proto_name) in legacy_protocols {
            let mut h_sub = HKEY::default();
            if unsafe { RegOpenKeyExW(h_protocols, subpath, Some(0), KEY_READ, &mut h_sub) }.is_ok()
            {
                let enabled = unsafe { Self::read_dword_val(h_sub, w!("Enabled")) };
                let disabled_by_default =
                    unsafe { Self::read_dword_val(h_sub, w!("DisabledByDefault")) };
                if enabled == Some(1) && disabled_by_default == Some(0) {
                    findings.push(format!(
                        "TLS Downgrade: obsolete protocol '{}' is explicitly enabled in SChannel",
                        proto_name
                    ));
                }
                let _ = unsafe { RegCloseKey(h_sub) };
            }
        }

        let _ = unsafe { RegCloseKey(h_protocols) };
    }

    #[cfg(windows)]
    unsafe fn read_dword_val(h_key: HKEY, value_name: PCWSTR) -> Option<u32> {
        let mut data = 0u32;
        let mut data_size = std::mem::size_of::<u32>() as u32;
        let mut type_id = REG_VALUE_TYPE::default();

        let query_res = unsafe {
            RegQueryValueExW(
                h_key,
                value_name,
                None,
                Some(&mut type_id),
                Some(&mut data as *mut u32 as *mut u8),
                Some(&mut data_size),
            )
        };

        if query_res.is_ok() && type_id == REG_DWORD {
            Some(data)
        } else {
            None
        }
    }

    #[cfg(windows)]
    unsafe fn read_string_val(h_key: HKEY, value_name: PCWSTR) -> Option<String> {
        let mut data_size = 0u32;
        let _ =
            unsafe { RegQueryValueExW(h_key, value_name, None, None, None, Some(&mut data_size)) };

        if data_size > 0 && data_size < 2048 {
            let mut buffer = vec![0u8; data_size as usize];
            let mut type_id = REG_VALUE_TYPE::default();
            let query_res = unsafe {
                RegQueryValueExW(
                    h_key,
                    value_name,
                    None,
                    Some(&mut type_id),
                    Some(buffer.as_mut_ptr()),
                    Some(&mut data_size),
                )
            };
            if query_res.is_ok() && (type_id == REG_SZ || type_id == REG_EXPAND_SZ) {
                let text = String::from_utf16_lossy(
                    &buffer
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_ne_bytes([c[0], c[1]]))
                        .collect::<Vec<u16>>(),
                )
                .trim_matches(char::from(0))
                .to_string();
                return Some(Whitelist::expand_percent_vars(&text));
            }
        }
        None
    }
}
