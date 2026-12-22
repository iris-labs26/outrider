use super::beacon_hunter::BeaconHunter;
use crate::core::ModuleStatus;

#[test]
fn test_suspicious_proxy_targets() {
    // Loopback / localhost proxies
    assert!(BeaconHunter::is_suspicious_proxy_target(
        "http://127.0.0.1:8080"
    ));
    assert!(BeaconHunter::is_suspicious_proxy_target(
        "socks5://localhost:1080"
    ));
    assert!(BeaconHunter::is_suspicious_proxy_target(
        "http://0.0.0.0:8888"
    ));

    // Suspicious staging domains / tunnels
    assert!(BeaconHunter::is_suspicious_proxy_target(
        "http://pastebin.com/raw/pac.js"
    ));
    assert!(BeaconHunter::is_suspicious_proxy_target(
        "https://raw.githubusercontent.com/apt/pac/main/wpad.dat"
    ));
    assert!(BeaconHunter::is_suspicious_proxy_target(
        "http://evil.ngrok.io/proxy.pac"
    ));
    assert!(BeaconHunter::is_suspicious_proxy_target(
        "http://c2relay.duckdns.org:8080"
    ));

    // Suspicious ports
    assert!(BeaconHunter::is_suspicious_proxy_target(
        "proxy.corp.net:4444"
    ));
    assert!(BeaconHunter::is_suspicious_proxy_target("gateway:1337"));

    // Benign corporate proxy targets
    assert!(!BeaconHunter::is_suspicious_proxy_target(
        "http://wpad.corp.internal/wpad.dat"
    ));
    assert!(!BeaconHunter::is_suspicious_proxy_target(
        "proxy.company.com"
    ));
    assert!(!BeaconHunter::is_suspicious_proxy_target(""));
}

#[test]
fn test_suspicious_firewall_rules() {
    // Malicious inbound allow rule pointing to untrusted path
    assert!(BeaconHunter::is_suspicious_firewall_rule(
        r"v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=4444|App=C:\Users\Victim\AppData\Local\Temp\beacon.exe|Name=Cortana|"
    ));
    assert!(BeaconHunter::is_suspicious_firewall_rule(
        r"v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=8888|App=C:\Users\Public\payload.exe|"
    ));

    // Reverse shell / bind shell high-risk ports
    assert!(BeaconHunter::is_suspicious_firewall_rule(
        r"v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=1337|Name=CustomRule|"
    ));
    assert!(BeaconHunter::is_suspicious_firewall_rule(
        r"v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=31337|Name=Backdoor|"
    ));

    // Benign standard Windows firewall rules
    assert!(!BeaconHunter::is_suspicious_firewall_rule(
        r"v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=80|App=C:\Windows\System32\svchost.exe|Name=CoreNet|"
    ));
    assert!(!BeaconHunter::is_suspicious_firewall_rule(
        r"v2.30|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=4444|Name=BlockRule|"
    ));
    assert!(!BeaconHunter::is_suspicious_firewall_rule(
        r"v2.30|Action=Allow|Active=FALSE|Dir=In|Protocol=6|LPort=4444|Name=DisabledRule|"
    ));
    assert!(!BeaconHunter::is_suspicious_firewall_rule(
        r"v2.30|Action=Allow|Active=TRUE|Dir=Out|Protocol=6|RPort=443|Name=OutboundHTTPS|"
    ));
    // Defender Platform & rules mentioning ProgramData only in Name metadata stay clean
    assert!(!BeaconHunter::is_suspicious_firewall_rule(
        r"v2.31|Action=Allow|Active=TRUE|Dir=In|App=C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.10-0\MsMpEng.exe|Name=Windows Defender|"
    ));
    assert!(!BeaconHunter::is_suspicious_firewall_rule(
        r"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=5353|App=C:\Program Files\App\svc.exe|Name=@{C:\ProgramData\Pkg\res.pri}|"
    ));
}

#[test]
fn test_score_beacon_findings() {
    assert_eq!(BeaconHunter::score_findings(0), 0);
    assert_eq!(BeaconHunter::score_findings(1), 30);
    assert_eq!(BeaconHunter::score_findings(2), 60);
    assert_eq!(BeaconHunter::score_findings(3), 90);
    assert_eq!(BeaconHunter::score_findings(4), 100);
    assert_eq!(BeaconHunter::score_findings(10), 100);
}

#[test]
fn test_platform_scan_execution() {
    let (_msg, _score, status) = BeaconHunter::scan();

    #[cfg(not(windows))]
    {
        assert_eq!(status, ModuleStatus::Unsupported);
        assert_eq!(_score, 0);
        assert!(_msg.contains("not supported on this platform"));
    }

    #[cfg(windows)]
    {
        assert!(status == ModuleStatus::Ok || status == ModuleStatus::Error);
    }
}

#[test]
fn test_evaluate_beacon_intervals() {
    // 1. Zero jitter periodic heartbeat (10.0s intervals)
    let periodic = [10.0, 10.0, 10.0, 10.0, 10.0];
    let cadence =
        BeaconHunter::evaluate_beacon_intervals(&periodic).expect("Should detect periodic cadence");
    assert_eq!(cadence.confidence, "High");
    assert_eq!(cadence.threat_type, "Deterministic Heartbeat (Zero Jitter)");
    assert!(cadence.coefficient_of_variation <= 0.05);
    assert!(BeaconHunter::is_beacon_cadence(&periodic));

    // 2. Cobalt Strike typical 15% sleep jitter (mean ~5.0s)
    let cs_jitter = [4.2, 5.8, 4.5, 5.5, 3.9, 6.1, 5.0];
    let cs_cadence =
        BeaconHunter::evaluate_beacon_intervals(&cs_jitter).expect("Should detect C2 beacon");
    assert_eq!(cs_cadence.confidence, "High");
    assert_eq!(cs_cadence.threat_type, "Low-Jitter C2 Beacon");
    assert!(
        cs_cadence.coefficient_of_variation > 0.05 && cs_cadence.coefficient_of_variation <= 0.35
    );

    // 3. High variance random human browsing (intervals all over the place)
    let random_web = [1.2, 45.0, 0.4, 120.0, 3.5, 300.0];
    assert!(BeaconHunter::evaluate_beacon_intervals(&random_web).is_none());
    assert!(!BeaconHunter::is_beacon_cadence(&random_web));

    // 4. Insufficient samples (< 3)
    let short = [5.0, 5.0];
    assert!(BeaconHunter::evaluate_beacon_intervals(&short).is_none());

    // 5. Rapid burst (mean < 0.2s)
    let burst = [0.06, 0.08, 0.07, 0.09];
    assert!(BeaconHunter::evaluate_beacon_intervals(&burst).is_none());
}

#[test]
fn test_ja3_c2_fingerprint_matching() {
    // Cobalt Strike
    let cs = BeaconHunter::match_ja3_fingerprint("a0e9f5d64349fb13191bc781f81f42e1")
        .expect("Should match Cobalt Strike JA3");
    assert_eq!(cs.framework, "Cobalt Strike");
    assert!(BeaconHunter::is_known_c2_fingerprint(
        "a0e9f5d64349fb13191bc781f81f42e1"
    ));

    // Metasploit
    let msf = BeaconHunter::match_ja3_fingerprint("b32309a26951912be7dba376398abc3b")
        .expect("Should match Metasploit JA3");
    assert_eq!(msf.framework, "Metasploit");

    // Sliver
    let sliver = BeaconHunter::match_ja3_fingerprint("51c64c77e60f3980eea90869b68c58a8")
        .expect("Should match Sliver JA3");
    assert_eq!(sliver.framework, "Sliver");

    // Unknown benign browser hash
    assert!(BeaconHunter::match_ja3_fingerprint("771cd745e6173b82d3d00d80f4fec000").is_none());
}

#[test]
fn test_ja4_c2_fingerprint_matching() {
    // Cobalt Strike JA4
    let cs4 = BeaconHunter::match_ja4_fingerprint("t13d1516h2_8daaf6152771_e8f1e7e78f70")
        .expect("Should match Cobalt Strike JA4");
    assert_eq!(cs4.framework, "Cobalt Strike");
    assert!(BeaconHunter::is_known_c2_fingerprint(
        "t13d1516h2_8daaf6152771_e8f1e7e78f70"
    ));

    // Havoc JA4
    let havoc = BeaconHunter::match_ja4_fingerprint("t13d1517h2_8daaf6152771_010203040506")
        .expect("Should match Havoc JA4");
    assert_eq!(havoc.framework, "Havoc");

    // Unknown JA4
    assert!(BeaconHunter::match_ja4_fingerprint("t13d1516h2_unknown_hash").is_none());
}

#[test]
fn test_tls_sni_anomaly_detection() {
    // Direct IP SNI
    assert!(BeaconHunter::evaluate_tls_sni_anomaly("192.168.1.100", 443));
    assert!(BeaconHunter::evaluate_tls_sni_anomaly("10.0.0.1", 8443));

    // Dynamic DNS redirectors
    assert!(BeaconHunter::evaluate_tls_sni_anomaly(
        "c2beacon.duckdns.org",
        443
    ));
    assert!(BeaconHunter::evaluate_tls_sni_anomaly(
        "tunnel.ngrok.io",
        443
    ));
    assert!(BeaconHunter::evaluate_tls_sni_anomaly("exfil.loca.lt", 443));

    // Domain fronting on non-standard ports
    assert!(BeaconHunter::evaluate_tls_sni_anomaly(
        "edge.azureedge.net",
        8443
    ));
    assert!(BeaconHunter::evaluate_tls_sni_anomaly(
        "d123.cloudfront.net",
        8080
    ));

    // Benign standard TLS
    assert!(!BeaconHunter::evaluate_tls_sni_anomaly(
        "login.microsoftonline.com",
        443
    ));
    assert!(!BeaconHunter::evaluate_tls_sni_anomaly(
        "api.github.com",
        443
    ));
}
