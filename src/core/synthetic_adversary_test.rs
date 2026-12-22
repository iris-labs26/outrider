//! Synthetic Evasion & Adversarial Benchmark Harness
//!
//! Provides comprehensive integration validation simulating advanced evasion tradecraft,
//! DKOM process unlinking, inline hook tampering, thread call-stack spoofing,
//! multi-module cluster synthesis, and false-positive suppression benchmarking.

use std::time::Instant;

use crate::compliance::shadow_auditor::ShadowAuditor;
use crate::compliance::trace_auditor::TraceAuditor;
use crate::core::clusters::build_clusters;
use crate::core::crypto_envelope::{decrypt_report_envelope, encrypt_report_envelope};
use crate::core::sentinel_sync::{SentinelSync, sweep_weight};
use crate::core::sha256::sha256_hex;
use crate::core::verdict_engine::{ModuleResult, ModuleStatus, VerdictEngine};
use crate::core::whitelist::Whitelist;
use crate::identity::credential_auditor::CredentialAuditor;
use crate::integrity::patch_auditor::PatchAuditor;
use crate::integrity::syscall_auditor::SyscallAuditor;
use crate::memory::lineage_scout::LineageScout;
use crate::persistence::foothold_scout::FootholdScout;
use crate::volatile::beacon_hunter::BeaconHunter;

#[test]
fn benchmark_dkom_handle_triangulation_evasion() {
    // Simulate active system process table (PIDs 100 to 600)
    let known_pids: Vec<u32> = (100..=600).collect();

    // Adversary: Three rootkit-unlinked processes hidden from process enumeration
    // (PID 9101 hidden via DKOM, PID 9102 hidden thread, PID 9103 hidden subsystem handle)
    let thread_pids: Vec<u32> = (100..=600).chain(std::iter::once(9102)).collect();
    let window_pids: Vec<u32> = vec![150, 250, 9101];
    let handle_pids: Vec<u32> = vec![300, 400, 9103];

    let start = Instant::now();
    let dkom_ghosts =
        LineageScout::find_dkom_ghost_pids(&known_pids, &thread_pids, &window_pids, &handle_pids);
    let elapsed = start.elapsed();

    // Verify 100% true-positive identification of unlinked processes
    assert_eq!(dkom_ghosts, vec![9101, 9102, 9103]);

    // Benchmark performance: triangulation must execute in sub-millisecond timeframe (<50ms under unoptimized debug harness)
    assert!(
        elapsed.as_millis() < 50,
        "DKOM triangulation took {:?}, expected < 50ms",
        elapsed
    );
}

#[test]
fn benchmark_syscall_inline_hook_and_telemetry_patches() {
    // 1. Clean NTDLL syscall prologue (x86_64 Windows)
    let clean_prologue = [
        0x4C, 0x8B, 0xD1, // mov r10, rcx
        0xB8, 0x18, 0x00, 0x00, 0x00, // mov eax, 0x18
        0x0F, 0x05, // syscall
        0xC3, // ret
    ];
    assert!(!SyscallAuditor::analyze_bytes(&clean_prologue));
    assert_eq!(
        SyscallAuditor::count_modified_regions(&clean_prologue, &clean_prologue),
        0
    );

    // 2. Adversarial 5-byte relative JMP detour (inline hook bypass)
    let mut hooked_jmp = clean_prologue;
    hooked_jmp[0..5].copy_from_slice(&[0xE9, 0x40, 0x12, 0x00, 0x00]);
    assert!(SyscallAuditor::analyze_bytes(&hooked_jmp));
    assert_eq!(
        SyscallAuditor::count_modified_regions(&clean_prologue, &hooked_jmp),
        1
    );

    // 3. Adversarial 14-byte 64-bit absolute JMP detour (FF 25 00 00 00 00 [addr])
    let mut hooked_abs = [0x90u8; 16];
    hooked_abs[0..6].copy_from_slice(&[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]);
    assert!(SyscallAuditor::analyze_bytes(&hooked_abs));

    // 4. Adversarial telemetry blinding patches: EtwEventWrite / AmsiScanBuffer
    // Pattern A: Instant RET (0xC3)
    let patch_ret = [0xC3];
    assert_eq!(
        SyscallAuditor::check_telemetry_patch(&patch_ret),
        Some("Instant RET (0xC3)")
    );

    // Pattern B: RET with stack cleanup (0xC2 0x14 0x00)
    let patch_ret_imm = [0xC2, 0x14, 0x00];
    assert_eq!(
        SyscallAuditor::check_telemetry_patch(&patch_ret_imm),
        Some("Instant RET 0x14 (0xC2 14 00)")
    );

    // Pattern C: mov eax, 0; ret (xor eax, eax; ret)
    let patch_ret_zero = [0x31, 0xC0, 0xC3];
    assert_eq!(
        SyscallAuditor::check_telemetry_patch(&patch_ret_zero),
        Some("Zero Return (31 C0 C3)")
    );
}

#[test]
fn benchmark_thread_call_stack_and_lineage_anomalies() {
    const COMMIT: u32 = 0x1000;
    const PRIVATE: u32 = 0x20000;
    const IMAGE: u32 = 0x1000000;
    const PAGE_EXECUTE_READ: u32 = 0x20;
    const PAGE_READWRITE: u32 = 0x04;

    // Sleeping fileless beacon thread start in MEM_PRIVATE RX
    assert!(LineageScout::is_unbacked_thread_start(
        COMMIT,
        PAGE_EXECUTE_READ,
        PRIVATE
    ));

    // Legitimate thread start in mapped module (MEM_IMAGE)
    assert!(!LineageScout::is_unbacked_thread_start(
        COMMIT,
        PAGE_EXECUTE_READ,
        IMAGE
    ));

    // Non-executable memory cannot be valid executable thread start
    assert!(!LineageScout::is_unbacked_thread_start(
        COMMIT,
        PAGE_READWRITE,
        PRIVATE
    ));

    // Call stack frame spoofing: return address pointing into unbacked memory
    assert!(LineageScout::is_spoofed_stack_frame(0x7fff_dead_beef, true));
    assert!(!LineageScout::is_spoofed_stack_frame(
        0x7fff_dead_beef,
        false
    ));

    // PPID spoofing detection: parent PID missing from snapshot after delta window
    assert_eq!(
        LineageScout::lineage_reason(8888, false, Some(10_000), false),
        Some("Parent is not in the process snapshot")
    );

    // Lineage scoring must respect 75 cap and 0.70 weight
    assert_eq!(LineageScout::score_lineage(1), 15);
    assert_eq!(LineageScout::score_lineage(5), 75);
    assert_eq!(LineageScout::score_lineage(100), 75); // Capped at 75
    assert_eq!(sweep_weight("Lineage Scout"), 0.70);
}

#[test]
fn benchmark_multi_vector_cluster_synthesis_and_verdict_escalation() {
    // Simulate an APT killchain with cross-module indicators naming PID 4040 and a C2 pipe
    let scan_results = vec![
        ModuleResult::from_scan(
            "RWX Hunter",
            sweep_weight("RWX Hunter"),
            "Detected 2 unbacked RWX memory allocations in PID 4040 (0x7fff0000)",
            80,
            ModuleStatus::Ok,
        ),
        ModuleResult::from_scan(
            "Syscall Auditor",
            sweep_weight("Syscall Auditor"),
            "Hook detected on NtProtectVirtualMemory targeting PID 4040",
            90,
            ModuleStatus::Ok,
        ),
        ModuleResult::from_scan(
            "Socket Ghost",
            sweep_weight("Socket Ghost"),
            "Stealth socket 0.0.0.0:4444 unlinked from active owner PID 4040",
            75,
            ModuleStatus::Ok,
        ),
        ModuleResult::from_scan(
            "Pipe Audit",
            sweep_weight("Pipe Audit"),
            "Adversary C2 beacon pipe \\\\.\\pipe\\msagent_4040 detected",
            75,
            ModuleStatus::Ok,
        ),
        ModuleResult::from_scan(
            "Token Scout",
            sweep_weight("Token Scout"),
            "Clean token baseline. No privileged anomalies.",
            0,
            ModuleStatus::Ok,
        ),
    ];

    // 1. Multi-module cluster join on shared entity '4040'
    let clusters = build_clusters(&scan_results);
    assert!(
        !clusters.is_empty(),
        "Cluster join should detect shared key '4040'"
    );
    let cluster = &clusters[0];
    assert!(
        cluster.path_or_pid == "4040" || cluster.line.contains("4040"),
        "Cluster should correlate PID 4040"
    );

    // 2. VerdictEngine calculation: Syscall Auditor (weight 1.0, score 90) acts as high-risk floor
    let score = VerdictEngine::calculate(&scan_results);
    assert!(
        score >= 90,
        "High-risk floor must elevate overall host score to at least 90, got {}",
        score
    );

    let verdict = VerdictEngine::get_verdict(score);
    assert_eq!(verdict, crate::core::OutriderVerdict::Critical);

    // 3. Sentinel handoff synchronization priority
    let sync_meta = SentinelSync::generate_sync_data(&scan_results, &verdict);
    assert_eq!(sync_meta.target_priority, "IMMEDIATE");
    assert_eq!(
        sync_meta.recommended_action,
        "Full Forensic Dump & MFT Analysis"
    );
}

#[test]
fn benchmark_false_positive_suppression_and_allowlist_performance() {
    let clean_system_paths = [
        r"C:\Windows\System32\svchost.exe",
        r"C:\Windows\System32\csrss.exe",
        r"C:\Windows\System32\lsass.exe",
        r"C:\Windows\System32\services.exe",
        r"C:\Windows\explorer.exe",
        r"C:\Program Files\Windows Defender\MsMpEng.exe",
        r"C:\Program Files (x86)\Common Files\system\ado\msado15.dll",
    ];

    let suspicious_paths = [
        r"C:\Users\Public\svchost.exe",
        r"C:\Windows\Temp\payload.dll",
        r"C:\PerfLogs\beacon.exe",
        r"C:\ProgramData\temp\injector.exe",
    ];

    // Benchmark allowlist check throughput
    let iterations = 10_000;
    let start = Instant::now();

    for _ in 0..iterations {
        for path in &clean_system_paths {
            assert!(
                Whitelist::is_trusted_app_path(path),
                "Clean path rejected: {}",
                path
            );
        }
        for path in &suspicious_paths {
            assert!(
                !Whitelist::is_trusted_app_path(path),
                "Suspicious path erroneously whitelisted: {}",
                path
            );
        }
    }

    let elapsed = start.elapsed();
    let total_evals = iterations * (clean_system_paths.len() + suspicious_paths.len());
    let per_eval_nanos = elapsed.as_nanos() / total_evals as u128;

    // Throughput assertion: Must execute allowlist check in under 50 microseconds in unoptimized debug build
    assert!(
        per_eval_nanos < 50_000,
        "Allowlist check too slow: {} ns per check",
        per_eval_nanos
    );
}

#[test]
fn benchmark_report_attestation_and_crypto_envelope_resilience() {
    let raw_report = r#"{"schema_version":3,"host_kind":"windows","outrider_version":"1.0.0","scan_id":"a1b2c3d4","timestamp":"2026-11-18T13:20:00Z","host_info":{"hostname":"WIN-EVAL-01","os_version":"Windows 11 23H2 (22631)"},"final_verdict":"Critical","threat_score":92,"findings":[],"sentinel_sync":{"target_priority":"IMMEDIATE","recommended_action":"Full Forensic Dump & MFT Analysis","critical_artifacts":[]},"clusters":[]}"#;

    // 1. Attestation hash calculation
    let original_hash = sha256_hex(raw_report.as_bytes());

    // Single-byte modification in findings body must invalidate the attestation digest
    let mut tampered_report = raw_report.to_string();
    tampered_report = tampered_report.replace("\"threat_score\":92", "\"threat_score\":0");
    let tampered_hash = sha256_hex(tampered_report.as_bytes());
    assert_ne!(
        original_hash, tampered_hash,
        "Attestation hash must diverge on single-byte modification"
    );

    // 2. ChaCha20-Poly1305 / HMAC-SHA256 authenticated envelope roundtrip
    let passphrase = b"GhostProtocol-AdversarialVerificationKey-99!";
    let sealed_envelope_json = encrypt_report_envelope(raw_report, passphrase);

    // Assert sealed envelope does not contain any plaintext keywords
    assert!(!sealed_envelope_json.contains("WIN-EVAL-01"));
    assert!(!sealed_envelope_json.contains("Critical"));
    assert!(!sealed_envelope_json.contains("Full Forensic Dump"));

    // Authenticated decryption
    let decrypted = decrypt_report_envelope(&sealed_envelope_json, passphrase)
        .expect("Decryption must succeed with valid passphrase");
    assert_eq!(decrypted, raw_report);

    // Decryption with incorrect key must fail authentication
    let wrong_passphrase = b"WrongPassphrase!";
    assert!(
        decrypt_report_envelope(&sealed_envelope_json, wrong_passphrase).is_err(),
        "Decryption with wrong key must fail HMAC authentication"
    );
}

#[test]
fn benchmark_full_spectrum_apt_killchain_simulation() {
    // 1. Memory Evasion: Telemetry patch detection
    let ret_patch = [0xC3, 0x90, 0x90, 0x90];
    assert_eq!(
        PatchAuditor::check_telemetry_patch(&ret_patch),
        Some("Instant RET (0xC3)")
    );

    // 2. Persistence: Rogue LSA package and Print Monitor
    assert!(!FootholdScout::is_known_lsa_package("mimilib.dll"));
    assert!(!FootholdScout::is_known_print_monitor("EvilSpooler"));

    // 3. Volatile Network: WPAD / Proxy hijacking and rogue firewall rule
    assert!(BeaconHunter::is_suspicious_proxy_target(
        "http://evil.ngrok.io/proxy.pac"
    ));
    assert!(BeaconHunter::is_suspicious_firewall_rule(
        r"v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=4444|App=C:\Users\Public\beacon.exe|"
    ));

    // 4. Anti-Forensics: Shadow copy suppression and trace tampering
    let shadow_findings = ShadowAuditor::evaluate_tamper(
        Some(4), // VSS disabled
        Some(4), // swprv disabled
        Some(1), // DisableSR
        Some(1), // DisableConfig
        vec![
            "PowerShell/Operational".to_string(),
            "Sysmon/Operational".to_string(),
        ],
        vec!["Security".to_string()],
        Some(0), // Crash dump disabled
    );
    assert_eq!(ShadowAuditor::score_findings(&shadow_findings), 100);

    let trace_findings = TraceAuditor::evaluate_tamper(
        Some(1), // WER disabled
        Some(1), // Logging disabled
        Some(0), // Prefetch disabled
        Some(1), // Last access disabled
        Some(1), // Delete notify disabled
        Some(0), // Audit base objects disabled
    );
    assert_eq!(TraceAuditor::score_findings(&trace_findings), 100);

    // 5. Credential Access: WDigest downgrade & RunAsPPL bypass
    let cred_findings = CredentialAuditor::evaluate_findings(
        Some(1),  // WDigest plaintext caching enabled
        Some(0),  // RunAsPPL disabled
        Some(1),  // Restricted admin disabled
        Some(0),  // Domain creds enabled
        Some(25), // Excessive cached logons
    );
    assert_eq!(CredentialAuditor::score_findings(&cred_findings), 100);

    // 6. Comprehensive Multi-Pillar Scan Results (Adversary Campaign)
    let scan_results = vec![
        ModuleResult::from_scan(
            "Patch Auditor",
            sweep_weight("Patch Auditor"),
            "Telemetry blinding: ETW/AMSI hot-patch in PID 5150",
            85,
            ModuleStatus::Ok,
        ),
        ModuleResult::from_scan(
            "Syscall Auditor",
            sweep_weight("Syscall Auditor"),
            "Inline hook detected on NtProtectVirtualMemory targeting PID 5150",
            90,
            ModuleStatus::Ok,
        ),
        ModuleResult::from_scan(
            "Foothold Scout",
            sweep_weight("Foothold Scout"),
            "Rogue LSA package mimilib.dll registered in HKLM",
            90,
            ModuleStatus::Ok,
        ),
        ModuleResult::from_scan(
            "Beacon Hunter",
            sweep_weight("Beacon Hunter"),
            "WPAD proxy hijack and rogue inbound firewall rule in PID 5150",
            85,
            ModuleStatus::Ok,
        ),
        ModuleResult::from_scan(
            "Shadow Auditor",
            sweep_weight("Shadow Auditor"),
            "CRITICAL: Anti-Forensics: VSS Disabled | Sysmon/Operational Blinded",
            100,
            ModuleStatus::Ok,
        ),
        ModuleResult::from_scan(
            "Trace Auditor",
            sweep_weight("Trace Auditor"),
            "CRITICAL: WER Disabled | Prefetch Artifacts Disabled",
            100,
            ModuleStatus::Ok,
        ),
        ModuleResult::from_scan(
            "Credential Auditor",
            sweep_weight("Credential Auditor"),
            "CRITICAL: WDigest Plaintext Caching Enabled | RunAsPPL Disabled",
            100,
            ModuleStatus::Ok,
        ),
    ];

    // 7. High-Risk Scoring and Critical Verdict
    let score = VerdictEngine::calculate(&scan_results);
    assert!(
        score >= 90,
        "Simulated adversary campaign must trigger Critical score >= 90, got {score}"
    );

    let verdict = VerdictEngine::get_verdict(score);
    assert_eq!(verdict, crate::core::OutriderVerdict::Critical);

    // 8. Sentinel Synchronization Contract
    let sync_meta = SentinelSync::generate_sync_data(&scan_results, &verdict);
    assert_eq!(sync_meta.target_priority, "IMMEDIATE");
    assert_eq!(
        sync_meta.recommended_action,
        "Full Forensic Dump & MFT Analysis"
    );

    // 9. Entity Clustering
    let clusters = build_clusters(&scan_results);
    assert!(
        clusters
            .iter()
            .any(|c| c.path_or_pid.contains("5150") || c.line.contains("5150")),
        "Entity clustering must correlate attacker PID 5150"
    );
}
