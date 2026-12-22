use super::quantum_auditor::{MIN_PQC_WINDOWS_BUILD, QuantumAuditor, WindowsQuantumPosture};
use crate::core::ModuleStatus;

#[test]
fn test_quantum_ready_windows_hybrid_pqc() {
    let posture = WindowsQuantumPosture {
        os_build: Some(MIN_PQC_WINDOWS_BUILD),
        pqc_groups_configured: vec!["X25519_MLKEM768".to_string()],
        tls13_explicitly_disabled: false,
        legacy_protocols_enabled: Vec::new(),
    };
    let (msg, score) = QuantumAuditor::evaluate_quantum_posture(&posture);
    assert_eq!(score, 0);
    assert!(msg.contains("Quantum-Ready"));
    assert!(msg.contains("X25519_MLKEM768"));
}

#[test]
fn test_pqc_capable_but_disabled() {
    let posture = WindowsQuantumPosture {
        os_build: Some(26100),
        pqc_groups_configured: Vec::new(),
        tls13_explicitly_disabled: false,
        legacy_protocols_enabled: Vec::new(),
    };
    let (msg, score) = QuantumAuditor::evaluate_quantum_posture(&posture);
    assert_eq!(score, 25);
    assert!(msg.contains("PQC-Capable (Disabled)"));
    assert!(msg.contains("Enable-TlsEccCurve"));
}

#[test]
fn test_classical_only_and_legacy_protocols() {
    let posture = WindowsQuantumPosture {
        os_build: Some(19045),
        pqc_groups_configured: Vec::new(),
        tls13_explicitly_disabled: true,
        legacy_protocols_enabled: vec!["TLS 1.0".to_string(), "TLS 1.1".to_string()],
    };
    let (msg, score) = QuantumAuditor::evaluate_quantum_posture(&posture);
    assert_eq!(score, 60);
    assert!(msg.contains("Stage 0: Classical-Only"));
    assert!(msg.contains("TLS 1.0, TLS 1.1"));
    assert!(msg.contains("TLS 1.3 explicitly disabled"));
}

#[test]
fn test_platform_scan_execution() {
    let (msg, score, status) = QuantumAuditor::scan();
    #[cfg(not(windows))]
    {
        assert_eq!(status, ModuleStatus::Unsupported);
        assert_eq!(score, 0);
        assert!(msg.contains("not supported on this platform"));
    }
    #[cfg(windows)]
    {
        assert_eq!(status, ModuleStatus::Ok);
        let _ = (msg, score);
    }
}
