//! Linux Quantum-Safe Cryptography (PQC) Readiness Scout.
//!
//! Performs passive, read-only inspection of Linux cryptographic posture:
//! 1. Kernel crypto registry (`/proc/crypto`) for PQC/hybrid & CNSA 2.0 primitives.
//! 2. OpenSSL configuration (`etc/ssl/openssl.cnf`) and system crypto-policies.
//! 3. OpenSSH KEX configuration (`etc/ssh/sshd_config*`, `etc/ssh/ssh_config`).
//! 4. On live host (`root == "/"`), read-only `openssl` and `ssh -Q kex` probes.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::core::verdict_engine::ModuleStatus;

/// Structured Linux cryptographic posture snapshot.
#[derive(Debug, Clone, Default)]
pub struct LinuxQuantumPosture {
    pub pqc_algorithms: Vec<String>,
    pub openssl_version: Option<String>,
    pub crypto_policy: Option<String>,
    pub ssh_classical_only_override: bool,
    pub legacy_policy_detected: bool,
    pub kernel_pqc_detected: bool,
}

/// Live root scan for Linux quantum-safe readiness.
pub fn scan_quantum() -> (String, u8, ModuleStatus) {
    scan_quantum_root(Path::new("/"))
}

/// Hermetic root scan for Linux quantum-safe readiness.
pub fn scan_quantum_root(root: &Path) -> (String, u8, ModuleStatus) {
    let posture = collect_linux_posture(root);
    evaluate_linux_posture(&posture)
}

/// Collects Linux PQC posture from files under `root` and (when live) read-only CLI probes.
pub fn collect_linux_posture(root: &Path) -> LinuxQuantumPosture {
    let mut posture = LinuxQuantumPosture::default();

    // 1. Kernel crypto (/proc/crypto)
    let proc_crypto = if root.join("proc/crypto").is_file() {
        root.join("proc/crypto")
    } else {
        root.join("crypto")
    };
    if let Ok(content) = fs::read_to_string(&proc_crypto) {
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some((_, val)) = trimmed.split_once(':') {
                let lower = val.trim().to_lowercase();
                if lower.contains("ml-kem")
                    || lower.contains("mlkem")
                    || lower.contains("kyber")
                    || lower.contains("sntrup")
                    || lower.contains("ntrup")
                    || lower.contains("ml-dsa")
                    || lower.contains("slh-dsa")
                {
                    posture.kernel_pqc_detected = true;
                    push_unique(&mut posture.pqc_algorithms, format!("kernel:{lower}"));
                }
            }
        }
    }

    // 2. System crypto policy (RHEL/Fedora/Debian derivatives)
    let policy_path = root.join("etc/crypto-policies/state/current");
    if let Ok(policy) = fs::read_to_string(&policy_path) {
        let p = policy.trim().to_string();
        if !p.is_empty() {
            if p.eq_ignore_ascii_case("LEGACY") {
                posture.legacy_policy_detected = true;
            }
            posture.crypto_policy = Some(p);
        }
    }

    // 3. OpenSSL config (etc/ssl/openssl.cnf)
    for rel in ["etc/ssl/openssl.cnf", "usr/lib/ssl/openssl.cnf"] {
        let cnf_path = root.join(rel);
        if let Ok(content) = fs::read_to_string(&cnf_path) {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with('#') || trimmed.is_empty() {
                    continue;
                }
                let lower = trimmed.to_lowercase();
                if lower.contains("oqsprovider") {
                    push_unique(
                        &mut posture.pqc_algorithms,
                        "openssl:oqsprovider".to_string(),
                    );
                }
                if lower.contains("x25519mlkem768")
                    || lower.contains("mlkem768")
                    || lower.contains("mlkem1024")
                {
                    push_unique(
                        &mut posture.pqc_algorithms,
                        "openssl:X25519MLKEM768".to_string(),
                    );
                }
            }
        }
    }

    // 4. OpenSSH config (sshd_config, sshd_config.d/*.conf, ssh_config)
    let mut ssh_files = vec![
        root.join("etc/ssh/sshd_config"),
        root.join("etc/ssh/ssh_config"),
    ];
    let sshd_d = root.join("etc/ssh/sshd_config.d");
    if let Ok(entries) = fs::read_dir(&sshd_d) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("conf") {
                ssh_files.push(p);
            }
        }
    }
    for sf in ssh_files {
        if let Ok(content) = fs::read_to_string(&sf) {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with('#') || trimmed.is_empty() {
                    continue;
                }
                let lower = trimmed.to_lowercase();
                if lower.starts_with("kexalgorithms") {
                    if lower.contains("mlkem768x25519") {
                        push_unique(
                            &mut posture.pqc_algorithms,
                            "ssh:mlkem768x25519-sha256".to_string(),
                        );
                    }
                    if lower.contains("sntrup761x25519") {
                        push_unique(
                            &mut posture.pqc_algorithms,
                            "ssh:sntrup761x25519-sha512".to_string(),
                        );
                    }
                    if !lower.contains("mlkem") && !lower.contains("sntrup") {
                        posture.ssh_classical_only_override = true;
                    }
                }
            }
        }
    }

    // 5. Live host read-only CLI probes (strictly guarded on root == "/")
    if root == Path::new("/") {
        if let Ok(out) = Command::new("openssl").arg("version").output()
            && out.status.success()
        {
            let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !ver.is_empty() {
                posture.openssl_version = Some(ver);
            }
        }
        if let Ok(out) = Command::new("openssl")
            .args(["list", "-kem-algorithms"])
            .output()
            && out.status.success()
        {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                let lower = line.trim().to_lowercase();
                if lower.contains("ml-kem") || lower.contains("mlkem") {
                    push_unique(&mut posture.pqc_algorithms, "openssl:ML-KEM".to_string());
                    break;
                }
            }
        }
        if let Ok(out) = Command::new("ssh").args(["-Q", "kex"]).output()
            && out.status.success()
        {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                let kex = line.trim();
                if kex.contains("mlkem768x25519") || kex.contains("sntrup761x25519") {
                    push_unique(&mut posture.pqc_algorithms, format!("ssh:{kex}"));
                }
            }
        }
    }

    posture
}

/// Evaluates Linux PQC posture into a summary message, non-flooring score (0–60), and status.
pub fn evaluate_linux_posture(posture: &LinuxQuantumPosture) -> (String, u8, ModuleStatus) {
    let has_pqc = !posture.pqc_algorithms.is_empty();
    let has_mlkem = posture
        .pqc_algorithms
        .iter()
        .any(|a| a.to_lowercase().contains("mlkem") || a.to_lowercase().contains("ml-kem"));

    let mut gaps: Vec<String> = Vec::new();
    let mut score: u8 = 0;

    if !has_pqc {
        gaps.push(
            "No PQC/hybrid KEM algorithms detected in OpenSSL, OpenSSH, or /proc/crypto"
                .to_string(),
        );
        score = score.saturating_add(50);
    } else if !has_mlkem {
        gaps.push(
            "Pre-NIST hybrid (sntrup761/oqs) present, but NIST FIPS 203 ML-KEM not detected"
                .to_string(),
        );
        score = score.saturating_add(20);
    }

    if posture.ssh_classical_only_override {
        gaps.push(
            "OpenSSH KexAlgorithms explicitly overridden to classical-only algorithms".to_string(),
        );
        score = score.saturating_add(15);
    }

    if posture.legacy_policy_detected {
        gaps.push("System crypto-policy is set to LEGACY".to_string());
        score = score.saturating_add(15);
    }

    let capped = score.min(60);

    if has_mlkem && !posture.ssh_classical_only_override && !posture.legacy_policy_detected {
        (
            format!(
                "Quantum-Ready [Stage 2: Hybrid PQC Enabled]: algorithms=[{}]{}",
                posture.pqc_algorithms.join(", "),
                posture
                    .openssl_version
                    .as_ref()
                    .map(|v| format!(", {v}"))
                    .unwrap_or_default()
            ),
            0,
            ModuleStatus::Ok,
        )
    } else if has_pqc {
        (
            format!(
                "Quantum-Capable (Partial) [Stage 1]: algorithms=[{}]; gaps=[{}]",
                posture.pqc_algorithms.join(", "),
                gaps.join("; ")
            ),
            capped,
            ModuleStatus::Ok,
        )
    } else {
        (
            format!(
                "Quantum-Safe Gap [Stage 0: Classical-Only / HNDL Exposed]: {}",
                gaps.join("; ")
            ),
            capped,
            ModuleStatus::Ok,
        )
    }
}

fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.contains(&item) {
        list.push(item);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_linux_quantum_ready_hybrid_mlkem() {
        let dir = std::env::temp_dir().join(format!("outrider-pqc-ready-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc")).unwrap();
        fs::create_dir_all(dir.join("etc/ssl")).unwrap();
        fs::create_dir_all(dir.join("etc/ssh/sshd_config.d")).unwrap();

        fs::write(
            dir.join("proc/crypto"),
            "name : mlkem768\ndriver : mlkem768-generic\n",
        )
        .unwrap();
        fs::write(dir.join("etc/ssl/openssl.cnf"), "Groups = X25519MLKEM768\n").unwrap();
        fs::write(
            dir.join("etc/ssh/sshd_config.d/99-pqc.conf"),
            "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512\n",
        )
        .unwrap();

        let (msg, score, status) = scan_quantum_root(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(status, ModuleStatus::Ok);
        assert_eq!(score, 0);
        assert!(msg.contains("Quantum-Ready"));
        assert!(msg.contains("ssh:mlkem768x25519-sha256"));
    }

    #[test]
    fn test_linux_quantum_classical_only_and_legacy_policy() {
        let dir = std::env::temp_dir().join(format!("outrider-pqc-gap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc")).unwrap();
        fs::create_dir_all(dir.join("etc/ssh")).unwrap();
        fs::create_dir_all(dir.join("etc/crypto-policies/state")).unwrap();

        fs::write(
            dir.join("proc/crypto"),
            "name : sha256\ndriver : sha256-generic\n",
        )
        .unwrap();
        fs::write(dir.join("etc/crypto-policies/state/current"), "LEGACY\n").unwrap();
        fs::write(
            dir.join("etc/ssh/sshd_config"),
            "KexAlgorithms ecdh-sha2-nistp256,diffie-hellman-group14-sha256\n",
        )
        .unwrap();

        let (msg, score, status) = scan_quantum_root(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(status, ModuleStatus::Ok);
        assert_eq!(score, 60);
        assert!(msg.contains("Stage 0: Classical-Only"));
        assert!(msg.contains("LEGACY"));
        assert!(msg.contains("classical-only"));
    }

    #[test]
    fn test_linux_quantum_partial_sntrup_only() {
        let posture = LinuxQuantumPosture {
            pqc_algorithms: vec!["ssh:sntrup761x25519-sha512".to_string()],
            ..Default::default()
        };
        let (msg, score, status) = evaluate_linux_posture(&posture);
        assert_eq!(status, ModuleStatus::Ok);
        assert_eq!(score, 20);
        assert!(msg.contains("Stage 1"));
    }
}
