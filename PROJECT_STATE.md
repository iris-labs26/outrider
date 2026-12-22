# Outrider Project State

**Version:** `1.0.0`  
**Toolchain:** Rust 2024 Edition (`Cargo.toml` crate `outrider`)  
**License:** MIT  
**Design Invariants:** Single Static Binary (`2.5 MB` Linux / `4.8 MB` unified Windows GUI+TUI+CLI) · Strictly Read-Only · Zero Default Disk Writes · Zero Outbound Connections · Quantum-Safe ML-KEM-1024 Vaulting

---

## 1. Platform Reality & Honest Scope Matrix

| Subsystem | Windows 10/11 / Server 2025 (Elevated Admin) | Windows (Standard User) | Linux (`x86_64` GNU / static musl) |
| :--- | :--- | :--- | :--- |
| **Sweep Orchestration (`src/main.rs`)** | Full 29-module Windows forensic sweep | Full 29-module sweep with safe error degradation | Full 18-module Linux host scout suite |
| **Memory, Integrity & Identity** | Handle Triangulation, inline syscall disassembly, PEB Walker, RWX Hunter, Ghost Hunter, APC Hunter, Patch Auditor, Driver Scout, Credential Auditor, Token Scout, Payload Carver | Unreadable handles/processes report `Error` (never false-clean) | `Capability Scout`, `Map Scout`, `Parent Scout` (DKOM task probe), `Memfd Hunter` (`/proc/<pid>/mem` ELF carving), `eBPF Auditor`, `Kmod Scout` |
| **Persistence & Network** | WMI, BITS, Tasks, Services, Registry, COM/CLSID Hijacks, Subsystem Footholds, Socket Ghost, DNS/DGA, Named Pipes, Beacon Hunter (JA3/JA4 & jitter) | HKLM/restricted keys return `Error` cleanly | `Preload Scout`, `Cron Scout`, `Login Scout`, `Unit Scout`, `PAM Scout`, `Relocation Scout`, `Socket Scout`, `Packet Scout` (`AF_PACKET`, `IFF_PROMISC`) |
| **Evasion & Anti-Forensics** | Event Gap (1102/1100), Policy Auditor, Defender Exclusions/ASR, Shadow Auditor, Trace Auditor, Time Stomp Finder, Execution Scout | Read-only HKLM/EVTX access subject to OS ACLs | `Breakout Scout` (namespaces/cgroups/sockets), `Audit Auditor` (`auditd` tampering) |
| **Quantum-Safe Readiness** | `Quantum Auditor`: OS build (`>= 26100`), Schannel `X25519_MLKEM768` ECC curves, TLS 1.3 & legacy SSL/TLS checks | Read-only HKLM checks | `Quantum Scout`: `/proc/crypto`, `openssl.cnf`, `crypto-policies`, `sshd_config*`, and live read-only `openssl`/`ssh -Q kex` probes |
| **Offline Dead-Box (`--hive`, `--evtx`)** | Pure-Rust `OfflineHive` (REGF/`hbin`) & `OfflineEvtx` (`ElfFile`/`ElfChnk`) | Full offline parsing | Full offline parsing (no Win32 APIs required) |
| **UI & Reporting** | Auto-detect (`--tui` live alternate-screen Ratatui, `--headless`/`--cli` clean summary/JSON, optional `--features gui` `eframe` cockpit with `AttachConsole`), Markdown, NDJSON stream, Schema 3 JSON | Full UI & reporting | Full UI & reporting |

---

## 2. Architecture & Module Map

| Module Path | Role & Key Symbols |
| :--- | :--- |
| [src/main.rs](src/main.rs) | Clap v4 CLI parser (`CliArgs`), `PrivilegeGate`, Windows/Linux sweep dispatch, strict exit codes |
| [src/identity/](src/identity/) | `TokenScout` (`token_scout.rs`), `CredentialAuditor` (`credential_auditor.rs`) |
| [src/integrity/](src/integrity/) | `SyscallAuditor`, `DriverScout` (`\Driver` & BYOVD catalog), `PatchAuditor`, `Unhooker` (preserved for offline review, never invoked live) |
| [src/memory/](src/memory/) | `LineageScout`, `RwxHunter`, `PebWalker`, `GhostHunter`, `ApcHunter`, `payload_carver` |
| [src/persistence/](src/persistence/) | `HijackAuditor`, `WmiWhisperer`, `TaskTriage`, `BitsPhantom`, `RegistryScout`, `ServiceScout`, `FootholdScout` |
| [src/volatile/](src/volatile/) | `SocketGhost`, `DnsInterrogator`, `PipeAudit`, `BeaconHunter` (JA3/JA4 & jitter heuristics) |
| [src/compliance/](src/compliance/) | `EventGapDetector`, `PolicyAuditor`, `ExclusionAuditor`, `ShadowAuditor`, `TraceAuditor`, `TimeStompFinder`, `ExecutionScout`, `QuantumAuditor` |
| [src/linux_host/](src/linux_host/) | 18 Linux scouts across `mod.rs`, `persist.rs`, `deep_audit.rs`, `quantum_scout.rs`, plus `carve_memfd_specimens` |
| [src/core/verdict_engine.rs](src/core/verdict_engine.rs) | Weighted average threat scoring + authoritative high-risk floor (`weight >= 0.8 && score >= 90`) |
| [src/core/exporter.rs](src/core/exporter.rs) | Schema 3 `ThreatReport` / `ReportBody`, `body_sha256`, `QuantumReadinessSummary`, `CarvedSpecimen`, Markdown & NDJSON formatters |
| [src/core/crypto_envelope.rs](src/core/crypto_envelope.rs) | Quantum-Safe `ML-KEM-1024 + AES-256-GCM` (v3), Hybrid `X25519 + ML-KEM-1024` (v4), legacy v1/v2 decode, CPUID hypervisor introspection |
| [src/gui/mod.rs](src/gui/mod.rs) | Optional native `eframe` desktop cockpit (`--features gui`), focus-locked keyboard navigation, Quantum-Safe vault export modal |
| [src/core/offline_hive.rs](src/core/offline_hive.rs) | Zero-dependency REGF/`hbin` registry hive parser (`--hive`) |
| [src/core/offline_evtx.rs](src/core/offline_evtx.rs) | Zero-dependency binary EVTX record carver (`--evtx`) |
| [src/core/sentinel_sync.rs](src/core/sentinel_sync.rs) | `SWEEP_MODULES`, `LINUX_SWEEP_MODULES`, and downstream `SentinelMetadata` generation |
| [src/core/whitelist.rs](src/core/whitelist.rs) | Boundary allowlist engine (`dir:`, `driver:`, `jit:`, `task:`, `pipe:`, `userinit:`) |
| [src/tui/](src/tui/) | Ratatui Elm/MVU dashboard (`app.rs`, `state.rs`, `ui.rs`, `hex_view.rs`, `timeline.rs`) |

---

## 3. Cryptographic & Attestation Specification

- **Canonical Report Attestation (`body_sha256`):** Computed as lowercase hex SHA-256 over compact JSON serialization of `ReportBody` (including `schema_version`, `host_kind`, `findings`, `sentinel_sync`, `clusters`, `carved_specimens`, and `quantum_readiness`).
- **Version 4 Hybrid PQC Asymmetric Sealed Envelope (`--encrypt-pubkey <HEX_OR_@FILE>`, `--keygen-pqc`):**
  - Ephemeral RFC 7748 X25519 keypair + **NIST FIPS 203 ML-KEM-1024** encapsulation + 16-byte random salt + HKDF-SHA256 (`outrider-hybrid-x25519-mlkem1024-aes256gcm-v4`) -> AES-256-GCM.
  - All ephemeral scalars, KEM seeds, and derived AES keys are zeroized immediately after sealing.
- **Version 3 Quantum-Safe Passphrase Envelope (`--encrypt-key <PASSPHRASE>` / GUI & TUI `[e]`):**
  - 16-byte salt + 65,536-round PBKDF2-HMAC-SHA256 -> deterministic ML-KEM-1024 seed + encapsulation + HKDF-SHA256 (`outrider-hybrid-mlkem1024-aes256gcm-v3`) -> AES-256-GCM.
- **Version 1 & Version 2 Legacy Backwards Compatibility (`--decrypt`):**
  - `decrypt_report_envelope` and `decrypt_report_envelope_asymmetric_hex` continue to decode legacy v1 (`ChaCha20-HMAC-SHA256`) and v2 (`X25519-ChaCha20-HMAC-SHA256`) vaults seamlessly. See [Vault Encryption & Decryption Guide](docs/Overview/Outrider-Vault-Encryption-and-Decryption-Guide.md).

---

## 4. Verified Quality & Test Gates (`v1.0.0`)

| Check / Suite | Scope | Status |
| :--- | :--- | :--- |
| `cargo fmt --all -- --check` | Full workspace formatting | Clean (`0` diffs) |
| `cargo clippy --all-targets -- -D warnings` | Unified Linux GUI+TUI+CLI lints | Clean (`0` warnings) |
| `cargo clippy --no-default-features --all-targets -- -D warnings` | Headless/TUI-only lints | Clean (`0` warnings) |
| `cargo xwin clippy --target x86_64-pc-windows-msvc --all-targets -- -D warnings` | Unified Windows MSVC lints | Clean (`0` warnings) |
| `cargo test -- --test-threads=2` | Full unified unit, integration, & `egui` cockpit tests | `334` passed, `0` failed |
| `cargo test --no-default-features -- --test-threads=2` | Headless/TUI-only test suite | `331` passed, `0` failed |
| Release Binary Targets | Static musl (`x86_64-unknown-linux-musl`) & Unified Windows MSVC (`x86_64-pc-windows-msvc`) | `2.5 MB` Linux / `4.8 MB` Unified Win PE |
