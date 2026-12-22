# Changelog

All notable changes to **Outrider** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.0] - 2026-12-17 — Public Release

### Added
- **Five Military-Grade Forensic Pillars (`29` Windows Modules / `18` Linux Modules):**
  - *Pillar 1 — Memory & Execution Integrity:* `Token Scout`, `Credential Auditor` (WDigest / RunAsPPL / RestrictedAdmin), `Syscall Auditor` (inline hook disassembly), `Driver Scout` (`\Driver` Object Manager & 26-entry BYOVD CVE catalog), `RWX Hunter`, `PEB Walker`, `Lineage Scout` (Handle Triangulation & PPID spoofing), `Ghost Hunter` (DKOM unlinked processes & sleeping beacons), `APC Hunter` (Early-Bird & User APC queue injection), `Patch Auditor` (cross-process ETW/AMSI blinding & kernel callback checks), and passive `Payload Carver` (PE32/PE32+/shellcode extraction).
  - *Pillar 2 — Persistence & Footholds:* `Hijack Auditor` (COM/CLSID/`TreatAs`/DLL search-order hijacking), `WMI Whisperer`, `Task Triage`, `BITS Phantom`, `Registry Scout`, `Service Scout`, and `Foothold Scout` (LSA packages, Print Monitors, Netsh helpers, Active Setup, Time Providers).
  - *Pillar 3 — Volatile Network & C2 Channels:* `Socket Ghost`, `DNS Interrogator` (cache & DGA heuristics), `Pipe Audit`, and `Beacon Hunter` (JA3/JA4 C2 fingerprinting, sleep jitter heuristics, WPAD/proxy & firewall auditing).
  - *Pillar 4 — Defense Evasion, Anti-Forensics & Post-Quantum Readiness:* `Event Gap Detector` (Event 1102/1100 & record-ID gaps), `Policy Auditor` (VBS/HVCI/Secure Boot/DMA/Defender), `Exclusion Auditor` (Defender exclusions & Exploit Guard ASR rules), `Shadow Auditor` (VSS suppression, `wevtsvc.dll` hijacks, retention & minidump blinding), `Trace Auditor` (WER/Prefetch/NTFS/PowerShell logging), `Time Stomp Finder` (`$STANDARD_INFO` vs `$FILE_NAME`), `Execution Scout` (Prefetch/Shimcache/Amcache), and `Quantum Auditor` (Windows SymCrypt ML-KEM, Schannel `X25519_MLKEM768`, TLS 1.3 & legacy protocol readiness).
  - *Linux Host Scout Suite (`18` Modules):* `Capability Scout`, `Map Scout`, `Parent Scout` (DKOM unlinked task detection), `Socket Scout`, `Module Scout` (with kernel taint parsing), `Preload Scout`, `Cron Scout`, `Login Scout`, `Unit Scout`, `Memfd Hunter` (with passive `/proc/<pid>/mem` ELF carving), `eBPF Auditor`, `PAM Scout`, `Breakout Scout`, `Packet Scout` (`AF_PACKET` & `IFF_PROMISC`), `Audit Auditor`, `Relocation Scout`, `Kmod Scout` (DKOM hidden kernel modules & `/proc/kallsyms` hooks), and `Quantum Scout` (`/proc/crypto`, `openssl.cnf`, `crypto-policies`, `sshd_config*`, and read-only `openssl`/`ssh` PQC probes).
- **Offline Dead-Box Parsers (`--hive`, `--evtx`):**
  - Pure-Rust REGF/`hbin` offline Windows registry hive parser (`OfflineHive`) and binary `ElfFile`/`ElfChnk` Windows Event Log carver (`OfflineEvtx`).
- **Interactive Terminal & Native Desktop Cockpit (Unified Binary):**
  - Ratatui Elm/MVU tri-pane TUI (with live alternate-screen scan streaming) and `eframe` Windows/Linux desktop cockpit compiled into one unified `outrider.exe` (`AttachConsole` for CLI/TUI, zero console flash on Explorer double-click) featuring focus-locked keyboard navigation (`Tab`, `ArrowLeft`/`ArrowRight`, `j`/`k`/`Up`/`Down`), modal Hex Viewer (`h`), Attack Timeline (`t`), Quantum Readiness tab (`p`), staged false-positive allowlisting (`a`), instant substring filtering (`/`), masked `ML-KEM-1024` passphrase vault export (`e`), and interactive GUI Vault Decryptor (`d`).
- **Cryptographic Attestation & Quantum-Safe Vault Export:**
  - Schema 3 JSON reports with canonical `body_sha256`, `clusters`, `carved_specimens`, `quantum_readiness`, and `sentinel_sync` triage metadata.
  - Quantum-Safe **Version 4** Hybrid `X25519 + NIST FIPS 203 ML-KEM-1024 + AES-256-GCM` asymmetric sealing (`--keygen-pqc`, `--encrypt-pubkey <HEX_OR_@FILE>`) and **Version 3** `ML-KEM-1024 + PBKDF2-HMAC-SHA256 (65,536 rounds) + HKDF-SHA256 + AES-256-GCM` passphrase sealing (`--encrypt-key` and interactive `[e]` modals), with full offline decryption (`--decrypt`, supporting v1–v4 vaults).
- **Multi-Format Reporting & Automation:**
  - `--format <table|text|json|jsonl|markdown>`, real-time `--stream jsonl`, and `--strict-exit` (`0` Clean, `1` Suspicious, `2` Critical).
- **Open-Source Community Baseline:**
  - Added MIT `LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`, GitHub Actions CI (`.github/workflows/ci.yml`), visual assets (`docs/assets/`), unified Windows MSVC release binary, and `334` unified (`331` headless-only) automated Rust unit & integration tests.
