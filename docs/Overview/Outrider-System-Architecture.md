# Outrider v1.0.0: System Architecture

```
╔══════════════════════════════════════════════════════════════════════════════╗
║                    OUTRIDER SYSTEM ARCHITECTURE DOCUMENT                     ║
║              Classification: Public Technical Documentation                  ║
║              Doctrine: Zero-Footprint Portability · Read-Only Live Triage  ║
╚══════════════════════════════════════════════════════════════════════════════╝
```

**Version:** `1.0.0`  
**Standards:** ISO/IEC/IEEE 42010 Architecture Description, NIST SP 800-86, NIST FIPS 203/204, NIST IR 8547, NSA CNSA 2.0

Outrider is a single-binary, high-performance forensic reconnaissance scout engineered for Incident Responders, Threat Hunters, and DFIR teams. It answers the frontline triage question on a live or cold target: **is there compelling forensic evidence of compromise or post-quantum exposure requiring containment and deeper collection?**

---

## 1. Core Operating Doctrine

```mermaid
graph TD
    subgraph Doctrine["Core Portable Doctrine"]
        G["Zero-Footprint Portability"]
        R["Strict Read-Only Triage"]
        H["Human-in-the-Loop (HITL)"]
        A["Asymmetric Compute"]
    end
    G --> G1["Single static executable (PE / Static PIE)"]
    G --> G2["Zero installation & zero host runtimes"]
    G --> G3["Zero default disk writes"]
    R --> R1["Non-destructive queries (memory, handles, registry, logs)"]
    R --> R2["Failed read is Error (score 0), never clean"]
    R --> R3["Unhooker preserved for offline review; never invoked live"]
    H --> H1["Automation acts as a recommendation engine"]
    H --> H2["Operator retains sole execution authority"]
    A --> A1["Fast local compiled triage in Rust"]
    A --> A2["Schema 3 JSON / NDJSON / Sealed Vault export for offline labs"]
```

- **Single Static Binary:** Rust 2024 Edition. Release profile uses `opt-level = "z"`, fat LTO (`lto = true`), `codegen-units = 1`, `panic = "abort"`, and `strip = "symbols"`.
- **Zero Default Footprint:** Writes nothing to disk unless `--json-path` or `--summary-path` is explicitly provided.
- **Cross-Platform Sweeps:** `29` Windows modules (`SWEEP_MODULES`) on Windows; `18` Linux modules (`LINUX_SWEEP_MODULES`) on Linux; pure-Rust offline `--hive` and `--evtx` parsers on both platforms.

---

## 2. Subsystem Decomposition

```mermaid
graph TB
    subgraph CLI["CLI, TUI & Desktop Interface"]
        Parser["Clap v4 Parser (CliArgs)"]
        Guard["TerminalGuard (RAII / Escape Safety)"]
        TUI["Ratatui TUI (Elm/MVU Tri-Pane + PQC Modal)"]
        GUI["eframe Desktop Cockpit (--features gui)"]
        Console["OutriderUI (Console Banner & Gauges)"]
    end

    subgraph CoreEngine["Core Orchestration & Scoring"]
        Gate["PrivilegeGate (UAC / Root Check)"]
        Sweep["Sweep Pipeline (Windows 29 / Linux 18)"]
        Verdict["VerdictEngine (Weighted Average & Floor)"]
        Sync["SentinelSync (Sync Block & Weight Table)"]
        Cluster["ClusterEngine (PID / Path Correlation)"]
    end

    subgraph ForensicPillars["5 Military-Grade DFIR Pillars"]
        P1["Pillar 1: Memory & Execution Integrity"]
        P2["Pillar 2: Persistence & Stealth Footholds"]
        P3["Pillar 3: Volatile Network & C2"]
        P4["Pillar 4: Evasion, Anti-Forensics & PQC"]
        P5["Pillar 5: Attestation, Dead-Box & Vaulting"]
    end

    subgraph ExportPipeline["Reporting & Quantum-Safe Attestation"]
        NDJSON["NDJSON Streamer (--stream jsonl)"]
        MD["Markdown Exporter (--format markdown / .md.dat)"]
        JSON["Schema 3 Exporter (body_sha256 + quantum_readiness)"]
        Crypto["ML-KEM-1024 + AES-256-GCM Passphrase Vault (v3 / --encrypt-key)"]
        AsymCrypto["Hybrid X25519 + ML-KEM-1024 Asymmetric Vault (v4 / --encrypt-pubkey)"]
    end

    Parser --> Gate --> Sweep
    Sweep --> P1 & P2 & P3 & P4
    P1 & P2 & P3 & P4 --> Verdict --> Sync --> Cluster
    Verdict --> Console & TUI & GUI
    Verdict --> P5 --> ExportPipeline
    ExportPipeline --> NDJSON & MD & JSON & Crypto & AsymCrypto
```

---

## 3. Forensic Module Catalog & Weight Architecture

`SWEEP_MODULES` and `LINUX_SWEEP_MODULES` in `src/core/sentinel_sync.rs` are the authoritative sources of truth for module weights.

| Order | Module Name | Weight | Domain | Source File | Forensic Focus |
|:---:|---|:---:|---|---|---|
| 1 | **Token Scout** | 0.95 | Identity | `src/identity/token_scout.rs` | Token privilege escalation, `SeDebugPrivilege`, `SeImpersonatePrivilege` |
| 2 | **Syscall Auditor** | 1.00 | Memory/Process | `src/integrity/syscall_auditor.rs` | Inline hook disassembly, EDR unhooking detection, prologue tampering |
| 3 | **Driver Scout** | 0.90 | Integrity/Drivers | `src/integrity/driver_scout.rs` | `\Driver` Object Manager, 26-entry BYOVD CVE catalog, Start-and-Delete SCM checks |
| 4 | **RWX Hunter** | 1.00 | Memory/Process | `src/memory/rwx_hunter.rs` | Executable-writable memory allocations, unmapped code, shellcode injection |
| 5 | **PEB Walker** | 0.85 | Memory/Process | `src/memory/peb_walker.rs` | PEB path masquerading, unlinked `InLoadOrderModuleList` DLLs |
| 6 | **Lineage Scout** | 0.70 | Memory/Lineage | `src/memory/lineage_scout.rs` | PPID spoofing, orphan process trees, Handle Triangulation |
| 7 | **Ghost Hunter** | 0.95 | Memory/Process | `src/memory/ghost_hunter.rs` | DKOM unlinked process detection, sleeping beacon wait-state analysis |
| 8 | **APC Hunter** | 0.95 | Memory/Process | `src/memory/apc_hunter.rs` | Early-Bird & User APC queue injection into unbacked executable memory |
| 9 | **Socket Ghost** | 0.80 | Network/Volatile | `src/volatile/socket_ghost.rs` | Stealth sockets, unlinked connections, raw socket creation |
| 10 | **DNS Interrogator** | 0.60 | Network/Volatile | `src/volatile/dns_interrogator.rs` | DNS cache poisoning, high-entropy DGA beaconing domains |
| 11 | **Pipe Audit** | 0.75 | IPC/Pipes | `src/volatile/pipe_audit.rs` | C2 beacon named pipes (Cobalt Strike, Metasploit, PsExec, Sliver) |
| 12 | **Hijack Auditor** | 0.95 | Persistence/Registry | `src/persistence/hijack_auditor.rs` | COM/CLSID/`TreatAs` shadowing, `scrobj.dll` scriptlets, DLL search-order hijacks |
| 13 | **WMI Whisperer** | 0.90 | Persistence/Registry | `src/persistence/wmi_whisperer.rs` | WMI event consumers, filter-to-consumer bindings |
| 14 | **Task Triage** | 0.75 | Persistence/Registry | `src/persistence/task_triage.rs` | Scheduled task XML tampering, hidden actions |
| 15 | **BITS Phantom** | 0.80 | Network/Volatile | `src/persistence/bits_phantom.rs` | Background Intelligent Transfer Service persistence & download jobs |
| 16 | **Registry Scout** | 0.70 | Persistence/Registry | `src/persistence/registry_scout.rs` | Run/RunOnce keys, IFEO debugger hijacks, AppCertDlls, Winlogon |
| 17 | **Service Scout** | 0.75 | Persistence/Services | `src/persistence/service_scout.rs` | Malicious service `ImagePath`, Startup folder executables |
| 18 | **Event Gap Detector** | 0.85 | EventLogs/FileSystem | `src/compliance/event_gap_detector.rs` | Security log clears (1102/1100), record ID drops, idle gaps |
| 19 | **Policy Auditor** | 0.90 | Compliance/Policy | `src/compliance/policy_auditor.rs` | VBS, HVCI, Secure Boot, Kernel DMA, Defender, Firewall tampering |
| 20 | **Exclusion Auditor** | 0.90 | Compliance/Policy | `src/compliance/exclusion_auditor.rs` | Defender exclusions (Paths/Extensions/Processes/IPs) & disabled ASR rules |
| 21 | **Patch Auditor** | 0.90 | Memory/Process | `src/integrity/patch_auditor.rs` | Cross-process ETW/AMSI hot-patch blinding & kernel callback checks |
| 22 | **Foothold Scout** | 0.90 | Persistence/Subsystems | `src/persistence/foothold_scout.rs` | LSA packages, Print Monitors, Netsh helpers, Active Setup, Time Providers |
| 23 | **Beacon Hunter** | 0.85 | Network/Volatile | `src/volatile/beacon_hunter.rs` | TLS JA3/JA4 C2 fingerprints, beacon sleep jitter, WPAD/proxy, firewall rules |
| 24 | **Shadow Auditor** | 0.90 | Compliance/AntiForensics | `src/compliance/shadow_auditor.rs` | VSS suppression, `wevtsvc.dll` hijack, log retention & minidump blinding |
| 25 | **Trace Auditor** | 0.85 | Compliance/AntiForensics | `src/compliance/trace_auditor.rs` | WER suppression, Prefetch, NTFS last-access, PowerShell logging disablement |
| 26 | **Credential Auditor** | 0.95 | Identity | `src/identity/credential_auditor.rs` | WDigest downgrade, LSASS RunAsPPL bypass, RestrictedAdminMode |
| 27 | **Time Stomp Finder** | 0.75 | EventLogs/FileSystem | `src/compliance/time_stomp_finder.rs` | `$STANDARD_INFORMATION` vs `$FILE_NAME` MFT timestamp discrepancies |
| 28 | **Execution Scout** | 0.70 | Execution/Amcache | `src/compliance/execution_scout.rs` | Prefetch (MAM compressed), Shimcache, Amcache execution artifacts |
| 29 | **Quantum Auditor** | 0.55 | Compliance/Cryptography | `src/compliance/quantum_auditor.rs` | OS build SymCrypt ML-KEM, Schannel `X25519_MLKEM768` curves, TLS 1.3 & legacy SSL/TLS |

### 3.1 Linux Host Scout Suite (`LINUX_SWEEP_MODULES`)

On Linux targets, Outrider executes `18` scouts (`16` modules at `weight = 0.75`, `Kmod Scout` at `weight = 0.85`, and `Quantum Scout` at `weight = 0.55`):
- `Capability Scout`, `Map Scout`, `Parent Scout` (with DKOM hidden task probe), `Socket Scout`, `Module Scout` (with kernel taint parsing), `Preload Scout`, `Cron Scout`, `Login Scout`, `Unit Scout`, `Memfd Hunter` (with passive `/proc/<pid>/mem` ELF carving), `eBPF Auditor`, `PAM Scout`, `Breakout Scout`, `Packet Scout`, `Audit Auditor`, `Relocation Scout`, `Kmod Scout`, and `Quantum Scout`.

---

## 4. Threat Scoring & Verdict Math

```mermaid
flowchart TD
    rows["Module Result Rows"] --> ok{"Status == ModuleStatus::Ok?"}
    ok -- No --> drop["Score set to 0; excluded from weighted average"]
    ok -- Yes --> avg["Weighted Average: Σ(score * weight) / Σ(weight)"]
    ok -- Yes --> floor{"Module weight >= 0.8 AND score >= 90?"}
    floor -- Yes --> takeFloor["Record highest qualifying score as Floor"]
    floor -- No --> noFloor["No floor contribution"]
    avg --> final["Final Threat Score = max(Weighted Average, Floor)"]
    takeFloor --> final
    final --> band{"Score Classification"}
    band -- "0 to 30" --> clean["Verdict: Clean (Action: ROUTINE)"]
    band -- "31 to 70" --> susp["Verdict: Suspicious (Action: ELEVATED)"]
    band -- "71 to 100" --> crit["Verdict: Critical (Action: IMMEDIATE)"]
```

---

## 5. Cryptographic Attestation & Quantum-Safe Sealed Vault Architecture

```mermaid
flowchart LR
    Report["Schema 3 ReportBody / Markdown"] --> Hash["SHA-256 Digest"]
    Hash --> BodyHash["body_sha256 Attestation"]
    Report --> Mode{"Sealing Mode"}
    Mode -- "Plaintext (--json-path / Secondary UI)" --> Plain["Write Schema 3 JSON / Text / Markdown"]
    Mode -- "--encrypt-pubkey / Recipient Key (v4)" --> Hybrid["Ephemeral X25519 + NIST FIPS 203 ML-KEM-1024 + HKDF-SHA256"]
    Mode -- "--encrypt-key / GUI & TUI [e] (v3)" --> PqcPass["PBKDF2-HMAC-SHA256 (65,536 rounds) + ML-KEM-1024 + HKDF-SHA256"]
    Hybrid & PqcPass --> AesGcm["AES-256-GCM AEAD Cipher + Auth Tag"]
    AesGcm --> Zeroize["Zeroize Ephemeral Secrets in RAM"]
    Zeroize --> SealedDisk["Write EncryptedReportEnvelope (.dat)"]
```

For full key-generation (`--keygen-pqc`), sealing, and offline decryption (`--decrypt`) details across v1–v4 envelopes, see [Outrider-Vault-Encryption-and-Decryption-Guide.md](Outrider-Vault-Encryption-and-Decryption-Guide.md).
