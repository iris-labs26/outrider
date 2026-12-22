# Outrider v1.0.0: Operator Playbook

```
╔══════════════════════════════════════════════════════════════════════════════╗
║                    OUTRIDER LIVE TRIAGE OPERATOR PLAYBOOK                    ║
║              Classification: Public Technical Documentation                  ║
║              Doctrine: Zero-Footprint Portability · Human-in-the-Loop        ║
╚══════════════════════════════════════════════════════════════════════════════╝
```

This playbook provides actionable operating procedures for Incident Responders and Forensic Operators executing live or offline triage with **Outrider v1.0.0**.

Outrider is a passive reconnaissance scout adhering to strict portability invariants: zero host installation, read-only inspection, single static binary execution, and zero default disk remanence. Outrider recommends; the human operator retains sole execution authority.

---

## 1. Operating Principles

1. **Human-in-the-Loop (HITL):** Automation is a recommendation engine. Outrider never isolates a host, terminates a process, rewrites `ntdll`, or modifies system state. Containment decisions remain strictly with the human operator.
2. **Strictly Read-Only:** All forensic sweeps execute non-destructive queries against memory, process structures, kernel objects, registry trees, event logs, cryptographic policies, and the filesystem.
3. **Portable Execution:** Executed directly from external encrypted media. Outrider leaves zero temporary files, requires no host runtimes (no .NET, Python, or VC++ redistributables), and stores findings only where explicitly instructed.
4. **Attestation & Quantum-Safe Vaulting:** Schema 3 JSON reports compute an in-memory SHA-256 hash (`body_sha256`) and seal with **Quantum-Safe Hybrid `ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM`** (`v3` passphrase / interactive `[e]`) or **Hybrid `X25519 + ML-KEM-1024 + AES-256-GCM`** (`v4` asymmetric `--encrypt-pubkey`, supporting `@path` files). See [Vault Encryption & Decryption Guide](Overview/Outrider-Vault-Encryption-and-Decryption-Guide.md).
5. **A Blind Module is Not a Clean Module:** An `ERROR` status indicates an inaccessible artifact; `UNSUPPORTED` indicates an unavailable platform check. Neither status lowers the threat score, and neither proves cleanliness.

---

## 2. Forensic Triage Decision Flow

```mermaid
flowchart TD
    start["Target Host Identified"] --> os{"Target OS Architecture"}
    os -- Unsupported --> exit2["Exit Code 2 (Non-Windows / Non-Linux)"]
    os -- Linux --> lnx["Run Linux 18-Scout Suite (Root Recommended)"]
    os -- Windows --> elev{"Elevated Administrator Token?"}
    elev -- No --> uac["Trigger UAC Elevation (Denial Exits 1)"]
    elev -- Yes --> mode{"Triage Operational Mode"}

    mode -- Interactive TUI --> scenA["Scenario A: outrider.exe --tui"]
    mode -- Headless Pipeline --> scenB["Scenario B: outrider.exe --quiet --no-wait --strict-exit"]
    mode -- Offline Forensic Images --> scenC["Scenario C: outrider.exe --hive <HIVE> --evtx <EVTX>"]
    mode -- Encrypted Vaulting --> scenD["Scenario D: outrider.exe --encrypt-pubkey <HEX> --json-path <PATH>"]
    mode -- SIEM / NDJSON Stream --> scenE["Scenario E: outrider.exe --stream jsonl"]
    mode -- Executive Markdown --> scenF["Scenario F: outrider.exe --format markdown"]

    scenA & scenB & scenC & scenD & scenE & scenF --> eval["Evaluate Threat Score & Findings"]
    eval --> verdict{"Host Verdict"}
    verdict -- "Clean (0-30)" --> rout["Priority: ROUTINE (Snapshot Baseline)"]
    verdict -- "Suspicious (31-70)" --> elevAct["Priority: ELEVATED (Targeted Artifact Collection)"]
    verdict -- "Critical (71-100)" --> immAct["Priority: IMMEDIATE (Full Dump & MFT Isolation)"]
```

---

## 3. Operational Scenarios

### Scenario A: Interactive Tactical Triage (Auto-TUI / `--tui`)

When executed directly in an interactive terminal, Outrider automatically streams live module progress inside Ratatui's alternate screen buffer and hands off directly to the tactical dashboard without polluting terminal scrollback (force explicitly with `--tui`; use `--headless` or `--cli` for non-TUI console output; build with `--features gui` for native `eframe` desktop mode with Windows `AttachConsole` & OpenGL fallback):

```powershell
D:\> outrider.exe         # Auto-detects GUI (if built with --features gui) -> TUI -> Headless
D:\> outrider.exe --tui   # Force Ratatui live terminal cockpit
```

#### Interactive TUI (`--tui`) & Native Desktop GUI (`outrider.exe` / `--gui`) Controls:
- **Pane & List Navigation:** In TUI: `j`/`k`/`Up`/`Down`/`g`/`G` move through modules. In GUI: `Tab` or `ArrowLeft`/`ArrowRight` switches focus cleanly between the left Module Findings list and right Inspector pane; `j`/`k`/`Up`/`Down`/`PgUp`/`PgDn` navigates modules (left) or scrolls the inspector tab (right).
- **Inspect Memory / Tabs:** `h` (`2`) opens Hex Inspector, `t` (`3`) opens Attack Timeline, `i` (`1`) shows Evidence, `p` (`4`) shows Quantum Readiness, `5` opens Specimens & Export.
- **False-Positive Staged Allowlisting:** Press `a` while highlighting a module row to stage an allowlist override. The threat gauge and exported report score recalculate dynamically.
- **Substring Filtering:** Press `/` to filter visible telemetry rows in real time (`Enter` locks filter, `Esc` restores cockpit focus).
- **Quantum-Safe Sealed Export (`[e]`):** Pressing `e` (or clicking **`Save Quantum-Safe Vault (.dat) [e]`** / **`Seal Encrypted Brief (.md.dat)`** in GUI) opens a masked **`ML-KEM-1024 + AES-256-GCM`** passphrase modal (or Hybrid `X25519 + ML-KEM-1024` recipient pubkey tab in GUI) and zeroizes secrets immediately after writing `.dat`. *(If `--encrypt-key` or `--encrypt-pubkey` was already passed on CLI, `[e]` saves the pre-sealed vault directly.)*
- **Exit / Rescan:** In TUI, `q`/`Q` restores the terminal cleanly and exits. In GUI, `r` re-runs the sweep.

### Scenario B: Headless Automated Sweep (CI/CD or Live Triage Script)

```cmd
D:\> outrider.exe --headless --quiet --strict-exit --json-path D:\cases\CASE-01\report.json --summary-path D:\cases\CASE-01\summary.txt
```

- **`0` (Clean):** Score `0–30`.
- **`1` (Suspicious):** Score `31–70`. Flag host for secondary analyst review.
- **`2` (Critical):** Score `71–100`. Trigger containment playbook.

### Scenario C: Offline Dead-Box Triage (`--hive`, `--evtx`, `--follow`)

Used when analyzing mounted disk images or copied forensic artifacts without executing on the suspect OS (works on both Windows and Linux):

```cmd
D:\> outrider.exe --no-wait --hive E:\triage\config\SYSTEM --evtx E:\triage\logs\Security.evtx --follow E:\triage\config\SYSTEM --follow E:\triage\logs\Security.evtx --json-path D:\case\offline_audit.json
```

### Scenario D: Zero-Remanence Quantum-Safe Vaulting & Offline Decryption

#### Step 0 (Optional, Analyst Workstation): Generate Hybrid PQC Keypair (`--keygen-pqc`)
```bash
$ ./outrider --keygen-pqc > analyst_pqc.json
# Copy only `public_key_hex` (3200 hex chars -> analyst_pqc.pub) onto field triage media.
# Keep `private_key_hex` (192 hex chars -> analyst_pqc.priv) offline on your analyst workstation.
```

#### Mode 1: Asymmetric Hybrid X25519 + ML-KEM-1024 Sealing (Recommended for Hostile Targets)
```cmd
D:\> outrider.exe --headless --encrypt-pubkey @analyst_pqc.pub --json-path D:\evidence\host01.json.dat
```
Generates an ephemeral X25519 keypair + encapsulates a **NIST FIPS 203 ML-KEM-1024** shared secret in RAM, seals the report and carved specimens with **AES-256-GCM** (Version 4 envelope), and immediately zeroizes intermediate secrets. (Also accepts 64-hex classical X25519 Version 2 keys.)

#### Mode 2: Passphrase-Based Quantum-Safe Vaulting (`v3` ML-KEM-1024 + PBKDF2 + AES-256-GCM)
```cmd
D:\> outrider.exe --headless --encrypt-key "OperatorPassphrase!" --json-path D:\evidence\host01.json.dat
```
*(In `--tui` or GUI mode, simply press **`[e]`** to seal with the interactive masked passphrase modal.)*

#### Mode 3: Offline Vault Decryption (`--decrypt`)
Decrypt sealed `.dat` / `.bin` vaults offline on Linux or Windows (no elevation, no host sweep):
```bash
# Asymmetric Hybrid PQC (v4) or X25519 (v2)
$ ./outrider --decrypt host01.json.dat --privkey @analyst_pqc.priv --json-path host01.json

# Passphrase ML-KEM-1024 (v3) or legacy ChaCha20 (v1) to stdout or file
$ ./outrider --decrypt host01.json.dat --encrypt-key "OperatorPassphrase!" --json-path host01.json
```

### Scenario E: Real-Time Event Streaming (`--stream jsonl`)

```cmd
D:\> outrider.exe --stream jsonl --quiet | forwarder-agent --ingest
```

### Scenario F: Incident Brief Generation (`--format markdown`)

```cmd
D:\> outrider.exe --format markdown --no-wait > D:\case\incident_brief.md
```

---

## 4. Defense Pillars & Module Reference (`29` Windows / `18` Linux)

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│                        OUTRIDER 5 DEFENSE PILLARS                            │
├──────────────────────────────────────────────────────────────────────────────┤
│ 1. MEMORY & EXECUTION INTEGRITY                                              │
│    - Token Scout (0.95) [Win]: Token impersonation, SeDebugPrivilege abuse   │
│    - Credential Auditor (0.95) [Win]: WDigest downgrade, RunAsPPL bypass     │
│    - Syscall Auditor (1.00) [Win]: Inline hook detection, EDR unhooking      │
│    - Driver Scout (0.90) [Win]: \Driver objects, BYOVD CVE catalog, hashes   │
│    - RWX Hunter (1.00) [Win]: Unbacked RWX memory, shellcode injection       │
│    - PEB Walker (0.85) [Win]: PEB masquerading, unlinked InLoadOrder modules │
│    - Lineage Scout (0.70) [Win]: PPID spoofing, Handle Triangulation         │
│    - Ghost Hunter (0.95) [Win]: DKOM ghost processes, sleeping beacons       │
│    - APC Hunter (0.95) [Win]: Early-Bird & User APC queue injection          │
│    - Patch Auditor (0.90) [Win]: ETW/AMSI blinding, kernel callbacks         │
│    - Map Scout (0.75) [Lin]: Anonymous W+X mappings, sleeping beacons        │
│    - Parent Scout (0.75) [Lin]: Deleted binaries, DKOM task unlinking        │
│    - Memfd Hunter (0.75) [Lin]: Fileless memfd execution, ELF carving        │
├──────────────────────────────────────────────────────────────────────────────┤
│ 2. PERSISTENCE & STEALTH FOOTHOLDS                                           │
│    - Hijack Auditor (0.95) [Win]: COM/CLSID/TreatAs & DLL search-order hijack│
│    - WMI Whisperer (0.90) [Win]: Event consumers, filter-to-consumer bindings│
│    - BITS Phantom (0.80) [Win]: Persistent background transfer jobs          │
│    - Task Triage (0.75) [Win]: Scheduled task XML tampering, hidden actions  │
│    - Service Scout (0.75) [Win]: Malicious service binaries, Startup folders │
│    - Registry Scout (0.70) [Win]: Run/RunOnce, IFEO debugger, AppCertDlls    │
│    - Foothold Scout (0.90) [Win]: LSA, Print Monitors, Netsh, Active Setup   │
│    - Preload Scout (0.75) [Lin]: /etc/ld.so.preload & LD_PRELOAD injection   │
│    - Cron Scout (0.75) [Lin]: Scheduled crontab hooks and cron directories   │
│    - Login Scout (0.75) [Lin]: Shell startup profiles and environment traps  │
│    - Unit Scout (0.75) [Lin]: Untrusted ExecStart binaries in systemd units  │
│    - PAM Scout (0.75) [Lin]: Authentication tampering, backdoor PAM modules  │
│    - Relocation Scout (0.75) [Lin]: Dynamic linker path tampering & hijacking│
├──────────────────────────────────────────────────────────────────────────────┤
│ 3. VOLATILE NETWORK & C2 CHANNELS                                            │
│    - Socket Ghost (0.80) [Win]: Hidden sockets, unlinked connections         │
│    - DNS Interrogator (0.60) [Win]: DNS cache inspection, DGA beaconing      │
│    - Pipe Audit (0.75) [Win]: Cobalt Strike, Metasploit, PsExec pipes        │
│    - Beacon Hunter (0.85) [Win]: JA3/JA4 C2, sleep jitter, WPAD, firewall    │
│    - Socket Scout (0.75) [Lin]: Unlinked TCP inodes, orphan socket endpoints │
│    - Packet Scout (0.75) [Lin]: AF_PACKET raw sniffing, promiscuous ifaces   │
├──────────────────────────────────────────────────────────────────────────────┤
│ 4. DEFENSE EVASION, CONTAINER, KERNEL & QUANTUM READINESS                    │
│    - Event Gap Detector (0.85) [Win]: Event log clears (1102, 1100), gaps    │
│    - Policy Auditor (0.90) [Win]: VBS, HVCI, Secure Boot, Defender, Firewall │
│    - Exclusion Auditor (0.90) [Win]: Defender exclusions & ASR disablement   │
│    - Shadow Auditor (0.90) [Win]: VSS suppression, channel & minidump blinds │
│    - Trace Auditor (0.85) [Win]: WER, Prefetch, NTFS, PowerShell logging     │
│    - Time Stomp Finder (0.75) [Win]: $STANDARD_INFO vs $FILE_NAME tampering  │
│    - Execution Scout (0.70) [Win]: Prefetch, Shimcache, Amcache artifacts    │
│    - Quantum Auditor (0.55) [Win]: SymCrypt ML-KEM, Schannel X25519_MLKEM768 │
│    - Capability Scout (0.75) [Lin]: High-impact CapEff privilege escalation  │
│    - Module Scout (0.75) [Lin]: Non-standard kernel modules, kernel taint    │
│    - eBPF Auditor (0.75) [Lin]: Pinned eBPF objects, tracepoint kprobe hooks │
│    - Breakout Scout (0.75) [Lin]: Container namespace divergence, escapes    │
│    - Audit Auditor (0.75) [Lin]: auditd logging suppression & rule deletion  │
│    - Kmod Scout (0.85) [Lin]: DKOM unlinked kernel modules & rootkit symbols │
│    - Quantum Scout (0.55) [Lin]: /proc/crypto, OpenSSL, OpenSSH PQC readiness│
├──────────────────────────────────────────────────────────────────────────────┤
│ 5. FORENSIC ATTESTATION & CRYPTOGRAPHIC EXPORT                               │
│    - Schema 3 Exporter: body_sha256, quantum_readiness, carved_specimens     │
│    - Quantum-Safe Vaults: ML-KEM-1024+AES-256-GCM (v3), Hybrid PQC (v4)    │
│    - Offline Dead-Box: Pure-Rust REGF (OfflineHive) & EVTX (OfflineEvtx)     │
└──────────────────────────────────────────────────────────────────────────────┘
```
