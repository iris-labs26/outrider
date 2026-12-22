<div align="center">
  <img src="docs/assets/outrider-logo.svg" alt="Outrider Logo" width="120" height="120" />
  <h1>Outrider</h1>
  <p><strong>Zero-install Windows &amp; Linux live forensic reconnaissance scout, in-memory payload carver, post-quantum readiness checker, and encrypted reporter in Rust</strong></p>
  <p>
    <a href="https://github.com/iris-labs26/outrider/releases"><img src="https://img.shields.io/badge/release-v1.0.0-blue.svg" alt="Release v1.0.0" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green.svg" alt="License: MIT" /></a>
    <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/rust-2024%20edition-orange.svg" alt="Rust 2024 Edition" /></a>
    <a href="https://github.com/iris-labs26/outrider/actions"><img src="https://img.shields.io/badge/CI-Ubuntu%20%26%20Windows-brightgreen.svg" alt="CI: Ubuntu & Windows" /></a>
    <a href="#platform-support--honest-scope"><img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20%7C%20Linux-lightgrey.svg" alt="Platform: Windows | Linux" /></a>
  </p>
</div>

> **Worried your machine isn't as safe as it looks? Let Outrider show you what's really going on.**

Run it straight from a folder or USB drive to get clear, honest answers about your system's health in seconds—with zero setup and zero internet access.

**Outrider** is a fast, portable live-triage and forensic reconnaissance scout built in safe, idiomatic Rust for Incident Responders, Threat Hunters, and DFIR teams. Drop a single static executable onto a suspect endpoint from removable media, run a sub-second to multi-second read-only sweep across memory, persistence, network, anti-forensics, and post-quantum readiness—and exit without leaving temporary files or runtime dependencies behind.

- **Zero-install & single unified binary:** Compiles to a single standalone Windows MSVC PE executable (`outrider.exe`, `4.8 MB`) combining the **Native Desktop GUI Cockpit** (on double-click / `--gui`), **Ratatui TUI** (`--tui`), and **Headless CLI** (`--headless` / `--decrypt`), plus a 100% static Linux musl PIE binary (`outrider`, `2.5 MB`) with zero DLL or glibc dependencies.
- **Strictly read-only & offline:** Never writes to host registries, terminates processes, injects into threads, restores live hooks, or opens outbound network sockets.
- **Zero default disk footprint & Quantum-Safe vaulting:** Writes nothing to disk unless exported explicitly, and seals reports via **NIST FIPS 203 ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM** (passphrase `v3`) or **Hybrid X25519 + ML-KEM-1024 + AES-256-GCM** (`v4`, zero decryption key material on target storage).
- **Live + Dead-Box capable:** Audits live Windows (`29` modules) and Linux (`18` modules) endpoints as well as cold offline registry hives (`--hive`) and Windows Event Logs (`--evtx`) without Win32 APIs.

> **Quick Navigation:** [Screenshots](#screenshots) · [Platform Support](#platform-support--honest-scope) · [Quick Start](#quick-start) · [5 Defense Pillars](#5-defense-pillars--module-inventory) · [Quantum-Safe & Crypto](#cryptographic-sealing--quantum-safe-readiness) · [CLI & TUI Reference](#cli--tui-reference) · [Documentation](#documentation) · [Testing](#testing--verification) · [FAQ](#frequently-asked-questions-faq)

---

## Screenshots

### 1. Native Desktop GUI Cockpit (`outrider.exe` / `--gui`)
*Single-file Windows desktop cockpit with UAC elevation, Evidence Inspector (`i`), Hex Inspector (`h`), Attack Timeline (`t`), Quantum Readiness (`p`), Specimens & Export (`e`), Vault Decryption (`d`), and full keyboard navigation.*

![Outrider Native Desktop GUI Cockpit](docs/assets/outrider-gui.png)

### 2. Interactive Terminal Dashboard (`--tui` — Ratatui Elm/MVU)
*Tri-pane live triage console with double-arrow recon crest, threat gauge, module list, detailed findings, modal Hex Viewer (`h`), Attack Timeline (`t`), staged false-positive allowlisting (`a`), and instant substring search (`/`).*

![Outrider Interactive Terminal Dashboard](docs/assets/outrider-tui.png)

### 3. Headless Console Report (`--headless` / `--no-wait`)
*Structured dashboard table, module weight matrix, high-risk floor transparency, and actionable triage guidance.*

![Outrider Headless Console Output](docs/assets/outrider-headless.png)

---

## Platform Support & Honest Scope

| Environment | What Runs | Scoring & Operational Notes |
| :--- | :--- | :--- |
| **Windows 10/11 / Server 2025 (Elevated Administrator)** | **Full 29-module native sweep:** memory/APC/syscall/patch/DKOM audits, `ReadProcessMemory` payload carving, `\Driver` & BYOVD checks, WMI/BITS/Task/COM persistence, JA3/JA4 & named pipes, Defender/ASR/Shadow/Trace evasion, and Windows Schannel `Quantum Auditor`. | Primary Windows target. `build.rs` embeds a `requireAdministrator` manifest. |
| **Windows (Standard User)** | Safe execution without panics; privileged kernel/LSASS/HKLM reads degrade cleanly. | Inaccessible reads return `ModuleStatus::Error` (score `0`, excluded from denominator) rather than false passes. |
| **Linux (`x86_64` GNU or static musl)** | **Full 18-module native Linux scout suite:** capabilities, W+X maps, DKOM hidden tasks, orphan sockets, kernel modules/taint, `ld.so.preload`, cron/login/systemd units, fileless `memfd` ELF carving, eBPF/kprobes, PAM/SSH hooks, container breakouts, `AF_PACKET` sniffing, `auditd` tampering, linker relocations, DKOM `Kmod Scout`, and `Quantum Scout`. | Run as `root` for complete `/proc/<pid>` visibility; unprivileged runs mark unreadable process paths as `Error` via `PrivilegeGate`. |
| **Offline Dead-Box (`--hive`, `--evtx`)** | Native zero-dependency REGF (`SYSTEM`, `SOFTWARE`, `NTUSER.DAT`) and binary EVTX (`ElfFile`/`ElfChnk`) parsers. | Runs identically on both Linux and Windows analysis stations. |

---

## Quick Start

### Option 1: Download Pre-Built Binaries (Recommended — No Rust Required)

Download `Outrider-v1.0.0-Release.tar.gz` and `.sha256` from **[GitHub Releases](https://github.com/iris-labs26/outrider/releases)**:

**Linux (Bash):**
```bash
curl -LO https://github.com/iris-labs26/outrider/releases/latest/download/Outrider-v1.0.0-Release.tar.gz
curl -LO https://github.com/iris-labs26/outrider/releases/latest/download/Outrider-v1.0.0-Release.tar.gz.sha256
sha256sum -c Outrider-v1.0.0-Release.tar.gz.sha256
tar -xzf Outrider-v1.0.0-Release.tar.gz
sudo ./bin/outrider        # Auto-launches interactive TUI on TTY (or clean summary in pipes)
```

**Windows (PowerShell as Administrator):**
```powershell
Invoke-WebRequest -Uri "https://github.com/iris-labs26/outrider/releases/latest/download/Outrider-v1.0.0-Release.tar.gz" -OutFile "Outrider-v1.0.0-Release.tar.gz"
tar -xzf .\Outrider-v1.0.0-Release.tar.gz
.\bin\outrider.exe        # Auto-launches interactive TUI (or pass --headless for scripted output)
```

### Option 2: Build from Source

**Prerequisites:**
- [Rust](https://www.rust-lang.org/tools/install) (stable toolchain, 2024 edition)
- **Linux static musl:** `rustup target add x86_64-unknown-linux-musl` + `musl-tools`
- **Windows MSVC (recommended):** Native Windows (`x86_64-pc-windows-msvc`) or Linux cross-compile via `cargo-xwin` (`rustup target add x86_64-pc-windows-msvc`)

```bash
git clone https://github.com/iris-labs26/outrider.git
cd outrider

# Unified GUI + TUI + CLI release build (default)
cargo build --release

# Minimal headless/TUI-only build (smallest footprint, without desktop GUI)
cargo build --release --no-default-features

# Static Linux musl (CLI+TUI) or unified Windows MSVC PE release build
cargo build --release --no-default-features --target x86_64-unknown-linux-musl
cargo xwin build --release --target x86_64-pc-windows-msvc
```

### Common Tactical Workflows

```bash
# 1. Interactive Terminal Dashboard (auto-detected on TTY; also --tui)
./outrider

# 2. Clean Headless Summary (--headless / --cli; use --json-path to save full artifacts)
./outrider --headless --strict-exit --json-path /mnt/usb/triage.json --summary-path /mnt/usb/summary.txt

# 3. Generate an offline Quantum-Safe Hybrid X25519 + ML-KEM-1024 analyst keypair
./outrider --keygen-pqc > analyst_pqc.json

# 4. Seal on hostile endpoint with Hybrid PQC public key (v4 — zero private key on target)
./outrider --headless --encrypt-pubkey @analyst_pqc.pub --json-path /mnt/usb/sealed.json.dat

# 5. Seal with Quantum-Safe passphrase (v3: ML-KEM-1024 + PBKDF2 + AES-256-GCM; or press [e] in TUI/GUI)
./outrider --headless --encrypt-key "OperatorPassphrase!" --json-path /mnt/usb/sealed.json.dat

# 6. Offline vault decryption (v4/v2 asymmetric with --privkey, or v3/v1 passphrase with --encrypt-key)
./outrider --decrypt /mnt/usb/sealed.json.dat --privkey @analyst_pqc.priv --json-path /tmp/report.json
./outrider --decrypt /mnt/usb/sealed.json.dat --encrypt-key "OperatorPassphrase!"

# 7. Real-time NDJSON event streaming for SIEM / pipe ingestion
./outrider --stream jsonl --quiet | forwarder-agent --ingest

# 8. Executive Markdown incident brief
./outrider --format markdown --no-wait > incident_brief.md

# 9. Offline dead-box Windows hive & EVTX inspection (works on Linux or Windows)
./outrider --no-wait --hive /evidence/SYSTEM --evtx /evidence/Security.evtx --json-path offline_audit.json
```

---

## 5 Defense Pillars & Module Inventory

```mermaid
flowchart LR
    CLI["CLI / PrivilegeGate"] --> Sweep["Sweep Engine (29 Win / 18 Linux)"]
    Sweep --> P1["1. Memory & Execution"]
    Sweep --> P2["2. Persistence & Footholds"]
    Sweep --> P3["3. Volatile Network & C2"]
    Sweep --> P4["4. Evasion & Quantum Readiness"]
    P1 & P2 & P3 & P4 --> Verdict["VerdictEngine (Weighted Avg + High-Risk Floor)"]
    Verdict --> Output["TUI / Markdown / NDJSON / Schema 3 JSON + Vault"]
```

| Pillar | Windows Modules (`29`) | Linux Modules (`18`) |
|---|---|---|
| **1. Memory & Execution Integrity** | `Token Scout`, `Credential Auditor`, `Syscall Auditor`, `Driver Scout`, `RWX Hunter`, `PEB Walker`, `Lineage Scout`, `Ghost Hunter`, `APC Hunter`, `Patch Auditor`, plus passive `Payload Carver` | `Capability Scout`, `Map Scout`, `Parent Scout`, `Module Scout`, `Memfd Hunter` (with `/proc/<pid>/mem` ELF carving), `eBPF Auditor`, `Kmod Scout` |
| **2. Persistence & Footholds** | `Hijack Auditor`, `WMI Whisperer`, `Task Triage`, `BITS Phantom`, `Registry Scout`, `Service Scout`, `Foothold Scout` | `Preload Scout`, `Cron Scout`, `Login Scout`, `Unit Scout`, `PAM Scout`, `Relocation Scout` |
| **3. Volatile Network & C2** | `Socket Ghost`, `DNS Interrogator`, `Pipe Audit`, `Beacon Hunter` (JA3/JA4 + jitter heuristics) | `Socket Scout`, `Packet Scout` (`AF_PACKET`, `IFF_PROMISC`) |
| **4. Defense Evasion, Anti-Forensics & PQC** | `Event Gap Detector`, `Policy Auditor`, `Exclusion Auditor`, `Shadow Auditor`, `Trace Auditor`, `Time Stomp Finder`, `Execution Scout`, `Quantum Auditor` | `Breakout Scout`, `Audit Auditor`, `Quantum Scout` |
| **5. Forensic Attestation & Export** | Schema 3 JSON (`body_sha256`, `quantum_readiness`, `carved_specimens`), `OfflineHive` (`--hive`), `OfflineEvtx` (`--evtx`), `ML-KEM-1024 + AES-256-GCM` (v3), Hybrid `X25519 + ML-KEM-1024` (v4), & v1/v2 decode | Same cross-platform attestation, dead-box parsers, and Quantum-Safe vaulting |

---

## Cryptographic Sealing & Quantum-Safe Readiness

### Quantum-Safe Machine Readiness (`Quantum Auditor` & `Quantum Scout`)
Aligned with **NIST FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)**, **NIST IR 8547**, and **NSA CNSA 2.0**, Outrider passively evaluates whether the host is ready for Post-Quantum Cryptography or exposed to *Harvest Now, Decrypt Later (HNDL)* attacks:
- **Windows (`Quantum Auditor`):** Read-only `KEY_READ` audit of Windows build (`>= 26100` for SymCrypt ML-KEM), Schannel `EccCurves`/`Functions` (`X25519_MLKEM768`, `SecP384r1_MLKEM1024`), TLS 1.3 enablement, and legacy SSL 3.0 / TLS 1.0 / TLS 1.1 exposure.
- **Linux (`Quantum Scout`):** Inspects `/proc/crypto`, `/etc/ssl/openssl.cnf`, `/etc/crypto-policies/state/current`, `/etc/ssh/sshd_config*`, and read-only `openssl` / `ssh -Q kex` probes (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`).
- **Non-Flooring Posture Weight (`0.55`):** Reports readiness stages (`Stage 0: Classical-Only`, `Stage 1: PQC-Capable`, `Stage 2: Hybrid PQC Enabled`) and populates `quantum_readiness` in Schema 3 JSON without falsely marking an uncompromised host as `Critical`.

### Zero-Remanence Quantum-Safe Vaulting & Report Attestation
- **Canonical Integrity (`body_sha256`):** Schema 3 JSON reports compute SHA-256 over the serialized `ReportBody` (findings, clusters, `sentinel_sync`, `carved_specimens`, and `quantum_readiness`).
- **Version 4 Hybrid PQC Asymmetric Envelope (`--encrypt-pubkey`, `--keygen-pqc`):** Ephemeral RFC 7748 X25519 + **NIST FIPS 203 ML-KEM-1024** encapsulation + 16-byte salt + HKDF-SHA256 + AES-256-GCM (`--encrypt-pubkey` also accepts classical 64-hex `v2` X25519 keys and `@path` keyfiles).
- **Version 3 Quantum-Safe Passphrase Envelope (`--encrypt-key` / GUI & TUI `[e]`):** 16-byte random salt + 65,536-round PBKDF2-HMAC-SHA256 → deterministic ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM (`--decrypt` remains backwards-compatible with `v1` ChaCha20-HMAC-SHA256 vaults).
- **Reference:** See [Vault Encryption & Decryption Guide](docs/Overview/Outrider-Vault-Encryption-and-Decryption-Guide.md).

---

## CLI & TUI Reference

### Exit Codes
| Exit Code | Standard Mode | Strict Mode (`--strict-exit`) |
|:---:|---|---|
| **0** | Score `0–69` | **Clean** (Score `0–30`) |
| **1** | Score `70–100` or UAC denial | **Suspicious** (Score `31–70`) |
| **2** | Unsupported host OS | **Critical** (Score `71–100`) or unsupported OS |

### Key Flags
`--tui` · `--headless` / `--cli` · `--gui` (with `--features gui`) · `--format <table|text|json|jsonl|markdown>` · `--stream jsonl` · `--strict-exit` · `--json-path <PATH>` · `--summary-path <PATH>` · `--print-json` · `--include-raw-payloads` · `--keygen-pqc` · `--encrypt-pubkey <HEX_OR_PATH>` · `--encrypt-key <PASSPHRASE>` · `--decrypt <VAULT_PATH>` · `--privkey <HEX_OR_PATH>` · `--hive <PATH>` · `--evtx <PATH>` · `--follow <PATH>` · `--allowlist <PATH>` · `--no-wait` · `-q, --quiet` · `-v, --verbose`

---

## Documentation

| Topic | Document |
|---|---|
| **Vault Encryption & Decryption** | [docs/Overview/Outrider-Vault-Encryption-and-Decryption-Guide.md](docs/Overview/Outrider-Vault-Encryption-and-Decryption-Guide.md) |
| **Operator Playbook** | [docs/OPERATOR_PLAYBOOK.md](docs/OPERATOR_PLAYBOOK.md) |
| **Master Command Reference** | [docs/Overview/Outrider-Master-Command-Reference.md](docs/Overview/Outrider-Master-Command-Reference.md) |
| **System Architecture** | [docs/Overview/Outrider-System-Architecture.md](docs/Overview/Outrider-System-Architecture.md) |
| **Developer Guide** | [docs/DEVELOPER_GUIDE.md](docs/DEVELOPER_GUIDE.md) |
| **Project State & Changelog** | [PROJECT_STATE.md](PROJECT_STATE.md), [CHANGELOG.md](CHANGELOG.md) |

---

## Testing & Verification

```bash
# Formatting and strict Clippy lints
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo clippy --no-default-features --all-targets -- -D warnings

# Windows MSVC cross-target lint check (from Linux)
cargo xwin clippy --target x86_64-pc-windows-msvc --all-targets -- -D warnings

# Run all 334 default (GUI+TUI+CLI) tests and all 331 headless-only tests
cargo test -- --test-threads=2
cargo test --no-default-features -- --test-threads=2
```

---

## Frequently Asked Questions (FAQ)

<details>
<summary><strong>Does Outrider modify registry keys, processes, or system files?</strong></summary>
<p>No. Outrider is strictly passive and read-only. It never alters registry keys, kills processes, executes <code>ptrace</code>, or restores inline hooks on live endpoints. Output files are written only to paths explicitly supplied with <code>--json-path</code> or <code>--summary-path</code>.</p>
</details>

<details>
<summary><strong>Why does an unprivileged run show <code>ERROR</code> rows instead of <code>CLEAN</code>?</strong></summary>
<p>Outrider follows the <em>blind module is not a clean module</em> invariant. Inaccessible <code>/proc</code> entries or restricted Windows handles are marked <code>Error</code> (score <code>0</code>, excluded from weighted averages) so insufficient privileges never artificially lower risk visibility.</p>
</details>

<details>
<summary><strong>Does failing the Quantum-Safe check make the whole host <code>Critical</code>?</strong></summary>
<p>No. <code>Quantum Auditor</code> and <code>Quantum Scout</code> use a non-flooring posture weight of <code>0.55</code> and cap posture gaps at <code>60</code>, preventing non-PQC endpoints from tripping the <code>weight &gt;= 0.8 &amp;&amp; score &gt;= 90</code> host compromise floor.</p>
</details>

<details>
<summary><strong>Can I inspect Windows hives or <code>.evtx</code> logs from a Linux workstation?</strong></summary>
<p>Yes. Pass <code>--hive &lt;PATH&gt;</code> and/or <code>--evtx &lt;PATH&gt;</code>. Outrider includes pure-Rust zero-dependency REGF/hbin and EVTX binary parsers that run natively on both Linux and Windows.</p>
</details>

---

## Contributing, Security & License

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, PR standards, and read-only invariants.
- **Security Policy:** See [SECURITY.md](SECURITY.md) for responsible disclosure and supported versions.
- **License:** Distributed under the [MIT License](LICENSE).
