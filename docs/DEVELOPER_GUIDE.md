# Outrider: Developer Guide

```
╔══════════════════════════════════════════════════════════════════════════════╗
║                    OUTRIDER DEVELOPER AND CONTRIBUTOR GUIDE                  ║
║              Classification: Public Technical Documentation                  ║
║              Doctrine: Read-Only Scout · Single Static Binary                ║
╚══════════════════════════════════════════════════════════════════════════════╝
```

**Version:** `1.0.0`  
**Edition:** Rust 2024

Outrider is a single-binary, high-performance forensic scout written in safe, idiomatic Rust. It adheres strictly to zero-footprint principles: zero host installation, read-only live triage, zero outbound network sockets, and single static binary execution.

---

## 1. Architectural Rules

1. **Read-Only Invariant:** A scout module observes, queries, and parses. It NEVER modifies host memory, never writes temporary files, never alters registry keys, and never restores `ntdll` hooks on a live target.
2. **Asymmetric Compute:** Outrider executes fast, compiled triage locally and outputs structured Schema 3 JSON / NDJSON findings for human analysts or downstream SIEM/SOAR ingestion pipelines.
3. **No Unhandled Panics:** Modules must gracefully handle missing files, inaccessible processes, and denied handles. A failed read returns `ModuleStatus::Error` with score `0`; an unsupported platform returns `ModuleStatus::Unsupported`.
4. **Terminal Escape Safety:** All interactive terminal manipulations must be managed through RAII guards (`TerminalGuard` / `TerminalSessionGuard`) to guarantee clean restoration of terminal raw mode and cursor visibility.
5. **Zero Disk Remanence:** Output files are written ONLY to paths explicitly specified by the operator (`--json-path`, `--summary-path`). If envelope encryption is requested (`--encrypt-pubkey` or `--encrypt-key`), plaintext findings never touch disk.
6. **Path Remapping:** All release binaries MUST be compiled with `--remap-path-prefix` to strip builder home directories, Cargo registry paths, and local repository paths from panic strings.

---

## 2. Toolchain & Build Recipes

- **Rust Version:** Stable (Edition 2024)
- **Target Triples:**
  - `x86_64-pc-windows-msvc` (Windows 64-bit unified static PE executable: `outrider.exe` combining Desktop GUI, Ratatui TUI, and Headless CLI)
  - `x86_64-unknown-linux-gnu` / `x86_64-unknown-linux-musl` (Linux 64-bit static PIE binary `outrider`)

### 2.1 Verification Commands

```bash
# Formatting & documentation check
cargo fmt --all -- --check
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps

# Run all 334 unified (GUI+TUI+CLI) tests and all 331 headless-only tests
cargo test -- --test-threads=2
cargo test --no-default-features -- --test-threads=2

# Clippy zero-warning verification (unified default, --no-default-features, & Windows MSVC cross-target)
cargo clippy --all-targets -- -D warnings
cargo clippy --no-default-features --all-targets -- -D warnings
cargo xwin clippy --target x86_64-pc-windows-msvc --all-targets -- -D warnings
```

### 2.2 Release Binary Build

#### Windows MSVC Unified Release Binary (via `cargo-xwin`):
```bash
cargo xwin build --release --target x86_64-pc-windows-msvc
```

#### Linux Release Binary (Static musl PIE):
```bash
cargo build --release --no-default-features --target x86_64-unknown-linux-musl
```

*Profile Characteristics (`Cargo.toml`):*
```toml
[profile.release]
opt-level = "z"
lto = true
codegen-units = 1
panic = "abort"
strip = "symbols"
```

---

## 3. Directory Layout & Module Organization

```text
src/
├── main.rs                   # Entry point, Clap v4 CLI parser, sweep orchestration
├── identity/                 # Pillar 1: Token Scout, Credential Auditor
├── integrity/                # Pillar 1: Syscall Auditor, Driver Scout, Patch Auditor, Unhooker
├── memory/                   # Pillar 1: Lineage Scout, RWX Hunter, PEB Walker, Ghost Hunter, Payload Carver, APC Hunter
├── volatile/                 # Pillar 3: Socket Ghost, DNS Interrogator, Pipe Audit, Beacon Hunter
├── persistence/              # Pillar 2: WMI Whisperer, BITS Phantom, Task Triage, Service Scout, Registry Scout, Hijack Auditor, Foothold Scout
├── compliance/               # Pillar 4: Event Gap Detector, Time Stomp Finder, Execution Scout, Policy Auditor, Exclusion Auditor, Shadow Auditor, Trace Auditor, Quantum Auditor
├── linux_host/               # Linux Scout Suite: 18 specialized process, kernel, persistence, and PQC scouts
├── core/                     # Common infrastructure
│   ├── crypto_envelope.rs    # Pillar 5: ML-KEM-1024 + AES-256-GCM (v3), Hybrid X25519+ML-KEM-1024 (v4), v1/v2 decode & CPUID
│   ├── exporter.rs           # Schema 3 JSON, Markdown, text, and NDJSON formatters
│   ├── offline_hive.rs       # Pure-Rust offline REGF/hbin Windows registry parser
│   ├── offline_evtx.rs       # Pure-Rust offline binary EVTX record carver
│   ├── verdict_engine.rs     # Weighted average threat scoring and floor math
│   ├── terminal_guard.rs     # RAII terminal state restoration guard
│   ├── outrider_ui.rs        # Standard terminal banner and console renderer
│   ├── whitelist.rs          # False-positive boundary allowlist engine
│   ├── clusters.rs           # Finding correlation and multi-module cluster detection
│   ├── offline_source.rs     # Safe offline hive and EVTX reader with byte caps
│   ├── privilege_gate.rs     # Elevation detection and UAC runas relaunch
│   ├── process_enum.rs       # Reusable process enumeration helpers
│   ├── sentinel_sync.rs      # Downstream sync metadata & SWEEP_MODULES / LINUX_SWEEP_MODULES weights
│   ├── sha256.rs             # In-memory SHA-256 and HMAC-SHA256 primitives
│   └── error.rs              # Outrider unified error hierarchy
├── gui/                      # Optional Native Desktop Cockpit (`--features gui`, `eframe`/`egui`)
│   └── mod.rs                # Cockpit UI, focus-locked keyboard navigation, Quantum-Safe vault export modal
└── tui/                      # Interactive Tactical Terminal Interface (Ratatui)
    ├── mod.rs                # TUI entry point and module declarations
    ├── app.rs                # Event loop, keyboard handler, and TerminalSessionGuard
    ├── scanning.rs           # Live alternate-screen progress dashboard
    ├── state.rs              # Elm/MVU state model, filter queries, staged allowlisting, PQC vault export
    ├── ui.rs                 # Stateless Ratatui layout and rendering pipeline (incl. Passphrase modal)
    ├── hex_view.rs           # Interactive modal hex viewer
    └── timeline.rs           # Incident attack timeline synthesis modal
```

---

## 4. Module Implementation Contract

Every forensic scout implements a public scan function:

```rust
//! Module documentation: What it observes, read-only contract, and safety invariants.

use crate::core::ModuleStatus;

pub fn scan() -> (String, u8, ModuleStatus) {
    #[cfg(windows)]
    {
        perform_scan()
    }
    #[cfg(not(windows))]
    {
        ("Unsupported on non-Windows host".to_string(), 0, ModuleStatus::Unsupported)
    }
}
```

### 4.1 Sweep Weight Table & Host Scoring

Scout modules are registered in `SWEEP_MODULES` and `LINUX_SWEEP_MODULES` in `src/core/sentinel_sync.rs`:

- **Score Range:** `0–100` per module.
- **Weighted Average:** Overall score is calculated as `Σ(score * weight) / Σ(weight)`.
- **High-Risk Floor:** If any module with `weight >= 0.8` scores `90` or higher, the host score cannot be lower than that module's score. Posture-only modules (such as `Quantum Auditor` / `Quantum Scout`) use weights `< 0.8` (`0.55`) so configuration posture gaps never trigger the compromise floor.
- **Error / Unsupported Exclusion:** Rows with status `Error` or `Unsupported` are excluded from both the numerator and the denominator; they never artificially dilute threat scores.

---

## 5. TUI Architecture (Ratatui Elm/MVU)

The interactive dashboard (`src/tui/`) follows unidirectional state flow:

```text
┌────────────────────────────────────────────────────────┐
│                      TuiState                          │
│  - scan_results: Vec<ModuleResult>                     │
│  - selected_index: usize                               │
│  - active_modal: ModalKind (None, HexView, Timeline)   │
│  - filter_query: Option<String>                        │
│  - staged_allowlist: HashSet<String>                   │
└──────────────────────────┬─────────────────────────────┘
                           │ Dispatched Actions
                           ▼
┌────────────────────────────────────────────────────────┐
│                   update(Action)                       │
│  - KeyPress(j/k/Up/Down) -> Move selection             │
│  - KeyPress('h')         -> Toggle Hex Modal           │
│  - KeyPress('t')         -> Toggle Timeline Modal      │
│  - KeyPress('a')         -> Toggle Staged Allowlist    │
│  - KeyPress('/')         -> Enter Filter Input         │
└──────────────────────────┬─────────────────────────────┘
                           │ Renders Frame
                           ▼
┌────────────────────────────────────────────────────────┐
│                     render(Frame)                      │
│  - Header (Host telemetry, hypervisor, OS version)     │
│  - Body Split: Module List (Left) | Findings (Right)   │
│  - Footer (Threat Gauge with live vs base score)       │
│  - Modal Overlay (Hex viewer / Timeline, if active)    │
└────────────────────────────────────────────────────────┘
```

---

## 6. Testing Philosophy

- **Hermetic Cross-Platform Tests:** Run `cargo test -- --test-threads=2` and `cargo test --features gui -- --test-threads=2` regularly. Tests validate CLI parsing, Schema 3 JSON serialization, `OfflineHive` & `OfflineEvtx` parsing, Quantum-Safe `ML-KEM-1024` / Hybrid `X25519 + ML-KEM-1024` (v3/v4) and legacy (v1/v2) envelope sealing/decryption, allowlist boundaries, cluster correlation, Quantum-Safe posture evaluators, headless `egui` cockpit focus/scroll navigation, TUI state transitions, and mock `/proc` & registry fixtures.
- **Never Call Live Mutating Windows APIs in Tests:** Unit tests must execute cleanly in unprivileged, sandbox, and Linux/Windows CI runners.
