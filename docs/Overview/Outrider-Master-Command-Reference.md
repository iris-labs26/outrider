# OUTRIDER v1.0.0: MASTER COMMAND REFERENCE

```
╔══════════════════════════════════════════════════════════════════════════════╗
║                    OUTRIDER MASTER COMMAND REFERENCE                         ║
║              Classification: Public Technical Documentation                  ║
║              Doctrine: Zero-Footprint Portability · Read-Only Live Triage  ║
╚══════════════════════════════════════════════════════════════════════════════╝
```

**Version:** `1.0.0`  
**Targets:**
- Windows x64 (`x86_64-pc-windows-msvc`), elevated. Single unified static PE executable (`outrider.exe`, `4.8 MB`) combining Desktop GUI (double-click / `--gui`), Ratatui TUI (`--tui`), and Headless CLI (`--headless` / `--decrypt`).
- Linux x64 (`x86_64-unknown-linux-gnu` / `x86_64-unknown-linux-musl`), static PIE binary (`outrider`, `2.5 MB`).

---

## 1. Build and Cross-Target Verification

```bash
# Formatting & unit/integration tests
cargo fmt --all -- --check
cargo test -- --test-threads=2
cargo test --no-default-features -- --test-threads=2

# Clippy lint gates (unified default, --no-default-features, and Windows MSVC cross-target)
cargo clippy --all-targets -- -D warnings
cargo clippy --no-default-features --all-targets -- -D warnings
cargo xwin clippy --target x86_64-pc-windows-msvc --all-targets -- -D warnings

# Windows MSVC unified release binary (via cargo-xwin)
cargo xwin build --release --target x86_64-pc-windows-msvc

# Linux static musl PIE release binary
cargo build --release --no-default-features --target x86_64-unknown-linux-musl
```

---

## 2. Command-Line Switches

```text
Usage: outrider [OPTIONS]
```

| Switch | Argument | Default | Description |
|---|---|---|---|
| `--tui` | None | Auto on TTY | Launch interactive live Ratatui TUI (auto-selected on interactive terminals unless `--headless` / `--cli`) |
| `--headless`, `--cli` | None | Auto on pipe | Force unattended headless console summary/export mode (skips interactive TUI & prompt wait) |
| `--gui` | None | Auto (`gui` feat) | Launch native `eframe` desktop cockpit when compiled with `--features gui` (falls back to TUI/headless if headless/no GPU) |
| `--format` | `<FORMAT>` | `table` | Report format: `table`, `text`, `json`, `jsonl`, `markdown` (`md`) |
| `--stream` | `<STREAM>` | None | Real-time event streaming format (`jsonl` / NDJSON) |
| `--keygen-pqc` | None | Disabled | Generate a Quantum-Safe Hybrid `X25519 + NIST FIPS 203 ML-KEM-1024` recipient keypair (`JSON` to `stdout`) without sweeping |
| `--encrypt-pubkey` | `<HEX_OR_PATH>` | None | Recipient public key (`3200`-hex Hybrid `X25519 + ML-KEM-1024` v4, `64`-hex `X25519` v2, or `@path`) |
| `--encrypt-key` | `<PASSPHRASE>` | None | Passphrase for v3 Quantum-Safe `ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM` sealing (65,536-round PBKDF2) |
| `--decrypt` | `<VAULT_PATH>` | None | Decrypt an encrypted vault (`.dat` / `.bin`) offline using `--encrypt-key` (v1/v3) or `--privkey` (v2/v4) |
| `--privkey` | `<HEX_OR_PATH>` | None | Recipient private key (`192`-hex Hybrid `X25519 + ML-KEM-1024` v4, `64`-hex `X25519` v2, or `@path`) for `--decrypt` |
| `--strict-exit` | None | Disabled | Strict 3-tier Unix exit codes: `0` (Clean 0–30), `1` (Suspect 31–70), `2` (Critical 71–100) |
| `-q`, `--quiet` | None | Disabled | Suppress banners, animations, and non-essential progress telemetry |
| `-v`, `--verbose` | None | Disabled | Output detailed diagnostic traces during module execution |
| `--color` | `<WHEN>` | `auto` | Control ANSI color styling: `auto`, `always`, `never` |
| `--allowlist` | `<PATH>` | Built-in rules | Path to baseline false-positive allowlist definition |
| `--summary-path` | `<PATH>` | None | Destination path to write human-readable text summary report |
| `--json-path` | `<PATH>` | None | Destination path to write structured Schema 3 JSON (with full carved payloads) or sealed vault |
| `--print-json` | None | Disabled | Opt in to emit JSON report to `stdout` (`content_b64` redacted by default unless `--include-raw-payloads`) |
| `--include-raw-payloads` | None | Disabled | Include raw multi-MB Base64 `content_b64` carved binaries when printing JSON to `stdout` |
| `--hive` | `<PATH>` | Live Registry | Target offline registry hive (`SYSTEM`, `SOFTWARE`, `NTUSER.DAT`) |
| `--evtx` | `<PATH>` | Live Log | Target offline binary `.evtx` file or XML Windows Event Log export |
| `--follow` | `<PATH>` | Reparse points refused | Explicit path allowed for symlink/reparse resolution (repeatable) |
| `--no-wait` | None | Disabled | Skip operator keypress confirmation pause upon sweep completion |
| `-h`, `--help` | None | — | Display CLI help |
| `-V`, `--version` | None | — | Display binary version (`1.0.0`) |

---

## 3. Interactive TUI Controls (`--tui`)

| Keybinding | Action | Functional Context |
|---|---|---|
| `j` / `Down` | Cursor Down | Select next module in module list |
| `k` / `Up` | Cursor Up | Select previous module in module list |
| `g` / `Home` | Jump to Top | Move selection to first module |
| `G` / `End` | Jump to Bottom | Move selection to last module |
| `h` | Toggle Hex Modal | Open modal hex viewer displaying finding bytes & ASCII |
| `t` | Toggle Timeline Modal | Synthesize chronologically sorted incident progression modal |
| `a` | Stage Allowlist | Toggle false-positive suppression for selected module; updates threat gauge live |
| `/` | Query Filter | Activate real-time substring search across findings |
| `e` | Quantum-Safe Export | Open masked ML-KEM-1024 passphrase modal (or save pre-sealed vault directly) -> `<path>.dat` |
| `Enter` | Confirm Input | Lock filter query, or confirm & seal PQC vault in passphrase modal |
| `Esc` | Dismiss / Reset | Close active modal (zeroizes passphrase) or exit filter mode |
| `q` / `Q` | Exit TUI | Restore cursor/terminal cleanly and exit |

---

## 3.1 Native Desktop GUI Controls (`outrider.exe` / `--gui`)

| Shortcut | Action | Functional Context |
|---|---|---|
| `Enter` / `Space` *(Ready screen)* | Begin Scan | Execute HITL Go/No-Go sweep launch |
| `Tab` / `ArrowLeft` / `ArrowRight` | Switch Active Pane | Toggle focus cleanly between Module Findings list (left) and Inspector viewport (right) |
| `Up` / `Down` / `j` / `k` / `PgUp` / `PgDn` / `g` / `G` | Navigate or Scroll | Move module selection (left active) or scroll active inspector tab vertically (right active) |
| `i` / `1`, `h` / `2`, `t` / `3`, `p` / `4`, `5` | Switch Inspector Tab | Jump to Evidence (`i`), Hex (`h`), Attack Timeline (`t`), Quantum Readiness (`p`), or Specimens & Export (`5`) |
| `a` | Stage Allowlist | Toggle false-positive suppression for selected module; updates threat score bar & export payload live |
| `/` | Focus Filter | Focus the filter `TextEdit` (`Esc` / `Enter` returns focus to cockpit navigation) |
| `e` | Seal Quantum-Safe Vault | Opens masked `ML-KEM-1024 + AES-256-GCM` / Hybrid `X25519 + ML-KEM-1024` export modal (writes directly if pre-sealed on CLI) |
| `d` | Decrypt Sealed Vault | Opens Vault Decryptor modal (native file picker `Browse...`, passphrase or `@priv.hex`, loads JSON into cockpit or saves `.decrypted.*`) |
| `r` | Rescan | Re-run full module sweep |

---

## 4. Exit Codes

### Default Mode
| Code | Trigger Criteria |
|:---:|---|
| **0** | Host overall score is **0–69** |
| **1** | Host overall score is **70–100**, or UAC elevation was denied |
| **2** | Host OS unsupported (neither Windows nor Linux) |

### Strict Mode (`--strict-exit`)
| Code | Verdict Band | Score Range | Operational Meaning |
|:---:|:---:|:---:|---|
| **0** | Clean | 0–30 | Baseline clean |
| **1** | Suspicious | 31–70 | Anomalies detected; targeted collection warranted |
| **2** | Critical | 71–100 | High-confidence compromise; immediate containment warranted |

---

## 5. Data Streams & Encrypted Envelopes

### Real-Time NDJSON (`--stream jsonl`)
Emits one JSON object per completed module plus a final summary event to `stdout`.

### Quantum-Safe Sealing & Offline Decryption (`--keygen-pqc`, `--encrypt-pubkey`, `--encrypt-key`, `--decrypt`)
See the complete [Vault Encryption & Decryption Guide](Outrider-Vault-Encryption-and-Decryption-Guide.md) for full workflows. Quick summary:
- `--encrypt-key <PASSPHRASE>` (and interactive `[e]` in TUI/GUI) seals with **Version 3** (`Hybrid-ML-KEM-1024-HKDF-SHA256-AES-256-GCM`, 65,536-round PBKDF2-HMAC-SHA256 + NIST FIPS 203 ML-KEM-1024).
- `--encrypt-pubkey <HEX_OR_@FILE>` auto-selects **Version 4** (`Hybrid-X25519-ML-KEM-1024-AES-256-GCM`, 1,600-byte public key) or **Version 2** (32-byte X25519). Generate a hybrid keypair offline via `--keygen-pqc`.
- `--decrypt <VAULT_PATH>` paired with `--encrypt-key` (v1/v3) or `--privkey` (v2/v4) decrypts vaults offline (no scan, no elevation) to `stdout` or `--json-path <OUT>`.

---

## 6. Allowlist Specification

```text
# Directory boundary (must end in trailing \)
dir: C:\AdminTools\Bin\

# Kernel driver boundary
driver: C:\Windows\System32\drivers\custom\

# Just-In-Time compiled filename
jit: custom_clr_jit.exe

# Scheduled task prefix
task: \Microsoft\Windows\Management\

# Named pipe suffix
pipe: local-agent-pipe

# Userinit token
userinit: userinit.exe
```
