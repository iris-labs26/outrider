# Outrider v1.0.0: Vault Encryption & Decryption Guide

```
╔══════════════════════════════════════════════════════════════════════════════╗
║              OUTRIDER QUANTUM-SAFE VAULT REFERENCE GUIDE                     ║
║              Standards: NIST FIPS 203 (ML-KEM-1024) · RFC 7748 · AES-256-GCM ║
║              Doctrine: Zero Plaintext Remanence · Offline Workstation Decode ║
╚══════════════════════════════════════════════════════════════════════════════╝
```

Outrider supports **authenticated, post-quantum report vaulting** so sensitive forensic findings, carved in-memory specimens (`carved_specimens`), process lists, and host telemetry can be transported safely off compromised endpoints without leaving plaintext artifacts on disk.

---

## 1. Envelope Versions & Cryptographic Suites

Outrider writes sealed envelopes as structured JSON (`EncryptedReportEnvelope`) with canonical authentication tags and zeroizes intermediate secret material in volatile RAM immediately after sealing or unsealing (`zeroize_slice` / `Zeroize`).

| Version | Mode | Cipher Suite | Key Derivation / Encapsulation | Use Case |
|:---:|---|---|---|---|
| **v3** *(Default Passphrase)* | Passphrase (`--encrypt-key`, GUI/TUI `[e]`) | `Hybrid-ML-KEM-1024-HKDF-SHA256-AES-256-GCM` | 16-byte random salt + **65,536-round PBKDF2-HMAC-SHA256** → deterministic **NIST FIPS 203 ML-KEM-1024** encapsulation + **HKDF-SHA256** → **AES-256-GCM** | Interactive TUI/GUI export or scripted CLI sealing with a human or operator passphrase |
| **v4** *(Default Hybrid PQC Key)* | Recipient Pubkey (`--encrypt-pubkey`, GUI modal tab) | `Hybrid-X25519-ML-KEM-1024-AES-256-GCM` | Ephemeral **RFC 7748 X25519** ECDH + **NIST FIPS 203 ML-KEM-1024** KEM + 16-byte salt + **HKDF-SHA256** → **AES-256-GCM** | **Zero private key material on suspect host** (immune to Harvest-Now-Decrypt-Later) |
| **v2** *(Legacy/Compact Pubkey)* | Recipient 32B X25519 Pubkey | `X25519-ChaCha20-HMAC-SHA256` | Ephemeral X25519 ECDH + domain-separated SHA-256 KDF → ChaCha20 + HMAC-SHA256 | Classical 64-hex public key workflows |
| **v1** *(Legacy Decrypt Only)* | Legacy Passphrase Vaults | `ChaCha20-HMAC-SHA256` | Domain-separated SHA-256 KDF → ChaCha20 + HMAC-SHA256 | Backwards-compatible `--decrypt` support |

---

## 2. Quick Decrypt Reference (Linux & Windows)

Vault decryption runs **100% offline**—it does not touch live system artifacts, open handles, trigger a scan, or require Administrator / root elevation. You may pass raw hex or prefix a file path with `@` (`@priv.hex`).

### A. Decrypt a Passphrase-Sealed Vault (`v3` ML-KEM-1024 or `v1` ChaCha20)

Print decrypted plaintext directly to `stdout`:
```bash
# Linux
./outrider --decrypt outrider_report_20261220_141500.json.dat --encrypt-key "your-passphrase"

# Windows PowerShell / CMD
.\outrider.exe --decrypt outrider_report_20261220_141500.json.dat --encrypt-key "your-passphrase"
```

Write decrypted plaintext directly to a file (`--json-path`):
```bash
# Linux
./outrider --decrypt outrider_report_20261220_141500.json.dat \
  --encrypt-key "your-passphrase" \
  --json-path decrypted_report.json

# Encrypted Markdown brief (.md.dat -> .md)
./outrider --decrypt outrider_report_20261220_141500.md.dat \
  --encrypt-key "your-passphrase" \
  --json-path decrypted_brief.md
```

### B. Decrypt an Asymmetric Vault (`v4` Hybrid X25519 + ML-KEM-1024 or `v2` X25519)

Pass the recipient private key via `--privkey` (either `@path/to/priv.hex` or inline hex):

```bash
# Using a private key file (@path) — recommended so secrets stay out of shell history
./outrider --decrypt sealed_report.json.dat \
  --privkey @analyst_pqc.priv \
  --json-path decrypted_report.json

# Windows
.\outrider.exe --decrypt sealed_report.json.dat --privkey @analyst_pqc.priv --json-path decrypted_report.json

# Passing hex directly
./outrider --decrypt sealed_report.json.dat --privkey <192-OR-64-HEX-PRIVKEY> --json-path decrypted_report.json
```

> **Windows Unified Binary Note (`outrider.exe`):**
> - **Interactive GUI Decryptor:** Double-click `outrider.exe` and click **`Decrypt Sealed Vault (.dat / .bin) [d]`** on the Ready screen (or press **`[d]`** in the Dashboard / click **`Decrypt Vault [d]`** under **Specimens & Export `[5]`**). Use **`Browse...`** to pick the `.dat`/`.bin` vault, enter the passphrase or private key (`@priv.hex` / **`Browse Key...`**), and click **`Decrypt & Load Cockpit [Enter]`** to inspect the report directly inside the GUI or **`Decrypt & Save File`** to write `.decrypted.json` / `.decrypted.md`.
> - **CLI Mode:** Running `outrider.exe --decrypt ...` from PowerShell or CMD automatically attaches to the parent terminal console (`AttachConsole`), performs offline decryption, and exits cleanly without launching a GUI window.

---

## 3. Generating & Using Quantum-Safe Keypairs (`--keygen-pqc`)

On your secure offline **analyst workstation**, generate a Hybrid `X25519 + NIST FIPS 203 ML-KEM-1024` recipient identity:

```bash
./outrider --keygen-pqc > analyst_keypair.json
```

Output fields:
- `public_key_hex`: **1,600 bytes (`3,200` hex characters)** — `X25519_pub (32B) || ML-KEM-1024_ek (1,568B)`. Safe to copy onto target triage media (`analyst_pqc.pub`).
- `private_key_hex`: **96 bytes (`192` hex characters)** — `X25519_priv (32B) || ML-KEM-1024_d (32B) || ML-KEM-1024_z (32B)`. Keep strictly offline on your analyst workstation (`analyst_pqc.priv`).

Extract key files with `jq` (or `python3`) cleanly without pasting secrets into history:
```bash
jq -r .public_key_hex  analyst_keypair.json > analyst_pqc.pub
jq -r .private_key_hex analyst_keypair.json > analyst_pqc.priv
chmod 600 analyst_pqc.priv
```

---

## 4. Sealing Reports Across All 3 Operator Surfaces

### 1. CLI / Headless (`--encrypt-key` or `--encrypt-pubkey`)
```bash
# Seal with recipient Hybrid X25519 + ML-KEM-1024 public key file (v4 — zero private material on target)
./outrider.exe --headless --encrypt-pubkey @analyst_pqc.pub --json-path E:\case\host01.json.dat

# Seal with operator passphrase using v3 ML-KEM-1024 + PBKDF2 + AES-256-GCM
./outrider.exe --headless --encrypt-key "StrongPassphrase!" --json-path E:\case\host01.json.dat
```

### 2. Interactive Terminal Cockpit (`--tui`)
- Launch `./outrider` (or `./outrider.exe --tui`) inside a terminal.
- After inspecting modules or staging false-positive overrides (`a`), press **`e`**.
- If `--encrypt-key` / `--encrypt-pubkey` was **not** passed on launch, Outrider opens the centered **`QUANTUM-SAFE ML-KEM-1024 VAULT SEAL`** passphrase modal (masked input `•`).
- Press **`Enter`** to seal with **v3 `ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM`** to `<default_export_path>.dat` (or the configured `--json-path`), then immediately zeroize the passphrase buffer in memory. Press **`Esc`** to cancel.

### 3. Native Desktop GUI Cockpit (`outrider.exe` / `--gui`)
- Pressing **`[e]`** or clicking **`Save Quantum-Safe Vault (.dat) [e]`** or **`Seal Encrypted Brief (.md.dat)`** under the **Specimens & Export `[e]`** tab opens the centered Quantum-Safe Export dialog.
- Choose either:
  1. **Passphrase (`ML-KEM-1024 + AES-256-GCM`)**: masked passphrase field (`Enter` to seal, `Esc` to cancel).
  2. **Recipient Key (`Hybrid X25519 + ML-KEM-1024`)**: paste a `3200`-hex Hybrid PQC public key, `64`-hex X25519 public key, or `@path/to/analyst_pqc.pub`.
- Plaintext buttons (**`Plaintext JSON`** and **`Plaintext Brief (.md)`**) are isolated as explicit secondary buttons for trusted analyst workstations.
- Staged allowlist suppressions (`[a]`) update `effective_score` and `effective_results` dynamically before sealing.

---

## 5. Key Length & File Extension Reference

| Artifact / Parameter | Format / Length |
|---|---|
| Sealed JSON Vault | `<base>.json.dat` (or custom `.dat` / `.bin`) |
| Sealed Markdown Brief | `<base>.md.dat` |
| Hybrid PQC Public Key (`v4`) | `1,600` bytes (`3,200` hex chars) |
| Hybrid PQC Private Key (`v4`) | `96` bytes (`192` hex chars) |
| Classical X25519 Public Key (`v2`) | `32` bytes (`64` hex chars) |
| Classical X25519 Private Key (`v2`) | `32` bytes (`64` hex chars) |

## 6. Operational Security Best Practices

1. **Prefer `v4` Asymmetric Sealing on Compromised Endpoints:** When triaging an untrusted host, pass `@analyst_pqc.pub` so no decryption secret ever exists in RAM, clipboard, or command history on the endpoint.
2. **Use `@file` Arguments Over Raw CLI Secrets:** On multi-user shells, `--encrypt-pubkey @pub.hex` and `--privkey @priv.hex` prevent key material from appearing in `/proc/<pid>/cmdline` or shell history.
3. **Verify Integrity Before Containment:** Failed decapsulation, wrong passphrases/keys, or 1-bit modifications to `nonce_hex`, `kem_ct_hex`, or `ciphertext_hex` fail closed with `Authentication tag mismatch` before emitting any output.
