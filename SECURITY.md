# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |

## Design & Operational Guarantees
- **Read-Only Execution:** Outrider inspects host memory, process metadata, kernel objects, registry trees, and cryptographic configurations without modifying registry keys, terminating processes, restoring inline hooks on live targets, or installing kernel drivers or services.
- **Zero Outbound Network Connections:** Outrider operates offline and never opens outbound network sockets or transmits telemetry.
- **Zero Default Disk Remanence:** Outrider writes no files unless explicit output paths (`--json-path`, `--summary-path`) are provided, and supports ephemeral X25519 + ChaCha20-HMAC-SHA256 sealed vault output (`--encrypt-pubkey` / `--encrypt-key`).
- **Data Sanitization:** Never commit host-specific triage reports (`.json`, `.vault`, `outrider_summary_*.txt`), passphrases, or private decryption keys to version control.

## Reporting a Vulnerability
If you discover a security vulnerability in Outrider (such as a cryptographic flaw, parser panic/OOB read on untrusted hives/EVTX files, or unintended privilege/file-write behavior):

1. **Do not** open a public GitHub issue with exploit details.
2. Report it privately to the repository maintainers via GitHub Security Advisories.
3. Include a clear description of the issue, affected version, and reproduction steps.

We will acknowledge receipt promptly and work on a fix and coordinated disclosure.
