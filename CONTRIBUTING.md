# Contributing to Outrider

Thank you for your interest in contributing to **Outrider**! Contributions, bug reports, and feature proposals are welcome.

## Development Setup

### Prerequisites
- **Rust** (stable toolchain, 2024 edition)
- **Windows** (`x86_64-pc-windows-gnu` via `mingw-w64` or MSVC) or **Linux** (`x86_64-unknown-linux-gnu` / `x86_64-unknown-linux-musl`)
- Optional: `cargo-llvm-cov` for code coverage

### Build & Verify
Before submitting a pull request, please ensure all formatting, lint, and test checks pass:

```bash
# Check formatting
cargo fmt --all -- --check

# Run Clippy with warnings as errors
cargo clippy --all-targets -- -D warnings

# Run the unit and integration test suite
cargo test -- --test-threads=2
```

## Pull Request Guidelines
1. **Keep changes focused:** One logical change or bug fix per pull request.
2. **Preserve read-only guarantees:** Outrider is strictly a read-only, non-destructive triage scout. Never introduce probes that modify host memory, mutate registry keys, kill processes, install drivers/services, or open outbound network sockets.
3. **Zero default disk writes:** Sweeps must write nothing to disk unless explicitly instructed via `--json-path` or `--summary-path`.
4. **Honest module status & scoring:** A failed read must return `ModuleStatus::Error` (score `0`), never a silent pass. Only assign `weight >= 0.8` to high-confidence compromise detectors.
5. **Add tests:** New Windows scouts, Linux scouts, offline parsers, or TUI/exporter features must include hermetic unit tests that pass on both Linux and Windows CI runners.
6. **Update documentation:** If you add CLI flags, modules, or change scoring/output behavior, update `README.md` and the relevant files in `docs/`.
7. **Commit messages:** Use clear, descriptive commit messages (e.g., `feat(compliance): ...`, `fix(tui): ...`, `docs: ...`).

## Reporting Issues
Please open a GitHub Issue with:
- Operating system and architecture (e.g., Windows 11 x64, Linux x86_64)
- Steps to reproduce the issue
- Expected vs. actual behavior
- Relevant logs or error output (redact any sensitive host identifiers, paths, or findings)
