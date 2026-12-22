#![cfg_attr(all(windows, feature = "gui"), windows_subsystem = "windows")]

//! Outrider: Portable Forensics & Live Triage Scout
//!
//! On Windows this runs nineteen modules in `SWEEP_MODULES` order, scores
//! them, and prints a dashboard. Files are written only when the operator
//! passes a path. Exit 1 means the host score is at least 70. Exit 0 means
//! it is lower. On Linux it runs the four process scouts in
//! `LINUX_SWEEP_MODULES`. On any other host it exits 2 before a verdict.
//!
//! The sweep does not restore or rewrite `ntdll`.

mod compliance;
mod core;
#[cfg(feature = "gui")]
mod gui;
mod identity;
mod integrity;
#[cfg(target_os = "linux")]
mod linux_host;
mod memory;
mod persistence;
mod tui;
mod volatile;

#[cfg(target_os = "linux")]
use crate::core::sentinel_sync::{LINUX_SWEEP_MODULES, linux_sweep_weight};
use crate::core::sentinel_sync::{SWEEP_MODULES, sweep_weight};
use crate::core::{
    ModuleResult, ModuleStatus, OutriderUI, PrivilegeGate, TerminalGuard, ThreatExporter,
    VerdictEngine,
};

/// Operator switches for this sweep. Files are written only when a path is set.
#[derive(Debug, Default, PartialEq, Eq, Clone)]
struct SweepArgs {
    allowlist: Option<String>,
    no_wait: bool,
    summary_path: Option<String>,
    json_path: Option<String>,
    print_json: bool,
    hive: Option<String>,
    evtx: Option<String>,
    follow: Vec<String>,
    encrypt_key: Option<String>,
    encrypt_pubkey: Option<String>,
    decrypt: Option<String>,
    privkey: Option<String>,
    keygen_pqc: bool,
    quiet: bool,
    verbose: bool,
    format: Option<String>,
    color: Option<String>,
    stream: Option<String>,
    strict_exit: bool,
    tui: bool,
    headless: bool,
    gui: bool,
    include_raw_payloads: bool,
}

#[derive(clap::Parser, Debug, Default, Clone)]
#[command(
    name = "outrider",
    version = "1.0.0",
    about = "Outrider: Portable Forensics & Live Triage Scout",
    long_about = "Lightweight, zero-footprint system triage and reconnaissance scout: zero host installation, passive read-only inspection, and single static binary execution."
)]
struct CliArgs {
    /// Path to baseline false-positive allowlist definition
    #[arg(long, value_name = "PATH")]
    allowlist: Option<String>,

    /// Bypass operator keypress pause upon sweep completion
    #[arg(long)]
    no_wait: bool,

    /// Destination path to write human-readable forensic summary report
    #[arg(long, value_name = "PATH")]
    summary_path: Option<String>,

    /// Destination path to write structured JSON threat report
    #[arg(long, value_name = "PATH")]
    json_path: Option<String>,

    /// Output full JSON report directly to stdout
    #[arg(long)]
    print_json: bool,

    /// Offline registry hive file to inspect (SYSTEM or SOFTWARE)
    #[arg(long, value_name = "PATH")]
    hive: Option<String>,

    /// Offline Windows Event Log file (.evtx) to inspect
    #[arg(long, value_name = "PATH")]
    evtx: Option<String>,

    /// Additional file paths to follow and triage
    #[arg(long, value_name = "PATH")]
    follow: Vec<String>,

    /// Passphrase to seal forensic report using Quantum-Safe Hybrid ML-KEM-1024 + AES-256-GCM
    #[arg(long, value_name = "PASSPHRASE")]
    encrypt_key: Option<String>,

    /// Recipient public key (64-hex X25519, 3200-hex Hybrid X25519+ML-KEM-1024, or @path)
    #[arg(long, value_name = "HEX_OR_PATH")]
    encrypt_pubkey: Option<String>,

    /// Decrypt an encrypted vault file (.bin/.dat) using --encrypt-key or --privkey without running a host sweep
    #[arg(long, value_name = "VAULT_PATH")]
    decrypt: Option<String>,

    /// Recipient private key (64-hex X25519, 192-hex Hybrid X25519+ML-KEM-1024, or @path) for --decrypt
    #[arg(long, value_name = "HEX_OR_PATH")]
    privkey: Option<String>,

    /// Generate a Quantum-Safe Hybrid X25519 + NIST FIPS 203 ML-KEM-1024 keypair without running a sweep
    #[arg(long)]
    keygen_pqc: bool,

    /// Suppress decorative banners and progress indicators (ideal for automation)
    #[arg(short, long)]
    quiet: bool,

    /// Enable verbose diagnostic telemetry during module sweeps
    #[arg(short, long)]
    verbose: bool,

    /// Output format selector (table, text, json, jsonl, markdown)
    #[arg(long, value_name = "FORMAT")]
    format: Option<String>,

    /// Control colored terminal output (auto, always, never)
    #[arg(long, value_name = "WHEN")]
    color: Option<String>,

    /// Real-time event streaming format (e.g. jsonl)
    #[arg(long, value_name = "STREAM")]
    stream: Option<String>,

    /// Use strict Unix exit codes: 0 Clean, 1 Suspect, 2 Critical
    #[arg(long)]
    strict_exit: bool,

    /// Launch interactive tactical terminal dashboard (TUI)
    #[arg(long)]
    tui: bool,

    /// Force headless console execution (skip auto-TUI / GUI detection) [alias: --cli]
    #[arg(long, visible_alias = "cli")]
    headless: bool,

    /// Launch native desktop GUI cockpit (requires building with `--features gui`)
    #[arg(long)]
    gui: bool,

    /// Include full raw Base64 carved specimen payloads when printing JSON to stdout
    #[arg(long)]
    include_raw_payloads: bool,
}

impl From<CliArgs> for SweepArgs {
    fn from(c: CliArgs) -> Self {
        Self {
            allowlist: c.allowlist,
            no_wait: c.no_wait,
            summary_path: c.summary_path,
            json_path: c.json_path,
            print_json: c.print_json,
            hive: c.hive,
            evtx: c.evtx,
            follow: c.follow,
            encrypt_key: c.encrypt_key,
            encrypt_pubkey: c.encrypt_pubkey,
            decrypt: c.decrypt,
            privkey: c.privkey,
            keygen_pqc: c.keygen_pqc,
            quiet: c.quiet,
            verbose: c.verbose,
            format: c.format,
            color: c.color,
            stream: c.stream,
            strict_exit: c.strict_exit,
            tui: c.tui,
            headless: c.headless,
            gui: c.gui,
            include_raw_payloads: c.include_raw_payloads,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LaunchMode {
    Gui,
    Tui,
    Headless,
}

fn has_graphical_session() -> bool {
    #[cfg(windows)]
    {
        true
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
            || std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
    }
}

/// Resolves execution surface (GUI, interactive TUI, or Headless) using Cortex-style
/// explicit-override + environment auto-detection rules.
fn resolve_launch_mode(
    args: &SweepArgs,
    stdin_is_tty: bool,
    stdout_is_tty: bool,
    gui_compiled: bool,
    has_display: bool,
) -> LaunchMode {
    if args.headless || args.stream.is_some() || args.format.is_some() || args.print_json {
        return LaunchMode::Headless;
    }
    if args.tui {
        return if stdin_is_tty && stdout_is_tty {
            LaunchMode::Tui
        } else {
            LaunchMode::Headless
        };
    }
    if args.gui {
        if gui_compiled {
            return LaunchMode::Gui;
        }
        return if stdin_is_tty && stdout_is_tty {
            LaunchMode::Tui
        } else {
            LaunchMode::Headless
        };
    }
    if args.quiet || args.no_wait {
        return LaunchMode::Headless;
    }
    if gui_compiled && has_display {
        LaunchMode::Gui
    } else if stdin_is_tty && stdout_is_tty {
        LaunchMode::Tui
    } else {
        LaunchMode::Headless
    }
}

#[cfg(all(windows, feature = "gui"))]
static ALLOCATED_CONSOLE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(all(windows, feature = "gui"))]
fn cli_invocation_needs_console() -> bool {
    std::env::args().skip(1).any(|a| {
        matches!(
            a.as_str(),
            "--headless"
                | "--cli"
                | "--tui"
                | "--json"
                | "--print-json"
                | "--format"
                | "--stream"
                | "--no-wait"
                | "-q"
                | "--quiet"
                | "--summary"
                | "--summary-path"
                | "--json-path"
                | "--decrypt"
                | "--keygen-pqc"
                | "--hive"
                | "--evtx"
                | "-h"
                | "--help"
                | "-V"
                | "--version"
        ) || a.starts_with("--format=")
            || a.starts_with("--stream=")
            || a.starts_with("--summary-path=")
            || a.starts_with("--json-path=")
            || a.starts_with("--decrypt=")
            || a.starts_with("--hive=")
            || a.starts_with("--evtx=")
    })
}

#[cfg(all(windows, feature = "gui"))]
fn attach_console_for_cli(allocate_if_missing: bool) {
    use windows::Win32::System::Console::{ATTACH_PARENT_PROCESS, AllocConsole, AttachConsole};
    unsafe {
        if AttachConsole(ATTACH_PARENT_PROCESS).is_err()
            && allocate_if_missing
            && AllocConsole().is_ok()
        {
            ALLOCATED_CONSOLE.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
}
use console::style;
use std::io::IsTerminal;
use std::time::Instant;

/// Which operating system this binary was built to observe.
///
/// Only the variant for this build exists, so a Linux binary cannot
/// construct a Windows host and the reverse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostKind {
    #[cfg(windows)]
    Windows,
    #[cfg(target_os = "linux")]
    Linux,
    #[cfg(not(any(windows, target_os = "linux")))]
    Other,
}

/// `Windows` on a Windows build, `Linux` on a Linux build, otherwise `Other`.
fn host_kind() -> HostKind {
    #[cfg(windows)]
    {
        HostKind::Windows
    }
    #[cfg(target_os = "linux")]
    {
        HostKind::Linux
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        HostKind::Other
    }
}

/// The entry point of the Outrider application.
///
/// On Windows this runs the observe-only sweep. On Linux it exits 2 until
/// the Linux module table exists. On any other host it exits 2 as well.
/// A skipped run must not look clean.
fn main() {
    #[cfg(all(windows, feature = "gui"))]
    {
        // Attach to parent PowerShell/CMD console if one exists (no-op on Explorer double-click),
        // and allocate a console for CLI/TUI/Headless invocations if detached (e.g., after UAC relaunch).
        let needs_alloc = cli_invocation_needs_console();
        attach_console_for_cli(needs_alloc);
    }

    let args = match <CliArgs as clap::Parser>::try_parse() {
        Ok(cli) => SweepArgs::from(cli),
        Err(err) => {
            use clap::error::ErrorKind;
            match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    let _ = err.print();
                    std::process::exit(0);
                }
                _ => err.exit(),
            }
        }
    };

    if args.decrypt.is_some() {
        std::process::exit(run_decrypt_command(&args));
    }
    if args.keygen_pqc {
        std::process::exit(run_keygen_pqc_command());
    }

    let stdin_tty = std::io::stdin().is_terminal();
    let stdout_tty = std::io::stdout().is_terminal();
    let mode = resolve_launch_mode(
        &args,
        stdin_tty,
        stdout_tty,
        cfg!(feature = "gui"),
        has_graphical_session(),
    );

    if args.gui && !cfg!(feature = "gui") && !args.quiet {
        eprintln!(
            "[*] Native desktop GUI is not compiled in this portable binary (rebuild with `--features gui`). Falling back to terminal mode..."
        );
    }

    #[cfg(feature = "gui")]
    if mode == LaunchMode::Gui {
        match run_gui_entry(&args) {
            Ok(()) => std::process::exit(0),
            Err(err) => {
                if gui::gui_error_is_graphics(&err) {
                    #[cfg(windows)]
                    attach_console_for_cli(true);
                    if !args.quiet {
                        eprintln!("\n[!] GUI initialization failed: {err}");
                        eprintln!(
                            "[*] Graphics acceleration unavailable. Falling back to terminal mode..."
                        );
                    }
                    let fallback =
                        if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
                            LaunchMode::Tui
                        } else {
                            LaunchMode::Headless
                        };
                    let _ = fallback;
                } else {
                    eprintln!("[!] Unexpected GUI error: {err}");
                    std::process::exit(1);
                }
            }
        }
    }

    let _ = mode;
    match host_kind() {
        #[cfg(windows)]
        HostKind::Windows => std::process::exit(run_sweep_from(args)),
        #[cfg(target_os = "linux")]
        HostKind::Linux => std::process::exit(run_linux_sweep_from(args)),
        #[cfg(not(any(windows, target_os = "linux")))]
        HostKind::Other => refuse_before_sweep(),
    }
}

#[cfg(feature = "gui")]
fn run_gui_entry(args: &SweepArgs) -> Result<(), String> {
    // Trigger UAC elevation by default on Windows GUI launches so full kernel/process telemetry is available.
    #[cfg(windows)]
    PrivilegeGate::enforce_with_quiet(true);

    let args_cloned = args.clone();
    #[cfg(target_os = "linux")]
    let total_modules = LINUX_SWEEP_MODULES.len()
        + usize::from(args.hive.is_some())
        + usize::from(args.evtx.is_some());
    #[cfg(windows)]
    let total_modules = SWEEP_MODULES.len();
    #[cfg(not(any(windows, target_os = "linux")))]
    let total_modules = 0usize;

    let pre_sealed = args.encrypt_key.is_some() || args.encrypt_pubkey.is_some();

    gui::run_gui(
        PrivilegeGate::is_elevated(),
        total_modules,
        args.json_path.clone(),
        pre_sealed,
        Box::new(move |tx| {
            let thread_args = args_cloned.clone();
            let _ = std::thread::Builder::new()
                .name("outrider-sweep".into())
                .stack_size(8 * 1024 * 1024)
                .spawn(move || {
                    let start = Instant::now();
                    let mut results = Vec::new();
                    let mut observer = SweepObserver::Gui {
                        sender: &tx,
                        completed: 0,
                        total: total_modules,
                    };
                    #[cfg(target_os = "linux")]
                    let carved_specimens =
                        execute_linux_modules(&thread_args, &mut observer, &mut results);
                    #[cfg(windows)]
                    let carved_specimens =
                        execute_windows_modules(&thread_args, &mut observer, &mut results);
                    #[cfg(not(any(windows, target_os = "linux")))]
                    let carved_specimens = Vec::new();

                    let score = VerdictEngine::calculate(&results);
                    let verdict = VerdictEngine::get_verdict(score);
                    let action_plan = VerdictEngine::get_action_plan(&verdict);
                    let full_json_report = ThreatExporter::generate_report_with_specimens(
                        &verdict,
                        score,
                        results.clone(),
                        carved_specimens.clone(),
                    );
                    let sealed_report = seal_report_envelope(&full_json_report, &thread_args, true);
                    let _ = tx.send(gui::GuiSweepEvent::Completed {
                        elapsed: start.elapsed(),
                        results,
                        carved_specimens,
                        score,
                        action_plan: action_plan.to_string(),
                        sealed_report,
                    });
                });
        }),
    )
}

/// Exit 2 before a verdict on a host that is neither Windows nor Linux.
#[cfg(not(any(windows, target_os = "linux")))]
fn refuse_before_sweep() -> ! {
    eprintln!("Outrider sweep did not execute: live triage runs on Windows only.");
    std::process::exit(2);
}

/// Generates a Quantum-Safe Hybrid X25519 + NIST FIPS 203 ML-KEM-1024 recipient keypair (`--keygen-pqc`).
fn run_keygen_pqc_command() -> i32 {
    let (priv_hex, pub_hex) = core::crypto_envelope::generate_hybrid_pqc_keypair();
    let payload = serde_json::json!({
        "suite": core::crypto_envelope::PQC_HYBRID_ASYM_CIPHER,
        "standard": "NIST FIPS 203 (ML-KEM-1024) + RFC 7748 (X25519) + AES-256-GCM",
        "public_key_hex": pub_hex,
        "private_key_hex": priv_hex,
        "usage": {
            "seal": "outrider --encrypt-pubkey @pub.hex --json-path report.json.dat",
            "decrypt": "outrider --decrypt report.json.dat --privkey @priv.hex",
        }
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
    );
    0
}

/// Offline vault decryption handler (`--decrypt <VAULT_PATH>`).
///
/// Supports version 1 (ChaCha20-HMAC-SHA256), version 2 (X25519), version 3 (ML-KEM-1024),
/// and version 4 (Hybrid X25519 + ML-KEM-1024). Does not touch host artifacts or require elevation.
fn run_decrypt_command(args: &SweepArgs) -> i32 {
    let Some(ref vault_path) = args.decrypt else {
        return 2;
    };
    let envelope_json = match std::fs::read_to_string(vault_path) {
        Ok(content) => content,
        Err(e) => {
            eprintln!("[!] Failed to read vault '{vault_path}': {e}");
            return 1;
        }
    };
    let decrypted = if let Some(ref privkey_hex) = args.privkey {
        core::crypto_envelope::decrypt_report_envelope_asymmetric_hex(&envelope_json, privkey_hex)
    } else if let Some(ref key) = args.encrypt_key {
        core::crypto_envelope::decrypt_report_envelope(&envelope_json, key.as_bytes())
    } else {
        eprintln!(
            "[!] --decrypt requires --encrypt-key <PASSPHRASE> (v1 symmetric vaults) or --privkey <HEX> (v2 X25519 vaults)."
        );
        return 2;
    };
    match decrypted {
        Ok(plaintext) => {
            if let Some(ref out_path) = args.json_path {
                match ThreatExporter::export_to_file(&plaintext, out_path) {
                    Ok(()) => {
                        if !args.quiet {
                            eprintln!("[*] Decrypted report written to: {out_path}");
                        }
                        0
                    }
                    Err(e) => {
                        eprintln!("[!] Failed to write decrypted output to '{out_path}': {e}");
                        1
                    }
                }
            } else {
                println!("{plaintext}");
                0
            }
        }
        Err(e) => {
            eprintln!("[!] Decryption failed for '{vault_path}': {e}");
            1
        }
    }
}

/// Linux process sweep. This does not run the Windows module table.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
fn run_linux_sweep() -> i32 {
    let args = match <CliArgs as clap::Parser>::try_parse() {
        Ok(cli) => SweepArgs::from(cli),
        Err(err) => err.exit(),
    };
    run_linux_sweep_from(args)
}

/// Live execution observer driving console progress/NDJSON, Ratatui live screen, or GUI events.
enum SweepObserver<'a> {
    Console(&'a OutriderUI, bool),
    Tui(&'a mut Option<tui::LiveTuiSession>),
    #[cfg(feature = "gui")]
    Gui {
        sender: &'a std::sync::mpsc::Sender<gui::GuiSweepEvent>,
        completed: usize,
        total: usize,
    },
}

/// Runs one module and updates the active progress surface (Console, TUI, or GUI).
fn run_observed_module<F>(
    observer: &mut SweepObserver<'_>,
    results: &mut Vec<ModuleResult>,
    name: &str,
    weight: f32,
    scan: F,
) where
    F: FnOnce() -> (String, u8, ModuleStatus),
{
    match observer {
        SweepObserver::Console(ui, _) => ui.begin_module(name),
        SweepObserver::Tui(session_opt) => {
            if let Some(session) = session_opt.as_mut()
                && !session.update(name, results)
            {
                // User requested early exit (`q` / `Esc`); restore primary terminal cleanly.
                let _ = session_opt.take();
            }
        }
        #[cfg(feature = "gui")]
        SweepObserver::Gui {
            sender,
            completed,
            total,
        } => {
            let _ = sender.send(gui::GuiSweepEvent::ModuleStarted {
                completed: *completed,
                total: *total,
                name: name.to_string(),
            });
        }
    }

    let start = Instant::now();
    record(results, name, weight, scan());
    let elapsed_ms = start.elapsed().as_millis();

    match observer {
        SweepObserver::Console(ui, stream_jsonl) => {
            ui.module_finished();
            if *stream_jsonl && let Some(row) = results.last() {
                println!("{}", ThreatExporter::format_module_event(row, elapsed_ms));
            }
        }
        SweepObserver::Tui(session_opt) => {
            if let Some(session) = session_opt.as_mut()
                && !session.update(name, results)
            {
                let _ = session_opt.take();
            }
        }
        #[cfg(feature = "gui")]
        SweepObserver::Gui {
            sender,
            completed,
            total,
        } => {
            *completed += 1;
            if let Some(row) = results.last() {
                let _ = sender.send(gui::GuiSweepEvent::ModuleFinished {
                    completed: *completed,
                    total: *total,
                    result: row.clone(),
                });
            }
        }
    }
}

/// Encrypts `report_json` when `--encrypt-pubkey` or `--encrypt-key` is supplied.
fn seal_report_envelope(report_json: &str, args: &SweepArgs, quiet: bool) -> String {
    if let Some(ref pubkey_hex) = args.encrypt_pubkey {
        match core::crypto_envelope::encrypt_report_envelope_asymmetric_hex(report_json, pubkey_hex)
        {
            Ok(encrypted) => {
                if !quiet {
                    let mode = if encrypted.contains("\"version\": 4") {
                        "Hybrid X25519 + ML-KEM-1024 + AES-256-GCM (Quantum-Safe)"
                    } else {
                        "X25519-ChaCha20-HMAC-SHA256"
                    };
                    eprintln!("\n[*] Report sealed with {mode} envelope encryption.");
                }
                encrypted
            }
            Err(e) => {
                eprintln!("\n[!] Failed to seal report with recipient public key: {e}");
                report_json.to_string()
            }
        }
    } else if let Some(ref key) = args.encrypt_key {
        let encrypted =
            core::crypto_envelope::encrypt_report_envelope_pqc(report_json, key.as_bytes());
        if !quiet {
            eprintln!(
                "\n[*] Report sealed with Quantum-Safe Hybrid ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM envelope."
            );
        }
        encrypted
    } else {
        report_json.to_string()
    }
}

/// Executes all 18 Linux scouts (plus optional `--hive` / `--evtx` dead-box scouts).
#[cfg(target_os = "linux")]
fn execute_linux_modules(
    args: &SweepArgs,
    observer: &mut SweepObserver<'_>,
    scan_results: &mut Vec<ModuleResult>,
) -> Vec<crate::core::exporter::CarvedSpecimen> {
    if let Some(path) = &args.allowlist
        && let Err(err) = crate::core::Whitelist::install_from_path(std::path::Path::new(path))
    {
        eprintln!("Allowlist file was not loaded: {}", err);
    }

    run_observed_module(
        observer,
        scan_results,
        "Capability Scout",
        linux_sweep_weight("Capability Scout"),
        linux_host::scan_capabilities,
    );
    run_observed_module(
        observer,
        scan_results,
        "Map Scout",
        linux_sweep_weight("Map Scout"),
        linux_host::scan_maps,
    );
    run_observed_module(
        observer,
        scan_results,
        "Parent Scout",
        linux_sweep_weight("Parent Scout"),
        linux_host::scan_parents,
    );
    run_observed_module(
        observer,
        scan_results,
        "Socket Scout",
        linux_sweep_weight("Socket Scout"),
        linux_host::scan_sockets,
    );
    run_observed_module(
        observer,
        scan_results,
        "Module Scout",
        linux_sweep_weight("Module Scout"),
        linux_host::scan_modules,
    );
    run_observed_module(
        observer,
        scan_results,
        "Preload Scout",
        linux_sweep_weight("Preload Scout"),
        linux_host::scan_preload,
    );
    run_observed_module(
        observer,
        scan_results,
        "Cron Scout",
        linux_sweep_weight("Cron Scout"),
        linux_host::scan_cron,
    );
    run_observed_module(
        observer,
        scan_results,
        "Login Scout",
        linux_sweep_weight("Login Scout"),
        linux_host::scan_login,
    );
    run_observed_module(
        observer,
        scan_results,
        "Unit Scout",
        linux_sweep_weight("Unit Scout"),
        linux_host::scan_units,
    );
    run_observed_module(
        observer,
        scan_results,
        "Memfd Hunter",
        linux_sweep_weight("Memfd Hunter"),
        linux_host::scan_memfd,
    );
    run_observed_module(
        observer,
        scan_results,
        "eBPF Auditor",
        linux_sweep_weight("eBPF Auditor"),
        linux_host::scan_ebpf,
    );
    run_observed_module(
        observer,
        scan_results,
        "PAM Scout",
        linux_sweep_weight("PAM Scout"),
        linux_host::scan_pam,
    );
    run_observed_module(
        observer,
        scan_results,
        "Breakout Scout",
        linux_sweep_weight("Breakout Scout"),
        linux_host::scan_breakout,
    );
    run_observed_module(
        observer,
        scan_results,
        "Packet Scout",
        linux_sweep_weight("Packet Scout"),
        linux_host::scan_packet,
    );
    run_observed_module(
        observer,
        scan_results,
        "Audit Auditor",
        linux_sweep_weight("Audit Auditor"),
        linux_host::scan_auditd,
    );
    run_observed_module(
        observer,
        scan_results,
        "Relocation Scout",
        linux_sweep_weight("Relocation Scout"),
        linux_host::scan_relocations,
    );
    run_observed_module(
        observer,
        scan_results,
        "Kmod Scout",
        linux_sweep_weight("Kmod Scout"),
        linux_host::scan_kmod,
    );

    if args.hive.is_some() {
        run_observed_module(
            observer,
            scan_results,
            "Registry Scout",
            sweep_weight("Registry Scout"),
            {
                let hive = args.hive.clone();
                let follow = args.follow.clone();
                move || persistence::RegistryScout::scan_with(hive.as_deref(), &follow)
            },
        );
    }
    if args.evtx.is_some() {
        run_observed_module(
            observer,
            scan_results,
            "Event Gap Detector",
            sweep_weight("Event Gap Detector"),
            {
                let evtx = args.evtx.clone();
                let follow = args.follow.clone();
                move || compliance::EventGapDetector::scan_with(evtx.as_deref(), &follow)
            },
        );
    }
    run_observed_module(
        observer,
        scan_results,
        "Quantum Scout",
        linux_sweep_weight("Quantum Scout"),
        linux_host::scan_quantum,
    );

    linux_host::carve_memfd_specimens()
}

/// Same Linux sweep as [`run_linux_sweep`], with the switches already parsed.
#[cfg(target_os = "linux")]
fn run_linux_sweep_from(args: SweepArgs) -> i32 {
    let mode = resolve_launch_mode(
        &args,
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
        false,
        false,
    );
    let is_tui = mode == LaunchMode::Tui;
    if !is_tui && !args.quiet && !PrivilegeGate::is_elevated() {
        eprintln!(
            "PrivilegeGate: not root. Unreadable process files are errors, not a clean host."
        );
    }

    let deadbox_count = usize::from(args.hive.is_some()) + usize::from(args.evtx.is_some());
    let total_modules = LINUX_SWEEP_MODULES.len() + deadbox_count;
    let guard = TerminalGuard::new(args.quiet || is_tui, args.verbose, args.color.as_deref());
    let ui = OutriderUI::new_with_guard(total_modules as u64, guard);

    let mut live_tui = if is_tui {
        let info = core::exporter::host_info();
        tui::LiveTuiSession::enter(info.hostname, info.os_version, total_modules).ok()
    } else {
        None
    };

    if live_tui.is_none() {
        ui.start_announcement();
    }

    let start_time = Instant::now();
    let mut scan_results: Vec<ModuleResult> = Vec::new();
    let stream_jsonl =
        args.stream.as_deref() == Some("jsonl") || args.format.as_deref() == Some("jsonl");

    let carved_specimens = if live_tui.is_some() {
        let mut observer = SweepObserver::Tui(&mut live_tui);
        execute_linux_modules(&args, &mut observer, &mut scan_results)
    } else {
        let mut observer = SweepObserver::Console(&ui, stream_jsonl);
        execute_linux_modules(&args, &mut observer, &mut scan_results)
    };

    finish_sweep_internal(
        live_tui,
        &ui,
        start_time,
        scan_results,
        &args,
        carved_specimens,
    )
}

/// Executes all 29 Windows forensic scouts via the shared [`SweepObserver`].
#[allow(dead_code)]
fn execute_windows_modules(
    args: &SweepArgs,
    observer: &mut SweepObserver<'_>,
    scan_results: &mut Vec<ModuleResult>,
) -> Vec<crate::core::exporter::CarvedSpecimen> {
    #[cfg(windows)]
    if let Some(path) = &args.allowlist
        && let Err(err) = crate::core::Whitelist::install_from_path(std::path::Path::new(path))
    {
        eprintln!("Allowlist file was not loaded: {}", err);
    }

    run_observed_module(
        observer,
        scan_results,
        "Token Scout",
        sweep_weight("Token Scout"),
        identity::TokenScout::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "Credential Auditor",
        sweep_weight("Credential Auditor"),
        identity::CredentialAuditor::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "Syscall Auditor",
        sweep_weight("Syscall Auditor"),
        integrity::SyscallAuditor::audit_ntdll,
    );
    run_observed_module(
        observer,
        scan_results,
        "Driver Scout",
        sweep_weight("Driver Scout"),
        integrity::DriverScout::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "RWX Hunter",
        sweep_weight("RWX Hunter"),
        memory::RwxHunter::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "PEB Walker",
        sweep_weight("PEB Walker"),
        memory::PebWalker::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "Lineage Scout",
        sweep_weight("Lineage Scout"),
        memory::LineageScout::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "Ghost Hunter",
        sweep_weight("Ghost Hunter"),
        memory::GhostHunter::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "APC Hunter",
        sweep_weight("APC Hunter"),
        memory::ApcHunter::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "Socket Ghost",
        sweep_weight("Socket Ghost"),
        volatile::SocketGhost::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "DNS Interrogator",
        sweep_weight("DNS Interrogator"),
        volatile::DnsInterrogator::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "Pipe Audit",
        sweep_weight("Pipe Audit"),
        volatile::PipeAudit::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "Hijack Auditor",
        sweep_weight("Hijack Auditor"),
        persistence::HijackAuditor::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "WMI Whisperer",
        sweep_weight("WMI Whisperer"),
        persistence::WmiWhisperer::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "Task Triage",
        sweep_weight("Task Triage"),
        persistence::TaskTriage::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "BITS Phantom",
        sweep_weight("BITS Phantom"),
        persistence::BitsPhantom::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "Registry Scout",
        sweep_weight("Registry Scout"),
        {
            let hive = args.hive.clone();
            let follow = args.follow.clone();
            move || persistence::RegistryScout::scan_with(hive.as_deref(), &follow)
        },
    );
    run_observed_module(
        observer,
        scan_results,
        "Service Scout",
        sweep_weight("Service Scout"),
        persistence::ServiceScout::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "Event Gap Detector",
        sweep_weight("Event Gap Detector"),
        {
            let evtx = args.evtx.clone();
            let follow = args.follow.clone();
            move || compliance::EventGapDetector::scan_with(evtx.as_deref(), &follow)
        },
    );
    run_observed_module(
        observer,
        scan_results,
        "Policy Auditor",
        sweep_weight("Policy Auditor"),
        compliance::PolicyAuditor::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "Exclusion Auditor",
        sweep_weight("Exclusion Auditor"),
        compliance::ExclusionAuditor::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "Quantum Auditor",
        sweep_weight("Quantum Auditor"),
        compliance::QuantumAuditor::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "Patch Auditor",
        sweep_weight("Patch Auditor"),
        integrity::PatchAuditor::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "Foothold Scout",
        sweep_weight("Foothold Scout"),
        persistence::FootholdScout::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "Beacon Hunter",
        sweep_weight("Beacon Hunter"),
        volatile::BeaconHunter::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "Shadow Auditor",
        sweep_weight("Shadow Auditor"),
        compliance::ShadowAuditor::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "Trace Auditor",
        sweep_weight("Trace Auditor"),
        compliance::TraceAuditor::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "Time Stomp Finder",
        sweep_weight("Time Stomp Finder"),
        compliance::TimeStompFinder::scan,
    );
    run_observed_module(
        observer,
        scan_results,
        "Execution Scout",
        sweep_weight("Execution Scout"),
        {
            let hive = args.hive.clone();
            let follow = args.follow.clone();
            move || compliance::ExecutionScout::scan_with(hive.as_deref(), &follow)
        },
    );

    memory::payload_carver::carve_windows_specimens()
}

/// Observe-only sweep. This path does not restore or rewrite `ntdll`.
///
/// Compiled on every host so the module graph stays type-checked. `main`
/// calls it only on Windows.
#[allow(dead_code)]
fn run_sweep() -> i32 {
    let args = match <CliArgs as clap::Parser>::try_parse() {
        Ok(cli) => SweepArgs::from(cli),
        Err(err) => err.exit(),
    };
    run_sweep_from(args)
}

/// Same sweep as [`run_sweep`], with the operator switches already parsed.
///
/// Returns 1 when the host score is at least 70, and 0 otherwise. `main`
/// exits with that code on Windows. This function does not call `process::exit`.
fn run_sweep_from(args: SweepArgs) -> i32 {
    let mode = resolve_launch_mode(
        &args,
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
        false,
        false,
    );
    let is_tui = mode == LaunchMode::Tui;

    // Ensure the process is running with the necessary administrative privileges.
    PrivilegeGate::enforce_with_quiet(args.quiet || is_tui);

    // One slot per module that actually runs. The unhooker is not one of them.
    let guard = TerminalGuard::new(args.quiet || is_tui, args.verbose, args.color.as_deref());
    let ui = OutriderUI::new_with_guard(SWEEP_MODULES.len() as u64, guard);

    let mut live_tui = if is_tui {
        let info = core::exporter::host_info();
        tui::LiveTuiSession::enter(info.hostname, info.os_version, SWEEP_MODULES.len()).ok()
    } else {
        None
    };

    if live_tui.is_none() {
        ui.start_announcement();
    }

    let start_time = Instant::now();
    let mut scan_results: Vec<ModuleResult> = Vec::new();
    let stream_jsonl =
        args.stream.as_deref() == Some("jsonl") || args.format.as_deref() == Some("jsonl");

    let carved_specimens = std::thread::scope(|s| {
        std::thread::Builder::new()
            .name("outrider-sweep".into())
            .stack_size(8 * 1024 * 1024)
            .spawn_scoped(s, || {
                if live_tui.is_some() {
                    let mut observer = SweepObserver::Tui(&mut live_tui);
                    execute_windows_modules(&args, &mut observer, &mut scan_results)
                } else {
                    let mut observer = SweepObserver::Console(&ui, stream_jsonl);
                    execute_windows_modules(&args, &mut observer, &mut scan_results)
                }
            })
            .expect("failed to spawn outrider-sweep thread")
            .join()
            .unwrap_or_default()
    });

    finish_sweep_internal(
        live_tui,
        &ui,
        start_time,
        scan_results,
        &args,
        carved_specimens,
    )
}

/// Scores the rows, prints the dashboard, and writes only the paths the operator named.
#[allow(dead_code)]
fn finish_sweep(
    ui: &OutriderUI,
    start_time: Instant,
    scan_results: Vec<ModuleResult>,
    args: &SweepArgs,
) -> i32 {
    finish_sweep_internal(None, ui, start_time, scan_results, args, Vec::new())
}

fn finish_sweep_internal(
    mut live_tui: Option<tui::LiveTuiSession>,
    ui: &OutriderUI,
    start_time: Instant,
    scan_results: Vec<ModuleResult>,
    args: &SweepArgs,
    carved_specimens: Vec<crate::core::exporter::CarvedSpecimen>,
) -> i32 {
    if live_tui.is_none() {
        ui.finish_scan();
    }

    let elapsed = start_time.elapsed();
    let final_score = VerdictEngine::calculate(&scan_results);
    let verdict = VerdictEngine::get_verdict(final_score);

    let is_jsonl_stream =
        args.stream.as_deref() == Some("jsonl") || args.format.as_deref() == Some("jsonl");

    let carved_count = carved_specimens.len();
    let final_report = ThreatExporter::generate_report_with_specimens(
        &verdict,
        final_score,
        scan_results.clone(),
        carved_specimens.clone(),
    );

    let quiet_meta = is_jsonl_stream || args.quiet || live_tui.is_some();
    let output_report = seal_report_envelope(&final_report, args, quiet_meta);

    if let Some(path) = &args.summary_path {
        match ThreatExporter::write_text_report(path, final_score, &scan_results) {
            Ok(()) => {
                if !quiet_meta {
                    eprintln!("\n[*] Artifact persisted to: {}", style(path).green());
                }
            }
            Err(e) => eprintln!("\n[!] Failed to persist text artifact: {}", style(e).red()),
        }
    }

    if let Some(path) = &args.json_path {
        match ThreatExporter::export_to_file(&output_report, path) {
            Ok(()) => {
                if !quiet_meta {
                    eprintln!("\n[*] JSON persisted to: {}", style(path).green());
                }
            }
            Err(e) => eprintln!("\n[!] Failed to persist JSON artifact: {}", style(e).red()),
        }
    }

    if let Some(session) = live_tui.take() {
        let info = core::exporter::host_info();
        let mut tui_state = tui::TuiState::new(
            scan_results.clone(),
            final_score,
            info.hostname,
            info.os_version,
            info.hypervisor
                .vendor
                .unwrap_or_else(|| "None (Bare Metal)".to_string()),
        );
        let pre_sealed = args.encrypt_key.is_some() || args.encrypt_pubkey.is_some();
        if pre_sealed {
            tui_state.export_payload = Some(output_report);
        }
        tui_state.carved_specimens = carved_specimens.clone();
        if let Some(ref json_path) = args.json_path {
            tui_state.default_export_path = json_path.clone();
            tui_state.status_message = Some(format!("Persisted -> {json_path}"));
        }
        let _ = session.run_dashboard(&mut tui_state);

        if !args.quiet {
            println!(
                "{} (Score: {}/100 | Elapsed: {:.2?})",
                VerdictEngine::host_banner(
                    final_score,
                    VerdictEngine::completed_count(&scan_results)
                ),
                final_score,
                elapsed
            );
        }
    } else if is_jsonl_stream {
        println!(
            "{}",
            ThreatExporter::format_sweep_summary(
                final_score,
                &verdict,
                scan_results.len(),
                elapsed.as_millis()
            )
        );
    } else {
        let wants_stdout_json = args.print_json || args.format.as_deref() == Some("json");
        let stdout_report = if wants_stdout_json
            && !args.include_raw_payloads
            && args.encrypt_pubkey.is_none()
            && args.encrypt_key.is_none()
            && !carved_specimens.is_empty()
        {
            ThreatExporter::generate_report_with_specimens(
                &verdict,
                final_score,
                scan_results.clone(),
                ThreatExporter::redact_specimens_for_stdout(&carved_specimens),
            )
        } else {
            output_report
        };

        match args.format.as_deref() {
            Some("markdown") | Some("md") => {
                print!(
                    "{}",
                    ThreatExporter::render_markdown_report(&verdict, final_score, &scan_results)
                );
            }
            Some("text") => {
                print!(
                    "{}",
                    ThreatExporter::render_text_report(final_score, &scan_results)
                );
            }
            Some("json") => {
                println!("{}", stdout_report);
            }
            _ => {
                ui.display_dashboard(final_score, &scan_results);
                println!("{}", VerdictEngine::get_action_plan(&verdict));

                if args.print_json {
                    println!("\n{}", style("TECHNICAL REPORT (JSON)").bold().dim());
                    println!(
                        "{}",
                        style("--------------------------------------------------").dim()
                    );
                    println!("{}", stdout_report);
                    println!(
                        "{}",
                        style("--------------------------------------------------").dim()
                    );
                } else if !args.quiet {
                    if carved_count > 0 && args.json_path.is_none() {
                        eprintln!(
                            "\n[*] Carved {} fileless specimen(s); Base64 payloads are omitted from console output (pass --json-path <PATH> to export).",
                            carved_count
                        );
                    } else if args.json_path.is_none() {
                        eprintln!(
                            "\n[*] Tip: pass --json-path <PATH> (or --print-json) to export full Schema 3 JSON."
                        );
                    }
                }
            }
        }

        if !args.quiet {
            eprintln!("\n[*] Sweep completed in {:.2?}", elapsed);
        }

        #[cfg(all(windows, feature = "gui"))]
        let allocated_console = ALLOCATED_CONSOLE.load(std::sync::atomic::Ordering::Relaxed);
        #[cfg(not(all(windows, feature = "gui")))]
        let allocated_console = false;

        if !args.no_wait
            && (!args.headless || allocated_console)
            && !args.quiet
            && std::io::stdin().is_terminal()
            && std::io::stdout().is_terminal()
        {
            ui.wait_for_operator();
        }
    }

    if args.strict_exit {
        match final_score {
            0..=30 => 0,
            31..=70 => 1,
            _ => 2,
        }
    } else {
        exit_code_for_score(final_score)
    }
}

/// 1 when the host score is in the high-risk band. Otherwise 0.
fn exit_code_for_score(final_score: u8) -> i32 {
    if final_score >= 70 { 1 } else { 0 }
}

/// Stores one module row. A failed or unsupported module does not keep a threat score.
fn record(
    results: &mut Vec<ModuleResult>,
    name: &str,
    weight: f32,
    scan: (String, u8, ModuleStatus),
) {
    let (message, score, status) = scan;
    results.push(ModuleResult::from_scan(
        name, weight, message, score, status,
    ));
}

/// `--allowlist`, `--no-wait`, `--summary-path`, `--json-path`, `--print-json`,
/// `--hive`, `--evtx`, `--encrypt-key`, and repeatable `--follow`.
///
/// Each path flag accepts `--flag value` and `--flag=value`. A missing or
/// empty path is ignored. Any other token is ignored. There is no `--help`.
#[cfg(test)]
fn parse_sweep_args<I, S>(args: I) -> SweepArgs
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut parsed = SweepArgs::default();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let arg = arg.as_ref();
        if let Some(path) = arg.strip_prefix("--allowlist=") {
            if !path.is_empty() {
                parsed.allowlist = Some(path.to_string());
            }
            continue;
        }
        if let Some(path) = arg.strip_prefix("--summary-path=") {
            if !path.is_empty() {
                parsed.summary_path = Some(path.to_string());
            }
            continue;
        }
        if let Some(path) = arg.strip_prefix("--json-path=") {
            if !path.is_empty() {
                parsed.json_path = Some(path.to_string());
            }
            continue;
        }
        if let Some(path) = arg.strip_prefix("--hive=") {
            if !path.is_empty() {
                parsed.hive = Some(path.to_string());
            }
            continue;
        }
        if let Some(path) = arg.strip_prefix("--evtx=") {
            if !path.is_empty() {
                parsed.evtx = Some(path.to_string());
            }
            continue;
        }
        if let Some(path) = arg.strip_prefix("--follow=") {
            if !path.is_empty() {
                parsed.follow.push(path.to_string());
            }
            continue;
        }
        if let Some(key) = arg.strip_prefix("--encrypt-key=") {
            if !key.is_empty() {
                parsed.encrypt_key = Some(key.to_string());
            }
            continue;
        }
        if let Some(pubkey) = arg.strip_prefix("--encrypt-pubkey=") {
            if !pubkey.is_empty() {
                parsed.encrypt_pubkey = Some(pubkey.to_string());
            }
            continue;
        }
        if let Some(fmt) = arg.strip_prefix("--format=") {
            if !fmt.is_empty() {
                parsed.format = Some(fmt.to_string());
            }
            continue;
        }
        if let Some(col) = arg.strip_prefix("--color=") {
            if !col.is_empty() {
                parsed.color = Some(col.to_string());
            }
            continue;
        }
        if let Some(st) = arg.strip_prefix("--stream=") {
            if !st.is_empty() {
                parsed.stream = Some(st.to_string());
            }
            continue;
        }
        match arg {
            "--no-wait" => parsed.no_wait = true,
            "--print-json" => parsed.print_json = true,
            "--strict-exit" => parsed.strict_exit = true,
            "--tui" => parsed.tui = true,
            "--headless" | "--cli" => parsed.headless = true,
            "--gui" => parsed.gui = true,
            "--include-raw-payloads" => parsed.include_raw_payloads = true,
            "-q" | "--quiet" => parsed.quiet = true,
            "-v" | "--verbose" => parsed.verbose = true,
            "--format" => parsed.format = args.next().map(|value| value.as_ref().to_string()),
            "--color" => parsed.color = args.next().map(|value| value.as_ref().to_string()),
            "--stream" => parsed.stream = args.next().map(|value| value.as_ref().to_string()),
            "--allowlist" => parsed.allowlist = args.next().map(|value| value.as_ref().to_string()),
            "--hive" => parsed.hive = args.next().map(|value| value.as_ref().to_string()),
            "--evtx" => parsed.evtx = args.next().map(|value| value.as_ref().to_string()),
            "--follow" => {
                if let Some(path) = args.next() {
                    let path = path.as_ref();
                    if !path.is_empty() {
                        parsed.follow.push(path.to_string());
                    }
                }
            }
            "--summary-path" => {
                parsed.summary_path = args.next().map(|value| value.as_ref().to_string())
            }
            "--json-path" => parsed.json_path = args.next().map(|value| value.as_ref().to_string()),
            "--encrypt-key" => {
                parsed.encrypt_key = args.next().map(|value| value.as_ref().to_string())
            }
            "--encrypt-pubkey" => {
                parsed.encrypt_pubkey = args.next().map(|value| value.as_ref().to_string())
            }
            "--keygen-pqc" => parsed.keygen_pqc = true,
            _ => {}
        }
    }
    parsed
}

#[cfg(test)]
mod sweep_arg_tests {
    use super::{SweepArgs, parse_sweep_args, record};

    #[test]
    fn files_and_wait_are_opt_in() {
        let parsed = parse_sweep_args([
            "--no-wait",
            "--summary-path",
            "summary.txt",
            "--json-path=report.json",
            "--allowlist=extra.txt",
        ]);
        assert_eq!(
            parsed,
            SweepArgs {
                allowlist: Some("extra.txt".into()),
                no_wait: true,
                summary_path: Some("summary.txt".into()),
                json_path: Some("report.json".into()),
                print_json: false,
                hive: None,
                evtx: None,
                follow: Vec::new(),
                encrypt_key: None,
                ..SweepArgs::default()
            }
        );
    }

    #[test]
    fn encrypt_key_arg_is_parsed() {
        let parsed = parse_sweep_args(["--encrypt-key=secretpass", "--no-wait"]);
        assert_eq!(parsed.encrypt_key.as_deref(), Some("secretpass"));
        assert!(parsed.no_wait);

        let parsed2 = parse_sweep_args(["--encrypt-key", "secretpass2"]);
        assert_eq!(parsed2.encrypt_key.as_deref(), Some("secretpass2"));
    }

    #[test]
    fn encrypt_pubkey_arg_is_parsed() {
        let pubkey_val = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
        let parsed = parse_sweep_args(["--encrypt-pubkey", pubkey_val, "--no-wait"]);
        assert_eq!(parsed.encrypt_pubkey.as_deref(), Some(pubkey_val));
        assert!(parsed.no_wait);

        let parsed2 = parse_sweep_args([format!("--encrypt-pubkey={pubkey_val}")]);
        assert_eq!(parsed2.encrypt_pubkey.as_deref(), Some(pubkey_val));
    }

    #[test]
    fn print_json_is_separate_from_the_file_path() {
        let parsed = parse_sweep_args(["--json-path", "out.json", "--print-json"]);
        assert!(parsed.print_json);
        assert_eq!(parsed.json_path.as_deref(), Some("out.json"));
    }

    #[test]
    fn hive_and_evtx_stay_off_unless_named() {
        let parsed = parse_sweep_args([
            "--hive",
            r"C:\copy\SYSTEM",
            r"--evtx=C:\copy\Security.evtx",
            "--follow",
            r"C:\copy\SYSTEM",
        ]);
        assert_eq!(parsed.hive.as_deref(), Some(r"C:\copy\SYSTEM"));
        assert_eq!(parsed.evtx.as_deref(), Some(r"C:\copy\Security.evtx"));
        assert_eq!(parsed.follow, vec![r"C:\copy\SYSTEM"]);
        assert!(parsed.json_path.is_none());
    }

    #[test]
    fn the_default_sweep_writes_nothing_and_waits() {
        let parsed = parse_sweep_args(std::iter::empty::<&str>());
        assert_eq!(parsed, SweepArgs::default());
    }

    #[test]
    fn quiet_and_verbose_switches_are_parsed() {
        let parsed = parse_sweep_args(["-q", "-v", "--format=json", "--color=never"]);
        assert!(parsed.quiet);
        assert!(parsed.verbose);
        assert_eq!(parsed.format.as_deref(), Some("json"));
        assert_eq!(parsed.color.as_deref(), Some("never"));
    }

    #[test]
    fn stream_and_strict_exit_flags_are_parsed() {
        let parsed = parse_sweep_args(["--stream=jsonl", "--strict-exit", "--tui"]);
        assert_eq!(parsed.stream.as_deref(), Some("jsonl"));
        assert!(parsed.strict_exit);
        assert!(parsed.tui);

        let parsed2 = parse_sweep_args(["--stream", "jsonl"]);
        assert_eq!(parsed2.stream.as_deref(), Some("jsonl"));
    }

    #[test]
    fn clap_parser_matches_sweep_args() {
        use super::CliArgs;
        use clap::Parser;

        let cli = CliArgs::try_parse_from([
            "outrider",
            "--no-wait",
            "--quiet",
            "--format",
            "json",
            "--encrypt-key",
            "testpass",
            "--stream",
            "jsonl",
            "--strict-exit",
            "--tui",
        ])
        .expect("clap parse");
        let sweep = SweepArgs::from(cli);
        assert!(sweep.no_wait);
        assert!(sweep.quiet);
        assert_eq!(sweep.format.as_deref(), Some("json"));
        assert_eq!(sweep.encrypt_key.as_deref(), Some("testpass"));
        assert_eq!(sweep.stream.as_deref(), Some("jsonl"));
        assert!(sweep.strict_exit);
        assert!(sweep.tui);
    }

    #[test]
    fn strict_exit_code_bands_are_correct() {
        fn strict_eval(score: u8) -> i32 {
            match score {
                0..=30 => 0,
                31..=70 => 1,
                _ => 2,
            }
        }
        assert_eq!(strict_eval(0), 0);
        assert_eq!(strict_eval(30), 0);
        assert_eq!(strict_eval(31), 1);
        assert_eq!(strict_eval(70), 1);
        assert_eq!(strict_eval(71), 2);
        assert_eq!(strict_eval(100), 2);
    }

    #[test]
    fn clap_parser_displays_help_without_error() {
        use super::CliArgs;
        use clap::Parser;

        let err = CliArgs::try_parse_from(["outrider", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
    }

    #[test]
    fn record_keeps_an_ok_score_and_drops_an_error_score() {
        use crate::core::{ModuleResult, ModuleStatus};

        let mut results: Vec<ModuleResult> = Vec::new();
        record(
            &mut results,
            "Ran",
            0.5,
            ("Quiet".into(), 40, ModuleStatus::Ok),
        );
        record(
            &mut results,
            "Blind",
            0.9,
            ("Failed".into(), 100, ModuleStatus::Error),
        );
        assert_eq!(results[0].score, 40);
        assert_eq!(results[0].status, ModuleStatus::Ok);
        assert_eq!(results[1].score, 0);
        assert_eq!(results[1].status, ModuleStatus::Error);
        assert_eq!(results[1].message, "Failed");
    }

    #[test]
    fn launch_mode_auto_detects_gui_tui_and_headless_like_cortex() {
        use super::{LaunchMode, resolve_launch_mode};

        let def = SweepArgs::default();
        // Interactive terminal without GUI feature -> auto-TUI
        assert_eq!(
            resolve_launch_mode(&def, true, true, false, false),
            LaunchMode::Tui
        );
        // Piped / non-TTY -> auto-Headless
        assert_eq!(
            resolve_launch_mode(&def, false, false, false, false),
            LaunchMode::Headless
        );
        assert_eq!(
            resolve_launch_mode(&def, true, false, false, false),
            LaunchMode::Headless
        );

        // GUI feature compiled + display available -> GUI on bare launch
        assert_eq!(
            resolve_launch_mode(&def, true, true, true, true),
            LaunchMode::Gui
        );
        // GUI feature compiled without display (e.g., SSH/headless) -> TUI if TTY, else Headless
        assert_eq!(
            resolve_launch_mode(&def, true, true, true, false),
            LaunchMode::Tui
        );
        assert_eq!(
            resolve_launch_mode(&def, false, false, true, false),
            LaunchMode::Headless
        );

        // Explicit overrides
        let headless = SweepArgs {
            headless: true,
            tui: true,
            gui: true,
            ..SweepArgs::default()
        };
        assert_eq!(
            resolve_launch_mode(&headless, true, true, true, true),
            LaunchMode::Headless
        );

        let explicit_tui = parse_sweep_args(["--tui"]);
        assert_eq!(
            resolve_launch_mode(&explicit_tui, true, true, true, true),
            LaunchMode::Tui
        );
        assert_eq!(
            resolve_launch_mode(&explicit_tui, false, false, true, true),
            LaunchMode::Headless
        );

        let explicit_cli = parse_sweep_args(["--cli"]);
        assert_eq!(
            resolve_launch_mode(&explicit_cli, true, true, true, true),
            LaunchMode::Headless
        );
    }

    #[test]
    fn clap_parses_cli_alias_headless_gui_and_raw_payload_flag() {
        use super::CliArgs;
        use clap::Parser;

        let cli_alias = CliArgs::try_parse_from(["outrider", "--cli"]).expect("parse --cli");
        assert!(cli_alias.headless);
        assert!(!cli_alias.tui);

        let headless = CliArgs::try_parse_from([
            "outrider",
            "--headless",
            "--print-json",
            "--include-raw-payloads",
        ])
        .expect("parse headless flags");
        assert!(headless.headless);
        assert!(headless.print_json);
        assert!(headless.include_raw_payloads);

        let gui = CliArgs::try_parse_from(["outrider", "--gui"]).expect("parse --gui");
        assert!(gui.gui);
    }

    #[test]
    fn stdout_specimen_redaction_strips_base64_blob_while_preserving_hashes() {
        use crate::core::ThreatExporter;
        use crate::core::exporter::CarvedSpecimen;

        let zero_blob_b64 = "A".repeat(4096);
        let specimen = CarvedSpecimen {
            pid: 4242,
            source: "/proc/4242/mem@0x7f0000".into(),
            target: "/memfd:stage2 (deleted)".into(),
            sha256: "0123abcd".into(),
            size_bytes: 3072,
            elf_class: "ELF64".into(),
            elf_type: "ET_EXEC".into(),
            elf_machine: "x86_64".into(),
            entry_point: 0x401000,
            header_hex: "7f454c46".into(),
            content_b64: zero_blob_b64.clone(),
        };

        let redacted = ThreatExporter::redact_specimens_for_stdout(std::slice::from_ref(&specimen));
        assert_eq!(redacted.len(), 1);
        assert_eq!(redacted[0].sha256, specimen.sha256);
        assert_eq!(redacted[0].size_bytes, specimen.size_bytes);
        assert_eq!(redacted[0].header_hex, specimen.header_hex);
        assert!(!redacted[0].content_b64.contains("AAAAAAAAAAAAAAAA"));
        assert!(
            redacted[0]
                .content_b64
                .contains("omitted 3072 bytes from stdout")
        );
    }
}

/// Linux arms of the collectors. These tests are not compiled on Windows, so
/// `cargo test` there cannot open a live hive or rewrite `ntdll`.
#[cfg(all(test, not(windows)))]
mod linux_stub_tests {
    use crate::compliance::{
        EventGapDetector, ExclusionAuditor, ExecutionScout, PolicyAuditor, TimeStompFinder,
    };
    use crate::core::ModuleStatus;
    use crate::identity::TokenScout;
    use crate::integrity::{DriverScout, PatchAuditor, SyscallAuditor, Unhooker};
    use crate::memory::{ApcHunter, GhostHunter, LineageScout, PebWalker, RwxHunter};
    use crate::persistence::{
        BitsPhantom, FootholdScout, HijackAuditor, RegistryScout, ServiceScout, TaskTriage,
        WmiWhisperer,
    };
    use crate::volatile::{BeaconHunter, DnsInterrogator, PipeAudit, SocketGhost};

    fn assert_unsupported(scan: (String, u8, ModuleStatus)) {
        let (message, score, status) = scan;
        assert_eq!(score, 0);
        assert_eq!(status, ModuleStatus::Unsupported);
        assert!(message.contains("not supported"));
    }

    #[test]
    fn collectors_refuse_a_non_windows_host() {
        assert_unsupported(PolicyAuditor::scan());
        assert_unsupported(ExclusionAuditor::scan());
        assert_unsupported(EventGapDetector::scan());
        assert_unsupported(EventGapDetector::scan_with(None, &[]));
        assert_unsupported(ExecutionScout::scan_with(None, &[]));
        assert_unsupported(TimeStompFinder::scan());
        assert_unsupported(RegistryScout::scan());
        assert_unsupported(RegistryScout::scan_with(None, &[]));
        assert_unsupported(BitsPhantom::scan());
        assert_unsupported(HijackAuditor::scan());
        assert_unsupported(ServiceScout::scan());
        assert_unsupported(TaskTriage::scan());
        assert_unsupported(WmiWhisperer::scan());
        assert_unsupported(DriverScout::scan());
        assert_unsupported(PatchAuditor::scan());
        assert_unsupported(FootholdScout::scan());
        assert_unsupported(BeaconHunter::scan());
        assert_unsupported(SyscallAuditor::audit_ntdll());
        assert_unsupported(TokenScout::scan());
        assert_unsupported(LineageScout::scan());
        assert_unsupported(ApcHunter::scan());
        assert_unsupported(GhostHunter::scan());
        assert_unsupported(PebWalker::scan());
        assert_unsupported(RwxHunter::scan());
        assert_unsupported(DnsInterrogator::scan());
        assert_unsupported(PipeAudit::scan());
        assert_unsupported(SocketGhost::scan());

        let (message, score) = Unhooker::restore_ntdll();
        assert_eq!(score, 0);
        assert!(message.contains("not supported"));
    }

    #[test]
    fn the_sweep_returns_zero_and_writes_only_named_files() {
        use super::{SweepArgs, exit_code_for_score, run_sweep_from};

        assert_eq!(exit_code_for_score(69), 0);
        assert_eq!(exit_code_for_score(70), 1);

        let quiet = run_sweep_from(SweepArgs {
            no_wait: true,
            ..SweepArgs::default()
        });
        assert_eq!(quiet, 0);

        let dir = tempfile::tempdir().expect("tempdir");
        let summary = dir.path().join("summary.txt");
        let json = dir.path().join("report.json");
        let wrote = run_sweep_from(SweepArgs {
            no_wait: true,
            summary_path: Some(summary.to_string_lossy().into_owned()),
            json_path: Some(json.to_string_lossy().into_owned()),
            print_json: false,
            ..SweepArgs::default()
        });
        assert_eq!(wrote, 0);
        let text = std::fs::read_to_string(&summary).expect("summary");
        assert!(text.contains("UNSUPPORTED"));
        assert!(text.contains("Token Scout"));
        let body = std::fs::read_to_string(&json).expect("json");
        assert!(body.contains("\"schema_version\": 3"));
        #[cfg(target_os = "linux")]
        assert!(body.contains("\"host_kind\": \"linux\""));

        let blocked = run_sweep_from(SweepArgs {
            no_wait: true,
            summary_path: Some(dir.path().to_string_lossy().into_owned()),
            json_path: Some(dir.path().to_string_lossy().into_owned()),
            print_json: true,
            ..SweepArgs::default()
        });
        assert_eq!(blocked, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_linux_sweep_execution_modes() {
        use super::{SweepArgs, run_linux_sweep_from};

        let dir = tempfile::tempdir().expect("tempdir");
        let summary = dir.path().join("linux_summary.txt");
        let json = dir.path().join("linux_report.json");
        let markdown = dir.path().join("linux_report.md");
        let vault = dir.path().join("linux_vault.bin");

        // 1. Standard execution with files
        let code = run_linux_sweep_from(SweepArgs {
            no_wait: true,
            quiet: true,
            summary_path: Some(summary.to_string_lossy().into_owned()),
            json_path: Some(json.to_string_lossy().into_owned()),
            ..SweepArgs::default()
        });
        assert_eq!(code, 0);
        assert!(summary.exists());
        assert!(json.exists());

        // 2. Streaming and markdown format
        let code_stream = run_linux_sweep_from(SweepArgs {
            no_wait: true,
            quiet: true,
            stream: Some("jsonl".into()),
            format: Some("markdown".into()),
            json_path: Some(markdown.to_string_lossy().into_owned()),
            ..SweepArgs::default()
        });
        assert_eq!(code_stream, 0);
        assert!(markdown.exists());

        // 3. Encrypted vault export (symmetric)
        let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let code_enc = run_linux_sweep_from(SweepArgs {
            no_wait: true,
            quiet: true,
            encrypt_key: Some(key_hex.into()),
            json_path: Some(vault.to_string_lossy().into_owned()),
            ..SweepArgs::default()
        });
        assert_eq!(code_enc, 0);
        assert!(vault.exists());

        // 4. Encrypted vault export (ephemeral asymmetric X25519)
        let pubkey_hex = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
        let asym_vault = dir.path().join("linux_asym_vault.bin");
        let code_asym = run_linux_sweep_from(SweepArgs {
            no_wait: true,
            quiet: true,
            encrypt_pubkey: Some(pubkey_hex.into()),
            json_path: Some(asym_vault.to_string_lossy().into_owned()),
            ..SweepArgs::default()
        });
        assert_eq!(code_asym, 0);
        assert!(asym_vault.exists());
        let asym_content = std::fs::read_to_string(&asym_vault).expect("read asym vault");
        assert!(asym_content.contains("\"version\": 2"));
        assert!(asym_content.contains("\"cipher\": \"X25519-ChaCha20-HMAC-SHA256\""));

        // 5. Non-streamed markdown format + strict_exit + print_json
        let code_md = run_linux_sweep_from(SweepArgs {
            no_wait: true,
            quiet: true,
            strict_exit: true,
            print_json: true,
            format: Some("markdown".into()),
            ..SweepArgs::default()
        });
        assert!((0..=2).contains(&code_md));

        // 6. --decrypt round-trip for symmetric v1 vault
        let sym_dec_out = dir.path().join("sym_decrypted.json");
        let dec_sym_code = super::run_decrypt_command(&SweepArgs {
            decrypt: Some(vault.to_string_lossy().into_owned()),
            encrypt_key: Some(key_hex.into()),
            json_path: Some(sym_dec_out.to_string_lossy().into_owned()),
            quiet: true,
            ..SweepArgs::default()
        });
        assert_eq!(dec_sym_code, 0);
        let sym_plain = std::fs::read_to_string(&sym_dec_out).expect("sym plain");
        assert!(sym_plain.contains("\"host_kind\": \"linux\""));

        // 7. --decrypt round-trip for asymmetric v2 X25519 vault + error paths
        let privkey = [0x42u8; 32];
        let pubkey = crate::core::crypto_envelope::x25519_public_key(&privkey);
        let privkey_hex: String = privkey.iter().map(|b| format!("{b:02x}")).collect();
        let pubkey_hex_2: String = pubkey.iter().map(|b| format!("{b:02x}")).collect();
        let asym_vault_2 = dir.path().join("linux_asym_vault_2.bin");
        let code_asym_2 = run_linux_sweep_from(SweepArgs {
            no_wait: true,
            quiet: true,
            encrypt_pubkey: Some(pubkey_hex_2),
            json_path: Some(asym_vault_2.to_string_lossy().into_owned()),
            ..SweepArgs::default()
        });
        assert_eq!(code_asym_2, 0);
        let asym_dec_out = dir.path().join("asym_decrypted.json");
        let dec_asym_code = super::run_decrypt_command(&SweepArgs {
            decrypt: Some(asym_vault_2.to_string_lossy().into_owned()),
            privkey: Some(privkey_hex),
            json_path: Some(asym_dec_out.to_string_lossy().into_owned()),
            quiet: true,
            ..SweepArgs::default()
        });
        assert_eq!(dec_asym_code, 0);
        let asym_plain = std::fs::read_to_string(&asym_dec_out).expect("asym plain");
        assert!(asym_plain.contains("\"schema_version\": 3"));

        // Missing key returns exit 2; missing file returns exit 1
        assert_eq!(
            super::run_decrypt_command(&SweepArgs {
                decrypt: Some(vault.to_string_lossy().into_owned()),
                quiet: true,
                ..SweepArgs::default()
            }),
            2
        );
        assert_eq!(
            super::run_decrypt_command(&SweepArgs {
                decrypt: Some(
                    dir.path()
                        .join("missing.bin")
                        .to_string_lossy()
                        .into_owned()
                ),
                encrypt_key: Some(key_hex.into()),
                quiet: true,
                ..SweepArgs::default()
            }),
            1
        );

        // 8. --hive and --evtx dead-box scouts wired into Linux sweep
        let bogus_hive = dir.path().join("nonexistent.hive");
        let bogus_evtx = dir.path().join("nonexistent.evtx");
        let deadbox_report = dir.path().join("deadbox_report.json");
        let code_deadbox = run_linux_sweep_from(SweepArgs {
            no_wait: true,
            quiet: true,
            hive: Some(bogus_hive.to_string_lossy().into_owned()),
            evtx: Some(bogus_evtx.to_string_lossy().into_owned()),
            json_path: Some(deadbox_report.to_string_lossy().into_owned()),
            ..SweepArgs::default()
        });
        assert!((0..=1).contains(&code_deadbox));
        let deadbox_json = std::fs::read_to_string(&deadbox_report).expect("deadbox report");
        assert!(deadbox_json.contains("Registry Scout"));
        assert!(deadbox_json.contains("Event Gap Detector"));

        // 9. Unknown CLI flag rejects instead of silently running a sweep
        assert!(
            <super::CliArgs as clap::Parser>::try_parse_from(["outrider", "--nonexistent-flag"])
                .is_err()
        );

        // 10. Quantum-Safe Hybrid PQC keygen + v4 seal + --decrypt round-trip
        assert_eq!(super::run_keygen_pqc_command(), 0);
        let (pqc_priv, pqc_pub) = crate::core::crypto_envelope::generate_hybrid_pqc_keypair();
        let pqc_vault = dir.path().join("linux_pqc_v4_vault.dat");
        let code_pqc = run_linux_sweep_from(SweepArgs {
            no_wait: true,
            quiet: true,
            encrypt_pubkey: Some(pqc_pub),
            json_path: Some(pqc_vault.to_string_lossy().into_owned()),
            ..SweepArgs::default()
        });
        assert_eq!(code_pqc, 0);
        let pqc_raw = std::fs::read_to_string(&pqc_vault).expect("read v4 vault");
        assert!(pqc_raw.contains("\"version\": 4"));
        let pqc_dec_out = dir.path().join("pqc_decrypted.json");
        assert_eq!(
            super::run_decrypt_command(&SweepArgs {
                decrypt: Some(pqc_vault.to_string_lossy().into_owned()),
                privkey: Some(pqc_priv),
                json_path: Some(pqc_dec_out.to_string_lossy().into_owned()),
                quiet: true,
                ..SweepArgs::default()
            }),
            0
        );
        let pqc_plain = std::fs::read_to_string(&pqc_dec_out).expect("pqc plain");
        assert!(pqc_plain.contains("\"host_kind\": \"linux\""));
    }
}

/// `refuse_before_sweep` calls `process::exit`. The child is the only
/// place that call is safe. `run_sweep` is not forked: without `--no-wait` on
/// the process arguments it blocks in `wait_for_operator`.
#[cfg(all(test, unix))]
mod exit_fork_tests {
    #[cfg(not(target_os = "linux"))]
    use super::refuse_before_sweep;
    use super::{HostKind, host_kind};

    #[test]
    fn this_build_names_its_host() {
        #[cfg(target_os = "linux")]
        assert_eq!(host_kind(), HostKind::Linux);
        #[cfg(not(any(windows, target_os = "linux")))]
        assert_eq!(host_kind(), HostKind::Other);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn a_non_windows_host_exits_before_a_verdict() {
        unsafe extern "C" {
            fn fork() -> i32;
            fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
            fn kill(pid: i32, sig: i32) -> i32;
        }
        const WNOHANG: i32 = 1;
        unsafe {
            let pid = fork();
            assert!(pid >= 0, "fork");
            if pid == 0 {
                refuse_before_sweep();
            }
            let started = std::time::Instant::now();
            let mut status = 0;
            loop {
                if waitpid(pid, &mut status, WNOHANG) == pid {
                    break;
                }
                if started.elapsed() > std::time::Duration::from_secs(5) {
                    let _ = kill(pid, 9);
                    panic!("refuse_before_sweep did not exit");
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            assert_eq!(status & 0x7f, 0, "child did not exit normally");
            assert_eq!((status >> 8) & 0xff, 2);
        }
    }
}
