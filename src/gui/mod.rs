//! Optional Native Desktop Cockpit (`--features gui`) built with `eframe` / `egui`.
//!
//! Mirrors Cortex's resilient GUI architecture: manual HITL Go/No-Go Ready screen,
//! off-thread sweep orchestration via channels, TUI-parity `OPERATOR CONTROLS`
//! with full keyboard navigation (`↑`/`↓`, `j`/`k`, `a`, `h`, `t`, `/`, `e`, `r`),
//! vector-adapted `outrider-logo.svg` branding, and automatic graphics-error fallback.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use eframe::egui;
use zeroize::Zeroize;

use crate::core::crypto_envelope::{
    decrypt_report_envelope, decrypt_report_envelope_asymmetric_hex,
    encrypt_report_envelope_asymmetric_hex, encrypt_report_envelope_pqc,
};
use crate::core::exporter::{CarvedSpecimen, ThreatReport, host_info};
use crate::core::{ModuleResult, ThreatExporter, VerdictEngine};
use crate::tui::hex_view::hexdump_for_finding;
use crate::tui::timeline::synthesize_timeline;

/// Live progress update streamed from the background sweep thread.
#[derive(Debug, Clone)]
pub enum GuiSweepEvent {
    ModuleStarted {
        completed: usize,
        total: usize,
        name: String,
    },
    ModuleFinished {
        completed: usize,
        total: usize,
        result: ModuleResult,
    },
    Completed {
        elapsed: Duration,
        results: Vec<ModuleResult>,
        carved_specimens: Vec<CarvedSpecimen>,
        score: u8,
        action_plan: String,
        sealed_report: String,
    },
}

/// Active tab inside the right-hand forensic inspector pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InspectorTab {
    Evidence,
    HexView,
    Timeline,
    Quantum,
    SpecimensAndExport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuiPhase {
    Ready,
    Scanning,
    Dashboard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActivePane {
    Modules,
    Inspector,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExportVaultTarget {
    JsonVault,
    MarkdownVault,
}

/// Shared launch callback type that runs a full sweep and streams [`GuiSweepEvent`]s.
pub type SweepSpawner = Box<dyn Fn(mpsc::Sender<GuiSweepEvent>) + Send + Sync>;

/// Launches the `eframe` GUI cockpit. Returns `Err(reason)` if window/OpenGL creation fails
/// so the caller can decide whether to fall back to TUI / headless mode.
pub fn run_gui(
    is_elevated: bool,
    total_modules: usize,
    default_json_path: Option<String>,
    pre_sealed: bool,
    spawner: SweepSpawner,
) -> Result<(), String> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1240.0, 800.0])
            .with_min_inner_size([940.0, 640.0])
            .with_resizable(true)
            .with_icon(Arc::new(generate_app_icon())),
        ..Default::default()
    };

    let info = host_info();
    let app_host = info.hostname;
    let app_os = info.os_version;
    let app_hv = info
        .hypervisor
        .vendor
        .unwrap_or_else(|| "None (Bare Metal)".to_string());

    eframe::run_native(
        "OUTRIDER v1.0.0",
        options,
        Box::new(move |cc| {
            configure_dark_theme(&cc.egui_ctx);
            Ok(Box::new(OutriderGuiApp {
                host_name: app_host,
                os_version: app_os,
                hypervisor: app_hv,
                is_elevated,
                total_modules,
                phase: GuiPhase::Ready,
                spawner,
                rx: None,
                current_module: String::new(),
                completed_count: 0,
                elapsed: Duration::ZERO,
                started_at: None,
                results: Vec::new(),
                carved_specimens: Vec::new(),
                base_score: 0,
                effective_score: 0,
                action_plan: String::new(),
                sealed_report: String::new(),
                selected_index: 0,
                scroll_to_selected: false,
                active_pane: ActivePane::Modules,
                right_scroll_offset: 0.0,
                right_scroll_dirty: false,
                right_max_scroll: 0.0,
                right_scroll_end: false,
                filter: String::new(),
                focus_filter_requested: false,
                filter_input_id: None,
                staged_allowlist: HashSet::new(),
                active_tab: InspectorTab::Evidence,
                export_path: default_json_path.unwrap_or_else(|| {
                    format!(
                        "outrider_report_{}.json",
                        chrono::Utc::now().format("%Y%m%d_%H%M%S")
                    )
                }),
                export_input_id: None,
                pre_sealed,
                export_modal: None,
                passphrase_input: String::new(),
                recipient_pubkey_input: String::new(),
                use_recipient_pubkey: false,
                modal_input_id: None,
                modal_focus_requested: false,
                export_status: None,
                decrypt_modal_open: false,
                decrypt_vault_path: String::new(),
                decrypt_passphrase_input: String::new(),
                decrypt_privkey_input: String::new(),
                decrypt_use_privkey: false,
                decrypt_status: None,
                decrypt_preview_text: None,
                decrypt_input_id: None,
                decrypt_focus_requested: false,
            }))
        }),
    )
    .map_err(|e| e.to_string())
}

/// Matches graphics/display initialization errors that justify automatic TUI/headless fallback.
pub fn gui_error_is_graphics(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("opengl")
        || lower.contains("graphics")
        || lower.contains("egui_glow")
        || lower.contains("xnotsupported")
        || lower.contains("libraryopenerror")
        || lower.contains("display")
        || lower.contains("wayland")
        || lower.contains("winit")
}

struct OutriderGuiApp {
    host_name: String,
    os_version: String,
    hypervisor: String,
    is_elevated: bool,
    total_modules: usize,
    phase: GuiPhase,
    spawner: SweepSpawner,
    rx: Option<Receiver<GuiSweepEvent>>,
    current_module: String,
    completed_count: usize,
    elapsed: Duration,
    started_at: Option<Instant>,
    results: Vec<ModuleResult>,
    carved_specimens: Vec<CarvedSpecimen>,
    base_score: u8,
    effective_score: u8,
    action_plan: String,
    sealed_report: String,
    selected_index: usize,
    scroll_to_selected: bool,
    active_pane: ActivePane,
    right_scroll_offset: f32,
    right_scroll_dirty: bool,
    right_max_scroll: f32,
    right_scroll_end: bool,
    filter: String,
    focus_filter_requested: bool,
    filter_input_id: Option<egui::Id>,
    staged_allowlist: HashSet<String>,
    active_tab: InspectorTab,
    export_path: String,
    export_input_id: Option<egui::Id>,
    pre_sealed: bool,
    export_modal: Option<ExportVaultTarget>,
    passphrase_input: String,
    recipient_pubkey_input: String,
    use_recipient_pubkey: bool,
    modal_input_id: Option<egui::Id>,
    modal_focus_requested: bool,
    export_status: Option<(bool, String)>,
    decrypt_modal_open: bool,
    decrypt_vault_path: String,
    decrypt_passphrase_input: String,
    decrypt_privkey_input: String,
    decrypt_use_privkey: bool,
    decrypt_status: Option<(bool, String)>,
    decrypt_preview_text: Option<String>,
    decrypt_input_id: Option<egui::Id>,
    decrypt_focus_requested: bool,
}

impl OutriderGuiApp {
    fn start_sweep(&mut self) {
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        self.phase = GuiPhase::Scanning;
        self.results.clear();
        self.carved_specimens.clear();
        self.staged_allowlist.clear();
        self.completed_count = 0;
        self.current_module = "Initializing...".to_string();
        self.started_at = Some(Instant::now());
        self.elapsed = Duration::ZERO;
        self.export_status = None;
        (self.spawner)(tx);
    }

    fn poll_events(&mut self) {
        let Some(ref rx) = self.rx else {
            return;
        };
        let mut finished = false;
        while let Ok(evt) = rx.try_recv() {
            match evt {
                GuiSweepEvent::ModuleStarted {
                    completed,
                    total,
                    name,
                } => {
                    self.completed_count = completed;
                    self.total_modules = total;
                    self.current_module = name;
                }
                GuiSweepEvent::ModuleFinished {
                    completed,
                    total,
                    result,
                } => {
                    self.completed_count = completed;
                    self.total_modules = total;
                    self.results.push(result);
                }
                GuiSweepEvent::Completed {
                    elapsed,
                    results,
                    carved_specimens,
                    score,
                    action_plan,
                    sealed_report,
                } => {
                    self.elapsed = elapsed;
                    self.results = results;
                    self.carved_specimens = carved_specimens;
                    self.base_score = score;
                    self.effective_score = score;
                    self.action_plan = action_plan;
                    self.sealed_report = sealed_report;
                    self.selected_index = 0;
                    self.scroll_to_selected = true;
                    self.phase = GuiPhase::Dashboard;
                    finished = true;
                }
            }
        }
        if finished {
            self.rx = None;
        }
    }

    fn recalculate_score(&mut self) {
        let modified: Vec<ModuleResult> = self
            .results
            .iter()
            .map(|r| {
                let mut cloned = r.clone();
                if self.staged_allowlist.contains(&r.name) {
                    cloned.score = 0;
                }
                cloned
            })
            .collect();
        self.effective_score = VerdictEngine::calculate(&modified);
    }

    fn filtered_indices(&self) -> Vec<usize> {
        if self.filter.trim().is_empty() {
            return (0..self.results.len()).collect();
        }
        let q = self.filter.to_ascii_lowercase();
        self.results
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                r.name.to_ascii_lowercase().contains(&q)
                    || r.message.to_ascii_lowercase().contains(&q)
                    || r.row_label().to_ascii_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }

    fn move_selection(&mut self, delta: isize) {
        let len = self.filtered_indices().len();
        if len == 0 {
            self.selected_index = 0;
            return;
        }
        let cur = self.selected_index.min(len - 1) as isize;
        let next = (cur + delta).rem_euclid(len as isize) as usize;
        self.selected_index = next;
        self.scroll_to_selected = true;
        self.right_scroll_offset = 0.0;
        self.right_scroll_dirty = true;
    }

    fn switch_tab(&mut self, tab: InspectorTab) {
        self.active_tab = tab;
        self.right_scroll_offset = 0.0;
        self.right_scroll_dirty = true;
    }

    fn toggle_selected_allowlist(&mut self) {
        let indices = self.filtered_indices();
        if let Some(&actual_idx) = indices.get(self.selected_index) {
            let name = self.results[actual_idx].name.clone();
            if self.staged_allowlist.contains(&name) {
                self.staged_allowlist.remove(&name);
            } else {
                self.staged_allowlist.insert(name);
            }
            self.recalculate_score();
        }
    }

    fn effective_results(&self) -> Vec<ModuleResult> {
        self.results
            .iter()
            .map(|r| {
                let mut cloned = r.clone();
                if self.staged_allowlist.contains(&r.name) {
                    cloned.score = 0;
                }
                cloned
            })
            .collect()
    }

    fn effective_json_payload(&self) -> String {
        let verdict = VerdictEngine::get_verdict(self.effective_score);
        ThreatExporter::generate_report_with_specimens(
            &verdict,
            self.effective_score,
            self.effective_results(),
            self.carved_specimens.clone(),
        )
    }

    fn effective_markdown_payload(&self) -> String {
        let verdict = VerdictEngine::get_verdict(self.effective_score);
        ThreatExporter::render_markdown_report(
            &verdict,
            self.effective_score,
            &self.effective_results(),
        )
    }

    fn vault_destination(&self, target: ExportVaultTarget) -> String {
        match target {
            ExportVaultTarget::JsonVault => {
                if self.export_path.ends_with(".dat") || self.export_path.ends_with(".bin") {
                    self.export_path.clone()
                } else {
                    format!("{}.dat", self.export_path)
                }
            }
            ExportVaultTarget::MarkdownVault => {
                let stem = self
                    .export_path
                    .trim_end_matches(".dat")
                    .trim_end_matches(".json");
                format!("{stem}.md.dat")
            }
        }
    }

    fn open_export_modal(&mut self, target: ExportVaultTarget) {
        self.passphrase_input.zeroize();
        self.export_modal = Some(target);
        self.modal_focus_requested = true;
    }

    fn save_json_export(&mut self) {
        if self.pre_sealed {
            match ThreatExporter::export_to_file(&self.sealed_report, &self.export_path) {
                Ok(()) => {
                    self.export_status = Some((
                        true,
                        format!("Saved pre-sealed vault -> {}", self.export_path),
                    ));
                }
                Err(e) => {
                    self.export_status = Some((false, format!("Write failed: {e}")));
                }
            }
        } else {
            self.open_export_modal(ExportVaultTarget::JsonVault);
        }
    }

    fn execute_pqc_export(&mut self, target: ExportVaultTarget) {
        let raw_payload = match target {
            ExportVaultTarget::JsonVault => self.effective_json_payload(),
            ExportVaultTarget::MarkdownVault => self.effective_markdown_payload(),
        };

        let sealed_res = if self.use_recipient_pubkey {
            let pubkey = self.recipient_pubkey_input.trim().to_string();
            if pubkey.is_empty() {
                Err("Public key or @path is required for asymmetric sealing.".to_string())
            } else {
                encrypt_report_envelope_asymmetric_hex(&raw_payload, &pubkey)
            }
        } else {
            let pass = self.passphrase_input.trim().to_string();
            if pass.is_empty() {
                Err(
                    "Passphrase is required for Quantum-Safe ML-KEM-1024 vault sealing."
                        .to_string(),
                )
            } else {
                Ok(encrypt_report_envelope_pqc(&raw_payload, pass.as_bytes()))
            }
        };

        self.passphrase_input.zeroize();
        self.export_modal = None;

        match sealed_res {
            Ok(envelope) => {
                let dest = self.vault_destination(target);
                match ThreatExporter::export_to_file(&envelope, &dest) {
                    Ok(()) => {
                        let suite = if self.use_recipient_pubkey {
                            if envelope.contains("\"version\": 4") {
                                "Hybrid X25519 + ML-KEM-1024"
                            } else {
                                "X25519"
                            }
                        } else {
                            "ML-KEM-1024 + AES-256-GCM"
                        };
                        self.export_status = Some((true, format!("Sealed [{suite}] -> {dest}")));
                    }
                    Err(e) => {
                        self.export_status = Some((false, format!("Write failed: {e}")));
                    }
                }
            }
            Err(e) => {
                self.export_status = Some((false, format!("Seal failed: {e}")));
            }
        }
    }

    fn open_decrypt_modal(&mut self) {
        self.decrypt_passphrase_input.zeroize();
        self.decrypt_privkey_input.zeroize();
        self.decrypt_status = None;
        self.decrypt_preview_text = None;
        self.decrypt_modal_open = true;
        self.decrypt_focus_requested = true;
    }

    fn close_decrypt_modal(&mut self) {
        self.decrypt_passphrase_input.zeroize();
        self.decrypt_privkey_input.zeroize();
        self.decrypt_modal_open = false;
    }

    fn decrypted_output_path(vault_path: &str, is_json: bool) -> String {
        let trimmed = vault_path.trim();
        let stem = trimmed
            .strip_suffix(".dat")
            .or_else(|| trimmed.strip_suffix(".bin"))
            .or_else(|| trimmed.strip_suffix(".vault"))
            .unwrap_or(trimmed);
        if is_json {
            let clean = stem.strip_suffix(".json").unwrap_or(stem);
            format!("{clean}.decrypted.json")
        } else {
            let clean = stem.strip_suffix(".md").unwrap_or(stem);
            format!("{clean}.decrypted.md")
        }
    }

    fn execute_decrypt_vault(&mut self, load_into_cockpit: bool) {
        let vault_path = self.decrypt_vault_path.trim().to_string();
        if vault_path.is_empty() {
            self.decrypt_status = Some((false, "Select or enter a vault file path.".to_string()));
            return;
        }
        let envelope_json = match std::fs::read_to_string(&vault_path) {
            Ok(content) => content,
            Err(e) => {
                self.decrypt_status = Some((false, format!("Failed to read '{vault_path}': {e}")));
                return;
            }
        };

        let result = if self.decrypt_use_privkey {
            let key = self.decrypt_privkey_input.trim().to_string();
            if key.is_empty() {
                Err("Private key (hex or @path) is required.".to_string())
            } else {
                decrypt_report_envelope_asymmetric_hex(&envelope_json, &key)
            }
        } else {
            let pass = self.decrypt_passphrase_input.trim().to_string();
            if pass.is_empty() {
                Err("Passphrase is required.".to_string())
            } else {
                decrypt_report_envelope(&envelope_json, pass.as_bytes())
            }
        };

        self.decrypt_passphrase_input.zeroize();
        self.decrypt_privkey_input.zeroize();

        match result {
            Ok(plaintext) => {
                if load_into_cockpit
                    && let Ok(report) = serde_json::from_str::<ThreatReport>(&plaintext)
                {
                    let verdict = VerdictEngine::get_verdict(report.threat_score);
                    self.host_name = report.host_info.hostname;
                    self.os_version = report.host_info.os_version;
                    self.hypervisor = report
                        .host_info
                        .hypervisor
                        .vendor
                        .unwrap_or_else(|| "None (Bare Metal)".to_string());
                    self.results = report.findings;
                    self.carved_specimens = report.carved_specimens;
                    self.base_score = report.threat_score;
                    self.effective_score = report.threat_score;
                    self.action_plan = VerdictEngine::get_action_plan(&verdict).to_string();
                    self.sealed_report = envelope_json;
                    self.staged_allowlist.clear();
                    self.selected_index = 0;
                    self.scroll_to_selected = true;
                    self.active_pane = ActivePane::Modules;
                    self.active_tab = InspectorTab::Evidence;
                    self.phase = GuiPhase::Dashboard;
                    self.decrypt_modal_open = false;
                    self.decrypt_preview_text = None;
                    self.export_status =
                        Some((true, format!("Loaded decrypted vault <- {vault_path}")));
                    return;
                }

                let is_json = serde_json::from_str::<serde_json::Value>(&plaintext).is_ok();
                let out_path = Self::decrypted_output_path(&vault_path, is_json);
                match ThreatExporter::export_to_file(&plaintext, &out_path) {
                    Ok(()) => {
                        self.decrypt_status = Some((true, format!("Decrypted -> {out_path}")));
                        self.decrypt_preview_text = Some(plaintext);
                    }
                    Err(e) => {
                        self.decrypt_status = Some((false, format!("Write failed: {e}")));
                    }
                }
            }
            Err(e) => {
                self.decrypt_status = Some((false, format!("Decryption failed: {e}")));
            }
        }
    }

    fn cockpit_focus_id() -> egui::Id {
        egui::Id::new("outrider_cockpit_focus")
    }

    fn is_editing_text(&self, ctx: &egui::Context) -> bool {
        if self.export_modal.is_some() || self.decrypt_modal_open {
            return true;
        }
        let focused = ctx.memory(|m| m.focused());
        focused.is_some()
            && (focused == self.filter_input_id
                || focused == self.export_input_id
                || focused == self.modal_input_id
                || focused == self.decrypt_input_id)
    }

    fn handle_keyboard_shortcuts(&mut self, ctx: &egui::Context) {
        if self.decrypt_modal_open {
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                self.close_decrypt_modal();
                ctx.memory_mut(|m| {
                    if let Some(id) = self.decrypt_input_id {
                        m.surrender_focus(id);
                    }
                    m.request_focus(Self::cockpit_focus_id());
                });
            } else if ctx.input(|i| i.key_pressed(egui::Key::Enter)) {
                self.execute_decrypt_vault(true);
                ctx.memory_mut(|m| {
                    if let Some(id) = self.decrypt_input_id {
                        m.surrender_focus(id);
                    }
                    m.request_focus(Self::cockpit_focus_id());
                });
            }
            return;
        }

        if self.phase == GuiPhase::Ready {
            if ctx.input(|i| i.key_pressed(egui::Key::D)) {
                self.open_decrypt_modal();
            } else if ctx
                .input(|i| i.key_pressed(egui::Key::Enter) || i.key_pressed(egui::Key::Space))
            {
                self.start_sweep();
            }
            return;
        }
        if self.phase != GuiPhase::Dashboard {
            return;
        }

        if let Some(target) = self.export_modal {
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                self.passphrase_input.zeroize();
                self.export_modal = None;
                ctx.memory_mut(|m| {
                    if let Some(id) = self.modal_input_id {
                        m.surrender_focus(id);
                    }
                    m.request_focus(Self::cockpit_focus_id());
                });
            } else if ctx.input(|i| i.key_pressed(egui::Key::Enter)) {
                self.execute_pqc_export(target);
                ctx.memory_mut(|m| {
                    if let Some(id) = self.modal_input_id {
                        m.surrender_focus(id);
                    }
                    m.request_focus(Self::cockpit_focus_id());
                });
            }
            return;
        }

        let editing_text = self.is_editing_text(ctx);

        // Capture Tab & navigation keys reliably regardless of Lock modifiers
        let tab_pressed = if !editing_text {
            ctx.input_mut(|i| {
                let had_tab = i.key_pressed(egui::Key::Tab);
                if had_tab {
                    i.events.retain(|ev| {
                        !matches!(
                            ev,
                            egui::Event::Key {
                                key: egui::Key::Tab,
                                ..
                            }
                        )
                    });
                }
                had_tab
            })
        } else {
            false
        };

        // Allow Esc even while typing in Filter or Export path inputs
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            if editing_text {
                ctx.memory_mut(|m| {
                    if let Some(id) = self.filter_input_id {
                        m.surrender_focus(id);
                    }
                    if let Some(id) = self.export_input_id {
                        m.surrender_focus(id);
                    }
                    m.request_focus(Self::cockpit_focus_id());
                });
            } else if self.active_pane == ActivePane::Inspector {
                self.active_pane = ActivePane::Modules;
            } else if self.active_tab != InspectorTab::Evidence {
                self.switch_tab(InspectorTab::Evidence);
            } else if !self.filter.is_empty() {
                self.filter.clear();
                self.selected_index = 0;
            }
            return;
        }

        if editing_text {
            return;
        }

        let (
            left,
            right,
            down,
            up,
            pg_down,
            pg_up,
            home,
            end,
            k_a,
            k_i,
            k_h,
            k_t,
            k_p,
            k_e,
            k_d,
            k_r,
            k_slash,
            k_g,
            k_1,
            k_2,
            k_3,
            k_4,
            k_5,
            shift,
        ) = ctx.input_mut(|i| {
            let down = i.key_pressed(egui::Key::ArrowDown) || i.key_pressed(egui::Key::J);
            let up = i.key_pressed(egui::Key::ArrowUp) || i.key_pressed(egui::Key::K);
            let left = i.key_pressed(egui::Key::ArrowLeft);
            let right = i.key_pressed(egui::Key::ArrowRight);
            let pg_down = i.key_pressed(egui::Key::PageDown);
            let pg_up = i.key_pressed(egui::Key::PageUp);
            if down || up || left || right || pg_down || pg_up {
                i.events.retain(|ev| {
                    !matches!(
                        ev,
                        egui::Event::Key {
                            key: egui::Key::ArrowDown
                                | egui::Key::ArrowUp
                                | egui::Key::ArrowLeft
                                | egui::Key::ArrowRight
                                | egui::Key::PageDown
                                | egui::Key::PageUp,
                            ..
                        }
                    )
                });
            }
            (
                left,
                right,
                down,
                up,
                pg_down,
                pg_up,
                i.key_pressed(egui::Key::Home),
                i.key_pressed(egui::Key::End),
                i.key_pressed(egui::Key::A),
                i.key_pressed(egui::Key::I),
                i.key_pressed(egui::Key::H),
                i.key_pressed(egui::Key::T),
                i.key_pressed(egui::Key::P),
                i.key_pressed(egui::Key::E),
                i.key_pressed(egui::Key::D),
                i.key_pressed(egui::Key::R),
                i.key_pressed(egui::Key::Slash),
                i.key_pressed(egui::Key::G),
                i.key_pressed(egui::Key::Num1),
                i.key_pressed(egui::Key::Num2),
                i.key_pressed(egui::Key::Num3),
                i.key_pressed(egui::Key::Num4),
                i.key_pressed(egui::Key::Num5),
                i.modifiers.shift,
            )
        });

        if left {
            self.active_pane = ActivePane::Modules;
        } else if right {
            self.active_pane = ActivePane::Inspector;
        } else if tab_pressed {
            self.active_pane = match self.active_pane {
                ActivePane::Modules => ActivePane::Inspector,
                ActivePane::Inspector => ActivePane::Modules,
            };
        } else if down || pg_down {
            let step = if pg_down { 240.0_f32 } else { 56.0_f32 };
            match self.active_pane {
                ActivePane::Modules => self.move_selection(if pg_down { 5 } else { 1 }),
                ActivePane::Inspector => {
                    self.right_scroll_offset = (self.right_scroll_offset + step).max(0.0);
                    self.right_scroll_dirty = true;
                }
            }
        } else if up || pg_up {
            let step = if pg_up { 240.0_f32 } else { 56.0_f32 };
            match self.active_pane {
                ActivePane::Modules => self.move_selection(if pg_up { -5 } else { -1 }),
                ActivePane::Inspector => {
                    self.right_scroll_offset = (self.right_scroll_offset - step).max(0.0);
                    self.right_scroll_dirty = true;
                }
            }
        } else if home || (k_g && !shift) {
            match self.active_pane {
                ActivePane::Modules => {
                    self.selected_index = 0;
                    self.scroll_to_selected = true;
                    self.right_scroll_offset = 0.0;
                    self.right_scroll_dirty = true;
                }
                ActivePane::Inspector => {
                    self.right_scroll_offset = 0.0;
                    self.right_scroll_dirty = true;
                }
            }
        } else if end || (k_g && shift) {
            match self.active_pane {
                ActivePane::Modules => {
                    let len = self.filtered_indices().len();
                    if len > 0 {
                        self.selected_index = len - 1;
                        self.scroll_to_selected = true;
                        self.right_scroll_offset = 0.0;
                        self.right_scroll_dirty = true;
                    }
                }
                ActivePane::Inspector => {
                    self.right_scroll_offset = self.right_max_scroll.max(0.0);
                    self.right_scroll_dirty = true;
                    self.right_scroll_end = true;
                }
            }
        } else if k_a {
            self.toggle_selected_allowlist();
        } else if k_i || k_1 {
            self.switch_tab(InspectorTab::Evidence);
        } else if k_h || k_2 {
            let next = if k_h && self.active_tab == InspectorTab::HexView {
                InspectorTab::Evidence
            } else {
                InspectorTab::HexView
            };
            self.switch_tab(next);
        } else if k_t || k_3 {
            let next = if k_t && self.active_tab == InspectorTab::Timeline {
                InspectorTab::Evidence
            } else {
                InspectorTab::Timeline
            };
            self.switch_tab(next);
        } else if k_p || k_4 {
            let next = if k_p && self.active_tab == InspectorTab::Quantum {
                InspectorTab::Evidence
            } else {
                InspectorTab::Quantum
            };
            self.switch_tab(next);
        } else if k_5 {
            self.switch_tab(InspectorTab::SpecimensAndExport);
        } else if k_slash {
            self.active_pane = ActivePane::Modules;
            self.focus_filter_requested = true;
        } else if k_e {
            self.save_json_export();
            self.switch_tab(InspectorTab::SpecimensAndExport);
        } else if k_d {
            self.open_decrypt_modal();
        } else if k_r {
            self.start_sweep();
        }
    }
}

impl eframe::App for OutriderGuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.render_ui(ctx);
    }
}

impl OutriderGuiApp {
    fn render_ui(&mut self, ctx: &egui::Context) {
        if self.phase == GuiPhase::Scanning {
            self.poll_events();
            ctx.request_repaint_after(Duration::from_millis(60));
        }

        self.handle_keyboard_shortcuts(ctx);

        egui::TopBottomPanel::top("outrider_top_bar")
            .frame(
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(13, 19, 32))
                    .stroke(egui::Stroke::new(
                        1.0_f32,
                        egui::Color32::from_rgb(30, 41, 59),
                    ))
                    .inner_margin(egui::Margin::symmetric(14.0, 10.0)),
            )
            .show(ctx, |ui| {
                let cockpit_id = Self::cockpit_focus_id();
                let anchor_rect = egui::Rect::from_min_size(ui.min_rect().min, egui::Vec2::ZERO);
                ui.interact(
                    anchor_rect,
                    cockpit_id,
                    egui::Sense::focusable_noninteractive(),
                );
                ui.horizontal(|ui| {
                    ui.colored_label(
                        egui::Color32::from_rgb(148, 163, 184),
                        format!(
                            "HOST: {}  |  OS: {}  |  HYPERVISOR: {}",
                            self.host_name, self.os_version, self.hypervisor
                        ),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (badge_txt, badge_fg, badge_bg) = if self.is_elevated {
                            (
                                "PRIVILEGED (ELEVATED)",
                                egui::Color32::from_rgb(16, 185, 129),
                                egui::Color32::from_rgb(12, 42, 34),
                            )
                        } else {
                            (
                                "STANDARD USER (LIMITED READ)",
                                egui::Color32::from_rgb(234, 179, 8),
                                egui::Color32::from_rgb(45, 36, 12),
                            )
                        };
                        egui::Frame::none()
                            .fill(badge_bg)
                            .stroke(egui::Stroke::new(1.0_f32, badge_fg))
                            .rounding(6.0)
                            .inner_margin(egui::Margin::symmetric(10.0, 5.0))
                            .show(ui, |ui| {
                                ui.label(egui::RichText::new(badge_txt).color(badge_fg).strong());
                            });
                    });
                });
            });

        match self.phase {
            GuiPhase::Ready => self.render_ready_panel(ctx),
            GuiPhase::Scanning => self.render_scanning_panel(ctx),
            GuiPhase::Dashboard => self.render_dashboard_panel(ctx),
        }
        self.render_decrypt_modal(ctx);
    }

    fn render_ready_panel(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.centered_and_justified(|ui| {
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(15, 23, 42))
                    .stroke(egui::Stroke::new(1.2_f32, egui::Color32::from_rgb(56, 189, 248)))
                    .rounding(12.0)
                    .inner_margin(egui::Margin::symmetric(40.0, 32.0))
                    .show(ui, |ui| {
                        ui.vertical_centered(|ui| {
                            let (logo_rect, _) = ui.allocate_exact_size(
                                egui::vec2(104.0, 104.0),
                                egui::Sense::hover(),
                            );
                            draw_outrider_logo(ui.painter_at(logo_rect), logo_rect);
                            ui.add_space(16.0);
                            ui.label(
                                egui::RichText::new("HUMAN-IN-THE-LOOP (HITL) PRE-SWEEP GATE")
                                    .size(18.0)
                                    .color(egui::Color32::from_rgb(56, 189, 248))
                                    .strong(),
                            );
                            ui.add_space(8.0);
                            ui.colored_label(
                                egui::Color32::from_rgb(203, 213, 225),
                                "Strictly read-only live triage: zero host installation, zero ntdll patching, zero outbound connections.",
                            );
                            ui.add_space(4.0);
                            ui.colored_label(
                                egui::Color32::from_rgb(148, 163, 184),
                                format!(
                                    "Armed with {} platform scouts on host '{}' ({}).",
                                    self.total_modules, self.host_name, self.os_version
                                ),
                            );
                            ui.add_space(22.0);
                            let btn = egui::Button::new(
                                egui::RichText::new("▶  Launch Forensic Sweep  [Enter]")
                                    .size(16.0)
                                    .color(egui::Color32::from_rgb(9, 13, 22))
                                    .strong(),
                            )
                            .fill(egui::Color32::from_rgb(56, 189, 248))
                            .rounding(8.0)
                            .min_size(egui::vec2(290.0, 44.0));
                            if ui.add(btn).clicked() {
                                self.start_sweep();
                            }
                            ui.add_space(10.0);
                            let decrypt_btn = egui::Button::new(
                                egui::RichText::new("Decrypt Sealed Vault (.dat / .bin)  [d]")
                                    .size(13.5)
                                    .color(egui::Color32::from_rgb(203, 213, 225)),
                            )
                            .fill(egui::Color32::from_rgb(22, 31, 48))
                            .stroke(egui::Stroke::new(
                                1.0_f32,
                                egui::Color32::from_rgb(51, 65, 85),
                            ))
                            .rounding(8.0)
                            .min_size(egui::vec2(290.0, 36.0));
                            if ui.add(decrypt_btn).clicked() {
                                self.open_decrypt_modal();
                            }
                        });
                    });
            });
        });
    }

    fn render_scanning_panel(&self, ctx: &egui::Context) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(10.0);
            let frac = if self.total_modules == 0 {
                0.0
            } else {
                (self.completed_count as f32 / self.total_modules as f32).clamp(0.0, 1.0)
            };
            let elapsed_s = self
                .started_at
                .map(|s| s.elapsed().as_secs_f32())
                .unwrap_or(0.0);

            egui::Frame::none()
                .fill(egui::Color32::from_rgb(15, 23, 42))
                .stroke(egui::Stroke::new(
                    1.0_f32,
                    egui::Color32::from_rgb(56, 189, 248),
                ))
                .rounding(8.0)
                .inner_margin(14.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(format!(
                                "ACTIVE SCOUT: {} ({}/{})",
                                self.current_module, self.completed_count, self.total_modules
                            ))
                            .size(15.0)
                            .color(egui::Color32::from_rgb(234, 179, 8))
                            .strong(),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.monospace(format!("Elapsed: {elapsed_s:.1}s"));
                        });
                    });
                    ui.add_space(8.0);
                    ui.add(
                        egui::ProgressBar::new(frac)
                            .fill(egui::Color32::from_rgb(56, 189, 248))
                            .show_percentage(),
                    );
                });

            ui.add_space(10.0);
            egui::Frame::none()
                .fill(egui::Color32::from_rgb(13, 19, 32))
                .stroke(egui::Stroke::new(
                    1.0_f32,
                    egui::Color32::from_rgb(30, 41, 59),
                ))
                .rounding(8.0)
                .inner_margin(12.0)
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "COMPLETED MODULES [{}/{}]",
                            self.results.len(),
                            self.total_modules
                        ))
                        .color(egui::Color32::from_rgb(226, 232, 240))
                        .strong(),
                    );
                    ui.separator();
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        for row in self.results.iter().rev() {
                            let (badge, color) = status_badge_color(row, false);
                            ui.horizontal(|ui| {
                                ui.monospace(
                                    egui::RichText::new(format!("[{badge:<11}]")).color(color),
                                );
                                ui.strong(&row.name);
                                ui.colored_label(
                                    egui::Color32::from_rgb(148, 163, 184),
                                    truncate_chars(&row.message, 96),
                                );
                            });
                        }
                    });
                });
        });
    }

    fn render_dashboard_panel(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("outrider_footer")
            .frame(
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(13, 19, 32))
                    .stroke(egui::Stroke::new(
                        1.0_f32,
                        egui::Color32::from_rgb(30, 41, 59),
                    ))
                    .inner_margin(egui::Margin::symmetric(12.0, 8.0)),
            )
            .show(ctx, |ui| {
                ui.columns(2, |cols| {
                    // Left column: THREAT VERDICT gauge (mirrors TUI footer left pane)
                    let completed = VerdictEngine::completed_count(&self.results);
                    let banner = VerdictEngine::host_banner(self.effective_score, completed);
                    let color = score_color(self.effective_score);
                    let title = if self.staged_allowlist.is_empty() {
                        format!(
                            "THREAT VERDICT: {banner} (Score: {}/100)",
                            self.effective_score
                        )
                    } else {
                        format!(
                            "THREAT VERDICT: {banner} (Score: {}/100 [Base: {}])",
                            self.effective_score, self.base_score
                        )
                    };
                    egui::Frame::none()
                        .fill(egui::Color32::from_rgb(15, 23, 42))
                        .stroke(egui::Stroke::new(1.0_f32, color))
                        .rounding(6.0)
                        .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                        .show(&mut cols[0], |ui| {
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new(title).color(color).strong());
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.colored_label(
                                            egui::Color32::from_rgb(148, 163, 184),
                                            format!("{:.2?}", self.elapsed),
                                        );
                                    },
                                );
                            });
                            ui.add(
                                egui::ProgressBar::new(
                                    (self.effective_score as f32 / 100.0).clamp(0.0, 1.0),
                                )
                                .fill(color)
                                .desired_height(10.0),
                            );
                        });

                    // Right column: OPERATOR CONTROLS (exact TUI parity + interactive buttons)
                    let border_color = if self.export_status.as_ref().is_some_and(|(ok, _)| *ok) {
                        egui::Color32::from_rgb(16, 185, 129)
                    } else {
                        egui::Color32::from_rgb(51, 65, 85)
                    };
                    egui::Frame::none()
                        .fill(egui::Color32::from_rgb(15, 23, 42))
                        .stroke(egui::Stroke::new(1.0_f32, border_color))
                        .rounding(6.0)
                        .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                        .show(&mut cols[1], |ui| {
                            let header_lbl = match &self.export_status {
                                Some((_, msg)) => format!("OPERATOR CONTROLS — {msg}"),
                                None => "OPERATOR CONTROLS".to_string(),
                            };
                            ui.label(
                                egui::RichText::new(header_lbl)
                                    .size(11.5)
                                    .color(egui::Color32::from_rgb(148, 163, 184))
                                    .strong(),
                            );
                            ui.horizontal_wrapped(|ui| {
                                if control_chip(
                                    ui,
                                    "</> Tab",
                                    "Pane",
                                    egui::Color32::from_rgb(129, 140, 248),
                                ) {
                                    self.active_pane = match self.active_pane {
                                        ActivePane::Modules => ActivePane::Inspector,
                                        ActivePane::Inspector => ActivePane::Modules,
                                    };
                                }
                                if control_chip(
                                    ui,
                                    "Up/Dn j/k",
                                    "Scroll",
                                    egui::Color32::from_rgb(234, 179, 8),
                                ) {
                                    match self.active_pane {
                                        ActivePane::Modules => self.move_selection(1),
                                        ActivePane::Inspector => {
                                            self.right_scroll_offset = (self.right_scroll_offset
                                                + 56.0)
                                                .clamp(0.0, self.right_max_scroll.max(0.0));
                                            self.right_scroll_dirty = true;
                                        }
                                    }
                                }
                                if control_chip(
                                    ui,
                                    "a",
                                    "Allowlist",
                                    egui::Color32::from_rgb(192, 132, 252),
                                ) {
                                    self.toggle_selected_allowlist();
                                }
                                if control_chip(
                                    ui,
                                    "i",
                                    "Evidence",
                                    egui::Color32::from_rgb(56, 189, 248),
                                ) {
                                    self.switch_tab(InspectorTab::Evidence);
                                }
                                if control_chip(
                                    ui,
                                    "h",
                                    "Hex",
                                    egui::Color32::from_rgb(56, 189, 248),
                                ) {
                                    let next = if self.active_tab == InspectorTab::HexView {
                                        InspectorTab::Evidence
                                    } else {
                                        InspectorTab::HexView
                                    };
                                    self.switch_tab(next);
                                }
                                if control_chip(
                                    ui,
                                    "t",
                                    "Timeline",
                                    egui::Color32::from_rgb(34, 197, 94),
                                ) {
                                    let next = if self.active_tab == InspectorTab::Timeline {
                                        InspectorTab::Evidence
                                    } else {
                                        InspectorTab::Timeline
                                    };
                                    self.switch_tab(next);
                                }
                                if control_chip(
                                    ui,
                                    "p",
                                    "Quantum",
                                    egui::Color32::from_rgb(16, 185, 129),
                                ) {
                                    let next = if self.active_tab == InspectorTab::Quantum {
                                        InspectorTab::Evidence
                                    } else {
                                        InspectorTab::Quantum
                                    };
                                    self.switch_tab(next);
                                }
                                if control_chip(
                                    ui,
                                    "/",
                                    "Find",
                                    egui::Color32::from_rgb(234, 179, 8),
                                ) {
                                    self.active_pane = ActivePane::Modules;
                                    self.focus_filter_requested = true;
                                }
                                if control_chip(
                                    ui,
                                    "e",
                                    "Export",
                                    egui::Color32::from_rgb(96, 165, 250),
                                ) {
                                    self.save_json_export();
                                    self.switch_tab(InspectorTab::SpecimensAndExport);
                                }
                                if control_chip(
                                    ui,
                                    "d",
                                    "Decrypt",
                                    egui::Color32::from_rgb(16, 185, 129),
                                ) {
                                    self.open_decrypt_modal();
                                }
                                if control_chip(
                                    ui,
                                    "r",
                                    "Rescan",
                                    egui::Color32::from_rgb(248, 113, 113),
                                ) {
                                    self.start_sweep();
                                }
                            });
                        });
                });
            });

        let left_border = if self.active_pane == ActivePane::Modules {
            egui::Color32::from_rgb(56, 189, 248)
        } else {
            egui::Color32::from_rgb(30, 41, 59)
        };
        egui::SidePanel::left("outrider_module_list")
            .default_width(360.0)
            .min_width(280.0)
            .resizable(true)
            .frame(
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(13, 19, 32))
                    .stroke(egui::Stroke::new(1.0_f32, left_border))
                    .inner_margin(10.0),
            )
            .show(ctx, |ui| {
                let cockpit_id = Self::cockpit_focus_id();
                let anchor_rect = egui::Rect::from_min_size(ui.min_rect().min, egui::Vec2::ZERO);
                ui.interact(
                    anchor_rect,
                    cockpit_id,
                    egui::Sense::focusable_noninteractive(),
                );
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!("MODULE FINDINGS [{}]", self.results.len()))
                            .color(egui::Color32::from_rgb(226, 232, 240))
                            .strong(),
                    );
                    if self.active_pane == ActivePane::Modules {
                        ui.colored_label(
                            egui::Color32::from_rgb(56, 189, 248),
                            "* ACTIVE [-> Right Pane]",
                        );
                    }
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.colored_label(egui::Color32::from_rgb(148, 163, 184), "Filter [/]:");
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.filter)
                            .hint_text("module, finding, status...")
                            .desired_width(f32::INFINITY),
                    );
                    self.filter_input_id = Some(resp.id);
                    if self.focus_filter_requested {
                        resp.request_focus();
                        self.focus_filter_requested = false;
                    }
                    if resp.changed() {
                        self.selected_index = 0;
                    }
                });
                ui.separator();

                let indices = self.filtered_indices();
                let scroll_now = self.scroll_to_selected;
                self.scroll_to_selected = false;

                egui::ScrollArea::vertical().show(ui, |ui| {
                    for (list_pos, idx) in indices.iter().enumerate() {
                        let row = &self.results[*idx];
                        let is_staged = self.staged_allowlist.contains(&row.name);
                        let (badge, color) = status_badge_color(row, is_staged);
                        let selected = self.selected_index == list_pos;
                        let prefix = if selected { "▶ " } else { "  " };
                        let text = format!("{prefix}[{badge:<9}] {}", row.name);
                        let label_rt = if selected {
                            egui::RichText::new(text).color(color).strong()
                        } else {
                            egui::RichText::new(text).color(color)
                        };
                        let resp = ui.selectable_label(selected, label_rt);
                        if selected && scroll_now {
                            resp.scroll_to_me(Some(egui::Align::Center));
                        }
                        if resp.clicked() {
                            self.selected_index = list_pos;
                            self.active_pane = ActivePane::Modules;
                            self.right_scroll_offset = 0.0;
                        }
                    }
                });
            });

        let right_border = if self.active_pane == ActivePane::Inspector {
            egui::Color32::from_rgb(56, 189, 248)
        } else {
            egui::Color32::from_rgb(30, 41, 59)
        };
        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(9, 13, 22))
                    .stroke(egui::Stroke::new(1.0_f32, right_border))
                    .inner_margin(12.0),
            )
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .selectable_value(
                            &mut self.active_tab,
                            InspectorTab::Evidence,
                            "Evidence Inspector [i]",
                        )
                        .clicked()
                    {
                        self.right_scroll_offset = 0.0;
                    }
                    if ui
                        .selectable_value(
                            &mut self.active_tab,
                            InspectorTab::HexView,
                            "Hex Inspector [h]",
                        )
                        .clicked()
                    {
                        self.right_scroll_offset = 0.0;
                    }
                    if ui
                        .selectable_value(
                            &mut self.active_tab,
                            InspectorTab::Timeline,
                            "Attack Timeline [t]",
                        )
                        .clicked()
                    {
                        self.right_scroll_offset = 0.0;
                    }
                    if ui
                        .selectable_value(
                            &mut self.active_tab,
                            InspectorTab::Quantum,
                            "Quantum Readiness [p]",
                        )
                        .clicked()
                    {
                        self.right_scroll_offset = 0.0;
                    }
                    if ui
                        .selectable_value(
                            &mut self.active_tab,
                            InspectorTab::SpecimensAndExport,
                            format!("Specimens ({}) & Export [e]", self.carved_specimens.len()),
                        )
                        .clicked()
                    {
                        self.right_scroll_offset = 0.0;
                    }
                    if self.active_pane == ActivePane::Inspector {
                        ui.colored_label(
                            egui::Color32::from_rgb(56, 189, 248),
                            "* SCROLLING [<- Modules]",
                        );
                    }
                });
                ui.separator();

                let scroll_end = std::mem::take(&mut self.right_scroll_end);
                let scroll_dirty = std::mem::take(&mut self.right_scroll_dirty);
                let mut scroll_area = egui::ScrollArea::vertical()
                    .id_salt(("inspector_scroll", self.active_tab as u8))
                    .auto_shrink([false, false]);
                if scroll_dirty {
                    scroll_area = scroll_area.vertical_scroll_offset(self.right_scroll_offset);
                }
                let area_out = scroll_area.show(ui, |ui| {
                    match self.active_tab {
                        InspectorTab::Evidence => self.render_evidence_tab(ui),
                        InspectorTab::HexView => self.render_hex_tab(ui),
                        InspectorTab::Timeline => self.render_timeline_tab(ui),
                        InspectorTab::Quantum => self.render_quantum_tab(ui),
                        InspectorTab::SpecimensAndExport => self.render_export_tab(ui),
                    }
                    if scroll_end {
                        let (_, resp) = ui.allocate_space(egui::vec2(1.0, 1.0));
                        ui.scroll_to_rect(resp, Some(egui::Align::BOTTOM));
                    }
                });
                self.right_scroll_offset = area_out.state.offset.y;
                self.right_max_scroll =
                    (area_out.content_size.y - area_out.inner_rect.height()).max(0.0);
                if area_out
                    .inner_rect
                    .contains(ctx.input(|i| i.pointer.latest_pos().unwrap_or_default()))
                    && ctx.input(|i| i.pointer.any_click())
                {
                    self.active_pane = ActivePane::Inspector;
                }
            });

        if !self.is_editing_text(ctx) && !self.focus_filter_requested {
            let cockpit_id = Self::cockpit_focus_id();
            ctx.memory_mut(|m| {
                if m.focused() != Some(cockpit_id) {
                    m.request_focus(cockpit_id);
                }
                m.set_focus_lock_filter(
                    cockpit_id,
                    egui::EventFilter {
                        tab: true,
                        horizontal_arrows: true,
                        vertical_arrows: true,
                        escape: true,
                    },
                );
            });
        }

        self.render_export_modal(ctx);
    }

    fn render_export_modal(&mut self, ctx: &egui::Context) {
        let Some(target) = self.export_modal else {
            return;
        };
        let mut trigger_seal = false;
        let mut trigger_cancel = false;

        let dest = self.vault_destination(target);
        let title = match target {
            ExportVaultTarget::JsonVault => "QUANTUM-SAFE SEALED JSON VAULT",
            ExportVaultTarget::MarkdownVault => "QUANTUM-SAFE SEALED MARKDOWN BRIEF",
        };

        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .show(ctx, |ui| {
                ui.set_min_width(460.0);
                ui.colored_label(
                    egui::Color32::from_rgb(56, 189, 248),
                    format!("Destination: {dest}"),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.selectable_value(
                        &mut self.use_recipient_pubkey,
                        false,
                        "Passphrase (ML-KEM-1024 + AES-256-GCM)",
                    );
                    ui.selectable_value(
                        &mut self.use_recipient_pubkey,
                        true,
                        "Recipient Key (Hybrid X25519 + ML-KEM-1024)",
                    );
                });
                ui.add_space(6.0);
                let resp = if self.use_recipient_pubkey {
                    ui.label("Paste 3200-hex Hybrid PQC pubkey, 64-hex X25519 pubkey, or @path:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.recipient_pubkey_input)
                            .desired_width(440.0)
                            .hint_text("@analyst_pqc.pub or hex..."),
                    )
                } else {
                    ui.label(
                        "Enter sealing passphrase (derived via 65,536-round PBKDF2 + ML-KEM-1024):",
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.passphrase_input)
                            .password(true)
                            .desired_width(440.0)
                            .hint_text("Vault passphrase..."),
                    )
                };
                self.modal_input_id = Some(resp.id);
                if self.modal_focus_requested {
                    resp.request_focus();
                    self.modal_focus_requested = false;
                }
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui
                        .button(
                            egui::RichText::new("Seal & Write Vault [Enter]")
                                .color(egui::Color32::from_rgb(16, 185, 129))
                                .strong(),
                        )
                        .clicked()
                    {
                        trigger_seal = true;
                    }
                    if ui.button("Cancel [Esc]").clicked() {
                        trigger_cancel = true;
                    }
                });
            });

        if trigger_seal {
            self.execute_pqc_export(target);
        } else if trigger_cancel {
            self.passphrase_input.zeroize();
            self.export_modal = None;
        }
    }

    fn render_decrypt_modal(&mut self, ctx: &egui::Context) {
        if !self.decrypt_modal_open {
            return;
        }
        let mut do_load = false;
        let mut do_save = false;
        let mut do_cancel = false;
        let mut browse_vault = false;
        let mut browse_key = false;

        egui::Window::new("DECRYPT QUANTUM-SAFE / SEALED VAULT")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .show(ctx, |ui| {
                ui.set_min_width(500.0);
                ui.colored_label(
                    egui::Color32::from_rgb(148, 163, 184),
                    "Supports v3 (ML-KEM-1024 + AES-256-GCM), v4 (Hybrid X25519 + ML-KEM-1024), and legacy v1/v2 vaults.",
                );
                ui.add_space(8.0);
                ui.label("Encrypted Vault File (.dat / .bin / .vault):");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.decrypt_vault_path)
                            .desired_width(390.0)
                            .hint_text("Select or paste path to sealed vault..."),
                    );
                    if ui.button("Browse...").clicked() {
                        browse_vault = true;
                    }
                });

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.selectable_value(
                        &mut self.decrypt_use_privkey,
                        false,
                        "Passphrase (v3 ML-KEM-1024 / v1)",
                    );
                    ui.selectable_value(
                        &mut self.decrypt_use_privkey,
                        true,
                        "Private Key (v4 Hybrid PQC / v2)",
                    );
                });

                ui.add_space(6.0);
                let key_resp = if self.decrypt_use_privkey {
                    ui.label("Recipient Private Key (192-hex / 64-hex, or @path/to/priv.hex):");
                    let mut resp_opt = None;
                    ui.horizontal(|ui| {
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut self.decrypt_privkey_input)
                                .password(true)
                                .desired_width(390.0)
                                .hint_text("@analyst_pqc.priv or hex..."),
                        );
                        resp_opt = Some(r);
                        if ui.button("Browse Key...").clicked() {
                            browse_key = true;
                        }
                    });
                    resp_opt.unwrap()
                } else {
                    ui.label("Enter Vault Passphrase:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.decrypt_passphrase_input)
                            .password(true)
                            .desired_width(480.0)
                            .hint_text("Passphrase..."),
                    )
                };
                self.decrypt_input_id = Some(key_resp.id);
                if self.decrypt_focus_requested {
                    key_resp.request_focus();
                    self.decrypt_focus_requested = false;
                }

                if let Some((ok, ref msg)) = self.decrypt_status {
                    ui.add_space(6.0);
                    let color = if ok {
                        egui::Color32::from_rgb(34, 197, 94)
                    } else {
                        egui::Color32::from_rgb(239, 68, 68)
                    };
                    ui.colored_label(color, msg);
                }

                if let Some(ref preview) = self.decrypt_preview_text {
                    ui.add_space(6.0);
                    egui::ScrollArea::vertical()
                        .max_height(160.0)
                        .show(ui, |ui| {
                            ui.monospace(preview);
                        });
                }

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui
                        .button(
                            egui::RichText::new("Decrypt & Load Cockpit [Enter]")
                                .color(egui::Color32::from_rgb(16, 185, 129))
                                .strong(),
                        )
                        .clicked()
                    {
                        do_load = true;
                    }
                    if ui.button("Decrypt & Save File").clicked() {
                        do_save = true;
                    }
                    if ui.button("Cancel [Esc]").clicked() {
                        do_cancel = true;
                    }
                });
            });

        if browse_vault
            && let Some(selected) = pick_file_dialog(
                "Select Sealed Outrider Vault",
                "Outrider Vaults (*.dat;*.bin;*.vault;*.json)\0*.dat;*.bin;*.vault;*.json\0All Files (*.*)\0*.*\0\0",
            )
        {
            self.decrypt_vault_path = selected;
        }
        if browse_key
            && let Some(selected) = pick_file_dialog(
                "Select Analyst Private Key File",
                "Key Files (*.priv;*.hex;*.key;*.txt)\0*.priv;*.hex;*.key;*.txt\0All Files (*.*)\0*.*\0\0",
            )
        {
            self.decrypt_privkey_input = format!("@{selected}");
        }

        if do_load {
            self.execute_decrypt_vault(true);
        } else if do_save {
            self.execute_decrypt_vault(false);
        } else if do_cancel {
            self.close_decrypt_modal();
        }
    }

    fn render_evidence_tab(&mut self, ui: &mut egui::Ui) {
        let indices = self.filtered_indices();
        let Some(&actual_idx) = indices.get(self.selected_index) else {
            ui.label("No modules match the active filter.");
            return;
        };
        let row = self.results[actual_idx].clone();
        let is_staged = self.staged_allowlist.contains(&row.name);
        let (badge, color) = status_badge_color(&row, is_staged);

        egui::Frame::none()
            .fill(egui::Color32::from_rgb(15, 23, 42))
            .stroke(egui::Stroke::new(
                1.0_f32,
                egui::Color32::from_rgb(30, 41, 59),
            ))
            .rounding(8.0)
            .inner_margin(14.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.heading(
                        egui::RichText::new(&row.name)
                            .color(egui::Color32::from_rgb(56, 189, 248))
                            .strong(),
                    );
                    ui.colored_label(color, egui::RichText::new(format!("[{badge}]")).strong());
                    ui.label(format!(
                        "Effective Score: {}/100  |  Weight: {:.2}",
                        if is_staged { 0 } else { row.score },
                        row.weight
                    ));
                });
                ui.add_space(8.0);
                let toggle_label = if is_staged {
                    "Unstage False-Positive Suppression [a]"
                } else {
                    "Stage Ephemeral Allowlist Suppression [a]"
                };
                if ui.button(toggle_label).clicked() {
                    self.toggle_selected_allowlist();
                }
                ui.separator();

                for part in row.message.split("; ") {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(egui::Color32::from_rgb(56, 189, 248), "•");
                        ui.label(part);
                    });
                }
                ui.add_space(16.0);
                ui.label(
                    egui::RichText::new("RECOMMENDED ACTION PLAN")
                        .color(egui::Color32::from_rgb(234, 179, 8))
                        .strong(),
                );
                ui.label(&self.action_plan);
            });
    }

    fn render_hex_tab(&self, ui: &mut egui::Ui) {
        let indices = self.filtered_indices();
        let (name, msg) = if let Some(&actual_idx) = indices.get(self.selected_index) {
            let r = &self.results[actual_idx];
            (r.name.as_str(), r.message.as_str())
        } else {
            ("None", "No finding selected")
        };
        let dump_lines = hexdump_for_finding(name, msg);
        egui::Frame::none()
            .fill(egui::Color32::from_rgb(15, 23, 42))
            .stroke(egui::Stroke::new(
                1.0_f32,
                egui::Color32::from_rgb(56, 189, 248),
            ))
            .rounding(8.0)
            .inner_margin(12.0)
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new(format!("FORENSIC HEX & MEMORY INSPECTOR — {name}"))
                        .color(egui::Color32::from_rgb(56, 189, 248))
                        .strong(),
                );
                ui.separator();
                egui::ScrollArea::horizontal().show(ui, |ui| {
                    for line in dump_lines {
                        ui.monospace(
                            egui::RichText::new(line).color(egui::Color32::from_rgb(186, 230, 253)),
                        );
                    }
                });
            });
    }

    fn render_timeline_tab(&self, ui: &mut egui::Ui) {
        let timeline = synthesize_timeline(&self.results);
        if timeline.is_empty() {
            ui.label("No chronological anomalies detected.");
            return;
        }
        for ev in timeline {
            let color = match ev.severity_label {
                "CLEAN" => egui::Color32::from_rgb(34, 197, 94),
                "SUSPECT" => egui::Color32::from_rgb(234, 179, 8),
                _ => egui::Color32::from_rgb(239, 68, 68),
            };
            ui.horizontal_wrapped(|ui| {
                ui.monospace(format!("[{}]", ev.time_label));
                ui.colored_label(color, format!("[{:<8}]", ev.severity_label));
                ui.strong(format!("{}:", ev.source_module));
                ui.label(ev.description);
            });
        }
    }

    fn render_quantum_tab(&self, ui: &mut egui::Ui) {
        if let Some(q) = self
            .results
            .iter()
            .find(|r| r.name == "Quantum Auditor" || r.name == "Quantum Scout")
        {
            ui.heading(&q.name);
            ui.label(format!(
                "Posture Gap Score: {}/100 (Weight {:.2})",
                q.score, q.weight
            ));
            ui.separator();
            ui.label(&q.message);
        } else {
            ui.label("Quantum readiness scout did not execute in this sweep.");
        }
    }

    fn render_export_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.label("Export Base Path:");
            let export_resp = ui.text_edit_singleline(&mut self.export_path);
            self.export_input_id = Some(export_resp.id);
            if ui
                .button(
                    egui::RichText::new("Save Quantum-Safe Vault (.dat) [e]")
                        .color(egui::Color32::from_rgb(16, 185, 129))
                        .strong(),
                )
                .clicked()
            {
                self.save_json_export();
            }
            if ui.button("Seal Encrypted Brief (.md.dat)").clicked() {
                self.open_export_modal(ExportVaultTarget::MarkdownVault);
            }
            if ui.button("Decrypt Vault [d]").clicked() {
                self.open_decrypt_modal();
            }
            if ui.button("Plaintext JSON").clicked() {
                let raw = self.effective_json_payload();
                match ThreatExporter::export_to_file(&raw, &self.export_path) {
                    Ok(()) => {
                        self.export_status = Some((
                            true,
                            format!("Saved plaintext JSON -> {}", self.export_path),
                        ));
                    }
                    Err(e) => {
                        self.export_status = Some((false, format!("Write failed: {e}")));
                    }
                }
            }
            if ui.button("Plaintext Brief (.md)").clicked() {
                let md_path = format!(
                    "{}.md",
                    self.export_path
                        .trim_end_matches(".dat")
                        .trim_end_matches(".json")
                );
                let md = self.effective_markdown_payload();
                match ThreatExporter::export_to_file(&md, &md_path) {
                    Ok(()) => {
                        self.export_status = Some((true, format!("Saved Markdown -> {md_path}")));
                    }
                    Err(e) => {
                        self.export_status = Some((false, format!("Write failed: {e}")));
                    }
                }
            }
        });
        ui.colored_label(
            egui::Color32::from_rgb(148, 163, 184),
            "Default Vaulting: NIST FIPS 203 ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM (or Hybrid X25519 + ML-KEM-1024)",
        );
        if let Some((ok, ref msg)) = self.export_status {
            let color = if ok {
                egui::Color32::from_rgb(34, 197, 94)
            } else {
                egui::Color32::from_rgb(239, 68, 68)
            };
            ui.colored_label(color, msg);
        }
        ui.separator();
        ui.strong(format!(
            "Passively Carved In-Memory Specimens ({}) — metadata only shown (full Base64 written on export):",
            self.carved_specimens.len()
        ));
        if self.carved_specimens.is_empty() {
            ui.label("No fileless memfd / RWX specimens carved.");
        } else {
            for sp in &self.carved_specimens {
                ui.group(|ui| {
                    ui.strong(format!(
                        "PID {} — {} ({} bytes)",
                        sp.pid, sp.target, sp.size_bytes
                    ));
                    ui.monospace(format!(
                        "Source: {}  |  Format: {} {} ({})",
                        sp.source, sp.elf_class, sp.elf_type, sp.elf_machine
                    ));
                    ui.monospace(format!("SHA-256: {}", sp.sha256));
                });
            }
        }
    }
}

fn control_chip(ui: &mut egui::Ui, key: &str, label: &str, key_color: egui::Color32) -> bool {
    let mut job = egui::text::LayoutJob::default();
    job.append(
        &format!("[{key}] "),
        0.0,
        egui::TextFormat {
            color: key_color,
            ..Default::default()
        },
    );
    job.append(
        label,
        0.0,
        egui::TextFormat {
            color: egui::Color32::from_rgb(226, 232, 240),
            ..Default::default()
        },
    );
    ui.add(
        egui::Button::new(job)
            .fill(egui::Color32::from_rgb(22, 31, 48))
            .stroke(egui::Stroke::new(
                0.8_f32,
                egui::Color32::from_rgb(51, 65, 85),
            ))
            .rounding(4.0),
    )
    .clicked()
}

/// Paints the Outrider hexagonal recon crest adapted directly from `docs/assets/outrider-logo.svg`.
fn draw_outrider_logo(painter: egui::Painter, rect: egui::Rect) {
    let s = rect.width().min(rect.height());
    let origin = rect.center() - egui::vec2(s * 0.5, s * 0.5);
    let pt = |x: f32, y: f32| -> egui::Pos2 {
        egui::pos2(origin.x + (x / 128.0) * s, origin.y + (y / 128.0) * s)
    };
    let sc = |v: f32| -> f32 { (v / 128.0) * s };

    let bg = egui::Color32::from_rgb(13, 19, 34);
    let border = egui::Color32::from_rgb(30, 41, 59);
    let cyan = egui::Color32::from_rgb(56, 189, 248);
    let indigo = egui::Color32::from_rgb(129, 140, 248);
    let emerald = egui::Color32::from_rgb(16, 185, 129);
    let reticle_cyan = egui::Color32::from_rgba_unmultiplied(56, 189, 248, 45);
    let beam_fill = egui::Color32::from_rgba_unmultiplied(56, 189, 248, 36);

    // Outer rounded dark badge
    let badge_rect = egui::Rect::from_min_max(pt(4.0, 4.0), pt(124.0, 124.0));
    painter.rect(
        badge_rect,
        sc(26.0),
        bg,
        egui::Stroke::new(sc(2.0).max(1.0), border),
    );

    // Tactical reticle & crosshair
    let c = pt(64.0, 64.0);
    painter.circle_stroke(c, sc(46.0), egui::Stroke::new(1.0_f32, reticle_cyan));
    painter.line_segment(
        [pt(64.0, 16.0), pt(64.0, 112.0)],
        egui::Stroke::new(1.0_f32, reticle_cyan),
    );
    painter.line_segment(
        [pt(16.0, 64.0), pt(112.0, 64.0)],
        egui::Stroke::new(1.0_f32, reticle_cyan),
    );

    // Recon sweep sector
    painter.add(egui::Shape::convex_polygon(
        vec![pt(64.0, 64.0), pt(64.0, 18.0), pt(103.8, 41.0)],
        beam_fill,
        egui::Stroke::NONE,
    ));

    // Hexagonal scout crest
    let hex_pts = vec![
        pt(64.0, 21.0),
        pt(99.0, 42.0),
        pt(99.0, 86.0),
        pt(64.0, 107.0),
        pt(29.0, 86.0),
        pt(29.0, 42.0),
    ];
    painter.add(egui::Shape::convex_polygon(
        hex_pts,
        egui::Color32::from_rgba_unmultiplied(15, 23, 42, 235),
        egui::Stroke::new(sc(3.4).max(1.4), cyan),
    ));

    // Inner ghost chevron & forward recon arrow
    painter.line(
        vec![pt(45.0, 74.0), pt(64.0, 46.0), pt(83.0, 74.0)],
        egui::Stroke::new(sc(3.6).max(1.5), cyan),
    );
    painter.line(
        vec![pt(52.0, 84.0), pt(64.0, 67.0), pt(76.0, 84.0)],
        egui::Stroke::new(sc(2.6).max(1.2), indigo),
    );

    // Emerald beacon dot
    painter.circle_filled(pt(64.0, 40.0), sc(4.0).max(1.8), emerald);
}

/// Generates a 32x32 RGBA window/taskbar icon matching `outrider-logo.svg`.
fn generate_app_icon() -> egui::IconData {
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];
    let set_px = |buf: &mut [u8], x: usize, y: usize, color: [u8; 4]| {
        if x < size && y < size {
            let idx = (y * size + x) * 4;
            buf[idx..idx + 4].copy_from_slice(&color);
        }
    };
    let bg = [13, 19, 34, 255];
    let border = [56, 189, 248, 255];
    let cyan = [56, 189, 248, 255];
    let indigo = [129, 140, 248, 255];
    let emerald = [16, 185, 129, 255];

    for y in 2..30 {
        for x in 2..30 {
            let is_edge = x == 2 || x == 29 || y == 2 || y == 29;
            set_px(&mut rgba, x, y, if is_edge { border } else { bg });
        }
    }
    // Hex crest diamond + chevrons
    for i in 0..8 {
        set_px(&mut rgba, 16 - i, 7 + i / 2, cyan);
        set_px(&mut rgba, 16 + i, 7 + i / 2, cyan);
        set_px(&mut rgba, 9, 11 + i, cyan);
        set_px(&mut rgba, 23, 11 + i, cyan);
        set_px(&mut rgba, 16 - i, 24 - i / 2, indigo);
        set_px(&mut rgba, 16 + i, 24 - i / 2, indigo);
    }
    for i in 0..5 {
        set_px(&mut rgba, 16 - i, 13 + i, cyan);
        set_px(&mut rgba, 16 + i, 13 + i, cyan);
        set_px(&mut rgba, 16 - i, 17 + i, indigo);
        set_px(&mut rgba, 16 + i, 17 + i, indigo);
    }
    for dy in 9..=11 {
        for dx in 15..=17 {
            set_px(&mut rgba, dx, dy, emerald);
        }
    }

    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}

fn configure_dark_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = egui::Color32::from_rgb(9, 13, 22);
    visuals.window_fill = egui::Color32::from_rgb(15, 23, 42);
    ctx.set_visuals(visuals);
}

fn score_color(score: u8) -> egui::Color32 {
    match score {
        0..=30 => egui::Color32::from_rgb(34, 197, 94),
        31..=70 => egui::Color32::from_rgb(234, 179, 8),
        _ => egui::Color32::from_rgb(239, 68, 68),
    }
}

fn status_badge_color(row: &ModuleResult, staged: bool) -> (&'static str, egui::Color32) {
    if staged {
        return ("STAGED FP", egui::Color32::from_rgb(192, 132, 252));
    }
    let label = row.row_label();
    let color = match label {
        "CLEAN" => egui::Color32::from_rgb(34, 197, 94),
        "SUSPECT" => egui::Color32::from_rgb(234, 179, 8),
        "CRITICAL" | "ERROR" => egui::Color32::from_rgb(239, 68, 68),
        _ => egui::Color32::from_rgb(192, 132, 252),
    };
    (label, color)
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let mut s: String = text.chars().take(max_chars).collect();
        s.push_str("...");
        s
    }
}

/// Opens the native OS open-file dialog without external crate dependencies.
fn pick_file_dialog(title: &str, filter_spec: &str) -> Option<String> {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct OpenFileNameW {
            l_struct_size: u32,
            hwnd_owner: usize,
            h_instance: usize,
            lpstr_filter: *const u16,
            lpstr_custom_filter: *mut u16,
            n_max_custom_filter: u32,
            n_filter_index: u32,
            lpstr_file: *mut u16,
            n_max_file: u32,
            lpstr_file_title: *mut u16,
            n_max_file_title: u32,
            lpstr_initial_dir: *const u16,
            lpstr_title: *const u16,
            flags: u32,
            n_file_offset: u16,
            n_file_extension: u16,
            lpstr_def_ext: *const u16,
            l_cust_data: isize,
            lpfn_hook: usize,
            lp_template_name: *const u16,
            pv_reserved: *mut core::ffi::c_void,
            dw_reserved: u32,
            flags_ex: u32,
        }

        #[link(name = "comdlg32")]
        unsafe extern "system" {
            fn GetOpenFileNameW(lpofn: *mut OpenFileNameW) -> i32;
        }

        const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
        const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
        const OFN_NOCHANGEDIR: u32 = 0x0000_0008;

        let filter_w: Vec<u16> = filter_spec.encode_utf16().collect();
        let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
        let mut file_buf = vec![0u16; 4096];

        let mut ofn = OpenFileNameW {
            l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
            hwnd_owner: 0,
            h_instance: 0,
            lpstr_filter: filter_w.as_ptr(),
            lpstr_custom_filter: std::ptr::null_mut(),
            n_max_custom_filter: 0,
            n_filter_index: 1,
            lpstr_file: file_buf.as_mut_ptr(),
            n_max_file: file_buf.len() as u32,
            lpstr_file_title: std::ptr::null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: std::ptr::null(),
            lpstr_title: title_w.as_ptr(),
            flags: OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR,
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: std::ptr::null(),
            l_cust_data: 0,
            lpfn_hook: 0,
            lp_template_name: std::ptr::null(),
            pv_reserved: std::ptr::null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };

        let ok = unsafe { GetOpenFileNameW(&mut ofn) };
        if ok != 0 {
            let end = file_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(file_buf.len());
            let selected = String::from_utf16_lossy(&file_buf[..end]);
            if !selected.trim().is_empty() {
                return Some(selected);
            }
        }
        None
    }

    #[cfg(not(windows))]
    {
        let _ = filter_spec;
        if let Ok(out) = std::process::Command::new("zenity")
            .args(["--file-selection", &format!("--title={title}")])
            .output()
            && out.status.success()
        {
            let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !p.is_empty() {
                return Some(p);
            }
        }
        if let Ok(out) = std::process::Command::new("kdialog")
            .args(["--getopenfilename", ".", "--title", title])
            .output()
            && out.status.success()
        {
            let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !p.is_empty() {
                return Some(p);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::OutriderVerdict;
    use crate::core::crypto_envelope::decrypt_report_envelope;

    fn test_app() -> OutriderGuiApp {
        let results: Vec<ModuleResult> = (0..25)
            .map(|i| ModuleResult {
                name: format!("Mod_{i:02}"),
                score: if i % 2 == 0 { 45 } else { 35 },
                weight: 1.0,
                status: crate::core::ModuleStatus::Ok,
                message: format!("Finding detail line for module {i}"),
            })
            .collect();
        OutriderGuiApp {
            host_name: "TEST-HOST".into(),
            os_version: "Linux".into(),
            hypervisor: "None".into(),
            is_elevated: true,
            total_modules: results.len(),
            phase: GuiPhase::Dashboard,
            spawner: Box::new(|_tx| {}),
            rx: None,
            current_module: String::new(),
            completed_count: results.len(),
            elapsed: Duration::from_secs(1),
            started_at: None,
            results,
            carved_specimens: Vec::new(),
            base_score: 45,
            effective_score: 45,
            action_plan: String::new(),
            sealed_report: "{}".into(),
            selected_index: 0,
            scroll_to_selected: false,
            active_pane: ActivePane::Modules,
            right_scroll_offset: 0.0,
            right_scroll_dirty: false,
            right_max_scroll: 0.0,
            right_scroll_end: false,
            filter: String::new(),
            focus_filter_requested: false,
            filter_input_id: None,
            staged_allowlist: HashSet::new(),
            active_tab: InspectorTab::Evidence,
            export_path: "test.json".into(),
            export_input_id: None,
            pre_sealed: false,
            export_modal: None,
            passphrase_input: String::new(),
            recipient_pubkey_input: String::new(),
            use_recipient_pubkey: false,
            modal_input_id: None,
            modal_focus_requested: false,
            export_status: None,
            decrypt_modal_open: false,
            decrypt_vault_path: String::new(),
            decrypt_passphrase_input: String::new(),
            decrypt_privkey_input: String::new(),
            decrypt_use_privkey: false,
            decrypt_status: None,
            decrypt_preview_text: None,
            decrypt_input_id: None,
            decrypt_focus_requested: false,
        }
    }

    fn key_input(key: egui::Key) -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(1024.0, 420.0),
            )),
            events: vec![egui::Event::Key {
                key,
                physical_key: Some(key),
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
            ..Default::default()
        }
    }

    fn step_frame(ctx: &egui::Context, app: &mut OutriderGuiApp, input: egui::RawInput) {
        let _ = ctx.run(input, |ctx| {
            app.render_ui(ctx);
        });
    }

    #[test]
    fn cockpit_tab_and_arrow_scrolling_roundtrip_on_timeline() {
        let ctx = egui::Context::default();
        let mut app = test_app();

        // Warm up two frames so focus lock is armed
        step_frame(&ctx, &mut app, key_input(egui::Key::Num1));
        step_frame(
            &ctx,
            &mut app,
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::pos2(0.0, 0.0),
                    egui::vec2(1024.0, 420.0),
                )),
                ..Default::default()
            },
        );

        // Press 't' -> Attack Timeline
        step_frame(&ctx, &mut app, key_input(egui::Key::T));
        assert_eq!(app.active_tab, InspectorTab::Timeline);
        assert_eq!(app.active_pane, ActivePane::Modules);

        // Press Tab -> switch to right Inspector pane
        step_frame(&ctx, &mut app, key_input(egui::Key::Tab));
        assert_eq!(app.active_pane, ActivePane::Inspector);

        // Scroll down with 'j' and ArrowDown inside Timeline
        step_frame(&ctx, &mut app, key_input(egui::Key::J));
        assert!(
            app.right_scroll_offset > 0.0,
            "expected j to scroll right pane"
        );
        let after_j = app.right_scroll_offset;
        step_frame(&ctx, &mut app, key_input(egui::Key::ArrowDown));
        assert!(
            app.right_scroll_offset > after_j,
            "expected ArrowDown to scroll further right pane"
        );

        // Scroll back up with ArrowUp
        let before_up = app.right_scroll_offset;
        step_frame(&ctx, &mut app, key_input(egui::Key::ArrowUp));
        assert!(app.right_scroll_offset < before_up);

        // Press Tab -> switch back to left Modules pane (must NOT get trapped in a widget)
        step_frame(&ctx, &mut app, key_input(egui::Key::Tab));
        assert_eq!(app.active_pane, ActivePane::Modules);

        // Press 'j' on left pane -> moves module selection
        step_frame(&ctx, &mut app, key_input(egui::Key::J));
        assert_eq!(app.selected_index, 1);

        // Press Tab -> back to Inspector, then ArrowLeft -> back to Modules
        step_frame(&ctx, &mut app, key_input(egui::Key::Tab));
        assert_eq!(app.active_pane, ActivePane::Inspector);
        step_frame(&ctx, &mut app, key_input(egui::Key::ArrowLeft));
        assert_eq!(app.active_pane, ActivePane::Modules);

        // '/' focuses Filter input; typing 'm' goes to filter and Esc restores cockpit focus
        step_frame(&ctx, &mut app, key_input(egui::Key::Slash));
        step_frame(
            &ctx,
            &mut app,
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::pos2(0.0, 0.0),
                    egui::vec2(1024.0, 420.0),
                )),
                events: vec![egui::Event::Text("mod".into())],
                ..Default::default()
            },
        );
        assert_eq!(app.filter, "mod");
        step_frame(&ctx, &mut app, key_input(egui::Key::Escape));
        step_frame(&ctx, &mut app, key_input(egui::Key::Tab));
        assert_eq!(app.active_pane, ActivePane::Inspector);
    }

    #[test]
    fn gui_e_hotkey_opens_pqc_modal_and_seals_vault() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base_path = dir.path().join("gui_vault.json");
        let ctx = egui::Context::default();
        let mut app = test_app();
        app.export_path = base_path.to_string_lossy().into_owned();

        // Warm up frame so cockpit focus lock is armed
        step_frame(&ctx, &mut app, key_input(egui::Key::Num1));
        step_frame(&ctx, &mut app, key_input(egui::Key::E));
        assert_eq!(app.export_modal, Some(ExportVaultTarget::JsonVault));

        step_frame(
            &ctx,
            &mut app,
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::pos2(0.0, 0.0),
                    egui::vec2(1024.0, 420.0),
                )),
                events: vec![egui::Event::Text("gui-quantum-secret".into())],
                ..Default::default()
            },
        );
        step_frame(&ctx, &mut app, key_input(egui::Key::Enter));
        assert!(app.export_modal.is_none());
        assert!(app.passphrase_input.is_empty());

        let vault_path = dir.path().join("gui_vault.json.dat");
        let raw = std::fs::read_to_string(&vault_path).expect("read GUI PQC vault");
        assert!(raw.contains("\"version\": 3"));
        let plain = decrypt_report_envelope(&raw, b"gui-quantum-secret").unwrap();
        assert!(plain.contains("Mod_00"));
    }

    #[test]
    fn gui_decrypt_modal_loads_pqc_vault_into_cockpit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault_path = dir.path().join("sealed_case.json.dat");
        let report_json = ThreatExporter::generate_report(
            &OutriderVerdict::Suspicious,
            45,
            vec![ModuleResult::from_scan(
                "DriverScout",
                0.9,
                "Loaded test finding",
                45,
                crate::core::ModuleStatus::Ok,
            )],
        );
        let sealed = encrypt_report_envelope_pqc(&report_json, b"analyst-unlock-2026");
        std::fs::write(&vault_path, sealed).expect("write sealed vault");

        let ctx = egui::Context::default();
        let mut app = test_app();
        app.phase = GuiPhase::Ready;
        app.results.clear();

        step_frame(&ctx, &mut app, key_input(egui::Key::D));
        assert!(app.decrypt_modal_open);
        app.decrypt_vault_path = vault_path.to_string_lossy().into_owned();

        step_frame(
            &ctx,
            &mut app,
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::pos2(0.0, 0.0),
                    egui::vec2(1024.0, 420.0),
                )),
                events: vec![egui::Event::Text("analyst-unlock-2026".into())],
                ..Default::default()
            },
        );
        step_frame(&ctx, &mut app, key_input(egui::Key::Enter));

        assert!(!app.decrypt_modal_open);
        assert!(app.decrypt_passphrase_input.is_empty());
        assert_eq!(app.phase, GuiPhase::Dashboard);
        assert_eq!(app.effective_score, 45);
        assert_eq!(app.results.len(), 1);
        assert_eq!(app.results[0].name, "DriverScout");
    }
}
