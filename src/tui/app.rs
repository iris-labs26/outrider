//! Interactive TUI Event Loop and Terminal Lifecycle for Outrider.
//!
//! Manages raw mode transitions, alternate screen buffers, and keyboard event dispatch.
//! Guarantees zero-footprint clean restoration upon exit.

use std::io::{self, Stdout, stdout};
use std::time::{Duration, Instant};

use crossterm::{
    cursor::Show,
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

use crate::core::verdict_engine::ModuleResult;
use crate::tui::scanning::{ScanningSnapshot, draw_scanning_ui};
use crate::tui::state::TuiState;
use crate::tui::ui::draw_ui;

/// Terminal cleanup guard ensuring raw mode is disabled and alternate screen left on drop.
pub struct TerminalSessionGuard {
    _private: (),
}

impl TerminalSessionGuard {
    pub fn new() -> io::Result<Self> {
        enable_raw_mode()?;
        execute!(stdout(), EnterAlternateScreen)?;
        Ok(Self { _private: () })
    }
}

/// Active Ratatui terminal session used to stream live scanning progress before switching
/// directly to the interactive forensic dashboard on the same alternate screen.
pub struct LiveTuiSession {
    _guard: TerminalSessionGuard,
    terminal: Terminal<CrosstermBackend<Stdout>>,
    host_name: String,
    os_version: String,
    total_modules: usize,
    start_time: Instant,
    aborted: bool,
}

impl LiveTuiSession {
    /// Opens alternate screen + raw mode and initializes the live scanning frame.
    pub fn enter(host_name: String, os_version: String, total_modules: usize) -> io::Result<Self> {
        let guard = TerminalSessionGuard::new()?;
        let backend = CrosstermBackend::new(stdout());
        let mut terminal = Terminal::new(backend)?;
        terminal.clear()?;
        Ok(Self {
            _guard: guard,
            terminal,
            host_name,
            os_version,
            total_modules,
            start_time: Instant::now(),
            aborted: false,
        })
    }

    /// Draws current module execution progress and checks for early `[q]` / `Esc` exit.
    pub fn update(&mut self, current_module: &str, results: &[ModuleResult]) -> bool {
        let snap = ScanningSnapshot {
            completed: results.len(),
            total: self.total_modules,
            current_module,
            elapsed: self.start_time.elapsed(),
            results,
            host_name: &self.host_name,
            os_version: &self.os_version,
        };
        let _ = self.terminal.draw(|frame| draw_scanning_ui(frame, &snap));

        while let Ok(true) = event::poll(Duration::ZERO) {
            if let Ok(Event::Key(key)) = event::read()
                && key.kind == KeyEventKind::Press
                && matches!(
                    key.code,
                    KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc
                )
            {
                self.aborted = true;
            }
        }
        !self.aborted
    }

    /// Transitions smoothly from live scanning into the interactive triage dashboard.
    pub fn run_dashboard(mut self, state: &mut TuiState) -> io::Result<()> {
        if self.aborted {
            return Ok(());
        }
        run_tui_event_loop(&mut self.terminal, state)
    }
}

impl Drop for TerminalSessionGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(stdout(), LeaveAlternateScreen, Show);
    }
}

/// Runs the interactive tactical TUI with the given state.
#[allow(dead_code)]
pub fn run_tui(state: &mut TuiState) -> io::Result<()> {
    let _session_guard = TerminalSessionGuard::new()?;
    let backend = CrosstermBackend::new(stdout());
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;
    run_tui_event_loop(&mut terminal, state)
}

fn run_tui_event_loop(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    state: &mut TuiState,
) -> io::Result<()> {
    loop {
        terminal.draw(|frame| draw_ui(frame, state))?;

        if state.should_quit {
            break;
        }

        if event::poll(Duration::from_millis(100))?
            && let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
        {
            handle_key_event(state, key.code);
        }
    }

    Ok(())
}

fn handle_key_event(state: &mut TuiState, code: KeyCode) {
    if state.active_modal == crate::tui::state::ActiveModal::Passphrase {
        match code {
            KeyCode::Esc => {
                state.close_modal();
                state.status_message = Some("Export cancelled.".to_string());
            }
            KeyCode::Enter => {
                let pass = state.passphrase_input.clone();
                state.export_pqc_encrypted(&pass);
            }
            KeyCode::Backspace => {
                state.passphrase_input.pop();
            }
            KeyCode::Char(c) => {
                state.passphrase_input.push(c);
            }
            _ => {}
        }
        return;
    }

    if state.active_modal != crate::tui::state::ActiveModal::None {
        match code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('Q') => {
                state.close_modal();
            }
            KeyCode::Char('h') if state.active_modal == crate::tui::state::ActiveModal::HexView => {
                state.close_modal();
            }
            KeyCode::Char('t')
                if state.active_modal == crate::tui::state::ActiveModal::Timeline =>
            {
                state.close_modal();
            }
            _ => {}
        }
        return;
    }

    if state.filtering {
        match code {
            KeyCode::Esc | KeyCode::Enter => {
                state.filtering = false;
            }
            KeyCode::Backspace => {
                state.filter.pop();
                state.selected_index = 0;
            }
            KeyCode::Char(c) => {
                state.filter.push(c);
                state.selected_index = 0;
            }
            _ => {}
        }
        return;
    }

    match code {
        KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => {
            state.should_quit = true;
        }
        KeyCode::Char('j') | KeyCode::Down => {
            state.next();
        }
        KeyCode::Char('k') | KeyCode::Up => {
            state.previous();
        }
        KeyCode::Char('g') | KeyCode::Home => {
            state.select_first();
        }
        KeyCode::Char('G') | KeyCode::End => {
            state.select_last();
        }
        KeyCode::Char('a') => {
            state.toggle_allowlist();
        }
        KeyCode::Char('h') => {
            state.toggle_hex();
        }
        KeyCode::Char('t') => {
            state.toggle_timeline();
        }
        KeyCode::Char('/') => {
            state.filtering = true;
            state.filter.clear();
            state.selected_index = 0;
        }
        KeyCode::Char('e') => {
            state.trigger_export();
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::verdict_engine::{ModuleResult, ModuleStatus};

    #[test]
    fn test_handle_key_events() {
        let findings = vec![
            ModuleResult::from_scan("Mod1", 0.5, "Msg1", 0, ModuleStatus::Ok),
            ModuleResult::from_scan("Mod2", 0.5, "Msg2", 50, ModuleStatus::Ok),
        ];
        let mut state = TuiState::new(findings, 25, "host".into(), "os".into(), "kvm".into());

        handle_key_event(&mut state, KeyCode::Char('j'));
        assert_eq!(state.selected_index, 1);

        handle_key_event(&mut state, KeyCode::Char('k'));
        assert_eq!(state.selected_index, 0);

        handle_key_event(&mut state, KeyCode::Char('/'));
        assert!(state.filtering);

        handle_key_event(&mut state, KeyCode::Char('m'));
        assert_eq!(state.filter, "m");

        handle_key_event(&mut state, KeyCode::Enter);
        assert!(!state.filtering);

        handle_key_event(&mut state, KeyCode::Char('q'));
        assert!(state.should_quit);
    }

    #[test]
    fn test_handle_modal_and_allowlist_keys() {
        use crate::tui::state::ActiveModal;

        let findings = vec![
            ModuleResult::from_scan("Mod1", 0.5, "Msg1", 60, ModuleStatus::Ok),
            ModuleResult::from_scan("Mod2", 0.5, "Msg2", 80, ModuleStatus::Ok),
        ];
        let mut state = TuiState::new(findings, 80, "host".into(), "os".into(), "none".into());

        // Test allowlist toggle ('a')
        assert!(!state.is_staged("Mod1"));
        handle_key_event(&mut state, KeyCode::Char('a'));
        assert!(state.is_staged("Mod1"));
        handle_key_event(&mut state, KeyCode::Char('a'));
        assert!(!state.is_staged("Mod1"));

        // Test hex view toggle ('h') and dismissal ('Esc')
        assert_eq!(state.active_modal, ActiveModal::None);
        handle_key_event(&mut state, KeyCode::Char('h'));
        assert_eq!(state.active_modal, ActiveModal::HexView);
        handle_key_event(&mut state, KeyCode::Esc);
        assert_eq!(state.active_modal, ActiveModal::None);

        // Test timeline toggle ('t') and toggle off ('t')
        handle_key_event(&mut state, KeyCode::Char('t'));
        assert_eq!(state.active_modal, ActiveModal::Timeline);
        handle_key_event(&mut state, KeyCode::Char('t'));
        assert_eq!(state.active_modal, ActiveModal::None);

        // Test modal dismissal via 'q', 'Q', 'h' (on HexView), 't' (on Timeline), and ignored key
        handle_key_event(&mut state, KeyCode::Char('h'));
        assert_eq!(state.active_modal, ActiveModal::HexView);
        handle_key_event(&mut state, KeyCode::Char('x')); // ignored in modal
        assert_eq!(state.active_modal, ActiveModal::HexView);
        handle_key_event(&mut state, KeyCode::Char('h'));
        assert_eq!(state.active_modal, ActiveModal::None);

        handle_key_event(&mut state, KeyCode::Char('h'));
        assert_eq!(state.active_modal, ActiveModal::HexView);
        handle_key_event(&mut state, KeyCode::Char('q'));
        assert_eq!(state.active_modal, ActiveModal::None);

        handle_key_event(&mut state, KeyCode::Char('t'));
        assert_eq!(state.active_modal, ActiveModal::Timeline);
        handle_key_event(&mut state, KeyCode::Char('t'));
        assert_eq!(state.active_modal, ActiveModal::None);

        handle_key_event(&mut state, KeyCode::Char('t'));
        assert_eq!(state.active_modal, ActiveModal::Timeline);
        handle_key_event(&mut state, KeyCode::Char('Q'));
        assert_eq!(state.active_modal, ActiveModal::None);

        // Test ignored key in normal mode and filtering mode
        handle_key_event(&mut state, KeyCode::Tab);
        handle_key_event(&mut state, KeyCode::Char('/'));
        handle_key_event(&mut state, KeyCode::Tab);
        handle_key_event(&mut state, KeyCode::Esc);

        // Test navigation keys: Down, Up, Home, End, 'g', 'G'
        handle_key_event(&mut state, KeyCode::Down);
        assert_eq!(state.selected_index, 1);
        handle_key_event(&mut state, KeyCode::Up);
        assert_eq!(state.selected_index, 0);

        handle_key_event(&mut state, KeyCode::Char('G'));
        assert_eq!(state.selected_index, 1);
        handle_key_event(&mut state, KeyCode::Char('g'));
        assert_eq!(state.selected_index, 0);

        handle_key_event(&mut state, KeyCode::End);
        assert_eq!(state.selected_index, 1);
        handle_key_event(&mut state, KeyCode::Home);
        assert_eq!(state.selected_index, 0);

        // Test filter typing, backspace, and Esc cancellation
        handle_key_event(&mut state, KeyCode::Char('/'));
        assert!(state.filtering);
        handle_key_event(&mut state, KeyCode::Char('a'));
        handle_key_event(&mut state, KeyCode::Char('b'));
        assert_eq!(state.filter, "ab");
        handle_key_event(&mut state, KeyCode::Backspace);
        assert_eq!(state.filter, "a");
        handle_key_event(&mut state, KeyCode::Esc);
        assert!(!state.filtering);

        // Test uppercase 'Q' for quit
        handle_key_event(&mut state, KeyCode::Char('Q'));
        assert!(state.should_quit);
    }

    #[test]
    fn test_tui_pqc_passphrase_modal_roundtrip() {
        use crate::tui::state::ActiveModal;
        let dir = tempfile::tempdir().expect("tempdir");
        let base_path = dir.path().join("tui_pqc_report.json");
        let findings = vec![ModuleResult::from_scan(
            "DriverScout",
            0.9,
            "Sample finding",
            45,
            ModuleStatus::Ok,
        )];
        let mut state = TuiState::new(findings, 45, "host".into(), "os".into(), "none".into());
        state.default_export_path = base_path.to_string_lossy().into_owned();

        handle_key_event(&mut state, KeyCode::Char('e'));
        assert_eq!(state.active_modal, ActiveModal::Passphrase);

        for ch in "pqc-pass".chars() {
            handle_key_event(&mut state, KeyCode::Char(ch));
        }
        handle_key_event(&mut state, KeyCode::Enter);
        assert_eq!(state.active_modal, ActiveModal::None);
        assert!(state.passphrase_input.is_empty());

        let dat_path = dir.path().join("tui_pqc_report.json.dat");
        let raw = std::fs::read_to_string(&dat_path).expect("read TUI PQC vault");
        assert!(raw.contains("\"version\": 3"));
        let plain =
            crate::core::crypto_envelope::decrypt_report_envelope(&raw, b"pqc-pass").unwrap();
        assert!(plain.contains("DriverScout"));
    }
}
