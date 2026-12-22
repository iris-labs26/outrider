//! Outrider UI: Terminal-based Operator Interface.
//!
//! This module provides the visual feedback layer for Outrider, utilizing the
//! `indicatif` and `console` crates to render a clean, high-performance TUI
//! that aligns with Outrider's minimal-footprint aesthetic.

use console::{Term, style};
use indicatif::{ProgressBar, ProgressStyle};

use crate::core::terminal_guard::TerminalGuard;
use crate::core::{ModuleResult, VerdictEngine};

/// Manages the terminal output, progress bars, and final findings dashboard.
pub struct OutriderUI {
    pb: ProgressBar,
    term: Term,
    guard: TerminalGuard,
}

impl OutriderUI {
    /// Initializes the UI with default terminal settings.
    #[allow(dead_code)]
    pub fn new(total_modules: u64) -> Self {
        Self::new_with_guard(total_modules, TerminalGuard::standard())
    }

    /// Initializes the UI with custom operator terminal preferences.
    pub fn new_with_guard(total_modules: u64, guard: TerminalGuard) -> Self {
        let pb = if guard.is_quiet() {
            ProgressBar::hidden()
        } else if !guard.is_tty() {
            let pb = ProgressBar::new(total_modules);
            pb.set_style(
                ProgressStyle::with_template("[{pos}/{len}] {msg}")
                    .unwrap_or_else(|_| ProgressStyle::default_bar()),
            );
            pb
        } else {
            let pb = ProgressBar::new(total_modules);
            pb.set_style(
                ProgressStyle::with_template(
                    "{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} {msg}",
                )
                .unwrap_or_else(|_| ProgressStyle::default_bar())
                .progress_chars("=>-"),
            );
            pb
        };

        Self {
            pb,
            term: Term::stdout(),
            guard,
        }
    }

    /// Displays the application header and operation mode.
    pub fn start_announcement(&self) {
        self.guard.safe_clear(&self.term);
        if self.guard.is_quiet() {
            return;
        }

        println!(
            "{}",
            style("╔══════════════════════════════════════════════════╗").cyan()
        );
        println!(
            "║ {} ║",
            style("           OUTRIDER - LIVE TRIAGE v1.0.0           ")
                .bold()
                .cyan()
        );
        println!(
            "{}",
            style("╚══════════════════════════════════════════════════╝").cyan()
        );
        println!(
            "{}",
            style("Mode: High-Speed System Triage & Forensics").dim()
        );
        println!("--------------------------------------------------");
    }

    /// Names the module that is about to run. The bar does not move yet.
    pub fn begin_module(&self, module_name: &str) {
        if !self.guard.is_quiet() {
            self.pb.set_message(format!("Analyzing: {module_name}"));
        }
    }

    /// Advances the bar after the module has returned.
    pub fn module_finished(&self) {
        if !self.guard.is_quiet() {
            self.pb.inc(1);
        }
    }

    /// Signals the end of the scanning phase.
    pub fn finish_scan(&self) {
        if !self.guard.is_quiet() {
            self.pb.finish_with_message("Scan Complete.");
            println!("--------------------------------------------------\n");
        } else {
            self.pb.finish_and_clear();
        }
    }

    /// Renders the final findings dashboard with color-coded severity.
    ///
    /// Column widths adapt dynamically to the terminal geometry.
    /// Error rows print `ERROR`. The weight table sits under the rows so a
    /// module score is not read as the host score.
    pub fn display_dashboard(&self, score: u8, findings: &[ModuleResult]) {
        let total_width = self.guard.width();
        let name_col_width = if total_width >= 120 {
            28
        } else if total_width >= 100 {
            24
        } else {
            20
        };
        let status_col_width = 12;
        let prefix_len = name_col_width + status_col_width + 6;
        let details_col_width = if total_width > prefix_len + 10 {
            total_width - prefix_len
        } else {
            36
        };
        let sep_len = total_width.clamp(60, 120);
        let sep_line = "-".repeat(sep_len);

        if !self.guard.is_quiet() {
            println!(
                "{}",
                style("FINAL FORENSIC FINDINGS")
                    .bold()
                    .underlined()
                    .yellow()
            );
        }

        println!(
            "{:<name_w$} | {:<status_w$} | Details",
            "Module",
            "Status",
            name_w = name_col_width,
            status_w = status_col_width
        );
        println!("{}", style(&sep_line).dim());

        for row in findings {
            let label = row.row_label();
            let status = match label {
                "ERROR" => style(label).red().bold(),
                "UNSUPPORTED" => style(label).magenta(),
                "CLEAN" => style(label).green(),
                "SUSPECT" => style(label).yellow(),
                _ => style(label).red().bold(),
            };

            let truncated_details =
                if row.message.len() > details_col_width && details_col_width > 4 {
                    let target = details_col_width - 3;
                    let mut idx = target.min(row.message.len());
                    while idx > 0 && !row.message.is_char_boundary(idx) {
                        idx -= 1;
                    }
                    format!("{}...", &row.message[..idx])
                } else {
                    row.message.clone()
                };

            println!(
                "{:<name_w$} | {:<status_w$} | {}",
                style(&row.name).cyan(),
                status,
                truncated_details,
                name_w = name_col_width,
                status_w = status_col_width
            );
        }

        println!("{}", style(&sep_line).dim());
        print!("{}", VerdictEngine::weight_table(findings));

        let completed = VerdictEngine::completed_count(findings);
        let banner = VerdictEngine::host_banner(score, completed);
        let verdict_text = if completed == 0 {
            style(banner).on_red().white().bold()
        } else {
            match score {
                0..=30 => style(banner).on_green().black().bold(),
                31..=70 => style(banner).on_yellow().black().bold(),
                _ => style(banner).on_red().white().bold(),
            }
        };

        println!("\n  {} (Score: {}/100)", verdict_text, score);
        println!("\n--------------------------------------------------");
    }

    /// Waits for the operator to press any key before terminating.
    /// This prevents the terminal from closing automatically.
    pub fn wait_for_operator(&self) {
        if self.guard.is_quiet() || !self.guard.is_tty() {
            return;
        }

        println!(
            "\n{}",
            style("[!] Triage complete. Press any key to release terminal...").dim()
        );
        let _ = self.term.read_key();
    }
}

#[cfg(test)]
mod tests {
    use super::OutriderUI;
    use crate::core::terminal_guard::TerminalGuard;
    use crate::core::{ModuleResult, ModuleStatus};

    #[test]
    fn display_dashboard_handles_multibyte_utf8_truncation_without_panic() {
        let ui = OutriderUI::new_with_guard(1, TerminalGuard::new(true, false, None));
        let long_utf8 = format!(
            "{} — 日本語プロセス名 🔐 {}",
            "α".repeat(35),
            "β".repeat(40)
        );
        let results = vec![ModuleResult {
            name: "Process Scout".to_string(),
            weight: 10.0,
            status: ModuleStatus::Ok,
            score: 0,
            message: long_utf8,
        }];
        ui.display_dashboard(0, &results);
    }

    fn row(name: &str, score: u8, status: ModuleStatus) -> ModuleResult {
        ModuleResult::from_scan(name, 0.5, name, score, status)
    }

    #[test]
    fn the_dashboard_renders_each_status_and_does_not_wait() {
        let guard = TerminalGuard::new(true, false, Some("never"));
        let ui = OutriderUI::new_with_guard(4, guard);
        ui.begin_module("Policy Auditor");
        ui.module_finished();
        ui.finish_scan();
        ui.display_dashboard(
            0,
            &[
                row("Blind", 100, ModuleStatus::Error),
                row("Skip", 90, ModuleStatus::Unsupported),
            ],
        );
        ui.display_dashboard(10, &[row("Clean", 0, ModuleStatus::Ok)]);
        ui.display_dashboard(40, &[row("Suspect", 40, ModuleStatus::Ok)]);
        ui.display_dashboard(95, &[row("Critical", 95, ModuleStatus::Ok)]);

        // start_announcement now uses safe_clear, so it never panics even in test/pipe mode
        ui.start_announcement();
    }

    #[test]
    fn standard_ui_announcement_safe_in_tests() {
        let ui = OutriderUI::new(2);
        ui.start_announcement();
        ui.finish_scan();
    }
}
