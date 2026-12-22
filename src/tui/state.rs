//! TUI State Management for Outrider.
//!
//! Holds the volatile model for interactive forensic navigation,
//! selection indices, filter buffers, modal views, and staged allowlist rules.

use crate::core::exporter::CarvedSpecimen;
use crate::core::verdict_engine::{ModuleResult, VerdictEngine};
use std::collections::HashSet;
use zeroize::Zeroize;

/// Active modal overlay in the TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActiveModal {
    #[default]
    None,
    HexView,
    Timeline,
    Passphrase,
}

/// State of the interactive TUI application.
#[derive(Debug, Clone)]
pub struct TuiState {
    pub findings: Vec<ModuleResult>,
    pub score: u8,
    pub original_score: u8,
    pub selected_index: usize,
    pub filter: String,
    pub filtering: bool,
    pub host_name: String,
    pub os_version: String,
    pub hypervisor: String,
    pub should_quit: bool,
    pub active_modal: ActiveModal,
    pub staged_allowlist: HashSet<String>,
    pub carved_specimens: Vec<CarvedSpecimen>,
    pub export_payload: Option<String>,
    pub passphrase_input: String,
    pub default_export_path: String,
    pub status_message: Option<String>,
}

impl TuiState {
    pub fn new(
        findings: Vec<ModuleResult>,
        score: u8,
        host_name: String,
        os_version: String,
        hypervisor: String,
    ) -> Self {
        let default_export_path = format!(
            "outrider_report_{}.json",
            chrono::Utc::now().format("%Y%m%d_%H%M%S")
        );
        Self {
            findings,
            score,
            original_score: score,
            selected_index: 0,
            filter: String::new(),
            filtering: false,
            host_name,
            os_version,
            hypervisor,
            should_quit: false,
            active_modal: ActiveModal::None,
            staged_allowlist: HashSet::new(),
            carved_specimens: Vec::new(),
            export_payload: None,
            passphrase_input: String::new(),
            default_export_path,
            status_message: None,
        }
    }

    /// Returns the filtered list of findings according to the current query.
    pub fn filtered_findings(&self) -> Vec<(usize, &ModuleResult)> {
        if self.filter.is_empty() {
            self.findings.iter().enumerate().collect()
        } else {
            let q = self.filter.to_lowercase();
            self.findings
                .iter()
                .enumerate()
                .filter(|(_, r)| {
                    r.name.to_lowercase().contains(&q)
                        || r.message.to_lowercase().contains(&q)
                        || r.row_label().to_lowercase().contains(&q)
                })
                .collect()
        }
    }

    /// Moves selection down by one row.
    pub fn next(&mut self) {
        let count = self.filtered_findings().len();
        if count > 0 {
            if self.selected_index + 1 < count {
                self.selected_index += 1;
            } else {
                self.selected_index = 0;
            }
        }
    }

    /// Moves selection up by one row.
    pub fn previous(&mut self) {
        let count = self.filtered_findings().len();
        if count > 0 {
            if self.selected_index > 0 {
                self.selected_index -= 1;
            } else {
                self.selected_index = count - 1;
            }
        }
    }

    /// Selects the first item.
    pub fn select_first(&mut self) {
        self.selected_index = 0;
    }

    /// Selects the last item.
    pub fn select_last(&mut self) {
        let count = self.filtered_findings().len();
        if count > 0 {
            self.selected_index = count - 1;
        }
    }

    /// Returns the currently selected ModuleResult, if any.
    pub fn selected_finding(&self) -> Option<&ModuleResult> {
        let filtered = self.filtered_findings();
        if self.selected_index < filtered.len() {
            Some(filtered[self.selected_index].1)
        } else {
            None
        }
    }

    /// Toggles staging an allowlist rule for the selected module.
    /// Recalculates the threat score dynamically in real time.
    pub fn toggle_allowlist(&mut self) {
        if let Some(finding) = self.selected_finding() {
            let name = finding.name.clone();
            if self.staged_allowlist.contains(&name) {
                self.staged_allowlist.remove(&name);
            } else {
                self.staged_allowlist.insert(name);
            }
            self.recalculate_score();
        }
    }

    /// Checks if a finding name is currently staged in the ephemeral allowlist.
    pub fn is_staged(&self, module_name: &str) -> bool {
        self.staged_allowlist.contains(module_name)
    }

    /// Recalculates the host verdict score accounting for staged allowlist rules.
    pub fn recalculate_score(&mut self) {
        let effective: Vec<ModuleResult> = self
            .findings
            .iter()
            .map(|r| {
                let mut modified = r.clone();
                if self.staged_allowlist.contains(&r.name) {
                    modified.score = 0;
                }
                modified
            })
            .collect();
        self.score = VerdictEngine::calculate(&effective);
    }

    /// Toggles the hex inspection modal.
    pub fn toggle_hex(&mut self) {
        self.active_modal = match self.active_modal {
            ActiveModal::HexView => ActiveModal::None,
            _ => ActiveModal::HexView,
        };
    }

    /// Toggles the artifact timeline modal.
    pub fn toggle_timeline(&mut self) {
        self.active_modal = match self.active_modal {
            ActiveModal::Timeline => ActiveModal::None,
            _ => ActiveModal::Timeline,
        };
    }

    /// Closes any active modal and zeroizes transient passphrase buffers.
    pub fn close_modal(&mut self) {
        self.passphrase_input.zeroize();
        self.active_modal = ActiveModal::None;
    }

    fn effective_results(&self) -> Vec<ModuleResult> {
        self.findings
            .iter()
            .map(|r| {
                let mut modified = r.clone();
                if self.staged_allowlist.contains(&r.name) {
                    modified.score = 0;
                }
                modified
            })
            .collect()
    }

    /// Initiates export when `[e]` is pressed: writes immediately if a pre-sealed CLI vault
    /// exists, or opens the Quantum-Safe ML-KEM-1024 passphrase modal otherwise.
    pub fn trigger_export(&mut self) {
        if let Some(ref payload) = self.export_payload {
            let path = self.default_export_path.clone();
            match crate::core::ThreatExporter::export_to_file(payload, &path) {
                Ok(()) => {
                    self.status_message = Some(format!("Saved sealed vault -> {path}"));
                }
                Err(err) => {
                    self.status_message = Some(format!("Export error ({path}): {err}"));
                }
            }
        } else {
            self.passphrase_input.zeroize();
            self.active_modal = ActiveModal::Passphrase;
        }
    }

    /// Seals the effective report (with staged allowlist overrides applied) using Quantum-Safe
    /// Hybrid `ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM` and writes `<path>.dat`.
    pub fn export_pqc_encrypted(&mut self, passphrase: &str) {
        let trimmed = passphrase.trim();
        if trimmed.is_empty() {
            self.passphrase_input.zeroize();
            self.active_modal = ActiveModal::None;
            self.status_message = Some("Export cancelled: empty passphrase.".to_string());
            return;
        }

        let effective = self.effective_results();
        let verdict = VerdictEngine::get_verdict(self.score);
        let raw_json = crate::core::ThreatExporter::generate_report_with_specimens(
            &verdict,
            self.score,
            effective,
            self.carved_specimens.clone(),
        );
        let sealed = crate::core::crypto_envelope::encrypt_report_envelope_pqc(
            &raw_json,
            trimmed.as_bytes(),
        );
        self.passphrase_input.zeroize();
        self.active_modal = ActiveModal::None;

        let path = if self.default_export_path.ends_with(".dat")
            || self.default_export_path.ends_with(".bin")
        {
            self.default_export_path.clone()
        } else {
            format!("{}.dat", self.default_export_path)
        };
        match crate::core::ThreatExporter::export_to_file(&sealed, &path) {
            Ok(()) => {
                self.status_message = Some(format!("Sealed ML-KEM-1024 vault -> {path}"));
            }
            Err(err) => {
                self.status_message = Some(format!("Export error ({path}): {err}"));
            }
        }
    }

    /// Returns the host status verdict text.
    pub fn verdict_banner(&self) -> &'static str {
        let completed = VerdictEngine::completed_count(&self.findings);
        VerdictEngine::host_banner(self.score, completed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::verdict_engine::ModuleStatus;

    fn test_finding(name: &str, score: u8, status: ModuleStatus) -> ModuleResult {
        ModuleResult::from_scan(name, 0.8, format!("Message for {name}"), score, status)
    }

    #[test]
    fn test_tui_state_navigation() {
        let findings = vec![
            test_finding("Scout A", 0, ModuleStatus::Ok),
            test_finding("Scout B", 50, ModuleStatus::Ok),
            test_finding("Scout C", 90, ModuleStatus::Ok),
        ];
        let mut state = TuiState::new(
            findings,
            46,
            "test-host".into(),
            "Linux 6.8".into(),
            "KVM".into(),
        );

        assert_eq!(state.selected_index, 0);
        state.next();
        assert_eq!(state.selected_index, 1);
        state.next();
        assert_eq!(state.selected_index, 2);
        state.next(); // wraps to 0
        assert_eq!(state.selected_index, 0);
        state.previous(); // wraps to last
        assert_eq!(state.selected_index, 2);
        state.select_first();
        assert_eq!(state.selected_index, 0);
        state.select_last();
        assert_eq!(state.selected_index, 2);
    }

    #[test]
    fn test_tui_state_filtering() {
        let findings = vec![
            test_finding("Token Scout", 0, ModuleStatus::Ok),
            test_finding("Driver Scout", 80, ModuleStatus::Ok),
            test_finding("Syscall Auditor", 0, ModuleStatus::Ok),
        ];
        let mut state = TuiState::new(findings, 26, "host".into(), "OS".into(), "None".into());

        assert_eq!(state.filtered_findings().len(), 3);
        state.filter = "Driver".into();
        assert_eq!(state.filtered_findings().len(), 1);
        assert_eq!(state.selected_finding().unwrap().name, "Driver Scout");
    }

    #[test]
    fn test_allowlist_staging_recalculates_score() {
        let findings = vec![
            test_finding("Scout A", 0, ModuleStatus::Ok),
            test_finding("Scout B", 80, ModuleStatus::Ok),
        ];
        let mut state = TuiState::new(findings, 40, "host".into(), "OS".into(), "KVM".into());
        state.selected_index = 1; // Scout B

        assert!(!state.is_staged("Scout B"));
        state.toggle_allowlist();
        assert!(state.is_staged("Scout B"));
        assert_eq!(state.score, 0); // Recalculated to 0!

        state.toggle_allowlist(); // Untoggle
        assert!(!state.is_staged("Scout B"));
        assert_eq!(state.score, 40); // Restored!
    }

    #[test]
    fn test_modal_toggles() {
        let mut state = TuiState::new(Vec::new(), 0, "h".into(), "os".into(), "hyp".into());
        assert_eq!(state.active_modal, ActiveModal::None);
        state.toggle_hex();
        assert_eq!(state.active_modal, ActiveModal::HexView);
        state.toggle_timeline();
        assert_eq!(state.active_modal, ActiveModal::Timeline);
        state.close_modal();
        assert_eq!(state.active_modal, ActiveModal::None);
    }
}
