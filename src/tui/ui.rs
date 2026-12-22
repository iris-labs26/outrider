//! Declarative TUI Layout and Rendering Engine for Outrider.
//!
//! Uses Ratatui widgets to render a tactical, tri-pane responsive interface
//! with interactive modal inspection overlays (Hex view, Attack Timeline, Allowlist staging).

use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Gauge, List, ListItem, Paragraph, Wrap},
};

use crate::tui::hex_view::hexdump_for_finding;
use crate::tui::state::{ActiveModal, TuiState};
use crate::tui::timeline::synthesize_timeline;

/// Main draw function for the interactive forensic TUI.
pub fn draw_ui(frame: &mut Frame, state: &TuiState) {
    let size = frame.area();

    // Prevent panic on extremely tiny windows (< 20 cols or < 8 rows)
    if size.width < 20 || size.height < 8 {
        let msg = Paragraph::new("Terminal too small for Outrider TUI")
            .style(Style::default().fg(Color::Red));
        frame.render_widget(msg, size);
        return;
    }

    let vertical_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5), // Double-arrow logo + Host header banner
            Constraint::Min(8),    // Main workspace (module list + inspector)
            Constraint::Length(4), // Footer (verdict gauge + operator controls)
        ])
        .split(size);

    render_header(frame, state, vertical_chunks[0]);
    render_workspace(frame, state, vertical_chunks[1]);
    render_footer(frame, state, vertical_chunks[2]);

    // Modal Overlays
    match state.active_modal {
        ActiveModal::HexView => render_hex_modal(frame, state, size),
        ActiveModal::Timeline => render_timeline_modal(frame, state, size),
        ActiveModal::Passphrase => render_passphrase_modal(frame, state, size),
        ActiveModal::None => {}
    }
}

/// Renders the Outrider double-arrow recon logo.
pub(crate) fn render_crest_logo(frame: &mut Frame, area: Rect) {
    let cyan = Color::Rgb(56, 189, 248);
    let indigo = Color::Rgb(129, 140, 248);
    let crest_lines = vec![
        Line::from(vec![Span::styled(
            "  ╱▲╲  ",
            Style::default().fg(cyan).add_modifier(Modifier::BOLD),
        )]),
        Line::from(vec![Span::styled(
            "  ╱▲╲  ",
            Style::default().fg(indigo).add_modifier(Modifier::BOLD),
        )]),
    ];
    let crest_block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(indigo));
    frame.render_widget(Paragraph::new(crest_lines).block(crest_block), area);
}

fn render_header(frame: &mut Frame, state: &TuiState, area: Rect) {
    let header_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(9), Constraint::Min(20)])
        .split(area);

    render_crest_logo(frame, header_chunks[0]);

    let header_text = vec![
        Line::from(vec![
            Span::styled(
                "OUTRIDER v1.0.0 ",
                Style::default()
                    .fg(Color::Rgb(56, 189, 248))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "// LIVE FORENSIC DASHBOARD",
                Style::default()
                    .fg(Color::Rgb(129, 140, 248))
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("HOST: ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                &state.host_name,
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("  │  "),
            Span::styled("OS: ", Style::default().fg(Color::DarkGray)),
            Span::styled(&state.os_version, Style::default().fg(Color::White)),
            Span::raw("  │  "),
            Span::styled("HYPERVISOR: ", Style::default().fg(Color::DarkGray)),
            Span::styled(&state.hypervisor, Style::default().fg(Color::Yellow)),
        ]),
        Line::from(vec![Span::styled(
            "Read-Only Observe Mode  ·  Zero Default Disk Writes  ·  Ephemeral X25519 Vaulting",
            Style::default().fg(Color::DarkGray),
        )]),
    ];

    let header_block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));

    let paragraph = Paragraph::new(header_text).block(header_block);
    frame.render_widget(paragraph, header_chunks[1]);
}

fn render_workspace(frame: &mut Frame, state: &TuiState, area: Rect) {
    let horizontal_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(40), // Left: Module checklist
            Constraint::Percentage(60), // Right: Evidence Inspector
        ])
        .split(area);

    render_module_list(frame, state, horizontal_chunks[0]);
    render_evidence_inspector(frame, state, horizontal_chunks[1]);
}

fn render_module_list(frame: &mut Frame, state: &TuiState, area: Rect) {
    let filtered = state.filtered_findings();
    let items: Vec<ListItem> = filtered
        .iter()
        .enumerate()
        .map(|(display_idx, (_, row))| {
            let is_staged = state.is_staged(&row.name);
            let label = if is_staged {
                "STAGED FP"
            } else {
                row.row_label()
            };
            let label_style = if is_staged {
                Style::default()
                    .fg(Color::Magenta)
                    .add_modifier(Modifier::ITALIC)
            } else {
                match label {
                    "ERROR" => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    "UNSUPPORTED" => Style::default().fg(Color::Magenta),
                    "CLEAN" => Style::default().fg(Color::Green),
                    "SUSPECT" => Style::default().fg(Color::Yellow),
                    _ => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                }
            };

            let is_selected = display_idx == state.selected_index;
            let prefix = if is_selected { "▶ " } else { "  " };

            let line = Line::from(vec![
                Span::styled(prefix, Style::default().fg(Color::Cyan)),
                Span::styled(format!("[{:<11}] ", label), label_style),
                Span::styled(
                    &row.name,
                    if is_selected {
                        Style::default()
                            .fg(Color::White)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::Gray)
                    },
                ),
            ]);

            ListItem::new(line)
        })
        .collect();

    let title = if state.filter.is_empty() {
        format!(" MODULE FINDINGS [{}] ", state.findings.len())
    } else {
        format!(" MODULE FINDINGS [Filtered: \"{}\"] ", state.filter)
    };

    let list_block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::White))
        .title(Span::styled(
            title,
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ));

    let list = List::new(items).block(list_block);
    frame.render_widget(list, area);
}

fn render_evidence_inspector(frame: &mut Frame, state: &TuiState, area: Rect) {
    let inspector_block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow))
        .title(Span::styled(
            " FORENSIC EVIDENCE INSPECTOR ",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ));

    if let Some(finding) = state.selected_finding() {
        let is_staged = state.is_staged(&finding.name);
        let label = if is_staged {
            "STAGED FP (Suppressed)"
        } else {
            finding.row_label()
        };
        let status_color = if is_staged {
            Color::Magenta
        } else {
            match label {
                "CLEAN" => Color::Green,
                "SUSPECT" => Color::Yellow,
                "CRITICAL" => Color::Red,
                "ERROR" => Color::Red,
                _ => Color::Magenta,
            }
        };

        let effective_score = if is_staged { 0 } else { finding.score };

        let mut lines = vec![
            Line::from(vec![
                Span::styled("MODULE:   ", Style::default().fg(Color::DarkGray)),
                Span::styled(
                    &finding.name,
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
                if is_staged {
                    Span::styled(
                        "  (ALLOWLIST RULE STAGED)",
                        Style::default()
                            .fg(Color::Magenta)
                            .add_modifier(Modifier::BOLD),
                    )
                } else {
                    Span::raw("")
                },
            ]),
            Line::from(vec![
                Span::styled("STATUS:   ", Style::default().fg(Color::DarkGray)),
                Span::styled(
                    label,
                    Style::default()
                        .fg(status_color)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw("  │  "),
                Span::styled("EFFECTIVE SCORE: ", Style::default().fg(Color::DarkGray)),
                Span::styled(
                    format!("{}/100", effective_score),
                    Style::default().fg(status_color),
                ),
                Span::raw("  │  "),
                Span::styled("WEIGHT: ", Style::default().fg(Color::DarkGray)),
                Span::styled(
                    format!("{:.2}", finding.weight),
                    Style::default().fg(Color::White),
                ),
            ]),
            Line::from(Span::raw("")),
            Line::from(vec![Span::styled(
                "FINDING DETAILS & EVIDENCE:",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::UNDERLINED),
            )]),
            Line::from(Span::raw("")),
        ];

        // Wrap message cleanly
        for chunk in finding.message.split("; ") {
            lines.push(Line::from(vec![
                Span::styled("• ", Style::default().fg(Color::Cyan)),
                Span::styled(chunk, Style::default().fg(Color::White)),
            ]));
        }

        let paragraph = Paragraph::new(lines)
            .block(inspector_block)
            .wrap(Wrap { trim: true });
        frame.render_widget(paragraph, area);
    } else {
        let placeholder = Paragraph::new("No module selected.")
            .block(inspector_block)
            .style(Style::default().fg(Color::DarkGray));
        frame.render_widget(placeholder, area);
    }
}

fn render_footer(frame: &mut Frame, state: &TuiState, area: Rect) {
    let footer_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(50), // Threat Gauge
            Constraint::Percentage(50), // Keymap help
        ])
        .split(area);

    let gauge_color = match state.score {
        0..=30 => Color::Green,
        31..=70 => Color::Yellow,
        _ => Color::Red,
    };

    let gauge_title = if state.staged_allowlist.is_empty() {
        format!(
            " THREAT VERDICT: {} (Score: {}/100) ",
            state.verdict_banner(),
            state.score
        )
    } else {
        format!(
            " THREAT VERDICT: {} (Score: {}/100 [Base: {}]) ",
            state.verdict_banner(),
            state.score,
            state.original_score
        )
    };
    let gauge = Gauge::default()
        .block(
            Block::default().borders(Borders::ALL).title(Span::styled(
                gauge_title,
                Style::default()
                    .fg(gauge_color)
                    .add_modifier(Modifier::BOLD),
            )),
        )
        .gauge_style(Style::default().fg(gauge_color).bg(Color::DarkGray))
        .percent(state.score.min(100) as u16);

    frame.render_widget(gauge, footer_chunks[0]);

    let key_hints = vec![
        Line::from(vec![
            Span::styled(
                "[Up/Dn j/k] ",
                Style::default()
                    .fg(Color::Rgb(234, 179, 8))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("Nav  ", Style::default().fg(Color::Rgb(203, 213, 225))),
            Span::styled(
                "[a] ",
                Style::default()
                    .fg(Color::Rgb(192, 132, 252))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "Allowlist  ",
                Style::default().fg(Color::Rgb(203, 213, 225)),
            ),
            Span::styled(
                "[h] ",
                Style::default()
                    .fg(Color::Rgb(56, 189, 248))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("Hex  ", Style::default().fg(Color::Rgb(203, 213, 225))),
            Span::styled(
                "[t] ",
                Style::default()
                    .fg(Color::Rgb(34, 197, 94))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("Timeline", Style::default().fg(Color::Rgb(203, 213, 225))),
        ]),
        Line::from(vec![
            Span::styled(
                "[/] ",
                Style::default()
                    .fg(Color::Rgb(234, 179, 8))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("Find  ", Style::default().fg(Color::Rgb(203, 213, 225))),
            Span::styled(
                "[e] ",
                Style::default()
                    .fg(Color::Rgb(96, 165, 250))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("Export  ", Style::default().fg(Color::Rgb(203, 213, 225))),
            Span::styled(
                "[q] ",
                Style::default()
                    .fg(Color::Rgb(248, 113, 113))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("Exit", Style::default().fg(Color::Rgb(203, 213, 225))),
        ]),
    ];

    let keys_title = match &state.status_message {
        Some(msg) => format!(" OPERATOR CONTROLS — {msg} "),
        None => " OPERATOR CONTROLS ".to_string(),
    };
    let keys_paragraph = Paragraph::new(key_hints).wrap(Wrap { trim: true }).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(if state.status_message.is_some() {
                Style::default().fg(Color::Rgb(16, 185, 129))
            } else {
                Style::default().fg(Color::Rgb(51, 65, 85))
            })
            .title(Span::styled(
                keys_title,
                Style::default()
                    .fg(Color::Rgb(148, 163, 184))
                    .add_modifier(Modifier::BOLD),
            )),
    );

    frame.render_widget(keys_paragraph, footer_chunks[1]);
}

fn render_hex_modal(frame: &mut Frame, state: &TuiState, area: Rect) {
    let popup_area = centered_rect(80, 70, area);
    frame.render_widget(Clear, popup_area);

    let (name, message) = if let Some(f) = state.selected_finding() {
        (f.name.as_str(), f.message.as_str())
    } else {
        ("Unknown", "No finding selected")
    };

    let dump_lines = hexdump_for_finding(name, message);
    let items: Vec<Line> = dump_lines
        .into_iter()
        .map(|l| Line::from(Span::styled(l, Style::default().fg(Color::Cyan))))
        .collect();

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .title(Span::styled(
            " 🔍 FORENSIC HEX & MEMORY INSPECTOR [Press 'h' or 'Esc' to Close] ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ));

    let paragraph = Paragraph::new(items)
        .block(block)
        .wrap(Wrap { trim: false });
    frame.render_widget(paragraph, popup_area);
}

fn render_timeline_modal(frame: &mut Frame, state: &TuiState, area: Rect) {
    let popup_area = centered_rect(85, 75, area);
    frame.render_widget(Clear, popup_area);

    let timeline = synthesize_timeline(&state.findings);
    let items: Vec<Line> = if timeline.is_empty() {
        vec![Line::from("No chronological anomalies detected on host.")]
    } else {
        timeline
            .into_iter()
            .map(|event| {
                let color = match event.severity_label {
                    "CLEAN" => Color::Green,
                    "SUSPECT" => Color::Yellow,
                    _ => Color::Red,
                };
                Line::from(vec![
                    Span::styled(
                        format!("[{}] ", event.time_label),
                        Style::default().fg(Color::DarkGray),
                    ),
                    Span::styled(
                        format!("[{:<8}] ", event.severity_label),
                        Style::default().fg(color).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{}: ", event.source_module),
                        Style::default()
                            .fg(Color::White)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(event.description, Style::default().fg(Color::Gray)),
                ])
            })
            .collect()
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Green))
        .title(Span::styled(
            " ⏳ CHRONOLOGICAL ATTACK TIMELINE [Press 't' or 'Esc' to Close] ",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ));

    let paragraph = Paragraph::new(items).block(block).wrap(Wrap { trim: true });
    frame.render_widget(paragraph, popup_area);
}

fn render_passphrase_modal(frame: &mut Frame, state: &TuiState, area: Rect) {
    let popup_area = centered_rect(70, 32, area);
    frame.render_widget(Clear, popup_area);

    let masked = "•".repeat(state.passphrase_input.chars().count());
    let dest = if state.default_export_path.ends_with(".dat")
        || state.default_export_path.ends_with(".bin")
    {
        state.default_export_path.clone()
    } else {
        format!("{}.dat", state.default_export_path)
    };
    let text = vec![
        Line::from(Span::styled(
            "Cipher : NIST FIPS 203 ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM",
            Style::default().fg(Color::Cyan),
        )),
        Line::from(Span::styled(
            format!("Output : {dest}"),
            Style::default().fg(Color::DarkGray),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("Passphrase: ", Style::default().fg(Color::Yellow)),
            Span::styled(
                format!("{masked}_"),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "[Enter] Seal & Export   [Esc] Cancel",
            Style::default().fg(Color::Green),
        )),
    ];

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .title(Span::styled(
            " 🔒 QUANTUM-SAFE ML-KEM-1024 VAULT SEAL ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ));

    let paragraph = Paragraph::new(text).block(block).wrap(Wrap { trim: true });
    frame.render_widget(paragraph, popup_area);
}

/// Helper function to create a centered rectangle in percentage of screen area.
fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::verdict_engine::{ModuleResult, ModuleStatus};
    use crate::tui::state::{ActiveModal, TuiState};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    #[test]
    fn test_draw_ui_render_all_components() {
        let backend = TestBackend::new(120, 30);
        let mut terminal = Terminal::new(backend).unwrap();

        let findings = vec![
            ModuleResult::from_scan(
                "SyscallAuditor",
                1.0,
                "Hook detected in NTDLL; 0x4000 jump",
                90,
                ModuleStatus::Ok,
            ),
            ModuleResult::from_scan(
                "DriverScout",
                1.0,
                "Clean driver state verified",
                0,
                ModuleStatus::Ok,
            ),
            ModuleResult::from_scan(
                "SocketGhost",
                1.0,
                "Suspicious socket without owner",
                50,
                ModuleStatus::Ok,
            ),
            ModuleResult::from_scan(
                "Unhooker",
                1.0,
                "Unsupported platform",
                0,
                ModuleStatus::Unsupported,
            ),
            ModuleResult::from_scan(
                "EventGap",
                1.0,
                "Corrupted log read error",
                0,
                ModuleStatus::Error,
            ),
        ];

        let mut state = TuiState::new(
            findings,
            75,
            "SEC-WORKSTATION".into(),
            "Windows 11".into(),
            "Hyper-V".into(),
        );
        state.toggle_allowlist();

        // 1. Normal view with staged allowlist and various statuses
        terminal.draw(|f| draw_ui(f, &state)).unwrap();

        // 2. Hex view modal with selected finding
        state.active_modal = ActiveModal::HexView;
        terminal.draw(|f| draw_ui(f, &state)).unwrap();

        // 3. Timeline modal with findings
        state.active_modal = ActiveModal::Timeline;
        terminal.draw(|f| draw_ui(f, &state)).unwrap();

        // 4. Low threat score gauge (0..=30)
        state.score = 20;
        state.staged_allowlist.clear();
        state.active_modal = ActiveModal::None;
        terminal.draw(|f| draw_ui(f, &state)).unwrap();

        // 5. Medium threat score gauge (31..=70)
        state.score = 45;
        terminal.draw(|f| draw_ui(f, &state)).unwrap();

        // 6. With filter active
        state.filter = "Ghost".into();
        terminal.draw(|f| draw_ui(f, &state)).unwrap();

        // 7. Tiny terminal (< 20 cols or < 8 rows) fallback
        let tiny_backend = TestBackend::new(15, 5);
        let mut tiny_terminal = Terminal::new(tiny_backend).unwrap();
        tiny_terminal.draw(|f| draw_ui(f, &state)).unwrap();

        // 8. Empty findings state with modals
        let mut empty_state =
            TuiState::new(vec![], 0, "HOST".into(), "Linux".into(), "None".into());
        terminal.draw(|f| draw_ui(f, &empty_state)).unwrap();

        empty_state.active_modal = ActiveModal::HexView;
        terminal.draw(|f| draw_ui(f, &empty_state)).unwrap();

        empty_state.active_modal = ActiveModal::Timeline;
        terminal.draw(|f| draw_ui(f, &empty_state)).unwrap();
    }
}
