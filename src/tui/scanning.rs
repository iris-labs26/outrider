//! Live TUI Scanning Overlay for Outrider.
//!
//! Renders real-time module progress inside Ratatui's alternate screen buffer so
//! primary terminal scrollback stays clean before transitioning directly into the
//! interactive triage dashboard.

use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Gauge, List, ListItem, Paragraph},
};
use std::time::Duration;

use crate::core::verdict_engine::ModuleResult;

/// Snapshot of in-flight sweep telemetry rendered during live TUI execution.
#[derive(Debug, Clone)]
pub struct ScanningSnapshot<'a> {
    pub completed: usize,
    pub total: usize,
    pub current_module: &'a str,
    pub elapsed: Duration,
    pub results: &'a [ModuleResult],
    pub host_name: &'a str,
    pub os_version: &'a str,
}

/// Renders the live module execution progress screen inside Ratatui.
pub fn draw_scanning_ui(frame: &mut Frame, scan: &ScanningSnapshot<'_>) {
    let size = frame.area();
    if size.width < 20 || size.height < 8 {
        let msg = Paragraph::new("Terminal too small for Outrider TUI")
            .style(Style::default().fg(Color::Red));
        frame.render_widget(msg, size);
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5), // Hex-crest logo + Host header
            Constraint::Length(4), // Progress gauge
            Constraint::Min(5),    // Live completed module feed
            Constraint::Length(3), // Status footer
        ])
        .split(size);

    let header_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(9), Constraint::Min(20)])
        .split(chunks[0]);

    crate::tui::ui::render_crest_logo(frame, header_chunks[0]);

    let header = Paragraph::new(vec![
        Line::from(vec![
            Span::styled(
                "OUTRIDER v1.0.0 ",
                Style::default()
                    .fg(Color::Rgb(56, 189, 248))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "// LIVE RECONNAISSANCE SWEEP",
                Style::default()
                    .fg(Color::Rgb(129, 140, 248))
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("HOST: ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                scan.host_name,
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("  │  "),
            Span::styled("OS: ", Style::default().fg(Color::DarkGray)),
            Span::styled(scan.os_version, Style::default().fg(Color::White)),
            Span::raw("  │  "),
            Span::styled(
                format!("ELAPSED: {:.1}s", scan.elapsed.as_secs_f64()),
                Style::default().fg(Color::Yellow),
            ),
        ]),
        Line::from(vec![Span::styled(
            "Streaming Read-Only Scouts Inside Alternate Screen Buffer",
            Style::default().fg(Color::DarkGray),
        )]),
    ])
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan)),
    );
    frame.render_widget(header, header_chunks[1]);

    let ratio = if scan.total == 0 {
        0.0
    } else {
        (scan.completed as f64 / scan.total as f64).clamp(0.0, 1.0)
    };
    let pct = (ratio * 100.0).round() as u16;
    let gauge_title = format!(
        " ACTIVE SCOUT: {} ({}/{}) ",
        scan.current_module, scan.completed, scan.total
    );
    let gauge = Gauge::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Yellow))
                .title(Span::styled(
                    gauge_title,
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )),
        )
        .gauge_style(Style::default().fg(Color::Cyan).bg(Color::DarkGray))
        .percent(pct);
    frame.render_widget(gauge, chunks[1]);

    // Show newest findings first so the operator sees real-time progress naturally
    let max_visible = chunks[2].height.saturating_sub(2) as usize;
    let items: Vec<ListItem> = scan
        .results
        .iter()
        .rev()
        .take(max_visible)
        .map(|row| {
            let label = row.row_label();
            let style = match label {
                "ERROR" => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                "UNSUPPORTED" => Style::default().fg(Color::Magenta),
                "CLEAN" => Style::default().fg(Color::Green),
                "SUSPECT" => Style::default().fg(Color::Yellow),
                _ => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            };
            let preview: String = row.message.chars().take(72).collect();
            ListItem::new(Line::from(vec![
                Span::styled(format!("[{:<11}] ", label), style),
                Span::styled(
                    format!("{:<20} ", row.name),
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(preview, Style::default().fg(Color::Gray)),
            ]))
        })
        .collect();

    let feed = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::White))
            .title(Span::styled(
                format!(
                    " COMPLETED MODULES [{}/{}] ",
                    scan.results.len(),
                    scan.total
                ),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            )),
    );
    frame.render_widget(feed, chunks[2]);

    let footer = Paragraph::new(Line::from(vec![
        Span::styled(
            " READ-ONLY OBSERVE MODE ",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("│  Zero default disk writes  │  Primary scrollback preserved  │  Press "),
        Span::styled(
            "[q]",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ),
        Span::raw(" or wait for sweep completion..."),
    ]))
    .block(Block::default().borders(Borders::ALL));
    frame.render_widget(footer, chunks[3]);
}
