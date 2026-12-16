//! Pure `ratatui::Frame` renderers for Home, Setup, Live Audit Progress, and Results screens.
//! Separated from terminal I/O so every screen is deterministically testable via `TestBackend`.

use crate::budget::{DepthPreset, micros_to_usd};
use crate::tui::state::{
    HomeAction, HomeState, LiveAuditState, ResultsViewState, SetupState, SetupStep,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Gauge, List, ListItem, Paragraph, Wrap};

pub fn render_home(frame: &mut Frame, state: &HomeState) {
    render_home_with_title(
        frame,
        state,
        &format!("SentryTower Scanner {}", crate::VERSION),
    );
}

pub fn render_home_with_title(frame: &mut Frame, state: &HomeState, title: &str) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(5),
            Constraint::Min(8),
            Constraint::Length(3),
        ])
        .split(frame.area());

    let key_status = if state.key_present {
        Span::styled("configured", Style::default().fg(Color::Green))
    } else {
        Span::styled("missing (run setup)", Style::default().fg(Color::Yellow))
    };
    let mut header_lines = vec![Line::from(vec![
        Span::styled(
            title.to_owned(),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  |  Model: "),
        Span::styled(&state.model, Style::default().add_modifier(Modifier::BOLD)),
        Span::raw("  |  Key: "),
        key_status,
    ])];
    if let Some(ref last) = state.last_summary {
        header_lines.push(Line::from(format!("Last audit: {last}")));
    }
    let header = Paragraph::new(header_lines)
        .block(Block::default().borders(Borders::ALL).title("SentryTower"));
    frame.render_widget(header, chunks[0]);

    let items: Vec<ListItem> = HomeAction::ALL
        .iter()
        .enumerate()
        .map(|(idx, action)| {
            let prefix = if idx == state.selected { "> " } else { "  " };
            let style = if idx == state.selected {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            ListItem::new(format!("{prefix}{}", action.label())).style(style)
        })
        .collect();
    let list = List::new(items).block(Block::default().borders(Borders::ALL).title("Actions"));
    frame.render_widget(list, chunks[1]);

    let footer = Paragraph::new("Up/Down: move  |  Enter: select  |  q / Esc: quit")
        .block(Block::default().borders(Borders::ALL));
    frame.render_widget(footer, chunks[2]);
}

pub fn render_setup(frame: &mut Frame, state: &SetupState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(4),
            Constraint::Min(8),
            Constraint::Length(3),
        ])
        .split(frame.area());

    let title = match &state.profile {
        Some(p) => format!("SentryTower Setup (profile: {p})"),
        None => "SentryTower Guided Setup".to_owned(),
    };
    let step_label = match state.step {
        SetupStep::Model => "Step 1/4: Choose default model",
        SetupStep::Depth => "Step 2/4: Choose default depth budget",
        SetupStep::ApiKey => "Step 3/4: Provider API key (optional; stored 0600 locally)",
        SetupStep::Confirm => "Step 4/4: Review and save configuration",
    };
    let header =
        Paragraph::new(step_label).block(Block::default().borders(Borders::ALL).title(title));
    frame.render_widget(header, chunks[0]);

    match state.step {
        SetupStep::Model => {
            let items: Vec<ListItem> = state
                .model_choices
                .iter()
                .enumerate()
                .map(|(idx, m)| {
                    let prefix = if idx == state.model_idx { "> " } else { "  " };
                    ListItem::new(format!("{prefix}{m}"))
                })
                .collect();
            frame.render_widget(
                List::new(items).block(Block::default().borders(Borders::ALL).title("Models")),
                chunks[1],
            );
        }
        SetupStep::Depth => {
            let items: Vec<ListItem> = DepthPreset::ALL
                .iter()
                .enumerate()
                .map(|(idx, d)| {
                    let prefix = if idx == state.depth_idx { "> " } else { "  " };
                    ListItem::new(format!(
                        "{prefix}{} (${:.2})",
                        d.as_str(),
                        micros_to_usd(d.cost_cap_micro_usd())
                    ))
                })
                .collect();
            frame.render_widget(
                List::new(items).block(Block::default().borders(Borders::ALL).title("Depth")),
                chunks[1],
            );
        }
        SetupStep::ApiKey => {
            let masked = "*".repeat(state.api_key_input.len().min(32));
            let body = Paragraph::new(vec![
                Line::from("Enter OpenRouter/provider API key (leave blank to use env var):"),
                Line::from(format!("> {masked}")),
            ])
            .block(Block::default().borders(Borders::ALL).title("API Key"));
            frame.render_widget(body, chunks[1]);
        }
        SetupStep::Confirm => {
            let depth = state.selected_depth();
            let body = Paragraph::new(vec![
                Line::from(format!("Model: {}", state.selected_model())),
                Line::from(format!(
                    "Depth: {} (${:.2})",
                    depth.as_str(),
                    micros_to_usd(depth.cost_cap_micro_usd())
                )),
                Line::from(format!(
                    "API key: {}",
                    if state.api_key_input.is_empty() {
                        "use environment variable"
                    } else {
                        "save to ~/.config/sentrytower/credentials (0600)"
                    }
                )),
                Line::from("Press Enter to save settings."),
            ])
            .block(Block::default().borders(Borders::ALL).title("Confirm"));
            frame.render_widget(body, chunks[1]);
        }
    }

    let footer = Paragraph::new("Up/Down: select  |  Enter: next/save  |  Esc: cancel")
        .block(Block::default().borders(Borders::ALL));
    frame.render_widget(footer, chunks[2]);
}

pub fn render_live_audit(frame: &mut Frame, state: &LiveAuditState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(5),
            Constraint::Length(3),
            Constraint::Min(6),
            Constraint::Length(3),
        ])
        .split(frame.area());

    let tool_line = match state.active_tool.as_deref() {
        Some(t) => format!("Active tool: {t}"),
        None => "Active tool: idle".to_owned(),
    };
    let header = Paragraph::new(vec![
        Line::from(format!(
            "Repository: {}  |  Route: {} ({} files)  |  Stage: {}",
            state.repo_name, state.route, state.files_counted, state.active_stage
        )),
        Line::from(format!(
            "Spend: {}  |  Tokens: {}  |  Calls: {} ok / {} failed  |  Findings: {}",
            state.spend_display(),
            state.committed_tokens,
            state.calls_succeeded,
            state.calls_failed,
            state.findings_count,
        )),
        Line::from(tool_line),
    ])
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title("SentryTower Live Audit"),
    );
    frame.render_widget(header, chunks[0]);

    let ratio = if state.progress_total > 0 {
        ((state.progress_completed as f64) / (state.progress_total as f64)).clamp(0.0, 1.0)
    } else if state.finished_status.is_some() {
        1.0
    } else {
        0.0
    };
    let gauge = Gauge::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(state.stage_detail.as_str()),
        )
        .gauge_style(Style::default().fg(Color::Cyan))
        .ratio(ratio);
    frame.render_widget(gauge, chunks[1]);

    let log_items: Vec<ListItem> = state
        .log_lines
        .iter()
        .rev()
        .take(chunks[2].height.saturating_sub(2) as usize)
        .rev()
        .map(|l| ListItem::new(l.as_str()))
        .collect();
    let log_widget =
        List::new(log_items).block(Block::default().borders(Borders::ALL).title("Activity"));
    frame.render_widget(log_widget, chunks[2]);

    let footer_text = match &state.finished_status {
        Some(st) => format!("Audit finished ({st}). Press Enter or q to exit."),
        None => "Running in-process audit... Ctrl-C to interrupt.".to_owned(),
    };
    let footer = Paragraph::new(footer_text).block(Block::default().borders(Borders::ALL));
    frame.render_widget(footer, chunks[3]);
}

pub fn render_results(frame: &mut Frame, state: &ResultsViewState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .margin(1)
        .constraints([
            Constraint::Length(4),
            Constraint::Min(8),
            Constraint::Length(3),
        ])
        .split(frame.area());

    let header = Paragraph::new(format!(
        "Output: {}  |  Status: {}  |  Route: {}  |  Findings: {}",
        state.out_dir,
        state.status,
        state.route,
        state.findings.len()
    ))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title("SentryTower Results"),
    );
    frame.render_widget(header, chunks[0]);

    let body_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
        .split(chunks[1]);

    let items: Vec<ListItem> = if state.findings.is_empty() {
        vec![ListItem::new("No findings reported.")]
    } else {
        state
            .findings
            .iter()
            .enumerate()
            .map(|(idx, f)| {
                let prefix = if idx == state.selected { "> " } else { "  " };
                let style = if idx == state.selected {
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                ListItem::new(format!("{prefix}[{}] {} {}", f.severity, f.id(), f.title))
                    .style(style)
            })
            .collect()
    };
    let list = List::new(items).block(Block::default().borders(Borders::ALL).title("Findings"));
    frame.render_widget(list, body_chunks[0]);

    let detail_text = match state.findings.get(state.selected) {
        Some(f) => {
            let loc = f
                .primary_location()
                .map(|l| format!("{}:{}-{}", l.path, l.start_line, l.end_line))
                .unwrap_or_else(|| "(no location)".to_owned());
            format!(
                "{} ({})\nSeverity: {}  CWE: {}\nLocation: {}\n\n{}",
                f.title,
                f.id(),
                f.severity,
                f.cwe.join(", "),
                loc,
                f.explanation()
            )
        }
        None => "Select a finding to inspect details.".to_owned(),
    };
    let details = Paragraph::new(detail_text)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title("Details"));
    frame.render_widget(details, body_chunks[1]);

    let footer = Paragraph::new("Up/Down: navigate  |  q / Esc: close")
        .block(Block::default().borders(Borders::ALL));
    frame.render_widget(footer, chunks[2]);
}
