//! Shared color palette, borders, badges, and layout primitives for the terminal UI.

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Padding, Paragraph};

pub const BORDER_MUTED: Color = Color::Rgb(71, 85, 105);
pub const BORDER_FOCUSED: Color = Color::Rgb(56, 189, 248);
pub const SURFACE_ACTIVE: Color = Color::Rgb(30, 41, 59);
pub const SURFACE_SUBTLE: Color = Color::Rgb(20, 29, 46);
pub const TEXT_PRIMARY: Color = Color::Rgb(241, 245, 249);
pub const TEXT_SECONDARY: Color = Color::Rgb(148, 163, 184);
pub const TEXT_MUTED: Color = Color::Rgb(100, 116, 139);
pub const ACCENT: Color = Color::Rgb(56, 189, 248);
pub const SUCCESS: Color = Color::Rgb(52, 211, 153);
pub const WARN: Color = Color::Rgb(251, 191, 36);
pub const ERROR: Color = Color::Rgb(248, 113, 113);

pub const CRIT_BG: Color = Color::Rgb(185, 28, 28);
pub const CRIT_FG: Color = Color::Rgb(254, 242, 242);
pub const HIGH_FG: Color = Color::Rgb(251, 146, 60);
pub const MED_FG: Color = Color::Rgb(250, 204, 21);
pub const LOW_FG: Color = Color::Rgb(148, 163, 184);

#[must_use]
pub fn card_block(title: Option<&str>, focused: bool) -> Block<'static> {
    let border_color = if focused {
        BORDER_FOCUSED
    } else {
        BORDER_MUTED
    };
    let mut block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .padding(Padding::horizontal(1));
    if let Some(label) = title {
        let title_style = if focused {
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)
        } else {
            Style::default()
                .fg(TEXT_SECONDARY)
                .add_modifier(Modifier::BOLD)
        };
        block = block.title(Span::styled(
            format!(" {} ", sanitize_terminal_text(label)),
            title_style,
        ));
    }
    block
}

#[must_use]
pub fn severity_pill(severity: &str) -> (&'static str, Style) {
    match severity.to_ascii_lowercase().as_str() {
        "critical" | "crit" => (
            " CRIT ",
            Style::default()
                .fg(CRIT_FG)
                .bg(CRIT_BG)
                .add_modifier(Modifier::BOLD),
        ),
        "high" => (
            " HIGH ",
            Style::default()
                .fg(HIGH_FG)
                .bg(SURFACE_SUBTLE)
                .add_modifier(Modifier::BOLD),
        ),
        "medium" | "med" => (
            " MED  ",
            Style::default()
                .fg(MED_FG)
                .bg(SURFACE_SUBTLE)
                .add_modifier(Modifier::BOLD),
        ),
        _ => (" LOW  ", Style::default().fg(LOW_FG).bg(SURFACE_SUBTLE)),
    }
}

#[must_use]
pub(crate) fn sanitize_terminal_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\t' => out.push_str("    "),
            '\n' => out.push(' '),
            c if c.is_control() => {}
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => {}
            other => out.push(other),
        }
    }
    out
}

#[must_use]
pub fn truncate_chars(text: &str, max_chars: usize) -> String {
    let clean = sanitize_terminal_text(text);
    if max_chars == 0 {
        return String::new();
    }
    let count = clean.chars().count();
    if count <= max_chars {
        return clean;
    }
    if max_chars == 1 {
        return "…".to_owned();
    }
    let mut out: String = clean.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

#[must_use]
pub fn centered_column(area: Rect, max_width: u16) -> Rect {
    if area.width <= max_width + 2 {
        return Rect {
            x: area.x.saturating_add(1),
            y: area.y,
            width: area.width.saturating_sub(2),
            height: area.height,
        };
    }
    let pad = (area.width - max_width) / 2;
    Rect {
        x: area.x + pad,
        y: area.y,
        width: max_width,
        height: area.height,
    }
}

pub fn render_top_header(
    frame: &mut Frame,
    area: Rect,
    title: &str,
    model: Option<&str>,
    badge: Option<(&str, bool)>,
) {
    let header_block = Block::default()
        .borders(Borders::BOTTOM)
        .border_style(Style::default().fg(BORDER_MUTED));
    let inner = header_block.inner(area);
    frame.render_widget(header_block, area);

    if inner.height == 0 || inner.width < 10 {
        return;
    }

    let mut right_spans: Vec<Span<'_>> = Vec::new();
    if let Some(m) = model
        && !m.is_empty()
    {
        right_spans.push(Span::styled(
            truncate_chars(m, 34),
            Style::default().fg(TEXT_SECONDARY),
        ));
        right_spans.push(Span::raw("  "));
    }
    if let Some((label, ok)) = badge {
        let badge_style = if ok {
            Style::default().fg(SUCCESS).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(WARN).add_modifier(Modifier::BOLD)
        };
        right_spans.push(Span::styled(
            format!("[{}]", sanitize_terminal_text(label)),
            badge_style,
        ));
    }

    let right_width: u16 = right_spans
        .iter()
        .map(|s| s.content.chars().count() as u16)
        .sum::<u16>()
        .saturating_add(2);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Min(16),
            Constraint::Length(right_width.min(inner.width.saturating_div(2).max(16))),
        ])
        .split(inner);

    let left_line = Line::from(vec![
        Span::raw(" "),
        Span::styled("◆ ", Style::default().fg(ACCENT)),
        Span::styled(
            sanitize_terminal_text(title),
            Style::default()
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ),
    ]);
    frame.render_widget(Paragraph::new(left_line), cols[0]);

    let mut right_line_spans = right_spans;
    right_line_spans.push(Span::raw(" "));
    frame.render_widget(
        Paragraph::new(Line::from(right_line_spans)).alignment(Alignment::Right),
        cols[1],
    );
}

pub fn render_keycap_bar(frame: &mut Frame, area: Rect, hints: &[(&str, &str)]) {
    let block = Block::default()
        .borders(Borders::TOP)
        .border_style(Style::default().fg(BORDER_MUTED));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 {
        return;
    }

    let mut spans = vec![Span::raw("  ")];
    for (idx, (key, label)) in hints.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::raw("   "));
        }
        spans.push(Span::styled(
            format!("[{key}]"),
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!(" {label}"),
            Style::default().fg(TEXT_SECONDARY),
        ));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), inner);
}
