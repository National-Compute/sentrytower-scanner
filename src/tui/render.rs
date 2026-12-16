//! Pure `ratatui::Frame` renderers for Home, Setup, Live Audit Progress, and Results Inspector.

use crate::budget::{DepthPreset, micros_to_usd};
use crate::tui::state::{
    CustomCredentialFocus, HomeAction, HomeState, LiveAuditState, ResultsViewState, SetupProvider,
    SetupState, SetupStep, StageStatus,
};
use crate::tui::theme::{
    ACCENT, BORDER_MUTED, ERROR, HIGH_FG, LOW_FG, MED_FG, SUCCESS, SURFACE_ACTIVE, TEXT_MUTED,
    TEXT_PRIMARY, TEXT_SECONDARY, WARN, card_block, centered_column, render_keycap_bar,
    render_top_header, sanitize_terminal_text, severity_pill, truncate_chars,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::symbols;
use ratatui::text::{Line, Span};
use ratatui::widgets::{LineGauge, List, ListItem, Paragraph, Wrap};

pub fn render_home(frame: &mut Frame, state: &HomeState) {
    let title = format!("SentryTower Scanner {}", crate::VERSION);
    render_home_with_title(frame, state, &title);
}

pub fn render_home_with_title(frame: &mut Frame, state: &HomeState, title: &str) {
    let area = frame.area();
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(10),
            Constraint::Length(2),
        ])
        .split(area);

    let (badge_label, badge_ok) = state.effective_badge();
    render_top_header(
        frame,
        root[0],
        title,
        Some(&state.model),
        Some((&badge_label, badge_ok)),
    );

    let col = centered_column(root[1], 92);
    let compact = area.height < 28;
    let has_last = state.last_summary.is_some();

    let actions_len = if compact {
        (HomeAction::ALL.len() as u16) + 2
    } else {
        (HomeAction::ALL.len() as u16 * 2) + 2
    };
    let constraints = if has_last {
        vec![
            Constraint::Length(1),
            Constraint::Length(4),
            Constraint::Length(1),
            Constraint::Length(actions_len),
            Constraint::Length(1),
            Constraint::Length(3),
            Constraint::Min(0),
        ]
    } else {
        vec![
            Constraint::Length(1),
            Constraint::Length(4),
            Constraint::Length(1),
            Constraint::Length(actions_len),
            Constraint::Min(0),
        ]
    };
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(col);

    // Target summary card
    let branch_text = match (state.branch.as_deref(), state.files_counted) {
        (Some(b), Some(n)) => format!("{} ({n} files)", sanitize_terminal_text(b)),
        (Some(b), None) => sanitize_terminal_text(b),
        (None, Some(n)) => format!("{n} files"),
        (None, None) => "local directory".to_owned(),
    };
    let auth_text = match state.auth_source.as_deref() {
        Some(src) => truncate_chars(src, 34),
        None if state.key_present => "configured".to_owned(),
        None => "run setup to configure".to_owned(),
    };
    let repo_str = truncate_chars(&state.repo_path, 38);
    let model_str = truncate_chars(&state.model, 38);

    let target_lines = vec![
        Line::from(vec![
            Span::styled("Target   ", Style::default().fg(TEXT_MUTED)),
            Span::styled(format!("{repo_str:<38}"), Style::default().fg(TEXT_PRIMARY)),
            Span::styled("  Scope  ", Style::default().fg(TEXT_MUTED)),
            Span::styled(branch_text, Style::default().fg(TEXT_SECONDARY)),
        ]),
        Line::from(vec![
            Span::styled("Model    ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                format!("{model_str:<38}"),
                Style::default().fg(TEXT_PRIMARY),
            ),
            Span::styled("  Auth   ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                auth_text,
                Style::default().fg(if badge_ok { SUCCESS } else { WARN }),
            ),
        ]),
    ];
    frame.render_widget(
        Paragraph::new(target_lines).block(card_block(Some("Target"), false)),
        rows[1],
    );

    // Action cards
    let items: Vec<ListItem> = HomeAction::ALL
        .iter()
        .enumerate()
        .map(|(idx, action)| {
            let active = idx == state.selected;
            let row_style = if active {
                Style::default().bg(SURFACE_ACTIVE)
            } else {
                Style::default()
            };
            let marker = if active { "▸ " } else { "  " };
            let marker_style = if active {
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT_MUTED)
            };
            let title_style = if active {
                Style::default()
                    .fg(TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT_PRIMARY)
            };

            if compact {
                ListItem::new(Line::from(vec![
                    Span::styled(marker, marker_style),
                    Span::styled(format!("{:<30}", action.label()), title_style),
                    Span::styled("  ", Style::default()),
                    Span::styled(
                        action.description(),
                        Style::default().fg(if active { TEXT_SECONDARY } else { TEXT_MUTED }),
                    ),
                ]))
                .style(row_style)
            } else {
                ListItem::new(vec![
                    Line::from(vec![
                        Span::styled(marker, marker_style),
                        Span::styled(action.label(), title_style),
                    ]),
                    Line::from(vec![
                        Span::raw("  "),
                        Span::styled(
                            action.description(),
                            Style::default().fg(if active { TEXT_SECONDARY } else { TEXT_MUTED }),
                        ),
                    ]),
                ])
                .style(row_style)
            }
        })
        .collect();
    frame.render_widget(
        List::new(items).block(card_block(Some("Actions"), true)),
        rows[3],
    );

    if let Some(ref summary) = state.last_summary {
        let last_line = Line::from(vec![
            Span::styled("Last run ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                truncate_chars(summary, col.width.saturating_sub(28) as usize),
                Style::default().fg(TEXT_PRIMARY),
            ),
            Span::styled("   [l] inspect", Style::default().fg(ACCENT)),
        ]);
        frame.render_widget(
            Paragraph::new(vec![last_line]).block(card_block(Some("Recent Results"), false)),
            rows[5],
        );
    }

    render_keycap_bar(
        frame,
        root[2],
        &[
            ("↑↓", "navigate"),
            ("Enter", "select"),
            ("s", "setup"),
            ("l", "last results"),
            ("d", "doctor"),
            ("q", "quit"),
        ],
    );
}

pub fn render_setup(frame: &mut Frame, state: &SetupState) {
    let area = frame.area();
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(10),
            Constraint::Length(2),
        ])
        .split(area);

    let prov = state.selected_provider();
    let cred_ok = state.credential_detected();
    let badge_label = if cred_ok {
        format!("{} ✓", prov.short_label())
    } else {
        prov.short_label().to_owned()
    };
    render_top_header(
        frame,
        root[0],
        "SentryTower Setup",
        Some(state.selected_model()),
        Some((&badge_label, cred_ok)),
    );

    let col = centered_column(root[1], 92);
    let body = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(1),
        ])
        .split(col);

    // Step indicator bar
    let step_idx = state.step.index();
    let step_span = |num: usize, name: &str| -> Vec<Span<'static>> {
        let (glyph, style) = if num < step_idx {
            (
                "✓",
                Style::default().fg(SUCCESS).add_modifier(Modifier::BOLD),
            )
        } else if num == step_idx {
            (
                "●",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            )
        } else {
            ("○", Style::default().fg(TEXT_MUTED))
        };
        let label_style = if num == step_idx {
            Style::default()
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(TEXT_SECONDARY)
        };
        vec![
            Span::styled(format!("{glyph} {num} "), style),
            Span::styled(name.to_owned(), label_style),
        ]
    };

    let mut progress_spans = Vec::new();
    progress_spans.extend(step_span(1, "Provider"));
    progress_spans.push(Span::styled("   ─   ", Style::default().fg(BORDER_MUTED)));
    progress_spans.extend(step_span(2, "Credentials"));
    progress_spans.push(Span::styled("   ─   ", Style::default().fg(BORDER_MUTED)));
    progress_spans.extend(step_span(3, "Model & Depth"));

    frame.render_widget(
        Paragraph::new(Line::from(progress_spans)).block(card_block(None, false)),
        body[1],
    );

    let compact = area.height < 28;
    match state.step {
        SetupStep::Provider => {
            let card_h = if compact {
                (SetupProvider::ALL.len() as u16) + 2
            } else {
                (SetupProvider::ALL.len() as u16 * 2) + 2
            };
            let split = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(card_h), Constraint::Min(0)])
                .split(body[2]);
            let items: Vec<ListItem> = SetupProvider::ALL
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    let active = i == state.provider_idx;
                    let detected = match p {
                        SetupProvider::OpenAiCodex => {
                            state.codex_source.is_some() && !state.codex_needs_relogin
                        }
                        SetupProvider::OpenAi => state.openai_env,
                        SetupProvider::OpenRouter => state.openrouter_env,
                        SetupProvider::Custom => false,
                    };
                    let marker = if active { "▸ " } else { "  " };
                    let marker_style = if active {
                        Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(TEXT_MUTED)
                    };
                    let mut line1_spans = vec![
                        Span::styled(marker, marker_style),
                        Span::styled(
                            p.label(),
                            Style::default().fg(TEXT_PRIMARY).add_modifier(if active {
                                Modifier::BOLD
                            } else {
                                Modifier::empty()
                            }),
                        ),
                    ];
                    if detected {
                        line1_spans.push(Span::styled(
                            "  [detected]",
                            Style::default().fg(SUCCESS).add_modifier(Modifier::BOLD),
                        ));
                    } else if *p == SetupProvider::OpenAiCodex && state.codex_needs_relogin {
                        line1_spans.push(Span::styled("  [expired]", Style::default().fg(WARN)));
                    }

                    let row_style = if active {
                        Style::default().bg(SURFACE_ACTIVE)
                    } else {
                        Style::default()
                    };

                    if compact {
                        ListItem::new(Line::from(line1_spans)).style(row_style)
                    } else {
                        ListItem::new(vec![
                            Line::from(line1_spans),
                            Line::from(vec![
                                Span::raw("  "),
                                Span::styled(
                                    p.description(),
                                    Style::default().fg(if active {
                                        TEXT_SECONDARY
                                    } else {
                                        TEXT_MUTED
                                    }),
                                ),
                            ]),
                        ])
                        .style(row_style)
                    }
                })
                .collect();
            frame.render_widget(
                List::new(items).block(card_block(Some("Step 1/3 · Select Provider"), true)),
                split[0],
            );
        }
        SetupStep::Credentials => {
            render_setup_credentials(frame, body[2], state);
        }
        SetupStep::ModelAndDepth => {
            render_setup_model_and_depth(frame, body[2], state);
        }
    }

    let footer_hints: Vec<(&str, &str)> = match state.step {
        SetupStep::Provider => vec![
            ("↑↓", "choose provider"),
            ("Enter", "next"),
            ("Esc", "cancel"),
        ],
        SetupStep::Credentials => match prov {
            SetupProvider::OpenAiCodex => {
                vec![
                    ("Enter", "continue"),
                    ("BackTab", "back"),
                    ("Esc", "cancel"),
                ]
            }
            SetupProvider::OpenRouter => vec![
                ("Space", "toggle US residency"),
                ("Enter", "next"),
                ("BackTab", "back"),
                ("Esc", "cancel"),
            ],
            SetupProvider::Custom => vec![
                ("Tab", "switch field"),
                ("Enter", "next"),
                ("BackTab", "back"),
                ("Esc", "cancel"),
            ],
            SetupProvider::OpenAi => {
                vec![("Enter", "next"), ("BackTab", "back"), ("Esc", "cancel")]
            }
        },
        SetupStep::ModelAndDepth => vec![
            ("↑↓", "model"),
            ("←→", "budget depth"),
            ("Enter", "save config"),
            ("BackTab", "back"),
            ("Esc", "cancel"),
        ],
    };
    render_keycap_bar(frame, root[2], &footer_hints);
}

fn render_setup_credentials(frame: &mut Frame, area: Rect, state: &SetupState) {
    let prov = state.selected_provider();
    let mut lines: Vec<Line<'_>> = Vec::new();
    let masked: String = "●".repeat(state.api_key_input.chars().count().min(48));

    match prov {
        SetupProvider::OpenAiCodex => {
            lines.push(Line::from(vec![
                Span::styled("Provider  ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    "OpenAI Codex subscription",
                    Style::default()
                        .fg(TEXT_PRIMARY)
                        .add_modifier(Modifier::BOLD),
                ),
            ]));
            lines.push(Line::from(""));
            if let Some(ref src) = state.codex_source {
                let clean_src = sanitize_terminal_text(src);
                if state.codex_needs_relogin {
                    lines.push(Line::from(vec![
                        Span::styled("! ", Style::default().fg(WARN).add_modifier(Modifier::BOLD)),
                        Span::styled(
                            format!(
                                "Codex credentials in {clean_src} are expired and have no refresh token."
                            ),
                            Style::default().fg(WARN),
                        ),
                    ]));
                    lines.push(Line::from(Span::styled(
                        "  Run `codex login` in a terminal or set OPENAI_CODEX_ACCESS_TOKEN.",
                        Style::default().fg(TEXT_SECONDARY),
                    )));
                } else {
                    lines.push(Line::from(vec![
                        Span::styled(
                            "✓ ",
                            Style::default().fg(SUCCESS).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!("Detected Codex OAuth credentials in {clean_src}."),
                            Style::default().fg(TEXT_PRIMARY),
                        ),
                    ]));
                    if let Some(ref acct) = state.codex_account_id {
                        lines.push(Line::from(vec![
                            Span::styled("  Account   ", Style::default().fg(TEXT_MUTED)),
                            Span::styled(
                                sanitize_terminal_text(acct),
                                Style::default().fg(TEXT_SECONDARY),
                            ),
                        ]));
                    }
                    lines.push(Line::from(Span::styled(
                        "  Token values stay masked. Press Enter to choose a Codex model.",
                        Style::default().fg(TEXT_SECONDARY),
                    )));
                }
            } else {
                lines.push(Line::from(vec![
                    Span::styled("○ ", Style::default().fg(WARN).add_modifier(Modifier::BOLD)),
                    Span::styled(
                        "No ~/.codex/auth.json file found.",
                        Style::default().fg(TEXT_PRIMARY),
                    ),
                ]));
                lines.push(Line::from(Span::styled(
                    "  Sign in with Codex CLI (`codex login`) or set OPENAI_CODEX_ACCESS_TOKEN.",
                    Style::default().fg(TEXT_SECONDARY),
                )));
                lines.push(Line::from(Span::styled(
                    "  You can continue and finish model setup now.",
                    Style::default().fg(TEXT_MUTED),
                )));
            }
        }
        SetupProvider::OpenAi | SetupProvider::OpenRouter => {
            let (env_name, env_present) = if prov == SetupProvider::OpenAi {
                ("OPENAI_API_KEY", state.openai_env)
            } else {
                ("OPENROUTER_API_KEY", state.openrouter_env)
            };
            lines.push(Line::from(vec![
                Span::styled("Environment  ", Style::default().fg(TEXT_MUTED)),
                if env_present {
                    Span::styled(format!("{env_name} detected"), Style::default().fg(SUCCESS))
                } else if state.generic_env {
                    Span::styled("SENTRYTOWER_API_KEY detected", Style::default().fg(SUCCESS))
                } else if let Some(ref src) = state.stored_credentials {
                    Span::styled(
                        format!("Stored in {}", sanitize_terminal_text(src)),
                        Style::default().fg(SUCCESS),
                    )
                } else {
                    Span::styled(
                        format!("{env_name} not set in environment"),
                        Style::default().fg(TEXT_SECONDARY),
                    )
                },
            ]));
            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled("API key  ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    if masked.is_empty() {
                        "(optional if already set in environment)".to_owned()
                    } else {
                        masked
                    },
                    Style::default().fg(if state.api_key_input.is_empty() {
                        TEXT_MUTED
                    } else {
                        ACCENT
                    }),
                ),
            ]));
            lines.push(Line::from(Span::styled(
                "Saved with mode 0600 to ~/.config/sentrytower/credentials when entered.",
                Style::default().fg(TEXT_MUTED),
            )));
            if prov == SetupProvider::OpenRouter {
                lines.push(Line::from(""));
                let box_mark = if state.us_residency { "[x]" } else { "[ ]" };
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("{box_mark} "),
                        Style::default()
                            .fg(if state.us_residency {
                                SUCCESS
                            } else {
                                TEXT_MUTED
                            })
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        "Enforce US zero-data-retention providers (OpenRouter)  [Space]",
                        Style::default().fg(TEXT_PRIMARY),
                    ),
                ]));
            }
        }
        SetupProvider::Custom => {
            let url_focused = state.custom_focus == CustomCredentialFocus::BaseUrl;
            lines.push(Line::from(vec![
                Span::styled(
                    if url_focused {
                        "▸ Base URL  "
                    } else {
                        "  Base URL  "
                    },
                    Style::default().fg(if url_focused { ACCENT } else { TEXT_MUTED }),
                ),
                Span::styled(
                    if state.base_url_input.is_empty() {
                        "http://localhost:8000/v1".to_owned()
                    } else {
                        sanitize_terminal_text(state.base_url_input.as_str())
                    },
                    Style::default().fg(TEXT_PRIMARY),
                ),
            ]));
            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled(
                    if !url_focused {
                        "▸ API Key   "
                    } else {
                        "  API Key   "
                    },
                    Style::default().fg(if !url_focused { ACCENT } else { TEXT_MUTED }),
                ),
                Span::styled(
                    if masked.is_empty() {
                        "(optional bearer token)".to_owned()
                    } else {
                        masked
                    },
                    Style::default().fg(if state.api_key_input.is_empty() {
                        TEXT_MUTED
                    } else {
                        ACCENT
                    }),
                ),
            ]));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Press Tab to switch between Base URL and API Key.",
                Style::default().fg(TEXT_SECONDARY),
            )));
        }
    }

    let card_h = (lines.len() as u16 + 3).min(area.height);
    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(card_h), Constraint::Min(0)])
        .split(area);
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(card_block(Some("Step 2/3 · Credentials"), true)),
        split[0],
    );
}

fn render_setup_model_and_depth(frame: &mut Frame, area: Rect, state: &SetupState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(6),
            Constraint::Length(1),
            Constraint::Length(4),
        ])
        .split(area);

    let list_inner_rows = chunks[0].height.saturating_sub(2) as usize;
    let total = state.model_choices.len();
    let offset = if list_inner_rows > 0 && state.model_idx >= list_inner_rows {
        state.model_idx + 1 - list_inner_rows
    } else {
        0
    };

    let items: Vec<ListItem> = state
        .model_choices
        .iter()
        .enumerate()
        .skip(offset)
        .take(list_inner_rows.max(1))
        .map(|(i, m)| {
            let active = i == state.model_idx;
            let marker = if active { "▸ " } else { "  " };
            ListItem::new(Line::from(vec![
                Span::styled(
                    marker,
                    Style::default().fg(if active { ACCENT } else { TEXT_MUTED }),
                ),
                Span::styled(
                    sanitize_terminal_text(m.as_str()),
                    Style::default().fg(TEXT_PRIMARY).add_modifier(if active {
                        Modifier::BOLD
                    } else {
                        Modifier::empty()
                    }),
                ),
            ]))
            .style(if active {
                Style::default().bg(SURFACE_ACTIVE)
            } else {
                Style::default()
            })
        })
        .collect();

    let model_title = format!(
        "Step 3/3 · Model ({}/{})",
        state.model_idx + 1,
        total.max(1)
    );
    frame.render_widget(
        List::new(items).block(card_block(Some(&model_title), true)),
        chunks[0],
    );

    // Depth pill bar
    let mut depth_spans = vec![Span::styled("Budget  ", Style::default().fg(TEXT_MUTED))];
    for (idx, preset) in DepthPreset::ALL.iter().enumerate() {
        if idx > 0 {
            depth_spans.push(Span::raw("  "));
        }
        let active = idx == state.depth_idx;
        let usd = micros_to_usd(preset.cost_cap_micro_usd());
        let label = format!(" {} (${usd:.2}) ", preset.as_str());
        let style = if active {
            Style::default()
                .fg(TEXT_PRIMARY)
                .bg(SURFACE_ACTIVE)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(TEXT_SECONDARY)
        };
        if active {
            depth_spans.push(Span::styled("▸", Style::default().fg(ACCENT)));
        }
        depth_spans.push(Span::styled(label, style));
    }
    let summary_line = Line::from(vec![
        Span::styled("Write    ", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            "~/.config/sentrytower/config.toml  ·  ",
            Style::default().fg(TEXT_SECONDARY),
        ),
        Span::styled(
            sanitize_terminal_text(state.selected_model()),
            Style::default().fg(ACCENT),
        ),
    ]);

    frame.render_widget(
        Paragraph::new(vec![Line::from(depth_spans), summary_line])
            .block(card_block(Some("Depth & Config"), false)),
        chunks[2],
    );
}

pub fn render_live_audit(frame: &mut Frame, state: &LiveAuditState) {
    let area = frame.area();
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(5),
            Constraint::Min(10),
            Constraint::Length(2),
        ])
        .split(area);

    let model_opt = (!state.model.is_empty()).then_some(state.model.as_str());
    let status_label = state.finished_status.as_deref().unwrap_or(&state.route);
    let badge_ok = state.finished_status.as_deref() != Some("failed");
    render_top_header(
        frame,
        root[0],
        "SentryTower Audit",
        model_opt,
        Some((status_label, badge_ok)),
    );

    // Top progress + metrics card
    let progress_area = centered_column(root[1], root[1].width);
    let ratio = state.progress_ratio();
    let pct = (ratio * 100.0).round() as u16;
    let cache_str = state
        .cache_hit_ratio
        .map(|r| format!("{:.0}%", r * 100.0))
        .unwrap_or_else(|| "--".to_owned());

    let repo_title = format!("Repository · {}", state.repo_name);
    let metric_block = card_block(Some(&repo_title), false);
    let metric_inner = metric_block.inner(progress_area);
    frame.render_widget(metric_block, progress_area);

    let metric_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(metric_inner);

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("Route ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                sanitize_terminal_text(&state.route),
                Style::default().fg(TEXT_PRIMARY),
            ),
            Span::styled("   Files ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                state.files_counted.to_string(),
                Style::default().fg(TEXT_PRIMARY),
            ),
            Span::styled("   Stage ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                sanitize_terminal_text(&state.active_stage),
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled("   Elapsed ", Style::default().fg(TEXT_MUTED)),
            Span::styled(state.elapsed_display(), Style::default().fg(TEXT_PRIMARY)),
        ])),
        metric_rows[0],
    );

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("Spend ", Style::default().fg(TEXT_MUTED)),
            Span::styled(state.spend_display(), Style::default().fg(TEXT_PRIMARY)),
            Span::styled("   Tokens ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                state.committed_tokens.to_string(),
                Style::default().fg(TEXT_PRIMARY),
            ),
            Span::styled("   Cache ", Style::default().fg(TEXT_MUTED)),
            Span::styled(cache_str, Style::default().fg(TEXT_PRIMARY)),
            Span::styled("   Calls ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                state.calls_succeeded.to_string(),
                Style::default().fg(TEXT_PRIMARY),
            ),
            Span::styled("   Read ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                format!("{} file(s)", state.files_read.len()),
                Style::default().fg(TEXT_PRIMARY),
            ),
        ])),
        metric_rows[1],
    );

    let gauge = LineGauge::default()
        .filled_style(Style::default().fg(ACCENT))
        .unfilled_style(Style::default().fg(BORDER_MUTED))
        .line_set(symbols::line::THICK)
        .ratio(ratio)
        .label(Span::styled(
            format!("{pct}%"),
            Style::default()
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ));
    frame.render_widget(gauge, metric_rows[2]);

    // Split body: Left (Stages + Activity) | gap | Right (Findings)
    let body_area = centered_column(root[2], root[2].width);
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(52),
            Constraint::Length(1),
            Constraint::Percentage(48),
        ])
        .split(body_area);

    // Left pane: stage checklist + tool activity stream
    let left_block = card_block(Some("Stages & Activity"), true);
    let left_inner = left_block.inner(cols[0]);
    frame.render_widget(left_block, cols[0]);

    let stage_rows = (state.stages.len() as u16).min(left_inner.height.saturating_div(2).max(2));
    let left_split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(stage_rows),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(3),
        ])
        .split(left_inner);

    let stage_lines: Vec<Line<'_>> = state
        .stages
        .iter()
        .map(|s| {
            let (glyph, g_style, l_style) = match s.status {
                StageStatus::Done => (
                    "✓",
                    Style::default().fg(SUCCESS).add_modifier(Modifier::BOLD),
                    Style::default().fg(TEXT_SECONDARY),
                ),
                StageStatus::Active => (
                    "●",
                    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                    Style::default()
                        .fg(TEXT_PRIMARY)
                        .add_modifier(Modifier::BOLD),
                ),
                StageStatus::Pending => (
                    "○",
                    Style::default().fg(TEXT_MUTED),
                    Style::default().fg(TEXT_MUTED),
                ),
            };
            let mut spans = vec![
                Span::styled(format!("{glyph} "), g_style),
                Span::styled(sanitize_terminal_text(&s.label), l_style),
            ];
            if s.status == StageStatus::Active
                && let Some(ref detail) = s.detail
            {
                spans.push(Span::styled(
                    format!(" · {}", truncate_chars(detail, 28)),
                    Style::default().fg(TEXT_SECONDARY),
                ));
            }
            Line::from(spans)
        })
        .collect();
    frame.render_widget(Paragraph::new(stage_lines), left_split[0]);

    let divider = "─".repeat(left_split[1].width as usize);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            divider,
            Style::default().fg(BORDER_MUTED),
        ))),
        left_split[1],
    );

    let active_tool_line = match state.active_tool {
        Some(ref t) => Line::from(vec![
            Span::styled(
                "▸ ",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                truncate_chars(t, left_split[2].width.saturating_sub(3) as usize),
                Style::default().fg(TEXT_PRIMARY),
            ),
        ]),
        None => Line::from(Span::styled(
            truncate_chars(&state.stage_detail, left_split[2].width as usize),
            Style::default().fg(TEXT_SECONDARY),
        )),
    };
    frame.render_widget(Paragraph::new(active_tool_line), left_split[2]);

    let max_logs = left_split[3].height as usize;
    let start_log = state.log_lines.len().saturating_sub(max_logs);
    let log_items: Vec<ListItem> = state.log_lines[start_log..]
        .iter()
        .map(|l| {
            ListItem::new(Line::from(Span::styled(
                truncate_chars(l, left_split[3].width as usize),
                Style::default().fg(TEXT_SECONDARY),
            )))
        })
        .collect();
    frame.render_widget(List::new(log_items), left_split[3]);

    // Right pane: severity counters + live finding previews
    let (crit, high, med, low) = state.severity_counts();
    let total_shown = state.findings_count.max(state.live_findings.len());
    let right_title = format!("Findings ({total_shown})");
    let right_block = card_block(Some(&right_title), false);
    let right_inner = right_block.inner(cols[2]);
    frame.render_widget(right_block, cols[2]);

    let right_split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(2), Constraint::Min(3)])
        .split(right_inner);

    let counts_line = Line::from(vec![
        Span::styled(
            format!(" CRIT {crit} "),
            if crit > 0 {
                severity_pill("critical").1
            } else {
                Style::default().fg(TEXT_MUTED)
            },
        ),
        Span::raw("  "),
        Span::styled(
            format!(" HIGH {high} "),
            if high > 0 {
                Style::default().fg(HIGH_FG).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT_MUTED)
            },
        ),
        Span::raw("  "),
        Span::styled(
            format!(" MED {med} "),
            if med > 0 {
                Style::default().fg(MED_FG).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT_MUTED)
            },
        ),
        Span::raw("  "),
        Span::styled(
            format!(" LOW {low} "),
            if low > 0 {
                Style::default().fg(LOW_FG)
            } else {
                Style::default().fg(TEXT_MUTED)
            },
        ),
    ]);
    frame.render_widget(Paragraph::new(counts_line), right_split[0]);

    if state.live_findings.is_empty() {
        let placeholder = if state.finished_status.is_some() {
            "No confirmed security findings."
        } else {
            "Confirmed findings appear here during the audit."
        };
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                placeholder,
                Style::default().fg(TEXT_MUTED),
            )))
            .wrap(Wrap { trim: false }),
            right_split[1],
        );
    } else {
        let max_items = right_split[1].height.saturating_div(2).max(1) as usize;
        let skip_n = state.live_findings.len().saturating_sub(max_items);
        let finding_items: Vec<ListItem> = state.live_findings[skip_n..]
            .iter()
            .map(|f| {
                let (pill, pill_style) = severity_pill(&f.severity);
                let title_w = right_split[1].width.saturating_sub(9) as usize;
                let loc = if f.path.is_empty() {
                    String::new()
                } else {
                    format!("{}:{}", f.path, f.start_line)
                };
                ListItem::new(vec![
                    Line::from(vec![
                        Span::styled(pill, pill_style),
                        Span::raw(" "),
                        Span::styled(
                            truncate_chars(&f.title, title_w),
                            Style::default().fg(TEXT_PRIMARY),
                        ),
                    ]),
                    Line::from(vec![
                        Span::raw("       "),
                        Span::styled(
                            truncate_chars(&loc, right_split[1].width.saturating_sub(8) as usize),
                            Style::default().fg(TEXT_MUTED),
                        ),
                    ]),
                ])
            })
            .collect();
        frame.render_widget(List::new(finding_items), right_split[1]);
    }

    render_keycap_bar(frame, root[3], &[("Ctrl+C", "cancel audit")]);
}

pub fn render_results(frame: &mut Frame, state: &ResultsViewState) {
    let area = frame.area();
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(4),
            Constraint::Min(10),
            Constraint::Length(2),
        ])
        .split(area);

    let status_ok = matches!(state.status.as_str(), "complete" | "clean" | "ok");
    let status_badge = if status_ok {
        format!("{} ✓", state.status)
    } else {
        state.status.clone()
    };
    render_top_header(
        frame,
        root[0],
        "SentryTower Results",
        Some(&state.route),
        Some((&status_badge, status_ok)),
    );

    // Top summary bar
    let (crit, high, med, low) = state.severity_counts();
    let summary_area = centered_column(root[1], root[1].width);
    let mut row1 = vec![
        Span::styled(
            format!(" CRIT {crit} "),
            if crit > 0 {
                severity_pill("critical").1
            } else {
                Style::default().fg(TEXT_MUTED)
            },
        ),
        Span::raw("  "),
        Span::styled(
            format!(" HIGH {high} "),
            if high > 0 {
                Style::default().fg(HIGH_FG).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT_MUTED)
            },
        ),
        Span::raw("  "),
        Span::styled(
            format!(" MED {med} "),
            if med > 0 {
                Style::default().fg(MED_FG).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT_MUTED)
            },
        ),
        Span::raw("  "),
        Span::styled(format!(" LOW {low} "), Style::default().fg(LOW_FG)),
        Span::styled(
            format!("   Total: {}", state.findings.len()),
            Style::default().fg(TEXT_PRIMARY),
        ),
    ];
    if let Some(secs) = state.duration_secs {
        row1.push(Span::styled(
            format!("   Duration: {secs:.1}s"),
            Style::default().fg(TEXT_SECONDARY),
        ));
    }
    if let Some(micros) = state.spent_micro_usd {
        row1.push(Span::styled(
            format!("   Spend: ${:.4}", micros_to_usd(micros)),
            Style::default().fg(TEXT_SECONDARY),
        ));
    }

    let files_summary = if state.outputs.is_empty() {
        "run.json, findings.json".to_owned()
    } else {
        state
            .outputs
            .iter()
            .map(|(_, name)| name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let row2 = Line::from(vec![
        Span::styled(" Outputs  ", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            truncate_chars(
                &format!("{} ({files_summary})", state.out_dir),
                summary_area.width.saturating_sub(14) as usize,
            ),
            Style::default().fg(TEXT_SECONDARY),
        ),
    ]);
    frame.render_widget(
        Paragraph::new(vec![Line::from(row1), row2]).block(card_block(Some("Summary"), false)),
        summary_area,
    );

    // Master-detail split
    let body_area = centered_column(root[2], root[2].width);
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(40),
            Constraint::Length(1),
            Constraint::Percentage(60),
        ])
        .split(body_area);

    let list_title = format!("Findings ({})", state.findings.len());
    if state.findings.is_empty() {
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(""),
                Line::from(Span::styled(
                    "No findings reported in this audit.",
                    Style::default().fg(SUCCESS),
                )),
            ])
            .block(card_block(Some(&list_title), true)),
            cols[0],
        );
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "Select another run or view reports in the output directory.",
                Style::default().fg(TEXT_MUTED),
            )))
            .block(card_block(Some("Inspector"), false)),
            cols[2],
        );
    } else {
        let visible_items = cols[0].height.saturating_sub(2).saturating_div(2).max(1) as usize;
        let offset = if state.selected >= visible_items {
            state.selected + 1 - visible_items
        } else {
            0
        };
        let list_items: Vec<ListItem> = state
            .findings
            .iter()
            .enumerate()
            .skip(offset)
            .take(visible_items)
            .map(|(idx, f)| {
                let active = idx == state.selected;
                let (pill, pill_style) = severity_pill(&f.severity);
                let cwe = f.cwe.first().map(String::as_str).unwrap_or("-");
                let loc = f
                    .primary_location()
                    .map(|l| format!("{}:{}", l.path, l.start_line))
                    .unwrap_or_default();
                let marker = if active { "▸ " } else { "  " };
                let title_w = cols[0].width.saturating_sub(14) as usize;
                ListItem::new(vec![
                    Line::from(vec![
                        Span::styled(
                            marker,
                            Style::default().fg(if active { ACCENT } else { TEXT_MUTED }),
                        ),
                        Span::styled(pill, pill_style),
                        Span::raw(" "),
                        Span::styled(
                            truncate_chars(&f.title, title_w),
                            Style::default().fg(TEXT_PRIMARY).add_modifier(if active {
                                Modifier::BOLD
                            } else {
                                Modifier::empty()
                            }),
                        ),
                    ]),
                    Line::from(vec![
                        Span::raw("         "),
                        Span::styled(sanitize_terminal_text(cwe), Style::default().fg(ACCENT)),
                        Span::raw("  "),
                        Span::styled(
                            truncate_chars(&loc, cols[0].width.saturating_sub(20) as usize),
                            Style::default().fg(TEXT_MUTED),
                        ),
                    ]),
                ])
                .style(if active {
                    Style::default().bg(SURFACE_ACTIVE)
                } else {
                    Style::default()
                })
            })
            .collect();
        frame.render_widget(
            List::new(list_items).block(card_block(Some(&list_title), true)),
            cols[0],
        );

        let selected = &state.findings[state.selected];
        let (pill, pill_style) = severity_pill(&selected.severity);
        let loc_line = selected
            .primary_location()
            .map(|l| format!("{}:{}-{}", l.path, l.start_line, l.end_line))
            .unwrap_or_else(|| "-".to_owned());
        let unit_str = selected
            .unit
            .as_deref()
            .map(|u| format!("  (unit: {u})"))
            .unwrap_or_default();
        let cwes = if selected.cwe.is_empty() {
            "-".to_owned()
        } else {
            selected.cwe.join(", ")
        };
        let conf_str = selected
            .confidence
            .map(|c| format!(" · {:.0}% confidence", c * 100.0))
            .unwrap_or_default();

        let mut detail_lines = vec![
            Line::from(Span::styled(
                sanitize_terminal_text(selected.title.as_str()),
                Style::default()
                    .fg(TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(vec![
                Span::styled(pill, pill_style),
                Span::raw("  "),
                Span::styled(sanitize_terminal_text(&cwes), Style::default().fg(ACCENT)),
                Span::styled(
                    format!(
                        " · {} · {}{}",
                        sanitize_terminal_text(&selected.verification_status),
                        sanitize_terminal_text(&selected.engine),
                        conf_str
                    ),
                    Style::default().fg(TEXT_SECONDARY),
                ),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled("Location  ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    sanitize_terminal_text(&loc_line),
                    Style::default().fg(TEXT_PRIMARY),
                ),
                Span::styled(
                    sanitize_terminal_text(&unit_str),
                    Style::default().fg(TEXT_SECONDARY),
                ),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                "Evidence",
                Style::default()
                    .fg(TEXT_SECONDARY)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                sanitize_terminal_text(selected.evidence.as_str()),
                Style::default().fg(TEXT_PRIMARY),
            )),
            Line::from(""),
            Line::from(Span::styled(
                "Trigger conditions",
                Style::default()
                    .fg(TEXT_SECONDARY)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                sanitize_terminal_text(selected.exploit_conditions.as_str()),
                Style::default().fg(TEXT_PRIMARY),
            )),
        ];

        if !state.selected_snippet.is_empty() {
            detail_lines.push(Line::from(""));
            detail_lines.push(Line::from(Span::styled(
                "Source context",
                Style::default()
                    .fg(TEXT_SECONDARY)
                    .add_modifier(Modifier::BOLD),
            )));
            let max_code_w = cols[2].width.saturating_sub(14) as usize;
            for snip in &state.selected_snippet {
                let marker = if snip.highlighted { "▶" } else { " " };
                let row_style = if snip.highlighted {
                    Style::default().bg(SURFACE_ACTIVE)
                } else {
                    Style::default()
                };
                detail_lines.push(
                    Line::from(vec![
                        Span::styled(
                            marker,
                            Style::default().fg(if snip.highlighted { ERROR } else { TEXT_MUTED }),
                        ),
                        Span::styled(
                            format!("{:>4} │ ", snip.line_no),
                            Style::default().fg(TEXT_MUTED),
                        ),
                        Span::styled(
                            truncate_chars(&snip.text, max_code_w),
                            Style::default().fg(if snip.highlighted {
                                TEXT_PRIMARY
                            } else {
                                TEXT_SECONDARY
                            }),
                        ),
                    ])
                    .style(row_style),
                );
            }
        }

        frame.render_widget(
            Paragraph::new(detail_lines)
                .wrap(Wrap { trim: false })
                .scroll((state.detail_scroll, 0))
                .block(card_block(Some("Finding Inspector"), false)),
            cols[2],
        );
    }

    render_keycap_bar(
        frame,
        root[3],
        &[
            ("↑↓", "select finding"),
            ("PgUp/PgDn", "scroll detail"),
            ("Enter/q", "close"),
        ],
    );
}
