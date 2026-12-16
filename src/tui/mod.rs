//! Interactive ratatui + crossterm terminal runner (`--features tui` only).
//! Automatically falls back to plain mode when stdout/stdin is not a TTY or `--plain` is set.

pub mod render;
pub mod state;

use crate::audit::{
    AuditError, AuditOutcome, AuditRequest, EXIT_OK, EXIT_USAGE, run_audit_with_profile,
};
use crate::budget::micros_to_usd;
use crate::config::{Config, user_config_path, write_user_config_with_profile};
use crate::credentials::save_credentials_file;
use crate::events::AuditEventBus;
use crate::findings::OutputFinding;
use crate::profile::AuditProfile;
use crate::strategy::OpenProfile;
use crate::tui::render::{render_home_with_title, render_live_audit, render_results, render_setup};
use crate::tui::state::{
    HomeAction, HomeState, LiveAuditState, ResultsViewState, SetupState, SetupStep,
};
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use std::io::{self, IsTerminal};
use std::sync::Arc;
use std::time::Duration;

pub fn is_interactive_tty(plain: bool) -> bool {
    if plain || std::env::var("SENTRYTOWER_PLAIN").is_ok_and(|v| !v.is_empty()) {
        return false;
    }
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Terminal<CrosstermBackend<io::Stdout>>> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(stdout);
        Terminal::new(backend)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

pub fn run_home_tui_with_profile(
    config: &Config,
    last_summary: Option<String>,
    profile: &dyn AuditProfile,
) -> io::Result<HomeAction> {
    let _guard = TerminalGuard;
    let mut terminal = TerminalGuard::enter()?;
    let (key, _) = config.api_key();
    let custom_key = profile.auth_extension().is_some_and(|e| {
        e.handles_model(&config.default_model) && e.credential_source(config).is_some()
    });
    let mut state = HomeState::new(
        config.default_model.clone(),
        key.is_some() || custom_key,
        last_summary,
    );
    let title = format!("{} {}", profile.tool_display_name(), profile.tool_version());

    loop {
        terminal.draw(|f| render_home_with_title(f, &state, &title))?;
        if event::poll(Duration::from_millis(100))?
            && let Event::Key(k) = event::read()?
            && k.kind == KeyEventKind::Press
        {
            match k.code {
                KeyCode::Up | KeyCode::Char('k') => state.move_up(),
                KeyCode::Down | KeyCode::Char('j') => state.move_down(),
                KeyCode::Enter => return Ok(state.current_action()),
                KeyCode::Esc | KeyCode::Char('q') => return Ok(HomeAction::Quit),
                _ => {}
            }
        }
    }
}

pub fn run_home_tui(config: &Config, last_summary: Option<String>) -> io::Result<HomeAction> {
    run_home_tui_with_profile(config, last_summary, &OpenProfile)
}

pub fn run_setup_tui_with_profile(
    config_profile: Option<&str>,
    profile: &dyn AuditProfile,
) -> Result<i32, String> {
    let _guard = TerminalGuard;
    let mut terminal =
        TerminalGuard::enter().map_err(|e| format!("cannot initialize terminal: {e}"))?;
    let primary = profile
        .default_role_model("default")
        .unwrap_or_else(|| crate::policies::default_model().to_owned());
    let mut state = SetupState::new_with_models(
        config_profile.map(str::to_owned),
        &primary,
        profile.catalog().code_audit_model_ids(),
    );

    loop {
        terminal
            .draw(|f| render_setup(f, &state))
            .map_err(|e| format!("render error: {e}"))?;
        if event::poll(Duration::from_millis(100)).map_err(|e| e.to_string())?
            && let Event::Key(k) = event::read().map_err(|e| e.to_string())?
            && k.kind == KeyEventKind::Press
        {
            match k.code {
                KeyCode::Esc => return Ok(EXIT_USAGE),
                KeyCode::Up => match state.step {
                    SetupStep::Model if state.model_idx > 0 => state.model_idx -= 1,
                    SetupStep::Depth if state.depth_idx > 0 => state.depth_idx -= 1,
                    _ => {}
                },
                KeyCode::Down => match state.step {
                    SetupStep::Model if state.model_idx + 1 < state.model_choices.len() => {
                        state.model_idx += 1;
                    }
                    SetupStep::Depth
                        if state.depth_idx + 1 < crate::budget::DepthPreset::ALL.len() =>
                    {
                        state.depth_idx += 1;
                    }
                    _ => {}
                },
                KeyCode::Backspace if state.step == SetupStep::ApiKey => {
                    state.api_key_input.pop();
                }
                KeyCode::Char(c) if state.step == SetupStep::ApiKey => {
                    state.api_key_input.push(c);
                }
                KeyCode::Enter if state.next_step() => break,
                _ => {}
            }
        }
    }

    let mut root = toml::Table::new();
    let mut models = toml::Table::new();
    models.insert(
        "default".to_owned(),
        toml::Value::String(state.selected_model().to_owned()),
    );
    root.insert("models".to_owned(), toml::Value::Table(models));

    let mut budget = toml::Table::new();
    budget.insert(
        "max_cost_usd".to_owned(),
        toml::Value::Float(micros_to_usd(state.selected_depth().cost_cap_micro_usd())),
    );
    root.insert("budget".to_owned(), toml::Value::Table(budget));

    let path = user_config_path(config_profile).map_err(|e| e.0)?;
    write_user_config_with_profile(&path, &root, profile).map_err(|e| e.0)?;
    if !state.api_key_input.trim().is_empty() {
        save_credentials_file(&state.api_key_input)?;
    }
    Ok(EXIT_OK)
}

pub fn run_setup_tui(profile: Option<&str>) -> Result<i32, String> {
    run_setup_tui_with_profile(profile, &OpenProfile)
}

/// Runs `run_audit_with_profile` in the background while rendering live progress from an
/// in-process `AuditEventBus` tokio channel.
pub async fn run_live_audit_tui_with_profile(
    config: &Config,
    request: &AuditRequest,
    profile: Arc<dyn AuditProfile>,
) -> Result<AuditOutcome, AuditError> {
    let bus = AuditEventBus::new(256);
    let mut rx = bus.subscribe();
    let repo_name = request
        .repository
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("repository")
        .to_owned();
    let mut state = LiveAuditState::new(repo_name);

    let cfg_clone = config.clone();
    let req_clone = request.clone();
    let bus_clone = bus.clone();
    let audit_handle = tokio::spawn(async move {
        run_audit_with_profile(
            &cfg_clone,
            &req_clone,
            Some(bus_clone),
            true,
            profile.as_ref(),
        )
        .await
    });

    let _guard = TerminalGuard;
    let mut terminal = TerminalGuard::enter()
        .map_err(|e| AuditError::new(format!("terminal init failed: {e}"), 3))?;

    loop {
        while let Ok(ev) = rx.try_recv() {
            state.apply_event(ev);
        }
        let _ = terminal.draw(|f| render_live_audit(f, &state));
        if audit_handle.is_finished() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    while let Ok(ev) = rx.try_recv() {
        state.apply_event(ev);
    }
    let _ = terminal.draw(|f| render_live_audit(f, &state));

    audit_handle
        .await
        .map_err(|e| AuditError::new(format!("audit task panicked: {e}"), 4))?
}

pub async fn run_live_audit_tui(
    config: &Config,
    request: &AuditRequest,
) -> Result<AuditOutcome, AuditError> {
    run_live_audit_tui_with_profile(config, request, Arc::new(OpenProfile)).await
}

pub fn run_results_tui(
    out_dir: String,
    status: String,
    route: String,
    findings: Vec<OutputFinding>,
) -> io::Result<()> {
    let _guard = TerminalGuard;
    let mut terminal = TerminalGuard::enter()?;
    let mut state = ResultsViewState::new(out_dir, status, route, findings);

    loop {
        terminal.draw(|f| render_results(f, &state))?;
        if event::poll(Duration::from_millis(100))?
            && let Event::Key(k) = event::read()?
            && k.kind == KeyEventKind::Press
        {
            match k.code {
                KeyCode::Up | KeyCode::Char('k') => state.move_up(),
                KeyCode::Down | KeyCode::Char('j') => state.move_down(),
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter => return Ok(()),
                _ => {}
            }
        }
    }
}
