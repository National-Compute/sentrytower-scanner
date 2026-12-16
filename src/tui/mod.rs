//! Interactive `ratatui` + `crossterm` terminal runner (`--features tui` only).
//! Automatically falls back to plain mode when stdout/stdin is not a TTY or `--plain` is set.

pub mod render;
pub mod state;
pub mod theme;

use crate::audit::{
    AuditError, AuditOutcome, AuditRequest, EXIT_OK, EXIT_USAGE, run_audit_with_profile_cancellable,
};
use crate::budget::{DEFAULT_MAX_TOKENS, DepthPreset, micros_to_usd};
use crate::codex::{codex_auth_status, is_openai_codex_model};
use crate::config::{
    Config, DEFAULT_BASE_URL, OPENROUTER_BASE_URL, user_config_path, write_user_config_with_profile,
};
use crate::credentials::save_credentials_file;
use crate::events::AuditEventBus;
use crate::findings::OutputFinding;
use crate::policies::generic_policy_for;
use crate::profile::AuditProfile;
use crate::router::decide_with;
use crate::strategy::OpenProfile;
use crate::tui::render::{render_home_with_title, render_live_audit, render_results, render_setup};
use crate::tui::state::{
    CustomCredentialFocus, HomeAction, HomeState, LiveAuditState, ResultsViewState, SetupProvider,
    SetupState, SetupStep,
};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

fn is_ctrl_c(k: &KeyEvent) -> bool {
    k.modifiers.contains(KeyModifiers::CONTROL)
        && matches!(k.code, KeyCode::Char('c') | KeyCode::Char('C'))
}

pub fn build_setup_config_table(
    provider_choice: SetupProvider,
    selected_model: &str,
    depth: DepthPreset,
    base_url_input: &str,
    us_residency: bool,
    profile: &dyn AuditProfile,
) -> toml::Table {
    let mut root = toml::Table::new();
    let mut models = toml::Table::new();
    models.insert(
        "default".to_owned(),
        toml::Value::String(selected_model.to_owned()),
    );
    root.insert("models".to_owned(), toml::Value::Table(models));

    let mut provider_tbl = toml::Table::new();
    match provider_choice {
        SetupProvider::OpenAiCodex => {
            provider_tbl.insert("us_residency".to_owned(), toml::Value::Boolean(false));
        }
        SetupProvider::OpenAi => {
            provider_tbl.insert(
                "base_url".to_owned(),
                toml::Value::String(DEFAULT_BASE_URL.to_owned()),
            );
            provider_tbl.insert("us_residency".to_owned(), toml::Value::Boolean(false));
        }
        SetupProvider::OpenRouter => {
            provider_tbl.insert(
                "base_url".to_owned(),
                toml::Value::String(OPENROUTER_BASE_URL.to_owned()),
            );
            provider_tbl.insert(
                "us_residency".to_owned(),
                toml::Value::Boolean(us_residency),
            );
        }
        SetupProvider::Custom => {
            let trimmed_url = base_url_input.trim();
            if !trimmed_url.is_empty() {
                provider_tbl.insert(
                    "base_url".to_owned(),
                    toml::Value::String(trimmed_url.to_owned()),
                );
            }
            provider_tbl.insert("us_residency".to_owned(), toml::Value::Boolean(false));
        }
    }
    root.insert("provider".to_owned(), toml::Value::Table(provider_tbl));

    let policy = generic_policy_for(selected_model, profile.catalog(), profile.auth_extension());
    let mut budget = toml::Table::new();
    if policy.input_cost_per_million.is_some() {
        budget.insert(
            "max_cost_usd".to_owned(),
            toml::Value::Float(micros_to_usd(depth.cost_cap_micro_usd())),
        );
    } else {
        budget.insert(
            "max_tokens".to_owned(),
            toml::Value::Integer(DEFAULT_MAX_TOKENS as i64),
        );
    }
    root.insert("budget".to_owned(), toml::Value::Table(budget));
    root
}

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

fn detect_git_branch(repo_dir: &Path) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let name = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!name.is_empty()).then_some(name)
}

pub fn run_home_tui_with_profile(
    config: &Config,
    last_summary: Option<String>,
    profile: &dyn AuditProfile,
) -> io::Result<HomeAction> {
    let _guard = TerminalGuard;
    let mut terminal = TerminalGuard::enter()?;

    let (key_opt, api_key_src) = config.api_key();
    let uses_custom_auth = profile
        .auth_extension()
        .is_some_and(|e| e.handles_model(&config.default_model));
    let (auth_ok, provider_badge, auth_source) = if uses_custom_auth {
        let codex = codex_auth_status();
        let ok = codex.is_available() && !codex.needs_relogin();
        let badge = if ok {
            "Codex ✓".to_owned()
        } else if codex.needs_relogin() {
            "Codex expired".to_owned()
        } else {
            "Setup required".to_owned()
        };
        (ok, Some(badge), codex.source)
    } else {
        let ok = key_opt.is_some() || !config.provider.require_api_key;
        let badge = if ok {
            if config.default_model.starts_with("openai/") {
                "OpenAI ✓".to_owned()
            } else {
                "Key ✓".to_owned()
            }
        } else {
            "Setup required".to_owned()
        };
        (ok, Some(badge), api_key_src)
    };

    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let repo_display = cwd.display().to_string();
    let branch = detect_git_branch(&cwd);
    let files_counted = decide_with(&cwd, config.large_repo_files, |_, _| "agent".to_owned())
        .ok()
        .map(|d| d.files_counted);

    let mut state = HomeState::new(config.default_model.clone(), auth_ok, last_summary)
        .with_repo(repo_display, branch, files_counted)
        .with_auth(provider_badge, auth_source);
    let title = format!("{} {}", profile.tool_display_name(), profile.tool_version());

    loop {
        terminal.draw(|f| render_home_with_title(f, &state, &title))?;
        if event::poll(Duration::from_millis(100))?
            && let Event::Key(k) = event::read()?
            && k.kind == KeyEventKind::Press
        {
            if is_ctrl_c(&k) {
                return Ok(HomeAction::Quit);
            }
            match k.code {
                KeyCode::Up | KeyCode::Char('k') => state.move_up(),
                KeyCode::Down | KeyCode::Char('j') => state.move_down(),
                KeyCode::Enter => return Ok(state.current_action()),
                KeyCode::Char('s') => return Ok(HomeAction::Setup),
                KeyCode::Char('l') => return Ok(HomeAction::Last),
                KeyCode::Char('d') => return Ok(HomeAction::Doctor),
                KeyCode::Char('c') => return Ok(HomeAction::AuditChanged),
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
            if is_ctrl_c(&k) {
                return Ok(EXIT_USAGE);
            }
            match k.code {
                KeyCode::Esc => return Ok(EXIT_USAGE),
                KeyCode::BackTab => {
                    state.prev_step();
                }
                KeyCode::Up => state.move_up(),
                KeyCode::Down => state.move_down(),
                KeyCode::Char('k') if state.step != SetupStep::Credentials => state.move_up(),
                KeyCode::Char('j') if state.step != SetupStep::Credentials => state.move_down(),
                KeyCode::Left if state.step == SetupStep::ModelAndDepth => {
                    state.move_depth_left();
                }
                KeyCode::Right if state.step == SetupStep::ModelAndDepth => {
                    state.move_depth_right();
                }
                KeyCode::Tab
                    if state.step == SetupStep::Credentials
                        && state.selected_provider() == SetupProvider::Custom =>
                {
                    state.custom_focus = match state.custom_focus {
                        CustomCredentialFocus::BaseUrl => CustomCredentialFocus::ApiKey,
                        CustomCredentialFocus::ApiKey => CustomCredentialFocus::BaseUrl,
                    };
                }
                KeyCode::Char(' ')
                    if state.step == SetupStep::Credentials
                        && state.selected_provider() == SetupProvider::OpenRouter =>
                {
                    state.us_residency = !state.us_residency;
                }
                KeyCode::Backspace if state.step == SetupStep::Credentials => {
                    match state.selected_provider() {
                        SetupProvider::Custom
                            if state.custom_focus == CustomCredentialFocus::BaseUrl =>
                        {
                            state.base_url_input.pop();
                        }
                        _ => {
                            state.api_key_input.pop();
                        }
                    }
                }
                KeyCode::Char(c) if state.step == SetupStep::Credentials => {
                    match state.selected_provider() {
                        SetupProvider::Custom
                            if state.custom_focus == CustomCredentialFocus::BaseUrl =>
                        {
                            state.base_url_input.push(c);
                        }
                        SetupProvider::OpenAiCodex => {}
                        _ => {
                            state.api_key_input.push(c);
                        }
                    }
                }
                KeyCode::Enter if state.next_step() => break,
                _ => {}
            }
        }
    }

    let selected_model = state.selected_model().to_owned();
    let root = build_setup_config_table(
        state.selected_provider(),
        &selected_model,
        state.selected_depth(),
        &state.base_url_input,
        state.us_residency,
        profile,
    );

    let path = user_config_path(config_profile).map_err(|e| e.0)?;
    write_user_config_with_profile(&path, &root, profile).map_err(|e| e.0)?;
    if !is_openai_codex_model(&selected_model) && !state.api_key_input.trim().is_empty() {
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
    let mut state = LiveAuditState::new(repo_name)
        .with_model(config.default_model.clone())
        .with_budget_cap(config.budget.max_cost_micro_usd);

    let (ui_cancel_tx, ui_cancel_rx) = tokio::sync::watch::channel(false);
    let cfg_clone = config.clone();
    let req_clone = request.clone();
    let bus_clone = bus.clone();
    let audit_handle = tokio::spawn(async move {
        run_audit_with_profile_cancellable(
            &cfg_clone,
            &req_clone,
            Some(bus_clone),
            true,
            Some(ui_cancel_rx),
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
        while event::poll(Duration::from_millis(0)).unwrap_or(false) {
            if let Ok(Event::Key(k)) = event::read()
                && k.kind == KeyEventKind::Press
                && is_ctrl_c(&k)
                && !*ui_cancel_tx.borrow()
            {
                let _ = ui_cancel_tx.send(true);
                state.stage_detail = "Cancelling audit...".to_owned();
                state.log_lines.push("Cancel requested (Ctrl+C)".to_owned());
            }
        }
        let _ = terminal.draw(|f| render_live_audit(f, &state));
        if audit_handle.is_finished() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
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

pub fn run_results_tui_state(mut state: ResultsViewState) -> io::Result<()> {
    let _guard = TerminalGuard;
    let mut terminal = TerminalGuard::enter()?;

    loop {
        terminal.draw(|f| render_results(f, &state))?;
        if event::poll(Duration::from_millis(100))?
            && let Event::Key(k) = event::read()?
            && k.kind == KeyEventKind::Press
        {
            if is_ctrl_c(&k) {
                return Ok(());
            }
            match k.code {
                KeyCode::Up | KeyCode::Char('k') => state.move_up(),
                KeyCode::Down | KeyCode::Char('j') => state.move_down(),
                KeyCode::PageDown | KeyCode::Char('d') => state.scroll_detail_down(),
                KeyCode::PageUp | KeyCode::Char('u') => state.scroll_detail_up(),
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter => return Ok(()),
                _ => {}
            }
        }
    }
}

pub fn run_results_tui(
    out_dir: String,
    status: String,
    route: String,
    findings: Vec<OutputFinding>,
) -> io::Result<()> {
    run_results_tui_state(ResultsViewState::new(out_dir, status, route, findings))
}

#[cfg(test)]
mod tests {
    use super::{build_setup_config_table, is_ctrl_c};
    use crate::budget::DepthPreset;
    use crate::config::{DEFAULT_BASE_URL, OPENROUTER_BASE_URL};
    use crate::strategy::OpenProfile;
    use crate::tui::state::SetupProvider;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    #[test]
    fn ctrl_c_detection_distinguishes_raw_ctrl_c_from_plain_c() {
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        let ctrl_upper_c = KeyEvent::new(KeyCode::Char('C'), KeyModifiers::CONTROL);
        let plain_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE);
        assert!(is_ctrl_c(&ctrl_c));
        assert!(is_ctrl_c(&ctrl_upper_c));
        assert!(!is_ctrl_c(&plain_c));
    }

    #[test]
    fn build_setup_config_table_sets_correct_urls_for_all_providers() {
        let profile = OpenProfile;

        let openrouter = build_setup_config_table(
            SetupProvider::OpenRouter,
            "deepseek/deepseek-v4-flash",
            DepthPreset::Standard,
            "",
            true,
            &profile,
        );
        assert_eq!(
            openrouter["provider"]["base_url"].as_str(),
            Some(OPENROUTER_BASE_URL)
        );
        assert_eq!(openrouter["provider"]["us_residency"].as_bool(), Some(true));

        let openai = build_setup_config_table(
            SetupProvider::OpenAi,
            "openai/gpt-6.1-terra",
            DepthPreset::Standard,
            "",
            false,
            &profile,
        );
        assert_eq!(
            openai["provider"]["base_url"].as_str(),
            Some(DEFAULT_BASE_URL)
        );
        assert_eq!(openai["provider"]["us_residency"].as_bool(), Some(false));

        let codex = build_setup_config_table(
            SetupProvider::OpenAiCodex,
            "openai-codex/gpt-6.1-terra",
            DepthPreset::Standard,
            "",
            false,
            &profile,
        );
        assert!(
            codex["provider"]
                .as_table()
                .unwrap()
                .get("base_url")
                .is_none()
        );
        assert_eq!(codex["provider"]["us_residency"].as_bool(), Some(false));

        let custom = build_setup_config_table(
            SetupProvider::Custom,
            "local-model",
            DepthPreset::Standard,
            "http://127.0.0.1:8080/v1",
            false,
            &profile,
        );
        assert_eq!(
            custom["provider"]["base_url"].as_str(),
            Some("http://127.0.0.1:8080/v1")
        );
    }
}
