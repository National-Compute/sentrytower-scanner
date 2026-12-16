//! Interactive TUI state models for Home, Setup, Live Audit Progress, and Results Inspector.

use crate::agent::readonly_tools::{ConfinedRepoRoot, RelPath};
use crate::budget::{DepthPreset, micros_to_usd};
use crate::codex::{codex_auth_status, codex_models_from_cache_or_builtin, is_openai_codex_model};
use crate::credentials::detect_provider_credential_summary;
use crate::domain::open_catalog;
use crate::events::AuditEvent;
use crate::findings::OutputFinding;
use allen_runtime::events::RuntimeEvent;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HomeAction {
    Audit,
    AuditChanged,
    Setup,
    Doctor,
    Quit,
    Last,
    Settings,
}

impl HomeAction {
    pub const ALL: [Self; 5] = [
        Self::Audit,
        Self::AuditChanged,
        Self::Setup,
        Self::Doctor,
        Self::Quit,
    ];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Audit => "Audit this repository",
            Self::AuditChanged => "Audit changed lines (PR diff)",
            Self::Setup => "Provider & model setup",
            Self::Doctor => "Doctor check",
            Self::Quit => "Quit",
            Self::Last => "View last audit results",
            Self::Settings => "Show active settings",
        }
    }

    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Audit => "Run a security audit across the current directory",
            Self::AuditChanged => "Inspect files and lines changed against git main or HEAD",
            Self::Setup => "Configure OpenAI Codex, OpenAI, OpenRouter, or custom endpoint",
            Self::Doctor => "Verify scanner engine, ripgrep, credentials, and endpoint",
            Self::Quit => "Exit SentryTower",
            Self::Last => "Open the most recent audit report in the results inspector",
            Self::Settings => "Print resolved configuration and budget values",
        }
    }
}

#[derive(Clone, Debug)]
pub struct HomeState {
    pub selected: usize,
    pub model: String,
    pub key_present: bool,
    pub last_summary: Option<String>,
    pub repo_path: String,
    pub branch: Option<String>,
    pub files_counted: Option<usize>,
    pub provider_badge: Option<String>,
    pub auth_source: Option<String>,
}

impl HomeState {
    #[must_use]
    pub fn new(model: String, key_present: bool, last_summary: Option<String>) -> Self {
        Self {
            selected: 0,
            model,
            key_present,
            last_summary,
            repo_path: ".".to_owned(),
            branch: None,
            files_counted: None,
            provider_badge: None,
            auth_source: None,
        }
    }

    #[must_use]
    pub fn with_repo(
        mut self,
        repo_path: impl Into<String>,
        branch: Option<String>,
        files_counted: Option<usize>,
    ) -> Self {
        self.repo_path = repo_path.into();
        self.branch = branch;
        self.files_counted = files_counted;
        self
    }

    #[must_use]
    pub fn with_auth(
        mut self,
        provider_badge: Option<String>,
        auth_source: Option<String>,
    ) -> Self {
        self.provider_badge = provider_badge;
        self.auth_source = auth_source;
        self
    }

    #[must_use]
    pub fn effective_badge(&self) -> (String, bool) {
        if let Some(ref b) = self.provider_badge {
            return (b.clone(), self.key_present);
        }
        if !self.key_present {
            return ("Setup required".to_owned(), false);
        }
        if is_openai_codex_model(&self.model) {
            return ("Codex ✓".to_owned(), true);
        }
        if self.model.starts_with("openai/") {
            return ("OpenAI ✓".to_owned(), true);
        }
        ("API Key ✓".to_owned(), true)
    }

    pub fn move_up(&mut self) {
        if self.selected > 0 {
            self.selected -= 1;
        }
    }

    pub fn move_down(&mut self) {
        if self.selected + 1 < HomeAction::ALL.len() {
            self.selected += 1;
        }
    }

    #[must_use]
    pub fn current_action(&self) -> HomeAction {
        HomeAction::ALL[self.selected]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupProvider {
    OpenAiCodex,
    OpenAi,
    OpenRouter,
    Custom,
}

impl SetupProvider {
    pub const ALL: [Self; 4] = [
        Self::OpenAiCodex,
        Self::OpenAi,
        Self::OpenRouter,
        Self::Custom,
    ];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::OpenAiCodex => "OpenAI Codex (~/.codex/auth.json)",
            Self::OpenAi => "OpenAI API key",
            Self::OpenRouter => "OpenRouter API key",
            Self::Custom => "Custom OpenAI-compatible URL",
        }
    }

    #[must_use]
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::OpenAiCodex => "OpenAI Codex",
            Self::OpenAi => "OpenAI",
            Self::OpenRouter => "OpenRouter",
            Self::Custom => "Custom URL",
        }
    }

    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::OpenAiCodex => "ChatGPT subscription OAuth via ~/.codex/auth.json or env token",
            Self::OpenAi => "Direct OpenAI endpoint using OPENAI_API_KEY",
            Self::OpenRouter => "Multi-provider routing using OPENROUTER_API_KEY",
            Self::Custom => "Self-hosted or proxy server with a custom base URL",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupStep {
    Provider,
    Credentials,
    ModelAndDepth,
}

impl SetupStep {
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Provider => 1,
            Self::Credentials => 2,
            Self::ModelAndDepth => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustomCredentialFocus {
    BaseUrl,
    ApiKey,
}

#[derive(Clone, Debug)]
pub struct SetupState {
    pub step: SetupStep,
    pub provider_idx: usize,
    pub all_models: Vec<String>,
    pub primary_model: String,
    pub model_choices: Vec<String>,
    pub model_idx: usize,
    pub depth_idx: usize,
    pub api_key_input: String,
    pub base_url_input: String,
    pub us_residency: bool,
    pub custom_focus: CustomCredentialFocus,
    pub save_to_credentials: bool,
    pub profile: Option<String>,
    pub codex_source: Option<String>,
    pub codex_account_id: Option<String>,
    pub codex_needs_relogin: bool,
    pub openai_env: bool,
    pub openrouter_env: bool,
    pub generic_env: bool,
    pub stored_credentials: Option<String>,
}

impl SetupState {
    #[must_use]
    pub fn new_with_models(
        profile: Option<String>,
        primary: &str,
        available_models: Vec<String>,
    ) -> Self {
        let summary = detect_provider_credential_summary(true);
        let codex = codex_auth_status();
        let default_provider =
            if (codex.is_available() && !codex.needs_relogin()) || is_openai_codex_model(primary) {
                0 // OpenAiCodex
            } else if summary.openai_env || primary.starts_with("openai/") {
                1 // OpenAi
            } else {
                2 // OpenRouter
            };

        let mut state = Self {
            step: SetupStep::Provider,
            provider_idx: default_provider,
            all_models: available_models,
            primary_model: primary.to_owned(),
            model_choices: Vec::new(),
            model_idx: 0,
            depth_idx: 1, // standard ($2.00)
            api_key_input: String::new(),
            base_url_input: "http://localhost:8000/v1".to_owned(),
            us_residency: default_provider == 2,
            custom_focus: CustomCredentialFocus::BaseUrl,
            save_to_credentials: true,
            profile,
            codex_source: summary.codex_source,
            codex_account_id: codex.account_id,
            codex_needs_relogin: summary.codex_needs_relogin,
            openai_env: summary.openai_env,
            openrouter_env: summary.openrouter_env,
            generic_env: summary.generic_env,
            stored_credentials: summary.stored_file_or_keychain,
        };
        state.refresh_models_for_provider();
        state
    }

    #[must_use]
    pub fn new(profile: Option<String>) -> Self {
        Self::new_with_models(
            profile,
            crate::policies::default_model(),
            crate::domain::code_audit_model_ids(),
        )
    }

    #[must_use]
    pub fn selected_provider(&self) -> SetupProvider {
        SetupProvider::ALL[self.provider_idx]
    }

    #[must_use]
    pub fn selected_model(&self) -> &str {
        self.model_choices
            .get(self.model_idx)
            .map(String::as_str)
            .unwrap_or(&self.primary_model)
    }

    #[must_use]
    pub fn selected_depth(&self) -> DepthPreset {
        DepthPreset::ALL[self.depth_idx]
    }

    pub fn select_provider(&mut self, idx: usize) {
        self.provider_idx = idx.min(SetupProvider::ALL.len().saturating_sub(1));
        self.us_residency = matches!(self.selected_provider(), SetupProvider::OpenRouter);
        self.refresh_models_for_provider();
    }

    pub fn move_up(&mut self) {
        match self.step {
            SetupStep::Provider if self.provider_idx > 0 => {
                self.select_provider(self.provider_idx - 1);
            }
            SetupStep::ModelAndDepth if self.model_idx > 0 => {
                self.model_idx -= 1;
            }
            _ => {}
        }
    }

    pub fn move_down(&mut self) {
        match self.step {
            SetupStep::Provider if self.provider_idx + 1 < SetupProvider::ALL.len() => {
                self.select_provider(self.provider_idx + 1);
            }
            SetupStep::ModelAndDepth if self.model_idx + 1 < self.model_choices.len() => {
                self.model_idx += 1;
            }
            _ => {}
        }
    }

    pub fn move_depth_left(&mut self) {
        if self.step == SetupStep::ModelAndDepth && self.depth_idx > 0 {
            self.depth_idx -= 1;
        }
    }

    pub fn move_depth_right(&mut self) {
        if self.step == SetupStep::ModelAndDepth && self.depth_idx + 1 < DepthPreset::ALL.len() {
            self.depth_idx += 1;
        }
    }

    pub fn prev_step(&mut self) -> bool {
        match self.step {
            SetupStep::Provider => false,
            SetupStep::Credentials => {
                self.step = SetupStep::Provider;
                true
            }
            SetupStep::ModelAndDepth => {
                self.step = SetupStep::Credentials;
                true
            }
        }
    }

    pub fn next_step(&mut self) -> bool {
        match self.step {
            SetupStep::Provider => {
                self.refresh_models_for_provider();
                self.step = SetupStep::Credentials;
                false
            }
            SetupStep::Credentials => {
                self.refresh_models_for_provider();
                self.step = SetupStep::ModelAndDepth;
                false
            }
            SetupStep::ModelAndDepth => true,
        }
    }

    #[must_use]
    pub fn credential_detected(&self) -> bool {
        match self.selected_provider() {
            SetupProvider::OpenAiCodex => {
                (self.codex_source.is_some() && !self.codex_needs_relogin)
                    || !self.api_key_input.trim().is_empty()
            }
            SetupProvider::OpenAi => {
                self.openai_env
                    || self.generic_env
                    || self.stored_credentials.is_some()
                    || !self.api_key_input.trim().is_empty()
            }
            SetupProvider::OpenRouter => {
                self.openrouter_env
                    || self.generic_env
                    || self.stored_credentials.is_some()
                    || !self.api_key_input.trim().is_empty()
            }
            SetupProvider::Custom => !self.base_url_input.trim().is_empty(),
        }
    }

    pub fn refresh_models_for_provider(&mut self) {
        let mut choices: Vec<String> = Vec::new();
        let mut push_unique = |id: String| {
            if !id.is_empty() && !choices.contains(&id) {
                choices.push(id);
            }
        };

        match self.selected_provider() {
            SetupProvider::OpenAiCodex => {
                if is_openai_codex_model(&self.primary_model) {
                    push_unique(self.primary_model.clone());
                }
                for m in &self.all_models {
                    if is_openai_codex_model(m) {
                        push_unique(m.clone());
                    }
                }
                for m in codex_models_from_cache_or_builtin() {
                    push_unique(m);
                }
            }
            SetupProvider::OpenAi => {
                if self.primary_model.starts_with("openai/") {
                    push_unique(self.primary_model.clone());
                }
                for m in &self.all_models {
                    if m.starts_with("openai/") {
                        push_unique(m.clone());
                    }
                }
                for entry in &open_catalog().model_catalog().models {
                    if entry.code_audit_allowed && entry.id.starts_with("openai/") {
                        push_unique(entry.id.clone());
                    }
                }
            }
            SetupProvider::OpenRouter => {
                if !is_openai_codex_model(&self.primary_model) {
                    push_unique(self.primary_model.clone());
                }
                for m in &self.all_models {
                    if !is_openai_codex_model(m) {
                        push_unique(m.clone());
                    }
                }
                for m in open_catalog().code_audit_model_ids() {
                    push_unique(m);
                }
            }
            SetupProvider::Custom => {
                push_unique(self.primary_model.clone());
                for m in &self.all_models {
                    if !is_openai_codex_model(m) {
                        push_unique(m.clone());
                    }
                }
            }
        }

        if choices.is_empty() {
            choices.push(self.primary_model.clone());
        }
        self.model_choices = choices;
        if self.model_idx >= self.model_choices.len() {
            self.model_idx = 0;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageStatus {
    Pending,
    Active,
    Done,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageItem {
    pub key: String,
    pub label: String,
    pub status: StageStatus,
    pub detail: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveFindingPreview {
    pub severity: String,
    pub title: String,
    pub path: String,
    pub start_line: u64,
    pub cwe: Vec<String>,
}

#[must_use]
fn stage_label_for(stage: &str) -> String {
    match stage {
        "index" => "Index repository".to_owned(),
        "agent" => "Audit source files".to_owned(),
        "rating" => "Rate code units".to_owned(),
        "unit_check" => "Check code units".to_owned(),
        "triage" => "Triage candidates".to_owned(),
        "verify" | "verification" => "Verify candidates".to_owned(),
        "deep" => "Analyze repository".to_owned(),
        "report" => "Write reports".to_owned(),
        other => other.replace('_', " "),
    }
}

fn format_tool_activity(tool_name: &str, input: &Value) -> String {
    match tool_name {
        "read" => {
            if let Some(p) = input.get("path").and_then(Value::as_str) {
                format!("read {p}")
            } else {
                "read".to_owned()
            }
        }
        "grep" => {
            if let Some(p) = input.get("pattern").and_then(Value::as_str) {
                format!("grep \"{p}\"")
            } else {
                "grep".to_owned()
            }
        }
        "find" => {
            if let Some(p) = input.get("pattern").and_then(Value::as_str) {
                format!("find {p}")
            } else {
                "find".to_owned()
            }
        }
        "ls" => {
            let p = input.get("path").and_then(Value::as_str).unwrap_or(".");
            format!("ls {p}")
        }
        other => other.to_owned(),
    }
}

#[derive(Clone, Debug)]
pub struct LiveAuditState {
    pub repo_name: String,
    pub model: String,
    pub route: String,
    pub files_counted: usize,
    pub active_stage: String,
    pub stage_detail: String,
    pub progress_completed: usize,
    pub progress_total: usize,
    pub committed_tokens: u64,
    pub spent_micro_usd: u64,
    pub hard_cap_micro_usd: Option<u64>,
    pub cache_hit_ratio: Option<f64>,
    pub findings_count: usize,
    pub calls_succeeded: u64,
    pub calls_failed: u64,
    pub turns_completed: u64,
    pub files_read: BTreeSet<String>,
    pub pending_reads: BTreeMap<String, String>,
    pub stages: Vec<StageItem>,
    pub live_findings: Vec<LiveFindingPreview>,
    pub active_tool: Option<String>,
    pub log_lines: Vec<String>,
    pub finished_status: Option<String>,
    pub started_at: Instant,
    pub elapsed_override_secs: Option<u64>,
}

impl LiveAuditState {
    #[must_use]
    pub fn new(repo_name: impl Into<String>) -> Self {
        Self {
            repo_name: repo_name.into(),
            model: String::new(),
            route: "routing".to_owned(),
            files_counted: 0,
            active_stage: "index".to_owned(),
            stage_detail: "Preparing audit".to_owned(),
            progress_completed: 0,
            progress_total: 0,
            committed_tokens: 0,
            spent_micro_usd: 0,
            hard_cap_micro_usd: None,
            cache_hit_ratio: None,
            findings_count: 0,
            calls_succeeded: 0,
            calls_failed: 0,
            turns_completed: 0,
            files_read: BTreeSet::new(),
            pending_reads: BTreeMap::new(),
            stages: vec![
                StageItem {
                    key: "index".to_owned(),
                    label: "Index repository".to_owned(),
                    status: StageStatus::Pending,
                    detail: None,
                },
                StageItem {
                    key: "agent".to_owned(),
                    label: "Audit source files".to_owned(),
                    status: StageStatus::Pending,
                    detail: None,
                },
                StageItem {
                    key: "report".to_owned(),
                    label: "Write reports".to_owned(),
                    status: StageStatus::Pending,
                    detail: None,
                },
            ],
            live_findings: Vec::new(),
            active_tool: None,
            log_lines: Vec::new(),
            finished_status: None,
            started_at: Instant::now(),
            elapsed_override_secs: None,
        }
    }

    #[must_use]
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = model.into();
        self
    }

    #[must_use]
    pub fn with_budget_cap(mut self, cap_micro_usd: Option<u64>) -> Self {
        self.hard_cap_micro_usd = cap_micro_usd;
        self
    }

    #[must_use]
    pub fn with_elapsed_secs(mut self, secs: u64) -> Self {
        self.elapsed_override_secs = Some(secs);
        self
    }

    #[must_use]
    pub fn elapsed_display(&self) -> String {
        let secs = self
            .elapsed_override_secs
            .unwrap_or_else(|| self.started_at.elapsed().as_secs());
        let mins = secs / 60;
        let rem = secs % 60;
        format!("{mins:02}m {rem:02}s")
    }

    #[must_use]
    pub fn progress_ratio(&self) -> f64 {
        if self.finished_status.is_some() {
            return 1.0;
        }
        if self.progress_total > 0 {
            return (self.progress_completed as f64 / self.progress_total as f64).clamp(0.0, 1.0);
        }
        let done_count = self
            .stages
            .iter()
            .filter(|s| s.status == StageStatus::Done)
            .count();
        let active_bonus = if self.stages.iter().any(|s| s.status == StageStatus::Active) {
            0.35
        } else {
            0.0
        };
        let total = self.stages.len().max(1) as f64;
        ((done_count as f64 + active_bonus) / total).clamp(0.05, 0.95)
    }

    #[must_use]
    pub fn severity_counts(&self) -> (usize, usize, usize, usize) {
        let (mut crit, mut high, mut med, mut low) = (0, 0, 0, 0);
        for f in &self.live_findings {
            match f.severity.to_ascii_lowercase().as_str() {
                "critical" => crit += 1,
                "high" => high += 1,
                "medium" => med += 1,
                _ => low += 1,
            }
        }
        (crit, high, med, low)
    }

    fn mark_stage_active(&mut self, stage: &str, detail: &str) {
        for item in &mut self.stages {
            if item.status == StageStatus::Active && item.key != stage {
                item.status = StageStatus::Done;
            }
        }
        if let Some(existing) = self.stages.iter_mut().find(|s| s.key == stage) {
            existing.status = StageStatus::Active;
            existing.detail = Some(detail.to_owned());
            return;
        }
        if stage != "index"
            && stage != "report"
            && let Some(pos) = self
                .stages
                .iter()
                .position(|s| s.key == "agent" && s.status == StageStatus::Pending)
        {
            self.stages[pos] = StageItem {
                key: stage.to_owned(),
                label: stage_label_for(stage),
                status: StageStatus::Active,
                detail: Some(detail.to_owned()),
            };
            return;
        }
        let insert_idx = self
            .stages
            .iter()
            .position(|s| s.key == "report")
            .unwrap_or(self.stages.len());
        self.stages.insert(
            insert_idx,
            StageItem {
                key: stage.to_owned(),
                label: stage_label_for(stage),
                status: StageStatus::Active,
                detail: Some(detail.to_owned()),
            },
        );
    }

    fn mark_stage_done(&mut self, stage: &str, detail: &str) {
        if let Some(existing) = self.stages.iter_mut().find(|s| s.key == stage) {
            existing.status = StageStatus::Done;
            existing.detail = Some(detail.to_owned());
        } else {
            let insert_idx = self
                .stages
                .iter()
                .position(|s| s.key == "report")
                .unwrap_or(self.stages.len());
            self.stages.insert(
                insert_idx,
                StageItem {
                    key: stage.to_owned(),
                    label: stage_label_for(stage),
                    status: StageStatus::Done,
                    detail: Some(detail.to_owned()),
                },
            );
        }
    }

    pub fn apply_event(&mut self, event: AuditEvent) {
        match event {
            AuditEvent::RouteDecided {
                route,
                files_counted,
                ..
            } => {
                self.route = route.clone();
                self.files_counted = files_counted;
                self.push_log(format!("Route: {route} ({files_counted} files)"));
            }
            AuditEvent::StageStarted { stage, detail } => {
                self.active_stage = stage.clone();
                self.stage_detail = detail.clone();
                self.progress_completed = 0;
                self.progress_total = 0;
                self.mark_stage_active(&stage, &detail);
                self.push_log(format!("[{stage}] {detail}"));
            }
            AuditEvent::StageProgress {
                stage,
                completed,
                total,
            } => {
                self.active_stage = stage;
                self.progress_completed = completed;
                self.progress_total = total;
            }
            AuditEvent::StageCompleted { stage, detail } => {
                self.stage_detail = detail.clone();
                self.mark_stage_done(&stage, &detail);
                self.push_log(format!("[{stage}] done: {detail}"));
            }
            AuditEvent::FindingDiscovered {
                severity,
                title,
                path,
                start_line,
                cwe,
            } => {
                let duplicate = self.live_findings.iter().any(|existing| {
                    existing.title == title
                        && existing.path == path
                        && existing.start_line == start_line
                });
                if !duplicate {
                    self.live_findings.push(LiveFindingPreview {
                        severity,
                        title,
                        path,
                        start_line,
                        cwe,
                    });
                }
                self.findings_count = self.findings_count.max(self.live_findings.len());
            }
            AuditEvent::BudgetSnapshot {
                committed_tokens,
                spent_micro_usd,
                hard_cap_micro_usd,
                findings_count,
                calls_succeeded,
                calls_failed,
            } => {
                self.committed_tokens = committed_tokens;
                self.spent_micro_usd = spent_micro_usd;
                if hard_cap_micro_usd.is_some() {
                    self.hard_cap_micro_usd = hard_cap_micro_usd;
                }
                self.findings_count = findings_count.max(self.live_findings.len());
                self.calls_succeeded = calls_succeeded;
                self.calls_failed = calls_failed;
            }
            AuditEvent::Runtime {
                session_label,
                event,
            } => match event {
                RuntimeEvent::ToolStarted {
                    call_id,
                    tool_name,
                    input,
                } => {
                    let formatted = format_tool_activity(&tool_name, &input);
                    self.active_tool = Some(format!("[{session_label}] {formatted}"));
                    if tool_name == "read"
                        && let Some(p) = input.get("path").and_then(Value::as_str)
                    {
                        let cleaned = p.trim().trim_start_matches("./").to_owned();
                        if !cleaned.is_empty() {
                            self.pending_reads.insert(call_id.clone(), cleaned.clone());
                            self.files_read.insert(cleaned);
                        }
                    }
                    self.push_log(format!("[{session_label}] {formatted}"));
                }
                RuntimeEvent::ToolFinished {
                    call_id,
                    tool_name,
                    is_error,
                    ..
                } => {
                    self.active_tool = None;
                    if let Some(p) = self.pending_reads.remove(&call_id)
                        && !is_error
                    {
                        self.files_read.insert(p);
                    }
                    if is_error {
                        self.push_log(format!("[{session_label}] {tool_name} failed"));
                    }
                }
                RuntimeEvent::BudgetUpdated { budget } => {
                    self.committed_tokens = budget.committed_tokens;
                    self.spent_micro_usd = budget.committed_cost.as_micros();
                }
                RuntimeEvent::TurnCompleted { turn, budget } => {
                    self.committed_tokens = budget.committed_tokens;
                    self.spent_micro_usd = budget.committed_cost.as_micros();
                    self.turns_completed = self.turns_completed.max(u64::from(turn));
                    self.calls_succeeded = self.calls_succeeded.saturating_add(1);
                    self.push_log(format!("[{session_label}] turn {turn} complete"));
                }
                RuntimeEvent::ProviderError { message } => {
                    self.push_log(format!("[{session_label}] provider error: {message}"));
                }
                _ => {}
            },
            AuditEvent::Warning(w) => self.push_log(format!("warning: {w}")),
            AuditEvent::Info(i) => self.push_log(i),
            AuditEvent::Telemetry {
                cache_hit_ratio, ..
            } => {
                self.cache_hit_ratio = Some(cache_hit_ratio);
            }
            AuditEvent::Finished {
                status,
                findings_count,
            } => {
                self.finished_status = Some(status.clone());
                self.findings_count = findings_count.max(self.live_findings.len());
                for item in &mut self.stages {
                    if item.status == StageStatus::Active {
                        item.status = StageStatus::Done;
                    }
                }
                self.push_log(format!("Finished ({status}): {findings_count} finding(s)"));
            }
        }
    }

    #[must_use]
    pub fn spend_display(&self) -> String {
        let spent = micros_to_usd(self.spent_micro_usd);
        match self.hard_cap_micro_usd {
            Some(cap) if cap > 0 => format!("${spent:.4} / ${:.2}", micros_to_usd(cap)),
            _ => format!("${spent:.4}"),
        }
    }

    fn push_log(&mut self, line: String) {
        self.log_lines.push(line);
        if self.log_lines.len() > 200 {
            self.log_lines.remove(0);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnippetLine {
    pub line_no: u64,
    pub text: String,
    pub highlighted: bool,
}

#[derive(Clone, Debug)]
pub struct ResultsViewState {
    pub out_dir: String,
    pub status: String,
    pub route: String,
    pub findings: Vec<OutputFinding>,
    pub selected: usize,
    pub detail_scroll: u16,
    pub duration_secs: Option<f64>,
    pub spent_micro_usd: Option<u64>,
    pub outputs: Vec<(String, String)>,
    pub repo_root: Option<PathBuf>,
    pub selected_snippet: Vec<SnippetLine>,
}

impl ResultsViewState {
    #[must_use]
    pub fn new(
        out_dir: String,
        status: String,
        route: String,
        findings: Vec<OutputFinding>,
    ) -> Self {
        Self {
            out_dir,
            status,
            route,
            findings,
            selected: 0,
            detail_scroll: 0,
            duration_secs: None,
            spent_micro_usd: None,
            outputs: Vec::new(),
            repo_root: None,
            selected_snippet: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_details(
        mut self,
        duration_secs: Option<f64>,
        spent_micro_usd: Option<u64>,
        outputs: Vec<(String, String)>,
        repo_root: Option<PathBuf>,
    ) -> Self {
        self.duration_secs = duration_secs;
        self.spent_micro_usd = spent_micro_usd;
        self.outputs = outputs;
        self.repo_root = repo_root;
        self.refresh_snippet();
        self
    }

    pub fn move_up(&mut self) {
        if self.selected > 0 {
            self.selected -= 1;
            self.detail_scroll = 0;
            self.refresh_snippet();
        }
    }

    pub fn move_down(&mut self) {
        if self.selected + 1 < self.findings.len() {
            self.selected += 1;
            self.detail_scroll = 0;
            self.refresh_snippet();
        }
    }

    pub fn scroll_detail_down(&mut self) {
        self.detail_scroll = self.detail_scroll.saturating_add(3);
    }

    pub fn scroll_detail_up(&mut self) {
        self.detail_scroll = self.detail_scroll.saturating_sub(3);
    }

    #[must_use]
    pub fn severity_counts(&self) -> (usize, usize, usize, usize) {
        let (mut crit, mut high, mut med, mut low) = (0, 0, 0, 0);
        for f in &self.findings {
            match f.severity.to_ascii_lowercase().as_str() {
                "critical" => crit += 1,
                "high" => high += 1,
                "medium" => med += 1,
                _ => low += 1,
            }
        }
        (crit, high, med, low)
    }

    pub fn refresh_snippet(&mut self) {
        self.selected_snippet.clear();
        let Some(ref root) = self.repo_root else {
            return;
        };
        let Some(finding) = self.findings.get(self.selected) else {
            return;
        };
        let Some(loc) = finding.primary_location() else {
            return;
        };
        self.selected_snippet =
            read_confined_snippet(root, &loc.path, loc.start_line, loc.end_line);
    }
}

fn read_confined_snippet(
    repo_root: &Path,
    rel_path: &str,
    start_line: u64,
    end_line: u64,
) -> Vec<SnippetLine> {
    let Ok(confined) = ConfinedRepoRoot::open(repo_root) else {
        return Vec::new();
    };
    let Ok(rel) = RelPath::parse(rel_path) else {
        return Vec::new();
    };
    let Ok(bytes) = confined.read_bytes_confined(&rel) else {
        return Vec::new();
    };
    if bytes.contains(&0) {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&bytes);
    let anchor = start_line.max(1);
    let span_end = end_line.max(anchor);
    let ctx_start = anchor.saturating_sub(3).max(1);
    let ctx_end = span_end.saturating_add(3).min(ctx_start.saturating_add(12));

    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u64;
        if line_no < ctx_start {
            continue;
        }
        if line_no > ctx_end {
            break;
        }
        out.push(SnippetLine {
            line_no,
            text: crate::tui::theme::sanitize_terminal_text(line),
            highlighted: line_no >= anchor && line_no <= span_end,
        });
    }
    out
}
