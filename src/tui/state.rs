//! Interactive TUI state models for home, setup, live audit progress, and last results.

use crate::budget::{DepthPreset, micros_to_usd};
use crate::events::AuditEvent;
use crate::findings::OutputFinding;
use allen_runtime::events::RuntimeEvent;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HomeAction {
    Audit,
    Setup,
    Last,
    Doctor,
    Settings,
    Quit,
}

impl HomeAction {
    pub const ALL: [Self; 6] = [
        Self::Audit,
        Self::Setup,
        Self::Last,
        Self::Doctor,
        Self::Settings,
        Self::Quit,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Audit => "Audit a repository",
            Self::Setup => "Guided setup (model, key, depth)",
            Self::Last => "View last audit results",
            Self::Doctor => "Run environment checks (doctor)",
            Self::Settings => "Show active settings",
            Self::Quit => "Quit",
        }
    }
}

#[derive(Clone, Debug)]
pub struct HomeState {
    pub selected: usize,
    pub model: String,
    pub key_present: bool,
    pub last_summary: Option<String>,
}

impl HomeState {
    pub fn new(model: String, key_present: bool, last_summary: Option<String>) -> Self {
        Self {
            selected: 0,
            model,
            key_present,
            last_summary,
        }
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

    pub fn current_action(&self) -> HomeAction {
        HomeAction::ALL[self.selected]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupStep {
    Model,
    Depth,
    ApiKey,
    Confirm,
}

#[derive(Clone, Debug)]
pub struct SetupState {
    pub step: SetupStep,
    pub model_choices: Vec<String>,
    pub model_idx: usize,
    pub depth_idx: usize,
    pub api_key_input: String,
    pub save_to_credentials: bool,
    pub profile: Option<String>,
}

impl SetupState {
    pub fn new_with_models(
        profile: Option<String>,
        primary: &str,
        available_models: Vec<String>,
    ) -> Self {
        let mut model_choices = vec![primary.to_owned()];
        for id in available_models {
            if id != primary {
                model_choices.push(id);
            }
        }
        Self {
            step: SetupStep::Model,
            model_choices,
            model_idx: 0,
            depth_idx: 1, // standard ($2.00)
            api_key_input: String::new(),
            save_to_credentials: true,
            profile,
        }
    }

    pub fn new(profile: Option<String>) -> Self {
        Self::new_with_models(
            profile,
            crate::policies::default_model(),
            crate::domain::code_audit_model_ids(),
        )
    }

    pub fn selected_model(&self) -> &str {
        &self.model_choices[self.model_idx]
    }

    pub fn selected_depth(&self) -> DepthPreset {
        DepthPreset::ALL[self.depth_idx]
    }

    pub fn next_step(&mut self) -> bool {
        match self.step {
            SetupStep::Model => {
                self.step = SetupStep::Depth;
                false
            }
            SetupStep::Depth => {
                self.step = SetupStep::ApiKey;
                false
            }
            SetupStep::ApiKey => {
                self.step = SetupStep::Confirm;
                false
            }
            SetupStep::Confirm => true,
        }
    }
}

#[derive(Clone, Debug)]
pub struct LiveAuditState {
    pub repo_name: String,
    pub route: String,
    pub files_counted: usize,
    pub active_stage: String,
    pub stage_detail: String,
    pub progress_completed: usize,
    pub progress_total: usize,
    pub committed_tokens: u64,
    pub spent_micro_usd: u64,
    pub hard_cap_micro_usd: Option<u64>,
    pub findings_count: usize,
    pub calls_succeeded: u64,
    pub calls_failed: u64,
    pub active_tool: Option<String>,
    pub log_lines: Vec<String>,
    pub finished_status: Option<String>,
}

impl LiveAuditState {
    pub fn new(repo_name: impl Into<String>) -> Self {
        Self {
            repo_name: repo_name.into(),
            route: "routing".to_owned(),
            files_counted: 0,
            active_stage: "starting".to_owned(),
            stage_detail: "Preparing audit".to_owned(),
            progress_completed: 0,
            progress_total: 0,
            committed_tokens: 0,
            spent_micro_usd: 0,
            hard_cap_micro_usd: None,
            findings_count: 0,
            calls_succeeded: 0,
            calls_failed: 0,
            active_tool: None,
            log_lines: Vec::new(),
            finished_status: None,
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
                self.push_log(format!("[{stage}] done: {detail}"));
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
                self.hard_cap_micro_usd = hard_cap_micro_usd;
                self.findings_count = findings_count;
                self.calls_succeeded = calls_succeeded;
                self.calls_failed = calls_failed;
            }
            AuditEvent::Runtime {
                session_label,
                event,
            } => match event {
                RuntimeEvent::ToolStarted { tool_name, .. } => {
                    self.active_tool = Some(format!("{session_label}:{tool_name}"));
                }
                RuntimeEvent::ToolFinished { tool_name, .. } => {
                    self.active_tool = None;
                    self.push_log(format!("[{session_label}] tool {tool_name} finished"));
                }
                RuntimeEvent::BudgetUpdated { budget } => {
                    self.committed_tokens = budget.committed_tokens;
                    self.spent_micro_usd = budget.committed_cost.as_micros();
                }
                RuntimeEvent::TurnCompleted { turn, budget } => {
                    self.committed_tokens = budget.committed_tokens;
                    self.spent_micro_usd = budget.committed_cost.as_micros();
                    self.push_log(format!("[{session_label}] turn {turn} complete"));
                }
                RuntimeEvent::ProviderError { message } => {
                    self.push_log(format!("[{session_label}] provider error: {message}"));
                }
                _ => {}
            },
            AuditEvent::Warning(w) => self.push_log(format!("warning: {w}")),
            AuditEvent::Info(i) => self.push_log(i),
            AuditEvent::Telemetry { .. } => {}
            AuditEvent::Finished {
                status,
                findings_count,
            } => {
                self.finished_status = Some(status.clone());
                self.findings_count = findings_count;
                self.push_log(format!("Finished ({status}): {findings_count} finding(s)"));
            }
        }
    }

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

#[derive(Clone, Debug)]
pub struct ResultsViewState {
    pub out_dir: String,
    pub status: String,
    pub route: String,
    pub findings: Vec<OutputFinding>,
    pub selected: usize,
}

impl ResultsViewState {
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
        }
    }

    pub fn move_up(&mut self) {
        if self.selected > 0 {
            self.selected -= 1;
        }
    }

    pub fn move_down(&mut self) {
        if self.selected + 1 < self.findings.len() {
            self.selected += 1;
        }
    }
}
