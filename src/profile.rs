//! Extensibility traits separating the open-source core from custom audit strategies,
//! provider auth adapters, and proprietary unit risk-scoring weights.

use crate::budget::TokenPlan;
use crate::config::Config;
use crate::coverage::{ScopeSignalsSummary, UnitCoverageSummary};
use crate::domain::{CatalogBundle, CatalogModelEntry};
use crate::events::AuditEventBus;
use crate::findings::OutputFinding;
use crate::inventory::{CodeUnit, SignalHit};
use crate::policies::ModelPolicy;
use crate::provider::{LedgerCountingMode, MeteredProvider, RunBudgetLedger};
use crate::result::SkippedStep;
use allen_model::provider::{CompletionRequest, ModelProvider, WireProtocol};
use serde_json::Value;
use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::watch;

pub type NonSchema400Predicate = Arc<dyn Fn(&str) -> bool + Send + Sync>;
pub type SkippedStepLabelFn = fn(&str) -> (&'static str, &'static str);
pub type CustomUpstreamBundle = (Arc<dyn ModelProvider>, Vec<String>);

/// Extension point for alternate upstream authentication and wire protocols.
pub trait ProviderAuthExtension: Send + Sync {
    fn handles_model(&self, model_id: &str) -> bool;
    fn normalize_model_alias(&self, model_id: &str) -> String;
    fn wire_model_id<'a>(&self, model_id: &'a str) -> &'a str;
    fn wire_protocol(&self, model_id: &str) -> Option<WireProtocol>;
    fn default_base_url(&self, model_id: &str) -> Option<&'static str>;
    fn resolve_catalog_entry<'a>(
        &self,
        catalog: &'a CatalogBundle,
        model_id_or_alias: &str,
    ) -> Option<&'a CatalogModelEntry>;
    fn requires_standard_api_key(
        &self,
        config: &Config,
        route: Option<&str>,
        profile: &dyn AuditProfile,
    ) -> bool;
    fn uses_custom_credential_route(
        &self,
        config: &Config,
        route: Option<&str>,
        profile: &dyn AuditProfile,
    ) -> bool;
    fn credential_source(&self, config: &Config) -> Option<String>;
    fn missing_credential_message(&self) -> &'static str;
    fn settings_key_hint(&self) -> &'static str;
    fn doctor_authenticated_detail(&self, source: &str) -> String;
    fn doctor_unauthenticated_detail(&self) -> &'static str;
    fn doctor_unauthenticated_hint(&self) -> &'static str;
    fn validate_provider_config(
        &self,
        config: &Config,
        profile: &dyn AuditProfile,
    ) -> Result<(), String>;
    fn validate_model_policy(
        &self,
        model_id: &str,
        enforce_us_residency: bool,
    ) -> Result<(), String>;
    fn build_upstream(
        &self,
        config: &Config,
        policies: &BTreeMap<String, ModelPolicy>,
        profile: &dyn AuditProfile,
    ) -> Result<Option<CustomUpstreamBundle>, String>;
    fn prepare_request(
        &self,
        model_id: &str,
        request: &mut CompletionRequest,
        enforce_us_residency: bool,
    ) -> Result<(), String>;
    fn fallback_cost_estimate_micro_usd(
        &self,
        model_id: &str,
        input_tokens: u64,
        output_tokens: u64,
        cache_read_tokens: u64,
    ) -> Option<u64>;
}

/// Deterministic code-unit scorer for prioritizing units during inventory building.
pub trait UnitRiskScorer: Send + Sync {
    fn extract_signals(&self, line: &str, line_no: u64) -> Vec<SignalHit>;
    fn score_unit(
        &self,
        rel_path: &str,
        symbol: Option<&str>,
        signals: &[SignalHit],
        tags: &[String],
        in_change_scope: bool,
    ) -> f64;
    fn apply_batch_ordering(&self, units: &mut [CodeUnit]);
}

/// Open-source deterministic unit ordering: places changed and non-excluded files first,
/// then orders deterministically by repository path and starting line with equal neutral scores.
#[derive(Clone, Copy, Debug, Default)]
pub struct NeutralUnitScorer;

impl UnitRiskScorer for NeutralUnitScorer {
    fn extract_signals(&self, _line: &str, _line_no: u64) -> Vec<SignalHit> {
        Vec::new()
    }

    fn score_unit(
        &self,
        _rel_path: &str,
        _symbol: Option<&str>,
        _signals: &[SignalHit],
        tags: &[String],
        in_change_scope: bool,
    ) -> f64 {
        let mut score = if in_change_scope { 1.0 } else { 0.5 };
        if !tags.is_empty() {
            score *= 0.5;
        }
        score
    }

    fn apply_batch_ordering(&self, units: &mut [CodeUnit]) {
        units.sort_by(|a, b| {
            b.in_change_scope
                .cmp(&a.in_change_scope)
                .then_with(|| a.excluded.is_some().cmp(&b.excluded.is_some()))
                .then_with(|| b.score.total_cmp(&a.score))
                .then_with(|| a.path.cmp(&b.path))
                .then_with(|| a.start.cmp(&b.start))
        });
    }
}

/// Report formatting labels supplied by the active profile.
#[derive(Clone, Debug, Default)]
pub struct ReportFormattingOptions {
    pub markdown_route_engine: Option<String>,
    pub html_route_engine: Option<String>,
    pub tier2_heading_suffix: Option<String>,
    pub engine_display_overrides: BTreeMap<String, String>,
    pub skipped_step_label: Option<SkippedStepLabelFn>,
}

/// Read-only inputs passed to [`AuditStrategy::prepare_run`].
pub struct RunInitContext<'a> {
    pub canonical_repo: &'a Path,
    pub route: &'a str,
    pub hard_cap_micro_usd: Option<u64>,
    pub token_plan: &'a TokenPlan,
}

/// Initialization outcome produced by [`AuditStrategy::prepare_run`].
pub struct PreparedRun {
    pub run_id: String,
    pub counting_mode: LedgerCountingMode,
    pub hard_token_cap_override: Option<Option<u64>>,
    pub prior_spent_micro_usd: u64,
    pub prior_committed_tokens: u64,
    pub prior_calls_succeeded: u64,
    pub prior_calls_failed: u64,
    pub force_event_bus: bool,
    pub background_guard: Option<Box<dyn Any + Send + Sync>>,
}

impl Default for PreparedRun {
    fn default() -> Self {
        Self {
            run_id: uuid::Uuid::new_v4().to_string(),
            counting_mode: LedgerCountingMode::Cumulative,
            hard_token_cap_override: None,
            prior_spent_micro_usd: 0,
            prior_committed_tokens: 0,
            prior_calls_succeeded: 0,
            prior_calls_failed: 0,
            force_event_bus: false,
            background_guard: None,
        }
    }
}

/// Immutable run context passed to [`AuditStrategy::execute`].
pub struct AuditExecutionContext<'a> {
    pub canonical_repo: &'a Path,
    pub repository_arg: &'a Path,
    pub out_dir: &'a Path,
    pub repo_prefixes: &'a [String],
    pub route: &'a str,
    pub config: &'a Config,
    pub change: Option<&'a crate::change::ChangeSet>,
    pub ledger: Arc<RunBudgetLedger>,
    pub provider: Arc<MeteredProvider>,
    pub token_plan: TokenPlan,
    pub hard_cap_micro_usd: Option<u64>,
    pub policies: &'a BTreeMap<String, ModelPolicy>,
    pub bus: Option<AuditEventBus>,
    pub cancel_rx: watch::Receiver<bool>,
    pub deadline: Instant,
    pub files_counted: usize,
    pub profile: &'a dyn AuditProfile,
}

/// Output produced by an [`AuditStrategy`] execution pass.
#[derive(Debug)]
pub struct StrategyOutcome {
    pub findings: Vec<OutputFinding>,
    pub read_paths: BTreeSet<String>,
    pub stop_reason: String,
    pub skipped: Vec<SkippedStep>,
    pub agent_had_answer: bool,
    pub engine_err_msg: Option<String>,
    pub units_changed: usize,
    pub units_context: usize,
    pub scope_signals: ScopeSignalsSummary,
    pub units_json: Value,
    pub unit_coverage: Option<UnitCoverageSummary>,
    pub extra_out_files: BTreeMap<String, PathBuf>,
    pub done_sentence_override: Option<&'static str>,
}

/// Pluggable audit execution strategy (`OpenBaselineStrategy` in open core).
pub trait AuditStrategy: Send + Sync {
    fn prepare_run(&self, _ctx: &RunInitContext<'_>) -> Result<PreparedRun, String> {
        Ok(PreparedRun::default())
    }

    fn attach_progress_sink(
        &self,
        _prepared: &mut PreparedRun,
        _bus: Option<&AuditEventBus>,
        _ledger: &Arc<RunBudgetLedger>,
        _route: &str,
    ) {
    }

    fn execute<'a>(
        &'a self,
        ctx: AuditExecutionContext<'a>,
    ) -> Pin<Box<dyn Future<Output = StrategyOutcome> + Send + 'a>>;

    fn finalize_run<'a>(
        &'a self,
        _prepared: PreparedRun,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }
}

/// Complete profile bundling branding, catalog, auth extensions, unit scoring, and audit strategy.
pub trait AuditProfile: Send + Sync {
    fn tool_name(&self) -> &str;
    fn tool_display_name(&self) -> &str;
    fn tool_version(&self) -> &str;
    fn allen_version(&self) -> &str;
    fn catalog(&self) -> &'static CatalogBundle;
    fn default_role_model(&self, role: &str) -> Option<String>;
    fn accepted_roles(&self) -> &[&str];
    fn roles_for_route(&self, route: &str) -> &[&str];
    fn supported_routes(&self) -> &[&str];
    fn default_route(
        &self,
        non_excluded_files: usize,
        changed_mode: bool,
        large_repo_files: usize,
    ) -> &str;
    fn resolve_route(
        &self,
        requested: Option<&str>,
        changed_mode: bool,
        decision_route: &str,
    ) -> String {
        if let Some(forced) = requested {
            forced.to_owned()
        } else if changed_mode {
            self.supported_routes()
                .first()
                .copied()
                .unwrap_or("agent")
                .to_owned()
        } else {
            decision_route.to_owned()
        }
    }
    fn extra_toml_sections(&self) -> &[&str] {
        &[]
    }
    fn validate_extra_toml(&self, _section: &str, _value: &toml::Value) -> Result<(), String> {
        Ok(())
    }
    fn auth_extension(&self) -> Option<&dyn ProviderAuthExtension> {
        None
    }
    fn auth_extension_arc(&self) -> Option<Arc<dyn ProviderAuthExtension>> {
        None
    }
    fn unit_risk_scorer(&self) -> &dyn UnitRiskScorer;
    fn resolve_cwe_family(&self, cwes: &[String]) -> Option<String>;
    fn non_schema_400_predicate(&self) -> Option<NonSchema400Predicate> {
        None
    }
    fn preview_depth_note(&self, _depth: f64) -> Option<String> {
        None
    }
    fn report_formatting(&self, route: &str) -> ReportFormattingOptions {
        let _ = route;
        ReportFormattingOptions::default()
    }
    fn settings_default_route(&self) -> &str {
        "agent"
    }
    fn version_extra_label(&self) -> Option<String> {
        None
    }
    fn version_extra_json(&self) -> Option<(&'static str, String)> {
        None
    }
    fn strategy(&self) -> &dyn AuditStrategy;
}
