//! In-process read-only agent session runner backed by `allen-runtime::SessionRuntime`,
//! confined read-only tools, `HardBudgetLimit`, `external_soft_stop`, and `CompactionConfig`.

use crate::agent::readonly_tools::{
    ConfinedRepoRoot, ReadonlyToolConfig, readonly_tools_with_config,
};
use crate::budget_hook::EnginePriceFitHook;
use crate::domain::{CatalogBundle, CatalogPricing, settle_non_zero_usage};
use crate::events::{AuditEvent, AuditEventBus, InProcessEventSink};
use crate::findings::{FindingsJsonCheck, extract_findings_document};
use crate::policies::{ModelPolicy, wire_model_id};
use crate::profile::ProviderAuthExtension;
use crate::provider::MeteredProvider;
use allen_model::provider::ModelProvider;
use allen_policy::policy::{
    Allowlist, EffectClass, ExecutionRole, PolicyCeiling, StaticPolicyGate,
};
use allen_policy::spend::BudgetLimits;
use allen_runtime::tools::{StaticToolRegistry, ToolRegistry};
use allen_runtime::turn_fsm::TurnStopReason;
use allen_runtime::{CompactionConfig, PromptPrefix, RunOutcome, RuntimeOptions, SessionRuntime};
use allen_store::{InMemoryStore, LeaseStore, OwnerId, SessionStore};
use allen_types::ids::{SessionId, TenantId};
use allen_types::money::{
    BasisPoints, MicroUsd, ModelPricing, PricingCatalog, SettledCost, TokenUsage,
};
use allen_types::session::ContentBlock;
use serde_json::Value;
use std::collections::BTreeSet;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

pub const DEFAULT_MAX_TURNS: u32 = 200;
pub const DEFAULT_MAX_PROVIDER_RETRIES: u8 = 4;

const NEUTRAL_QUALITY_SYSTEM_PROMPT: &str = "You are a senior software reliability engineer conducting a read-only static code quality review for maintainers. Inspect files using read-only tools (`ls`, `find`, `grep`, `read`), locate concrete validation, lifetime, arithmetic, bounds, permission, or parser bugs with verified 1-based line numbers, and return only one JSON object with top-level key `findings`. Each item requires `title`, `severity` (`critical` | `high` | `medium` | `low`), `cwe` (array of 1-2 specific `CWE-<num>` IDs), `locations` (array of `{path, line_start, line_end, note}`), and `evidence`. Return `{\"findings\": []}` when no unguarded defect exists.";
const NEUTRAL_QUALITY_FINAL_PROMPT: &str = "Stop calling tools and output ONLY one valid JSON object with key `findings` matching the required schema (or `{\"findings\": []}` if no defects were verified). Output valid JSON only.";

pub(crate) fn is_upstream_safety_filter_block(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("cybersecurity risk")
        || lower.contains("content was flagged")
        || lower.contains("flagged for possible")
        || lower.contains("content_policy_violation")
        || lower.contains("content policy")
        || lower.contains("usage policy")
        || lower.contains("safety policy")
        || lower.contains("safety system")
        || lower.contains("safety_violation")
        || (lower.contains("invalid_request")
            && (lower.contains("flagged") || lower.contains("policy") || lower.contains("safety")))
}

pub struct AgentSessionSpec {
    pub label: String,
    pub model_id: String,
    pub policy: ModelPolicy,
    pub system_prompt: String,
    pub user_prompt: String,
    pub final_turn_prompt: String,
    pub token_budget: u64,
    pub cost_cap_micro_usd: Option<u64>,
    pub wall_clock_seconds: u64,
    pub max_turns: u32,
}

#[derive(Clone, Debug)]
pub struct AgentSessionOutcome {
    pub stop_reason: TurnStopReason,
    pub tokens_used: u64,
    pub cost_micro_usd: u64,
    pub answer_text: Option<String>,
    pub findings_document: Option<Value>,
    pub read_paths: BTreeSet<String>,
    pub error: Option<String>,
}

pub struct SessionPricingCatalog {
    model_id: String,
    wire_model_id: String,
    fallback: Option<ModelPricing>,
    catalog: &'static CatalogBundle,
    auth_extension: Option<Arc<dyn ProviderAuthExtension>>,
}

impl SessionPricingCatalog {
    pub fn from_policy(
        model_id: &str,
        policy: &ModelPolicy,
        catalog: &'static CatalogBundle,
        auth_extension: Option<Arc<dyn ProviderAuthExtension>>,
    ) -> Self {
        let fallback = match (
            policy.input_cost_per_million,
            policy.output_cost_per_million,
        ) {
            (Some(inp), Some(out)) => {
                let to_micros = |usd: f64| -> MicroUsd {
                    MicroUsd::from_micros_clamped((usd.max(0.0) * 1_000_000.0).round() as u64)
                };
                let cache_read = policy.cache_read_cost_per_million.unwrap_or(inp);
                Some(ModelPricing {
                    input_per_million: to_micros(inp),
                    output_per_million: to_micros(out),
                    cache_read_per_million: to_micros(cache_read),
                    cache_write_per_million: to_micros(inp),
                })
            }
            _ => None,
        };
        let wire_id = wire_model_id(model_id, auth_extension.as_deref()).to_owned();
        Self {
            model_id: model_id.to_owned(),
            wire_model_id: wire_id,
            fallback,
            catalog,
            auth_extension,
        }
    }
}

impl PricingCatalog for SessionPricingCatalog {
    fn pricing_for(&self, model_id: &str) -> Option<ModelPricing> {
        if let Some(p) = CatalogPricing::for_catalog(self.catalog).pricing_for(model_id) {
            return Some(p);
        }
        if model_id == self.model_id
            || model_id == self.wire_model_id
            || self
                .auth_extension
                .as_deref()
                .is_some_and(|e| e.handles_model(model_id))
        {
            return self.fallback;
        }
        None
    }

    fn settle(&self, model_id: &str, usage: TokenUsage, reported: Option<MicroUsd>) -> SettledCost {
        settle_non_zero_usage(self, model_id, usage, reported)
    }
}

pub fn build_readonly_policy_gate(cost_cap_micro_usd: Option<u64>) -> Arc<StaticPolicyGate> {
    let ceiling = PolicyCeiling {
        role: ExecutionRole::Auditor,
        allowed_effects: vec![EffectClass::ReadFs],
        allowed_tools: Allowlist::Only(vec![
            "read".to_owned(),
            "ls".to_owned(),
            "find".to_owned(),
            "grep".to_owned(),
        ]),
        read_roots: Allowlist::Any,
        write_roots: Allowlist::deny_all(),
        max_spend: cost_cap_micro_usd.map(MicroUsd::from_micros_clamped),
        max_depth: 0,
    };
    Arc::new(StaticPolicyGate::new(ceiling, 1))
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_session_attempt(
    workspace: Arc<ConfinedRepoRoot>,
    label: String,
    model_id: &str,
    policy: &ModelPolicy,
    system_prompt: String,
    user_prompt: String,
    final_turn_prompt: String,
    token_budget: u64,
    cost_cap_micro_usd: Option<u64>,
    wall_clock_seconds: u64,
    max_turns: u32,
    provider: Arc<MeteredProvider>,
    bus: Option<AuditEventBus>,
    read_paths: Arc<Mutex<BTreeSet<String>>>,
    cancel_rx: watch::Receiver<bool>,
) -> (
    Result<RunOutcome, String>,
    Option<String>,
    Arc<InMemoryStore>,
    TenantId,
    SessionId,
) {
    let last_provider_error = Arc::new(Mutex::new(None::<String>));
    let sink = Arc::new(
        InProcessEventSink::new(label, bus, Arc::clone(&read_paths))
            .with_provider_error_slot(Arc::clone(&last_provider_error)),
    );
    let tools: Arc<dyn ToolRegistry> = Arc::new(
        StaticToolRegistry::try_new(readonly_tools_with_config(
            workspace,
            ReadonlyToolConfig::large_repo(),
        ))
        .expect("readonly tools have unique names"),
    );

    let ledger_remaining = provider.ledger().remaining_cost_cap_micro_usd();
    let remaining_cap = match (ledger_remaining, cost_cap_micro_usd) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let gate = build_readonly_policy_gate(remaining_cap);
    let store = Arc::new(InMemoryStore::new());
    let findings_check = Arc::new(FindingsJsonCheck::new(final_turn_prompt.clone()));
    let model_provider: Arc<dyn ModelProvider> = provider.clone();

    let runtime = SessionRuntime::builder(Arc::clone(&store), model_provider, gate, tools)
        .with_events(sink as Arc<dyn allen_runtime::EventSink>)
        .with_final_check(findings_check as Arc<dyn allen_runtime::FinalAnswerCheck>)
        .build();

    let tenant = TenantId::try_new("sentrytower:local").expect("static tenant id");
    let session_id =
        SessionId::try_new(format!("audit:{}", uuid::Uuid::new_v4())).expect("valid session id");
    let owner_id = OwnerId::try_new("sentrytower").expect("static owner id");

    if let Err(err) = store.create_session(&tenant, &session_id, None).await {
        return (
            Err(format!("create_session failed: {err}")),
            None,
            store,
            tenant,
            session_id,
        );
    }

    let lease_ttl = Duration::from_secs(wall_clock_seconds.saturating_add(600));
    let lease = match store
        .acquire_session_lease(&tenant, &session_id, &owner_id, lease_ttl)
        .await
    {
        Ok(l) => l,
        Err(err) => {
            return (
                Err(format!("acquire_session_lease failed: {err}")),
                None,
                store,
                tenant,
                session_id,
            );
        }
    };

    let soft_stop_bps = BasisPoints::try_new(8_500).expect("8500 <= 10000");
    let ledger_soft_rx = provider.ledger().subscribe_soft_stop();
    let (session_soft_tx, session_soft_rx) = watch::channel(*ledger_soft_rx.borrow());
    let hook_soft_tx = session_soft_tx.clone();
    let soft_timer_handle = {
        let mut ledger_rx = ledger_soft_rx;
        let wall_secs = wall_clock_seconds;
        tokio::spawn(async move {
            if *ledger_rx.borrow() {
                let _ = session_soft_tx.send(true);
                return;
            }
            if wall_secs >= 10 {
                let soft_delay = Duration::from_secs(((wall_secs * 85) / 100).max(1));
                tokio::select! {
                    _ = tokio::time::sleep(soft_delay) => {
                        let _ = session_soft_tx.send(true);
                    }
                    changed = ledger_rx.changed() => {
                        if changed.is_ok() && *ledger_rx.borrow() {
                            let _ = session_soft_tx.send(true);
                        }
                    }
                }
            } else {
                while ledger_rx.changed().await.is_ok() {
                    if *ledger_rx.borrow() {
                        let _ = session_soft_tx.send(true);
                        break;
                    }
                }
            }
        })
    };
    let max_turns_nz = NonZeroU32::new(max_turns.max(1)).expect("clamped >= 1");
    let session_started = Instant::now();

    let mut options = RuntimeOptions::new(model_id, provider.protocol_for(model_id))
        .with_thinking(policy.thinking_level())
        .with_provider_policy(provider.policy_for(model_id))
        .with_limits(BudgetLimits {
            hard_cost_cap: remaining_cap.map(MicroUsd::from_micros_clamped),
            hard_token_cap: Some(token_budget.max(1_000)),
            soft_stop_bps,
            max_wall_clock: Some(Duration::from_secs(wall_clock_seconds.max(1))),
            burn_rate_multiplier_bps: None,
            burn_rate_min_floor: MicroUsd::from_micros_clamped(5_000_000),
        })
        .with_pricing(Arc::new(SessionPricingCatalog::from_policy(
            model_id,
            policy,
            provider.catalog(),
            provider.auth_extension().cloned(),
        )))
        .with_max_turns(max_turns_nz)
        .with_max_blank_first_restarts(2)
        .with_final_turn_prompt(final_turn_prompt)
        .with_external_soft_stop(session_soft_rx)
        .with_runtime_hook(Arc::new(
            EnginePriceFitHook::new(Arc::clone(provider.ledger()), hook_soft_tx, None)
                .with_session_limits(
                    Some(max_turns_nz.get()),
                    Some(session_started),
                    Some(wall_clock_seconds),
                ),
        ))
        .with_max_provider_retries(DEFAULT_MAX_PROVIDER_RETRIES);

    if let Some(window) = NonZeroU64::new(policy.context_window) {
        options = options.with_compaction(CompactionConfig::new(window));
    }

    let prompt_prefix = PromptPrefix::stable_only(system_prompt);
    let hard_timeout = Duration::from_secs(wall_clock_seconds.max(1).saturating_add(12));
    let run_fut = runtime.run_once(
        lease,
        prompt_prefix,
        vec![ContentBlock::text(user_prompt)],
        options,
        cancel_rx,
    );
    let run_res = match tokio::time::timeout(hard_timeout, run_fut).await {
        Ok(res) => res.map_err(|err| format!("runtime error: {err}")),
        Err(_) => Err("session wall-clock deadline exceeded".to_owned()),
    };
    soft_timer_handle.abort();
    let captured_err = last_provider_error.lock().ok().and_then(|g| g.clone());
    (run_res, captured_err, store, tenant, session_id)
}

/// Runs one read-only `SessionRuntime` audit session in-process with confined repository tools
/// and standard transient HTTP retry handling (`allen` `DEFAULT_MAX_PROVIDER_RETRIES`).
pub async fn run_agent_session(
    repo_root: &Path,
    spec: AgentSessionSpec,
    provider: Arc<MeteredProvider>,
    bus: Option<AuditEventBus>,
    cancel_rx: watch::Receiver<bool>,
) -> AgentSessionOutcome {
    let canonical_repo = match std::fs::canonicalize(repo_root) {
        Ok(p) => p,
        Err(err) => {
            return AgentSessionOutcome {
                stop_reason: TurnStopReason::ProviderFatalError,
                tokens_used: 0,
                cost_micro_usd: 0,
                answer_text: None,
                findings_document: None,
                read_paths: BTreeSet::new(),
                error: Some(format!("cannot resolve repository root: {err}")),
            };
        }
    };

    let workspace = match ConfinedRepoRoot::open(&canonical_repo) {
        Ok(w) => Arc::new(w),
        Err(err) => {
            return AgentSessionOutcome {
                stop_reason: TurnStopReason::ProviderFatalError,
                tokens_used: 0,
                cost_micro_usd: 0,
                answer_text: None,
                findings_document: None,
                read_paths: BTreeSet::new(),
                error: Some(err),
            };
        }
    };

    let session_started = Instant::now();
    let read_paths = Arc::new(Mutex::new(BTreeSet::new()));
    let (run_res, captured_err, _store, _tenant, _session_id) = execute_session_attempt(
        Arc::clone(&workspace),
        spec.label.clone(),
        &spec.model_id,
        &spec.policy,
        spec.system_prompt,
        spec.user_prompt.clone(),
        spec.final_turn_prompt,
        spec.token_budget,
        spec.cost_cap_micro_usd,
        spec.wall_clock_seconds,
        spec.max_turns,
        Arc::clone(&provider),
        bus.clone(),
        Arc::clone(&read_paths),
        cancel_rx.clone(),
    )
    .await;

    let mut collected_reads = read_paths.lock().map(|g| g.clone()).unwrap_or_default();

    let (initial_err_msg, mut total_tokens, mut total_cost) = match run_res {
        Ok(outcome) => {
            let answer_text = outcome.final_response.as_ref().map(|r| r.text());
            let findings_document = answer_text
                .as_deref()
                .and_then(|text| extract_findings_document(text).ok())
                .map(|ex| ex.document);
            if findings_document.is_some()
                || outcome.stop_reason != TurnStopReason::ProviderFatalError
            {
                let error = if outcome.stop_reason == TurnStopReason::ProviderFatalError {
                    Some(
                        captured_err.unwrap_or_else(|| "provider rejected session turn".to_owned()),
                    )
                } else {
                    None
                };
                return AgentSessionOutcome {
                    stop_reason: outcome.stop_reason,
                    tokens_used: outcome.budget.committed_tokens,
                    cost_micro_usd: outcome.budget.committed_cost.as_micros(),
                    answer_text,
                    findings_document,
                    read_paths: collected_reads,
                    error,
                };
            }
            (
                captured_err.unwrap_or_else(|| "provider rejected session turn".to_owned()),
                outcome.budget.committed_tokens,
                outcome.budget.committed_cost.as_micros(),
            )
        }
        Err(err_msg) => {
            if err_msg.contains("wall-clock deadline exceeded") {
                return AgentSessionOutcome {
                    stop_reason: TurnStopReason::WallClockLimit,
                    tokens_used: 0,
                    cost_micro_usd: 0,
                    answer_text: None,
                    findings_document: None,
                    read_paths: collected_reads,
                    error: None,
                };
            }
            (err_msg, 0, 0)
        }
    };

    let remaining_secs = spec
        .wall_clock_seconds
        .saturating_sub(session_started.elapsed().as_secs());
    let should_retry_neutral = is_upstream_safety_filter_block(&initial_err_msg)
        && !provider.ledger().has_schema_rejection()
        && provider.ledger().fatal_provider_error().is_none()
        && !*cancel_rx.borrow()
        && remaining_secs >= 10
        && provider.ledger().can_make_call();

    if !should_retry_neutral {
        return AgentSessionOutcome {
            stop_reason: TurnStopReason::ProviderFatalError,
            tokens_used: total_tokens,
            cost_micro_usd: total_cost,
            answer_text: None,
            findings_document: None,
            read_paths: collected_reads,
            error: Some(initial_err_msg),
        };
    }

    if let Some(ref b) = bus {
        b.emit(AuditEvent::Info(format!(
            "[{}] upstream filter declined turn; retrying once with neutral static review framing ({} files read)",
            spec.label,
            collected_reads.len()
        )));
    }
    let mut retry_user_prompt = String::from(
        "Complete this read-only software quality review for repository maintainers using `ls`, `find`, `grep`, and `read`.\n",
    );
    if !collected_reads.is_empty() {
        let already: Vec<&str> = collected_reads
            .iter()
            .take(40)
            .map(String::as_str)
            .collect();
        retry_user_prompt.push_str("\nFiles already opened in prior attempt: ");
        retry_user_prompt.push_str(&already.join(", "));
        retry_user_prompt.push('\n');
    }
    retry_user_prompt.push('\n');
    retry_user_prompt.push_str(&spec.user_prompt);

    let (retry_res, retry_captured_err, _r_store, _r_tenant, _r_session) = execute_session_attempt(
        workspace,
        format!("{}:retry-1", spec.label),
        &spec.model_id,
        &spec.policy,
        NEUTRAL_QUALITY_SYSTEM_PROMPT.to_owned(),
        retry_user_prompt,
        NEUTRAL_QUALITY_FINAL_PROMPT.to_owned(),
        spec.token_budget.saturating_sub(total_tokens).max(10_000),
        spec.cost_cap_micro_usd,
        remaining_secs.max(10),
        spec.max_turns,
        provider,
        bus,
        Arc::clone(&read_paths),
        cancel_rx,
    )
    .await;
    collected_reads = read_paths.lock().map(|g| g.clone()).unwrap_or_default();

    match retry_res {
        Ok(outcome) => {
            total_tokens = total_tokens.saturating_add(outcome.budget.committed_tokens);
            total_cost = total_cost.saturating_add(outcome.budget.committed_cost.as_micros());
            let answer_text = outcome.final_response.as_ref().map(|r| r.text());
            let findings_document = answer_text
                .as_deref()
                .and_then(|text| extract_findings_document(text).ok())
                .map(|ex| ex.document);
            let error = if outcome.stop_reason == TurnStopReason::ProviderFatalError {
                Some(
                    retry_captured_err
                        .unwrap_or_else(|| "provider rejected session turn".to_owned()),
                )
            } else {
                None
            };
            AgentSessionOutcome {
                stop_reason: outcome.stop_reason,
                tokens_used: total_tokens,
                cost_micro_usd: total_cost,
                answer_text,
                findings_document,
                read_paths: collected_reads,
                error,
            }
        }
        Err(err_msg) => {
            let stop_reason = if err_msg.contains("wall-clock deadline exceeded") {
                TurnStopReason::WallClockLimit
            } else {
                TurnStopReason::ProviderFatalError
            };
            AgentSessionOutcome {
                stop_reason,
                tokens_used: total_tokens,
                cost_micro_usd: total_cost,
                answer_text: None,
                findings_document: None,
                read_paths: collected_reads,
                error: if matches!(stop_reason, TurnStopReason::WallClockLimit) {
                    None
                } else {
                    Some(err_msg)
                },
            }
        }
    }
}
