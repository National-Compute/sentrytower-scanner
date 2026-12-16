//! Direct `MultiProtocolHttpProvider` adapter with in-process `MicroUsd` budget accounting,
//! secret tripwire checking, US provider residency registry, and zero nested gateway.

use crate::budget::{exploration_soft_stop_micro_usd, soft_stop_micro_usd};
use crate::config::{Config, WireProtocolMode};
use crate::domain::{
    CatalogBundle, CatalogPricing, has_non_zero_tokens, open_catalog, redact_credentials_text,
};
use crate::policies::{
    ModelPolicy, direct_openai_wire_model_id, is_openai_direct_host, wire_protocol_for_model,
};
use crate::profile::{AuditProfile, NonSchema400Predicate, ProviderAuthExtension};
use crate::strategy::OpenProfile;
use allen_http::install_default_tls_provider;
use allen_model::provider::{
    CompletionRequest, CompletionResponse, HttpTimeouts, HttpUrl, Message, ModelProvider,
    ProviderError, ProviderErrorKind, ProviderPolicy, RetryPolicy, Role, SecretString,
    StaticKeyProvider, StreamEvent, Temperature, WireProtocol,
};
use allen_model::transports::MultiProtocolHttpProvider;
use allen_types::money::PricingCatalog;
use allen_types::session::{ContentBlock, ThinkingLevel};
use base64::Engine as _;
use futures_util::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::watch;

/// Bounded, credential-redacted provider error sample recorded in `run.json` and live progress.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeErrorSample {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    pub kind: String,
    pub message: String,
    pub count: u64,
}

const MAX_ERROR_SAMPLES: usize = 5;
const MAX_ERROR_SAMPLE_CHARS: usize = 220;

fn sanitize_error_sample_message(raw: &str) -> String {
    let redacted = redact_credentials_text(raw);
    let collapsed = redacted.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(MAX_ERROR_SAMPLE_CHARS).collect()
}

/// Accounting mode for [`RunBudgetLedger`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LedgerCountingMode {
    /// Caps and reports combined cumulative spend (`prior + current`).
    Cumulative,
    /// Caps and reports only the spend incurred during the current invocation.
    PerRunDelta,
}

/// Shared exact-integer spend/token/call ledger for one audit run.
pub struct RunBudgetLedger {
    pub hard_cost_cap_micro_usd: Option<u64>,
    pub soft_stop_cost_micro_usd: Option<u64>,
    pub hard_token_cap: Option<u64>,
    counting_mode: LedgerCountingMode,
    prior_spent_micro_usd: AtomicU64,
    attempt_spent_micro_usd: AtomicU64,
    attempt_reported_spent_micro_usd: AtomicU64,
    prior_committed_tokens: AtomicU64,
    attempt_committed_tokens: AtomicU64,
    input_tokens: AtomicU64,
    output_tokens: AtomicU64,
    cache_read_tokens: AtomicU64,
    calls_succeeded: AtomicU64,
    calls_failed: AtomicU64,
    calls_metered: AtomicU64,
    calls_estimated: AtomicU64,
    soft_stop_fired: AtomicBool,
    hard_cap_hit: AtomicBool,
    fatal_provider_error: Mutex<Option<(u16, String)>>,
    failed_by_kind: Mutex<BTreeMap<String, u64>>,
    failed_by_http_status: Mutex<BTreeMap<u16, u64>>,
    error_samples: Mutex<Vec<SafeErrorSample>>,
    schema_rejection_seen: AtomicBool,
    soft_stop_tx: watch::Sender<bool>,
    soft_stop_rx: watch::Receiver<bool>,
    pricing: BTreeMap<String, ModelPolicy>,
    reserved_tail_micro_usd: AtomicU64,
    inflight_reserved_micro_usd: AtomicU64,
    audit_cache_key: String,
    catalog: &'static CatalogBundle,
    auth_extension: Option<Arc<dyn ProviderAuthExtension>>,
    non_schema_400_predicate: Option<NonSchema400Predicate>,
}

impl RunBudgetLedger {
    pub fn new(
        hard_cost_cap_micro_usd: Option<u64>,
        hard_token_cap: Option<u64>,
        pricing: BTreeMap<String, ModelPolicy>,
    ) -> Self {
        Self::with_mode(
            hard_cost_cap_micro_usd,
            hard_token_cap,
            pricing,
            LedgerCountingMode::Cumulative,
        )
    }

    pub fn with_mode(
        hard_cost_cap_micro_usd: Option<u64>,
        hard_token_cap: Option<u64>,
        pricing: BTreeMap<String, ModelPolicy>,
        counting_mode: LedgerCountingMode,
    ) -> Self {
        Self::with_hooks(
            hard_cost_cap_micro_usd,
            hard_token_cap,
            pricing,
            counting_mode,
            open_catalog(),
            None,
            None,
        )
    }

    pub fn with_hooks(
        hard_cost_cap_micro_usd: Option<u64>,
        hard_token_cap: Option<u64>,
        pricing: BTreeMap<String, ModelPolicy>,
        counting_mode: LedgerCountingMode,
        catalog: &'static CatalogBundle,
        auth_extension: Option<Arc<dyn ProviderAuthExtension>>,
        non_schema_400_predicate: Option<NonSchema400Predicate>,
    ) -> Self {
        let (soft_stop_tx, soft_stop_rx) = watch::channel(false);
        let soft_stop_cost_micro_usd = hard_cost_cap_micro_usd.map(soft_stop_micro_usd);
        Self {
            hard_cost_cap_micro_usd,
            soft_stop_cost_micro_usd,
            hard_token_cap,
            counting_mode,
            prior_spent_micro_usd: AtomicU64::new(0),
            attempt_spent_micro_usd: AtomicU64::new(0),
            attempt_reported_spent_micro_usd: AtomicU64::new(0),
            prior_committed_tokens: AtomicU64::new(0),
            attempt_committed_tokens: AtomicU64::new(0),
            input_tokens: AtomicU64::new(0),
            output_tokens: AtomicU64::new(0),
            cache_read_tokens: AtomicU64::new(0),
            calls_succeeded: AtomicU64::new(0),
            calls_failed: AtomicU64::new(0),
            calls_metered: AtomicU64::new(0),
            calls_estimated: AtomicU64::new(0),
            soft_stop_fired: AtomicBool::new(false),
            hard_cap_hit: AtomicBool::new(false),
            fatal_provider_error: Mutex::new(None),
            failed_by_kind: Mutex::new(BTreeMap::new()),
            failed_by_http_status: Mutex::new(BTreeMap::new()),
            error_samples: Mutex::new(Vec::new()),
            schema_rejection_seen: AtomicBool::new(false),
            soft_stop_tx,
            soft_stop_rx,
            pricing,
            reserved_tail_micro_usd: AtomicU64::new(0),
            inflight_reserved_micro_usd: AtomicU64::new(0),
            audit_cache_key: uuid::Uuid::new_v4().to_string(),
            catalog,
            auth_extension,
            non_schema_400_predicate,
        }
    }

    #[must_use]
    pub fn catalog(&self) -> &'static CatalogBundle {
        self.catalog
    }

    /// Seeds accumulated prior counters and evaluates soft/hard thresholds.
    pub fn seed_prior_totals(
        &self,
        spent_micro_usd: u64,
        committed_tokens: u64,
        calls_succeeded: u64,
        calls_failed: u64,
    ) {
        self.prior_spent_micro_usd
            .store(spent_micro_usd, Ordering::SeqCst);
        self.prior_committed_tokens
            .store(committed_tokens, Ordering::SeqCst);
        self.calls_succeeded
            .store(calls_succeeded, Ordering::SeqCst);
        self.calls_failed.store(calls_failed, Ordering::SeqCst);
        self.check_thresholds();
    }

    /// Cumulative spend across prior totals plus this invocation.
    pub fn spent_micro_usd(&self) -> u64 {
        self.prior_spent_micro_usd
            .load(Ordering::SeqCst)
            .saturating_add(self.attempt_spent_micro_usd.load(Ordering::SeqCst))
    }

    /// Spend incurred strictly during this invocation.
    pub fn attempt_spent_micro_usd(&self) -> u64 {
        self.attempt_spent_micro_usd.load(Ordering::SeqCst)
    }

    /// Spend compared against `hard_cost_cap_micro_usd` and `soft_stop_cost_micro_usd`.
    pub fn budgeted_spent_micro_usd(&self) -> u64 {
        match self.counting_mode {
            LedgerCountingMode::PerRunDelta => self.attempt_spent_micro_usd(),
            LedgerCountingMode::Cumulative => self.spent_micro_usd(),
        }
    }

    /// Spend emitted into `run.json`'s `result.spent_micro_usd`.
    pub fn reported_spent_micro_usd(&self) -> u64 {
        match self.counting_mode {
            LedgerCountingMode::PerRunDelta => self.attempt_spent_micro_usd(),
            LedgerCountingMode::Cumulative => self.spent_micro_usd(),
        }
    }

    /// Raw USD cost explicitly reported by upstream providers during this attempt (`0` when absent or `$0.00`).
    pub fn provider_reported_spent_micro_usd(&self) -> u64 {
        self.attempt_reported_spent_micro_usd.load(Ordering::SeqCst)
    }

    /// Returns the `cost_source` label for `run.json` (`none`, `provider`, `estimate`, or `mixed`).
    pub fn cost_source_label(&self) -> &'static str {
        let metered = self.calls_metered.load(Ordering::SeqCst);
        let estimated = self.calls_estimated.load(Ordering::SeqCst);
        match (metered, estimated) {
            (0, 0) => "none",
            (_, 0) => "provider",
            (0, _) => "estimate",
            (_, _) => "mixed",
        }
    }

    /// Cumulative committed tokens across prior totals plus this invocation.
    pub fn committed_tokens(&self) -> u64 {
        self.prior_committed_tokens
            .load(Ordering::SeqCst)
            .saturating_add(self.attempt_committed_tokens.load(Ordering::SeqCst))
    }

    /// Tokens committed strictly during this invocation.
    pub fn attempt_committed_tokens(&self) -> u64 {
        self.attempt_committed_tokens.load(Ordering::SeqCst)
    }

    /// Tokens compared against `hard_token_cap`.
    pub fn budgeted_committed_tokens(&self) -> u64 {
        match self.counting_mode {
            LedgerCountingMode::PerRunDelta => self.attempt_committed_tokens(),
            LedgerCountingMode::Cumulative => self.committed_tokens(),
        }
    }

    pub fn input_tokens(&self) -> u64 {
        self.input_tokens.load(Ordering::SeqCst)
    }

    pub fn output_tokens(&self) -> u64 {
        self.output_tokens.load(Ordering::SeqCst)
    }

    pub fn cache_read_tokens(&self) -> u64 {
        self.cache_read_tokens.load(Ordering::SeqCst)
    }

    pub fn calls_succeeded(&self) -> u64 {
        self.calls_succeeded.load(Ordering::SeqCst)
    }

    pub fn calls_failed(&self) -> u64 {
        self.calls_failed.load(Ordering::SeqCst)
    }

    pub fn audit_cache_key(&self) -> &str {
        &self.audit_cache_key
    }

    pub fn reserved_tail_micro_usd(&self) -> u64 {
        self.reserved_tail_micro_usd.load(Ordering::SeqCst)
    }

    pub fn inflight_reserved_micro_usd(&self) -> u64 {
        self.inflight_reserved_micro_usd.load(Ordering::SeqCst)
    }

    pub fn committed_plus_inflight_micro_usd(&self) -> u64 {
        self.budgeted_spent_micro_usd()
            .saturating_add(self.inflight_reserved_micro_usd())
    }

    /// Cost ceiling active right now (`hard_cost_cap - reserved_tail` while verification is reserved).
    pub fn effective_hard_cost_cap_micro_usd(&self) -> Option<u64> {
        self.hard_cost_cap_micro_usd
            .map(|cap| cap.saturating_sub(self.reserved_tail_micro_usd()))
    }

    /// Soft-stop threshold active right now against `effective_hard_cost_cap_micro_usd`.
    pub fn effective_soft_stop_cost_micro_usd(&self) -> Option<u64> {
        let eff_hard = self.effective_hard_cost_cap_micro_usd()?;
        if self.reserved_tail_micro_usd() > 0 {
            Some(exploration_soft_stop_micro_usd(eff_hard))
        } else {
            Some(soft_stop_micro_usd(eff_hard))
        }
    }

    /// Reserves `reserve_micro_usd` out of `hard_cost_cap_micro_usd` for tail steps.
    pub fn set_reserved_tail_micro_usd(&self, reserve_micro_usd: u64) {
        let clamped = self
            .hard_cost_cap_micro_usd
            .map_or(0, |cap| reserve_micro_usd.min(cap.saturating_sub(1)));
        self.reserved_tail_micro_usd
            .store(clamped, Ordering::SeqCst);
        self.recompute_thresholds();
    }

    /// Releases the reserved tail allowance and recomputes thresholds against the full cap.
    pub fn release_reserved_tail(&self) -> u64 {
        let prev = self.reserved_tail_micro_usd.swap(0, Ordering::SeqCst);
        self.recompute_thresholds();
        prev
    }

    pub fn remaining_cost_cap_micro_usd(&self) -> Option<u64> {
        self.effective_hard_cost_cap_micro_usd().map(|cap| {
            cap.saturating_sub(
                self.budgeted_spent_micro_usd()
                    .saturating_add(self.inflight_reserved_micro_usd()),
            )
        })
    }

    pub fn soft_stop_reached(&self) -> bool {
        self.soft_stop_fired.load(Ordering::SeqCst)
    }

    pub fn hard_cap_reached(&self) -> bool {
        self.hard_cap_hit.load(Ordering::SeqCst)
    }

    pub fn subscribe_soft_stop(&self) -> watch::Receiver<bool> {
        self.soft_stop_rx.clone()
    }

    pub fn fatal_provider_error(&self) -> Option<(u16, String)> {
        self.fatal_provider_error.lock().ok()?.clone()
    }

    pub fn failed_by_kind(&self) -> BTreeMap<String, u64> {
        self.failed_by_kind
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn failed_by_http_status(&self) -> BTreeMap<u16, u64> {
        self.failed_by_http_status
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn error_samples(&self) -> Vec<SafeErrorSample> {
        self.error_samples
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn has_schema_rejection(&self) -> bool {
        self.schema_rejection_seen.load(Ordering::SeqCst)
    }

    pub fn can_start_new_work(&self) -> bool {
        !self.soft_stop_reached()
            && !self.hard_cap_reached()
            && self.fatal_provider_error().is_none()
    }

    pub fn can_make_call(&self) -> bool {
        !self.hard_cap_reached() && self.fatal_provider_error().is_none()
    }

    pub fn settle_response(&self, model_id: &str, resp: &CompletionResponse) {
        let usage = resp.usage;
        let total = usage.input_tokens.saturating_add(usage.output_tokens);
        self.attempt_committed_tokens
            .fetch_add(total, Ordering::SeqCst);
        self.input_tokens
            .fetch_add(usage.input_tokens, Ordering::SeqCst);
        self.output_tokens
            .fetch_add(usage.output_tokens, Ordering::SeqCst);
        self.cache_read_tokens
            .fetch_add(usage.cache_read_tokens, Ordering::SeqCst);

        let has_tokens = has_non_zero_tokens(usage);
        let raw_reported_micros = resp.reported_cost.map_or(0, |c| c.as_micros());
        let (cost_micros, is_metered) =
            if resp.reported_cost.is_some() && (raw_reported_micros > 0 || !has_tokens) {
                (raw_reported_micros, true)
            } else {
                let estimated = if let Some(policy) = self.pricing.get(model_id)
                    && let Some(est) = policy.cost_estimate_micro_usd(
                        usage.input_tokens,
                        usage.output_tokens,
                        usage.cache_read_tokens,
                    ) {
                    est.as_micros()
                } else if let Some(ext) = self.auth_extension.as_deref()
                    && let Some(est) = ext.fallback_cost_estimate_micro_usd(
                        model_id,
                        usage.input_tokens,
                        usage.output_tokens,
                        usage.cache_read_tokens,
                    )
                {
                    est
                } else {
                    CatalogPricing::for_catalog(self.catalog)
                        .settle(model_id, usage, None)
                        .amount
                        .as_micros()
                };
                (estimated, false)
            };
        self.attempt_spent_micro_usd
            .fetch_add(cost_micros, Ordering::SeqCst);
        self.attempt_reported_spent_micro_usd
            .fetch_add(raw_reported_micros, Ordering::SeqCst);
        if is_metered && cost_micros > 0 {
            self.calls_metered.fetch_add(1, Ordering::SeqCst);
        } else if !is_metered && (has_tokens || cost_micros > 0) {
            self.calls_estimated.fetch_add(1, Ordering::SeqCst);
        }
        self.calls_succeeded.fetch_add(1, Ordering::SeqCst);
        self.check_thresholds();
    }

    pub fn record_error(&self, err: &ProviderError, model_id: &str) {
        self.calls_failed.fetch_add(1, Ordering::SeqCst);
        let label = match &err.kind {
            ProviderErrorKind::FatalAuthOrCredit => {
                let status = err.http_status.unwrap_or(401);
                self.set_fatal(status, format!("HTTP {status} for {model_id}"));
                format!("HTTP {status}")
            }
            ProviderErrorKind::BudgetExhausted => {
                if err.http_status == Some(402) {
                    self.set_fatal(402, format!("HTTP 402 for {model_id}"));
                    "HTTP 402".to_owned()
                } else {
                    let concurrent_wait_only =
                        err.safe_message.contains("concurrent budget reservation")
                            && self
                                .effective_hard_cost_cap_micro_usd()
                                .is_none_or(|cap| self.budgeted_spent_micro_usd() < cap);
                    if !concurrent_wait_only {
                        self.hard_cap_hit.store(true, Ordering::SeqCst);
                    }
                    "budget".to_owned()
                }
            }
            ProviderErrorKind::PolicyViolationOutsideResidency { provider } => {
                self.set_fatal(403, format!("residency refusal ({provider})"));
                "residency".to_owned()
            }
            ProviderErrorKind::TransientRateLimit => "HTTP 429".to_owned(),
            ProviderErrorKind::TransientUpstream => {
                if err.http_status == Some(404) {
                    self.set_fatal(404, format!("HTTP 404 for {model_id}"));
                    "HTTP 404".to_owned()
                } else {
                    err.http_status
                        .map(|s| format!("HTTP {s}"))
                        .unwrap_or_else(|| "transport".to_owned())
                }
            }
            ProviderErrorKind::ContextLengthExceeded => "context-length".to_owned(),
            ProviderErrorKind::MalformedResponse => match err.http_status {
                Some(status) => format!("HTTP {status}"),
                None => "malformed".to_owned(),
            },
            ProviderErrorKind::Aborted => "aborted".to_owned(),
        };
        if let Ok(mut guard) = self.failed_by_kind.lock() {
            *guard.entry(label.clone()).or_insert(0) += 1;
        }
        if let Some(status) = err.http_status
            && let Ok(mut guard) = self.failed_by_http_status.lock()
        {
            *guard.entry(status).or_insert(0) += 1;
        }
        let msg = sanitize_error_sample_message(&err.safe_message);
        let excluded_400 = self
            .non_schema_400_predicate
            .as_deref()
            .is_some_and(|pred| pred(&msg));
        if err.http_status == Some(400)
            && !excluded_400
            && (msg.contains("param=") || msg.contains("invalid_request_error"))
        {
            self.schema_rejection_seen.store(true, Ordering::SeqCst);
        }
        if !msg.is_empty()
            && let Ok(mut guard) = self.error_samples.lock()
        {
            if let Some(existing) = guard
                .iter_mut()
                .find(|s| s.http_status == err.http_status && s.kind == label && s.message == msg)
            {
                existing.count = existing.count.saturating_add(1);
            } else if guard.len() < MAX_ERROR_SAMPLES {
                guard.push(SafeErrorSample {
                    http_status: err.http_status,
                    kind: label,
                    message: msg,
                    count: 1,
                });
            }
        }
    }

    fn set_fatal(&self, status: u16, msg: String) {
        if let Ok(mut guard) = self.fatal_provider_error.lock()
            && guard.is_none()
        {
            *guard = Some((status, msg));
        }
    }

    fn estimate_cost_for_tokens(
        &self,
        model_id: &str,
        input_tokens: u64,
        output_tokens: u64,
    ) -> u64 {
        if let Some(policy) = self.pricing.get(model_id)
            && let Some(est) = policy.cost_estimate_micro_usd(input_tokens, output_tokens, 0)
        {
            return est.as_micros();
        }
        if let Some(ext) = self.auth_extension.as_deref()
            && let Some(est) =
                ext.fallback_cost_estimate_micro_usd(model_id, input_tokens, output_tokens, 0)
        {
            return est;
        }
        CatalogPricing::for_catalog(self.catalog)
            .settle(
                model_id,
                allen_types::money::TokenUsage {
                    input_tokens,
                    output_tokens,
                    cache_read_tokens: 0,
                    cache_write_tokens: 0,
                },
                None,
            )
            .amount
            .as_micros()
    }

    fn release_inflight(&self, reserve_micro_usd: u64) {
        if reserve_micro_usd == 0 {
            return;
        }
        loop {
            let cur = self.inflight_reserved_micro_usd.load(Ordering::SeqCst);
            if self
                .inflight_reserved_micro_usd
                .compare_exchange_weak(
                    cur,
                    cur.saturating_sub(reserve_micro_usd),
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_ok()
            {
                break;
            }
        }
    }

    fn check_thresholds(&self) {
        self.recompute_thresholds();
    }

    fn recompute_thresholds(&self) {
        let spent = self.budgeted_spent_micro_usd();
        let tokens = self.budgeted_committed_tokens();
        let soft_cost_hit = self
            .effective_soft_stop_cost_micro_usd()
            .is_some_and(|soft| spent >= soft);
        let hard_cost_hit = self
            .effective_hard_cost_cap_micro_usd()
            .is_some_and(|hard| spent >= hard);
        let soft_tok_hit = self
            .hard_token_cap
            .is_some_and(|tok_cap| tokens >= tok_cap.saturating_mul(85).saturating_div(100));
        let hard_tok_hit = self.hard_token_cap.is_some_and(|tok_cap| tokens >= tok_cap);

        let hard_now = hard_cost_hit || hard_tok_hit;
        let soft_now = hard_now || soft_cost_hit || soft_tok_hit;
        self.hard_cap_hit.store(hard_now, Ordering::SeqCst);
        let prev_soft = self.soft_stop_fired.swap(soft_now, Ordering::SeqCst);
        if prev_soft != soft_now {
            let _ = self.soft_stop_tx.send(soft_now);
        }
    }
}

struct InflightCallGuard {
    ledger: Arc<RunBudgetLedger>,
    reserved: u64,
    released: bool,
}

impl InflightCallGuard {
    fn none(ledger: &Arc<RunBudgetLedger>) -> Self {
        Self {
            ledger: Arc::clone(ledger),
            reserved: 0,
            released: true,
        }
    }

    fn release(mut self) {
        if !self.released {
            self.released = true;
            self.ledger.release_inflight(self.reserved);
        }
    }
}

impl Drop for InflightCallGuard {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            self.ledger.release_inflight(self.reserved);
        }
    }
}

/// Inspects outgoing messages for accidental provider credential leakage (raw, standard base64,
/// URL-safe base64, lowercase hex, uppercase hex) across all content blocks (including
/// `ToolResult` containing repository files) and redacts known credential shapes in place.
fn sanitize_and_check_secret_tripwire(
    request: &mut CompletionRequest,
    secrets: &[String],
) -> Result<(), String> {
    let mut needles: Vec<String> = Vec::new();
    for secret in secrets {
        let key_trimmed = secret.trim();
        if key_trimmed.len() >= 16 && key_trimmed != "local-no-key" {
            let bytes = key_trimmed.as_bytes();
            let b64_std = base64::engine::general_purpose::STANDARD.encode(bytes);
            let b64_std_nopad = base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes);
            let b64_url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
            let hex_lower = allen_types::text::hex_lower(bytes);
            let hex_upper = hex_lower.to_ascii_uppercase();
            needles.push(key_trimmed.to_owned());
            needles.push(b64_std);
            needles.push(b64_std_nopad);
            needles.push(b64_url);
            needles.push(hex_lower);
            needles.push(hex_upper);
        }
    }

    let contains_secret = |haystack: &str| needles.iter().any(|n| haystack.contains(n.as_str()));

    for msg in &mut request.messages {
        for block in &mut msg.content {
            match block {
                ContentBlock::Text { text } => {
                    if contains_secret(text) {
                        return Err("outgoing prompt contained the provider API key".to_owned());
                    }
                    let redacted = redact_credentials_text(text);
                    if redacted != *text {
                        *text = redacted;
                    }
                }
                ContentBlock::ToolResult { content, .. } => {
                    if contains_secret(content) {
                        return Err(
                            "outgoing tool result contained the provider API key".to_owned()
                        );
                    }
                    let redacted = redact_credentials_text(content);
                    if redacted != *content {
                        *content = redacted;
                    }
                }
                ContentBlock::Thinking { thinking, .. } => {
                    if contains_secret(thinking) {
                        return Err("outgoing reasoning contained the provider API key".to_owned());
                    }
                }
                ContentBlock::ToolCall { arguments, .. } => {
                    if !needles.is_empty() && contains_secret(&arguments.to_string()) {
                        return Err("outgoing tool call contained the provider API key".to_owned());
                    }
                }
                ContentBlock::Image { data_ref, .. }
                | ContentBlock::Attachment { data_ref, .. } => {
                    if contains_secret(data_ref) {
                        return Err("outgoing attachment contained the provider API key".to_owned());
                    }
                }
            }
        }
    }
    Ok(())
}

/// Metered `ModelProvider` wrapper over `MultiProtocolHttpProvider` enforcing
/// hard/soft budgets, secret tripwire, and fatal-status halting in-process.
pub struct MeteredProvider {
    pub inner: Arc<dyn ModelProvider>,
    pub custom_upstream: Option<Arc<dyn ModelProvider>>,
    pub auth_extension: Option<Arc<dyn ProviderAuthExtension>>,
    pub ledger: Arc<RunBudgetLedger>,
    pub tripwire_secrets: Vec<String>,
    pub policies: BTreeMap<String, ModelPolicy>,
    pub enforce_us_residency: bool,
    pub openai_direct: bool,
    pub wire_protocol: WireProtocolMode,
    pub catalog: &'static CatalogBundle,
}

pub fn resolve_completion_output_cap(
    requested: Option<u32>,
    policy_max: Option<u64>,
    thinking: allen_types::session::ThinkingLevel,
) -> u32 {
    let policy_cap = policy_max
        .map(|m| m.clamp(256, u32::MAX as u64) as u32)
        .unwrap_or(16_384);
    let Some(req) = requested else {
        return policy_cap;
    };
    let floor =
        match thinking {
            allen_types::session::ThinkingLevel::Off => return req.max(1),
            allen_types::session::ThinkingLevel::Minimal
            | allen_types::session::ThinkingLevel::Low => 4_096,
            allen_types::session::ThinkingLevel::Medium => 8_192,
            allen_types::session::ThinkingLevel::High
            | allen_types::session::ThinkingLevel::Xhigh => 16_384,
        };
    req.max(floor).min(policy_cap.max(req))
}

impl MeteredProvider {
    pub fn build_http(
        config: &Config,
        api_key: &str,
        ledger: Arc<RunBudgetLedger>,
        policies: BTreeMap<String, ModelPolicy>,
    ) -> Result<Arc<Self>, String> {
        Self::build_http_with_profile(config, api_key, ledger, policies, &OpenProfile)
    }

    pub fn build_http_with_profile(
        config: &Config,
        api_key: &str,
        ledger: Arc<RunBudgetLedger>,
        policies: BTreeMap<String, ModelPolicy>,
        profile: &dyn AuditProfile,
    ) -> Result<Arc<Self>, String> {
        config
            .validate_provider_invariants_for_profile(profile)
            .map_err(|e| e.0)?;
        install_default_tls_provider();

        let base_url = HttpUrl::try_new(config.provider.base_url.trim())
            .map_err(|e| format!("invalid base URL: {e}"))?;
        let key_value = if api_key.trim().is_empty() {
            "local-no-key".to_owned()
        } else {
            api_key.trim().to_owned()
        };
        let secret = SecretString::try_new(key_value.clone())
            .map_err(|e| format!("invalid API key: {e}"))?;

        let max_attempt_secs = policies
            .values()
            .map(|p| p.attempt_timeout_seconds)
            .fold(300.0_f64, f64::max)
            .clamp(5.0, 3_600.0);
        let attempt_dur = Duration::from_secs_f64(max_attempt_secs);
        let timeouts = HttpTimeouts::try_new(
            Duration::from_secs(30),
            attempt_dur,
            attempt_dur,
            64 * 1024 * 1024,
        )
        .map_err(|e| format!("invalid HTTP timeouts: {e}"))?;

        let openai_direct = is_openai_direct_host(&base_url.host());
        let enforce_us_residency =
            config.provider.us_residency && (!config.provider.custom_base_url || openai_direct);
        let inner: Arc<dyn ModelProvider> = Arc::new(
            MultiProtocolHttpProvider::new(
                if openai_direct {
                    "openai"
                } else {
                    "openrouter"
                },
                base_url,
                Arc::new(StaticKeyProvider::new(secret)),
            )
            .with_timeouts(timeouts)
            .with_residency_registry(profile.catalog().provider_registry())
            .with_buffer_until_verified(!openai_direct && enforce_us_residency),
        );

        let mut tripwire_secrets = Vec::new();
        if !key_value.is_empty() && key_value != "local-no-key" {
            tripwire_secrets.push(key_value);
        }
        for env_name in [
            "OPENAI_API_KEY",
            "OPENROUTER_API_KEY",
            "SENTRYTOWER_API_KEY",
        ] {
            if let Ok(val) = std::env::var(env_name)
                && !val.trim().is_empty()
                && !tripwire_secrets
                    .iter()
                    .any(|existing| existing == val.trim())
            {
                tripwire_secrets.push(val.trim().to_owned());
            }
        }

        let auth_extension = profile.auth_extension_arc();
        let custom_upstream = if let Some(ref ext) = auth_extension {
            match ext.build_upstream(config, &policies, profile)? {
                Some((upstream, extra_secrets)) => {
                    tripwire_secrets.extend(extra_secrets);
                    Some(upstream)
                }
                None => None,
            }
        } else {
            None
        };

        Ok(Arc::new(Self {
            inner,
            custom_upstream,
            auth_extension,
            ledger,
            tripwire_secrets,
            policies,
            enforce_us_residency,
            openai_direct,
            wire_protocol: config.provider.wire_protocol,
            catalog: profile.catalog(),
        }))
    }

    pub fn ledger(&self) -> &Arc<RunBudgetLedger> {
        &self.ledger
    }

    pub fn protocol_for(&self, model_id: &str) -> WireProtocol {
        if let Some(ext) = self.auth_extension.as_deref()
            && let Some(proto) = ext.wire_protocol(model_id)
        {
            return proto;
        }
        match self.wire_protocol {
            WireProtocolMode::OpenAiResponses => WireProtocol::OpenAiResponses,
            WireProtocolMode::OpenAiCompletions => WireProtocol::OpenAiCompletions,
            WireProtocolMode::Auto => {
                if self.openai_direct {
                    WireProtocol::OpenAiResponses
                } else {
                    wire_protocol_for_model(model_id, self.auth_extension.as_deref())
                }
            }
        }
    }

    pub fn policy_for(&self, model_id: &str) -> ProviderPolicy {
        if self
            .auth_extension
            .as_deref()
            .is_some_and(|ext| ext.handles_model(model_id))
            && !self.enforce_us_residency
        {
            return ProviderPolicy::default();
        }
        self.policies
            .get(model_id)
            .map(|p| p.provider_policy_in(self.enforce_us_residency, self.catalog))
            .unwrap_or_else(|| {
                if self.enforce_us_residency {
                    crate::domain::us_only_provider_policy(
                        self.catalog.us_provider_slugs().to_vec(),
                    )
                } else {
                    ProviderPolicy::default()
                }
            })
    }

    pub fn auth_extension(&self) -> Option<&Arc<dyn ProviderAuthExtension>> {
        self.auth_extension.as_ref()
    }

    pub fn catalog(&self) -> &'static CatalogBundle {
        self.catalog
    }
}

/// Maximum transient retries (`HTTP 429`, 5xx, transport) for direct `complete_text` calls.
pub const MAX_TRANSIENT_RETRIES: u32 = 4;

/// Computes jittered exponential backoff (`1s`, `2s`, `4s`, `8s` + jitter, honoring `retry_after`
/// capped at 15s) for transient rate-limit and upstream retries.
pub fn compute_backoff_delay(
    attempt: u32,
    retry_after: Option<Duration>,
    jitter_ms: u64,
) -> Duration {
    let base_secs = 1u64.checked_shl(attempt.min(3)).unwrap_or(8);
    let base = Duration::from_secs(base_secs);
    let target = retry_after
        .map(|ra| ra.clamp(Duration::from_millis(250), Duration::from_secs(15)))
        .unwrap_or(base)
        .max(base.min(Duration::from_secs(15)));
    target + Duration::from_millis(jitter_ms.min(500))
}

fn is_retryable_transient(err: &ProviderError) -> bool {
    matches!(err.kind, ProviderErrorKind::TransientRateLimit)
        || (matches!(err.kind, ProviderErrorKind::TransientUpstream)
            && err.http_status != Some(404))
}

type ProviderEventStream = Pin<Box<dyn futures_util::Stream<Item = StreamEvent> + Send + 'static>>;

impl MeteredProvider {
    fn reserve_inflight_for_request(
        &self,
        canonical_model_id: &str,
        request: &mut CompletionRequest,
    ) -> Result<InflightCallGuard, ProviderError> {
        let Some(effective_cap) = self.ledger.effective_hard_cost_cap_micro_usd() else {
            return Ok(InflightCallGuard::none(&self.ledger));
        };

        let prompt_chars: u64 = request
            .messages
            .iter()
            .flat_map(|m| m.content.iter())
            .map(|b| match b {
                ContentBlock::Text { text } => text.len() as u64,
                ContentBlock::ToolResult { content, .. } => {
                    (content.len() as u64).saturating_add(32)
                }
                ContentBlock::ToolCall {
                    name, arguments, ..
                } => (name.len() as u64)
                    .saturating_add(arguments.to_string().len() as u64)
                    .saturating_add(32),
                ContentBlock::Thinking { thinking, .. } => thinking.len() as u64,
                _ => 64,
            })
            .sum();
        let est_input_tokens = (prompt_chars / 3).saturating_add(64);
        let est_input_micros =
            self.ledger
                .estimate_cost_for_tokens(canonical_model_id, est_input_tokens, 0);
        let out_rate_per_million =
            self.ledger
                .estimate_cost_for_tokens(canonical_model_id, 0, 1_000_000);
        if est_input_micros == 0 && out_rate_per_million == 0 {
            return Ok(InflightCallGuard::none(&self.ledger));
        }

        let in_exploration_reserve = self.ledger.reserved_tail_micro_usd() > 0;
        let max_out_tokens = request
            .max_output_tokens
            .map_or(2_048, |n| u64::from(n.get()))
            .min(if in_exploration_reserve { 2_048 } else { 8_192 });
        let desired_reserve = self
            .ledger
            .estimate_cost_for_tokens(canonical_model_id, est_input_tokens, max_out_tokens)
            .max(1);

        loop {
            if self.ledger.hard_cap_reached() {
                return Err(ProviderError {
                    kind: ProviderErrorKind::BudgetExhausted,
                    http_status: None,
                    retry_after: None,
                    safe_message: "hard budget limit reached".to_owned(),
                });
            }
            let inflight = self.ledger.inflight_reserved_micro_usd();
            let spent = self.ledger.budgeted_spent_micro_usd();
            let remaining = effective_cap.saturating_sub(spent.saturating_add(inflight));

            let (actual_reserve, clamped_out) = if desired_reserve <= remaining {
                (desired_reserve, None)
            } else if !in_exploration_reserve && remaining > est_input_micros {
                let avail_budget = remaining.saturating_sub(est_input_micros);
                let avail_out = if out_rate_per_million == 0 {
                    max_out_tokens
                } else {
                    ((avail_budget as u128) * 1_000_000 / (out_rate_per_million as u128)) as u64
                };
                if avail_out >= 384 {
                    let capped_out = avail_out.min(max_out_tokens);
                    let res = self
                        .ledger
                        .estimate_cost_for_tokens(canonical_model_id, est_input_tokens, capped_out)
                        .min(remaining)
                        .max(1);
                    (res, Some(capped_out as u32))
                } else {
                    return Err(ProviderError {
                        kind: ProviderErrorKind::BudgetExhausted,
                        http_status: None,
                        retry_after: None,
                        safe_message: if inflight > 0 {
                            "concurrent budget reservation exhausted".to_owned()
                        } else {
                            "hard budget limit reached".to_owned()
                        },
                    });
                }
            } else {
                return Err(ProviderError {
                    kind: ProviderErrorKind::BudgetExhausted,
                    http_status: None,
                    retry_after: None,
                    safe_message: if inflight > 0 {
                        "concurrent budget reservation exhausted".to_owned()
                    } else {
                        "hard budget limit reached".to_owned()
                    },
                });
            };

            let new_inflight = inflight.saturating_add(actual_reserve);
            if self
                .ledger
                .inflight_reserved_micro_usd
                .compare_exchange_weak(inflight, new_inflight, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                if let Some(out_cap) = clamped_out {
                    request.max_output_tokens = NonZeroU32::new(out_cap.max(1));
                    if out_cap < 1_024 {
                        request.thinking_level = ThinkingLevel::Off;
                    }
                }
                return Ok(InflightCallGuard {
                    ledger: Arc::clone(&self.ledger),
                    reserved: actual_reserve,
                    released: false,
                });
            }
        }
    }

    fn prepare_and_dispatch(
        &self,
        mut request: CompletionRequest,
    ) -> Result<(String, ProviderEventStream, InflightCallGuard), ProviderError> {
        if let Some((status, msg)) = self.ledger.fatal_provider_error() {
            return Err(ProviderError {
                kind: if status == 402 {
                    ProviderErrorKind::BudgetExhausted
                } else {
                    ProviderErrorKind::FatalAuthOrCredit
                },
                http_status: Some(status),
                retry_after: None,
                safe_message: msg,
            });
        }
        if self.ledger.hard_cap_reached() {
            return Err(ProviderError {
                kind: ProviderErrorKind::BudgetExhausted,
                http_status: None,
                retry_after: None,
                safe_message: "hard budget limit reached".to_owned(),
            });
        }
        if let Err(tripwire_msg) =
            sanitize_and_check_secret_tripwire(&mut request, &self.tripwire_secrets)
        {
            return Err(ProviderError {
                kind: ProviderErrorKind::FatalAuthOrCredit,
                http_status: Some(403),
                retry_after: None,
                safe_message: tripwire_msg,
            });
        }

        let canonical_model_id = request.model_id.clone();
        let handles_custom = self
            .auth_extension
            .as_deref()
            .is_some_and(|ext| ext.handles_model(&canonical_model_id));
        if handles_custom
            && let Some(ext) = self.auth_extension.as_deref()
            && let Err(msg) =
                ext.validate_model_policy(&canonical_model_id, self.enforce_us_residency)
        {
            return Err(ProviderError {
                kind: ProviderErrorKind::PolicyViolationOutsideResidency {
                    provider: ext.wire_model_id(&canonical_model_id).to_owned(),
                },
                http_status: Some(403),
                retry_after: None,
                safe_message: msg,
            });
        }
        if self.openai_direct
            && !handles_custom
            && direct_openai_wire_model_id(&canonical_model_id).is_err()
        {
            return Err(ProviderError {
                kind: ProviderErrorKind::PolicyViolationOutsideResidency {
                    provider: "openai".to_owned(),
                },
                http_status: Some(403),
                retry_after: None,
                safe_message: format!(
                    "direct OpenAI upstream refuses non-openai model {canonical_model_id:?}"
                ),
            });
        }

        if let Some(pol) = self.policies.get(&canonical_model_id) {
            let cap = pol.max_completion_tokens.clamp(1, u32::MAX as u64) as u32;
            request.max_output_tokens = Some(match request.max_output_tokens {
                Some(existing) => NonZeroU32::new(existing.get().min(cap)).expect("clamped >= 1"),
                None => NonZeroU32::new(cap).expect("clamped >= 1"),
            });
            request.policy = if handles_custom {
                ProviderPolicy::default()
            } else {
                pol.provider_policy_in(self.enforce_us_residency, self.catalog)
            };
        }

        let guard = self.reserve_inflight_for_request(&canonical_model_id, &mut request)?;

        let upstream = if handles_custom && let Some(ext) = self.auth_extension.as_deref() {
            if let Err(msg) =
                ext.prepare_request(&canonical_model_id, &mut request, self.enforce_us_residency)
            {
                return Err(ProviderError {
                    kind: ProviderErrorKind::PolicyViolationOutsideResidency {
                        provider: canonical_model_id,
                    },
                    http_status: Some(403),
                    retry_after: None,
                    safe_message: msg,
                });
            }
            match self.custom_upstream.as_deref() {
                Some(custom) => custom.stream(request),
                None => self.inner.stream(request),
            }
        } else {
            request.protocol = match self.wire_protocol {
                WireProtocolMode::OpenAiResponses => WireProtocol::OpenAiResponses,
                WireProtocolMode::OpenAiCompletions => WireProtocol::OpenAiCompletions,
                WireProtocolMode::Auto => {
                    if self.openai_direct {
                        WireProtocol::OpenAiResponses
                    } else {
                        request.protocol
                    }
                }
            };
            self.inner.stream(request)
        };
        Ok((canonical_model_id, upstream, guard))
    }
}

impl MeteredProvider {
    /// Executes one direct text completion call (for example from `doctor` or single-turn helpers)
    /// with jittered exponential backoff retry on HTTP 429 and transient upstream/transport errors.
    /// Successfully retried 429/5xx calls do not increment the terminal failure counter.
    pub async fn complete_text(
        &self,
        model_id: &str,
        system_prompt: Option<&str>,
        user_prompt: &str,
        max_output_tokens: Option<u32>,
        temperature: Option<f64>,
    ) -> Result<CompletionResponse, ProviderError> {
        self.complete_text_with_thinking(
            model_id,
            system_prompt,
            user_prompt,
            max_output_tokens,
            temperature,
            None,
        )
        .await
    }

    /// Executes one direct text completion call with an optional per-call `ThinkingLevel` override.
    pub async fn complete_text_with_thinking(
        &self,
        model_id: &str,
        system_prompt: Option<&str>,
        user_prompt: &str,
        max_output_tokens: Option<u32>,
        temperature: Option<f64>,
        thinking_override: Option<allen_types::session::ThinkingLevel>,
    ) -> Result<CompletionResponse, ProviderError> {
        let mut messages = Vec::new();
        if let Some(sys) = system_prompt
            && !sys.trim().is_empty()
        {
            messages.push(Message {
                role: Role::System,
                content: vec![ContentBlock::text(sys.to_owned())],
            });
        }
        messages.push(Message {
            role: Role::User,
            content: vec![ContentBlock::text(user_prompt.to_owned())],
        });

        let policy_entry = self.policies.get(model_id);
        let policy_thinking = policy_entry
            .map(ModelPolicy::thinking_level)
            .unwrap_or(allen_types::session::ThinkingLevel::Off);
        let thinking = thinking_override.unwrap_or(policy_thinking);
        let cap_u32 = resolve_completion_output_cap(
            max_output_tokens,
            policy_entry.map(|p| p.max_completion_tokens),
            thinking,
        );

        let mut last_err: Option<ProviderError> = None;
        for attempt in 0..=MAX_TRANSIENT_RETRIES {
            let req = CompletionRequest {
                request_id: uuid::Uuid::new_v4().to_string(),
                session_id: Some(self.ledger.audit_cache_key().to_owned()),
                model_id: model_id.to_owned(),
                protocol: self.protocol_for(model_id),
                messages: messages.clone(),
                tools: Vec::new(),
                max_output_tokens: NonZeroU32::new(cap_u32),
                temperature: temperature.and_then(|t| Temperature::try_new(t as f32).ok()),
                thinking_level: thinking,
                response_format: None,
                policy: self.policy_for(model_id),
            };

            let (canonical_model_id, mut stream, guard) = match self.prepare_and_dispatch(req) {
                Ok(triple) => triple,
                Err(err) => {
                    return Err(err);
                }
            };

            let mut final_resp: Option<CompletionResponse> = None;
            let mut attempt_err: Option<ProviderError> = None;
            while let Some(ev) = stream.next().await {
                match ev {
                    StreamEvent::Done(resp) => {
                        final_resp = Some(resp);
                        break;
                    }
                    StreamEvent::Error(err) => {
                        attempt_err = Some(err);
                        break;
                    }
                    _ => {}
                }
            }
            guard.release();

            if let Some(resp) = final_resp {
                self.ledger.settle_response(&canonical_model_id, &resp);
                return Ok(resp);
            }

            let err = attempt_err.unwrap_or(ProviderError {
                kind: ProviderErrorKind::MalformedResponse,
                http_status: None,
                retry_after: None,
                safe_message: "model stream closed without a final response".to_owned(),
            });

            if attempt < MAX_TRANSIENT_RETRIES
                && is_retryable_transient(&err)
                && self.ledger.can_make_call()
            {
                let delay = RetryPolicy::new(MAX_TRANSIENT_RETRIES)
                    .delay_for_attempt(attempt, err.retry_after);
                tokio::time::sleep(delay).await;
                last_err = Some(err);
                continue;
            }

            self.ledger.record_error(&err, &canonical_model_id);
            return Err(err);
        }

        let err = last_err.unwrap_or(ProviderError {
            kind: ProviderErrorKind::TransientUpstream,
            http_status: None,
            retry_after: None,
            safe_message: "transient retries exhausted".to_owned(),
        });
        self.ledger.record_error(&err, model_id);
        Err(err)
    }
}

struct GuardedEventStream {
    inner: ProviderEventStream,
    canonical_model_id: String,
    ledger: Arc<RunBudgetLedger>,
    guard: Option<InflightCallGuard>,
}

impl Stream for GuardedEventStream {
    type Item = StreamEvent;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let next = Pin::new(&mut self.inner).poll_next(cx);
        match &next {
            Poll::Ready(Some(StreamEvent::Done(resp))) => {
                if let Some(guard) = self.guard.take() {
                    guard.release();
                }
                self.ledger.settle_response(&self.canonical_model_id, resp);
            }
            Poll::Ready(Some(StreamEvent::Error(err))) => {
                if let Some(guard) = self.guard.take() {
                    guard.release();
                }
                self.ledger.record_error(err, &self.canonical_model_id);
            }
            Poll::Ready(None) => {
                if let Some(guard) = self.guard.take() {
                    guard.release();
                }
            }
            _ => {}
        }
        next
    }
}

impl ModelProvider for MeteredProvider {
    fn stream(
        &self,
        request: CompletionRequest,
    ) -> Pin<Box<dyn futures_util::Stream<Item = StreamEvent> + Send + 'static>> {
        let (canonical_model_id, upstream, guard) = match self.prepare_and_dispatch(request) {
            Ok(triple) => triple,
            Err(err) => {
                return Box::pin(futures_util::stream::once(async move {
                    StreamEvent::Error(err)
                }));
            }
        };

        Box::pin(GuardedEventStream {
            inner: upstream,
            canonical_model_id,
            ledger: Arc::clone(&self.ledger),
            guard: Some(guard),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_completion_output_cap;
    use allen_types::session::ThinkingLevel;

    #[test]
    fn resolve_completion_output_cap_reserves_reasoning_headroom() {
        assert_eq!(
            resolve_completion_output_cap(Some(2048), Some(65_536), ThinkingLevel::Off),
            2048
        );
        assert_eq!(
            resolve_completion_output_cap(Some(64), Some(65_536), ThinkingLevel::Off),
            64
        );
        assert_eq!(
            resolve_completion_output_cap(Some(2048), Some(65_536), ThinkingLevel::Low),
            4_096
        );
        assert_eq!(
            resolve_completion_output_cap(Some(2048), Some(65_536), ThinkingLevel::Medium),
            8_192
        );
        assert_eq!(
            resolve_completion_output_cap(Some(2048), Some(65_536), ThinkingLevel::High),
            16_384
        );
        assert_eq!(
            resolve_completion_output_cap(Some(2048), Some(65_536), ThinkingLevel::Xhigh),
            16_384
        );
        assert_eq!(
            resolve_completion_output_cap(Some(2048), Some(4_096), ThinkingLevel::High),
            4_096
        );
        assert_eq!(
            resolve_completion_output_cap(None, Some(65_536), ThinkingLevel::High),
            65_536
        );
        assert_eq!(
            resolve_completion_output_cap(None, None, ThinkingLevel::High),
            16_384
        );
    }

    #[test]
    fn ledger_two_phase_verify_reserve_and_inflight_bounds() {
        use super::*;
        use crate::policies::generic_policy;
        use allen_types::money::TokenUsage;

        let mut test_policy = generic_policy("openai/gpt-test-cap");
        test_policy.input_cost_per_million = Some(2.20);
        test_policy.output_cost_per_million = Some(11.00);
        test_policy.cache_read_cost_per_million = Some(0.11);

        let mut policies = BTreeMap::new();
        policies.insert("openai/gpt-test-cap".to_owned(), test_policy);
        let ledger = Arc::new(RunBudgetLedger::new(Some(2_000_000), None, policies));
        ledger.set_reserved_tail_micro_usd(300_000);
        assert_eq!(ledger.effective_hard_cost_cap_micro_usd(), Some(1_700_000));
        assert_eq!(ledger.effective_soft_stop_cost_micro_usd(), Some(1_615_000));
        assert!(!ledger.audit_cache_key().is_empty());

        // Soft-stop trips at $1.615 while $0.35 remains reserved.
        ledger.settle_response(
            "openai/gpt-test-cap",
            &CompletionResponse {
                content: vec![ContentBlock::text("{}")],
                stop_reason: allen_model::provider::StopReason::Stop,
                usage: TokenUsage {
                    input_tokens: 600_000,
                    output_tokens: 30_000,
                    cache_read_tokens: 0,
                    cache_write_tokens: 0,
                },
                reported_cost: None,
                answering_provider: None,
                model_id: "openai/gpt-test-cap".to_owned(),
            },
        );
        assert_eq!(ledger.budgeted_spent_micro_usd(), 1_650_000);
        assert_eq!(ledger.committed_plus_inflight_micro_usd(), 1_650_000);
        assert!(ledger.soft_stop_reached());
        assert!(!ledger.can_start_new_work());

        // Releasing the tail reserve re-evaluates thresholds against $2.00.
        assert_eq!(ledger.release_reserved_tail(), 300_000);
        assert_eq!(ledger.effective_hard_cost_cap_micro_usd(), Some(2_000_000));
        assert_eq!(ledger.effective_soft_stop_cost_micro_usd(), Some(1_700_000));
        assert!(!ledger.soft_stop_reached());
        assert!(!ledger.hard_cap_reached());
        assert!(ledger.can_make_call());

        // Test MeteredProvider inflight concurrency guard + session_id propagation via dummy HTTP config.
        let cfg = Config::default();
        let prov = MeteredProvider::build_http(
            &cfg,
            "local-no-key",
            Arc::clone(&ledger),
            ledger.pricing.clone(),
        )
        .expect("build_http");
        let mut req1 = CompletionRequest {
            request_id: "r1".to_owned(),
            session_id: Some(ledger.audit_cache_key().to_owned()),
            model_id: "openai/gpt-test-cap".to_owned(),
            protocol: WireProtocol::OpenAiResponses,
            messages: vec![Message {
                role: Role::User,
                content: vec![ContentBlock::text("audit small".to_owned())],
            }],
            tools: Vec::new(),
            max_output_tokens: NonZeroU32::new(8_192),
            temperature: None,
            thinking_level: ThinkingLevel::Medium,
            response_format: None,
            policy: ProviderPolicy::default(),
        };
        let mut req2 = req1.clone();
        let mut req3 = req1.clone();

        // Remaining is $0.35. Each 8,192 output call reserves ~$0.090 + ~$0.00015 input = ~$0.0902.
        let mut guards = Vec::new();
        for i in 0..3 {
            let mut r = if i == 0 {
                req1.clone()
            } else if i == 1 {
                req2.clone()
            } else {
                req3.clone()
            };
            guards.push(
                prov.reserve_inflight_for_request("openai/gpt-test-cap", &mut r)
                    .expect("fits in $0.35"),
            );
        }
        assert!(ledger.committed_plus_inflight_micro_usd() > 1_650_000);
        // 4th parallel call gets clamped output (~7,100) to fit exact remaining cents rather than overshooting!
        let g4 = prov
            .reserve_inflight_for_request("openai/gpt-test-cap", &mut req1)
            .expect("4th call clamps cleanly");
        assert!(
            req1.max_output_tokens.expect("clamped").get() < 8_192,
            "expected tail call output clamp"
        );
        assert!(ledger.committed_plus_inflight_micro_usd() <= 2_000_000);
        // A 5th simultaneous call MUST fail while all 4 are in-flight.
        let err5 = prov
            .reserve_inflight_for_request("openai/gpt-test-cap", &mut req2)
            .err()
            .expect("5th concurrent call blocked");
        assert_eq!(err5.kind, ProviderErrorKind::BudgetExhausted);
        assert!(!ledger.hard_cap_reached());

        // Dropping guards restores remaining capacity immediately.
        drop(g4);
        drop(guards);
        assert_eq!(ledger.inflight_reserved_micro_usd(), 0);
        // Make sure req3 fits again now that inflight cleared.
        let g_after = prov
            .reserve_inflight_for_request("openai/gpt-test-cap", &mut req3)
            .expect("fits once inflight dropped");
        g_after.release();
        assert_eq!(ledger.inflight_reserved_micro_usd(), 0);
    }

    #[tokio::test]
    async fn openai_direct_relay_translates_wire_and_refuses_non_openai_models() {
        use super::*;
        use serde_json::json;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let seen_clone = Arc::clone(&seen);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let seen_inner = Arc::clone(&seen_clone);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = stream.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&raw[..header_end]);
                    let req_path = head
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_owned();
                    let len = head
                        .lines()
                        .find_map(|l| {
                            l.split_once(':')
                                .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    while raw.len() < header_end + len {
                        let Ok(n) = stream.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&buf[..n]);
                    }
                    let mut body: serde_json::Value =
                        serde_json::from_slice(&raw[header_end..header_end + len]).unwrap();
                    body["_path"] = json!(req_path);
                    seen_inner.lock().unwrap().push(body);
                    let sse = if req_path.ends_with("/responses") {
                        concat!(
                            "event: response.created\n",
                            "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-6.1-terra\"}}\n\n",
                            "event: response.output_text.delta\n",
                            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"ok\"}\n\n",
                            "event: response.completed\n",
                            "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-6.1-terra\",\"usage\":{\"input_tokens\":1000,\"output_tokens\":100}}}\n\n"
                        )
                    } else {
                        concat!(
                            "data: {\"id\":\"1\",\"model\":\"gpt-6.1-terra\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"ok\"},\"finish_reason\":null}]}\n\n",
                            "data: {\"id\":\"1\",\"model\":\"gpt-6.1-terra\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
                            "data: {\"id\":\"1\",\"model\":\"gpt-6.1-terra\",\"choices\":[],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":100}}\n\n",
                            "data: [DONE]\n\n"
                        )
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                        sse.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
                });
            }
        });

        let ledger = Arc::new(RunBudgetLedger::new(
            Some(100_000),
            None,
            crate::policies::builtin_policies(),
        ));
        let inner = MultiProtocolHttpProvider::new(
            "openai",
            HttpUrl::try_new(format!("http://{addr}/v1")).unwrap(),
            Arc::new(StaticKeyProvider::new(
                SecretString::try_new("sk-oai-test").unwrap(),
            )),
        )
        .with_timeouts(HttpTimeouts::default())
        .with_residency_registry(open_catalog().provider_registry())
        .with_buffer_until_verified(false);
        let mp = Arc::new(MeteredProvider {
            inner: Arc::new(inner),
            custom_upstream: None,
            auth_extension: None,
            ledger: Arc::clone(&ledger),
            tripwire_secrets: Vec::new(),
            policies: crate::policies::builtin_policies(),
            enforce_us_residency: true,
            openai_direct: true,
            wire_protocol: WireProtocolMode::Auto,
            catalog: open_catalog(),
        });

        // Non-openai model must fail closed before reaching relay.
        let bad = mp
            .complete_text(
                "deepseek/deepseek-v4.1-flash-1017",
                None,
                "hi",
                Some(64),
                Some(0.0),
            )
            .await
            .expect_err("non-openai model refused");
        assert_eq!(bad.http_status, Some(403));

        // OpenAI model routes via /v1/responses, strips prefix, preserves reasoning.effort,
        // sets store=false, passes US residency as "openai", and settles catalog cost.
        let ok = mp
            .complete_text("openai/gpt-6.1-terra", None, "hi", Some(64), Some(0.0))
            .await
            .expect("openai direct call succeeds");
        assert_eq!(ok.text(), "ok");
        assert_eq!(ok.answering_provider.as_deref(), Some("openai"));
        assert_eq!(ledger.attempt_spent_micro_usd(), 1_650);

        let sent = seen.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["_path"], "/v1/responses");
        assert_eq!(sent[0]["model"], "gpt-6.1-terra");
        assert_eq!(sent[0]["store"], json!(false));
        assert_eq!(sent[0]["reasoning"], json!({"effort": "medium"}));
        assert!(sent[0].get("provider").is_none());
        assert!(sent[0].get("usage").is_none());
        assert!(sent[0].get("max_output_tokens").is_some());
        assert!(sent[0].get("temperature").is_none());

        task.abort();
    }

    #[tokio::test]
    async fn openai_direct_relay_captures_http_400_schema_error_and_stops_blind_retries() {
        use super::*;
        use serde_json::json;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let hits_inner = Arc::clone(&hits_bg);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        let Ok(n) = stream.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&raw[..pos + 4]);
                            let len = head
                                .lines()
                                .find_map(|l| {
                                    l.split_once(':')
                                        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                                })
                                .unwrap_or(0);
                            if raw.len() >= pos + 4 + len {
                                break;
                            }
                        }
                    }
                    hits_inner.fetch_add(1, Ordering::SeqCst);
                    let err_body = json!({
                        "error": {
                            "type": "invalid_request_error",
                            "param": "reasoning_effort",
                            "message": "Function tools with reasoning_effort are not supported for gpt-6.1-terra."
                        }
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
                        err_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
                });
            }
        });

        let ledger = Arc::new(RunBudgetLedger::new(
            Some(100_000),
            None,
            crate::policies::builtin_policies(),
        ));
        let inner = MultiProtocolHttpProvider::new(
            "openai",
            HttpUrl::try_new(format!("http://{addr}/v1")).unwrap(),
            Arc::new(StaticKeyProvider::new(
                SecretString::try_new("sk-oai-test").unwrap(),
            )),
        )
        .with_timeouts(HttpTimeouts::default())
        .with_residency_registry(open_catalog().provider_registry())
        .with_buffer_until_verified(false);
        let mp = Arc::new(MeteredProvider {
            inner: Arc::new(inner),
            custom_upstream: None,
            auth_extension: None,
            ledger: Arc::clone(&ledger),
            tripwire_secrets: Vec::new(),
            policies: crate::policies::builtin_policies(),
            enforce_us_residency: true,
            openai_direct: true,
            wire_protocol: WireProtocolMode::Auto,
            catalog: open_catalog(),
        });

        let repo = tempfile::TempDir::new().unwrap();
        std::fs::write(repo.path().join("a.py"), "x = 1\n").unwrap();
        let (_tx, cancel_rx) = watch::channel(false);
        let outcome = crate::agent::runner::run_agent_session(
            repo.path(),
            crate::agent::runner::AgentSessionSpec {
                label: "schema-400-test".to_owned(),
                model_id: "openai/gpt-6.1-terra".to_owned(),
                policy: crate::policies::builtin_policies()
                    .get("openai/gpt-6.1-terra")
                    .cloned()
                    .unwrap(),
                system_prompt: "Review code".to_owned(),
                user_prompt: "Check a.py".to_owned(),
                final_turn_prompt: "Return JSON".to_owned(),
                token_budget: 20_000,
                cost_cap_micro_usd: Some(100_000),
                wall_clock_seconds: 30,
                max_turns: 5,
            },
            mp,
            None,
            cancel_rx,
        )
        .await;
        task.abort();

        assert!(outcome.error.is_some());
        // Must fail fast on HTTP 400 schema rejection (1 upstream call).
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(ledger.has_schema_rejection());
        assert_eq!(ledger.failed_by_kind().get("HTTP 400"), Some(&1));
        assert_eq!(ledger.failed_by_http_status().get(&400), Some(&1));
        let samples = ledger.error_samples();
        assert_eq!(samples.len(), 1);
        assert!(samples[0].message.contains("reasoning_effort"));
    }
}
