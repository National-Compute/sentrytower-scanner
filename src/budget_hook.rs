//! Decoupled `allen_runtime::RuntimeHook` for `sentrytower` engine sessions.
//!
//! Enforces progressive thinking step-down, output-token clamping, optional
//! fallback-model downshift, percentage-only tool hints, and soft-stop signaling
//! from [`RunBudgetLedger`] through [`allen_runtime::RuntimeHook`].

use crate::provider::RunBudgetLedger;
use allen_model::provider::ProviderPolicy;
use allen_runtime::{AfterModelCallContext, ModelCallContext, RuntimeHook, ToolResultContext};
use allen_types::session::ThinkingLevel;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use std::time::Instant;
use tokio::sync::watch;

const CONSERVE_THRESHOLD_BPS: u128 = 6_000;
const TIGHT_THRESHOLD_BPS: u128 = 8_000;
const FINAL_TURN_THRESHOLD_BPS: u128 = 9_200;
const TIGHT_MAX_OUTPUT_TOKENS: u32 = 4_096;
const FINAL_TURN_MAX_OUTPUT_TOKENS: u32 = 2_048;

/// Spend band computed from a capped [`RunBudgetLedger`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EngineBudgetBand {
    Normal,
    Conserve,
    Tight,
    FinalTurn,
}

impl EngineBudgetBand {
    const fn as_u8(self) -> u8 {
        match self {
            Self::Normal => 0,
            Self::Conserve => 1,
            Self::Tight => 2,
            Self::FinalTurn => 3,
        }
    }
}

/// Optional fallback model target applied when an engine session reaches `Tight` or `FinalTurn`.
#[derive(Clone, Debug)]
pub struct FallbackModelConfig {
    pub model_id: String,
    pub policy: Option<ProviderPolicy>,
}

const fn thinking_rank(level: ThinkingLevel) -> u8 {
    match level {
        ThinkingLevel::Off => 0,
        ThinkingLevel::Minimal => 1,
        ThinkingLevel::Low => 2,
        ThinkingLevel::Medium => 3,
        ThinkingLevel::High => 4,
        ThinkingLevel::Xhigh => 5,
    }
}

const fn cap_thinking_level(requested: ThinkingLevel, ceiling: ThinkingLevel) -> ThinkingLevel {
    if thinking_rank(requested) <= thinking_rank(ceiling) {
        requested
    } else {
        ceiling
    }
}

fn spend_bps(cap_micro_usd: u64, remaining_micro_usd: u64) -> u128 {
    if cap_micro_usd == 0 {
        return 10_000;
    }
    let spent = cap_micro_usd.saturating_sub(remaining_micro_usd);
    ((u128::from(spent) * 10_000) / u128::from(cap_micro_usd)).min(10_000)
}

fn classify_band(cap_micro_usd: u64, remaining_micro_usd: u64) -> EngineBudgetBand {
    let bps = spend_bps(cap_micro_usd, remaining_micro_usd);
    if bps >= FINAL_TURN_THRESHOLD_BPS {
        EngineBudgetBand::FinalTurn
    } else if bps >= TIGHT_THRESHOLD_BPS {
        EngineBudgetBand::Tight
    } else if bps >= CONSERVE_THRESHOLD_BPS {
        EngineBudgetBand::Conserve
    } else {
        EngineBudgetBand::Normal
    }
}

/// Progressive per-turn budget, turn-limit, and wall-clock hook attached to `sentrytower` agent sessions.
///
/// Prefix `messages` are never mutated so prompt caching stays intact.
pub struct EnginePriceFitHook {
    ledger: Arc<RunBudgetLedger>,
    soft_stop_tx: watch::Sender<bool>,
    fallback_model: Option<FallbackModelConfig>,
    last_hint_band: AtomicU8,
    max_turns: Option<u32>,
    started_at: Option<Instant>,
    wall_clock_seconds: Option<u64>,
    current_turn: AtomicU32,
    turn_hint_sent: AtomicBool,
    token_hint_sent: AtomicBool,
    time_hint_sent: AtomicBool,
}

impl EnginePriceFitHook {
    pub fn new(
        ledger: Arc<RunBudgetLedger>,
        soft_stop_tx: watch::Sender<bool>,
        fallback_model: Option<FallbackModelConfig>,
    ) -> Self {
        Self {
            ledger,
            soft_stop_tx,
            fallback_model,
            last_hint_band: AtomicU8::new(EngineBudgetBand::Normal.as_u8()),
            max_turns: None,
            started_at: None,
            wall_clock_seconds: None,
            current_turn: AtomicU32::new(0),
            turn_hint_sent: AtomicBool::new(false),
            token_hint_sent: AtomicBool::new(false),
            time_hint_sent: AtomicBool::new(false),
        }
    }

    #[must_use]
    pub fn with_session_limits(
        mut self,
        max_turns: Option<u32>,
        started_at: Option<Instant>,
        wall_clock_seconds: Option<u64>,
    ) -> Self {
        self.max_turns = max_turns;
        self.started_at = started_at;
        self.wall_clock_seconds = wall_clock_seconds;
        self
    }

    fn current_band_and_pct(&self) -> Option<(EngineBudgetBand, u128)> {
        let cap = self.ledger.effective_hard_cost_cap_micro_usd()?;
        let remaining = self.ledger.remaining_cost_cap_micro_usd().unwrap_or(0);
        let band = classify_band(cap, remaining);
        let pct = (spend_bps(cap, remaining) / 100).min(100);
        Some((band, pct))
    }

    fn token_usage_bps(&self) -> Option<u128> {
        let cap = self.ledger.hard_token_cap.filter(|&c| c > 0)?;
        let used = self.ledger.budgeted_committed_tokens();
        Some(((u128::from(used) * 10_000) / u128::from(cap)).min(10_000))
    }

    fn wall_clock_bps(&self) -> Option<u128> {
        let started = self.started_at?;
        let limit_secs = self.wall_clock_seconds.filter(|&s| s > 0)?;
        let elapsed_ms = started.elapsed().as_millis();
        let limit_ms = u128::from(limit_secs) * 1_000;
        Some(((elapsed_ms * 10_000) / limit_ms).min(10_000))
    }

    fn remaining_turns(&self) -> Option<u32> {
        let max = self.max_turns?;
        let cur = self.current_turn.load(Ordering::SeqCst);
        Some(max.saturating_sub(cur))
    }

    fn clamp_max_output(req: &mut allen_model::provider::CompletionRequest, cap: u32) {
        if let Some(cap_nz) = NonZeroU32::new(cap.max(1)) {
            req.max_output_tokens = Some(match req.max_output_tokens {
                Some(existing) => existing.min(cap_nz),
                None => cap_nz,
            });
        }
    }
}

impl RuntimeHook for EnginePriceFitHook {
    fn on_before_model_call(&self, ctx: &mut ModelCallContext<'_>) {
        self.current_turn.store(ctx.turn, Ordering::SeqCst);

        let token_bps = self.token_usage_bps().unwrap_or(0);
        let wall_bps = self.wall_clock_bps().unwrap_or(0);
        let near_turn_cutoff = self
            .max_turns
            .is_some_and(|max| max >= 2 && ctx.turn >= max);

        if let Some((band, _)) = self.current_band_and_pct() {
            match band {
                EngineBudgetBand::Normal => {}
                EngineBudgetBand::Conserve => {
                    ctx.request.thinking_level =
                        cap_thinking_level(ctx.request.thinking_level, ThinkingLevel::Medium);
                }
                EngineBudgetBand::Tight => {
                    ctx.request.thinking_level =
                        cap_thinking_level(ctx.request.thinking_level, ThinkingLevel::Low);
                    Self::clamp_max_output(ctx.request, TIGHT_MAX_OUTPUT_TOKENS);
                    if let Some(ref fallback) = self.fallback_model {
                        ctx.request.model_id = fallback.model_id.clone();
                        if let Some(ref policy) = fallback.policy {
                            ctx.request.policy = policy.clone();
                        }
                    }
                }
                EngineBudgetBand::FinalTurn => {
                    ctx.request.thinking_level = ThinkingLevel::Off;
                    Self::clamp_max_output(ctx.request, FINAL_TURN_MAX_OUTPUT_TOKENS);
                    if let Some(ref fallback) = self.fallback_model {
                        ctx.request.model_id = fallback.model_id.clone();
                        if let Some(ref policy) = fallback.policy {
                            ctx.request.policy = policy.clone();
                        }
                    }
                    let _ = self.soft_stop_tx.send(true);
                }
            }
        }

        if token_bps >= 8_500 {
            ctx.request.thinking_level =
                cap_thinking_level(ctx.request.thinking_level, ThinkingLevel::Low);
            Self::clamp_max_output(ctx.request, TIGHT_MAX_OUTPUT_TOKENS);
        }
        if wall_bps >= 8_500 || token_bps >= FINAL_TURN_THRESHOLD_BPS || near_turn_cutoff {
            ctx.request.thinking_level = ThinkingLevel::Off;
            Self::clamp_max_output(ctx.request, FINAL_TURN_MAX_OUTPUT_TOKENS);
            let _ = self.soft_stop_tx.send(true);
        }
    }

    fn on_after_model_call(&self, _ctx: &AfterModelCallContext<'_>) {
        let cost_final = matches!(
            self.current_band_and_pct(),
            Some((EngineBudgetBand::FinalTurn, _))
        );
        let token_final = self
            .token_usage_bps()
            .is_some_and(|bps| bps >= FINAL_TURN_THRESHOLD_BPS);
        let wall_final = self.wall_clock_bps().is_some_and(|bps| bps >= 8_500);
        if cost_final || token_final || wall_final {
            let _ = self.soft_stop_tx.send(true);
        }
    }

    fn on_after_tool_call(&self, ctx: &mut ToolResultContext<'_>) {
        if let Some((band, pct)) = self.current_band_and_pct()
            && band != EngineBudgetBand::Normal
        {
            let rank = band.as_u8();
            let prev = self.last_hint_band.fetch_max(rank, Ordering::SeqCst);
            if rank > prev {
                match band {
                    EngineBudgetBand::Normal => {}
                    EngineBudgetBand::Conserve => ctx.append_hint(&format!(
                        "[budget: {pct}% used; focus on highest-impact evidence and prepare to conclude]"
                    )),
                    EngineBudgetBand::Tight => ctx.append_hint(&format!(
                        "[budget: {pct}% used; stop broad file scans and verify your findings now]"
                    )),
                    EngineBudgetBand::FinalTurn => ctx.append_hint(&format!(
                        "[budget: {pct}% used; emit your final verified findings JSON now]"
                    )),
                }
            }
        }

        if let Some(remaining) = self.remaining_turns()
            && self.max_turns.is_some_and(|m| m >= 3)
            && remaining <= 2
        {
            if !self.turn_hint_sent.swap(true, Ordering::SeqCst) {
                ctx.append_hint(&format!(
                    "[wrap up: {remaining} turn(s) remaining; stop exploring and emit your final validated findings JSON now]"
                ));
            }
            if remaining <= 1 {
                let _ = self.soft_stop_tx.send(true);
            }
        }

        if let Some(bps) = self.token_usage_bps()
            && bps >= 8_500
        {
            if !self.token_hint_sent.swap(true, Ordering::SeqCst) {
                let pct = (bps / 100).min(100);
                ctx.append_hint(&format!(
                    "[wrap up: {pct}% of token ceiling used; stop exploring and emit your final validated findings JSON now]"
                ));
            }
            if bps >= FINAL_TURN_THRESHOLD_BPS {
                let _ = self.soft_stop_tx.send(true);
            }
        }

        if let Some(bps) = self.wall_clock_bps()
            && bps >= 8_500
        {
            if !self.time_hint_sent.swap(true, Ordering::SeqCst) {
                let pct = (bps / 100).min(100);
                ctx.append_hint(&format!(
                    "[wrap up: {pct}% of wall-clock limit elapsed; stop exploring and emit your final validated findings JSON now]"
                ));
            }
            let _ = self.soft_stop_tx.send(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_model::provider::{
        CompletionRequest, CompletionResponse, Message, ProviderPolicy, Role, StopReason,
        WireProtocol,
    };
    use allen_types::ids::SessionId;
    use allen_types::money::{MicroUsd, TokenUsage};
    use allen_types::session::ContentBlock;
    use serde_json::json;
    use std::collections::BTreeMap;

    fn sample_request(sid: &SessionId) -> CompletionRequest {
        CompletionRequest {
            request_id: "req-1".to_owned(),
            session_id: Some(sid.as_str().to_owned()),
            model_id: "z-ai/glm-5.3".to_owned(),
            protocol: WireProtocol::OpenAiCompletions,
            messages: vec![
                Message {
                    role: Role::System,
                    content: vec![ContentBlock::text("Cached system instructions.")],
                },
                Message {
                    role: Role::User,
                    content: vec![ContentBlock::text("Audit auth.rs")],
                },
            ],
            tools: Vec::new(),
            max_output_tokens: NonZeroU32::new(16_384),
            temperature: None,
            thinking_level: ThinkingLevel::High,
            response_format: None,
            policy: ProviderPolicy::default(),
        }
    }

    #[test]
    fn uncapped_run_is_noop() {
        let ledger = Arc::new(RunBudgetLedger::new(None, None, BTreeMap::new()));
        let (soft_tx, soft_rx) = watch::channel(false);
        let hook = EnginePriceFitHook::new(ledger, soft_tx, None);

        let sid = SessionId::try_new("uncapped").unwrap();
        let mut req = sample_request(&sid);
        let expected_messages = req.messages.clone();
        hook.on_before_model_call(&mut ModelCallContext {
            session_id: &sid,
            turn: 1,
            request: &mut req,
        });
        assert_eq!(req.model_id, "z-ai/glm-5.3");
        assert_eq!(req.thinking_level, ThinkingLevel::High);
        assert_eq!(req.max_output_tokens, NonZeroU32::new(16_384));
        assert_eq!(req.messages, expected_messages);
        assert!(!*soft_rx.borrow());

        let args = json!({});
        let mut out = String::from("ok");
        hook.on_after_tool_call(&mut ToolResultContext {
            session_id: &sid,
            call_id: "c1",
            tool_name: "read",
            arguments: &args,
            output_text: &mut out,
            is_error: false,
            truncated: false,
        });
        assert_eq!(out, "ok");
    }

    #[test]
    fn steps_down_thinking_clamps_output_switches_fallback_and_triggers_soft_stop() {
        let ledger = Arc::new(RunBudgetLedger::new(Some(1_000_000), None, BTreeMap::new()));
        let (soft_tx, soft_rx) = watch::channel(false);
        let fallback = FallbackModelConfig {
            model_id: "z-ai/glm-5.3-flash".to_owned(),
            policy: None,
        };
        let hook = EnginePriceFitHook::new(Arc::clone(&ledger), soft_tx, Some(fallback));
        let sid = SessionId::try_new("capped").unwrap();

        // Conserve (65% spent): cap thinking at Medium, keep model and output limit.
        ledger.seed_prior_totals(650_000, 0, 1, 0);
        let mut req_conserve = sample_request(&sid);
        let expected_msgs = req_conserve.messages.clone();
        hook.on_before_model_call(&mut ModelCallContext {
            session_id: &sid,
            turn: 2,
            request: &mut req_conserve,
        });
        assert_eq!(req_conserve.messages, expected_msgs);
        assert_eq!(req_conserve.model_id, "z-ai/glm-5.3");
        assert_eq!(req_conserve.thinking_level, ThinkingLevel::Medium);
        assert_eq!(req_conserve.max_output_tokens, NonZeroU32::new(16_384));
        assert!(!*soft_rx.borrow());

        // Tight (82% spent): cap thinking at Low, clamp output <= 4096, switch to fallback.
        ledger.seed_prior_totals(820_000, 0, 2, 0);
        let mut req_tight = sample_request(&sid);
        hook.on_before_model_call(&mut ModelCallContext {
            session_id: &sid,
            turn: 3,
            request: &mut req_tight,
        });
        assert_eq!(req_tight.messages, expected_msgs);
        assert_eq!(req_tight.model_id, "z-ai/glm-5.3-flash");
        assert_eq!(req_tight.thinking_level, ThinkingLevel::Low);
        assert_eq!(req_tight.max_output_tokens, NonZeroU32::new(4_096));
        assert!(!*soft_rx.borrow());

        // Never raises an already smaller max_output_tokens cap.
        let mut req_small = sample_request(&sid);
        req_small.max_output_tokens = NonZeroU32::new(1_024);
        hook.on_before_model_call(&mut ModelCallContext {
            session_id: &sid,
            turn: 4,
            request: &mut req_small,
        });
        assert_eq!(req_small.max_output_tokens, NonZeroU32::new(1_024));

        // FinalTurn (95% spent): thinking Off, output <= 2048, soft-stop signaled.
        ledger.seed_prior_totals(950_000, 0, 3, 0);
        let mut req_final = sample_request(&sid);
        hook.on_before_model_call(&mut ModelCallContext {
            session_id: &sid,
            turn: 5,
            request: &mut req_final,
        });
        assert_eq!(req_final.messages, expected_msgs);
        assert_eq!(req_final.model_id, "z-ai/glm-5.3-flash");
        assert_eq!(req_final.thinking_level, ThinkingLevel::Off);
        assert_eq!(req_final.max_output_tokens, NonZeroU32::new(2_048));
        assert!(*soft_rx.borrow());

        // Also verify after_model_call triggers soft_stop when spend crosses threshold.
        let (soft_tx2, soft_rx2) = watch::channel(false);
        let ledger2 = Arc::new(RunBudgetLedger::new(Some(1_000_000), None, BTreeMap::new()));
        let hook2 = EnginePriceFitHook::new(Arc::clone(&ledger2), soft_tx2, None);
        ledger2.seed_prior_totals(930_000, 0, 1, 0);
        hook2.on_after_model_call(&AfterModelCallContext {
            session_id: &sid,
            turn: 1,
            response: &CompletionResponse {
                content: vec![ContentBlock::text("done")],
                stop_reason: StopReason::ToolUse,
                usage: TokenUsage::default(),
                reported_cost: Some(MicroUsd::from_micros_clamped(930_000)),
                answering_provider: None,
                model_id: "z-ai/glm-5.3".to_owned(),
            },
            cost: MicroUsd::from_micros_clamped(930_000),
            duration_ms: 50,
        });
        assert!(*soft_rx2.borrow());
    }

    #[test]
    fn tool_hint_fires_once_per_band_without_currency_amounts() {
        let ledger = Arc::new(RunBudgetLedger::new(Some(1_000_000), None, BTreeMap::new()));
        let (soft_tx, _soft_rx) = watch::channel(false);
        let hook = EnginePriceFitHook::new(Arc::clone(&ledger), soft_tx, None);
        let sid = SessionId::try_new("hints").unwrap();
        let args = json!({"path": "lib.rs"});

        ledger.seed_prior_totals(700_000, 0, 1, 0);
        let mut out1 = String::from("body1");
        hook.on_after_tool_call(&mut ToolResultContext {
            session_id: &sid,
            call_id: "c1",
            tool_name: "read",
            arguments: &args,
            output_text: &mut out1,
            is_error: false,
            truncated: false,
        });
        assert!(out1.contains("[budget: 70% used;"));
        assert!(!out1.contains('$'));
        assert!(!out1.to_ascii_lowercase().contains("usd"));

        // Repeating in Conserve band appends nothing.
        let mut out2 = String::from("body2");
        hook.on_after_tool_call(&mut ToolResultContext {
            session_id: &sid,
            call_id: "c2",
            tool_name: "read",
            arguments: &args,
            output_text: &mut out2,
            is_error: false,
            truncated: false,
        });
        assert_eq!(out2, "body2");

        // Escalating to Tight appends once with new percentage.
        ledger.seed_prior_totals(850_000, 0, 2, 0);
        let mut out3 = String::from("body3");
        hook.on_after_tool_call(&mut ToolResultContext {
            session_id: &sid,
            call_id: "c3",
            tool_name: "read",
            arguments: &args,
            output_text: &mut out3,
            is_error: false,
            truncated: false,
        });
        assert!(out3.contains("[budget: 85% used;"));
        assert!(!out3.contains('$'));
        assert!(!out3.to_ascii_lowercase().contains("usd"));
    }

    #[test]
    fn turn_limit_and_token_ceiling_trigger_wrap_up_and_soft_stop() {
        let ledger = Arc::new(RunBudgetLedger::new(None, Some(1_000), BTreeMap::new()));
        let (soft_tx, soft_rx) = watch::channel(false);
        let hook = EnginePriceFitHook::new(Arc::clone(&ledger), soft_tx, None).with_session_limits(
            Some(10),
            None,
            None,
        );
        let sid = SessionId::try_new("turns").unwrap();
        let args = json!({"path": "lib.rs"});

        // Turn 8 of 10 (remaining = 2): wrap-up hint emitted, soft_stop still false.
        let mut req = sample_request(&sid);
        hook.on_before_model_call(&mut ModelCallContext {
            session_id: &sid,
            turn: 8,
            request: &mut req,
        });
        let mut out8 = String::from("ok");
        hook.on_after_tool_call(&mut ToolResultContext {
            session_id: &sid,
            call_id: "c8",
            tool_name: "read",
            arguments: &args,
            output_text: &mut out8,
            is_error: false,
            truncated: false,
        });
        assert!(out8.contains("2 turn(s) remaining"));
        assert!(!*soft_rx.borrow());

        // Turn 9 of 10 (remaining = 1): soft_stop asserted for final synthesis turn.
        hook.on_before_model_call(&mut ModelCallContext {
            session_id: &sid,
            turn: 9,
            request: &mut req,
        });
        let mut out9 = String::from("ok");
        hook.on_after_tool_call(&mut ToolResultContext {
            session_id: &sid,
            call_id: "c9",
            tool_name: "read",
            arguments: &args,
            output_text: &mut out9,
            is_error: false,
            truncated: false,
        });
        assert!(*soft_rx.borrow());

        // Token ceiling >= 85% emits hint and >= 92% triggers soft_stop.
        let ledger2 = Arc::new(RunBudgetLedger::new(None, Some(1_000), BTreeMap::new()));
        let (soft_tx2, soft_rx2) = watch::channel(false);
        let hook2 = EnginePriceFitHook::new(Arc::clone(&ledger2), soft_tx2, None);
        ledger2.seed_prior_totals(0, 860, 1, 0);
        let mut out_tok = String::from("body");
        hook2.on_after_tool_call(&mut ToolResultContext {
            session_id: &sid,
            call_id: "ct1",
            tool_name: "read",
            arguments: &args,
            output_text: &mut out_tok,
            is_error: false,
            truncated: false,
        });
        assert!(out_tok.contains("86% of token ceiling used"));
        assert!(!*soft_rx2.borrow());

        ledger2.seed_prior_totals(0, 930, 2, 0);
        hook2.on_before_model_call(&mut ModelCallContext {
            session_id: &sid,
            turn: 2,
            request: &mut req,
        });
        assert!(*soft_rx2.borrow());
    }
}
