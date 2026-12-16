//! Audit run result classification (`code-audit-run/1.json` contract).

use crate::budget::micros_to_usd;
use crate::provider::SafeErrorSample;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const STATUS_COMPLETE: &str = "complete";
pub const STATUS_PARTIAL: &str = "partial";
pub const STATUS_INCOMPLETE: &str = "incomplete";
pub const STATUS_FAILED: &str = "failed";
pub const STATUS_INTERRUPTED: &str = "interrupted";

pub const STOP_DONE: &str = "done";
pub const STOP_BUDGET: &str = "budget";
pub const STOP_TOKENS: &str = "token-ceiling";
pub const STOP_WALL_CLOCK: &str = "wall-clock";
pub const STOP_PROVIDER: &str = "provider-error";
pub const STOP_ENGINE: &str = "engine-error";
pub const STOP_INTERRUPTED: &str = "interrupted";

pub const FAILED_SHARE_LIMIT: f64 = 0.20;
pub const FAILED_SHARE_MIN_CALLS: u64 = 10;
pub const UNITS_AGENT: &str = "agent sessions";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedStep {
    pub step: String,
    pub count: usize,
    pub of: usize,
    pub reason: String,
}

pub fn money_text(usd: f64) -> String {
    if usd >= 0.01 || usd == 0.0 {
        format!("${usd:.2}")
    } else {
        format!("${usd:.4}")
    }
}

pub fn provider_failure(status: u16, model: &str, key_variable: Option<&str>) -> String {
    let key = match key_variable {
        Some("keychain") => "the key in the system keychain",
        Some(v) if !v.is_empty() => v,
        _ => "SENTRYTOWER_API_KEY",
    };
    match status {
        401 => format!("The provider refused the key (HTTP 401): check {key}."),
        402 => {
            "The provider account has no credit (HTTP 402): add credit, then run again.".to_owned()
        }
        403 => format!(
            "The provider refused the account or the request (HTTP 403): check {key} and the limits of the account."
        ),
        _ => format!(
            "The endpoint answered HTTP {status} for {model}: check the model and --base-url; on OpenRouter, no provider of the route may serve the model under its data policy."
        ),
    }
}

/// Returns `true` when a `calls.by_kind` failure label represents a retryable transient
/// rate-limit or upstream/transport failure rather than a malformed payload, context
/// overflow, auth error, or budget exhaustion.
pub fn is_transient_failure_kind(kind: &str) -> bool {
    if kind == "transport" || kind == "HTTP 429" || kind == "HTTP 408" {
        return true;
    }
    kind.strip_prefix("HTTP ")
        .and_then(|s| s.parse::<u16>().ok())
        .is_some_and(|code| (500..=599).contains(&code))
}

pub fn failed_calls_failure(
    total_calls: u64,
    failed_calls: u64,
    failed_by: &BTreeMap<String, u64>,
) -> Option<String> {
    failed_calls_failure_with_samples(total_calls, failed_calls, failed_by, &[])
}

pub fn failed_calls_failure_with_samples(
    total_calls: u64,
    failed_calls: u64,
    failed_by: &BTreeMap<String, u64>,
    error_samples: &[SafeErrorSample],
) -> Option<String> {
    failed_calls_failure_for_run(total_calls, failed_calls, failed_by, error_samples, false)
}

/// Evaluates whether model call failures invalidate audit completion.
///
/// Always fails when `total_calls > 0 && failed_calls >= total_calls` (`0` calls succeeded).
/// When `stages_completed_cleanly` is `true`, recovered transient retry errors (`transport`,
/// `HTTP 429`, `HTTP 408`, `HTTP 5xx`) are excluded from the failure-share check so a run whose
/// stages all finished with valid answers stays `complete`; only non-transient failures
/// exceeding [`FAILED_SHARE_LIMIT`] fail when `total_calls >= FAILED_SHARE_MIN_CALLS`.
pub fn failed_calls_failure_for_run(
    total_calls: u64,
    failed_calls: u64,
    failed_by: &BTreeMap<String, u64>,
    error_samples: &[SafeErrorSample],
    stages_completed_cleanly: bool,
) -> Option<String> {
    let every = total_calls > 0 && failed_calls >= total_calls;
    let check_failed = if stages_completed_cleanly && !every && !failed_by.is_empty() {
        let transient_sum: u64 = failed_by
            .iter()
            .filter(|(k, _)| is_transient_failure_kind(k))
            .map(|(_, v)| *v)
            .sum();
        if transient_sum == 0 {
            failed_calls
        } else {
            let non_transient = failed_calls.saturating_sub(transient_sum);
            if non_transient == 0 {
                return None;
            }
            non_transient
        }
    } else {
        failed_calls
    };
    let share = if total_calls > 0 {
        (check_failed as f64) / (total_calls as f64)
    } else {
        0.0
    };
    if !every && (total_calls < FAILED_SHARE_MIN_CALLS || share <= FAILED_SHARE_LIMIT) {
        return None;
    }
    let mut entries: Vec<(&String, &u64)> = failed_by.iter().collect();
    entries.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    let kinds: Vec<String> = entries
        .into_iter()
        .take(3)
        .map(|(k, v)| format!("{k} ({v})"))
        .collect();
    let sample_suffix = error_samples
        .iter()
        .max_by_key(|s| s.count)
        .map(|s| s.message.trim())
        .filter(|m| !m.is_empty())
        .map(|m| format!(" ({m})"))
        .unwrap_or_default();
    let end = if kinds.is_empty() {
        format!("{sample_suffix}.")
    } else {
        format!(": {}{sample_suffix}.", kinds.join(", "))
    };
    if total_calls < FAILED_SHARE_MIN_CALLS {
        let plural = if total_calls == 1 { "" } else { "s" };
        Some(format!(
            "{check_failed} of {total_calls} model call{plural} failed{end}"
        ))
    } else {
        Some(format!(
            "{check_failed} of {total_calls} model calls failed ({:.0}%, more than 20%){end}",
            share * 100.0
        ))
    }
}

pub fn stop_text(
    reason: &str,
    route: &str,
    cap_micro_usd: Option<u64>,
    tokens: Option<u64>,
    wall_clock_seconds: Option<u64>,
    provider_status: Option<u16>,
    incomplete: bool,
) -> String {
    stop_text_with(
        reason,
        route,
        cap_micro_usd,
        tokens,
        wall_clock_seconds,
        provider_status,
        incomplete,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn stop_text_with(
    reason: &str,
    _route: &str,
    cap_micro_usd: Option<u64>,
    tokens: Option<u64>,
    wall_clock_seconds: Option<u64>,
    provider_status: Option<u16>,
    incomplete: bool,
    done_override: Option<&str>,
) -> String {
    match reason {
        STOP_DONE => {
            if incomplete {
                "The engine ended, but its work is incomplete.".to_owned()
            } else if let Some(msg) = done_override {
                msg.to_owned()
            } else {
                "The agent finished its audit and gave its answer.".to_owned()
            }
        }
        STOP_BUDGET => {
            let cap = cap_micro_usd
                .map(|c| format!("the {} cost cap", money_text(micros_to_usd(c))))
                .unwrap_or_else(|| "the cost cap".to_owned());
            format!(
                "The run spent 85% of {cap}, so no new work started; the running work finished."
            )
        }
        STOP_TOKENS => {
            let size = tokens
                .map(|t| format!(" of {t} tokens"))
                .unwrap_or_default();
            format!("The run used its token budget{size}.")
        }
        STOP_WALL_CLOCK => {
            let clock = wall_clock_seconds
                .map(|s| format!(" ({})", format_duration(s)))
                .unwrap_or_default();
            format!("The wall clock of the run{clock} ended.")
        }
        STOP_PROVIDER => {
            let status = provider_status
                .map(|s| format!(" (HTTP {s})"))
                .unwrap_or_default();
            format!("The provider refused a model call{status}, so the run made no more calls.")
        }
        STOP_INTERRUPTED => "The run was interrupted (Ctrl-C or SIGTERM).".to_owned(),
        _ => "The engine stopped with an error.".to_owned(),
    }
}

fn format_duration(seconds: u64) -> String {
    if seconds.is_multiple_of(3600) && seconds >= 3600 {
        format!("{} h", seconds / 3600)
    } else if seconds >= 3600 {
        format!("{} h {} min", seconds / 3600, (seconds % 3600) / 60)
    } else if seconds.is_multiple_of(60) && seconds >= 60 {
        format!("{} min", seconds / 60)
    } else {
        format!("{seconds} s")
    }
}

pub fn skipped_sentence_with(
    skipped: &[SkippedStep],
    step_label: &dyn Fn(&str) -> (&'static str, &'static str),
) -> Option<String> {
    if skipped.is_empty() {
        return None;
    }
    let parts: Vec<String> = skipped
        .iter()
        .map(|s| {
            let (things, step) = step_label(&s.step);
            format!("{} of {} {things} got no {step}", s.count, s.of)
        })
        .collect();
    let listed = if parts.len() == 1 {
        parts[0].clone()
    } else {
        format!(
            "{} and {}",
            parts[..parts.len() - 1].join(", "),
            parts[parts.len() - 1]
        )
    };
    Some(format!("The run is partial: {listed}."))
}

pub fn skipped_sentence(skipped: &[SkippedStep]) -> Option<String> {
    skipped_sentence_with(skipped, &|step| match step {
        "agent_session" | "slice_session" => ("sessions", "agent session"),
        _ => ("items", "step"),
    })
}

pub fn result_lines(result: &Value) -> Vec<String> {
    result_lines_with(result, None)
}

pub fn result_lines_with(
    result: &Value,
    step_label: Option<crate::profile::SkippedStepLabelFn>,
) -> Vec<String> {
    let mut lines = Vec::new();
    let spent = result.get("spent_usd").and_then(Value::as_f64);
    let cap = result.get("cap_usd").and_then(Value::as_f64);
    if let Some(s) = spent {
        if let Some(c) = cap
            && c > 0.0
        {
            lines.push(format!(
                "Spent {} of the {} cost cap.",
                money_text(s),
                money_text(c)
            ));
        } else {
            lines.push(format!("Spent {}; the run had no cost cap.", money_text(s)));
        }
    }
    if let Some(st) = result.get("stop_text").and_then(Value::as_str) {
        lines.push(st.to_owned());
    }
    if let Some(units) = result.get("units").and_then(Value::as_object) {
        let kind = units
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("code units");
        let checked = units.get("checked").and_then(Value::as_u64).unwrap_or(0);
        let failed = units.get("failed").and_then(Value::as_u64).unwrap_or(0);
        let total = units.get("total").and_then(Value::as_u64);
        if kind == UNITS_AGENT {
            let planned = total.unwrap_or(checked + failed);
            let plural = if planned == 1 { "" } else { "s" };
            let mut text = format!("{checked} of {planned} agent session{plural} gave an answer");
            if failed > 0 {
                text.push_str(&format!("; {failed} ended without one"));
            }
            if let Some(files) = units.get("files_read").and_then(Value::as_u64) {
                let fp = if files == 1 { "" } else { "s" };
                text.push_str(&format!("; the agents read {files} file{fp}"));
            }
            text.push('.');
            lines.push(text);
        } else {
            let mut text = match total {
                Some(t) => format!("Checked {checked} of {t} {kind}"),
                None => format!("Checked {checked} {kind}"),
            };
            if failed > 0 {
                text.push_str(&format!("; {failed} could not be checked"));
            }
            text.push('.');
            lines.push(text);
        }
    }
    if result.get("status").and_then(Value::as_str) == Some(STATUS_PARTIAL)
        && let Some(arr) = result.get("skipped").and_then(Value::as_array)
    {
        let parsed: Vec<SkippedStep> = arr
            .iter()
            .filter_map(|v| serde_json::from_value(v.clone()).ok())
            .collect();
        let label_fn: &dyn Fn(&str) -> (&'static str, &'static str) = match step_label {
            Some(ref f) => f,
            None => &|step| match step {
                "agent_session" | "slice_session" => ("sessions", "agent session"),
                _ => ("items", "step"),
            },
        };
        if let Some(s) = skipped_sentence_with(&parsed, label_fn) {
            lines.push(s);
        }
    }
    if let Some(failure) = result.get("failure").and_then(Value::as_str)
        && !failure.trim().is_empty()
    {
        let status = result.get("status").and_then(Value::as_str).unwrap_or("");
        if status == STATUS_FAILED {
            lines.push(format!("The run failed. {failure}"));
        } else if status == STATUS_INCOMPLETE {
            lines.push(format!("The run is incomplete. {failure}"));
        }
    }
    lines
}

#[allow(clippy::too_many_arguments)]
pub fn build_result_json(
    status: &str,
    stop_reason: &str,
    stop_text_str: String,
    failure: Option<String>,
    spent_micro_usd: u64,
    cap_micro_usd: Option<u64>,
    skipped: &[SkippedStep],
    units: Value,
    calls_total: u64,
    calls_failed: u64,
    depth_factor: f64,
) -> Value {
    build_result_json_with_diagnostics(
        status,
        stop_reason,
        stop_text_str,
        failure,
        spent_micro_usd,
        cap_micro_usd,
        skipped,
        units,
        calls_total,
        calls_failed,
        depth_factor,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_result_json_with_diagnostics(
    status: &str,
    stop_reason: &str,
    stop_text_str: String,
    failure: Option<String>,
    spent_micro_usd: u64,
    cap_micro_usd: Option<u64>,
    skipped: &[SkippedStep],
    units: Value,
    calls_total: u64,
    calls_failed: u64,
    depth_factor: f64,
    failed_by_kind: &BTreeMap<String, u64>,
    failed_by_http_status: &BTreeMap<u16, u64>,
    error_samples: &[SafeErrorSample],
) -> Value {
    let failed_share = if calls_total > 0 {
        ((calls_failed as f64) / (calls_total as f64) * 10_000.0).round() / 10_000.0
    } else {
        0.0
    };
    let mut calls_obj = serde_json::Map::new();
    calls_obj.insert("total".to_owned(), json!(calls_total));
    calls_obj.insert("failed".to_owned(), json!(calls_failed));
    calls_obj.insert("failed_share".to_owned(), json!(failed_share));
    if !failed_by_kind.is_empty() {
        calls_obj.insert("by_kind".to_owned(), json!(failed_by_kind));
    }
    if !failed_by_http_status.is_empty() {
        let status_map: BTreeMap<String, u64> = failed_by_http_status
            .iter()
            .map(|(k, v)| (k.to_string(), *v))
            .collect();
        calls_obj.insert("by_http_status".to_owned(), json!(status_map));
    }
    if !error_samples.is_empty() {
        calls_obj.insert("error_samples".to_owned(), json!(error_samples));
    }
    json!({
        "status": status,
        "stop_reason": stop_reason,
        "stop_text": stop_text_str,
        "failure": failure,
        "spent_micro_usd": spent_micro_usd,
        "spent_usd": (micros_to_usd(spent_micro_usd) * 1_000_000.0).round() / 1_000_000.0,
        "cap_usd": cap_micro_usd.map(micros_to_usd),
        "skipped": if status == STATUS_PARTIAL { serde_json::to_value(skipped).unwrap_or_else(|_| json!([])) } else { json!([]) },
        "units": units,
        "calls": Value::Object(calls_obj),
        "depth_factor": depth_factor,
        "preview": depth_factor > 1.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_calls_failure_for_run_allows_recovered_transient_retries_when_clean() {
        // (a) 3/12 recovered transient errors on a completed run -> None (complete).
        let mut by_kind = BTreeMap::new();
        by_kind.insert("transport".to_owned(), 3);
        assert_eq!(
            failed_calls_failure_for_run(12, 3, &by_kind, &[], true),
            None
        );

        let mut mixed_transient = BTreeMap::new();
        mixed_transient.insert("HTTP 429".to_owned(), 1);
        mixed_transient.insert("HTTP 502".to_owned(), 1);
        mixed_transient.insert("HTTP 503".to_owned(), 1);
        mixed_transient.insert("HTTP 504".to_owned(), 1);
        mixed_transient.insert("HTTP 529".to_owned(), 1);
        assert_eq!(
            failed_calls_failure_for_run(15, 5, &mixed_transient, &[], true),
            None
        );

        // Recovered transient errors still fail if stages did NOT complete cleanly.
        assert!(failed_calls_failure_for_run(12, 3, &by_kind, &[], false).is_some());

        // (b) 3/12 non-transient `malformed` errors -> fails even if stages ran cleanly.
        let mut malformed = BTreeMap::new();
        malformed.insert("malformed".to_owned(), 3);
        let err_malformed =
            failed_calls_failure_for_run(12, 3, &malformed, &[], true).expect("malformed fails");
        assert!(err_malformed.contains("malformed (3)"));

        // (c) 5/5 transient errors (0 succeeded) -> always fails.
        let mut all_transport = BTreeMap::new();
        all_transport.insert("transport".to_owned(), 5);
        assert!(failed_calls_failure_for_run(5, 5, &all_transport, &[], false).is_some());
        assert!(failed_calls_failure_for_run(5, 5, &all_transport, &[], true).is_some());

        // (d) Resumed checkpoint with unattributed prior failed calls (4 prior + 2 transport = 6
        // failed out of 12) counts the 4 unattributed failures against FAILED_SHARE_LIMIT.
        let mut partial_map = BTreeMap::new();
        partial_map.insert("transport".to_owned(), 2);
        assert!(
            failed_calls_failure_for_run(12, 6, &partial_map, &[], true).is_some(),
            "unattributed prior failures above 20% must still trigger incomplete status"
        );
    }
}
