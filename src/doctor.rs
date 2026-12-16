//! Diagnostics command (`doctor`): verifies scanner engine, ripgrep, credentials, and endpoint reachability.

use crate::config::Config;
use crate::profile::AuditProfile;
use crate::provider::{MeteredProvider, RunBudgetLedger};
use crate::strategy::OpenProfile;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::{Arc, LazyLock};
use std::time::Instant;

pub const OK: &str = "ok";
pub const WARN: &str = "warn";
pub const FAIL: &str = "fail";
pub const SKIP: &str = "skip";
pub const PINNED_RG_VERSION: &str = "15.2.0";

static VERSION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(\d+)\.(\d+)(?:\.(\d+))?").expect("valid regex"));

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: String,
    pub detail: String,
    pub hint: Option<String>,
}

impl DoctorCheck {
    fn new(name: &str, status: &str, detail: impl Into<String>, hint: Option<&str>) -> Self {
        Self {
            name: name.to_owned(),
            status: status.to_owned(),
            detail: detail.into(),
            hint: hint.map(str::to_owned),
        }
    }
}

pub fn check_engine_for_profile(profile: &dyn AuditProfile) -> DoctorCheck {
    DoctorCheck::new(
        "engine",
        OK,
        format!(
            "{} {} (allen {}, readonly tools)",
            profile.tool_name(),
            profile.tool_version(),
            profile.allen_version()
        ),
        None,
    )
}

pub fn check_engine() -> DoctorCheck {
    check_engine_for_profile(&OpenProfile)
}

pub fn check_rg(config: &Config) -> DoctorCheck {
    let bin = config.tools.rg.as_deref().unwrap_or("rg");
    let output = match std::process::Command::new(bin).arg("--version").output() {
        Ok(o) => o,
        Err(_) => {
            return DoctorCheck::new(
                "rg",
                FAIL,
                "ripgrep is not on PATH",
                Some("install ripgrep 15.2.0"),
            );
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let first = stdout.lines().next().unwrap_or("").trim();
    if let Some(m) = VERSION_RE.find(first) {
        let found = m.as_str();
        if found == PINNED_RG_VERSION {
            return DoctorCheck::new("rg", OK, format!("ripgrep {found} ({bin})"), None);
        }
        return DoctorCheck::new(
            "rg",
            WARN,
            format!("ripgrep {found} ({bin})"),
            Some("the pinned version is 15.2.0"),
        );
    }
    DoctorCheck::new(
        "rg",
        WARN,
        format!("ripgrep version unreadable ({bin})"),
        Some("the pinned version is 15.2.0"),
    )
}

pub fn check_key_for_profile(config: &Config, profile: &dyn AuditProfile) -> DoctorCheck {
    if let Some(ext) = profile.auth_extension()
        && ext.handles_model(&config.default_model)
    {
        if crate::codex::is_openai_codex_model(&config.default_model) {
            let status = crate::codex::codex_auth_status();
            if status.needs_relogin() {
                return DoctorCheck::new(
                    "api key",
                    FAIL,
                    format!(
                        "Codex OAuth in {} is expired and has no refresh token",
                        status.source.as_deref().unwrap_or("Codex credentials")
                    ),
                    Some(ext.doctor_unauthenticated_hint()),
                );
            }
        }
        return match ext.credential_source(config) {
            Some(src) => {
                DoctorCheck::new("api key", OK, ext.doctor_authenticated_detail(&src), None)
            }
            None if !config.provider.require_api_key => {
                DoctorCheck::new("api key", OK, "not set; the endpoint needs no key", None)
            }
            None => DoctorCheck::new(
                "api key",
                FAIL,
                ext.doctor_unauthenticated_detail(),
                Some(ext.doctor_unauthenticated_hint()),
            ),
        };
    }
    let (key, source) = config.api_key();
    let names = config.provider.api_key_env.join(" or ");
    match key {
        None => {
            if !config.provider.require_api_key {
                DoctorCheck::new(
                    "api key",
                    OK,
                    format!("not set ({names}); the endpoint needs no key"),
                    None,
                )
            } else {
                let first = config
                    .provider
                    .api_key_env
                    .first()
                    .map(String::as_str)
                    .unwrap_or("SENTRYTOWER_API_KEY");
                DoctorCheck::new(
                    "api key",
                    FAIL,
                    format!("not set ({names})"),
                    Some(&format!("export {first}=<your key>")),
                )
            }
        }
        Some(k) => DoctorCheck::new(
            "api key",
            OK,
            format!(
                "set in {} ({} characters; the value is not shown)",
                source.unwrap_or_else(|| "environment".to_owned()),
                k.len()
            ),
            None,
        ),
    }
}

pub fn check_key(config: &Config) -> DoctorCheck {
    check_key_for_profile(config, &OpenProfile)
}

pub fn check_codex_for_profile(config: &Config, profile: &dyn AuditProfile) -> Option<DoctorCheck> {
    profile.auth_extension()?;
    let status = crate::codex::codex_auth_status();
    let check = if let Some(ref src) = status.source {
        if status.needs_relogin() {
            let sev = if crate::codex::is_openai_codex_model(&config.default_model) {
                FAIL
            } else {
                WARN
            };
            DoctorCheck::new(
                "codex",
                sev,
                format!("Codex OAuth in {src} is expired and has no refresh token"),
                Some("run `codex login` or export OPENAI_CODEX_ACCESS_TOKEN=<token>"),
            )
        } else if status.is_expired && status.has_refresh_token {
            DoctorCheck::new(
                "codex",
                OK,
                format!("Codex OAuth in {src} (access token expired; refresh token present)"),
                None,
            )
        } else {
            DoctorCheck::new(
                "codex",
                OK,
                format!("Codex OAuth found in {src} (the value is not shown)"),
                None,
            )
        }
    } else {
        DoctorCheck::new(
            "codex",
            SKIP,
            "not signed in (~/.codex/auth.json not found)",
            None,
        )
    };
    Some(check)
}

pub async fn check_endpoint_for_profile(
    config: &Config,
    profile: &dyn AuditProfile,
) -> DoctorCheck {
    let model = config.default_model.clone();
    let handles_custom = profile
        .auth_extension()
        .is_some_and(|ext| ext.handles_model(&model));
    let key = if handles_custom {
        let missing = profile
            .auth_extension()
            .is_some_and(|ext| ext.credential_source(config).is_none());
        if missing && config.provider.require_api_key {
            return DoctorCheck::new("endpoint", SKIP, "no key", None);
        }
        String::new()
    } else {
        let (key_opt, _) = config.api_key();
        if key_opt.is_none() && config.provider.require_api_key {
            return DoctorCheck::new("endpoint", SKIP, "no key", None);
        }
        key_opt.unwrap_or_default()
    };
    let policies = match config.policies_for_profile(Some(std::slice::from_ref(&model)), profile) {
        Ok(p) => p,
        Err(e) => {
            return DoctorCheck::new("endpoint", FAIL, format!("invalid policy: {e}"), None);
        }
    };
    let ledger = Arc::new(RunBudgetLedger::new(None, Some(10_000), policies.clone()));
    let provider =
        match MeteredProvider::build_http_with_profile(config, &key, ledger, policies, profile) {
            Ok(p) => p,
            Err(e) => {
                return DoctorCheck::new(
                    "endpoint",
                    FAIL,
                    e,
                    Some("check the base URL and configuration"),
                );
            }
        };
    let started = Instant::now();
    match provider
        .complete_text(&model, None, "Reply with the word OK.", Some(64), Some(0.0))
        .await
    {
        Ok(resp) => {
            let secs = started.elapsed().as_secs_f64();
            let total = resp
                .usage
                .input_tokens
                .saturating_add(resp.usage.output_tokens);
            DoctorCheck::new(
                "endpoint",
                OK,
                format!("{model} answered in {secs:.1} s ({total} tokens)"),
                None,
            )
        }
        Err(err) => {
            let status = err
                .http_status
                .map(|s| format!("HTTP {s}: "))
                .unwrap_or_default();
            DoctorCheck::new(
                "endpoint",
                FAIL,
                format!("{status}{}", err.safe_message),
                Some("check the key, model ID, and --base-url"),
            )
        }
    }
}

pub async fn check_endpoint(config: &Config) -> DoctorCheck {
    check_endpoint_for_profile(config, &OpenProfile).await
}

pub async fn run_checks_with_profile(
    config: &Config,
    offline: bool,
    profile: &dyn AuditProfile,
) -> Vec<DoctorCheck> {
    let mut checks = vec![
        check_engine_for_profile(profile),
        check_rg(config),
        check_key_for_profile(config, profile),
    ];
    if let Some(codex_check) = check_codex_for_profile(config, profile) {
        checks.push(codex_check);
    }
    if offline {
        checks.push(DoctorCheck::new("endpoint", SKIP, "offline", None));
    } else {
        checks.push(check_endpoint_for_profile(config, profile).await);
    }
    checks
}

pub async fn run_checks(config: &Config, offline: bool) -> Vec<DoctorCheck> {
    run_checks_with_profile(config, offline, &OpenProfile).await
}

pub fn render_checks_with_profile(
    checks: &[DoctorCheck],
    as_json: bool,
    profile: &dyn AuditProfile,
) -> String {
    if as_json {
        return serde_json::to_string_pretty(&json!({
            "version": profile.tool_version(),
            "checks": checks,
        }))
        .unwrap_or_else(|_| "{}".to_owned());
    }
    let mut lines = vec![format!(
        "{} {} doctor",
        profile.tool_display_name(),
        profile.tool_version()
    )];
    for c in checks {
        let mark = match c.status.as_str() {
            OK => "ok  ",
            WARN => "warn",
            FAIL => "FAIL",
            _ => "skip",
        };
        lines.push(format!("  [{mark}] {:<9} {}", c.name, c.detail));
        if let Some(ref hint) = c.hint
            && matches!(c.status.as_str(), WARN | FAIL)
        {
            lines.push(format!("         {:<9} -> {hint}", ""));
        }
    }
    let failed = checks.iter().filter(|c| c.status == FAIL).count();
    if failed == 0 {
        lines.push("All checks passed.".to_owned());
    } else {
        lines.push(format!("{failed} check(s) failed."));
    }
    lines.join("\n")
}

pub fn render_checks(checks: &[DoctorCheck], as_json: bool) -> String {
    render_checks_with_profile(checks, as_json, &OpenProfile)
}
