//! ChatGPT Codex subscription (`openai-codex/*` and `codex/*`) OAuth credential resolution,
//! automatic token refresh, and [`ProviderAuthExtension`] implementation built directly on
//! `allen-credentials`.

use crate::config::Config;
use crate::domain::{CatalogBundle, CatalogModelEntry};
use crate::policies::{ModelPolicy, generic_policy};
use crate::profile::{AuditProfile, CustomUpstreamBundle, ProviderAuthExtension};
use allen_credentials::codex::{
    CODEX_OAUTH_TOKEN_URL, CodexAuthRecord, codex_resolved_auth, default_codex_auth_path,
    jwt_chatgpt_account_id, jwt_expiry_ms, load_codex_models_cache_or_builtin,
    read_codex_cli_auth_file, refresh_codex_token,
};
use allen_credentials::{DEFAULT_OAUTH_SKEW, LayeredCredentialProvider, SecretString};
use allen_model::catalog::CatalogModelRecord;
use allen_model::provider::{
    CompletionRequest, CredentialProvider, HttpTimeouts, HttpUrl, ProviderError, ProviderPolicy,
    ResolvedAuth, StaticKeyProvider, WireProtocol,
};
use allen_model::transports::MultiProtocolHttpProvider;
use futures_util::future::BoxFuture;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const OPENAI_CODEX_PREFIX: &str = "openai-codex/";
pub const OPENAI_CODEX_ALIAS_PREFIX: &str = "codex/";
pub const OPENAI_CODEX_BASE_URL: &str = "https://chatgpt.com/backend-api";

pub const CODEX_ACCESS_TOKEN_ENV: &str = allen_credentials::codex::CODEX_ACCESS_TOKEN_ENV;
pub const CODEX_ACCOUNT_ID_ENV: &str = allen_credentials::codex::CODEX_ACCOUNT_ID_ENV;
pub const CODEX_AUTH_JSON_ENV: &str = "CODEX_AUTH_JSON";
pub const CODEX_AUTH_PATH_ENV: &str = "SENTRYTOWER_CODEX_AUTH_PATH";

#[must_use]
pub fn is_openai_codex_model(model_id: &str) -> bool {
    let trimmed = model_id.trim();
    trimmed.starts_with(OPENAI_CODEX_PREFIX) || trimmed.starts_with(OPENAI_CODEX_ALIAS_PREFIX)
}

#[must_use]
pub fn normalize_model_alias(model_id: &str) -> String {
    let trimmed = model_id.trim();
    if let Some(rest) = trimmed.strip_prefix(OPENAI_CODEX_ALIAS_PREFIX) {
        format!("{OPENAI_CODEX_PREFIX}{rest}")
    } else {
        trimmed.to_owned()
    }
}

#[must_use]
pub fn wire_model_id(model_id: &str) -> &str {
    let trimmed = model_id.trim();
    trimmed
        .strip_prefix(OPENAI_CODEX_PREFIX)
        .or_else(|| trimmed.strip_prefix(OPENAI_CODEX_ALIAS_PREFIX))
        .unwrap_or(trimmed)
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn parse_optional_secret(val: Option<&Value>) -> Option<SecretString> {
    val.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| SecretString::try_new(s).ok())
}

/// Parses an in-memory Codex `auth.json` payload into an [`allen_credentials::codex::CodexAuthRecord`].
#[must_use]
pub fn parse_codex_auth_json_record(raw: &str) -> Option<CodexAuthRecord> {
    let val: Value = serde_json::from_str(raw.trim()).ok()?;
    let tokens = val.get("tokens").unwrap_or(&val);
    let access_token = parse_optional_secret(
        tokens
            .get("access_token")
            .or_else(|| tokens.get("accessToken")),
    )?;
    let refresh_token = parse_optional_secret(
        tokens
            .get("refresh_token")
            .or_else(|| tokens.get("refreshToken")),
    );
    let id_token = parse_optional_secret(tokens.get("id_token").or_else(|| tokens.get("idToken")));
    let account_id = tokens
        .get("account_id")
        .or_else(|| tokens.get("accountId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| jwt_chatgpt_account_id(access_token.expose_secret()));
    let expires_at_ms = tokens
        .get("expires_at_ms")
        .or_else(|| tokens.get("expiresAt"))
        .or_else(|| tokens.get("expires"))
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
        .or_else(|| jwt_expiry_ms(access_token.expose_secret()))
        .unwrap_or(i64::MAX);
    Some(CodexAuthRecord {
        access_token,
        refresh_token,
        id_token,
        account_id,
        expires_at_ms,
    })
}

/// Parses `(access_token, account_id, refresh_token)` from a Codex `auth.json` payload in memory.
#[must_use]
pub fn parse_codex_auth_json_tokens(raw: &str) -> Option<(String, Option<String>, Option<String>)> {
    let rec = parse_codex_auth_json_record(raw)?;
    Some((
        rec.access_token.expose_secret().to_owned(),
        rec.account_id,
        rec.refresh_token.map(|s| s.expose_secret().to_owned()),
    ))
}

/// Non-secret summary of active ChatGPT Codex subscription authentication.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CodexAuthStatus {
    pub source: Option<String>,
    pub auth_path: Option<PathBuf>,
    pub account_id: Option<String>,
    pub expires_at_ms: Option<i64>,
    pub is_expired: bool,
    pub has_refresh_token: bool,
}

impl CodexAuthStatus {
    #[must_use]
    pub fn is_available(&self) -> bool {
        self.source.is_some()
    }

    #[must_use]
    pub fn needs_relogin(&self) -> bool {
        self.is_available() && self.is_expired && !self.has_refresh_token
    }
}

fn explicit_codex_auth_path_env() -> Option<PathBuf> {
    std::env::var(CODEX_AUTH_PATH_ENV)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

/// Inspects Codex credential sources without returning any secret token material.
#[must_use]
pub fn codex_auth_status() -> CodexAuthStatus {
    let env_token = std::env::var(CODEX_ACCESS_TOKEN_ENV).ok();
    let env_account = std::env::var(CODEX_ACCOUNT_ID_ENV).ok();
    let env_json = std::env::var(CODEX_AUTH_JSON_ENV).ok();
    let explicit_path = explicit_codex_auth_path_env();
    codex_auth_status_from(
        env_token.as_deref(),
        env_account.as_deref(),
        env_json.as_deref(),
        explicit_path.as_deref(),
        default_codex_auth_path().as_deref(),
    )
}

#[must_use]
fn codex_auth_status_from(
    env_token: Option<&str>,
    env_account: Option<&str>,
    env_json: Option<&str>,
    explicit_path: Option<&std::path::Path>,
    default_path: Option<&std::path::Path>,
) -> CodexAuthStatus {
    let now_ms = now_epoch_ms();

    if let Some(token) = env_token {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            let account_id = env_account
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| jwt_chatgpt_account_id(trimmed));
            let expires_at_ms = jwt_expiry_ms(trimmed);
            let is_expired = expires_at_ms.is_some_and(|exp| now_ms.saturating_add(60_000) >= exp);
            return CodexAuthStatus {
                source: Some(CODEX_ACCESS_TOKEN_ENV.to_owned()),
                auth_path: None,
                account_id,
                expires_at_ms,
                is_expired,
                has_refresh_token: false,
            };
        }
    }

    if let Some(raw) = env_json
        && let Some(rec) = parse_codex_auth_json_record(raw)
    {
        let is_expired = rec.is_expired(now_ms, DEFAULT_OAUTH_SKEW);
        return CodexAuthStatus {
            source: Some(CODEX_AUTH_JSON_ENV.to_owned()),
            auth_path: None,
            account_id: rec.account_id,
            expires_at_ms: (rec.expires_at_ms != i64::MAX).then_some(rec.expires_at_ms),
            is_expired,
            has_refresh_token: rec.refresh_token.is_some(),
        };
    }

    if let Some(path) = explicit_path {
        if let Some(rec) = read_codex_cli_auth_file(path) {
            let is_expired = rec.is_expired(now_ms, DEFAULT_OAUTH_SKEW);
            return CodexAuthStatus {
                source: Some(format!("{CODEX_AUTH_PATH_ENV} ({})", path.display())),
                auth_path: Some(path.to_path_buf()),
                account_id: rec.account_id,
                expires_at_ms: (rec.expires_at_ms != i64::MAX).then_some(rec.expires_at_ms),
                is_expired,
                has_refresh_token: rec.refresh_token.is_some(),
            };
        }
        return CodexAuthStatus {
            auth_path: Some(path.to_path_buf()),
            ..CodexAuthStatus::default()
        };
    }

    if let Some(path) = default_path {
        if let Some(rec) = read_codex_cli_auth_file(path) {
            let is_expired = rec.is_expired(now_ms, DEFAULT_OAUTH_SKEW);
            return CodexAuthStatus {
                source: Some(format!("file: {}", path.display())),
                auth_path: Some(path.to_path_buf()),
                account_id: rec.account_id,
                expires_at_ms: (rec.expires_at_ms != i64::MAX).then_some(rec.expires_at_ms),
                is_expired,
                has_refresh_token: rec.refresh_token.is_some(),
            };
        }
        return CodexAuthStatus {
            auth_path: Some(path.to_path_buf()),
            ..CodexAuthStatus::default()
        };
    }

    CodexAuthStatus::default()
}

/// Returns the non-secret source name of the active Codex OAuth credential, if any.
#[must_use]
pub fn codex_credential_source() -> Option<String> {
    codex_auth_status().source
}

/// Returns Codex models from `$CODEX_HOME/models_cache.json` (or `~/.codex/models_cache.json`)
/// merged with `allen-credentials`'s built-in Codex model list, ordered with flagship audit
/// models first.
#[must_use]
pub fn codex_models_from_cache_or_builtin() -> Vec<String> {
    const PRIORITY: &[&str] = &[
        "gpt-6.1-terra",
        "gpt-6.2-sol",
        "gpt-6.3-astra",
        "gpt-6.2-astra",
        "gpt-6.1-sol",
    ];
    let records = load_codex_models_cache_or_builtin();
    let mut specs: Vec<String> = Vec::with_capacity(records.len());
    for preferred in PRIORITY {
        if let Some(rec) = records
            .iter()
            .find(|r| r.id.eq_ignore_ascii_case(preferred))
        {
            let spec = rec.spec();
            if !specs.contains(&spec) {
                specs.push(spec);
            }
        }
    }
    for rec in records {
        let spec = rec.spec();
        if !specs.contains(&spec) {
            specs.push(spec);
        }
    }
    specs
}

#[must_use]
pub fn codex_model_record(model_id: &str) -> Option<CatalogModelRecord> {
    let bare = wire_model_id(model_id);
    let lower = bare.to_ascii_lowercase();
    let records = load_codex_models_cache_or_builtin();
    records
        .iter()
        .find(|r| r.id.eq_ignore_ascii_case(&lower))
        .cloned()
        .or_else(|| {
            records
                .into_iter()
                .filter(|r| lower.starts_with(&format!("{}-", r.id.to_ascii_lowercase())))
                .max_by_key(|r| r.id.len())
        })
}

/// Builds a [`ModelPolicy`] for a Codex model when `catalog` has no explicit `openai-codex/*`
/// row (for example `open_catalog()`), reading context window and output limits from
/// `allen-credentials` and optional reference token rates from any matching `openai/<slug>` entry.
#[must_use]
pub fn codex_fallback_policy(model_id: &str, catalog: &CatalogBundle) -> ModelPolicy {
    let normalized = normalize_model_alias(model_id);
    let bare = wire_model_id(&normalized);
    let record = codex_model_record(&normalized);
    let ref_entry = catalog.catalog_entry(&format!("openai/{bare}"));

    let name = record
        .as_ref()
        .map(|r| r.name.clone())
        .or_else(|| ref_entry.map(|e| e.display_name.clone()))
        .unwrap_or_else(|| normalized.clone());

    let context_window = record.as_ref().map(|r| r.context_window).unwrap_or(272_000);
    let max_output = record
        .as_ref()
        .map(|r| r.max_tokens)
        .unwrap_or(128_000)
        .max(1);
    let max_completion_tokens = max_output.min(65_536);

    let micros_to_usd = |micros: u64| micros as f64 / 1_000_000.0;
    let (input_cost, output_cost, cache_read_cost) = if let Some(entry) = ref_entry {
        let p = &entry.price_micro_usd_per_million_tokens;
        (
            Some(micros_to_usd(p.input)),
            Some(micros_to_usd(p.output)),
            Some(micros_to_usd(p.cached_input)),
        )
    } else {
        (None, None, None)
    };

    ModelPolicy {
        model_id: normalized,
        name,
        reasoning_effort: Some("medium".to_owned()),
        max_completion_tokens,
        max_output_tokens: Some(max_output),
        context_window,
        token_field: "max_completion_tokens".to_owned(),
        provider: None,
        input_cost_per_million: input_cost,
        output_cost_per_million: output_cost,
        cache_read_cost_per_million: cache_read_cost,
        attempt_timeout_seconds: 300.0,
        max_retries: 2,
        input_modalities: record
            .map(|r| r.input)
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec!["text".to_owned(), "image".to_owned()]),
    }
}

struct CodexJsonEnvCredentialProvider {
    record: Mutex<CodexAuthRecord>,
    token_url: HttpUrl,
}

impl CredentialProvider for CodexJsonEnvCredentialProvider {
    fn resolve_for<'a>(
        &'a self,
        _provider: &'a str,
        _model_id: &'a str,
    ) -> BoxFuture<'a, Result<ResolvedAuth, ProviderError>> {
        Box::pin(async move {
            let current = self
                .record
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let active = if current.is_expired(now_epoch_ms(), DEFAULT_OAUTH_SKEW)
                && current.refresh_token.is_some()
            {
                let refreshed = refresh_codex_token(&self.token_url, &current).await?;
                *self.record.lock().unwrap_or_else(|e| e.into_inner()) = refreshed.clone();
                refreshed
            } else {
                current
            };
            Ok(codex_resolved_auth(
                active.access_token,
                active.account_id.as_deref(),
            ))
        })
    }
}

fn collect_record_secrets(rec: &CodexAuthRecord, out: &mut Vec<String>) {
    let acc = rec.access_token.expose_secret().trim();
    if !acc.is_empty() && !out.iter().any(|s| s == acc) {
        out.push(acc.to_owned());
    }
    if let Some(ref rt) = rec.refresh_token {
        let s = rt.expose_secret().trim();
        if !s.is_empty() && !out.iter().any(|x| x == s) {
            out.push(s.to_owned());
        }
    }
    if let Some(ref idt) = rec.id_token {
        let s = idt.expose_secret().trim();
        if !s.is_empty() && !out.iter().any(|x| x == s) {
            out.push(s.to_owned());
        }
    }
}

fn build_codex_credential_provider_with_token_url(
    require_api_key: bool,
    token_url_override: Option<HttpUrl>,
) -> Result<(Arc<dyn CredentialProvider>, Vec<String>), String> {
    let env_token = std::env::var(CODEX_ACCESS_TOKEN_ENV).ok();
    let env_json = std::env::var(CODEX_AUTH_JSON_ENV).ok();
    let explicit_path = explicit_codex_auth_path_env();
    build_codex_credential_provider_from(
        env_token.as_deref(),
        env_json.as_deref(),
        explicit_path,
        default_codex_auth_path(),
        require_api_key,
        token_url_override,
    )
}

fn build_codex_credential_provider_from(
    env_token: Option<&str>,
    env_json: Option<&str>,
    explicit_path: Option<PathBuf>,
    default_path: Option<PathBuf>,
    require_api_key: bool,
    token_url_override: Option<HttpUrl>,
) -> Result<(Arc<dyn CredentialProvider>, Vec<String>), String> {
    let mut secrets = Vec::new();
    if let Some(token) = env_token {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            let _ = SecretString::try_new(trimmed.to_owned())
                .map_err(|e| format!("invalid {CODEX_ACCESS_TOKEN_ENV}: {e}"))?;
            secrets.push(trimmed.to_owned());
            let mut layered = LayeredCredentialProvider::new();
            if let Some(url) = token_url_override {
                layered = layered.with_codex_token_url(url);
            }
            return Ok((Arc::new(layered), secrets));
        }
    }

    if let Some(raw_json) = env_json
        && !raw_json.trim().is_empty()
    {
        let Some(record) = parse_codex_auth_json_record(raw_json) else {
            return Err(format!(
                "{CODEX_AUTH_JSON_ENV} is set but does not contain a valid tokens.access_token"
            ));
        };
        collect_record_secrets(&record, &mut secrets);
        let token_url = match token_url_override {
            Some(u) => u,
            None => HttpUrl::try_new(CODEX_OAUTH_TOKEN_URL)
                .map_err(|e| format!("invalid Codex OAuth token URL: {e}"))?,
        };
        return Ok((
            Arc::new(CodexJsonEnvCredentialProvider {
                record: Mutex::new(record),
                token_url,
            }),
            secrets,
        ));
    }

    let auth_path = explicit_path.clone().or(default_path);
    if let Some(ref path) = auth_path
        && let Some(rec) = read_codex_cli_auth_file(path)
    {
        collect_record_secrets(&rec, &mut secrets);
        let mut layered = if let Some(p) = explicit_path {
            LayeredCredentialProvider::new().with_codex_auth_file(p)
        } else {
            LayeredCredentialProvider::new().with_default_codex_auth()
        };
        if let Some(url) = token_url_override {
            layered = layered.with_codex_token_url(url);
        }
        return Ok((Arc::new(layered), secrets));
    }

    if !require_api_key {
        let secret = SecretString::try_new("local-no-key".to_owned())
            .map_err(|e| format!("invalid placeholder key: {e}"))?;
        return Ok((Arc::new(StaticKeyProvider::new(secret)), secrets));
    }

    Err(
        "no OpenAI Codex credentials found: set OPENAI_CODEX_ACCESS_TOKEN, CODEX_AUTH_JSON, or sign in with Codex CLI (~/.codex/auth.json)".to_owned(),
    )
}

#[must_use]
pub fn resolve_codex_catalog_entry<'a>(
    catalog: &'a CatalogBundle,
    model_id_or_alias: &str,
) -> Option<&'a CatalogModelEntry> {
    let lower = model_id_or_alias.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let normalized = if let Some(rest) = lower.strip_prefix(OPENAI_CODEX_ALIAS_PREFIX) {
        format!("{OPENAI_CODEX_PREFIX}{rest}")
    } else {
        lower.clone()
    };
    if let Some(&idx) = catalog.by_id.get(&normalized) {
        return Some(&catalog.catalog.models[idx]);
    }
    if let Some(&idx) = catalog.by_alias.get(&lower) {
        return Some(&catalog.catalog.models[idx]);
    }
    let bare = normalized
        .strip_prefix(OPENAI_CODEX_PREFIX)
        .or_else(|| normalized.strip_prefix("openai/"))
        .unwrap_or(normalized.as_str());
    let bare_wire = format!("{OPENAI_CODEX_PREFIX}{bare}");
    let mut best: Option<(usize, usize)> = None;
    for (idx, entry) in catalog.catalog.models.iter().enumerate() {
        if !entry.id.starts_with(OPENAI_CODEX_PREFIX) {
            continue;
        }
        let entry_id = entry.id.to_ascii_lowercase();
        if entry_id == bare_wire {
            return Some(entry);
        }
        if bare_wire.starts_with(&format!("{entry_id}-")) {
            let len = entry_id.len();
            if best.is_none_or(|(_, best_len)| len > best_len) {
                best = Some((idx, len));
            }
        }
    }
    best.map(|(idx, _)| &catalog.catalog.models[idx])
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CodexAuthExtension;

impl CodexAuthExtension {
    fn config_models(
        config: &Config,
        route: Option<&str>,
        profile: &dyn AuditProfile,
    ) -> Vec<String> {
        let map = match route {
            Some(r) => config.models_of_for_profile(r, profile),
            None => config.models_for_profile(profile),
        };
        map.into_values().collect()
    }
}

impl ProviderAuthExtension for CodexAuthExtension {
    fn handles_model(&self, model_id: &str) -> bool {
        is_openai_codex_model(model_id)
    }

    fn normalize_model_alias(&self, model_id: &str) -> String {
        normalize_model_alias(model_id)
    }

    fn wire_model_id<'a>(&self, model_id: &'a str) -> &'a str {
        wire_model_id(model_id)
    }

    fn wire_protocol(&self, model_id: &str) -> Option<WireProtocol> {
        is_openai_codex_model(model_id).then_some(WireProtocol::OpenAiCodexResponses)
    }

    fn default_base_url(&self, model_id: &str) -> Option<&'static str> {
        is_openai_codex_model(model_id).then_some(OPENAI_CODEX_BASE_URL)
    }

    fn resolve_catalog_entry<'a>(
        &self,
        catalog: &'a CatalogBundle,
        model_id_or_alias: &str,
    ) -> Option<&'a CatalogModelEntry> {
        resolve_codex_catalog_entry(catalog, model_id_or_alias)
    }

    fn requires_standard_api_key(
        &self,
        config: &Config,
        route: Option<&str>,
        profile: &dyn AuditProfile,
    ) -> bool {
        Self::config_models(config, route, profile)
            .into_iter()
            .any(|m| !is_openai_codex_model(&m))
    }

    fn uses_custom_credential_route(
        &self,
        config: &Config,
        route: Option<&str>,
        profile: &dyn AuditProfile,
    ) -> bool {
        Self::config_models(config, route, profile)
            .into_iter()
            .any(|m| is_openai_codex_model(&m))
    }

    fn credential_source(&self, _config: &Config) -> Option<String> {
        codex_credential_source()
    }

    fn missing_credential_message(&self) -> &'static str {
        "no OpenAI Codex credentials found: set OPENAI_CODEX_ACCESS_TOKEN, CODEX_AUTH_JSON, or sign in with Codex CLI (~/.codex/auth.json)"
    }

    fn settings_key_hint(&self) -> &'static str {
        "not found: set OPENAI_CODEX_ACCESS_TOKEN or sign in with Codex CLI (~/.codex/auth.json)"
    }

    fn doctor_authenticated_detail(&self, source: &str) -> String {
        format!("Codex OAuth found in {source} (the value is not shown)")
    }

    fn doctor_unauthenticated_detail(&self) -> &'static str {
        "not set (OPENAI_CODEX_ACCESS_TOKEN, CODEX_AUTH_JSON, or ~/.codex/auth.json)"
    }

    fn doctor_unauthenticated_hint(&self) -> &'static str {
        "run `codex login` or export OPENAI_CODEX_ACCESS_TOKEN=<token>"
    }

    fn validate_provider_config(
        &self,
        config: &Config,
        profile: &dyn AuditProfile,
    ) -> Result<(), String> {
        if config.provider.us_residency
            && Self::config_models(config, None, profile)
                .into_iter()
                .any(|m| is_openai_codex_model(&m))
        {
            return Err(
                "openai-codex models cannot be used when provider.us_residency is enabled"
                    .to_owned(),
            );
        }
        Ok(())
    }

    fn validate_model_policy(
        &self,
        model_id: &str,
        enforce_us_residency: bool,
    ) -> Result<(), String> {
        if is_openai_codex_model(model_id) && enforce_us_residency {
            return Err("openai-codex cannot be used when US residency is enforced".to_owned());
        }
        Ok(())
    }

    fn build_upstream(
        &self,
        config: &Config,
        policies: &BTreeMap<String, ModelPolicy>,
        profile: &dyn AuditProfile,
    ) -> Result<Option<CustomUpstreamBundle>, String> {
        let needs_codex = policies.keys().any(|m| is_openai_codex_model(m))
            || Self::config_models(config, None, profile)
                .into_iter()
                .any(|m| is_openai_codex_model(&m));
        if !needs_codex {
            return Ok(None);
        }
        let codex_url_str = if config.provider.custom_base_url {
            config.provider.base_url.trim()
        } else {
            OPENAI_CODEX_BASE_URL
        };
        let codex_base_url =
            HttpUrl::try_new(codex_url_str).map_err(|e| format!("invalid Codex base URL: {e}"))?;
        let (codex_creds, codex_secrets) =
            build_codex_credential_provider_with_token_url(config.provider.require_api_key, None)?;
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
        let codex_http =
            MultiProtocolHttpProvider::new("openai-codex", codex_base_url, codex_creds)
                .with_timeouts(timeouts);
        Ok(Some((Arc::new(codex_http), codex_secrets)))
    }

    fn prepare_request(
        &self,
        model_id: &str,
        request: &mut CompletionRequest,
        enforce_us_residency: bool,
    ) -> Result<(), String> {
        if enforce_us_residency {
            return Err("openai-codex cannot be used when US residency is enforced".to_owned());
        }
        request.protocol = WireProtocol::OpenAiCodexResponses;
        request.model_id = wire_model_id(model_id).to_owned();
        request.policy = ProviderPolicy::default();
        Ok(())
    }

    fn fallback_cost_estimate_micro_usd(
        &self,
        model_id: &str,
        input_tokens: u64,
        output_tokens: u64,
        cache_read_tokens: u64,
    ) -> Option<u64> {
        if !is_openai_codex_model(model_id) {
            return None;
        }
        let policy = generic_policy(model_id);
        policy
            .cost_estimate_micro_usd(input_tokens, output_tokens, cache_read_tokens)
            .map(|c| c.as_micros())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::open_catalog;
    use allen_credentials::codex::persist_codex_cli_auth_file;
    use base64::Engine as _;
    use serde_json::json;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn make_jwt(payload: Value) -> String {
        let h = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#);
        let p = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&payload).unwrap());
        format!("{h}.{p}.sig")
    }

    #[test]
    fn alias_normalization_wire_id_and_fallback_policy_work() {
        assert!(is_openai_codex_model("openai-codex/gpt-6.1-terra"));
        assert!(is_openai_codex_model("codex/gpt-6.1-terra"));
        assert!(!is_openai_codex_model("openai/gpt-6.1-terra"));
        assert_eq!(
            normalize_model_alias("codex/gpt-6.1-terra"),
            "openai-codex/gpt-6.1-terra"
        );
        assert_eq!(wire_model_id("openai-codex/gpt-6.2-sol"), "gpt-6.2-sol");
        assert_eq!(wire_model_id("codex/gpt-6.1-terra"), "gpt-6.1-terra");

        let models = codex_models_from_cache_or_builtin();
        assert!(!models.is_empty());
        assert!(models.iter().all(|m| m.starts_with(OPENAI_CODEX_PREFIX)));

        let pol = codex_fallback_policy("codex/gpt-6.1-terra", open_catalog());
        assert_eq!(pol.model_id, "openai-codex/gpt-6.1-terra");
        assert_eq!(pol.input_cost_per_million, Some(1.10));
        assert_eq!(pol.output_cost_per_million, Some(5.50));
        assert_eq!(pol.cache_read_cost_per_million, Some(0.055));
        assert!(pol.provider.is_none());
    }

    #[test]
    fn codex_auth_status_respects_explicit_path_and_never_exposes_tokens() {
        let dir = TempDir::new().unwrap();
        let auth_file = dir.path().join("auth.json");
        let jwt = make_jwt(json!({
            "exp": 4_102_444_800i64,
            "https://api.openai.com/auth": { "chatgpt_account_id": "acct-unit-1" }
        }));
        let rec = CodexAuthRecord {
            access_token: SecretString::try_new(jwt.clone()).unwrap(),
            refresh_token: Some(SecretString::try_new("rt-unit-secret").unwrap()),
            id_token: None,
            account_id: Some("acct-unit-1".to_owned()),
            expires_at_ms: 4_102_444_800_000,
        };
        persist_codex_cli_auth_file(&auth_file, &rec).unwrap();

        let status = codex_auth_status_from(None, None, None, Some(&auth_file), Some(&auth_file));
        assert!(status.is_available());
        assert!(!status.is_expired);
        assert!(status.has_refresh_token);
        assert_eq!(status.account_id.as_deref(), Some("acct-unit-1"));
        let dbg = format!("{status:?}");
        assert!(!dbg.contains(&jwt));
        assert!(!dbg.contains("rt-unit-secret"));

        let missing_path = dir.path().join("missing-auth.json");
        let missing =
            codex_auth_status_from(None, None, None, Some(&missing_path), Some(&auth_file));
        assert!(!missing.is_available());
        assert!(missing.source.is_none());
    }

    #[tokio::test]
    async fn codex_file_refreshes_expired_token_via_allen_credentials() {
        let dir = TempDir::new().unwrap();
        let auth_file = dir.path().join("auth.json");

        let old_jwt = make_jwt(json!({
            "exp": 1_000_000_000i64,
            "https://api.openai.com/auth": { "chatgpt_account_id": "acct-old" }
        }));
        let new_jwt = make_jwt(json!({
            "exp": 4_102_444_800i64,
            "https://api.openai.com/auth": { "chatgpt_account_id": "acct-refreshed" }
        }));
        let rec = CodexAuthRecord {
            access_token: SecretString::try_new(old_jwt).unwrap(),
            refresh_token: Some(SecretString::try_new("rt-refresh-1").unwrap()),
            id_token: None,
            account_id: Some("acct-old".to_owned()),
            expires_at_ms: 1_000_000_000_000,
        };
        persist_codex_cli_auth_file(&auth_file, &rec).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let new_jwt_srv = new_jwt.clone();
        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let body = json!({
                    "access_token": new_jwt_srv,
                    "refresh_token": "rt-refresh-2",
                    "expires_in": 3600
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let token_url = HttpUrl::try_new(format!("http://{addr}/oauth/token")).unwrap();
        let (provider, secrets) = build_codex_credential_provider_from(
            None,
            None,
            Some(auth_file.clone()),
            None,
            true,
            Some(token_url),
        )
        .unwrap();
        assert!(!secrets.is_empty());

        let resolved = provider
            .resolve_for("openai-codex", "gpt-6.1-terra")
            .await
            .expect("refresh succeeds");
        server.abort();

        assert_eq!(resolved.bearer_or_api_key.expose_secret(), &new_jwt);
        assert!(resolved.extra_headers.iter().any(|h| {
            h.name().eq_ignore_ascii_case("chatgpt-account-id") && h.value() == "acct-refreshed"
        }));
        let persisted = read_codex_cli_auth_file(&auth_file).unwrap();
        assert_eq!(persisted.access_token.expose_secret(), &new_jwt);
        assert_eq!(
            persisted
                .refresh_token
                .as_ref()
                .map(SecretString::expose_secret),
            Some("rt-refresh-2")
        );
    }
}
