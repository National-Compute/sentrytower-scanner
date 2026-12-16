//! Configuration loader: defaults -> TOML file (`--config` / `SENTRYTOWER_CONFIG` / profile / `~/.config/sentrytower/config.toml`)
//! -> `SENTRYTOWER_*` environment variables -> CLI overrides.

use crate::budget::{
    DEFAULT_WALL_CLOCK_SECONDS, STANDARD_COST_MICRO_USD, TokenPlan, micros_to_usd,
    parse_usd_to_micros, plan_tokens, unpriced_models, worst_call_micro_usd,
};
use crate::domain::CatalogBundle;
use crate::policies::{
    ModelPolicy, default_model, is_openai_direct_host, is_openrouter_host, normalize_model_alias,
    normalize_thinking_override, resolve_policies_with,
};
use crate::profile::{AuditProfile, ProviderAuthExtension};
use crate::router::LARGE_REPO_FILES;
use crate::strategy::OpenProfile;
use regex::Regex;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use url::Url;

pub const AGENT_ROLE: &str = "agent";
pub const OPEN_ROLES: &[&str] = &[AGENT_ROLE];

pub const DEFAULT_BASE_URL: &str = "https://us.api.openai.com/v1";
pub const OPENROUTER_BASE_URL: &str = "https://openrouter.ai/api/v1";
pub const DEFAULT_KEY_VARIABLES: &[&str] = &[
    "SENTRYTOWER_API_KEY",
    "OPENAI_API_KEY",
    "OPENROUTER_API_KEY",
];
pub const DEFAULT_PARALLEL_REQUESTS: usize = 4;
pub const PROJECT_URL: &str = "https://github.com/National-Compute/sentrytower-scanner";
pub const CONFIG_VARIABLE: &str = "SENTRYTOWER_CONFIG";
pub const PROFILE_VARIABLE: &str = "SENTRYTOWER_PROFILE";

const SECRET_KEYS: &[&str] = &[
    "api_key",
    "apikey",
    "api-key",
    "key",
    "token",
    "access_token",
    "secret",
    "client_secret",
    "password",
    "authorization",
    "bearer",
];
const AGENT_COLOR_NAMES: &[&str] = &["cobalt", "moss", "coral", "plum", "sand"];
const SEVERITY_NAMES: &[&str] = &["critical", "high", "medium", "low"];

static SECRET_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(authorization|proxy-authorization|cookie)$|api[-_]?key|token|secret|auth|passw|credential|session")
        .expect("valid regex")
});
static PROFILE_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,39}$").expect("valid regex"));
static VAR_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$").expect("valid regex"));

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ConfigError(pub String);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum WireProtocolMode {
    #[default]
    #[value(name = "auto")]
    Auto,
    #[value(name = "openai_completions")]
    OpenAiCompletions,
    #[value(name = "openai_responses")]
    OpenAiResponses,
}

impl WireProtocolMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::OpenAiCompletions => "openai_completions",
            Self::OpenAiResponses => "openai_responses",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "openai_completions" => Ok(Self::OpenAiCompletions),
            "openai_responses" => Ok(Self::OpenAiResponses),
            other => Err(format!(
                "wire_protocol must be auto, openai_completions, or openai_responses (got {other:?})"
            )),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProviderConfig {
    pub base_url: String,
    pub custom_base_url: bool,
    pub wire_protocol: WireProtocolMode,
    pub api_key_env: Vec<String>,
    pub require_api_key: bool,
    pub max_parallel_requests: usize,
    pub headers: BTreeMap<String, String>,
    pub keychain: bool,
    pub us_residency: bool,
}

impl Default for ProviderConfig {
    fn default() -> Self {
        let mut headers = BTreeMap::new();
        headers.insert("X-Title".to_owned(), "SentryTower".to_owned());
        headers.insert("HTTP-Referer".to_owned(), PROJECT_URL.to_owned());
        Self {
            base_url: DEFAULT_BASE_URL.to_owned(),
            custom_base_url: false,
            wire_protocol: WireProtocolMode::Auto,
            api_key_env: DEFAULT_KEY_VARIABLES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            require_api_key: true,
            max_parallel_requests: DEFAULT_PARALLEL_REQUESTS,
            headers,
            keychain: false,
            us_residency: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct UiConfig {
    pub agent_name: String,
    pub agent_color: String,
    pub theme: String,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            agent_name: "Juno".to_owned(),
            agent_color: "sand".to_owned(),
            theme: "auto".to_owned(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct BudgetConfig {
    pub max_tokens: Option<u64>,
    pub wall_clock_seconds: u64,
    /// `None` = unset (default $2 when models are priced), `Some(0)` = explicitly uncapped, `Some(n)` = exact `MicroUsd` cap.
    pub max_cost_micro_usd: Option<u64>,
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            max_tokens: None,
            wall_clock_seconds: DEFAULT_WALL_CLOCK_SECONDS,
            max_cost_micro_usd: None,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ToolsConfig {
    pub rg: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub default_model: String,
    pub default_model_explicit: bool,
    pub role_overrides: BTreeMap<String, String>,
    pub thinking_override: Option<Option<String>>,
    pub provider: ProviderConfig,
    pub budget: BudgetConfig,
    pub tools: ToolsConfig,
    pub large_repo_files: usize,
    pub force_route: Option<String>,
    pub policy_tables: BTreeMap<String, toml::Table>,
    pub extra_toml: BTreeMap<String, toml::Value>,
    pub state_dir: Option<String>,
    pub out_dir: Option<String>,
    pub fail_on: Option<String>,
    pub open_report: bool,
    pub ui: UiConfig,
    pub sources: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            default_model: default_model().to_owned(),
            default_model_explicit: false,
            role_overrides: BTreeMap::new(),
            thinking_override: None,
            provider: ProviderConfig::default(),
            budget: BudgetConfig::default(),
            tools: ToolsConfig::default(),
            large_repo_files: LARGE_REPO_FILES,
            force_route: None,
            policy_tables: BTreeMap::new(),
            extra_toml: BTreeMap::new(),
            state_dir: None,
            out_dir: None,
            fail_on: None,
            open_report: true,
            ui: UiConfig::default(),
            sources: vec!["defaults".to_owned()],
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ConfigOverrides {
    pub config_path: Option<PathBuf>,
    pub profile: Option<String>,
    pub model: Option<String>,
    pub agent_model: Option<String>,
    /// Additional `(flag_name, roles, model_id)` CLI role-batch overrides supplied by an `AuditProfile`.
    pub extra_role_batches: Vec<(String, Vec<String>, String)>,
    pub thinking: Option<String>,
    pub max_tokens: Option<u64>,
    pub wall_clock_seconds: Option<u64>,
    pub max_cost_micro_usd: Option<u64>,
    pub base_url: Option<String>,
    pub wire_protocol: Option<WireProtocolMode>,
    pub force_route: Option<String>,
}

impl Config {
    pub fn model_for_profile(&self, role: &str, profile: &dyn AuditProfile) -> String {
        if let Some(model) = self.role_overrides.get(role) {
            return model.clone();
        }
        if self.default_model_explicit {
            return self.default_model.clone();
        }
        profile
            .default_role_model(role)
            .unwrap_or_else(|| self.default_model.clone())
    }

    pub fn model_for(&self, role: &str) -> String {
        self.model_for_profile(role, &OpenProfile)
    }

    pub fn models_for_profile(&self, profile: &dyn AuditProfile) -> BTreeMap<String, String> {
        profile
            .accepted_roles()
            .iter()
            .map(|r| ((*r).to_owned(), self.model_for_profile(r, profile)))
            .collect()
    }

    pub fn models(&self) -> BTreeMap<String, String> {
        self.models_for_profile(&OpenProfile)
    }

    pub fn single_model_for_profile(&self, profile: &dyn AuditProfile) -> bool {
        let mut distinct: Vec<String> = self.models_for_profile(profile).into_values().collect();
        distinct.sort();
        distinct.dedup();
        distinct.len() == 1
    }

    pub fn single_model(&self) -> bool {
        self.single_model_for_profile(&OpenProfile)
    }

    pub fn models_of_for_profile(
        &self,
        route: &str,
        profile: &dyn AuditProfile,
    ) -> BTreeMap<String, String> {
        profile
            .roles_for_route(route)
            .iter()
            .map(|r| ((*r).to_owned(), self.model_for_profile(r, profile)))
            .collect()
    }

    pub fn models_of(&self, route: &str) -> BTreeMap<String, String> {
        self.models_of_for_profile(route, &OpenProfile)
    }

    pub fn policies_in(
        &self,
        models: Option<&[String]>,
        catalog: &CatalogBundle,
        auth: Option<&dyn ProviderAuthExtension>,
        profile: &dyn AuditProfile,
    ) -> Result<BTreeMap<String, ModelPolicy>, ConfigError> {
        let list: Vec<String> = match models {
            Some(m) => m.to_vec(),
            None => self.models_for_profile(profile).into_values().collect(),
        };
        let mut resolved = resolve_policies_with(&list, &self.policy_tables, catalog, auth)
            .map_err(ConfigError)?;
        if let Some(ref effort_override) = self.thinking_override {
            for policy in resolved.values_mut() {
                policy.reasoning_effort = effort_override.clone();
                policy.validate().map_err(ConfigError)?;
            }
        }
        Ok(resolved)
    }

    pub fn policies_for_profile(
        &self,
        models: Option<&[String]>,
        profile: &dyn AuditProfile,
    ) -> Result<BTreeMap<String, ModelPolicy>, ConfigError> {
        self.policies_in(models, profile.catalog(), profile.auth_extension(), profile)
    }

    pub fn policies(
        &self,
        models: Option<&[String]>,
    ) -> Result<BTreeMap<String, ModelPolicy>, ConfigError> {
        self.policies_for_profile(models, &OpenProfile)
    }

    pub fn effective_base_url_for_profile(
        &self,
        model_id: &str,
        profile: &dyn AuditProfile,
    ) -> &str {
        if !self.provider.custom_base_url
            && let Some(ext) = profile.auth_extension()
            && let Some(url) = ext.default_base_url(model_id)
        {
            return url;
        }
        &self.provider.base_url
    }

    pub fn effective_base_url_for(&self, model_id: &str) -> &str {
        self.effective_base_url_for_profile(model_id, &OpenProfile)
    }

    pub fn validate_provider_invariants_for_profile(
        &self,
        profile: &dyn AuditProfile,
    ) -> Result<(), ConfigError> {
        if let Some(ext) = profile.auth_extension() {
            ext.validate_provider_config(self, profile)
                .map_err(ConfigError)?;
        }
        Ok(())
    }

    pub fn validate_provider_invariants(&self) -> Result<(), ConfigError> {
        self.validate_provider_invariants_for_profile(&OpenProfile)
    }

    pub fn cost_cap_micro_usd_for_profile(
        &self,
        route: &str,
        profile: &dyn AuditProfile,
    ) -> Option<u64> {
        if let Some(explicit) = self.budget.max_cost_micro_usd {
            return (explicit > 0).then_some(explicit);
        }
        let models: Vec<String> = self
            .models_of_for_profile(route, profile)
            .into_values()
            .collect();
        let Ok(policies) = self.policies_for_profile(Some(&models), profile) else {
            return None;
        };
        let refs: Vec<&ModelPolicy> = policies.values().collect();
        if !unpriced_models(&refs, route).is_empty() {
            return None;
        }
        Some(STANDARD_COST_MICRO_USD)
    }

    pub fn cost_cap_micro_usd(&self, route: &str) -> Option<u64> {
        self.cost_cap_micro_usd_for_profile(route, &OpenProfile)
    }

    pub fn check_cost_cap_for_profile(
        &self,
        route: &str,
        profile: &dyn AuditProfile,
    ) -> Result<(), ConfigError> {
        let models: Vec<String> = self
            .models_of_for_profile(route, profile)
            .into_values()
            .collect();
        let policies = self.policies_for_profile(Some(&models), profile)?;
        let refs: Vec<&ModelPolicy> = policies.values().collect();
        if let Some(explicit) = self.budget.max_cost_micro_usd
            && explicit > 0
        {
            let missing = unpriced_models(&refs, route);
            if !missing.is_empty() {
                return Err(ConfigError(format!(
                    "the cost cap of ${:.2} needs the prices of {}: add input_cost_per_million and output_cost_per_million to its [policies.{:?}] table, or remove the cap (--max-cost-usd 0)",
                    micros_to_usd(explicit),
                    missing[0],
                    missing[0]
                )));
            }
        }
        let cap = self.cost_cap_micro_usd_for_profile(route, profile);
        if let (Some(cap_micros), Some((policy, worst_micros))) = (cap, worst_call_micro_usd(&refs))
            && cap_micros <= worst_micros
        {
            let needed = ((micros_to_usd(worst_micros) * 100.0).floor() / 100.0) + 0.01;
            return Err(ConfigError(format!(
                "the cost cap of ${:.2} cannot pay for one model call: a call of {} can cost up to ${:.4}; give a cap of at least ${:.2} (--max-cost-usd)",
                micros_to_usd(cap_micros),
                policy.model_id,
                micros_to_usd(worst_micros),
                needed
            )));
        }
        Ok(())
    }

    pub fn check_cost_cap(&self, route: &str) -> Result<(), ConfigError> {
        self.check_cost_cap_for_profile(route, &OpenProfile)
    }

    pub fn token_plan_for_profile(&self, route: &str, profile: &dyn AuditProfile) -> TokenPlan {
        let models: Vec<String> = self
            .models_of_for_profile(route, profile)
            .into_values()
            .collect();
        let policies = self
            .policies_for_profile(Some(&models), profile)
            .unwrap_or_default();
        let refs: Vec<&ModelPolicy> = policies.values().collect();
        plan_tokens(
            self.budget.max_tokens,
            self.cost_cap_micro_usd_for_profile(route, profile),
            &refs,
            route,
        )
    }

    pub fn token_plan(&self, route: &str) -> TokenPlan {
        self.token_plan_for_profile(route, &OpenProfile)
    }

    pub fn api_key(&self) -> (Option<String>, Option<String>) {
        let host = Url::parse(self.provider.base_url.trim())
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned));
        let default_order = self.provider.api_key_env == DEFAULT_KEY_VARIABLES;
        let ordered_vars: Vec<&str> =
            if default_order && host.as_deref().is_some_and(is_openrouter_host) {
                vec!["SENTRYTOWER_API_KEY", "OPENROUTER_API_KEY"]
            } else if default_order && host.as_deref().is_some_and(is_openai_direct_host) {
                vec!["SENTRYTOWER_API_KEY", "OPENAI_API_KEY"]
            } else {
                self.provider
                    .api_key_env
                    .iter()
                    .map(String::as_str)
                    .collect()
            };
        for name in ordered_vars {
            if let Ok(val) = std::env::var(name)
                && !val.trim().is_empty()
            {
                return (Some(val.trim().to_owned()), Some(name.to_owned()));
            }
        }
        #[cfg(feature = "tui")]
        {
            if let Some((secret, source)) =
                crate::credentials::read_stored_api_key(self.provider.keychain)
            {
                return (Some(secret), Some(source));
            }
        }
        (None, None)
    }

    pub fn record_with_profile(&self, profile: &dyn AuditProfile) -> Value {
        let policies = self.policies_for_profile(None, profile).unwrap_or_default();
        let pol_map: serde_json::Map<String, Value> = policies
            .iter()
            .map(|(k, v)| (k.clone(), v.record()))
            .collect();
        json!({
            "models": self.models_for_profile(profile),
            "single_model": self.single_model_for_profile(profile),
            "provider": {
                "base_url": self.provider.base_url,
                "wire_protocol": self.provider.wire_protocol.as_str(),
                "api_key_env": self.provider.api_key_env,
                "max_parallel_requests": self.provider.max_parallel_requests,
            },
            "budget": {
                "max_tokens": self.budget.max_tokens,
                "wall_clock_seconds": self.budget.wall_clock_seconds,
                "max_cost_usd": self.budget.max_cost_micro_usd.map(micros_to_usd),
                "max_cost_micro_usd": self.budget.max_cost_micro_usd,
            },
            "router": {"large_repo_files": self.large_repo_files},
            "agent": {"name": self.ui.agent_name, "color": self.ui.agent_color},
            "policies": Value::Object(pol_map),
            "sources": self.sources,
        })
    }

    pub fn record(&self) -> Value {
        self.record_with_profile(&OpenProfile)
    }
}

pub fn config_home() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("sentrytower");
    }
    let home = std::env::var("HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".config").join("sentrytower")
}

pub fn user_config_path(profile: Option<&str>) -> Result<PathBuf, ConfigError> {
    match profile {
        None => Ok(config_home().join("config.toml")),
        Some(name) => {
            if !PROFILE_NAME_RE.is_match(name) {
                return Err(ConfigError(
                    "a profile name has letters, digits, '.', '_' and '-' (at most 40)".to_owned(),
                ));
            }
            Ok(config_home().join("profiles").join(format!("{name}.toml")))
        }
    }
}

fn validate_model_id_with(
    value: &str,
    name: &str,
    auth: Option<&dyn ProviderAuthExtension>,
) -> Result<String, ConfigError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err(ConfigError(format!(
            "{name} must be a model ID without spaces"
        )));
    }
    let normalized = normalize_model_alias(trimmed, auth);
    if let Some(ext) = auth
        && ext.handles_model(&normalized)
        && ext.wire_model_id(&normalized).is_empty()
    {
        return Err(ConfigError(format!(
            "{name} must include a model name after prefix"
        )));
    }
    Ok(normalized)
}

fn validate_base_url(raw: &str, name: &str) -> Result<String, ConfigError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err(ConfigError(format!(
            "{name} must be an http or https URL with a host"
        )));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|_| ConfigError(format!("{name} must be an http or https URL")))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(ConfigError(format!(
            "{name} must be an http or https URL with a host"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConfigError(format!(
            "{name} must not hold a user or a password; set the key in the environment"
        )));
    }
    Ok(trimmed.to_owned())
}

fn is_custom_base_url(validated: &str) -> bool {
    let Ok(parsed) = Url::parse(validated) else {
        return true;
    };
    if parsed.scheme() != "https" || parsed.port().is_some() {
        return true;
    }
    let Some(host) = parsed.host_str() else {
        return true;
    };
    !((is_openai_direct_host(host) && parsed.path() == "/v1")
        || (is_openrouter_host(host) && parsed.path() == "/api/v1"))
}

pub fn check_no_secrets_in_table(table: &toml::Table, where_path: &str) -> Result<(), ConfigError> {
    for (k, v) in table {
        if SECRET_KEYS.contains(&k.to_ascii_lowercase().as_str()) {
            return Err(ConfigError(format!(
                "{where_path}.{k}: a configuration file must not hold a key; set SENTRYTOWER_API_KEY in the environment"
            )));
        }
        if let Some(sub) = v.as_table() {
            check_no_secrets_in_table(sub, &format!("{where_path}.{k}"))?;
        }
    }
    Ok(())
}

pub fn apply_toml_with_profile(
    config: &mut Config,
    doc: &toml::Table,
    source: &str,
    profile: &dyn AuditProfile,
) -> Result<(), ConfigError> {
    const BASE_TOP_KEYS: &[&str] = &[
        "models", "provider", "budget", "router", "tools", "policies", "run", "ui",
    ];
    let extra_sections = profile.extra_toml_sections();
    for k in doc.keys() {
        if !BASE_TOP_KEYS.contains(&k.as_str()) && !extra_sections.contains(&k.as_str()) {
            return Err(ConfigError(format!("unknown table {k:?} in {source}")));
        }
    }
    check_no_secrets_in_table(doc, "config")?;
    let auth = profile.auth_extension();

    if let Some(models) = doc.get("models") {
        let tbl = models
            .as_table()
            .ok_or_else(|| ConfigError("[models] must be a table".to_owned()))?;
        let roles = profile.accepted_roles();
        for (k, v) in tbl {
            let s = v
                .as_str()
                .ok_or_else(|| ConfigError(format!("models.{k} must be a string")))?;
            if k == "default" {
                config.default_model = validate_model_id_with(s, "models.default", auth)?;
                config.default_model_explicit = true;
            } else if roles.contains(&k.as_str()) {
                config.role_overrides.insert(
                    k.clone(),
                    validate_model_id_with(s, &format!("models.{k}"), auth)?,
                );
            } else {
                return Err(ConfigError(format!("unknown role {k:?} in [models]")));
            }
        }
    }

    if let Some(provider) = doc.get("provider") {
        let tbl = provider
            .as_table()
            .ok_or_else(|| ConfigError("[provider] must be a table".to_owned()))?;
        for (k, v) in tbl {
            match k.as_str() {
                "base_url" => {
                    let s = v.as_str().ok_or_else(|| {
                        ConfigError("provider.base_url must be a string".to_owned())
                    })?;
                    config.provider.base_url = validate_base_url(s, "provider.base_url")?;
                    config.provider.custom_base_url = is_custom_base_url(&config.provider.base_url);
                }
                "wire_protocol" => {
                    let s = v.as_str().ok_or_else(|| {
                        ConfigError("provider.wire_protocol must be a string".to_owned())
                    })?;
                    config.provider.wire_protocol =
                        WireProtocolMode::parse(s).map_err(ConfigError)?;
                }
                "api_key_env" => {
                    let mut names = Vec::new();
                    if let Some(s) = v.as_str() {
                        names.push(s.trim().to_owned());
                    } else if let Some(arr) = v.as_array() {
                        for item in arr {
                            let s = item.as_str().ok_or_else(|| {
                                ConfigError(
                                    "provider.api_key_env must name environment variables"
                                        .to_owned(),
                                )
                            })?;
                            names.push(s.trim().to_owned());
                        }
                    } else {
                        return Err(ConfigError(
                            "provider.api_key_env must name one or more environment variables"
                                .to_owned(),
                        ));
                    }
                    if names.is_empty() || !names.iter().all(|n| VAR_NAME_RE.is_match(n)) {
                        return Err(ConfigError(
                            "provider.api_key_env must name valid environment variables".to_owned(),
                        ));
                    }
                    config.provider.api_key_env = names;
                }
                "require_api_key" => {
                    config.provider.require_api_key = v.as_bool().ok_or_else(|| {
                        ConfigError("provider.require_api_key must be true or false".to_owned())
                    })?;
                }
                "max_parallel_requests" => {
                    let n = v
                        .as_integer()
                        .and_then(|i| usize::try_from(i).ok())
                        .filter(|&n| n >= 1)
                        .ok_or_else(|| {
                            ConfigError(
                                "provider.max_parallel_requests must be positive".to_owned(),
                            )
                        })?;
                    config.provider.max_parallel_requests = n;
                }
                "keychain" => {
                    config.provider.keychain = v.as_bool().ok_or_else(|| {
                        ConfigError("provider.keychain must be true or false".to_owned())
                    })?;
                }
                "us_residency" => {
                    config.provider.us_residency = v.as_bool().ok_or_else(|| {
                        ConfigError("provider.us_residency must be true or false".to_owned())
                    })?;
                }
                "headers" => {
                    let htbl = v.as_table().ok_or_else(|| {
                        ConfigError("provider.headers must be a table".to_owned())
                    })?;
                    let mut headers = BTreeMap::new();
                    for (hk, hv) in htbl {
                        if SECRET_HEADER_RE.is_match(hk) {
                            return Err(ConfigError(format!(
                                "provider.headers.{hk}: a configuration file must not hold a credential"
                            )));
                        }
                        let hs = hv.as_str().ok_or_else(|| {
                            ConfigError("provider.headers must be a table of strings".to_owned())
                        })?;
                        headers.insert(hk.clone(), hs.to_owned());
                    }
                    config.provider.headers = headers;
                }
                other => {
                    return Err(ConfigError(format!("unknown key {other:?} in [provider]")));
                }
            }
        }
    }

    if let Some(budget) = doc.get("budget") {
        let tbl = budget
            .as_table()
            .ok_or_else(|| ConfigError("[budget] must be a table".to_owned()))?;
        for (k, v) in tbl {
            match k.as_str() {
                "max_tokens" => {
                    let n = v
                        .as_integer()
                        .and_then(|i| u64::try_from(i).ok())
                        .filter(|&n| n >= 1_000)
                        .ok_or_else(|| {
                            ConfigError("budget.max_tokens must be at least 1000".to_owned())
                        })?;
                    config.budget.max_tokens = Some(n);
                }
                "wall_clock_seconds" => {
                    let n = v
                        .as_integer()
                        .and_then(|i| u64::try_from(i).ok())
                        .filter(|&n| n >= 60)
                        .ok_or_else(|| {
                            ConfigError("budget.wall_clock_seconds must be at least 60".to_owned())
                        })?;
                    config.budget.wall_clock_seconds = n;
                }
                "max_cost_usd" => {
                    let raw = if let Some(f) = v.as_float() {
                        format!("{f}")
                    } else if let Some(i) = v.as_integer() {
                        format!("{i}")
                    } else if let Some(s) = v.as_str() {
                        s.to_owned()
                    } else {
                        return Err(ConfigError(
                            "budget.max_cost_usd must be a number".to_owned(),
                        ));
                    };
                    config.budget.max_cost_micro_usd =
                        Some(parse_usd_to_micros(&raw).map_err(ConfigError)?);
                }
                other => {
                    return Err(ConfigError(format!("unknown key {other:?} in [budget]")));
                }
            }
        }
    }

    if let Some(router) = doc.get("router") {
        let tbl = router
            .as_table()
            .ok_or_else(|| ConfigError("[router] must be a table".to_owned()))?;
        let routes = profile.supported_routes();
        for (k, v) in tbl {
            match k.as_str() {
                "large_repo_files" => {
                    let n = v
                        .as_integer()
                        .and_then(|i| usize::try_from(i).ok())
                        .filter(|&n| n >= 1)
                        .ok_or_else(|| {
                            ConfigError("router.large_repo_files must be positive".to_owned())
                        })?;
                    config.large_repo_files = n;
                }
                "route" => {
                    let r = v
                        .as_str()
                        .ok_or_else(|| ConfigError("router.route must be a string".to_owned()))?;
                    if !routes.contains(&r) {
                        return Err(ConfigError(format!(
                            "router.route must be one of {}",
                            routes.join(", ")
                        )));
                    }
                    config.force_route = Some(r.to_owned());
                }
                other => {
                    return Err(ConfigError(format!("unknown key {other:?} in [router]")));
                }
            }
        }
    }

    if let Some(tools) = doc.get("tools") {
        let tbl = tools
            .as_table()
            .ok_or_else(|| ConfigError("[tools] must be a table".to_owned()))?;
        for (k, v) in tbl {
            match k.as_str() {
                "rg" => {
                    config.tools.rg = Some(
                        v.as_str()
                            .ok_or_else(|| ConfigError("tools.rg must be a path".to_owned()))?
                            .to_owned(),
                    );
                }
                "agent" => {}
                other => {
                    return Err(ConfigError(format!("unknown key {other:?} in [tools]")));
                }
            }
        }
    }

    if let Some(policies) = doc.get("policies") {
        let tbl = policies
            .as_table()
            .ok_or_else(|| ConfigError("[policies] must be a table".to_owned()))?;
        for (model, sub) in tbl {
            let sub_tbl = sub
                .as_table()
                .ok_or_else(|| ConfigError(format!("[policies.{model:?}] must be a table")))?;
            config.policy_tables.insert(model.clone(), sub_tbl.clone());
        }
    }

    if let Some(run) = doc.get("run") {
        let tbl = run
            .as_table()
            .ok_or_else(|| ConfigError("[run] must be a table".to_owned()))?;
        for (k, v) in tbl {
            match k.as_str() {
                "state_dir" => {
                    config.state_dir = v.as_str().map(str::to_owned);
                }
                "out_dir" => {
                    let s = v
                        .as_str()
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| ConfigError("run.out_dir must be a folder".to_owned()))?;
                    config.out_dir = Some(s.trim().to_owned());
                }
                "fail_on" => {
                    if let Some(false) = v.as_bool() {
                        config.fail_on = None;
                    } else if let Some(s) = v.as_str() {
                        if matches!(s, "" | "off" | "none") {
                            config.fail_on = None;
                        } else if SEVERITY_NAMES.contains(&s) {
                            config.fail_on = Some(s.to_owned());
                        } else {
                            return Err(ConfigError(
                                "run.fail_on must be critical, high, medium, low or off".to_owned(),
                            ));
                        }
                    } else {
                        return Err(ConfigError(
                            "run.fail_on must be critical, high, medium, low or off".to_owned(),
                        ));
                    }
                }
                "open_report" => {
                    config.open_report = v.as_bool().ok_or_else(|| {
                        ConfigError("run.open_report must be true or false".to_owned())
                    })?;
                }
                other => {
                    return Err(ConfigError(format!("unknown key {other:?} in [run]")));
                }
            }
        }
    }

    if let Some(ui) = doc.get("ui") {
        let tbl = ui
            .as_table()
            .ok_or_else(|| ConfigError("[ui] must be a table".to_owned()))?;
        for (k, v) in tbl {
            match k.as_str() {
                "agent_name" => {
                    let s = v
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && s.len() <= 24)
                        .ok_or_else(|| {
                            ConfigError("ui.agent_name must be 1 to 24 characters".to_owned())
                        })?;
                    config.ui.agent_name = s.to_owned();
                }
                "agent_color" => {
                    let s = v
                        .as_str()
                        .filter(|s| AGENT_COLOR_NAMES.contains(s))
                        .ok_or_else(|| {
                            ConfigError(format!(
                                "ui.agent_color must be one of {}",
                                AGENT_COLOR_NAMES.join(", ")
                            ))
                        })?;
                    config.ui.agent_color = s.to_owned();
                }
                "theme" => {
                    let s = v
                        .as_str()
                        .filter(|s| matches!(*s, "auto" | "dark" | "light"))
                        .ok_or_else(|| {
                            ConfigError("ui.theme must be auto, dark or light".to_owned())
                        })?;
                    config.ui.theme = s.to_owned();
                }
                other => {
                    return Err(ConfigError(format!("unknown key {other:?} in [ui]")));
                }
            }
        }
    }

    for section in extra_sections {
        if let Some(val) = doc.get(*section) {
            profile
                .validate_extra_toml(section, val)
                .map_err(ConfigError)?;
            config.extra_toml.insert((*section).to_owned(), val.clone());
        }
    }

    config.sources.push(source.to_owned());
    let all_models: Vec<String> = config
        .models_for_profile(profile)
        .into_values()
        .chain(config.policy_tables.keys().cloned())
        .collect();
    config.policies_for_profile(Some(&all_models), profile)?;
    config.validate_provider_invariants_for_profile(profile)?;
    Ok(())
}

pub fn apply_toml(config: &mut Config, doc: &toml::Table, source: &str) -> Result<(), ConfigError> {
    apply_toml_with_profile(config, doc, source, &OpenProfile)
}

pub fn load_config_with_profile(
    overrides: &ConfigOverrides,
    profile: &dyn AuditProfile,
) -> Result<Config, ConfigError> {
    let mut config = Config::default();
    if let Some(m) = profile.default_role_model("default") {
        config.default_model = m;
    }
    let auth = profile.auth_extension();

    let chosen_file: Option<PathBuf> = if let Some(ref p) = overrides.config_path {
        Some(p.clone())
    } else if let Ok(env_cfg) = std::env::var(CONFIG_VARIABLE)
        && !env_cfg.trim().is_empty()
    {
        Some(PathBuf::from(env_cfg))
    } else if let Some(prof_name) = overrides.profile.clone().or_else(|| {
        std::env::var(PROFILE_VARIABLE)
            .ok()
            .filter(|s| !s.trim().is_empty())
    }) {
        let p = user_config_path(Some(&prof_name))?;
        if !p.is_file() {
            return Err(ConfigError(format!(
                "there is no profile {prof_name:?}: run `{} setup --profile {prof_name}`",
                profile.tool_name()
            )));
        }
        Some(p)
    } else {
        let default_path = user_config_path(None)?;
        default_path.is_file().then_some(default_path)
    };

    if let Some(ref path) = chosen_file {
        let text = std::fs::read_to_string(path).map_err(|e| {
            ConfigError(format!(
                "the configuration file {} cannot be read: {e}",
                path.display()
            ))
        })?;
        let parsed: toml::Table = text.parse().map_err(|e| {
            ConfigError(format!(
                "the configuration file {} is not valid TOML: {e}",
                path.display()
            ))
        })?;
        apply_toml_with_profile(
            &mut config,
            &parsed,
            &format!("file: {}", path.display()),
            profile,
        )?;
    }

    let mut env_used = Vec::new();
    if let Ok(m) = std::env::var("SENTRYTOWER_MODEL")
        && !m.trim().is_empty()
    {
        config.default_model = validate_model_id_with(&m, "SENTRYTOWER_MODEL", auth)?;
        config.default_model_explicit = true;
        env_used.push("SENTRYTOWER_MODEL");
    }
    for role in profile.accepted_roles() {
        let var = format!("SENTRYTOWER_MODEL_{}", role.to_ascii_uppercase());
        if let Ok(m) = std::env::var(&var)
            && !m.trim().is_empty()
        {
            config
                .role_overrides
                .insert((*role).to_owned(), validate_model_id_with(&m, &var, auth)?);
            env_used.push(role);
        }
    }
    if let Ok(url) = std::env::var("SENTRYTOWER_BASE_URL")
        && !url.trim().is_empty()
    {
        config.provider.base_url = validate_base_url(&url, "SENTRYTOWER_BASE_URL")?;
        config.provider.custom_base_url = is_custom_base_url(&config.provider.base_url);
        env_used.push("SENTRYTOWER_BASE_URL");
    }
    if let Ok(val) = std::env::var("SENTRYTOWER_WIRE_PROTOCOL")
        && !val.trim().is_empty()
    {
        config.provider.wire_protocol = WireProtocolMode::parse(&val).map_err(ConfigError)?;
        env_used.push("SENTRYTOWER_WIRE_PROTOCOL");
    }
    if let Ok(val) = std::env::var("SENTRYTOWER_MAX_TOKENS")
        && !val.trim().is_empty()
    {
        let n: u64 = val
            .trim()
            .replace('_', "")
            .parse()
            .map_err(|_| ConfigError("SENTRYTOWER_MAX_TOKENS must be an integer".to_owned()))?;
        if n < 1_000 {
            return Err(ConfigError(
                "SENTRYTOWER_MAX_TOKENS must be at least 1000".to_owned(),
            ));
        }
        config.budget.max_tokens = Some(n);
        env_used.push("SENTRYTOWER_MAX_TOKENS");
    }
    if let Ok(val) = std::env::var("SENTRYTOWER_WALL_CLOCK")
        && !val.trim().is_empty()
    {
        let n: u64 = val
            .trim()
            .replace('_', "")
            .parse()
            .map_err(|_| ConfigError("SENTRYTOWER_WALL_CLOCK must be an integer".to_owned()))?;
        if n < 1 {
            return Err(ConfigError(
                "SENTRYTOWER_WALL_CLOCK must be positive".to_owned(),
            ));
        }
        config.budget.wall_clock_seconds = n;
        env_used.push("SENTRYTOWER_WALL_CLOCK");
    }
    if let Ok(val) = std::env::var("SENTRYTOWER_MAX_COST_USD")
        && !val.trim().is_empty()
    {
        config.budget.max_cost_micro_usd = Some(parse_usd_to_micros(&val).map_err(ConfigError)?);
        env_used.push("SENTRYTOWER_MAX_COST_USD");
    }
    if let Ok(val) = std::env::var("SENTRYTOWER_RG")
        && !val.trim().is_empty()
    {
        config.tools.rg = Some(val);
        env_used.push("SENTRYTOWER_RG");
    }
    if let Ok(val) = std::env::var("SENTRYTOWER_STATE_DIR")
        && !val.trim().is_empty()
    {
        config.state_dir = Some(val);
        env_used.push("SENTRYTOWER_STATE_DIR");
    }
    if let Ok(val) = std::env::var("SENTRYTOWER_THINKING")
        && !val.trim().is_empty()
    {
        config.thinking_override = Some(normalize_thinking_override(&val).map_err(ConfigError)?);
        env_used.push("SENTRYTOWER_THINKING");
    }
    if !env_used.is_empty() {
        config
            .sources
            .push(format!("environment: {}", env_used.join(", ")));
    }

    let mut flags: Vec<String> = Vec::new();
    if let Some(ref m) = overrides.model {
        config.default_model = validate_model_id_with(m, "--model", auth)?;
        config.default_model_explicit = true;
        config.role_overrides.clear();
        flags.push("--model".to_owned());
    }
    for (flag, roles, raw_model) in &overrides.extra_role_batches {
        let id = validate_model_id_with(raw_model, flag, auth)?;
        for r in roles {
            config.role_overrides.insert(r.clone(), id.clone());
        }
        flags.push(flag.clone());
    }
    if let Some(ref am) = overrides.agent_model {
        let id = validate_model_id_with(am, "--agent-model", auth)?;
        config.role_overrides.insert(AGENT_ROLE.to_owned(), id);
        flags.push("--agent-model".to_owned());
    }
    if let Some(ref t) = overrides.thinking {
        config.thinking_override = Some(normalize_thinking_override(t).map_err(ConfigError)?);
        flags.push("--thinking".to_owned());
    }
    if let Some(mt) = overrides.max_tokens {
        if mt < 1_000 {
            return Err(ConfigError("--max-tokens must be at least 1000".to_owned()));
        }
        config.budget.max_tokens = Some(mt);
        flags.push("--max-tokens".to_owned());
    }
    if let Some(wc) = overrides.wall_clock_seconds {
        if wc == 0 {
            return Err(ConfigError("--wall-clock must be positive".to_owned()));
        }
        config.budget.wall_clock_seconds = wc;
        flags.push("--wall-clock".to_owned());
    }
    if let Some(mc) = overrides.max_cost_micro_usd {
        config.budget.max_cost_micro_usd = Some(mc);
        flags.push("--max-cost-usd".to_owned());
    }
    if let Some(ref url) = overrides.base_url {
        let validated = validate_base_url(url, "--base-url")?;
        config.provider.custom_base_url = is_custom_base_url(&validated);
        config.provider.base_url = validated;
        flags.push("--base-url".to_owned());
    }
    if let Some(proto) = overrides.wire_protocol {
        config.provider.wire_protocol = proto;
        flags.push("--wire-protocol".to_owned());
    }
    if let Some(ref r) = overrides.force_route {
        let routes = profile.supported_routes();
        if !routes.contains(&r.as_str()) {
            return Err(ConfigError(format!(
                "--route must be one of {}",
                routes.join(", ")
            )));
        }
        config.force_route = Some(r.clone());
        flags.push("--route".to_owned());
    }
    if !flags.is_empty() {
        config
            .sources
            .push(format!("options: {}", flags.join(", ")));
    }

    config.policies_for_profile(None, profile)?;
    config.validate_provider_invariants_for_profile(profile)?;
    Ok(config)
}

pub fn load_config(overrides: &ConfigOverrides) -> Result<Config, ConfigError> {
    load_config_with_profile(overrides, &OpenProfile)
}

/// Writes a user configuration TOML file atomically with `0600` permissions (no secrets).
pub fn write_user_config_with_profile(
    path: &Path,
    table: &toml::Table,
    profile: &dyn AuditProfile,
) -> Result<(), ConfigError> {
    check_no_secrets_in_table(table, "config")?;
    let mut test_cfg = Config::default();
    apply_toml_with_profile(&mut test_cfg, table, "check", profile)?;
    let serialized = toml::to_string_pretty(table)
        .map_err(|e| ConfigError(format!("cannot serialize config: {e}")))?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| ConfigError(format!("cannot create config folder: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, serialized)
        .map_err(|e| ConfigError(format!("cannot write config: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(|e| ConfigError(format!("cannot replace config: {e}")))?;
    Ok(())
}

pub fn write_user_config(path: &Path, table: &toml::Table) -> Result<(), ConfigError> {
    write_user_config_with_profile(path, table, &OpenProfile)
}
