//! Model request policies: catalog-backed defaults, pricing, reasoning effort, and OpenRouter routing.

use crate::domain::{CatalogBundle, CatalogModelEntry, open_catalog, purpose_model_id};
use crate::profile::ProviderAuthExtension;
use allen_model::provider::{ProviderPolicy, ResidencyPolicy, RestrictedRegion, WireProtocol};
use allen_types::money::{MICRO_USD_PER_USD, MicroUsd, ModelPricing};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

pub fn default_model() -> &'static str {
    purpose_model_id("code_audit_default")
}

pub const MAX_ATTEMPT_SECONDS: f64 = 3_600.0;
pub const MAX_RETRIES: u32 = 10;

pub fn is_openai_direct_host(host: &str) -> bool {
    let trimmed = host.trim().trim_end_matches('.');
    trimmed.eq_ignore_ascii_case("us.api.openai.com")
        || trimmed.eq_ignore_ascii_case("api.openai.com")
}

pub fn is_openrouter_host(host: &str) -> bool {
    host.trim()
        .trim_end_matches('.')
        .eq_ignore_ascii_case("openrouter.ai")
}

pub fn direct_openai_wire_model_id(model_id: &str) -> Result<&str, String> {
    let trimmed = model_id.trim();
    trimmed
        .strip_prefix("openai/")
        .filter(|rest| !rest.is_empty())
        .ok_or_else(|| format!("direct OpenAI upstream refuses non-openai model {model_id:?}"))
}

pub fn normalize_model_alias(model_id: &str, auth: Option<&dyn ProviderAuthExtension>) -> String {
    if let Some(ext) = auth
        && ext.handles_model(model_id)
    {
        return ext.normalize_model_alias(model_id);
    }
    model_id.trim().to_owned()
}

pub fn wire_model_id<'a>(model_id: &'a str, auth: Option<&dyn ProviderAuthExtension>) -> &'a str {
    let trimmed = model_id.trim();
    if let Some(ext) = auth
        && ext.handles_model(trimmed)
    {
        return ext.wire_model_id(trimmed);
    }
    trimmed
}

pub fn wire_protocol_for_model(
    model_id: &str,
    auth: Option<&dyn ProviderAuthExtension>,
) -> WireProtocol {
    if let Some(ext) = auth
        && let Some(proto) = ext.wire_protocol(model_id)
    {
        return proto;
    }
    WireProtocol::OpenAiCompletions
}

pub fn normalize_thinking_override(raw: &str) -> Result<Option<String>, String> {
    let lower = raw.trim().to_ascii_lowercase();
    if matches!(lower.as_str(), "" | "off" | "none") {
        return Ok(None);
    }
    if REASONING_EFFORTS.contains(&lower.as_str()) {
        return Ok(Some(lower));
    }
    Err(format!(
        "thinking / reasoning effort must be off, none, or one of {} (got {raw:?})",
        REASONING_EFFORTS.join(", ")
    ))
}

pub const STRIPPED_REQUEST_KEYS: &[&str] = &[
    "routes",
    "plugins",
    "transforms",
    "reasoning_effort",
    "thinking",
    "enable_thinking",
    "thinking_token_budget",
    "models",
    "route",
    "web_search_options",
    "preset",
];

pub const REASONING_EFFORTS: &[&str] = &["minimal", "low", "medium", "high", "xhigh"];
pub const TOKEN_FIELDS: &[&str] = &["max_completion_tokens", "max_tokens"];

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ModelPolicy {
    pub model_id: String,
    pub name: String,
    pub reasoning_effort: Option<String>,
    pub max_completion_tokens: u64,
    pub max_output_tokens: Option<u64>,
    pub context_window: u64,
    pub token_field: String,
    pub provider: Option<Map<String, Value>>,
    pub input_cost_per_million: Option<f64>,
    pub output_cost_per_million: Option<f64>,
    pub cache_read_cost_per_million: Option<f64>,
    pub attempt_timeout_seconds: f64,
    pub max_retries: u32,
    pub input_modalities: Vec<String>,
}

impl ModelPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.model_id.trim().is_empty() {
            return Err("a model policy needs a model ID".to_owned());
        }
        if let Some(ref effort) = self.reasoning_effort
            && !REASONING_EFFORTS.contains(&effort.as_str())
        {
            return Err(format!(
                "reasoning_effort of {} must be one of {} or empty",
                self.model_id,
                REASONING_EFFORTS.join(", ")
            ));
        }
        if !TOKEN_FIELDS.contains(&self.token_field.as_str()) {
            return Err(format!(
                "token_field of {} must be one of {}",
                self.model_id,
                TOKEN_FIELDS.join(", ")
            ));
        }
        if self.max_completion_tokens == 0 || self.context_window == 0 {
            return Err(format!(
                "the token limits of {} must be positive",
                self.model_id
            ));
        }
        if let Some(max_out) = self.max_output_tokens
            && max_out < self.max_completion_tokens
        {
            return Err(format!(
                "max_output_tokens of {} must be at least its max_completion_tokens",
                self.model_id
            ));
        }
        if !self.attempt_timeout_seconds.is_finite()
            || self.attempt_timeout_seconds <= 0.0
            || self.attempt_timeout_seconds > MAX_ATTEMPT_SECONDS
        {
            return Err(format!(
                "attempt_timeout_seconds of {} must be more than 0 and at most {:.0}",
                self.model_id, MAX_ATTEMPT_SECONDS
            ));
        }
        if self.max_retries > MAX_RETRIES {
            return Err(format!(
                "max_retries of {} must be 0 to {}",
                self.model_id, MAX_RETRIES
            ));
        }
        for (name, price) in [
            ("input_cost_per_million", self.input_cost_per_million),
            ("output_cost_per_million", self.output_cost_per_million),
            (
                "cache_read_cost_per_million",
                self.cache_read_cost_per_million,
            ),
        ] {
            if let Some(p) = price
                && (!p.is_finite() || p < 0.0)
            {
                return Err(format!(
                    "{name} of {} must be a number of at least 0",
                    self.model_id
                ));
            }
        }
        Ok(())
    }

    pub fn model_pricing_in(&self, catalog: &CatalogBundle) -> Option<ModelPricing> {
        let input = self.input_cost_per_million?;
        let output = self.output_cost_per_million?;
        let cache = self.cache_read_cost_per_million.unwrap_or(input);
        if let Some(entry) = catalog.catalog_entry(&self.model_id) {
            let p = &entry.price_micro_usd_per_million_tokens;
            let matches_catalog = input == (p.input as f64 / MICRO_USD_PER_USD as f64)
                && output == (p.output as f64 / MICRO_USD_PER_USD as f64)
                && cache == (p.cached_input as f64 / MICRO_USD_PER_USD as f64);
            if matches_catalog {
                return Some(ModelPricing {
                    input_per_million: MicroUsd::from_micros_clamped(p.input),
                    output_per_million: MicroUsd::from_micros_clamped(p.output),
                    cache_read_per_million: MicroUsd::from_micros_clamped(p.cached_input),
                    cache_write_per_million: MicroUsd::from_micros_clamped(p.cache_write),
                });
            }
        }
        Some(ModelPricing {
            input_per_million: usd_to_micro_ceil(input),
            output_per_million: usd_to_micro_ceil(output),
            cache_read_per_million: usd_to_micro_ceil(cache),
            cache_write_per_million: usd_to_micro_ceil(input),
        })
    }

    pub fn model_pricing(&self) -> Option<ModelPricing> {
        self.model_pricing_in(open_catalog())
    }

    pub fn cost_estimate_micro_usd(
        &self,
        input_tokens: u64,
        output_tokens: u64,
        cache_read_tokens: u64,
    ) -> Option<MicroUsd> {
        let pricing = self.model_pricing()?;
        Some(pricing.estimate(allen_types::money::TokenUsage {
            input_tokens,
            output_tokens,
            cache_read_tokens,
            cache_write_tokens: 0,
        }))
    }

    pub fn thinking_level(&self) -> allen_types::session::ThinkingLevel {
        match self
            .reasoning_effort
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str()
        {
            "minimal" => allen_types::session::ThinkingLevel::Minimal,
            "low" => allen_types::session::ThinkingLevel::Low,
            "medium" => allen_types::session::ThinkingLevel::Medium,
            "high" => allen_types::session::ThinkingLevel::High,
            "xhigh" => allen_types::session::ThinkingLevel::Xhigh,
            _ => allen_types::session::ThinkingLevel::Off,
        }
    }

    pub fn provider_policy_in(
        &self,
        enforce_us_residency: bool,
        catalog: &CatalogBundle,
    ) -> ProviderPolicy {
        let allowlist: Vec<String> = self
            .provider
            .as_ref()
            .and_then(|p| p.get("only"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let deny_collection = self
            .provider
            .as_ref()
            .and_then(|p| p.get("data_collection"))
            .and_then(Value::as_str)
            == Some("deny");

        if enforce_us_residency {
            let us_only = if allowlist.is_empty() {
                catalog.us_provider_slugs().to_vec()
            } else {
                allowlist
                    .into_iter()
                    .filter(|slug| catalog.is_us_hosted_provider(slug))
                    .collect()
            };
            let effective = if us_only.is_empty() {
                catalog.us_provider_slugs().to_vec()
            } else {
                us_only
            };
            ProviderPolicy {
                residency: ResidencyPolicy::enforced(RestrictedRegion::Us, Some(effective.clone())),
                zero_data_retention: true,
                allow_fallbacks: false,
                provider_order: effective,
                ..ProviderPolicy::default()
            }
        } else {
            let allow_fallbacks = self
                .provider
                .as_ref()
                .and_then(|p| p.get("allow_fallbacks"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            ProviderPolicy {
                residency: ResidencyPolicy::Global,
                zero_data_retention: deny_collection,
                allow_fallbacks,
                provider_order: allowlist,
                ..ProviderPolicy::default()
            }
        }
    }

    pub fn provider_policy(&self, enforce_us_residency: bool) -> ProviderPolicy {
        self.provider_policy_in(enforce_us_residency, open_catalog())
    }

    pub fn record(&self) -> Value {
        json!({
            "model": self.model_id,
            "reasoning_effort": self.reasoning_effort,
            "max_completion_tokens": self.max_completion_tokens,
            "max_output_tokens": self.max_output_tokens,
            "token_field": self.token_field,
            "context_window": self.context_window,
            "provider": self.provider.as_ref().map(|m| Value::Object(m.clone())),
            "attempt_timeout_seconds": self.attempt_timeout_seconds,
            "max_retries": self.max_retries,
            "prices_per_million": {
                "input": self.input_cost_per_million,
                "output": self.output_cost_per_million,
                "cache_read": self.cache_read_cost_per_million,
            }
        })
    }
}

fn usd_to_micro_ceil(usd: f64) -> MicroUsd {
    if !usd.is_finite() || usd <= 0.0 {
        return MicroUsd::ZERO;
    }
    let micros = (usd * (MICRO_USD_PER_USD as f64)).ceil() as u64;
    MicroUsd::from_micros_clamped(micros)
}

pub fn policy_from_catalog_entry(
    entry: &CatalogModelEntry,
    model_id_override: Option<String>,
) -> ModelPolicy {
    let provider = if entry.route.only.is_empty() {
        None
    } else {
        let mut map = Map::new();
        map.insert("only".to_owned(), json!(entry.route.only));
        map.insert(
            "allow_fallbacks".to_owned(),
            Value::Bool(entry.route.allow_fallbacks),
        );
        map.insert(
            "data_collection".to_owned(),
            Value::String(entry.route.data_collection.clone()),
        );
        Some(map)
    };
    let max_output = u64::from(entry.max_output_tokens);
    let max_completion_tokens = entry
        .compat
        .max_completion_tokens
        .unwrap_or(max_output)
        .min(max_output);
    let reasoning_effort = if entry.compat.thinking_format == "openai" {
        Some("medium".to_owned())
    } else {
        None
    };
    let p = &entry.price_micro_usd_per_million_tokens;
    let micros_to_usd = |micros: u64| micros as f64 / MICRO_USD_PER_USD as f64;
    ModelPolicy {
        model_id: model_id_override.unwrap_or_else(|| entry.id.clone()),
        name: entry.display_name.clone(),
        reasoning_effort,
        max_completion_tokens,
        max_output_tokens: Some(max_output),
        context_window: entry.context_window_tokens,
        token_field: entry.compat.max_tokens_field.clone(),
        provider,
        input_cost_per_million: Some(micros_to_usd(p.input)),
        output_cost_per_million: Some(micros_to_usd(p.output)),
        cache_read_cost_per_million: Some(micros_to_usd(p.cached_input)),
        attempt_timeout_seconds: entry.compat.attempt_timeout_seconds,
        max_retries: entry.compat.max_retries,
        input_modalities: entry.compat.input_modalities.clone(),
    }
}

pub fn builtin_policies_for(catalog: &CatalogBundle) -> BTreeMap<String, ModelPolicy> {
    let mut map = BTreeMap::new();
    for entry in &catalog.model_catalog().models {
        map.insert(entry.id.clone(), policy_from_catalog_entry(entry, None));
    }
    map
}

pub fn builtin_policies() -> BTreeMap<String, ModelPolicy> {
    builtin_policies_for(open_catalog())
}

pub fn generic_policy_for(
    model_id: &str,
    catalog: &CatalogBundle,
    auth: Option<&dyn ProviderAuthExtension>,
) -> ModelPolicy {
    if let Some(ext) = auth
        && ext.handles_model(model_id)
    {
        let normalized = ext.normalize_model_alias(model_id);
        if let Some(entry) = ext.resolve_catalog_entry(catalog, &normalized) {
            return policy_from_catalog_entry(entry, Some(normalized));
        }
        if crate::codex::is_openai_codex_model(&normalized) {
            return crate::codex::codex_fallback_policy(&normalized, catalog);
        }
        return ModelPolicy {
            model_id: normalized.clone(),
            name: normalized,
            reasoning_effort: Some("medium".to_owned()),
            max_completion_tokens: 65_536,
            max_output_tokens: Some(128_000),
            context_window: 272_000,
            token_field: "max_completion_tokens".to_owned(),
            provider: None,
            input_cost_per_million: None,
            output_cost_per_million: None,
            cache_read_cost_per_million: None,
            attempt_timeout_seconds: 300.0,
            max_retries: 2,
            input_modalities: vec!["text".to_owned(), "image".to_owned()],
        };
    }
    if let Some(entry) = catalog.catalog_entry(model_id) {
        return policy_from_catalog_entry(entry, Some(model_id.to_owned()));
    }
    ModelPolicy {
        model_id: model_id.to_owned(),
        name: model_id.to_owned(),
        reasoning_effort: None,
        max_completion_tokens: 32_768,
        max_output_tokens: None,
        context_window: 131_072,
        token_field: "max_completion_tokens".to_owned(),
        provider: None,
        input_cost_per_million: None,
        output_cost_per_million: None,
        cache_read_cost_per_million: None,
        attempt_timeout_seconds: 660.0,
        max_retries: 2,
        input_modalities: vec!["text".to_owned()],
    }
}

pub fn generic_policy(model_id: &str) -> ModelPolicy {
    use crate::profile::AuditProfile as _;
    generic_policy_for(
        model_id,
        open_catalog(),
        crate::strategy::OpenProfile.auth_extension(),
    )
}

pub fn policy_from_toml(
    model_id: &str,
    table: &toml::Table,
    base: Option<ModelPolicy>,
    fallback: impl FnOnce() -> ModelPolicy,
) -> Result<ModelPolicy, String> {
    const ALLOWED: &[&str] = &[
        "name",
        "reasoning_effort",
        "max_completion_tokens",
        "max_output_tokens",
        "context_window",
        "token_field",
        "provider",
        "input_cost_per_million",
        "output_cost_per_million",
        "cache_read_cost_per_million",
        "attempt_timeout_seconds",
        "max_retries",
        "input_modalities",
    ];
    for key in table.keys() {
        if !ALLOWED.contains(&key.as_str()) {
            return Err(format!("unknown key {key:?} in the policy of {model_id}"));
        }
    }
    let mut policy = base.unwrap_or_else(fallback);
    if let Some(val) = table.get("name") {
        policy.name = val
            .as_str()
            .ok_or_else(|| format!("name of {model_id} must be a string"))?
            .to_owned();
    }
    if let Some(val) = table.get("reasoning_effort") {
        let s = val
            .as_str()
            .ok_or_else(|| format!("reasoning_effort of {model_id} must be a string"))?;
        policy.reasoning_effort = if matches!(s.trim(), "" | "none" | "off") {
            None
        } else {
            Some(s.trim().to_owned())
        };
    }
    if let Some(val) = table.get("max_completion_tokens") {
        let n = val
            .as_integer()
            .and_then(|v| u64::try_from(v).ok())
            .ok_or_else(|| {
                format!("max_completion_tokens of {model_id} must be a positive integer")
            })?;
        policy.max_completion_tokens = n;
    }
    if let Some(val) = table.get("max_output_tokens") {
        let n = val
            .as_integer()
            .and_then(|v| u64::try_from(v).ok())
            .ok_or_else(|| format!("max_output_tokens of {model_id} must be an integer"))?;
        policy.max_output_tokens = Some(n);
    }
    if let Some(val) = table.get("context_window") {
        let n = val
            .as_integer()
            .and_then(|v| u64::try_from(v).ok())
            .ok_or_else(|| format!("context_window of {model_id} must be a positive integer"))?;
        policy.context_window = n;
    }
    if let Some(val) = table.get("token_field") {
        policy.token_field = val
            .as_str()
            .ok_or_else(|| format!("token_field of {model_id} must be a string"))?
            .to_owned();
    }
    if let Some(val) = table.get("provider") {
        let tbl = val
            .as_table()
            .ok_or_else(|| format!("provider of {model_id} must be a table"))?;
        if tbl.is_empty() {
            policy.provider = None;
        } else {
            let json_val =
                serde_json::to_value(tbl).map_err(|e| format!("provider of {model_id}: {e}"))?;
            policy.provider = json_val.as_object().cloned();
        }
    }
    for (field, target) in [
        ("input_cost_per_million", &mut policy.input_cost_per_million),
        (
            "output_cost_per_million",
            &mut policy.output_cost_per_million,
        ),
        (
            "cache_read_cost_per_million",
            &mut policy.cache_read_cost_per_million,
        ),
    ] {
        if let Some(val) = table.get(field) {
            let num = val
                .as_float()
                .or_else(|| val.as_integer().map(|i| i as f64))
                .ok_or_else(|| format!("{field} of {model_id} must be a number"))?;
            *target = Some(num);
        }
    }
    if let Some(val) = table.get("attempt_timeout_seconds") {
        policy.attempt_timeout_seconds = val
            .as_float()
            .or_else(|| val.as_integer().map(|i| i as f64))
            .ok_or_else(|| format!("attempt_timeout_seconds of {model_id} must be a number"))?;
    }
    if let Some(val) = table.get("max_retries") {
        policy.max_retries = val
            .as_integer()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| format!("max_retries of {model_id} must be an integer"))?;
    }
    if let Some(val) = table.get("input_modalities") {
        let arr = val
            .as_array()
            .ok_or_else(|| format!("input_modalities of {model_id} must be a list of strings"))?;
        let mut mods = Vec::with_capacity(arr.len());
        for item in arr {
            mods.push(
                item.as_str()
                    .ok_or_else(|| {
                        format!("input_modalities of {model_id} must be a list of strings")
                    })?
                    .to_owned(),
            );
        }
        policy.input_modalities = mods;
    }
    policy.validate()?;
    Ok(policy)
}

pub fn resolve_policies_with(
    models: &[String],
    tables: &BTreeMap<String, toml::Table>,
    catalog: &CatalogBundle,
    auth: Option<&dyn ProviderAuthExtension>,
) -> Result<BTreeMap<String, ModelPolicy>, String> {
    let builtins = builtin_policies_for(catalog);
    let mut out = BTreeMap::new();
    for model in models {
        if out.contains_key(model) {
            continue;
        }
        let base = builtins.get(model).cloned();
        let policy = if let Some(table) = tables.get(model) {
            policy_from_toml(model, table, base, || {
                generic_policy_for(model, catalog, auth)
            })?
        } else {
            base.unwrap_or_else(|| generic_policy_for(model, catalog, auth))
        };
        out.insert(model.clone(), policy);
    }
    Ok(out)
}

pub fn resolve_policies(
    models: &[String],
    tables: &BTreeMap<String, toml::Table>,
) -> Result<BTreeMap<String, ModelPolicy>, String> {
    use crate::profile::AuditProfile as _;
    resolve_policies_with(
        models,
        tables,
        open_catalog(),
        crate::strategy::OpenProfile.auth_extension(),
    )
}

#[cfg(test)]
mod tests {
    use crate::domain::catalog_entry;

    #[test]
    fn cost_estimate_does_not_double_subtract_cache_read_tokens() {
        let sol_id = &catalog_entry("gpt-6.2-sol").expect("gpt-6.2-sol").id;
        let policy = super::generic_policy(sol_id);

        let est = policy
            .cost_estimate_micro_usd(674_971, 48_037, 399_104)
            .expect("pricing present")
            .as_micros();
        assert!(
            (2_057_244..=2_057_246).contains(&est),
            "expected ~2_057_245 micro_usd without double-subtraction, got {est}"
        );

        let high_cache = policy
            .cost_estimate_micro_usd(100_000, 0, 900_000)
            .expect("pricing present")
            .as_micros();
        assert_eq!(high_cache, 220_000 + 99_000);
    }
}
