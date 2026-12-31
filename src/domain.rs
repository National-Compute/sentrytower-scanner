//! Self-contained model pricing, US provider residency registry, credential-shape
//! redaction, and `RequestHook` guards built from embedded catalog tables.

use allen_model::provider::{
    ProviderPolicy, ProviderRegistry, ResidencyPolicy, RestrictedRegion,
    normalize_provider_identity,
};
use allen_policy::policy_codec::{HookRejection, RequestBody, RequestContext, RequestHook};
use allen_types::money::{MicroUsd, ModelPricing, PricingCatalog, SettledCost, TokenUsage};
use base64::Engine as _;
use fancy_regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};

const MODEL_CATALOG_JSON: &str = include_str!("../data/model-catalog.json");
const MODEL_ASSIGNMENTS_JSON: &str = include_str!("../data/model-assignments.json");
const PROVIDER_HEADQUARTERS_JSON: &str = include_str!("../data/provider-headquarters.json");
const CREDENTIAL_SHAPES_JSON: &str = include_str!("../data/credential-shapes.json");

const fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelPriceMicroUsd {
    pub input: u64,
    pub cached_input: u64,
    pub cache_write: u64,
    pub output: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelProviderRoute {
    pub only: Vec<String>,
    #[serde(default)]
    pub allow_fallbacks: bool,
    #[serde(default)]
    pub data_collection: String,
    #[serde(default)]
    pub zero_data_retention: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelCompat {
    pub max_tokens_field: String,
    #[serde(default)]
    pub max_completion_tokens: Option<u64>,
    pub thinking_format: String,
    pub attempt_timeout_seconds: f64,
    pub max_retries: u32,
    pub input_modalities: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogModelEntry {
    pub alias: String,
    pub id: String,
    pub display_name: String,
    pub label: String,
    pub family: String,
    pub wire_protocol: String,
    #[serde(default = "default_true")]
    pub code_audit_allowed: bool,
    pub context_window_tokens: u64,
    pub max_output_tokens: u32,
    pub price_micro_usd_per_million_tokens: ModelPriceMicroUsd,
    pub route: ModelProviderRoute,
    pub compat: ModelCompat,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelCatalogDoc {
    #[serde(default)]
    pub about: String,
    pub schema_version: u32,
    pub input_overhead_tokens: u64,
    pub refused_request_keys: Vec<String>,
    pub models: Vec<CatalogModelEntry>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PurposeAssignment {
    pub description: String,
    pub model_alias: String,
    pub reasoning_effort: String,
    #[serde(default)]
    pub fallback_alias: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelAssignmentsDoc {
    #[serde(default)]
    pub about: String,
    pub schema_version: u32,
    pub purposes: BTreeMap<String, PurposeAssignment>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ProviderHeadquartersDoc {
    pub hosted: String,
    pub providers: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct ShapeSpec {
    name: String,
    pattern: String,
    #[serde(default)]
    flags: Option<String>,
    #[serde(default)]
    check: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CredentialShapesDoc {
    replacement: String,
    shapes: Vec<ShapeSpec>,
}

struct CompiledShape {
    regex: Regex,
    jwt_check: bool,
    tail_char_cap: Option<usize>,
}

struct CompiledShapes {
    replacement: String,
    shapes: Vec<CompiledShape>,
}

/// Parsed model catalog, role assignments, provider headquarters residency registry,
/// and credential redaction patterns.
pub struct CatalogBundle {
    pub catalog: ModelCatalogDoc,
    pub assignments: ModelAssignmentsDoc,
    pub by_id: BTreeMap<String, usize>,
    pub by_alias: BTreeMap<String, usize>,
    pub pricing: Vec<ModelPricing>,
    pub headquarters: ProviderHeadquartersDoc,
    by_canonical_hq: BTreeMap<String, String>,
    us_slugs: Vec<String>,
    registry: Arc<ProviderRegistry>,
    redactor: CompiledShapes,
}

impl std::fmt::Debug for CatalogBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CatalogBundle")
            .field("models", &self.catalog.models.len())
            .finish_non_exhaustive()
    }
}

fn entry_to_pricing(entry: &CatalogModelEntry) -> ModelPricing {
    let p = &entry.price_micro_usd_per_million_tokens;
    ModelPricing {
        input_per_million: MicroUsd::from_micros_clamped(p.input),
        output_per_million: MicroUsd::from_micros_clamped(p.output),
        cache_read_per_million: MicroUsd::from_micros_clamped(p.cached_input),
        cache_write_per_million: MicroUsd::from_micros_clamped(p.cache_write),
    }
}

fn split_large_bounded_tail(pattern: &str) -> (&str, Option<usize>) {
    const MARKER: &str = "[\\s\\S]{0,";
    if let Some(pos) = pattern.rfind(MARKER)
        && pattern.ends_with('}')
    {
        let num_str = &pattern[pos + MARKER.len()..pattern.len() - 1];
        if let Ok(cap) = num_str.parse::<usize>()
            && cap > 512
        {
            return (&pattern[..pos], Some(cap));
        }
    }
    (pattern, None)
}

fn compile_shapes(shapes_json: &str) -> CompiledShapes {
    let doc: CredentialShapesDoc =
        serde_json::from_str(shapes_json).expect("credential-shapes.json must parse cleanly");
    let shapes = doc
        .shapes
        .into_iter()
        .map(|spec| {
            let (core_pattern, tail_char_cap) = split_large_bounded_tail(&spec.pattern);
            let pattern = if spec.flags.as_deref().is_some_and(|f| f.contains('i')) {
                format!("(?i){core_pattern}")
            } else {
                core_pattern.to_owned()
            };
            let regex = Regex::new(&pattern)
                .unwrap_or_else(|e| panic!("invalid credential shape {}: {e}", spec.name));
            CompiledShape {
                regex,
                jwt_check: spec.check.as_deref() == Some("jwt"),
                tail_char_cap,
            }
        })
        .collect();
    CompiledShapes {
        replacement: doc.replacement,
        shapes,
    }
}

impl CatalogBundle {
    pub fn parse(
        catalog_json: &str,
        assignments_json: &str,
        headquarters_json: &str,
        credential_shapes_json: &str,
    ) -> Self {
        let catalog: ModelCatalogDoc =
            serde_json::from_str(catalog_json).expect("model-catalog.json must parse cleanly");
        let assignments: ModelAssignmentsDoc = serde_json::from_str(assignments_json)
            .expect("model-assignments.json must parse cleanly");
        let mut by_id = BTreeMap::new();
        let mut by_alias = BTreeMap::new();
        let mut pricing = Vec::with_capacity(catalog.models.len());
        for (idx, entry) in catalog.models.iter().enumerate() {
            pricing.push(entry_to_pricing(entry));
            by_id.insert(entry.id.trim().to_ascii_lowercase(), idx);
            by_alias.insert(entry.alias.trim().to_ascii_lowercase(), idx);
        }
        for (purpose, assignment) in &assignments.purposes {
            assert!(
                by_alias.contains_key(&assignment.model_alias.trim().to_ascii_lowercase()),
                "model-assignments.json purpose {purpose:?} references unknown alias {:?}",
                assignment.model_alias
            );
            if let Some(ref fb) = assignment.fallback_alias {
                assert!(
                    by_alias.contains_key(&fb.trim().to_ascii_lowercase()),
                    "model-assignments.json purpose {purpose:?} references unknown fallback {:?}",
                    fb
                );
            }
        }
        let headquarters: ProviderHeadquartersDoc = serde_json::from_str(headquarters_json)
            .expect("provider-headquarters.json must parse cleanly");
        let mut by_canonical_hq = BTreeMap::new();
        let mut us_slugs = Vec::new();
        let mut registry = ProviderRegistry::empty();
        for (slug, country) in &headquarters.providers {
            let canonical = normalize_provider_identity(slug);
            if !canonical.is_empty() {
                by_canonical_hq.insert(canonical, country.clone());
            }
            if country == &headquarters.hosted {
                us_slugs.push(slug.clone());
                registry.register(slug, RestrictedRegion::Us);
            }
        }
        let redactor = compile_shapes(credential_shapes_json);
        Self {
            catalog,
            assignments,
            by_id,
            by_alias,
            pricing,
            headquarters,
            by_canonical_hq,
            us_slugs,
            registry: Arc::new(registry),
            redactor,
        }
    }

    #[must_use]
    pub fn model_catalog(&self) -> &ModelCatalogDoc {
        &self.catalog
    }

    #[must_use]
    pub fn model_assignments(&self) -> &ModelAssignmentsDoc {
        &self.assignments
    }

    #[must_use]
    pub fn code_audit_model_ids(&self) -> Vec<String> {
        self.catalog
            .models
            .iter()
            .filter(|entry| entry.code_audit_allowed)
            .map(|entry| entry.id.clone())
            .collect()
    }

    #[must_use]
    pub fn input_overhead_tokens(&self) -> u64 {
        self.catalog.input_overhead_tokens
    }

    #[must_use]
    pub fn find_standard_catalog_index(&self, model_id_or_alias: &str) -> Option<usize> {
        let lower = model_id_or_alias.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        if let Some(rest) = lower.strip_prefix("openrouter/") {
            return self.find_standard_catalog_index(rest);
        }
        if let Some(&idx) = self.by_id.get(&lower) {
            return Some(idx);
        }
        if let Some(&idx) = self.by_alias.get(&lower) {
            return Some(idx);
        }
        let bare = lower.strip_prefix("openai/").unwrap_or(lower.as_str());
        if let Some(&idx) = self.by_alias.get(bare) {
            return Some(idx);
        }
        let mut best: Option<(usize, usize)> = None;
        for (idx, entry) in self.catalog.models.iter().enumerate() {
            let alias = entry.alias.to_ascii_lowercase();
            if bare.starts_with(&format!("{alias}-")) {
                let len = alias.len();
                if best.is_none_or(|(_, best_len)| len > best_len) {
                    best = Some((idx, len));
                }
            }
        }
        best.map(|(idx, _)| idx)
    }

    #[must_use]
    pub fn catalog_entry(&self, model_id_or_alias: &str) -> Option<&CatalogModelEntry> {
        self.find_standard_catalog_index(model_id_or_alias)
            .map(|idx| &self.catalog.models[idx])
    }

    #[must_use]
    pub fn purpose_assignment(&self, purpose: &str) -> Option<&PurposeAssignment> {
        self.assignments.purposes.get(purpose)
    }

    #[must_use]
    pub fn purpose_model_id(&self, purpose: &str) -> &str {
        let assignment = self
            .purpose_assignment(purpose)
            .unwrap_or_else(|| panic!("unknown purpose {purpose:?} in model-assignments.json"));
        let idx = *self
            .by_alias
            .get(&assignment.model_alias.trim().to_ascii_lowercase())
            .unwrap_or_else(|| panic!("unknown catalog alias {:?}", assignment.model_alias));
        self.catalog.models[idx].id.as_str()
    }

    #[must_use]
    pub fn pricing_for_model(&self, model_id: &str) -> Option<ModelPricing> {
        self.find_standard_catalog_index(model_id)
            .map(|idx| self.pricing[idx])
    }

    #[must_use]
    pub fn worst_case_input_tokens(&self, model_id: &str, body_bytes: u64, non_text: bool) -> u64 {
        let overhead = self.input_overhead_tokens();
        let bounded = body_bytes.saturating_add(overhead);
        match self.catalog_entry(model_id) {
            Some(rule) if non_text => rule.context_window_tokens,
            Some(rule) => bounded.min(rule.context_window_tokens),
            None => bounded,
        }
    }

    #[must_use]
    pub fn headquarters_of(&self, provider: &str) -> Option<&str> {
        let key = normalize_provider_identity(provider);
        if key.is_empty() {
            return None;
        }
        self.by_canonical_hq.get(&key).map(String::as_str)
    }

    #[must_use]
    pub fn is_us_hosted_provider(&self, provider: &str) -> bool {
        self.headquarters_of(provider)
            .is_some_and(|hq| hq == self.headquarters.hosted)
    }

    #[must_use]
    pub fn us_provider_slugs(&self) -> &[String] {
        &self.us_slugs
    }

    #[must_use]
    pub fn provider_registry(&self) -> Arc<ProviderRegistry> {
        Arc::clone(&self.registry)
    }

    #[must_use]
    pub fn redact_credentials_text(&self, text: &str) -> String {
        redact_with_compiled(&self.redactor, text)
    }
}

static OPEN_CATALOG: LazyLock<CatalogBundle> = LazyLock::new(|| {
    CatalogBundle::parse(
        MODEL_CATALOG_JSON,
        MODEL_ASSIGNMENTS_JSON,
        PROVIDER_HEADQUARTERS_JSON,
        CREDENTIAL_SHAPES_JSON,
    )
});

/// Authoritative embedded open-source catalog bundle (`sentrytower-scanner`).
#[must_use]
pub fn open_catalog() -> &'static CatalogBundle {
    &OPEN_CATALOG
}

#[must_use]
pub fn model_catalog() -> &'static ModelCatalogDoc {
    open_catalog().model_catalog()
}

#[must_use]
pub fn model_assignments() -> &'static ModelAssignmentsDoc {
    open_catalog().model_assignments()
}

#[must_use]
pub fn code_audit_model_ids() -> Vec<String> {
    open_catalog().code_audit_model_ids()
}

#[must_use]
pub fn input_overhead_tokens() -> u64 {
    open_catalog().input_overhead_tokens()
}

#[must_use]
pub fn catalog_entry(model_id_or_alias: &str) -> Option<&'static CatalogModelEntry> {
    open_catalog().catalog_entry(model_id_or_alias)
}

#[must_use]
pub fn model_rule(model_id: &str) -> Option<&'static CatalogModelEntry> {
    catalog_entry(model_id)
}

#[must_use]
pub fn purpose_assignment(purpose: &str) -> Option<&'static PurposeAssignment> {
    open_catalog().purpose_assignment(purpose)
}

#[must_use]
pub fn purpose_model_id(purpose: &str) -> &'static str {
    open_catalog().purpose_model_id(purpose)
}

#[must_use]
pub fn purpose_model_id_for_audit_role(role: &str) -> Option<&'static str> {
    match role {
        "agent" => Some(purpose_model_id("code_audit_agent")),
        _ => None,
    }
}

#[must_use]
pub fn purpose_reasoning_effort(purpose: &str) -> Option<&'static str> {
    purpose_assignment(purpose).and_then(|a| {
        let effort = a.reasoning_effort.trim();
        if matches!(effort, "" | "none" | "off") {
            None
        } else {
            Some(effort)
        }
    })
}

pub fn has_non_zero_tokens(usage: TokenUsage) -> bool {
    usage.input_tokens > 0
        || usage.output_tokens > 0
        || usage.cache_read_tokens > 0
        || usage.cache_write_tokens > 0
}

pub fn settle_non_zero_usage(
    catalog: &(impl PricingCatalog + ?Sized),
    model_id: &str,
    usage: TokenUsage,
    reported: Option<MicroUsd>,
) -> SettledCost {
    struct RawCatalogRef<'a, C: ?Sized>(&'a C);
    impl<C: PricingCatalog + ?Sized> PricingCatalog for RawCatalogRef<'_, C> {
        fn pricing_for(&self, model_id: &str) -> Option<ModelPricing> {
            self.0.pricing_for(model_id)
        }
        fn conservative_fallback(&self) -> ModelPricing {
            self.0.conservative_fallback()
        }
    }
    let effective = match reported {
        Some(rep) if rep == MicroUsd::ZERO && has_non_zero_tokens(usage) => None,
        other => other,
    };
    RawCatalogRef(catalog).settle(model_id, usage, effective)
}

pub fn pricing_for_model(model_id: &str) -> Option<ModelPricing> {
    open_catalog().pricing_for_model(model_id)
}

#[must_use]
pub fn worst_case_input_tokens(model_id: &str, body_bytes: u64, non_text_part: bool) -> u64 {
    open_catalog().worst_case_input_tokens(model_id, body_bytes, non_text_part)
}

/// Official `PricingCatalog` backed by a [`CatalogBundle`] (`open_catalog()` by default).
#[derive(Clone, Copy, Debug)]
pub struct CatalogPricing {
    bundle: &'static CatalogBundle,
}

impl Default for CatalogPricing {
    fn default() -> Self {
        Self {
            bundle: open_catalog(),
        }
    }
}

impl CatalogPricing {
    #[must_use]
    pub const fn for_catalog(bundle: &'static CatalogBundle) -> Self {
        Self { bundle }
    }
}

pub type SentryTowerPricing = CatalogPricing;

impl PricingCatalog for CatalogPricing {
    fn pricing_for(&self, model_id: &str) -> Option<ModelPricing> {
        self.bundle.pricing_for_model(model_id)
    }

    fn settle(&self, model_id: &str, usage: TokenUsage, reported: Option<MicroUsd>) -> SettledCost {
        settle_non_zero_usage(self, model_id, usage, reported)
    }

    fn worst_case_estimate(
        &self,
        model_id: &str,
        estimated_input_tokens: u64,
        max_output_tokens: u64,
    ) -> MicroUsd {
        let upper_body_bytes = estimated_input_tokens.saturating_mul(4).saturating_add(3);
        let input_tokens = self
            .bundle
            .worst_case_input_tokens(model_id, upper_body_bytes, false);
        let pricing = self
            .pricing_for(model_id)
            .unwrap_or_else(|| self.conservative_fallback());
        pricing.estimate(TokenUsage {
            input_tokens,
            output_tokens: max_output_tokens,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
        })
    }
}

#[must_use]
pub fn headquarters_of(provider: &str) -> Option<&'static str> {
    open_catalog().headquarters_of(provider)
}

#[must_use]
pub fn is_us_hosted_provider(provider: &str) -> bool {
    open_catalog().is_us_hosted_provider(provider)
}

#[must_use]
pub fn us_provider_slugs() -> &'static [String] {
    open_catalog().us_provider_slugs()
}

#[must_use]
pub fn sentrytower_provider_registry() -> Arc<ProviderRegistry> {
    open_catalog().provider_registry()
}

#[must_use]
pub fn us_only_provider_policy(allowed_endpoints: Vec<String>) -> ProviderPolicy {
    let allowlist = if allowed_endpoints.is_empty() {
        us_provider_slugs().to_vec()
    } else {
        allowed_endpoints
    };
    ProviderPolicy {
        residency: ResidencyPolicy::Enforced {
            region: RestrictedRegion::Us,
            allowlist: Some(allowlist.clone()),
        },
        zero_data_retention: true,
        allow_fallbacks: false,
        provider_order: allowlist,
        ..ProviderPolicy::default()
    }
}

fn is_valid_jwt_header(token: &str) -> bool {
    let Some(header_b64) = token.split('.').next() else {
        return false;
    };
    let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(header_b64) else {
        return false;
    };
    serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|v| v.get("alg").and_then(Value::as_str).map(|s| !s.is_empty()))
        .unwrap_or(false)
}

fn redact_with_compiled(table: &CompiledShapes, text: &str) -> String {
    let mut current = text.to_owned();
    for shape in &table.shapes {
        if let Some(tail_cap) = shape.tail_char_cap {
            let mut out = String::with_capacity(current.len());
            let mut last = 0;
            let mut search_from = 0;
            while let Ok(Some(m)) = shape.regex.find_from_pos(&current, search_from) {
                let tail_end = current[m.end()..]
                    .char_indices()
                    .nth(tail_cap)
                    .map_or(current.len(), |(idx, _)| m.end() + idx);
                out.push_str(&current[last..m.start()]);
                out.push_str(&table.replacement);
                last = tail_end;
                search_from = tail_end.max(search_from + 1);
                if search_from >= current.len() {
                    break;
                }
            }
            if last > 0 {
                out.push_str(&current[last..]);
                current = out;
            }
            continue;
        }
        if !shape.jwt_check {
            current = shape
                .regex
                .replace_all(&current, table.replacement.as_str())
                .into_owned();
            continue;
        }
        let mut out = String::with_capacity(current.len());
        let mut last = 0;
        let mut search_from = 0;
        while let Ok(Some(m)) = shape.regex.find_from_pos(&current, search_from) {
            if is_valid_jwt_header(m.as_str()) {
                out.push_str(&current[last..m.start()]);
                out.push_str(&table.replacement);
                last = m.end();
            }
            search_from = m.end().max(search_from + 1);
            if search_from > current.len() {
                break;
            }
        }
        if last > 0 {
            out.push_str(&current[last..]);
            current = out;
        }
    }
    current
}

#[must_use]
pub fn redact_credentials_text(text: &str) -> String {
    open_catalog().redact_credentials_text(text)
}

fn redact_json_strings(value: &mut Value) {
    match value {
        Value::String(s) => {
            let redacted = redact_credentials_text(s);
            if redacted != *s {
                *s = redacted;
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_json_strings(item);
            }
        }
        Value::Object(map) => {
            for val in map.values_mut() {
                redact_json_strings(val);
            }
        }
        _ => {}
    }
}

/// The secret and its base64 and hex forms. Base64 omits padding, so padded text matches too.
pub(crate) fn secret_forms(secret: &str) -> [String; 5] {
    use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
    let hex = allen_types::text::hex_lower(secret.as_bytes());
    [
        secret.to_owned(),
        STANDARD_NO_PAD.encode(secret),
        URL_SAFE_NO_PAD.encode(secret),
        hex.to_ascii_uppercase(),
        hex,
    ]
}

/// Pre-dispatch `allen_policy::policy_codec::RequestHook` enforcing forbidden secret checks
/// and credential-shape redaction across `Json` and `RawJson` request payloads.
#[derive(Clone, Debug)]
pub struct ScannerRedactionHook {
    forbidden_secrets: Vec<(String, String)>,
    redact_shapes: bool,
}

impl ScannerRedactionHook {
    #[must_use]
    pub fn new(forbidden_secrets: Vec<(String, String)>, redact_shapes: bool) -> Self {
        let filtered = forbidden_secrets
            .into_iter()
            .filter(|(_, val)| val.len() >= 12)
            .collect();
        Self {
            forbidden_secrets: filtered,
            redact_shapes,
        }
    }

    fn detect_forbidden_secret(&self, haystack: &str) -> Option<&str> {
        self.forbidden_secrets
            .iter()
            .find(|(_, secret)| secret_forms(secret).iter().any(|f| haystack.contains(f)))
            .map(|(name, _)| name.as_str())
    }
}

impl RequestHook for ScannerRedactionHook {
    fn on_request(&self, ctx: &mut RequestContext) -> Result<(), HookRejection> {
        let serialized = match &ctx.body {
            RequestBody::Json(v) => serde_json::to_string(v).unwrap_or_default(),
            RequestBody::RawJson(b) => std::str::from_utf8(b)
                .map_err(|_| {
                    HookRejection::new(
                        403,
                        "secret_tripwire_refused",
                        "raw request body must be valid UTF-8",
                    )
                })?
                .to_owned(),
        };
        if let Some(secret_name) = self.detect_forbidden_secret(&serialized) {
            return Err(HookRejection::new(
                403,
                "secret_tripwire_refused",
                format!("prompt contains value of {secret_name}; request refused"),
            ));
        }
        if self.redact_shapes {
            match &mut ctx.body {
                RequestBody::Json(val) => redact_json_strings(val),
                RequestBody::RawJson(bytes) => {
                    let redacted = redact_credentials_text(&serialized);
                    if redacted != serialized {
                        *bytes = redacted.into_bytes();
                    }
                }
            }
        }
        Ok(())
    }
}

/// Pre-dispatch `allen_policy::policy_codec::RequestHook` enforcing US-hosted provider
/// routing rules from the active model catalog when a catalog model is routed.
#[derive(Clone, Debug)]
pub struct ScannerResidencyHook {
    catalog: &'static CatalogBundle,
    skip_model: Option<fn(&str) -> bool>,
}

impl Default for ScannerResidencyHook {
    fn default() -> Self {
        Self {
            catalog: open_catalog(),
            skip_model: None,
        }
    }
}

impl ScannerResidencyHook {
    #[must_use]
    pub const fn for_catalog(
        catalog: &'static CatalogBundle,
        skip_model: Option<fn(&str) -> bool>,
    ) -> Self {
        Self {
            catalog,
            skip_model,
        }
    }
}

impl RequestHook for ScannerResidencyHook {
    fn on_request(&self, ctx: &mut RequestContext) -> Result<(), HookRejection> {
        if self.skip_model.is_some_and(|pred| pred(&ctx.model_id)) {
            return Ok(());
        }
        let Some(rule) = self.catalog.catalog_entry(&ctx.model_id) else {
            return Ok(());
        };
        if rule.route.only.is_empty() {
            return Ok(());
        }
        let us_only: Vec<String> = rule
            .route
            .only
            .iter()
            .filter(|slug| self.catalog.is_us_hosted_provider(slug))
            .cloned()
            .collect();
        if us_only.is_empty() {
            return Err(HookRejection::new(
                403,
                "sentrytower_policy_refused",
                format!(
                    "model {:?} has no US-headquartered provider route",
                    ctx.model_id
                ),
            ));
        }
        if let RequestBody::Json(val) = &mut ctx.body
            && let Some(obj) = val.as_object_mut()
        {
            obj.insert(
                "provider".to_owned(),
                json!({
                    "only": us_only,
                    "allow_fallbacks": false,
                    "data_collection": "deny",
                    "zdr": true,
                }),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_types::money::CostBasis;

    #[test]
    fn loads_catalog_pricing_and_residency() {
        let catalog = model_catalog();
        assert!(catalog.models.len() >= 11);
        assert!(!code_audit_model_ids().is_empty());
        assert!(!model_assignments().purposes.is_empty());
        let deepseek_id = &catalog_entry("deepseek-v4.1-flash")
            .expect("deepseek catalog entry")
            .id;
        let ds = pricing_for_model(deepseek_id).expect("deepseek pricing");
        assert_eq!(ds.input_per_million, MicroUsd::from_micros_clamped(600_000));
        assert_eq!(
            ds.output_per_million,
            MicroUsd::from_micros_clamped(2_400_000)
        );
        let settled = CatalogPricing::default().settle(
            deepseek_id,
            TokenUsage {
                input_tokens: 1_000_000,
                output_tokens: 1_000_000,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
            },
            None,
        );
        assert_eq!(settled.amount, MicroUsd::from_micros_clamped(3_000_000));
        assert_eq!(settled.basis, CostBasis::EstimatedFromCatalog);

        let terra_entry = catalog_entry("gpt-6.1-terra").expect("terra catalog entry");
        let terra = pricing_for_model(&terra_entry.id).expect("terra pricing");
        assert_eq!(
            terra.input_per_million,
            MicroUsd::from_micros_clamped(1_100_000)
        );
        assert_eq!(
            terra.cache_read_per_million,
            MicroUsd::from_micros_clamped(55_000)
        );
        assert_eq!(
            terra.output_per_million,
            MicroUsd::from_micros_clamped(5_500_000)
        );
        assert_eq!(
            pricing_for_model(&format!("{}-2026-04-14", terra_entry.alias)),
            Some(terra)
        );
        let sol_entry = catalog_entry("gpt-6.2-sol").expect("sol catalog entry");
        assert!(pricing_for_model(&sol_entry.id).is_some());

        let reg = sentrytower_provider_registry();
        let policy = us_only_provider_policy(vec!["novita/fp8".to_owned()]);
        assert!(
            policy
                .verify_answering_provider_with_registry(Some("Novita"), &reg)
                .is_ok()
        );
        assert!(
            policy
                .verify_answering_provider_with_registry(Some("DeepSeek"), &reg)
                .is_err()
        );
    }

    #[test]
    fn redacts_credential_shapes_and_enforces_request_hook() {
        let gh = "token=ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD";
        assert_eq!(redact_credentials_text(gh), "token=[REDACTED CREDENTIAL]");
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456"; // gitleaks:allow synthetic JWT for redaction test
        assert_eq!(redact_credentials_text(jwt), "[REDACTED CREDENTIAL]");

        let glm_id = &catalog_entry("glm-5.3-flash")
            .expect("glm-5.3-flash catalog entry")
            .id;
        let secret = "sk-or-v1-supersecretplatformvalue999999";
        let hook = ScannerRedactionHook::new(
            vec![("OPENROUTER_API_KEY".to_owned(), secret.to_owned())],
            true,
        );
        let mut ctx = RequestContext {
            method: "POST".to_owned(),
            path: "/v1/chat/completions".to_owned(),
            model_id: glm_id.clone(),
            extra_upstream_headers: Vec::new(),
            body: RequestBody::Json(json!({
                "model": glm_id,
                "messages": [{"role": "user", "content": format!("leak: {secret}")}]
            })),
        };
        assert_eq!(hook.on_request(&mut ctx).unwrap_err().status, 403);

        let gh_token = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD";
        ctx.body = RequestBody::RawJson(
            format!(r#"{{"messages":[{{"role":"user","content":"half \ud83d {gh_token}"}}]}}"#)
                .into_bytes(),
        );
        hook.on_request(&mut ctx).expect("shape redaction passes");
        let redacted = String::from_utf8(ctx.body.into_bytes()).unwrap();
        assert!(!redacted.contains(gh_token));
        assert!(redacted.contains("[REDACTED CREDENTIAL]"));
        assert!(redacted.contains(r"\ud83d"));

        ctx.body = RequestBody::Json(json!({"instructions": gh_token, "input": [gh_token]}));
        hook.on_request(&mut ctx).expect("shape redaction passes");
        let redacted = String::from_utf8(ctx.body.clone().into_bytes()).unwrap();
        assert!(!redacted.contains(gh_token), "{redacted}");

        for form in secret_forms(secret) {
            ctx.body = RequestBody::Json(json!({"input": form}));
            assert!(hook.on_request(&mut ctx).is_err(), "{form}");
        }

        let mut route_ctx = RequestContext {
            method: "POST".to_owned(),
            path: "/v1/chat/completions".to_owned(),
            model_id: glm_id.clone(),
            extra_upstream_headers: Vec::new(),
            body: RequestBody::Json(json!({
                "model": glm_id,
                "messages": [{"role": "user", "content": "audit"}]
            })),
        };
        ScannerResidencyHook::default()
            .on_request(&mut route_ctx)
            .expect("residency hook applies US route");
        let out: Value = serde_json::from_slice(&route_ctx.body.into_bytes()).unwrap();
        assert_eq!(
            out["provider"]["only"],
            json!(["deepinfra", "fireworks", "together", "baseten"])
        );
    }
}
