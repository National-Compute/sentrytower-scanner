//! Default open-source audit strategy (`OpenBaselineStrategy`) and profile (`OpenProfile`).
//! Executes a clean read-only single-agent review with transparent baseline prompts,
//! deterministic neutral file/unit inventory ordering, path existence verification,
//! and change-scope filtering.

use crate::agent::runner::{AgentSessionSpec, DEFAULT_MAX_TURNS, run_agent_session};
use crate::audit::build_structural_directory_map;
use crate::codex::CodexAuthExtension;
use crate::config::{AGENT_ROLE, OPEN_ROLES};
use crate::coverage::{MAX_COVERAGE_FILES, detect_polyglot_toolchains};
use crate::domain::{CatalogBundle, open_catalog, purpose_model_id_for_audit_role};
use crate::events::AuditEvent;
use crate::findings::{ENGINE_AGENT, OutputFinding, parse_agent_findings_array, severity_order};
use crate::identity::cwe_family;
use crate::inventory::{CodeUnit, build_inventory_with_scorer, summarize_scope_signals};
use crate::paths::{NON_CODE_LANGUAGES, detect_language, excluded_reason};
use crate::policies::generic_policy;
use crate::profile::{
    AuditExecutionContext, AuditProfile, AuditStrategy, NeutralUnitScorer, NonSchema400Predicate,
    ProviderAuthExtension, StrategyOutcome, UnitRiskScorer,
};
use crate::result::{
    STOP_BUDGET, STOP_DONE, STOP_ENGINE, STOP_INTERRUPTED, STOP_PROVIDER, STOP_TOKENS,
    STOP_WALL_CLOCK, UNITS_AGENT,
};
use crate::router::{ROUTE_AGENT, list_files};
use allen_runtime::turn_fsm::TurnStopReason;
use serde_json::json;
use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

pub const PROMPT_OPEN_AUDIT: &str = include_str!("../prompts/open-audit.txt");
pub const PROMPT_OPEN_OUTPUT: &str = include_str!("../prompts/open-output.txt");
pub const OPEN_FINDINGS_SCHEMA_JSON: &str = include_str!("../prompts/open-findings.schema.json");
const OPEN_MAX_INVENTORY_UNITS: usize = 512;
const MAX_BRIEFING_MODULE_FILES: usize = 80;
const SMALL_REPO_FILE_THRESHOLD: usize = 15;

fn build_open_system_prompt() -> String {
    format!(
        "{}\n\nJSON Schema (`open-findings.schema.json`):\n```json\n{}\n```",
        PROMPT_OPEN_AUDIT.trim(),
        OPEN_FINDINGS_SCHEMA_JSON.trim()
    )
}

/// Builds a neutral, deterministic repository overview from the already-computed file census,
/// detected toolchains, structural directory map, and inventory units.
fn build_neutral_repo_briefing(
    files: &[String],
    units: &[CodeUnit],
    dir_map: Option<&str>,
) -> Option<String> {
    if files.is_empty() && dir_map.is_none() {
        return None;
    }

    let mut out = String::new();
    let mut prod_total = 0usize;
    let mut lang_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut code_files: Vec<&String> = Vec::new();
    let mut top_subdirs: BTreeMap<String, (usize, std::collections::BTreeSet<String>)> =
        BTreeMap::new();

    for path in files {
        if excluded_reason(path).is_some() {
            continue;
        }
        prod_total += 1;
        let lang = detect_language(path);
        if lang != "other" {
            *lang_counts.entry(lang).or_insert(0) += 1;
        }
        if !NON_CODE_LANGUAGES.contains(&lang) && lang != "binary" {
            code_files.push(path);
            let mut parts = path.split('/').filter(|s| !s.is_empty());
            if let (Some(top), Some(sub), Some(_)) = (parts.next(), parts.next(), parts.next()) {
                let entry = top_subdirs.entry(top.to_owned()).or_default();
                entry.0 += 1;
                entry.1.insert(sub.to_owned());
            } else if let (Some(top), Some(_)) = (path.split('/').next(), path.split('/').nth(1)) {
                top_subdirs.entry(top.to_owned()).or_default().0 += 1;
            }
        }
    }

    let total_code_files = code_files.len();
    let mut code_files_by_group: BTreeMap<String, Vec<&String>> = BTreeMap::new();
    for path in code_files {
        let mut parts = path.split('/').filter(|s| !s.is_empty());
        let group = match (parts.next(), parts.next(), parts.next()) {
            (Some(top), Some(sub), Some(_))
                if top_subdirs.get(top).is_some_and(|(count, subs)| {
                    subs.len() >= 2 && (*count * 10 >= total_code_files * 3 || subs.len() >= 4)
                }) =>
            {
                format!("{top}/{sub}")
            }
            (Some(top), Some(_), _) => top.to_owned(),
            _ => "<root>".to_owned(),
        };
        code_files_by_group.entry(group).or_default().push(path);
    }

    if !files.is_empty() {
        let mut ranked_langs: Vec<(&'static str, usize)> = lang_counts.into_iter().collect();
        ranked_langs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        let lang_summary: Vec<String> = ranked_langs
            .into_iter()
            .take(8)
            .map(|(lang, count)| format!("{lang} ({count})"))
            .collect();
        out.push_str(&format!(
            "Repository census: {} listed file(s), {} production file(s)",
            files.len(),
            prod_total
        ));
        if !lang_summary.is_empty() {
            out.push_str(&format!(" — top languages: {}", lang_summary.join(", ")));
        }
        out.push_str(".\n");

        let tc = detect_polyglot_toolchains(files);
        if !tc.toolchains.is_empty() {
            let manifests: Vec<&str> = tc.manifests.iter().take(10).map(String::as_str).collect();
            out.push_str(&format!(
                "Detected toolchains: {} (manifests: {}).\n",
                tc.toolchains.join(", "),
                manifests.join(", ")
            ));
        }
    }

    if let Some(map) = dir_map {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(map);
    }

    // Collect symbol names per path from the already-computed neutral inventory.
    let mut symbols_by_path: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for u in units {
        if u.excluded.is_some() {
            continue;
        }
        if let Some(ref sym) = u.symbol {
            let entry = symbols_by_path.entry(u.path.as_str()).or_default();
            if entry.len() < 4 && !entry.contains(&sym.as_str()) {
                entry.push(sym.as_str());
            }
        }
    }

    // Sample production source files round-robin across top-level directories so large
    // repositories expose core source modules across every subsystem on turn 1.
    let mut groups: Vec<(String, Vec<&String>)> = code_files_by_group.into_iter().collect();
    groups.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));

    let mut sample: Vec<&String> = Vec::with_capacity(MAX_BRIEFING_MODULE_FILES);
    let mut idx = 0usize;
    loop {
        let mut added_any = false;
        for (_, group_files) in &groups {
            if sample.len() >= MAX_BRIEFING_MODULE_FILES {
                break;
            }
            if let Some(f) = group_files.get(idx) {
                sample.push(*f);
                added_any = true;
            }
        }
        if !added_any || sample.len() >= MAX_BRIEFING_MODULE_FILES {
            break;
        }
        idx += 1;
    }

    if !sample.is_empty() {
        out.push_str("\nRepresentative production source files across subsystems:\n");
        for path in sample {
            let lang = detect_language(path);
            if let Some(syms) = symbols_by_path.get(path.as_str())
                && !syms.is_empty()
            {
                out.push_str(&format!("- {path} ({lang}; {})\n", syms.join(", ")));
            } else {
                out.push_str(&format!("- {path} ({lang})\n"));
            }
        }
    }

    (!out.trim().is_empty()).then_some(out)
}

/// Clean open-source read-only agent audit strategy.
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenBaselineStrategy;

impl OpenBaselineStrategy {
    #[must_use]
    pub fn build_user_prompt(
        &self,
        repo_name: &str,
        dir_map: Option<&str>,
        change: Option<&crate::change::ChangeSet>,
    ) -> String {
        self.build_audit_user_prompt(None, repo_name, dir_map, None, change)
    }

    #[must_use]
    pub fn build_audit_user_prompt(
        &self,
        canonical_repo: Option<&Path>,
        repo_name: &str,
        dir_map: Option<&str>,
        repo_briefing: Option<&str>,
        change: Option<&crate::change::ChangeSet>,
    ) -> String {
        self.build_audit_user_prompt_with_scope(
            canonical_repo,
            repo_name,
            dir_map,
            repo_briefing,
            None,
            change,
        )
    }

    #[must_use]
    fn build_audit_user_prompt_with_scope(
        &self,
        canonical_repo: Option<&Path>,
        repo_name: &str,
        dir_map: Option<&str>,
        repo_briefing: Option<&str>,
        prod_file_count: Option<usize>,
        change: Option<&crate::change::ChangeSet>,
    ) -> String {
        let mut out = format!(
            "Perform a read-only defensive static code audit of repository `{repo_name}` for its maintainers.\n\
             Inspect source code directly using `ls`, `find`, `grep`, and `read` before reporting any finding.\n\
             All tool paths and output `locations[].path` values are relative to the repository root (never prepend `{repo_name}/` unless that subdirectory exists inside the repository).\n"
        );
        if let Some(chg) = change {
            out.push('\n');
            out.push_str(&chg.note(80));
            out.push('\n');
            if let Some(root) = canonical_repo
                && let Some(excerpts) = chg.render_hunk_excerpts(root, 16, 240, 8_192)
            {
                out.push_str(
                    "\nChanged line previews (`*` marks changed lines; inspect full enclosing functions, callers, callees, and sibling branches with `read` and `grep`):\n",
                );
                out.push_str(&excerpts);
            }
            out.push_str(
                "\nChange-audit requirements:\n\
                 - Inspect every changed file and every changed hunk in full enclosing-function context, tracing callers, callees, and validation checks. Do not stop after inspecting only one hunk or emitting one low/medium log issue when other changed branches remain.\n\
                 - Anchor `locations[0]` tightly to the exact defective check or sink statement. If the sink sits adjacent to or upstream/downstream of a changed hunk, include the triggering changed range in `locations[1..]`.\n\
                 - Assign specific concrete CWE IDs matching the root cause (avoid abstract umbrella/meta CWEs such as CWE-693, CWE-184, CWE-707, CWE-664, or CWE-284).\n",
            );
        } else {
            if let Some(briefing) = repo_briefing {
                out.push('\n');
                out.push_str(briefing.trim_end());
                out.push('\n');
            } else if let Some(map) = dir_map {
                out.push('\n');
                out.push_str(map.trim_end());
                out.push('\n');
            }
            let is_small = prod_file_count.is_some_and(|n| n <= SMALL_REPO_FILE_THRESHOLD);
            if is_small {
                out.push_str(
                    "\nSmall-repository audit discipline:\n\
                     - Read every relevant non-test source file directly with `read` and verify caller guards across the full call chain before concluding.\n\
                     - Report only confirmed, unblocked defects; return `{\"findings\": []}` if every path enforces proper checks.\n",
                );
            } else {
                out.push_str(
                    "\nMulti-surface coverage requirement:\n\
                     - Do not stop after only 3-4 tool rounds or after finding 1-2 issues while other subsystems remain uninspected. Use parallel `grep` (with `glob` and `context_lines`) and `read` batches across subsystems.\n\
                     - Before concluding, verify every applicable surface present in this repository:\n\
                       1. Entrypoints, HTTP/RPC/WebSocket servers, authentication, session/token handling, middleware filters, origin/CORS/redirect checks.\n\
                       2. Authorization, role/ownership enforcement, ORM filter merging, and resource scoping.\n\
                       3. Filesystem path resolution, symlink containment, archive extraction, upload/download, and external tool/VCS helpers.\n\
                       4. Subprocess invocations, AST/expression evaluators, templates, database queries, and outbound server HTTP fetches.\n\
                       5. Parsers, deserializers, cryptographic/TLS handshakes, and native C/C++/Rust arithmetic, buffer, and pointer bounds.\n\
                     - Inside any large high-risk file (routers, middleware, parsers, evaluators, ORM adapters), read remaining sections so later handler functions and secondary sinks are also checked.\n",
                );
            }
        }
        out.push_str(
            "\nOnly after completing full surface verification across the relevant files, return ONLY one valid JSON object matching `open-findings.schema.json` (or `{\"findings\": []}` if no confirmed defects remain).\n",
        );
        out
    }
}

fn resolve_open_finding_path(
    canonical_repo: &Path,
    canon_root: &Path,
    listed_files: &[String],
    repo_name: &str,
    raw_path: &str,
) -> Option<String> {
    let p = raw_path.trim();
    if p.is_empty() || p.starts_with('/') || p.contains("..") || p.contains('\0') {
        return None;
    }

    let is_confined_file = |candidate: &str| -> bool {
        let joined = canonical_repo.join(candidate);
        if !joined.is_file() {
            return false;
        }
        std::fs::canonicalize(&joined)
            .map(|c| c.starts_with(canon_root))
            .unwrap_or(false)
    };

    if is_confined_file(p) {
        return Some(p.to_owned());
    }

    if !repo_name.is_empty()
        && let Some(stripped) = p.strip_prefix(&format!("{repo_name}/"))
        && !stripped.is_empty()
        && is_confined_file(stripped)
    {
        return Some(stripped.to_owned());
    }

    let suffix = format!("/{p}");
    let mut matches: Vec<&String> = listed_files
        .iter()
        .filter(|cand| cand.as_str() == p || cand.ends_with(&suffix))
        .collect();
    matches.dedup();
    if matches.len() == 1 && is_confined_file(matches[0]) {
        return Some(matches[0].clone());
    }

    None
}

fn finding_preference_key(f: &OutputFinding) -> (usize, u64, usize) {
    let span = f
        .primary_location()
        .map(|l| l.end_line.saturating_sub(l.start_line))
        .unwrap_or(u64::MAX);
    // Lower tuple is preferred: higher severity, narrower exact line range, richer evidence.
    (
        severity_order(&f.severity),
        span,
        usize::MAX - f.evidence.len(),
    )
}

fn findings_are_duplicates(a: &OutputFinding, b: &OutputFinding) -> bool {
    let (Some(pa), Some(pb)) = (a.primary_location(), b.primary_location()) else {
        return false;
    };
    if pa.path != pb.path {
        return false;
    }
    if pa.start_line > pb.end_line || pb.start_line > pa.end_line {
        return false;
    }
    match (cwe_family(&a.cwe), cwe_family(&b.cwe)) {
        (Some(fa), Some(fb)) => fa == fb,
        (None, None) => a.title.trim().eq_ignore_ascii_case(b.title.trim()),
        _ => a.title.trim().eq_ignore_ascii_case(b.title.trim()),
    }
}

fn validate_and_sort_open_findings(
    canonical_repo: &Path,
    listed_files: &[String],
    repo_name: &str,
    raw: Vec<OutputFinding>,
) -> Vec<OutputFinding> {
    let canon_root =
        std::fs::canonicalize(canonical_repo).unwrap_or_else(|_| canonical_repo.to_path_buf());
    let mut valid: Vec<OutputFinding> = Vec::with_capacity(raw.len());

    for mut f in raw {
        f.locations = f
            .locations
            .into_iter()
            .filter_map(|mut loc| {
                let repaired = resolve_open_finding_path(
                    canonical_repo,
                    &canon_root,
                    listed_files,
                    repo_name,
                    &loc.path,
                )?;
                loc.path = repaired;
                Some(loc)
            })
            .collect();
        if f.locations.is_empty() {
            continue;
        }
        if let Some(existing) = valid
            .iter_mut()
            .find(|prev| findings_are_duplicates(prev, &f))
        {
            if finding_preference_key(&f) < finding_preference_key(existing) {
                *existing = f;
            }
            continue;
        }
        valid.push(f);
    }

    valid.sort_by(|a, b| {
        severity_order(&a.severity)
            .cmp(&severity_order(&b.severity))
            .then_with(|| {
                let ap = a.primary_location().map(|l| l.path.as_str()).unwrap_or("");
                let bp = b.primary_location().map(|l| l.path.as_str()).unwrap_or("");
                ap.cmp(bp)
            })
            .then_with(|| {
                let al = a.primary_location().map(|l| l.start_line).unwrap_or(0);
                let bl = b.primary_location().map(|l| l.start_line).unwrap_or(0);
                al.cmp(&bl)
            })
            .then_with(|| a.title.cmp(&b.title))
    });
    valid
}

impl AuditStrategy for OpenBaselineStrategy {
    fn execute<'a>(
        &'a self,
        ctx: AuditExecutionContext<'a>,
    ) -> Pin<Box<dyn Future<Output = StrategyOutcome> + Send + 'a>> {
        Box::pin(async move {
            let listed = list_files(
                ctx.canonical_repo,
                ctx.config.large_repo_files.max(MAX_COVERAGE_FILES),
            );
            let inv = build_inventory_with_scorer(
                ctx.canonical_repo,
                OPEN_MAX_INVENTORY_UNITS,
                ctx.change,
                ctx.profile.unit_risk_scorer(),
            );
            let mut scope_signals =
                summarize_scope_signals(inv.files.len(), &inv.units, ctx.change.is_some());
            scope_signals.files_counted = listed.files.len().max(scope_signals.files_counted);

            let agent_model = ctx.config.model_for_profile(AGENT_ROLE, ctx.profile);
            let agent_policy = ctx
                .policies
                .get(&agent_model)
                .cloned()
                .unwrap_or_else(|| generic_policy(&agent_model));
            let dir_map = build_structural_directory_map(&listed.files, 24);
            let repo_briefing =
                build_neutral_repo_briefing(&listed.files, &inv.units, dir_map.as_deref());
            let repo_name = ctx
                .canonical_repo
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("repository");

            if let Some(ref b) = ctx.bus {
                b.emit(AuditEvent::StageStarted {
                    stage: "agent".to_owned(),
                    detail: format!("running read-only baseline audit ({agent_model})"),
                });
            }

            let remaining_secs = ctx
                .deadline
                .saturating_duration_since(Instant::now())
                .as_secs()
                .max(1);
            let prod_file_count = listed
                .files
                .iter()
                .filter(|p| excluded_reason(p).is_none())
                .count();
            let outcome = run_agent_session(
                ctx.canonical_repo,
                AgentSessionSpec {
                    label: "single-agent".to_owned(),
                    model_id: agent_model.clone(),
                    policy: agent_policy,
                    system_prompt: build_open_system_prompt(),
                    user_prompt: self.build_audit_user_prompt_with_scope(
                        Some(ctx.canonical_repo),
                        repo_name,
                        dir_map.as_deref(),
                        repo_briefing.as_deref(),
                        Some(prod_file_count),
                        ctx.change,
                    ),
                    final_turn_prompt: PROMPT_OPEN_OUTPUT.trim().to_owned(),
                    token_budget: ctx.token_plan.tokens,
                    cost_cap_micro_usd: ctx.ledger.remaining_cost_cap_micro_usd(),
                    wall_clock_seconds: remaining_secs,
                    max_turns: DEFAULT_MAX_TURNS,
                },
                Arc::clone(&ctx.provider),
                ctx.bus.clone(),
                ctx.cancel_rx.clone(),
            )
            .await;

            let read_paths = outcome.read_paths;
            let mut findings = Vec::new();
            let mut sessions_answered = 0usize;
            let mut sessions_failed = 0usize;
            let mut agent_had_answer = false;
            let mut engine_err_msg = None;

            if let Some(doc) = outcome.findings_document {
                sessions_answered = 1;
                agent_had_answer = true;
                let parsed = parse_agent_findings_array(
                    &doc,
                    ROUTE_AGENT,
                    ENGINE_AGENT,
                    ctx.repo_prefixes,
                    1,
                );
                findings = validate_and_sort_open_findings(
                    ctx.canonical_repo,
                    &listed.files,
                    repo_name,
                    parsed,
                );
                if let Some(ref b) = ctx.bus {
                    for f in &findings {
                        let (path, start_line) = f
                            .primary_location()
                            .map(|loc| (loc.path.clone(), loc.start_line))
                            .unwrap_or_default();
                        b.emit(AuditEvent::FindingDiscovered {
                            severity: f.severity.clone(),
                            title: f.title.clone(),
                            path,
                            start_line,
                            cwe: f.cwe.clone(),
                        });
                    }
                    b.emit(AuditEvent::BudgetSnapshot {
                        committed_tokens: ctx.ledger.committed_tokens(),
                        spent_micro_usd: ctx.ledger.spent_micro_usd(),
                        hard_cap_micro_usd: ctx.ledger.hard_cost_cap_micro_usd,
                        findings_count: findings.len(),
                        calls_succeeded: ctx.ledger.calls_succeeded(),
                        calls_failed: ctx.ledger.calls_failed(),
                    });
                }
            } else {
                sessions_failed = 1;
                if let Some(err) = outcome.error {
                    engine_err_msg = Some(err);
                }
            }

            let stop_reason = match outcome.stop_reason {
                TurnStopReason::Cancelled => STOP_INTERRUPTED.to_owned(),
                TurnStopReason::WallClockLimit => STOP_WALL_CLOCK.to_owned(),
                TurnStopReason::HardBudgetLimit => {
                    if ctx.ledger.fatal_provider_error().is_some() {
                        STOP_PROVIDER.to_owned()
                    } else if ctx.ledger.hard_cost_cap_micro_usd.is_some() {
                        STOP_BUDGET.to_owned()
                    } else {
                        STOP_TOKENS.to_owned()
                    }
                }
                TurnStopReason::CompletedAfterFinalTurn => {
                    if ctx.ledger.fatal_provider_error().is_some() {
                        STOP_PROVIDER.to_owned()
                    } else if ctx.ledger.soft_stop_reached() || ctx.ledger.hard_cap_reached() {
                        if ctx.ledger.hard_cost_cap_micro_usd.is_some() {
                            STOP_BUDGET.to_owned()
                        } else {
                            STOP_TOKENS.to_owned()
                        }
                    } else {
                        STOP_DONE.to_owned()
                    }
                }
                TurnStopReason::ProviderFatalError => {
                    if ctx.ledger.fatal_provider_error().is_some() {
                        STOP_PROVIDER.to_owned()
                    } else {
                        STOP_ENGINE.to_owned()
                    }
                }
                _ => {
                    if *ctx.cancel_rx.borrow() {
                        STOP_INTERRUPTED.to_owned()
                    } else if ctx.ledger.fatal_provider_error().is_some() {
                        STOP_PROVIDER.to_owned()
                    } else if Instant::now() >= ctx.deadline {
                        STOP_WALL_CLOCK.to_owned()
                    } else {
                        STOP_DONE.to_owned()
                    }
                }
            };

            if let Some(ref b) = ctx.bus {
                b.emit(AuditEvent::StageCompleted {
                    stage: "agent".to_owned(),
                    detail: format!(
                        "{} finding(s), {} file(s) read",
                        findings.len(),
                        read_paths.len()
                    ),
                });
            }

            StrategyOutcome {
                findings,
                read_paths: read_paths.clone(),
                stop_reason,
                skipped: Vec::new(),
                agent_had_answer,
                engine_err_msg,
                units_changed: inv.units_changed,
                units_context: inv.units_context,
                scope_signals,
                units_json: json!({
                    "kind": UNITS_AGENT,
                    "checked": sessions_answered,
                    "failed": sessions_failed,
                    "total": sessions_answered + sessions_failed,
                    "files_read": read_paths.len(),
                }),
                unit_coverage: None,
                extra_out_files: Default::default(),
                done_sentence_override: None,
            }
        })
    }
}

/// Default open-source `AuditProfile` for `sentrytower-scanner`.
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenProfile;

static OPEN_STRATEGY: OpenBaselineStrategy = OpenBaselineStrategy;
static NEUTRAL_SCORER: NeutralUnitScorer = NeutralUnitScorer;
static CODEX_AUTH_EXT: CodexAuthExtension = CodexAuthExtension;

impl AuditProfile for OpenProfile {
    fn tool_name(&self) -> &str {
        "sentrytower-scanner"
    }

    fn tool_display_name(&self) -> &str {
        "SentryTower Scanner"
    }

    fn tool_version(&self) -> &str {
        crate::VERSION
    }

    fn allen_version(&self) -> &str {
        crate::ALLEN_VERSION
    }

    fn catalog(&self) -> &'static CatalogBundle {
        open_catalog()
    }

    fn default_role_model(&self, role: &str) -> Option<String> {
        purpose_model_id_for_audit_role(role)
            .or_else(|| {
                (role == "default").then(|| self.catalog().purpose_model_id("code_audit_default"))
            })
            .map(str::to_owned)
    }

    fn accepted_roles(&self) -> &[&str] {
        OPEN_ROLES
    }

    fn roles_for_route(&self, _route: &str) -> &[&str] {
        OPEN_ROLES
    }

    fn supported_routes(&self) -> &[&str] {
        &[ROUTE_AGENT]
    }

    fn default_route(
        &self,
        _non_excluded_files: usize,
        _changed_mode: bool,
        _large_repo_files: usize,
    ) -> &str {
        ROUTE_AGENT
    }

    fn unit_risk_scorer(&self) -> &dyn UnitRiskScorer {
        &NEUTRAL_SCORER
    }

    fn resolve_cwe_family(&self, cwes: &[String]) -> Option<String> {
        cwe_family(cwes)
    }

    fn non_schema_400_predicate(&self) -> Option<NonSchema400Predicate> {
        Some(Arc::new(|msg| {
            crate::agent::runner::is_upstream_safety_filter_block(msg)
        }))
    }

    fn strategy(&self) -> &dyn AuditStrategy {
        &OPEN_STRATEGY
    }

    fn auth_extension(&self) -> Option<&dyn ProviderAuthExtension> {
        Some(&CODEX_AUTH_EXT)
    }

    fn auth_extension_arc(&self) -> Option<Arc<dyn ProviderAuthExtension>> {
        Some(Arc::new(CodexAuthExtension))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::change::from_document;
    use crate::findings::{NOT_VERIFIED, OutputLocation};
    use serde_json::json;
    use tempfile::TempDir;

    fn mk_finding(
        title: &str,
        severity: &str,
        cwe: &[&str],
        path: &str,
        start: u64,
        end: u64,
        evidence: &str,
    ) -> OutputFinding {
        OutputFinding {
            rank: 1,
            title: title.to_owned(),
            severity: severity.to_owned(),
            cwe: cwe.iter().map(|s| (*s).to_owned()).collect(),
            locations: vec![OutputLocation {
                path: path.to_owned(),
                start_line: start,
                end_line: end,
                note: None,
            }],
            evidence: evidence.to_owned(),
            exploit_conditions: String::new(),
            engine: ENGINE_AGENT.to_owned(),
            route: ROUTE_AGENT.to_owned(),
            confidence: None,
            verification_verdict: None,
            verification_votes: None,
            tier: 1,
            verification_status: NOT_VERIFIED.to_owned(),
            verification_reason: None,
            unit: None,
        }
    }

    #[test]
    fn open_system_prompt_exceeds_cache_threshold_embeds_schema_and_uses_defensive_wording() {
        let sys = build_open_system_prompt();
        assert!(
            sys.len() >= 4_500,
            "system prompt ({} chars) should exceed 1,024-token cache prefix threshold",
            sys.len()
        );
        assert!(sys.contains("open-findings.schema.json"));
        assert!(sys.contains("\"locations\""));

        let combined = format!("{PROMPT_OPEN_AUDIT}\n{PROMPT_OPEN_OUTPUT}").to_ascii_lowercase();
        for forbidden in [
            "exploit",
            "payload",
            "attacker",
            "attack",
            "bypass",
            "weaponize",
            "malicious",
            "break out",
            "injection",
            "gadget",
            "stack exhaustion",
            "shell command",
        ] {
            assert!(
                !combined.contains(forbidden),
                "open prompt must stay defensive and omit offensive trigger word: {forbidden}"
            );
        }
        let words: std::collections::BTreeSet<&str> = combined
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| !w.is_empty())
            .collect();
        for acronym in ["rce", "uaf", "xss", "ssrf"] {
            assert!(
                !words.contains(acronym),
                "open prompt must stay defensive and omit acronym: {acronym}"
            );
        }
    }

    #[test]
    fn build_audit_user_prompt_surfaces_changed_ranges_and_neutral_briefing() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("src/auth")).unwrap();
        std::fs::create_dir_all(dir.path().join("pkg/net")).unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname=\"demo\"\n").unwrap();
        std::fs::write(
            dir.path().join("src/auth/login.rs"),
            "pub fn login(u: &str) -> bool {\n    !u.is_empty()\n}\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("pkg/net/fetch.rs"),
            "pub fn fetch(url: &str) {\n    let _ = url;\n}\n",
        )
        .unwrap();

        let listed = list_files(dir.path(), 100);
        let inv = build_inventory_with_scorer(dir.path(), 64, None, &NeutralUnitScorer);
        let dir_map = build_structural_directory_map(&listed.files, 24);
        let briefing =
            build_neutral_repo_briefing(&listed.files, &inv.units, dir_map.as_deref()).unwrap();

        assert!(briefing.contains("rust (2)"));
        assert!(briefing.contains("cargo"));
        assert!(briefing.contains("src/auth/login.rs"));
        assert!(briefing.contains("pkg/net/fetch.rs"));

        let full_prompt = OpenBaselineStrategy.build_audit_user_prompt(
            Some(dir.path()),
            "repo",
            dir_map.as_deref(),
            Some(&briefing),
            None,
        );
        assert!(!full_prompt.contains("Stop calling tools"));
        assert!(full_prompt.contains("never prepend `repo/`"));
        assert!(full_prompt.contains("src/auth/login.rs"));

        let small_prompt = OpenBaselineStrategy.build_audit_user_prompt_with_scope(
            Some(dir.path()),
            "repo",
            dir_map.as_deref(),
            Some(&briefing),
            Some(2),
            None,
        );
        assert!(small_prompt.contains("Small-repository audit discipline"));

        let large_prompt = OpenBaselineStrategy.build_audit_user_prompt_with_scope(
            Some(dir.path()),
            "repo",
            dir_map.as_deref(),
            Some(&briefing),
            Some(80),
            None,
        );
        assert!(large_prompt.contains("Multi-surface coverage requirement"));

        let chg = from_document(&json!({
            "base": "a",
            "head": "b",
            "files": [{ "path": "src/auth/login.rs", "lines": [[2, 2]] }]
        }))
        .unwrap();
        let chg_prompt = OpenBaselineStrategy.build_audit_user_prompt(
            Some(dir.path()),
            "repo",
            dir_map.as_deref(),
            Some(&briefing),
            Some(&chg),
        );
        assert!(chg_prompt.contains("src/auth/login.rs: lines 2"));
        assert!(chg_prompt.contains("*    2│    !u.is_empty()"));
        assert!(!chg_prompt.contains("Stop calling tools"));
    }

    #[test]
    fn validate_and_sort_repairs_unique_paths_and_dedups_overlapping_cwe_family() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("src/api")).unwrap();
        std::fs::create_dir_all(dir.path().join("a")).unwrap();
        std::fs::create_dir_all(dir.path().join("b")).unwrap();
        std::fs::write(dir.path().join("src/api/handler.py"), "x = 1\n").unwrap();
        std::fs::write(dir.path().join("a/dup.py"), "y = 1\n").unwrap();
        std::fs::write(dir.path().join("b/dup.py"), "y = 2\n").unwrap();

        let listed = vec![
            "a/dup.py".to_owned(),
            "b/dup.py".to_owned(),
            "src/api/handler.py".to_owned(),
        ];

        let raw = vec![
            // Repairable via repo prefix strip ("repo/src/api/handler.py" -> "src/api/handler.py").
            mk_finding(
                "Broad range",
                "medium",
                &["CWE-78"],
                "repo/src/api/handler.py",
                1,
                20,
                "short",
            ),
            // Duplicate overlapping same file & CWE family, narrower & higher severity: wins dedup.
            mk_finding(
                "Exact sink",
                "high",
                &["CWE-78"],
                "api/handler.py",
                10,
                12,
                "detailed sink evidence",
            ),
            // Different CWE on same overlapping lines: kept alongside!
            mk_finding(
                "Path bug",
                "high",
                &["CWE-22"],
                "src/api/handler.py",
                10,
                12,
                "path traversal",
            ),
            // Ambiguous suffix ("dup.py" matches both a/dup.py and b/dup.py): dropped safely.
            mk_finding("Ambiguous", "low", &["CWE-20"], "dup.py", 1, 1, "bad path"),
        ];

        let out = validate_and_sort_open_findings(dir.path(), &listed, "repo", raw);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].title, "Exact sink");
        assert_eq!(out[0].locations[0].path, "src/api/handler.py");
        assert_eq!(out[1].title, "Path bug");
    }
}
