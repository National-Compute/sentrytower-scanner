//! Top-level audit coordinator: repository validation, provider metering, strategy execution,
//! atomic output writing (`run.json`, `findings.json`, `findings.sarif`, `report.md`, `report.html`),
//! and exact CLI exit codes.

use crate::budget::micros_to_usd;
use crate::change::ChangeSet;
use crate::config::Config;
use crate::coverage::{
    MAX_COVERAGE_FILES, build_coverage_record, cache_hit_ratio, unit_coverage_fraction,
};
use crate::events::{AuditEvent, AuditEventBus};
use crate::findings::{OutputFinding, at_or_above, findings_document_with};
use crate::html_report::html_report_with;
use crate::identity::enclosing_unit;
use crate::paths::{detect_language, excluded_reason};
use crate::profile::{AuditExecutionContext, AuditProfile, RunInitContext};
use crate::provider::{MeteredProvider, RunBudgetLedger};
use crate::report::markdown_report_with;
use crate::result::{
    STATUS_COMPLETE, STATUS_FAILED, STATUS_INCOMPLETE, STATUS_INTERRUPTED, STATUS_PARTIAL,
    STOP_BUDGET, STOP_DONE, STOP_ENGINE, STOP_INTERRUPTED, STOP_PROVIDER, STOP_TOKENS,
    STOP_WALL_CLOCK, build_result_json_with_diagnostics, failed_calls_failure_for_run,
    provider_failure, stop_text_with,
};
use crate::router::{ROUTE_AGENT, decide_with};
use crate::sarif::sarif_document_with;
use crate::strategy::OpenProfile;
use chrono::Utc;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

pub const RUN_SCHEMA_VERSION: &str = "1.2.0";
pub const RUN_FILE: &str = "run.json";

pub const EXIT_OK: i32 = 0;
pub const EXIT_FINDINGS: i32 = 1;
pub const EXIT_USAGE: i32 = 2;
pub const EXIT_ENVIRONMENT: i32 = 3;
pub const EXIT_RUN_FAILED: i32 = 4;
pub const EXIT_INTERRUPTED: i32 = 130;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutputFormat {
    Json,
    Sarif,
    Markdown,
    Html,
}

impl OutputFormat {
    pub const ALL: [Self; 4] = [Self::Json, Self::Sarif, Self::Markdown, Self::Html];

    pub const fn file_name(self) -> &'static str {
        match self {
            Self::Json => "findings.json",
            Self::Sarif => "findings.sarif",
            Self::Markdown => "report.md",
            Self::Html => "report.html",
        }
    }

    pub const fn key_name(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Sarif => "sarif",
            Self::Markdown => "markdown",
            Self::Html => "html",
        }
    }
}

pub fn parse_formats(raw: &str) -> Result<Vec<OutputFormat>, String> {
    let parts: Vec<String> = raw
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return Err("give at least one format".to_owned());
    }
    if parts.len() == 1 && parts[0] == "all" {
        return Ok(OutputFormat::ALL.to_vec());
    }
    let mut out = Vec::new();
    for p in parts {
        let fmt = match p.as_str() {
            "json" => OutputFormat::Json,
            "sarif" => OutputFormat::Sarif,
            "md" | "markdown" => OutputFormat::Markdown,
            "html" => OutputFormat::Html,
            other => {
                return Err(format!(
                    "unknown format {other:?}; use json, sarif, markdown, html or all"
                ));
            }
        };
        if !out.contains(&fmt) {
            out.push(fmt);
        }
    }
    Ok(out)
}

#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct AuditError {
    pub message: String,
    pub exit_code: i32,
}

impl AuditError {
    pub fn new(message: impl Into<String>, exit_code: i32) -> Self {
        Self {
            message: message.into(),
            exit_code,
        }
    }
}

#[derive(Clone, Debug)]
pub struct AuditRequest {
    pub repository: PathBuf,
    pub out_dir: PathBuf,
    pub formats: Vec<OutputFormat>,
    pub sarif_category: String,
    pub sarif_path_prefix: String,
    pub change: Option<ChangeSet>,
    pub fail_on: Option<String>,
    pub quiet: bool,
    pub verbose: bool,
}

#[derive(Clone, Debug)]
pub struct AuditOutcome {
    pub findings: Vec<OutputFinding>,
    pub run: Value,
    pub files: BTreeMap<String, PathBuf>,
    pub exit_code: i32,
}

pub fn validate_out_dir(out_dir: &Path, canonical_repo: &Path) -> Result<(), AuditError> {
    // A trailing slash would make the symlink checks below look at the link's target.
    let out_dir = &out_dir.components().collect::<PathBuf>();
    let absolute = std::path::absolute(out_dir).map_err(|e| {
        AuditError::new(
            format!(
                "the output folder {} cannot be resolved: {e}",
                out_dir.display()
            ),
            EXIT_ENVIRONMENT,
        )
    })?;
    // The audited repository is untrusted: its symlinks must not choose where reports go.
    for path in absolute.ancestors() {
        if path.is_symlink()
            && path
                .parent()
                .and_then(|p| p.canonicalize().ok())
                .is_some_and(|p| p.starts_with(canonical_repo))
        {
            return Err(AuditError::new(
                format!(
                    "the output folder goes through symlink {} inside the repository",
                    path.display()
                ),
                EXIT_USAGE,
            ));
        }
    }

    if let Ok(meta) = std::fs::symlink_metadata(out_dir) {
        if meta.file_type().is_symlink() {
            return Err(AuditError::new(
                format!(
                    "the output folder {} is a symbolic link: give a regular folder",
                    out_dir.display()
                ),
                EXIT_USAGE,
            ));
        }
        if !meta.is_dir() {
            return Err(AuditError::new(
                format!("the output folder {} is not a folder", out_dir.display()),
                EXIT_ENVIRONMENT,
            ));
        }
    } else {
        std::fs::create_dir_all(out_dir).map_err(|e| {
            AuditError::new(
                format!(
                    "the output folder {} cannot be created: {e}",
                    out_dir.display()
                ),
                EXIT_ENVIRONMENT,
            )
        })?;
    }

    for name in [
        RUN_FILE,
        OutputFormat::Json.file_name(),
        OutputFormat::Sarif.file_name(),
        OutputFormat::Markdown.file_name(),
        OutputFormat::Html.file_name(),
    ] {
        let p = out_dir.join(name);
        if let Ok(meta) = std::fs::symlink_metadata(&p)
            && !meta.file_type().is_file()
        {
            return Err(AuditError::new(
                format!("{name} in {} is not a regular file", out_dir.display()),
                EXIT_USAGE,
            ));
        }
    }
    Ok(())
}

pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!(
        "{}.{}.tmp",
        path.extension().and_then(|e| e.to_str()).unwrap_or("out"),
        std::process::id()
    ));
    // The folder may come from the audited repository: never write through a planted link.
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => std::fs::File::create_new(&tmp)?.write_all(bytes)?,
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn atomic_write_json(path: &Path, val: &Value) -> Result<(), std::io::Error> {
    let serialized = serde_json::to_vec_pretty(val)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    atomic_write_bytes(path, &serialized)
}

/// Builds path prefixes representing the repository mount path so absolute paths reported by a
/// model can be normalized to repo-relative paths without stripping real subdirectories such as
/// `app/` when mounted at `/app`.
pub fn repo_prefixes(raw_repo: &Path, canonical_repo: &Path) -> Vec<String> {
    let mut prefixes = Vec::new();
    for p in [raw_repo, canonical_repo] {
        let s = p.to_string_lossy().replace('\\', "/");
        let trimmed = s.trim_end_matches('/');
        if !trimmed.is_empty() {
            let abs = format!("{trimmed}/");
            if !prefixes.contains(&abs) {
                prefixes.push(abs);
            }
            if let Some(no_lead) = trimmed.strip_prefix('/')
                && no_lead.contains('/')
                && !canonical_repo.join(no_lead).exists()
            {
                let rel = format!("{no_lead}/");
                if !prefixes.contains(&rel) {
                    prefixes.push(rel);
                }
            }
        }
    }
    prefixes
}

/// Ranks top-level directories by non-excluded source file count (descending).
pub fn select_top_code_directories(files: &[String], max_slices: usize) -> Vec<String> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for f in files {
        if excluded_reason(f).is_some() {
            continue;
        }
        if let Some((dir, _)) = f.split_once('/') {
            *counts.entry(dir.to_owned()).or_insert(0) += 1;
        }
    }
    let mut ranked: Vec<(String, usize)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked
        .into_iter()
        .take(max_slices)
        .map(|(dir, _)| dir)
        .collect()
}

/// Builds a compact structural directory overview listing top production code folders and entry files.
pub fn build_structural_directory_map(files: &[String], max_entries: usize) -> Option<String> {
    const WORKSPACE_CONTAINERS: &[&str] = &[
        "crates",
        "packages",
        "services",
        "apps",
        "modules",
        "libs",
        "lib",
        "plugins",
        "components",
        "cmd",
        "internal",
        "pkg",
        "src",
        "hoon",
        "contracts",
    ];
    const ROOT_ENTRY_HINTS: &[&str] = &[
        "main", "cli", "lint", "parse", "server", "app", "index", "exec", "auth", "verify",
        "valid", "http", "xml", "net", "io", "core",
    ];

    let prod_files: Vec<&String> = files
        .iter()
        .filter(|f| excluded_reason(f).is_none())
        .collect();
    if prod_files.is_empty() {
        return None;
    }

    let mut top_counts: BTreeMap<&str, (usize, BTreeSet<&str>)> = BTreeMap::new();
    for f in &prod_files {
        let parts: Vec<&str> = f.split('/').filter(|s| !s.is_empty()).collect();
        if let [top, sub, _, ..] = parts.as_slice() {
            let entry = top_counts.entry(top).or_default();
            entry.0 += 1;
            entry.1.insert(sub);
        } else if let [top, _] = parts.as_slice() {
            top_counts.entry(top).or_default().0 += 1;
        }
    }
    let dominant_top: Option<String> = top_counts
        .into_iter()
        .filter(|(_, (count, subs))| *count * 2 > prod_files.len() && subs.len() >= 3)
        .max_by_key(|(_, (count, _))| *count)
        .map(|(top, _)| top.to_ascii_lowercase());

    let mut per_dir: BTreeMap<String, (usize, BTreeMap<&'static str, usize>)> = BTreeMap::new();
    let mut root_source_files: Vec<(&str, &'static str)> = Vec::new();
    for f in &prod_files {
        let lang = detect_language(f);
        let parts: Vec<&str> = f.split('/').filter(|s| !s.is_empty()).collect();
        let key = match parts.as_slice() {
            [top, sub, _, ..]
                if WORKSPACE_CONTAINERS.contains(&top.to_ascii_lowercase().as_str())
                    || dominant_top.as_deref() == Some(top.to_ascii_lowercase().as_str()) =>
            {
                format!("{top}/{sub}/")
            }
            [top, _, ..] => format!("{top}/"),
            [single] => {
                if matches!(
                    lang,
                    "c" | "cpp"
                        | "rust"
                        | "go"
                        | "python"
                        | "typescript"
                        | "javascript"
                        | "java"
                        | "hoon"
                        | "zig"
                        | "php"
                        | "ruby"
                ) {
                    root_source_files.push((single, lang));
                }
                "<root>/".to_owned()
            }
            _ => "<root>/".to_owned(),
        };
        let entry = per_dir.entry(key).or_insert_with(|| (0, BTreeMap::new()));
        entry.0 += 1;
        *entry.1.entry(lang).or_insert(0) += 1;
    }

    if per_dir.len() < 2 && root_source_files.len() < 3 {
        return None;
    }

    let mut ranked: Vec<(String, usize, &'static str)> = per_dir
        .into_iter()
        .map(|(dir, (count, langs))| {
            let primary_lang = langs
                .into_iter()
                .max_by_key(|&(_, n)| n)
                .map(|(l, _)| l)
                .unwrap_or("source");
            (dir, count, primary_lang)
        })
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let total_dirs = ranked.len();
    let shown = ranked.into_iter().take(max_entries.max(1));
    let mut out = String::from(
        "Repository subsystem layout (production source directories; inspect distinct entrypoints and critical paths before finalizing):\n",
    );
    for (dir, count, lang) in shown {
        out.push_str(&format!("- {dir} ({count} {lang} files)\n"));
    }
    if total_dirs > max_entries {
        out.push_str(&format!(
            "- ... ({} additional smaller directories)\n",
            total_dirs - max_entries
        ));
    }

    if !root_source_files.is_empty() {
        root_source_files.sort_by(|a, b| {
            let score = |name: &str| -> u8 {
                let lower = name.to_ascii_lowercase();
                let is_header = lower.ends_with(".h") || lower.ends_with(".hpp");
                let has_hint = ROOT_ENTRY_HINTS.iter().any(|h| lower.contains(h));
                match (is_header, has_hint) {
                    (false, true) => 3,
                    (false, false) => 2,
                    (true, true) => 1,
                    (true, false) => 0,
                }
            };
            score(b.0).cmp(&score(a.0)).then_with(|| a.0.cmp(b.0))
        });
        let total_root = root_source_files.len();
        let top_root: Vec<&str> = root_source_files
            .into_iter()
            .take(15)
            .map(|(name, _)| name)
            .collect();
        out.push_str("\nTop-level source entry files (");
        out.push_str(&total_root.to_string());
        out.push_str(" total): ");
        out.push_str(&top_root.join(", "));
        out.push('\n');
    }

    Some(out)
}

/// Runs an audit end-to-end using the supplied [`AuditProfile`], writes outputs atomically,
/// and returns the structured outcome and CLI exit code.
pub async fn run_audit_with_profile(
    config: &Config,
    request: &AuditRequest,
    bus: Option<AuditEventBus>,
    install_signals: bool,
    profile: &dyn AuditProfile,
) -> Result<AuditOutcome, AuditError> {
    run_audit_with_profile_cancellable(config, request, bus, install_signals, None, profile).await
}

/// Runs an audit end-to-end with an optional external cancellation watch receiver (such as
/// raw-mode terminal Ctrl+C from the TUI).
pub async fn run_audit_with_profile_cancellable(
    config: &Config,
    request: &AuditRequest,
    bus: Option<AuditEventBus>,
    install_signals: bool,
    external_cancel: Option<watch::Receiver<bool>>,
    profile: &dyn AuditProfile,
) -> Result<AuditOutcome, AuditError> {
    let started_instant = Instant::now();
    let started_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let tool_version = profile.tool_version();

    if !request.repository.is_dir() {
        return Err(AuditError::new(
            format!(
                "repository folder does not exist: {}",
                request.repository.display()
            ),
            EXIT_USAGE,
        ));
    }
    let canonical_repo = std::fs::canonicalize(&request.repository).map_err(|e| {
        AuditError::new(
            format!(
                "cannot resolve repository {}: {e}",
                request.repository.display()
            ),
            EXIT_USAGE,
        )
    })?;
    validate_out_dir(&request.out_dir, &canonical_repo)?;
    if request.formats.contains(&OutputFormat::Sarif) {
        crate::sarif::normalize_prefix(&request.sarif_path_prefix)
            .map_err(|e| AuditError::new(e, EXIT_USAGE))?;
    }

    config
        .validate_provider_invariants_for_profile(profile)
        .map_err(|e| AuditError::new(e.0, EXIT_USAGE))?;

    if let Some(ref b) = bus {
        b.emit(AuditEvent::StageStarted {
            stage: "index".to_owned(),
            detail: "Indexing repository files".to_owned(),
        });
    }

    let mut decision = decide_with(&canonical_repo, config.large_repo_files, |files, t| {
        profile
            .default_route(files, request.change.is_some(), t)
            .to_owned()
    })
    .map_err(|e| AuditError::new(e, EXIT_USAGE))?;
    let resolved_route = profile.resolve_route(
        config.force_route.as_deref(),
        request.change.is_some(),
        &decision.route,
    );
    decision.route = resolved_route.clone();
    let route = resolved_route;

    let auth_ext = profile.auth_extension();
    let (needs_standard_key, uses_custom_auth) = match auth_ext {
        Some(ext) => (
            ext.requires_standard_api_key(config, Some(&route), profile),
            ext.uses_custom_credential_route(config, Some(&route), profile),
        ),
        None => (true, false),
    };
    let (api_key_opt, api_key_source) = config.api_key();
    if needs_standard_key && api_key_opt.is_none() && config.provider.require_api_key {
        return Err(AuditError::new(
            format!(
                "no provider API key found: set {} in the environment",
                config.provider.api_key_env.join(" or ")
            ),
            EXIT_ENVIRONMENT,
        ));
    }
    let custom_source = if uses_custom_auth {
        let ext = auth_ext.expect("custom auth extension present");
        let src = ext.credential_source(config);
        if src.is_none() && config.provider.require_api_key {
            return Err(AuditError::new(
                ext.missing_credential_message(),
                EXIT_ENVIRONMENT,
            ));
        }
        src
    } else {
        None
    };
    let key_source = if uses_custom_auth && !needs_standard_key {
        custom_source
    } else {
        api_key_source.or(custom_source)
    };
    let api_key = api_key_opt.unwrap_or_default();

    config
        .check_cost_cap_for_profile(&route, profile)
        .map_err(|e| AuditError::new(e.0, EXIT_USAGE))?;

    let token_plan = config.token_plan_for_profile(&route, profile);
    let hard_cap_micro_usd = config.cost_cap_micro_usd_for_profile(&route, profile);
    let route_models = config.models_of_for_profile(&route, profile);
    let distinct_models: Vec<String> = route_models.values().cloned().collect();
    let policies = config
        .policies_for_profile(Some(&distinct_models), profile)
        .map_err(|e| AuditError::new(e.0, EXIT_USAGE))?;

    let strategy = profile.strategy();
    let mut prepared = strategy
        .prepare_run(&RunInitContext {
            canonical_repo: &canonical_repo,
            route: &route,
            hard_cap_micro_usd,
            token_plan: &token_plan,
        })
        .map_err(|e| AuditError::new(e, EXIT_ENVIRONMENT))?;

    let bus = if bus.is_none() && prepared.force_event_bus {
        Some(AuditEventBus::new(256))
    } else {
        bus
    };

    if let Some(ref b) = bus {
        b.emit(AuditEvent::RouteDecided {
            route: route.clone(),
            files_counted: decision.files_counted,
            more: decision.files_counted >= decision.counted_up_to,
        });
        b.emit(AuditEvent::StageCompleted {
            stage: "index".to_owned(),
            detail: format!("{} file(s) indexed", decision.files_counted),
        });
    }

    let ledger_token_cap = prepared
        .hard_token_cap_override
        .unwrap_or(Some(token_plan.tokens));
    let ledger = Arc::new(RunBudgetLedger::with_hooks(
        hard_cap_micro_usd,
        ledger_token_cap,
        policies.clone(),
        prepared.counting_mode,
        profile.catalog(),
        profile.auth_extension_arc(),
        profile.non_schema_400_predicate(),
    ));
    if prepared.prior_spent_micro_usd > 0
        || prepared.prior_committed_tokens > 0
        || prepared.prior_calls_succeeded > 0
        || prepared.prior_calls_failed > 0
    {
        ledger.seed_prior_totals(
            prepared.prior_spent_micro_usd,
            prepared.prior_committed_tokens,
            prepared.prior_calls_succeeded,
            prepared.prior_calls_failed,
        );
    }

    strategy.attach_progress_sink(&mut prepared, bus.as_ref(), &ledger, &route);
    let run_id = prepared.run_id.clone();

    let provider = MeteredProvider::build_http_with_profile(
        config,
        &api_key,
        Arc::clone(&ledger),
        policies.clone(),
        profile,
    )
    .map_err(|e| AuditError::new(e, EXIT_USAGE))?;

    let (cancel_tx, cancel_rx) = watch::channel(false);
    let deadline = Instant::now() + Duration::from_secs(config.budget.wall_clock_seconds.max(1));
    let mut signal_handle = None;
    if install_signals {
        let tx = cancel_tx.clone();
        signal_handle = Some(tokio::spawn(async move {
            #[cfg(unix)]
            {
                let mut sigterm =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => { let _ = tx.send(true); }
                    _ = async {
                        if let Some(ref mut s) = sigterm {
                            s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => { let _ = tx.send(true); }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
                let _ = tx.send(true);
            }
        }));
    }
    let ext_cancel_handle = external_cancel.map(|mut ext_rx| {
        if *ext_rx.borrow() {
            let _ = cancel_tx.send(true);
        }
        let tx = cancel_tx.clone();
        tokio::spawn(async move {
            while ext_rx.changed().await.is_ok() {
                if *ext_rx.borrow() {
                    let _ = tx.send(true);
                    break;
                }
            }
        })
    });

    let prefixes = repo_prefixes(&request.repository, &canonical_repo);
    let exec_ctx = AuditExecutionContext {
        canonical_repo: &canonical_repo,
        repository_arg: &request.repository,
        out_dir: &request.out_dir,
        repo_prefixes: &prefixes,
        route: &route,
        config,
        change: request.change.as_ref(),
        ledger: Arc::clone(&ledger),
        provider: Arc::clone(&provider),
        token_plan: token_plan.clone(),
        hard_cap_micro_usd,
        policies: &policies,
        bus: bus.clone(),
        cancel_rx: cancel_rx.clone(),
        deadline,
        files_counted: decision.files_counted,
        profile,
    };

    let outcome_data = strategy.execute(exec_ctx).await;

    if let Some(h) = signal_handle {
        h.abort();
    }
    if let Some(h) = ext_cancel_handle {
        h.abort();
    }

    let mut findings = outcome_data.findings;
    let read_paths = outcome_data.read_paths;
    let stop_reason = outcome_data.stop_reason;
    let skipped = outcome_data.skipped;
    let agent_had_answer = outcome_data.agent_had_answer;
    let engine_err_msg = outcome_data.engine_err_msg;
    let units_changed = outcome_data.units_changed;
    let units_context = outcome_data.units_context;
    let scope_signals = outcome_data.scope_signals;
    let units_json = outcome_data.units_json;
    let unit_coverage = outcome_data.unit_coverage;
    let done_sentence_override = outcome_data.done_sentence_override;

    // Filter findings outside change scope (if --changes / --changed is active).
    let mut findings_outside = 0usize;
    if let Some(ref chg) = request.change {
        let mut kept = Vec::with_capacity(findings.len());
        for f in findings {
            let overlaps = f
                .locations
                .iter()
                .any(|loc| chg.overlaps_within(&loc.path, loc.start_line, loc.end_line, 5));
            if overlaps {
                kept.push(f);
            } else {
                findings_outside += 1;
            }
        }
        findings = kept;
    }

    // Populate enclosing unit and sequential ranks on all output findings.
    for (idx, f) in findings.iter_mut().enumerate() {
        f.rank = idx + 1;
        if f.unit.is_none()
            && let Some(first) = f.primary_location()
        {
            f.unit = enclosing_unit(&canonical_repo, &first.path, first.start_line);
        }
    }

    let calls_succeeded = ledger.calls_succeeded();
    let calls_failed = ledger.calls_failed();
    let calls_total = calls_succeeded.saturating_add(calls_failed);
    let fatal_provider = ledger.fatal_provider_error();
    let failed_by_kind = ledger.failed_by_kind();
    let failed_by_http_status = ledger.failed_by_http_status();
    let error_samples = ledger.error_samples();
    let stages_completed_cleanly = !*cancel_rx.borrow()
        && fatal_provider.is_none()
        && engine_err_msg.is_none()
        && stop_reason == STOP_DONE
        && skipped.is_empty()
        && calls_succeeded > 0
        && (agent_had_answer || route != ROUTE_AGENT);
    let failed_calls_msg = failed_calls_failure_for_run(
        calls_total,
        calls_failed,
        &failed_by_kind,
        &error_samples,
        stages_completed_cleanly,
    );

    let (status, failure, final_stop_reason, exit_code) =
        if *cancel_rx.borrow() || stop_reason == STOP_INTERRUPTED {
            (
                STATUS_INTERRUPTED,
                Some("The run was interrupted.".to_owned()),
                STOP_INTERRUPTED,
                EXIT_INTERRUPTED,
            )
        } else if let Some((http_status, _)) = fatal_provider {
            let model = route_models
                .values()
                .next()
                .map(String::as_str)
                .unwrap_or(&config.default_model);
            (
                STATUS_FAILED,
                Some(provider_failure(http_status, model, key_source.as_deref())),
                STOP_PROVIDER,
                EXIT_RUN_FAILED,
            )
        } else if let Some(err) = engine_err_msg {
            (STATUS_INCOMPLETE, Some(err), STOP_ENGINE, EXIT_RUN_FAILED)
        } else if let Some(msg) = failed_calls_msg {
            (
                STATUS_INCOMPLETE,
                Some(msg),
                if stop_reason == STOP_DONE {
                    STOP_ENGINE
                } else {
                    stop_reason.as_str()
                },
                EXIT_RUN_FAILED,
            )
        } else if !agent_had_answer && route == ROUTE_AGENT {
            (
                STATUS_INCOMPLETE,
                Some("The agent session ended without a findings JSON answer.".to_owned()),
                STOP_ENGINE,
                EXIT_RUN_FAILED,
            )
        } else if !skipped.is_empty()
            || matches!(
                stop_reason.as_str(),
                STOP_BUDGET | STOP_TOKENS | STOP_WALL_CLOCK
            )
        {
            (STATUS_PARTIAL, None, stop_reason.as_str(), EXIT_OK)
        } else {
            (STATUS_COMPLETE, None, STOP_DONE, EXIT_OK)
        };

    let done_override = if status != STATUS_INCOMPLETE {
        done_sentence_override
    } else {
        None
    };
    let stop_sentence = stop_text_with(
        final_stop_reason,
        &route,
        hard_cap_micro_usd,
        Some(token_plan.tokens),
        Some(config.budget.wall_clock_seconds),
        fatal_provider.map(|(s, _)| s),
        status == STATUS_INCOMPLETE,
        done_override,
    );

    let spent_micro_usd = ledger.reported_spent_micro_usd();
    let provider_reported_micro_usd = ledger.provider_reported_spent_micro_usd();
    let result_obj = build_result_json_with_diagnostics(
        status,
        final_stop_reason,
        stop_sentence,
        failure.clone(),
        spent_micro_usd,
        hard_cap_micro_usd,
        &skipped,
        units_json,
        calls_total,
        calls_failed,
        token_plan.depth,
        &failed_by_kind,
        &failed_by_http_status,
        &error_samples,
    );

    let coverage_obj = build_coverage_record(
        &canonical_repo,
        &read_paths,
        unit_coverage.as_ref(),
        request.change.as_ref(),
    );
    let _ = MAX_COVERAGE_FILES;

    let ended_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let elapsed_secs = (started_instant.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
    let repo_name = canonical_repo
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("repository");

    let mut outputs_map = Map::new();
    outputs_map.insert("run".to_owned(), Value::String(RUN_FILE.to_owned()));
    for fmt in &request.formats {
        outputs_map.insert(
            fmt.key_name().to_owned(),
            Value::String(fmt.file_name().to_owned()),
        );
    }

    let mut run_map = Map::new();
    run_map.insert(
        "schema_version".to_owned(),
        Value::String(RUN_SCHEMA_VERSION.to_owned()),
    );
    run_map.insert(
        "tool".to_owned(),
        json!({ "name": "SentryTower", "version": tool_version }),
    );
    run_map.insert("run_id".to_owned(), Value::String(run_id));
    run_map.insert("status".to_owned(), Value::String(status.to_owned()));
    run_map.insert(
        "failure".to_owned(),
        failure.map(Value::String).unwrap_or(Value::Null),
    );
    run_map.insert("route".to_owned(), Value::String(route.clone()));
    run_map.insert(
        "stop".to_owned(),
        Value::String(final_stop_reason.to_owned()),
    );
    run_map.insert("started_at".to_owned(), Value::String(started_at));
    run_map.insert("ended_at".to_owned(), Value::String(ended_at));
    run_map.insert("seconds".to_owned(), json!(elapsed_secs));
    run_map.insert(
        "repository".to_owned(),
        json!({
            "name": repo_name,
            "files_counted": decision.files_counted,
            "counted_up_to": decision.counted_up_to,
        }),
    );
    run_map.insert("router".to_owned(), decision.record());
    run_map.insert("models".to_owned(), json!(route_models));
    run_map.insert(
        "configuration".to_owned(),
        config.record_with_profile(profile),
    );
    run_map.insert("budget_plan".to_owned(), token_plan.record());
    let input_tokens = ledger.input_tokens();
    let cache_read_tokens = ledger.cache_read_tokens();
    let cache_ratio = cache_hit_ratio(cache_read_tokens, input_tokens);
    let unit_fraction = unit_coverage_fraction(unit_coverage.as_ref());
    run_map.insert(
        "usage".to_owned(),
        json!({
            "total": {
                "input_tokens": input_tokens,
                "output_tokens": ledger.output_tokens(),
                "cache_read_tokens": cache_read_tokens,
                "cache_hit_ratio": cache_ratio,
                "total_tokens": ledger.committed_tokens(),
                "cost_micro_usd": spent_micro_usd,
                "cost_usd": micros_to_usd(spent_micro_usd),
                "reported_cost_micro_usd": provider_reported_micro_usd,
                "reported_cost_usd": micros_to_usd(provider_reported_micro_usd),
                "cost_source": ledger.cost_source_label(),
                "upstream_calls": calls_total,
                "failures": calls_failed,
            }
        }),
    );
    run_map.insert("scope_signals".to_owned(), json!(scope_signals));
    run_map.insert(
        "telemetry".to_owned(),
        json!({
            "checked_unit_fraction": unit_fraction,
            "scope_signals": scope_signals,
            "prompt_cache": {
                "cache_read_tokens": cache_read_tokens,
                "input_tokens": input_tokens,
                "cache_hit_ratio": cache_ratio,
            },
        }),
    );
    run_map.insert("outputs".to_owned(), Value::Object(outputs_map));
    run_map.insert("result".to_owned(), result_obj);
    run_map.insert("coverage".to_owned(), coverage_obj);
    if let Some(ref chg) = request.change {
        run_map.insert(
            "change".to_owned(),
            json!({
                "base": chg.base,
                "head": chg.head,
                "files": chg.files.len(),
                "lines": chg.total_lines(),
                "units_changed": units_changed,
                "units_context": units_context,
                "findings_outside": findings_outside,
            }),
        );
    }

    let run_value = Value::Object(run_map);
    let mut written_files: BTreeMap<String, PathBuf> = BTreeMap::new();

    if let Some(ref b) = bus {
        b.emit(AuditEvent::StageStarted {
            stage: "report".to_owned(),
            detail: "Writing reports".to_owned(),
        });
    }

    let run_path = request.out_dir.join(RUN_FILE);
    atomic_write_json(&run_path, &run_value)
        .map_err(|e| AuditError::new(format!("cannot write run.json: {e}"), EXIT_ENVIRONMENT))?;
    written_files.insert("run".to_owned(), run_path);

    let report_opts = profile.report_formatting(&route);
    for fmt in &request.formats {
        let target_path = request.out_dir.join(fmt.file_name());
        match fmt {
            OutputFormat::Json => {
                let doc = findings_document_with(&findings, &run_value, tool_version, &|cwes| {
                    profile.resolve_cwe_family(cwes)
                });
                atomic_write_json(&target_path, &doc).map_err(|e| {
                    AuditError::new(format!("cannot write findings.json: {e}"), EXIT_ENVIRONMENT)
                })?;
            }
            OutputFormat::Sarif => {
                let doc = sarif_document_with(
                    &findings,
                    &run_value,
                    tool_version,
                    &request.sarif_category,
                    &request.sarif_path_prefix,
                    &|cwes| profile.resolve_cwe_family(cwes),
                )
                .map_err(|e| AuditError::new(e, EXIT_USAGE))?;
                atomic_write_json(&target_path, &doc).map_err(|e| {
                    AuditError::new(
                        format!("cannot write findings.sarif: {e}"),
                        EXIT_ENVIRONMENT,
                    )
                })?;
            }
            OutputFormat::Markdown => {
                let md = markdown_report_with(&findings, &run_value, tool_version, &report_opts);
                atomic_write_bytes(&target_path, md.as_bytes()).map_err(|e| {
                    AuditError::new(format!("cannot write report.md: {e}"), EXIT_ENVIRONMENT)
                })?;
            }
            OutputFormat::Html => {
                let html = html_report_with(&findings, &run_value, tool_version, &report_opts);
                atomic_write_bytes(&target_path, html.as_bytes()).map_err(|e| {
                    AuditError::new(format!("cannot write report.html: {e}"), EXIT_ENVIRONMENT)
                })?;
            }
        }
        written_files.insert(fmt.key_name().to_owned(), target_path);
    }

    if let Some(ref b) = bus {
        b.emit(AuditEvent::BudgetSnapshot {
            committed_tokens: ledger.committed_tokens(),
            spent_micro_usd,
            hard_cap_micro_usd,
            findings_count: findings.len(),
            calls_succeeded,
            calls_failed,
        });
        b.emit(AuditEvent::StageCompleted {
            stage: "report".to_owned(),
            detail: format!("{} report file(s) written", written_files.len()),
        });
    }

    remember_last_run_with_repo(
        &request.out_dir,
        status,
        findings.len(),
        Some(&canonical_repo),
    );

    let final_exit = if exit_code != EXIT_OK {
        exit_code
    } else if let Some(threshold) = request.fail_on.as_ref().or(config.fail_on.as_ref())
        && !at_or_above(&findings, threshold).is_empty()
    {
        EXIT_FINDINGS
    } else {
        EXIT_OK
    };

    if let Some(ref b) = bus {
        b.emit(AuditEvent::Telemetry {
            checked_unit_fraction: unit_fraction,
            scope_signals,
            cache_read_tokens,
            input_tokens,
            cache_hit_ratio: cache_ratio,
        });
        b.emit(AuditEvent::Finished {
            status: status.to_owned(),
            findings_count: findings.len(),
        });
    }
    strategy.finalize_run(prepared).await;

    Ok(AuditOutcome {
        findings,
        run: run_value,
        files: written_files,
        exit_code: final_exit,
    })
}

pub async fn run_audit(
    config: &Config,
    request: &AuditRequest,
    bus: Option<AuditEventBus>,
    install_signals: bool,
) -> Result<AuditOutcome, AuditError> {
    run_audit_with_profile(config, request, bus, install_signals, &OpenProfile).await
}

pub fn last_run_state_path() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("sentrytower").join("last.json");
    }
    let home = std::env::var("HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".local")
        .join("state")
        .join("sentrytower")
        .join("last.json")
}

pub fn remember_last_run(out_dir: &Path, status: &str, findings_count: usize) {
    remember_last_run_with_repo(out_dir, status, findings_count, None);
}

pub fn remember_last_run_with_repo(
    out_dir: &Path,
    status: &str,
    findings_count: usize,
    repo_dir: Option<&Path>,
) {
    let abs = std::fs::canonicalize(out_dir).unwrap_or_else(|_| out_dir.to_path_buf());
    let mut record = json!({
        "out_dir": abs.to_string_lossy(),
        "status": status,
        "findings": findings_count,
        "updated_at": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    });
    if let Some(repo) = repo_dir {
        let repo_abs = std::fs::canonicalize(repo).unwrap_or_else(|_| repo.to_path_buf());
        if let Some(obj) = record.as_object_mut() {
            obj.insert(
                "repo_dir".to_owned(),
                Value::String(repo_abs.to_string_lossy().into_owned()),
            );
        }
    }
    let _ = atomic_write_json(&last_run_state_path(), &record);
}

pub fn read_last_run() -> Option<Value> {
    let text = std::fs::read_to_string(last_run_state_path()).ok()?;
    serde_json::from_str(&text).ok()
}

#[cfg(all(test, unix))]
mod tests {
    use super::{atomic_write_bytes, validate_out_dir};

    #[test]
    fn output_folder_refuses_symlinks_the_repository_controls() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let (repo, outside) = (base.join("repo"), base.join("outside"));
        std::fs::create_dir_all(repo.join("real")).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, repo.join("link")).unwrap();
        std::os::unix::fs::symlink(repo.join("real"), repo.join("inner")).unwrap();
        std::os::unix::fs::symlink(&repo, base.join("alias")).unwrap();

        for bad in [
            "repo/link/out",
            "repo/inner/out",
            "repo/link",
            "repo/link/",
            "alias/link/out",
        ] {
            assert!(validate_out_dir(&base.join(bad), &repo).is_err(), "{bad}");
        }
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(repo.join("real")).unwrap().count(), 0);

        for good in [
            "repo/real/",
            "repo/real/out",
            "alias/real/out",
            "outside/out",
        ] {
            assert!(validate_out_dir(&base.join(good), &repo).is_ok(), "{good}");
        }
    }

    #[test]
    fn output_files_are_not_written_through_a_planted_link() {
        let tmp = tempfile::tempdir().unwrap();
        let victim = tmp.path().join("victim");
        std::fs::write(&victim, "keep").unwrap();
        let staged = format!("run.json.{}.tmp", std::process::id());
        std::os::unix::fs::symlink(&victim, tmp.path().join(staged)).unwrap();

        let target = tmp.path().join("run.json");
        atomic_write_bytes(&target, b"report").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"report");
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
    }
}
