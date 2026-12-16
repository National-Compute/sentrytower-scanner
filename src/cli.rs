//! Open-source command-line interface (`clap`) for `sentrytower-scanner` and reusable command
//! dispatch helpers shared across profiles.

use crate::audit::{
    AuditRequest, EXIT_ENVIRONMENT, EXIT_OK, EXIT_USAGE, parse_formats, read_last_run,
    run_audit_with_profile,
};
use crate::budget::{DepthPreset, micros_to_usd, parse_usd_to_micros};
use crate::change::{git_changes, load_changes};
use crate::config::{Config, ConfigOverrides, WireProtocolMode, load_config_with_profile};
use crate::doctor::{FAIL, render_checks_with_profile, run_checks_with_profile};
use crate::events::{AuditEvent, AuditEventBus};
use crate::findings::{SCHEMA_VERSION as FINDINGS_SCHEMA_VERSION, from_findings_document};
use crate::profile::AuditProfile;
use crate::sarif::{DEFAULT_CATEGORY, normalize_prefix};
use crate::strategy::OpenProfile;
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const DEFAULT_OUT_DIR: &str = "sentrytower-results";

#[derive(Parser, Debug)]
#[command(
    name = "sentrytower-scanner",
    version = crate::VERSION,
    about = "Open-source static security audit CLI built on allen.",
    disable_version_flag = true
)]
pub struct Cli {
    /// Print version and exit.
    #[arg(short = 'V', long = "version", action = clap::ArgAction::SetTrue)]
    pub version: bool,

    /// Use the settings of a profile (~/.config/sentrytower/profiles/NAME.toml).
    #[arg(long = "profile", global = true, value_name = "NAME")]
    pub profile: Option<String>,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Audit a repository and write findings (JSON, SARIF, Markdown, HTML, run.json).
    Audit(Box<AuditArgs>),

    /// Choose the model, key, and budget interactively.
    Setup(SetupArgs),

    /// Show the active settings and where they come from.
    Settings(SettingsArgs),

    /// Show the results of the last audit.
    Last,

    /// Check engine, ripgrep, API key, and endpoint reachability.
    Doctor(DoctorArgs),

    /// Print the version of sentrytower-scanner and its components.
    Version(VersionArgs),
}

#[derive(Args, Debug)]
pub struct AuditArgs {
    /// The repository folder to audit (read-only).
    #[arg(value_name = "PATH")]
    pub path: Option<PathBuf>,

    /// Output directory (default: ./sentrytower-results).
    #[arg(long = "out", value_name = "DIR")]
    pub out: Option<PathBuf>,

    /// Path to a TOML configuration file.
    #[arg(long = "config", value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Model ID to use for the audit.
    #[arg(long = "model", value_name = "ID")]
    pub model: Option<String>,

    /// Model ID override for the audit agent session.
    #[arg(long = "agent-model", value_name = "ID")]
    pub agent_model: Option<String>,

    /// Reasoning / thinking effort override (off, minimal, low, medium, high, xhigh).
    #[arg(long = "thinking", alias = "reasoning-effort", value_name = "LEVEL")]
    pub thinking: Option<String>,

    /// OpenAI-compatible model endpoint URL (default: OpenAI / OpenRouter).
    #[arg(long = "base-url", value_name = "URL")]
    pub base_url: Option<String>,

    /// Wire protocol override (auto, openai_completions, openai_responses).
    #[arg(long = "wire-protocol", value_enum, value_name = "PROTOCOL")]
    pub wire_protocol: Option<WireProtocolMode>,

    /// Upper limit on total tokens for the run.
    #[arg(long = "max-tokens", value_name = "N")]
    pub max_tokens: Option<u64>,

    /// Wall-clock deadline in seconds (default: 14400).
    #[arg(long = "wall-clock", value_name = "SECONDS")]
    pub wall_clock: Option<u64>,

    /// Cost cap in US dollars (0 for uncapped).
    #[arg(long = "max-cost-usd", value_name = "USD")]
    pub max_cost_usd: Option<String>,

    /// Depth preset: quick ($0.50), standard ($2.00), deep ($6.00), max ($16.00).
    #[arg(long = "depth", value_name = "DEPTH")]
    pub depth: Option<String>,

    /// Output formats: json, sarif, markdown, html, or all (comma-separated).
    #[arg(long = "format", default_value = "all", value_name = "FORMATS")]
    pub format: String,

    /// Open report.html in the browser when the audit ends.
    #[arg(long = "open", action = clap::ArgAction::SetTrue, overrides_with = "no_open")]
    pub open: bool,

    /// Do not open report.html in the browser when the audit ends.
    #[arg(long = "no-open", action = clap::ArgAction::SetTrue, overrides_with = "open")]
    pub no_open: bool,

    /// Exit 1 when any finding has this severity or higher (critical, high, medium, low).
    #[arg(long = "fail-on", value_name = "SEVERITY")]
    pub fail_on: Option<String>,

    /// Code-scanning category for findings.sarif.
    #[arg(long = "sarif-category", default_value = DEFAULT_CATEGORY, value_name = "NAME")]
    pub sarif_category: String,

    /// Repository folder prefix placed in front of each path in findings.sarif.
    #[arg(long = "sarif-path-prefix", default_value = "", value_name = "DIR")]
    pub sarif_path_prefix: String,

    /// Audit only code changed since BASE (or BASE..HEAD) using git diff.
    #[arg(
        long = "changed",
        value_name = "BASE[..HEAD]",
        conflicts_with = "changes"
    )]
    pub changed: Option<String>,

    /// Audit only the change described by a JSON file.
    #[arg(long = "changes", value_name = "FILE", conflicts_with = "changed")]
    pub changes: Option<PathBuf>,

    /// Plain non-interactive progress output.
    #[arg(long = "plain", action = clap::ArgAction::SetTrue)]
    pub plain: bool,

    /// Print warnings only.
    #[arg(short = 'q', long = "quiet", action = clap::ArgAction::SetTrue, conflicts_with = "verbose")]
    pub quiet: bool,

    /// Print verbose progress lines.
    #[arg(short = 'v', long = "verbose", action = clap::ArgAction::SetTrue, conflicts_with = "quiet")]
    pub verbose: bool,
}

#[derive(Args, Debug)]
pub struct SetupArgs {}

#[derive(Args, Debug)]
pub struct SettingsArgs {
    #[arg(long = "config", value_name = "FILE")]
    pub config: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct DoctorArgs {
    #[arg(long = "config", value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Do not send a test request to the endpoint.
    #[arg(long = "offline", action = clap::ArgAction::SetTrue)]
    pub offline: bool,

    /// Print checks as JSON.
    #[arg(long = "json", action = clap::ArgAction::SetTrue)]
    pub json: bool,

    /// Plain output.
    #[arg(long = "plain", action = clap::ArgAction::SetTrue)]
    pub plain: bool,

    /// Print nothing; exit code reports status.
    #[arg(short = 'q', long = "quiet", action = clap::ArgAction::SetTrue)]
    pub quiet: bool,
}

#[derive(Args, Debug)]
pub struct VersionArgs {
    /// Print versions as JSON.
    #[arg(long = "json", action = clap::ArgAction::SetTrue)]
    pub json: bool,
}

pub async fn dispatch(cli: Cli) -> i32 {
    let profile: Arc<dyn AuditProfile> = Arc::new(OpenProfile);
    if cli.version {
        println!("{} {}", profile.tool_name(), profile.tool_version());
        return EXIT_OK;
    }

    match cli.command {
        None => run_no_subcommand(cli.profile, profile).await,
        Some(Command::Version(args)) => run_cmd_version(args, profile.as_ref()),
        Some(Command::Doctor(args)) => run_cmd_doctor(cli.profile, args, profile.as_ref()).await,
        Some(Command::Settings(args)) => run_cmd_settings(cli.profile, args, profile.as_ref()),
        Some(Command::Last) => run_cmd_last(profile.as_ref()),
        Some(Command::Setup(_)) => run_cmd_setup(cli.profile, profile.as_ref()),
        Some(Command::Audit(args)) => cmd_audit(cli.profile, *args, profile).await,
    }
}

async fn run_no_subcommand(config_profile: Option<String>, profile: Arc<dyn AuditProfile>) -> i32 {
    #[cfg(feature = "tui")]
    {
        if crate::tui::is_interactive_tty(false) {
            let cfg = load_config_with_profile(
                &ConfigOverrides {
                    profile: config_profile.clone(),
                    ..ConfigOverrides::default()
                },
                profile.as_ref(),
            )
            .unwrap_or_default();
            let last_summary = read_last_run().and_then(|v| {
                let dir = v.get("out_dir")?.as_str()?;
                let status = v.get("status")?.as_str()?;
                let findings = v.get("findings")?.as_u64()?;
                Some(format!("{dir} ({status}, {findings} finding(s))"))
            });
            match crate::tui::run_home_tui_with_profile(&cfg, last_summary, profile.as_ref()) {
                Ok(crate::tui::state::HomeAction::Setup) => {
                    return run_cmd_setup(config_profile, profile.as_ref());
                }
                Ok(crate::tui::state::HomeAction::Last) => {
                    return run_cmd_last(profile.as_ref());
                }
                Ok(crate::tui::state::HomeAction::Settings) => {
                    return run_cmd_settings(
                        config_profile,
                        SettingsArgs { config: None },
                        profile.as_ref(),
                    );
                }
                Ok(crate::tui::state::HomeAction::Doctor) => {
                    return run_cmd_doctor(
                        config_profile,
                        DoctorArgs {
                            config: None,
                            offline: false,
                            json: false,
                            plain: false,
                            quiet: false,
                        },
                        profile.as_ref(),
                    )
                    .await;
                }
                Ok(crate::tui::state::HomeAction::Audit) => {
                    let args = AuditArgs {
                        path: Some(PathBuf::from(".")),
                        out: None,
                        config: None,
                        model: None,
                        agent_model: None,
                        thinking: None,
                        base_url: None,
                        wire_protocol: None,
                        max_tokens: None,
                        wall_clock: None,
                        max_cost_usd: None,
                        depth: None,
                        format: "all".to_owned(),
                        open: false,
                        no_open: false,
                        fail_on: None,
                        sarif_category: DEFAULT_CATEGORY.to_owned(),
                        sarif_path_prefix: String::new(),
                        changed: None,
                        changes: None,
                        plain: false,
                        quiet: false,
                        verbose: false,
                    };
                    return cmd_audit(config_profile, args, profile).await;
                }
                Ok(crate::tui::state::HomeAction::AuditChanged) => {
                    let diff_range = detect_default_git_diff_range(Path::new("."));
                    let args = AuditArgs {
                        path: Some(PathBuf::from(".")),
                        out: None,
                        config: None,
                        model: None,
                        agent_model: None,
                        thinking: None,
                        base_url: None,
                        wire_protocol: None,
                        max_tokens: None,
                        wall_clock: None,
                        max_cost_usd: None,
                        depth: None,
                        format: "all".to_owned(),
                        open: false,
                        no_open: false,
                        fail_on: None,
                        sarif_category: DEFAULT_CATEGORY.to_owned(),
                        sarif_path_prefix: String::new(),
                        changed: Some(diff_range),
                        changes: None,
                        plain: false,
                        quiet: false,
                        verbose: false,
                    };
                    return cmd_audit(config_profile, args, profile).await;
                }
                Ok(crate::tui::state::HomeAction::Quit) => return EXIT_OK,
                Err(e) => {
                    eprintln!("{}: terminal error: {e}", profile.tool_name());
                    return crate::audit::EXIT_RUN_FAILED;
                }
            }
        }
    }
    let _ = (config_profile, profile);
    let _ = <Cli as clap::CommandFactory>::command().print_help();
    eprintln!();
    EXIT_USAGE
}

pub fn run_cmd_version(args: VersionArgs, profile: &dyn AuditProfile) -> i32 {
    let ver = profile.tool_version();
    let allen_ver = profile.allen_version();
    let extra_json = profile.version_extra_json();
    let extra_label = profile.version_extra_label();

    if args.json {
        let mut obj = serde_json::Map::new();
        obj.insert(profile.tool_name().to_owned(), json!(ver));
        obj.insert("allen".to_owned(), json!(allen_ver));
        if let Some((k, v)) = extra_json {
            obj.insert(k.to_owned(), json!(v));
        }
        obj.insert("findings_schema".to_owned(), json!(FINDINGS_SCHEMA_VERSION));
        obj.insert("tui_enabled".to_owned(), json!(cfg!(feature = "tui")));
        let doc = Value::Object(obj);
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_owned())
        );
    } else if let Some(label) = extra_label {
        println!(
            "{} {ver} ({label}, allen {allen_ver}, findings schema {FINDINGS_SCHEMA_VERSION})",
            profile.tool_name()
        );
    } else {
        println!(
            "{} {ver} (allen {allen_ver}, findings schema {FINDINGS_SCHEMA_VERSION})",
            profile.tool_name()
        );
    }
    EXIT_OK
}

pub async fn run_cmd_doctor(
    config_profile: Option<String>,
    args: DoctorArgs,
    profile: &dyn AuditProfile,
) -> i32 {
    let config = match load_config_with_profile(
        &ConfigOverrides {
            config_path: args.config,
            profile: config_profile,
            ..ConfigOverrides::default()
        },
        profile,
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}: configuration error: {e}", profile.tool_name());
            return EXIT_USAGE;
        }
    };
    let checks = run_checks_with_profile(&config, args.offline, profile).await;
    if !args.quiet {
        println!(
            "{}",
            render_checks_with_profile(&checks, args.json, profile)
        );
    }
    if checks.iter().any(|c| c.status == FAIL) {
        EXIT_ENVIRONMENT
    } else {
        EXIT_OK
    }
}

pub fn run_cmd_settings(
    config_profile: Option<String>,
    args: SettingsArgs,
    profile: &dyn AuditProfile,
) -> i32 {
    let config = match load_config_with_profile(
        &ConfigOverrides {
            config_path: args.config,
            profile: config_profile,
            ..ConfigOverrides::default()
        },
        profile,
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}: configuration error: {e}", profile.tool_name());
            return EXIT_USAGE;
        }
    };
    let key_display = if let Some(ext) = profile.auth_extension()
        && ext.handles_model(&config.default_model)
    {
        match ext.credential_source(&config) {
            Some(src) => format!("found in {src}"),
            None => ext.settings_key_hint().to_owned(),
        }
    } else {
        match config.api_key() {
            (Some(_), Some(src)) => format!("found in {src}"),
            _ => format!(
                "not found: set SENTRYTOWER_API_KEY or run {} setup",
                profile.tool_name()
            ),
        }
    };
    let route = profile.settings_default_route();
    let plan = config.token_plan_for_profile(route, profile);
    let cap = config.cost_cap_micro_usd_for_profile(route, profile);
    let cap_text = match cap {
        Some(c) => format!("cap ${:.2}", micros_to_usd(c)),
        None => "no cost cap".to_owned(),
    };
    let depth_note = profile.preview_depth_note(plan.depth).unwrap_or_default();
    let rows = [
        (
            "agent",
            format!("{} ({})", config.ui.agent_name, config.ui.agent_color),
        ),
        (
            "endpoint",
            config
                .effective_base_url_for_profile(&config.default_model, profile)
                .to_owned(),
        ),
        ("key", key_display),
        ("model", config.default_model.clone()),
        (
            "budget",
            format!(
                "{cap_text}, {} tokens{depth_note}, {} min",
                plan.tokens,
                config.budget.wall_clock_seconds / 60
            ),
        ),
        (
            "results",
            config
                .out_dir
                .clone()
                .unwrap_or_else(|| format!("./{DEFAULT_OUT_DIR}")),
        ),
        ("read from", config.sources.join(", ")),
    ];
    for (k, v) in rows {
        println!("{k:<12} {v}");
    }
    EXIT_OK
}

pub fn run_cmd_last(profile: &dyn AuditProfile) -> i32 {
    let tool = profile.tool_name();
    let Some(record) = read_last_run() else {
        eprintln!("{tool}: no audit recorded; run {tool} audit PATH");
        return EXIT_USAGE;
    };
    let Some(out_dir_str) = record.get("out_dir").and_then(Value::as_str) else {
        eprintln!("{tool}: no audit recorded; run {tool} audit PATH");
        return EXIT_USAGE;
    };
    let folder = PathBuf::from(out_dir_str);
    let run_path = folder.join("run.json");
    let Ok(run_text) = std::fs::read_to_string(&run_path) else {
        eprintln!("{tool}: the outputs in {} cannot be read", folder.display());
        return EXIT_USAGE;
    };
    let Ok(run_val) = serde_json::from_str::<Value>(&run_text) else {
        eprintln!("{tool}: the outputs in {} cannot be read", folder.display());
        return EXIT_USAGE;
    };
    let findings_path = folder.join("findings.json");
    let findings = std::fs::read_to_string(&findings_path)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .map(|doc| from_findings_document(&doc))
        .unwrap_or_default();
    let status = run_val
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let route = run_val
        .get("route")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();

    #[cfg(feature = "tui")]
    {
        if crate::tui::is_interactive_tty(false) {
            let duration_secs = run_val.get("seconds").and_then(Value::as_f64);
            let spent_micro_usd = run_val
                .pointer("/usage/total/cost_micro_usd")
                .and_then(Value::as_u64);
            let outputs = run_val
                .get("outputs")
                .and_then(Value::as_object)
                .map(|obj| {
                    obj.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                        .collect()
                })
                .unwrap_or_default();
            let repo_root = record
                .get("repo_dir")
                .and_then(Value::as_str)
                .map(PathBuf::from);
            let state = crate::tui::state::ResultsViewState::new(
                folder.display().to_string(),
                status.clone(),
                route,
                findings,
            )
            .with_details(duration_secs, spent_micro_usd, outputs, repo_root);
            if let Err(e) = crate::tui::run_results_tui_state(state) {
                eprintln!("{tool}: TUI error: {e}");
                return crate::audit::EXIT_RUN_FAILED;
            }
            return EXIT_OK;
        }
    }

    println!(
        "{}: {} findings, status {status} (route {route})",
        folder.display(),
        findings.len()
    );
    EXIT_OK
}

pub fn detect_default_git_diff_range(repo: &Path) -> String {
    let git_out = |args: &[&str]| -> Option<String> {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
    };
    if let Some(dirty) = git_out(&["status", "--porcelain"])
        && !dirty.is_empty()
    {
        return "HEAD".to_owned();
    }
    let head_sha = git_out(&["rev-parse", "--verify", "--quiet", "HEAD"]);
    for candidate in ["origin/main", "main", "master"] {
        if let Some(sha) = git_out(&["rev-parse", "--verify", "--quiet", candidate])
            && head_sha.as_deref() != Some(sha.as_str())
        {
            return format!("{candidate}..HEAD");
        }
    }
    if git_out(&["rev-parse", "--verify", "--quiet", "HEAD~1"]).is_some() {
        return "HEAD~1..HEAD".to_owned();
    }
    "HEAD".to_owned()
}

pub fn run_cmd_setup(config_profile: Option<String>, profile: &dyn AuditProfile) -> i32 {
    #[cfg(feature = "tui")]
    {
        if crate::tui::is_interactive_tty(false) {
            return match crate::tui::run_setup_tui_with_profile(config_profile.as_deref(), profile)
            {
                Ok(code) => code,
                Err(e) => {
                    eprintln!("{} setup: {e}", profile.tool_name());
                    EXIT_USAGE
                }
            };
        }
    }
    let _ = config_profile;
    eprintln!(
        "{} setup requires an interactive terminal (with TUI support). Set SENTRYTOWER_API_KEY and write ~/.config/sentrytower/config.toml instead.",
        profile.tool_name()
    );
    EXIT_USAGE
}

pub fn resolve_cost_cap_inputs(
    max_cost_usd: Option<&str>,
    depth: Option<&str>,
    tool_name: &str,
) -> Result<Option<u64>, i32> {
    if let Some(raw) = max_cost_usd {
        parse_usd_to_micros(raw).map(Some).map_err(|e| {
            eprintln!("{tool_name}: invalid --max-cost-usd: {e}");
            EXIT_USAGE
        })
    } else if let Some(depth_str) = depth {
        DepthPreset::parse(depth_str)
            .map(|preset| Some(preset.cost_cap_micro_usd()))
            .map_err(|e| {
                eprintln!("{tool_name}: {e}");
                EXIT_USAGE
            })
    } else {
        Ok(None)
    }
}

pub struct AuditRequestInputs {
    pub repo_path: PathBuf,
    pub out_arg: Option<PathBuf>,
    pub formats: Vec<crate::audit::OutputFormat>,
    pub sarif_category: String,
    pub sarif_path_prefix: String,
    pub changed: Option<String>,
    pub changes: Option<PathBuf>,
    pub fail_on: Option<String>,
    pub quiet: bool,
    pub verbose: bool,
}

pub fn build_audit_request(
    config: &Config,
    inputs: AuditRequestInputs,
    tool_name: &str,
) -> Result<AuditRequest, i32> {
    let change = if let Some(ref change_file) = inputs.changes {
        match load_changes(change_file) {
            Ok(c) => Some(c),
            Err(e) => {
                eprintln!("{tool_name}: the change: {e}");
                return Err(EXIT_USAGE);
            }
        }
    } else if let Some(ref revs) = inputs.changed {
        match git_changes(&inputs.repo_path, revs) {
            Ok(c) => Some(c),
            Err(e) => {
                eprintln!("{tool_name}: the change: {e}");
                return Err(EXIT_USAGE);
            }
        }
    } else {
        None
    };

    let out_dir = inputs.out_arg.unwrap_or_else(|| {
        if let Some(ref configured) = config.out_dir {
            let repo_name = inputs
                .repo_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("repository");
            PathBuf::from(configured).join(repo_name)
        } else {
            PathBuf::from(DEFAULT_OUT_DIR)
        }
    });

    Ok(AuditRequest {
        repository: inputs.repo_path,
        out_dir,
        formats: inputs.formats,
        sarif_category: inputs.sarif_category,
        sarif_path_prefix: inputs.sarif_path_prefix,
        change,
        fail_on: inputs.fail_on,
        quiet: inputs.quiet,
        verbose: inputs.verbose,
    })
}

pub async fn execute_audit_with_profile(
    config: &Config,
    request: &AuditRequest,
    profile: Arc<dyn AuditProfile>,
    plain: bool,
) -> i32 {
    let tool = profile.tool_name().to_owned();
    #[cfg(feature = "tui")]
    {
        let plain_effective = plain || request.quiet || request.verbose;
        if crate::tui::is_interactive_tty(plain_effective) {
            return match crate::tui::run_live_audit_tui_with_profile(config, request, profile).await
            {
                Ok(outcome) => outcome.exit_code,
                Err(err) => {
                    eprintln!("{tool}: {err}");
                    err.exit_code
                }
            };
        }
    }
    let _ = plain;

    let bus = (!request.quiet).then(|| AuditEventBus::new(256));
    let log_handle = bus.as_ref().map(|b| {
        let mut rx = b.subscribe();
        let verbose = request.verbose;
        let tool_name = tool.clone();
        tokio::spawn(async move {
            while let Ok(ev) = rx.recv().await {
                match ev {
                    AuditEvent::RouteDecided {
                        route,
                        files_counted,
                        ..
                    } => {
                        eprintln!("{tool_name}: route={route} files_counted={files_counted}");
                    }
                    AuditEvent::StageStarted { stage, detail } => {
                        eprintln!("{tool_name}: [{stage}] {detail}");
                    }
                    AuditEvent::StageCompleted { stage, detail } if verbose => {
                        eprintln!("{tool_name}: [{stage}] done: {detail}");
                    }
                    AuditEvent::Warning(w) => eprintln!("{tool_name}: warning: {w}"),
                    AuditEvent::Telemetry {
                        checked_unit_fraction,
                        scope_signals,
                        cache_read_tokens,
                        input_tokens,
                        cache_hit_ratio,
                    } if verbose => {
                        eprintln!(
                            "{tool_name}: telemetry checked_unit_fraction={checked_unit_fraction:.4} files_counted={} candidate_units={} weighted_signal_sum_milli={} cache_read_tokens={cache_read_tokens} input_tokens={input_tokens} cache_hit_ratio={cache_hit_ratio:.4}",
                            scope_signals.files_counted,
                            scope_signals.candidate_units,
                            scope_signals.weighted_signal_sum_milli
                        );
                    }
                    AuditEvent::Finished {
                        status,
                        findings_count,
                    } => {
                        eprintln!(
                            "{tool_name}: finished status={status} findings={findings_count}"
                        );
                    }
                    _ => {}
                }
            }
        })
    });

    let res = run_audit_with_profile(config, request, bus, true, profile.as_ref()).await;
    if let Some(h) = log_handle {
        h.abort();
    }
    match res {
        Ok(outcome) => outcome.exit_code,
        Err(err) => {
            eprintln!("{tool}: {err}");
            err.exit_code
        }
    }
}

async fn cmd_audit(
    config_profile: Option<String>,
    args: AuditArgs,
    profile: Arc<dyn AuditProfile>,
) -> i32 {
    let tool = profile.tool_name().to_owned();
    let max_cost_micro_usd =
        match resolve_cost_cap_inputs(args.max_cost_usd.as_deref(), args.depth.as_deref(), &tool) {
            Ok(v) => v,
            Err(code) => return code,
        };

    if let Some(ref fail) = args.fail_on
        && !matches!(fail.as_str(), "critical" | "high" | "medium" | "low")
    {
        eprintln!("{tool}: --fail-on must be one of critical, high, medium, low (got {fail:?})");
        return EXIT_USAGE;
    }

    let formats = match parse_formats(&args.format) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{tool}: {e}");
            return EXIT_USAGE;
        }
    };

    let sarif_prefix = match normalize_prefix(&args.sarif_path_prefix) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{tool}: {e}");
            return EXIT_USAGE;
        }
    };

    let config = match load_config_with_profile(
        &ConfigOverrides {
            config_path: args.config,
            profile: config_profile,
            model: args.model,
            agent_model: args.agent_model,
            extra_role_batches: Vec::new(),
            thinking: args.thinking,
            max_tokens: args.max_tokens,
            wall_clock_seconds: args.wall_clock,
            max_cost_micro_usd,
            base_url: args.base_url,
            wire_protocol: args.wire_protocol,
            force_route: None,
        },
        profile.as_ref(),
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{tool}: configuration error: {e}");
            return EXIT_USAGE;
        }
    };

    let Some(repo_path) = args.path else {
        eprintln!("{tool}: give the repository to audit: {tool} audit PATH");
        return EXIT_USAGE;
    };

    let request = match build_audit_request(
        &config,
        AuditRequestInputs {
            repo_path,
            out_arg: args.out,
            formats,
            sarif_category: args.sarif_category,
            sarif_path_prefix: sarif_prefix,
            changed: args.changed,
            changes: args.changes,
            fail_on: args.fail_on,
            quiet: args.quiet,
            verbose: args.verbose,
        },
        &tool,
    ) {
        Ok(r) => r,
        Err(code) => return code,
    };

    execute_audit_with_profile(&config, &request, profile, args.plain).await
}
