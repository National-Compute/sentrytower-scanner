//! End-to-end integration tests for the open-source `sentrytower-scanner` crate:
//! - Mock SSE OpenAI-compatible audit run via `OpenBaselineStrategy`
//! - Output artifacts (`run.json`, `findings.json`, `findings.sarif`, `report.md`, `report.html`)
//! - All language parsers (TS/JS, Python, Rust, Go, Java/Kotlin, C/C++, Hoon) + `NeutralUnitScorer`
//! - Open CLI isolation (ensures hosted-only subcommands/flags are absent)
//! - Budget cap enforcement, `--fail-on`, and `--changes` filtering

use clap::Parser;
use sentrytower_scanner::audit::{
    AuditRequest, EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, OutputFormat, run_audit,
};
use sentrytower_scanner::budget::DepthPreset;
use sentrytower_scanner::change::load_changes;
use sentrytower_scanner::cli::{Cli, Command};
use sentrytower_scanner::config::{
    Config, ConfigOverrides, WireProtocolMode, apply_toml, load_config,
};
use sentrytower_scanner::domain::{
    ScannerRedactionHook, ScannerResidencyHook, open_catalog, redact_credentials_text,
};
use sentrytower_scanner::findings::{NOT_VERIFIED, OutputFinding, OutputLocation, SCHEMA_URL};
use sentrytower_scanner::inventory::{build_inventory, function_blocks};
use sentrytower_scanner::paths::detect_language;
use sentrytower_scanner::profile::NeutralUnitScorer;
use sentrytower_scanner::sarif::DEFAULT_CATEGORY;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_mock_sse_server(
    tool_path_to_read: String,
    finding_path: String,
) -> (String, tokio::task::JoinHandle<()>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let calls_inner = Arc::clone(&calls_clone);
            let tool_path = tool_path_to_read.clone();
            let f_path = finding_path.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&raw[..header_end]);
                let len = head
                    .lines()
                    .find_map(|l| {
                        l.split_once(':')
                            .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                while raw.len() < header_end + len {
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }

                let call_idx = calls_inner.fetch_add(1, Ordering::SeqCst);
                let sse = if call_idx == 0 {
                    // Turn 1: call `read` tool on target file.
                    let args_str = serde_json::to_string(&json!({ "path": tool_path })).unwrap();
                    let c1 = json!({
                        "id": "c1",
                        "model": "gpt-6.1-terra",
                        "choices": [{
                            "index": 0,
                            "delta": {
                                "role": "assistant",
                                "tool_calls": [{
                                    "index": 0,
                                    "id": "call_read_1",
                                    "type": "function",
                                    "function": { "name": "read", "arguments": args_str }
                                }]
                            },
                            "finish_reason": null
                        }]
                    });
                    let c2 = json!({
                        "id": "c1",
                        "model": "gpt-6.1-terra",
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]
                    });
                    let c3 = json!({
                        "id": "c1",
                        "model": "gpt-6.1-terra",
                        "choices": [],
                        "usage": {"prompt_tokens": 200, "completion_tokens": 30}
                    });
                    format!("data: {c1}\n\ndata: {c2}\n\ndata: {c3}\n\ndata: [DONE]\n\n")
                } else {
                    // Turn 2: return structured findings JSON answer.
                    let payload = json!({
                        "findings": [{
                            "title": "Unsanitized shell command execution",
                            "severity": "high",
                            "cwe": ["CWE-78"],
                            "locations": [{"path": f_path, "line_start": 3, "line_end": 4}],
                            "evidence": "run_task executes user input through sh -c without validation.",
                            "trigger_conditions": "Any user-supplied name string reaches cmd."
                        }]
                    })
                    .to_string();
                    let c1 = json!({
                        "id": "c2",
                        "model": "gpt-6.1-terra",
                        "choices": [{"index": 0, "delta": {"role": "assistant", "content": payload}, "finish_reason": null}]
                    });
                    let c2 = json!({
                        "id": "c2",
                        "model": "gpt-6.1-terra",
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
                    });
                    let c3 = json!({
                        "id": "c2",
                        "model": "gpt-6.1-terra",
                        "choices": [],
                        "usage": {"prompt_tokens": 400, "completion_tokens": 80}
                    });
                    format!("data: {c1}\n\ndata: {c2}\n\ndata: {c3}\n\ndata: [DONE]\n\n")
                };

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                    sse.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            });
        }
    });

    (format!("http://{addr}/v1"), handle, calls)
}

#[tokio::test]
async fn open_baseline_end_to_end_audit_produces_all_outputs_and_enforces_fail_on() {
    let repo = TempDir::new().unwrap();
    std::fs::create_dir_all(repo.path().join("src")).unwrap();
    std::fs::write(
        repo.path().join("src/app.py"),
        "import subprocess\n\ndef run_task(name):\n    subprocess.run(f'echo {name}', shell=True)\n",
    )
    .unwrap();
    let out = TempDir::new().unwrap();

    let (base_url, server_handle, calls) =
        spawn_mock_sse_server("src/app.py".to_owned(), "src/app.py".to_owned()).await;

    let mut config = Config::default();
    config.provider.base_url = base_url;
    config.provider.custom_base_url = true;
    config.provider.require_api_key = false;
    config.budget.max_cost_micro_usd = Some(DepthPreset::Standard.cost_cap_micro_usd());

    let request = AuditRequest {
        repository: repo.path().to_path_buf(),
        out_dir: out.path().to_path_buf(),
        formats: OutputFormat::ALL.to_vec(),
        sarif_category: DEFAULT_CATEGORY.to_owned(),
        sarif_path_prefix: String::new(),
        change: None,
        fail_on: Some("high".to_owned()),
        quiet: true,
        verbose: false,
    };

    let outcome = run_audit(&config, &request, None, false)
        .await
        .expect("open baseline audit succeeds");
    server_handle.abort();

    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(outcome.exit_code, EXIT_FINDINGS);
    assert_eq!(outcome.findings.len(), 1);
    assert_eq!(outcome.findings[0].severity, "high");
    assert_eq!(outcome.findings[0].cwe, vec!["CWE-78"]);
    assert_eq!(outcome.findings[0].unit.as_deref(), Some("run_task"));
    assert_eq!(outcome.run["route"], "agent");
    assert_eq!(outcome.run["status"], "complete");

    for name in [
        "run.json",
        "findings.json",
        "findings.sarif",
        "report.md",
        "report.html",
    ] {
        assert!(
            out.path().join(name).is_file(),
            "missing output file {name}"
        );
    }

    let sarif: Value =
        serde_json::from_str(&std::fs::read_to_string(out.path().join("findings.sarif")).unwrap())
            .unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 1);

    let findings_schema: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/schemas/findings-v2.schema.json"
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        findings_schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(findings_schema["$id"], SCHEMA_URL);
    assert_eq!(
        findings_schema["properties"]["run"]["properties"]["route"]["enum"],
        json!(["agent"])
    );
    let emitted_findings: Value =
        serde_json::from_str(&std::fs::read_to_string(out.path().join("findings.json")).unwrap())
            .unwrap();
    for key in findings_schema["required"].as_array().unwrap() {
        let k = key.as_str().unwrap();
        assert!(
            emitted_findings.get(k).is_some(),
            "findings.json missing schema-required key {k}"
        );
    }
    assert_eq!(emitted_findings["$schema"], findings_schema["$id"]);
    assert_eq!(
        emitted_findings["schema_version"],
        findings_schema["properties"]["schema_version"]["const"]
    );
    assert_eq!(emitted_findings["run"]["route"], "agent");
    let sev_keys: Vec<&str> = findings_schema["$defs"]["severity"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    for sev_key in findings_schema["$defs"]["severityCounts"]["required"]
        .as_array()
        .unwrap()
    {
        let k = sev_key.as_str().unwrap();
        assert!(
            emitted_findings["summary"]["by_severity"]
                .get(k)
                .and_then(Value::as_u64)
                .is_some(),
            "missing summary.by_severity.{k}"
        );
    }
    let items = emitted_findings["findings"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    let item = &items[0];
    for req_key in findings_schema["$defs"]["finding"]["required"]
        .as_array()
        .unwrap()
    {
        let k = req_key.as_str().unwrap();
        assert!(
            item.get(k).is_some(),
            "finding missing schema-required key {k}"
        );
    }
    assert!(sev_keys.contains(&item["severity"].as_str().unwrap()));
    assert_eq!(
        item["fingerprint"]["scheme"],
        findings_schema["$defs"]["finding"]["properties"]["fingerprint"]["properties"]["scheme"]["const"]
    );
    assert_eq!(item["fingerprint"]["value"].as_str().unwrap().len(), 32);
    assert_eq!(item["engine"]["mode"], "single-agent");
    assert_eq!(item["properties"]["route"], "agent");
    assert_eq!(
        item["properties"]["identity"]["scheme"],
        findings_schema["$defs"]["finding"]["properties"]["properties"]["properties"]["identity"]["properties"]
            ["scheme"]["const"]
    );

    let html = std::fs::read_to_string(out.path().join("report.html")).unwrap();
    assert!(html.contains("default-src 'none'"));
    assert!(html.contains("Unsanitized shell command execution"));

    // Verify clean exit 0 when fail_on is omitted.
    let (base_url_ok, server_ok, _) =
        spawn_mock_sse_server("src/app.py".to_owned(), "src/app.py".to_owned()).await;
    config.provider.base_url = base_url_ok;
    let out_ok = TempDir::new().unwrap();
    let req_ok = AuditRequest {
        out_dir: out_ok.path().to_path_buf(),
        fail_on: None,
        ..request
    };
    let ok_outcome = run_audit(&config, &req_ok, None, false)
        .await
        .expect("run ok");
    server_ok.abort();
    assert_eq!(ok_outcome.exit_code, EXIT_OK);
}

#[test]
fn language_parsers_cover_all_supported_languages_including_hoon_with_neutral_ordering() {
    let repo = TempDir::new().unwrap();
    let samples = [
        (
            "src/a.ts",
            "typescript",
            "export function verifyToken(raw: string) {\n  return raw.length > 0;\n}\n",
        ),
        ("src/b.py", "python", "def parse_item(x):\n    return x\n"),
        (
            "src/c.rs",
            "rust",
            "pub fn decode_frame(buf: &[u8]) -> usize {\n    buf.len()\n}\n",
        ),
        (
            "src/d.go",
            "go",
            "package main\nfunc handleReq(s string) string {\n    return s\n}\n",
        ),
        (
            "src/E.java",
            "java",
            "class E {\n  public int checkAuth(String k) {\n    return 1;\n  }\n}\n",
        ),
        (
            "src/f.c",
            "c",
            "int copy_buf(const char *src) {\n    return 0;\n}\n",
        ),
        (
            "src/G.kt",
            "kotlin",
            "class G {\n  fun parseInput(s: String): Int {\n    return 1\n  }\n}\n",
        ),
        (
            "src/h.cpp",
            "cpp",
            "int validateFrame(const char *src) {\n    return 0;\n}\n",
        ),
        (
            "hoon/i.hoon",
            "hoon",
            "++  validate-tx\n  |=  tx=@\n  ^-  ?\n  &.\n",
        ),
    ];
    std::fs::create_dir_all(repo.path().join("src")).unwrap();
    std::fs::create_dir_all(repo.path().join("hoon")).unwrap();
    for (rel, expected_lang, content) in samples {
        std::fs::write(repo.path().join(rel), content).unwrap();
        assert_eq!(detect_language(rel), expected_lang);
        assert!(
            !function_blocks(content, expected_lang).is_empty(),
            "expected function/arm block parsed for {rel} ({expected_lang})"
        );
    }

    let inv = build_inventory(repo.path(), 50, None);
    assert_eq!(inv.units.len(), samples.len());
    // Neutral scorer emits zero proprietary signal hits and neutral equal baseline weights.
    for unit in &inv.units {
        assert!(unit.signals.is_empty());
        assert_eq!(unit.score, 1.0);
    }
    let paths: Vec<&str> = inv.units.iter().map(|u| u.path.as_str()).collect();
    assert!(paths.contains(&"hoon/i.hoon"));
    assert!(paths.contains(&"src/c.rs"));
    let _ = NeutralUnitScorer;
}

#[test]
fn open_cli_parses_supported_commands_and_rejects_unknown_flags() {
    let ok = Cli::try_parse_from([
        "sentrytower-scanner",
        "audit",
        ".",
        "--plain",
        "--format",
        "json",
    ]);
    assert!(ok.is_ok(), "open audit CLI should parse cleanly");
    if let Ok(cli) = ok {
        assert!(matches!(cli.command, Some(Command::Audit(_))));
    }

    for invalid in [
        vec!["sentrytower-scanner", "unknown-subcmd", "."],
        vec!["sentrytower-scanner", "audit", ".", "--unknown-flag"],
    ] {
        assert!(
            Cli::try_parse_from(&invalid).is_err(),
            "open CLI must reject unsupported invocation: {invalid:?}"
        );
    }
}

#[tokio::test]
async fn open_audit_filters_by_changes_and_enforces_budget_cap() {
    let repo = TempDir::new().unwrap();
    std::fs::create_dir_all(repo.path().join("src")).unwrap();
    std::fs::write(repo.path().join("src/app.py"), "def f(x):\n    return x\n").unwrap();
    let cp = repo.path().join("changes.json");
    std::fs::write(
        &cp,
        r#"{"base":"a","head":"b","files":[{"path":"src/app.py","lines":[[1,2]]}]}"#,
    )
    .unwrap();
    let chg = load_changes(&cp).unwrap();

    let (base_url, server_handle, _calls) =
        spawn_mock_sse_server("src/app.py".to_owned(), "src/other.py".to_owned()).await;
    let out = TempDir::new().unwrap();
    let mut config = Config::default();
    config.provider.base_url = base_url;
    config.provider.custom_base_url = true;
    config.provider.require_api_key = false;
    config.budget.max_cost_micro_usd = Some(DepthPreset::Standard.cost_cap_micro_usd());

    let request = AuditRequest {
        repository: repo.path().to_path_buf(),
        out_dir: out.path().to_path_buf(),
        formats: vec![OutputFormat::Json],
        sarif_category: DEFAULT_CATEGORY.to_owned(),
        sarif_path_prefix: String::new(),
        change: Some(chg),
        fail_on: None,
        quiet: true,
        verbose: false,
    };

    let outcome = run_audit(&config, &request, None, false)
        .await
        .expect("change-scoped open audit");
    server_handle.abort();
    assert_eq!(outcome.exit_code, EXIT_OK);
    // Finding on src/other.py is outside changes.json (only src/app.py changed).
    assert!(outcome.findings.is_empty());

    // Finding on adjacent line 4 (within ±5 of changed [1, 2]) with suffix path "app.py"
    // is deterministically repaired to "src/app.py" and retained under --changes.
    std::fs::write(
        repo.path().join("src/app.py"),
        "def f(x):\n    y = x\n    # pad\n    return eval(y)\n",
    )
    .unwrap();
    let (base_url_adj, server_adj, _) =
        spawn_mock_sse_server("src/app.py".to_owned(), "app.py".to_owned()).await;
    let out_adj = TempDir::new().unwrap();
    let mut cfg_adj = config.clone();
    cfg_adj.provider.base_url = base_url_adj;
    let adj_req = AuditRequest {
        out_dir: out_adj.path().to_path_buf(),
        ..request.clone()
    };
    let adj_outcome = run_audit(&cfg_adj, &adj_req, None, false)
        .await
        .expect("adjacent change-scoped audit");
    server_adj.abort();
    assert_eq!(adj_outcome.findings.len(), 1);
    assert_eq!(adj_outcome.findings[0].locations[0].path, "src/app.py");

    // A cost cap below one model call ($0.10) is rejected by preflight check before making any model call.
    let (base_url_cap, server_cap, calls_cap) =
        spawn_mock_sse_server("src/app.py".to_owned(), "src/app.py".to_owned()).await;
    let out_cap = TempDir::new().unwrap();
    config.provider.base_url = base_url_cap;
    config.budget.max_cost_micro_usd = Some(100_000);
    let cap_req = AuditRequest {
        out_dir: out_cap.path().to_path_buf(),
        change: None,
        ..request
    };
    let cap_err = run_audit(&config, &cap_req, None, false)
        .await
        .expect_err("insufficient budget cap must fail preflight");
    server_cap.abort();
    assert_eq!(cap_err.exit_code, EXIT_USAGE);
    assert_eq!(calls_cap.load(Ordering::SeqCst), 0);
}

#[test]
fn open_catalog_uses_public_providers_and_redacts_secrets() {
    let cat = open_catalog();
    assert!(!cat.model_catalog().models.is_empty());
    let public_providers = [
        "openai/",
        "anthropic/",
        "google/",
        "openrouter/",
        "deepseek/",
        "xai/",
        "moonshotai/",
        "minimax/",
        "z-ai/",
        "qwen/",
    ];
    for m in &cat.model_catalog().models {
        assert!(
            public_providers.iter().any(|p| m.id.starts_with(p)),
            "open catalog model uses unexpected provider prefix: {}",
            m.id
        );
    }
    let _ = BTreeMap::<String, String>::new();
    let _ = ScannerRedactionHook::new(vec![], true);
    let _ = ScannerResidencyHook::default();
    assert_eq!(
        redact_credentials_text("Authorization: ghp_abcdefghijklmnopqrstuvwxyz0123456789ABCD"),
        "Authorization: [REDACTED CREDENTIAL]"
    );

    // Check changes JSON loader works cleanly.
    let tmp = TempDir::new().unwrap();
    let cp = tmp.path().join("changes.json");
    std::fs::write(
        &cp,
        r#"{"base":"a","head":"b","files":[{"path":"src/a.rs","lines":[[1,10]]}]}"#,
    )
    .unwrap();
    let chg = load_changes(&cp).unwrap();
    assert!(chg.overlaps("src/a.rs", 2, 4));
    let _ = OutputFinding {
        rank: 1,
        title: "t".to_owned(),
        severity: "low".to_owned(),
        cwe: vec!["CWE-20".to_owned()],
        locations: vec![OutputLocation {
            path: "src/a.rs".to_owned(),
            start_line: 1,
            end_line: 2,
            note: None,
        }],
        evidence: "ev".to_owned(),
        exploit_conditions: String::new(),
        engine: "single-agent".to_owned(),
        route: "agent".to_owned(),
        confidence: None,
        verification_verdict: None,
        verification_votes: None,
        tier: 1,
        verification_status: NOT_VERIFIED.to_owned(),
        verification_reason: None,
        unit: None,
    };
}

#[cfg(feature = "tui")]
#[test]
fn open_tui_renders_all_screens() {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use sentrytower_scanner::tui::render::{
        render_home, render_live_audit, render_results, render_setup,
    };
    use sentrytower_scanner::tui::state::{
        HomeState, LiveAuditState, ResultsViewState, SetupState,
    };

    let mut term = Terminal::new(TestBackend::new(100, 24)).unwrap();
    let home = HomeState::new("openai/gpt-6.1-terra".to_owned(), true, None);
    term.draw(|f| render_home(f, &home)).unwrap();
    let setup = SetupState::new(None);
    term.draw(|f| render_setup(f, &setup)).unwrap();
    let live = LiveAuditState::new("repo".to_owned());
    term.draw(|f| render_live_audit(f, &live)).unwrap();
    let results = ResultsViewState::new(
        "./out".to_owned(),
        "complete".to_owned(),
        "agent".to_owned(),
        vec![],
    );
    term.draw(|f| render_results(f, &results)).unwrap();
}

#[test]
fn wire_protocol_config_toml_and_cli_parsing() {
    for (flag_val, expected) in [
        ("auto", WireProtocolMode::Auto),
        ("openai_completions", WireProtocolMode::OpenAiCompletions),
        ("openai_responses", WireProtocolMode::OpenAiResponses),
    ] {
        let parsed = Cli::try_parse_from([
            "sentrytower-scanner",
            "audit",
            ".",
            "--wire-protocol",
            flag_val,
        ])
        .expect("valid --wire-protocol");
        let Some(Command::Audit(args)) = parsed.command else {
            panic!("expected audit subcommand");
        };
        assert_eq!(args.wire_protocol, Some(expected));
    }

    assert!(
        Cli::try_parse_from([
            "sentrytower-scanner",
            "audit",
            ".",
            "--wire-protocol",
            "invalid_proto",
        ])
        .is_err()
    );

    let mut cfg = Config::default();
    assert_eq!(cfg.provider.wire_protocol, WireProtocolMode::Auto);
    let doc: toml::Table = r#"
[provider]
base_url = "http://127.0.0.1:9999/v1"
wire_protocol = "openai_responses"
"#
    .parse()
    .expect("toml");
    apply_toml(&mut cfg, &doc, "test-toml").expect("apply_toml");
    assert_eq!(
        cfg.provider.wire_protocol,
        WireProtocolMode::OpenAiResponses
    );
    assert_eq!(
        cfg.record()["provider"]["wire_protocol"],
        "openai_responses"
    );

    let bad_doc: toml::Table = r#"
[provider]
wire_protocol = "grpc"
"#
    .parse()
    .expect("bad toml");
    assert!(apply_toml(&mut cfg, &bad_doc, "bad-toml").is_err());

    let overridden = load_config(&ConfigOverrides {
        wire_protocol: Some(WireProtocolMode::OpenAiCompletions),
        ..ConfigOverrides::default()
    })
    .expect("override wire_protocol");
    assert_eq!(
        overridden.provider.wire_protocol,
        WireProtocolMode::OpenAiCompletions
    );
}

async fn spawn_mock_responses_sse_server(
    tool_path_to_read: String,
    finding_path: String,
) -> (
    String,
    tokio::task::JoinHandle<()>,
    Arc<std::sync::Mutex<Vec<(String, Value)>>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(std::sync::Mutex::new(Vec::<(String, Value)>::new()));
    let calls_clone = Arc::clone(&calls);
    let seen_clone = Arc::clone(&seen);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let calls_inner = Arc::clone(&calls_clone);
            let seen_inner = Arc::clone(&seen_clone);
            let tool_path = tool_path_to_read.clone();
            let f_path = finding_path.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&raw[..header_end]);
                let req_path = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_owned();
                let len = head
                    .lines()
                    .find_map(|l| {
                        l.split_once(':')
                            .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                while raw.len() < header_end + len {
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                let body: Value = serde_json::from_slice(&raw[header_end..header_end + len])
                    .unwrap_or(Value::Null);
                seen_inner.lock().unwrap().push((req_path.clone(), body));

                if req_path != "/v1/responses" {
                    let err = json!({"error": {"message": format!("unexpected path: {req_path}")}})
                        .to_string();
                    let resp = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err}",
                        err.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
                    return;
                }

                let call_idx = calls_inner.fetch_add(1, Ordering::SeqCst);
                let sse = if call_idx == 0 {
                    let args_str = serde_json::to_string(&json!({ "path": tool_path })).unwrap();
                    let ev_created = json!({
                        "type": "response.created",
                        "response": {"id": "resp_1", "model": "openai/gpt-6.1-terra"}
                    });
                    let ev_added = json!({
                        "type": "response.output_item.added",
                        "output_index": 0,
                        "item": {
                            "type": "function_call",
                            "id": "fc_1",
                            "call_id": "call_read_1",
                            "name": "read",
                            "arguments": ""
                        }
                    });
                    let ev_delta = json!({
                        "type": "response.function_call_arguments.delta",
                        "output_index": 0,
                        "delta": args_str
                    });
                    let ev_done = json!({
                        "type": "response.output_item.done",
                        "output_index": 0,
                        "item": {
                            "type": "function_call",
                            "id": "fc_1",
                            "call_id": "call_read_1",
                            "name": "read",
                            "arguments": args_str
                        }
                    });
                    let ev_completed = json!({
                        "type": "response.completed",
                        "response": {
                            "id": "resp_1",
                            "model": "openai/gpt-6.1-terra",
                            "status": "completed",
                            "usage": {
                                "input_tokens": 300,
                                "input_tokens_details": {"cached_tokens": 100},
                                "output_tokens": 40
                            }
                        }
                    });
                    format!(
                        "event: response.created\ndata: {ev_created}\n\n\
                         event: response.output_item.added\ndata: {ev_added}\n\n\
                         event: response.function_call_arguments.delta\ndata: {ev_delta}\n\n\
                         event: response.output_item.done\ndata: {ev_done}\n\n\
                         event: response.completed\ndata: {ev_completed}\n\n"
                    )
                } else {
                    let payload = json!({
                        "findings": [{
                            "title": "Unsanitized shell command execution",
                            "severity": "high",
                            "cwe": ["CWE-78"],
                            "locations": [{"path": f_path, "line_start": 3, "line_end": 4}],
                            "evidence": "run_task executes user input through sh -c without validation.",
                            "trigger_conditions": "Any user-supplied name string reaches cmd."
                        }]
                    })
                    .to_string();
                    let ev_created = json!({
                        "type": "response.created",
                        "response": {"id": "resp_2", "model": "openai/gpt-6.1-terra"}
                    });
                    let ev_delta = json!({
                        "type": "response.output_text.delta",
                        "delta": payload
                    });
                    let ev_completed = json!({
                        "type": "response.completed",
                        "response": {
                            "id": "resp_2",
                            "model": "openai/gpt-6.1-terra",
                            "status": "completed",
                            "usage": {
                                "input_tokens": 500,
                                "input_tokens_details": {"cached_tokens": 250},
                                "output_tokens": 90
                            }
                        }
                    });
                    format!(
                        "event: response.created\ndata: {ev_created}\n\n\
                         event: response.output_text.delta\ndata: {ev_delta}\n\n\
                         event: response.completed\ndata: {ev_completed}\n\n"
                    )
                };

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                    sse.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            });
        }
    });

    (format!("http://{addr}/v1"), handle, seen)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_base_url_wire_protocol_openai_responses_e2e() {
    let repo = TempDir::new().unwrap();
    std::fs::create_dir_all(repo.path().join("src")).unwrap();
    std::fs::write(
        repo.path().join("src/app.py"),
        "import subprocess\n\ndef run_task(name):\n    subprocess.run(f'echo {name}', shell=True)\n",
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_sentrytower-scanner").to_owned();

    // 1. CLI flag `--wire-protocol openai_responses` on custom `--base-url`.
    {
        let out = TempDir::new().unwrap();
        let xdg = TempDir::new().unwrap();
        let (base_url, server_handle, seen) =
            spawn_mock_responses_sse_server("src/app.py".to_owned(), "src/app.py".to_owned()).await;
        let bin_c = bin.clone();
        let repo_s = repo.path().to_str().unwrap().to_owned();
        let out_s = out.path().to_str().unwrap().to_owned();
        let xdg_s = xdg.path().to_str().unwrap().to_owned();
        let base_c = base_url.clone();

        let output = tokio::task::spawn_blocking(move || {
            std::process::Command::new(bin_c)
                .args([
                    "audit",
                    &repo_s,
                    "--out",
                    &out_s,
                    "--base-url",
                    &base_c,
                    "--wire-protocol",
                    "openai_responses",
                    "--model",
                    "openai/gpt-6.1-terra",
                    "--max-cost-usd",
                    "1.00",
                    "--format",
                    "json,sarif",
                    "--plain",
                    "--no-open",
                ])
                .env("XDG_CONFIG_HOME", &xdg_s)
                .env("SENTRYTOWER_API_KEY", "sk-test-custom-responses-bearer")
                .env_remove("OPENAI_API_KEY")
                .env_remove("OPENROUTER_API_KEY")
                .env_remove("SENTRYTOWER_WIRE_PROTOCOL")
                .output()
                .expect("run sentrytower-scanner")
        })
        .await
        .expect("join");
        server_handle.abort();

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "sentrytower-scanner failed: code={:?} stderr={stderr}",
            output.status.code()
        );
        let recorded = seen.lock().unwrap();
        let paths: Vec<&str> = recorded.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(paths, vec!["/v1/responses", "/v1/responses"]);
        assert_eq!(recorded[0].1["model"], "openai/gpt-6.1-terra");
        let turn2_input = recorded[1].1["input"].as_array().expect("input array");
        assert!(
            turn2_input.iter().any(|item| {
                item.get("type").and_then(Value::as_str) == Some("function_call_output")
                    && item.get("call_id").and_then(Value::as_str) == Some("call_read_1")
                    && item
                        .get("output")
                        .and_then(Value::as_str)
                        .is_some_and(|txt| txt.contains("subprocess.run"))
            }),
            "second turn must carry tool output from read tool"
        );

        let run_doc: Value =
            serde_json::from_str(&std::fs::read_to_string(out.path().join("run.json")).unwrap())
                .unwrap();
        assert_eq!(run_doc["status"], "complete");
        assert_eq!(run_doc["route"], "agent");
        assert_eq!(
            run_doc["configuration"]["provider"]["wire_protocol"],
            "openai_responses"
        );
        assert_eq!(run_doc["usage"]["total"]["input_tokens"], 450);
        assert_eq!(run_doc["usage"]["total"]["cache_read_tokens"], 350);
        assert_eq!(run_doc["usage"]["total"]["output_tokens"], 130);

        let findings_doc: Value = serde_json::from_str(
            &std::fs::read_to_string(out.path().join("findings.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(findings_doc["summary"]["findings"], 1);
        assert_eq!(findings_doc["findings"][0]["cwe"], json!(["CWE-78"]));
        assert!(out.path().join("findings.sarif").is_file());
    }

    // 2. Environment variable `SENTRYTOWER_WIRE_PROTOCOL=openai_responses` on custom `--base-url`.
    {
        let out = TempDir::new().unwrap();
        let xdg = TempDir::new().unwrap();
        let (base_url, server_handle, seen) =
            spawn_mock_responses_sse_server("src/app.py".to_owned(), "src/app.py".to_owned()).await;
        let bin_c = bin;
        let repo_s = repo.path().to_str().unwrap().to_owned();
        let out_s = out.path().to_str().unwrap().to_owned();
        let xdg_s = xdg.path().to_str().unwrap().to_owned();

        let output = tokio::task::spawn_blocking(move || {
            std::process::Command::new(bin_c)
                .args([
                    "audit",
                    &repo_s,
                    "--out",
                    &out_s,
                    "--base-url",
                    &base_url,
                    "--model",
                    "openai/gpt-6.1-terra",
                    "--max-cost-usd",
                    "1.00",
                    "--format",
                    "json",
                    "--plain",
                    "--no-open",
                ])
                .env("XDG_CONFIG_HOME", &xdg_s)
                .env("SENTRYTOWER_WIRE_PROTOCOL", "openai_responses")
                .env("SENTRYTOWER_API_KEY", "sk-test-custom-responses-bearer")
                .env_remove("OPENAI_API_KEY")
                .env_remove("OPENROUTER_API_KEY")
                .output()
                .expect("run sentrytower-scanner with env")
        })
        .await
        .expect("join");
        server_handle.abort();

        assert!(output.status.success());
        let recorded = seen.lock().unwrap();
        assert!(
            recorded.iter().all(|(p, _)| p == "/v1/responses"),
            "env var SENTRYTOWER_WIRE_PROTOCOL=openai_responses must route to /v1/responses"
        );
    }
}

#[tokio::test]
async fn open_recovers_single_safety_block_accepts_12_locations_and_allows_recovered_transport_retries()
 {
    // 1. Upstream OpenAI Responses safety block on Turn 1 recovers via 1 neutral retry
    //    and preserves 6 (>4) locations up to MAX_LOCATIONS = 12.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let attempt = Arc::new(AtomicUsize::new(0));
    let attempt_bg = Arc::clone(&attempt);

    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let att = Arc::clone(&attempt_bg);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&raw[..header_end]);
                let len = head
                    .lines()
                    .find_map(|l| {
                        l.split_once(':')
                            .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                while raw.len() < header_end + len {
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }

                let call_idx = att.fetch_add(1, Ordering::SeqCst);
                let sse = match call_idx {
                    // Attempt 0: upstream safety filter block (`content_policy_violation`).
                    0 => concat!(
                        "event: response.failed\n",
                        "data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"type\":\"content_policy_violation\",\"message\":\"flagged for cybersecurity risk\"}}}\n\n",
                        "data: [DONE]\n\n"
                    )
                    .to_owned(),
                    // Attempt 1..=3: 3 transient transport drops mid-stream, auto-retried cleanly.
                    // Wait: ensure total >= 10 calls later? For 6-loc test, just return answer with 6 locations on Attempt 1.
                    _ => {
                        let locs: Vec<Value> = (1..=6)
                            .map(|ln| {
                                json!({
                                    "path": "src/app.py",
                                    "line_start": ln,
                                    "line_end": ln,
                                    "note": format!("chain step {ln}")
                                })
                            })
                            .collect();
                        let reply = json!({
                            "findings": [{
                                "title": "Command execution from request path",
                                "severity": "high",
                                "cwe": ["CWE-78"],
                                "locations": locs,
                                "evidence": "Six-step call chain reaches subprocess call on line 6.",
                                "trigger_conditions": "Untrusted input passes lines 1..6."
                            }]
                        })
                        .to_string();
                        let item_ev = json!({
                            "type": "response.output_item.done",
                            "item": {
                                "type": "message",
                                "role": "assistant",
                                "content": [{"type": "output_text", "text": reply}]
                            }
                        });
                        let done_ev = json!({
                            "type": "response.completed",
                            "response": {
                                "model": "gpt-6.1-terra",
                                "status": "completed",
                                "usage": {"input_tokens": 200, "output_tokens": 80}
                            }
                        });
                        format!(
                            "event: response.output_item.done\ndata: {item_ev}\n\nevent: response.completed\ndata: {done_ev}\n\n"
                        )
                    }
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                    sse.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let repo = TempDir::new().unwrap();
    std::fs::create_dir_all(repo.path().join("src")).unwrap();
    std::fs::write(
        repo.path().join("src/app.py"),
        "import subprocess\ndef step1(x):\n    return step2(x)\ndef step2(x):\n    return step3(x)\ndef step3(cmd):\n    return subprocess.run(cmd, shell=True)\n",
    )
    .unwrap();
    let out = TempDir::new().unwrap();

    let mut cfg = load_config(&ConfigOverrides {
        base_url: Some(format!("http://{addr}/v1")),
        wire_protocol: Some(WireProtocolMode::OpenAiResponses),
        max_cost_micro_usd: Some(1_000_000),
        wall_clock_seconds: Some(60),
        ..ConfigOverrides::default()
    })
    .unwrap();
    cfg.provider.require_api_key = false;

    let req = AuditRequest {
        repository: repo.path().to_path_buf(),
        out_dir: out.path().to_path_buf(),
        formats: vec![OutputFormat::Json],
        sarif_category: DEFAULT_CATEGORY.to_owned(),
        sarif_path_prefix: String::new(),
        change: None,
        fail_on: None,
        quiet: true,
        verbose: false,
    };
    let outcome = run_audit(&cfg, &req, None, false)
        .await
        .expect("run_audit recovers");
    server.abort();

    assert_eq!(outcome.exit_code, EXIT_OK);
    assert_eq!(outcome.run["status"], "complete");
    assert_eq!(outcome.findings.len(), 1);
    assert_eq!(
        outcome.findings[0].locations.len(),
        6,
        "MAX_LOCATIONS = 12 must preserve >4 locations cleanly"
    );

    // 2. 3/13 (23% > 20%) recovered `transport` SSE drops on a completed audit MUST keep
    //    `status == "complete"` (exit 0) while reporting honest `calls.failed == 3` & `by_kind`.
    let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind2");
    let addr2 = listener2.local_addr().expect("addr2");
    let step = Arc::new(AtomicUsize::new(0));
    let step_bg = Arc::clone(&step);

    let server2 = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener2.accept().await {
            let st = Arc::clone(&step_bg);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&raw[..header_end]);
                let len = head
                    .lines()
                    .find_map(|l| {
                        l.split_once(':')
                            .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                while raw.len() < header_end + len {
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }

                let idx = st.fetch_add(1, Ordering::SeqCst);
                let sse = match idx {
                    // Emit 3 transient transport failures (spaced across tool turns so
                    // DEFAULT_MAX_PROVIDER_RETRIES=4 recovers each one).
                    0 | 3 | 6 => concat!(
                        "event: response.failed\n",
                        "data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"message\":\"connection reset\"}}}\n\n",
                        "data: [DONE]\n\n"
                    )
                    .to_owned(),
                    1 | 2 | 4 | 5 | 7 | 8 | 9 | 10 | 11 => {
                        let call_item = json!({
                            "type": "response.output_item.done",
                            "item": {
                                "type": "function_call",
                                "call_id": format!("call_r_{idx}"),
                                "name": "read",
                                "arguments": "{\"path\":\"src/app.py\"}"
                            }
                        });
                        let done_ev = json!({
                            "type": "response.completed",
                            "response": {
                                "model": "gpt-6.1-terra",
                                "status": "completed",
                                "usage": {"input_tokens": 50, "output_tokens": 10}
                            }
                        });
                        format!(
                            "event: response.output_item.done\ndata: {call_item}\n\nevent: response.completed\ndata: {done_ev}\n\n"
                        )
                    }
                    _ => {
                        let item_ev = json!({
                            "type": "response.output_item.done",
                            "item": {
                                "type": "message",
                                "role": "assistant",
                                "content": [{"type": "output_text", "text": "{\"findings\":[]}"}]
                            }
                        });
                        let done_ev = json!({
                            "type": "response.completed",
                            "response": {
                                "model": "gpt-6.1-terra",
                                "status": "completed",
                                "usage": {"input_tokens": 50, "output_tokens": 10}
                            }
                        });
                        format!(
                            "event: response.output_item.done\ndata: {item_ev}\n\nevent: response.completed\ndata: {done_ev}\n\n"
                        )
                    }
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                    sse.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let out2 = TempDir::new().unwrap();
    let mut cfg2 = load_config(&ConfigOverrides {
        base_url: Some(format!("http://{addr2}/v1")),
        wire_protocol: Some(WireProtocolMode::OpenAiResponses),
        max_cost_micro_usd: Some(1_000_000),
        wall_clock_seconds: Some(60),
        ..ConfigOverrides::default()
    })
    .unwrap();
    cfg2.provider.require_api_key = false;
    let req2 = AuditRequest {
        repository: repo.path().to_path_buf(),
        out_dir: out2.path().to_path_buf(),
        formats: vec![OutputFormat::Json],
        sarif_category: DEFAULT_CATEGORY.to_owned(),
        sarif_path_prefix: String::new(),
        change: None,
        fail_on: None,
        quiet: true,
        verbose: false,
    };
    let outcome2 = run_audit(&cfg2, &req2, None, false)
        .await
        .expect("run_audit transient recovery");
    server2.abort();

    assert_eq!(outcome2.exit_code, EXIT_OK);
    assert_eq!(outcome2.run["status"], "complete");
    assert_eq!(outcome2.run["result"]["stop_reason"], "done");
    assert_eq!(outcome2.run["result"]["calls"]["total"], 13);
    assert_eq!(outcome2.run["result"]["calls"]["failed"], 3);
    assert_eq!(outcome2.run["result"]["calls"]["by_kind"]["transport"], 3);
}

#[tokio::test]
async fn open_retries_http_400_safety_filter_and_stops_on_param_schema_400() {
    async fn spawn_http_400_server(
        err_body: Value,
        recover_on_second_call: bool,
    ) -> (String, tokio::task::JoinHandle<()>, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_bg = Arc::clone(&calls);

        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let c = Arc::clone(&calls_bg);
                let body = err_body.clone();
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = stream.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&raw[..header_end]);
                    let len = head
                        .lines()
                        .find_map(|l| {
                            l.split_once(':')
                                .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    while raw.len() < header_end + len {
                        let Ok(n) = stream.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&buf[..n]);
                    }

                    let idx = c.fetch_add(1, Ordering::SeqCst);
                    let resp = if idx == 0 || !recover_on_second_call {
                        let err_text = body.to_string();
                        format!(
                            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_text}",
                            err_text.len()
                        )
                    } else {
                        let item_ev = json!({
                            "type": "response.output_item.done",
                            "item": {
                                "type": "message",
                                "role": "assistant",
                                "content": [{"type": "output_text", "text": "{\"findings\":[]}"}]
                            }
                        });
                        let done_ev = json!({
                            "type": "response.completed",
                            "response": {
                                "model": "gpt-6.1-terra",
                                "status": "completed",
                                "usage": {"input_tokens": 120, "output_tokens": 20}
                            }
                        });
                        let sse = format!(
                            "event: response.output_item.done\ndata: {item_ev}\n\nevent: response.completed\ndata: {done_ev}\n\n"
                        );
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                            sse.len()
                        )
                    };
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });
        (format!("http://{addr}/v1"), handle, calls)
    }

    let repo = TempDir::new().unwrap();
    std::fs::create_dir_all(repo.path().join("src")).unwrap();
    std::fs::write(repo.path().join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();

    // 1. Pre-stream HTTP 400 with `invalid_request_error` + safety filter text MUST NOT be marked
    //    as schema rejection by `OpenProfile::non_schema_400_predicate`, triggering 1 neutral retry.
    let safety_400 = json!({
        "error": {
            "type": "invalid_request_error",
            "message": "This content was flagged for possible cybersecurity risk."
        }
    });
    let (base1, srv1, calls1) = spawn_http_400_server(safety_400, true).await;
    let out1 = TempDir::new().unwrap();
    let mut cfg1 = load_config(&ConfigOverrides {
        base_url: Some(base1),
        wire_protocol: Some(WireProtocolMode::OpenAiResponses),
        max_cost_micro_usd: Some(1_000_000),
        wall_clock_seconds: Some(60),
        ..ConfigOverrides::default()
    })
    .unwrap();
    cfg1.provider.require_api_key = false;
    let outcome1 = run_audit(
        &cfg1,
        &AuditRequest {
            repository: repo.path().to_path_buf(),
            out_dir: out1.path().to_path_buf(),
            formats: vec![OutputFormat::Json],
            sarif_category: DEFAULT_CATEGORY.to_owned(),
            sarif_path_prefix: String::new(),
            change: None,
            fail_on: None,
            quiet: true,
            verbose: false,
        },
        None,
        false,
    )
    .await
    .expect("http 400 safety filter recovers");
    srv1.abort();
    assert_eq!(outcome1.exit_code, EXIT_OK);
    assert_eq!(outcome1.run["status"], "complete");
    assert_eq!(
        calls1.load(Ordering::SeqCst),
        2,
        "HTTP 400 safety block must trigger exactly 1 neutral retry"
    );

    // 2. HTTP 400 `invalid_request_error` with `param=` schema rejection MUST NOT retry.
    let schema_400 = json!({
        "error": {
            "type": "invalid_request_error",
            "param": "tools",
            "message": "Invalid schema for param=tools"
        }
    });
    let (base2, srv2, calls2) = spawn_http_400_server(schema_400, false).await;
    let out2 = TempDir::new().unwrap();
    let mut cfg2 = load_config(&ConfigOverrides {
        base_url: Some(base2),
        wire_protocol: Some(WireProtocolMode::OpenAiResponses),
        max_cost_micro_usd: Some(1_000_000),
        wall_clock_seconds: Some(60),
        ..ConfigOverrides::default()
    })
    .unwrap();
    cfg2.provider.require_api_key = false;
    let outcome2 = run_audit(
        &cfg2,
        &AuditRequest {
            repository: repo.path().to_path_buf(),
            out_dir: out2.path().to_path_buf(),
            formats: vec![OutputFormat::Json],
            sarif_category: DEFAULT_CATEGORY.to_owned(),
            sarif_path_prefix: String::new(),
            change: None,
            fail_on: None,
            quiet: true,
            verbose: false,
        },
        None,
        false,
    )
    .await
    .expect("schema 400 returns structured failure");
    srv2.abort();
    assert_ne!(outcome2.exit_code, EXIT_OK);
    assert_eq!(outcome2.run["status"], "incomplete");
    assert_eq!(
        calls2.load(Ordering::SeqCst),
        1,
        "HTTP 400 param= schema error must fail on attempt 1 without retrying"
    );
}

#[tokio::test]
async fn open_scanner_codex_auth_file_doctor_and_audit_e2e() {
    use base64::Engine as _;

    let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#);
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "exp": 4_102_444_800i64,
            "https://api.openai.com/auth": { "chatgpt_account_id": "acct-open-e2e" }
        }))
        .unwrap(),
    );
    let fake_jwt = format!("{header}.{payload}.sig-secret-tail");

    let repo = TempDir::new().unwrap();
    std::fs::create_dir_all(repo.path().join("src")).unwrap();
    std::fs::write(repo.path().join("src/app.py"), "def ok(): return 1\n").unwrap();

    let auth_dir = TempDir::new().unwrap();
    let auth_path = auth_dir.path().join("auth.json");
    std::fs::write(
        &auth_path,
        json!({
            "tokens": {
                "access_token": fake_jwt,
                "refresh_token": "rt-open-e2e-secret",
                "account_id": "acct-open-e2e",
                "expires_at_ms": 4_102_444_800_000i64
            }
        })
        .to_string(),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_sentrytower-scanner").to_owned();
    let xdg = TempDir::new().unwrap();
    let auth_str = auth_path.to_str().unwrap().to_owned();
    let xdg_str = xdg.path().to_str().unwrap().to_owned();
    let fake_rg_path = xdg.path().join("fake-rg");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(&fake_rg_path, "#!/bin/sh\necho 'ripgrep 15.2.0'\n").unwrap();
        std::fs::set_permissions(&fake_rg_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let fake_rg_str = fake_rg_path.to_str().unwrap().to_owned();

    // 1. `sentrytower-scanner doctor --offline --json` reports codex ok without exposing secrets.
    let bin_doc = bin.clone();
    let auth_doc = auth_str.clone();
    let xdg_doc = xdg_str.clone();
    let doctor_out = tokio::task::spawn_blocking(move || {
        let mut cmd = std::process::Command::new(bin_doc);
        cmd.args(["doctor", "--offline", "--json"])
            .env("SENTRYTOWER_MODEL", "codex/gpt-6.1-terra")
            .env("SENTRYTOWER_CODEX_AUTH_PATH", auth_doc)
            .env("XDG_CONFIG_HOME", xdg_doc)
            .env_remove("OPENAI_CODEX_ACCESS_TOKEN")
            .env_remove("CODEX_AUTH_JSON")
            .env_remove("SENTRYTOWER_API_KEY")
            .env_remove("OPENAI_API_KEY");
        #[cfg(unix)]
        cmd.env("SENTRYTOWER_RG", fake_rg_str);
        cmd.output().expect("doctor")
    })
    .await
    .expect("join");
    let doctor_stdout = String::from_utf8_lossy(&doctor_out.stdout);
    assert!(
        doctor_out.status.success(),
        "doctor status={:?} stdout={} stderr={}",
        doctor_out.status,
        doctor_stdout,
        String::from_utf8_lossy(&doctor_out.stderr)
    );
    assert!(!doctor_stdout.contains(&fake_jwt));
    assert!(!doctor_stdout.contains("rt-open-e2e-secret"));
    let doctor_json: Value = serde_json::from_str(&doctor_stdout).expect("doctor json");
    assert_eq!(doctor_json["version"], json!("1.0.1"));
    let codex_chk = doctor_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "codex")
        .expect("codex check present");
    assert_eq!(codex_chk["status"], "ok");

    // 2. End-to-end `sentrytower-scanner audit --model codex/gpt-6.1-terra` hits Responses endpoint.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen_headers = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_bg = Arc::clone(&seen_headers);
    let srv = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let seen_req = Arc::clone(&seen_bg);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&raw[..pos]);
                        for line in hdr.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(h) = header_end
                        && raw.len() >= h + content_len
                    {
                        break;
                    }
                }
                let Some(h) = header_end else {
                    return;
                };
                let head = String::from_utf8_lossy(&raw[..h]).into_owned();
                seen_req.lock().unwrap().push(head);
                let reply = json!({"findings": []}).to_string();
                let ev1 = json!({"type": "response.output_text.delta", "delta": reply});
                let ev2 = json!({
                    "type": "response.completed",
                    "response": {
                        "model": "gpt-6.1-terra",
                        "usage": {
                            "input_tokens": 120,
                            "output_tokens": 20,
                            "input_tokens_details": { "cached_tokens": 0 }
                        }
                    }
                });
                let body = format!(
                    "event: response.output_text.delta\ndata: {ev1}\n\nevent: response.completed\ndata: {ev2}\n\n"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let out_dir = TempDir::new().unwrap();
    let repo_str = repo.path().to_str().unwrap().to_owned();
    let out_str = out_dir.path().to_str().unwrap().to_owned();
    let base_url = format!("http://{addr}/backend-api/codex");
    let audit_out = tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args([
                "audit",
                &repo_str,
                "--out",
                &out_str,
                "--model",
                "codex/gpt-6.1-terra",
                "--base-url",
                &base_url,
                "--max-cost-usd",
                "1",
                "--plain",
                "--no-open",
            ])
            .env("SENTRYTOWER_CODEX_AUTH_PATH", auth_str)
            .env("XDG_CONFIG_HOME", xdg_str)
            .env_remove("OPENAI_CODEX_ACCESS_TOKEN")
            .env_remove("CODEX_AUTH_JSON")
            .env_remove("SENTRYTOWER_API_KEY")
            .env_remove("OPENAI_API_KEY")
            .output()
            .expect("audit")
    })
    .await
    .expect("join");
    srv.abort();

    assert!(
        audit_out.status.success(),
        "audit stderr={}",
        String::from_utf8_lossy(&audit_out.stderr)
    );
    let headers = seen_headers.lock().unwrap();
    assert!(!headers.is_empty());
    let first_head = headers[0].to_ascii_lowercase();
    assert!(first_head.contains("post /backend-api/codex/responses"));
    assert!(first_head.contains("chatgpt-account-id: acct-open-e2e"));
    let run_json: Value =
        serde_json::from_str(&std::fs::read_to_string(out_dir.path().join("run.json")).unwrap())
            .unwrap();
    assert_eq!(run_json["status"], json!("complete"));
    assert_eq!(
        run_json["models"]["agent"],
        json!("openai-codex/gpt-6.1-terra")
    );
}

#[cfg(feature = "tui")]
#[test]
fn open_scanner_tui_renders_1_0_1_across_all_screens() {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use sentrytower_scanner::tui::render::{
        render_home, render_live_audit, render_results, render_setup,
    };
    use sentrytower_scanner::tui::state::{
        HomeState, LiveAuditState, ResultsViewState, SetupState,
    };

    let render_text = |w: u16, h: u16, f: &dyn Fn(&mut ratatui::Frame)| -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|frame| f(frame)).unwrap();
        let buf = t.backend().buffer();
        let mut s = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                s.push_str(buf[(x, y)].symbol());
            }
            s.push('\n');
        }
        s
    };

    let home = HomeState::new("openai-codex/gpt-6.1-terra".to_owned(), true, None).with_auth(
        Some("Codex ✓".to_owned()),
        Some("~/.codex/auth.json".to_owned()),
    );
    let setup = SetupState::new(None);
    let live = LiveAuditState::new("demo-open").with_model("openai-codex/gpt-6.1-terra");
    let results = ResultsViewState::new(
        "./sentrytower-results".to_owned(),
        "complete".to_owned(),
        "agent".to_owned(),
        Vec::new(),
    );

    for (w, h) in [(100, 32), (120, 36)] {
        assert!(
            render_text(w, h, &|f| render_home(f, &home)).contains("SentryTower Scanner 1.0.1")
        );
        assert!(render_text(w, h, &|f| render_setup(f, &setup)).contains("SentryTower Setup"));
        assert!(render_text(w, h, &|f| render_live_audit(f, &live)).contains("demo-open"));
        assert!(
            render_text(w, h, &|f| render_results(f, &results)).contains("SentryTower Results")
        );
    }
}

#[cfg(feature = "tui")]
#[test]
fn open_tui_rejects_binary_nul_files_and_strips_escape_and_bidi_sequences() {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use sentrytower_scanner::events::AuditEvent;
    use sentrytower_scanner::findings::ENGINE_AGENT;
    use sentrytower_scanner::tui::render::{
        render_home, render_live_audit, render_results, render_setup,
    };
    use sentrytower_scanner::tui::state::{
        HomeState, LiveAuditState, ResultsViewState, SetupState,
    };

    let render_text = |w: u16, h: u16, f: &dyn Fn(&mut ratatui::Frame)| -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|frame| f(frame)).unwrap();
        let buf = t.backend().buffer();
        let mut s = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                s.push_str(buf[(x, y)].symbol());
            }
            s.push('\n');
        }
        s
    };

    let assert_clean_terminal_output = |rendered: &str, context: &str| {
        for forbidden in [
            '\x1b', '\x00', '\x07', '\r', '\x08', '\u{009b}', '\u{202A}', '\u{202B}', '\u{202C}',
            '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
        ] {
            assert!(
                !rendered.contains(forbidden),
                "{context} leaked forbidden char U+{:04X}",
                forbidden as u32
            );
        }
    };

    let repo = TempDir::new().unwrap();
    std::fs::create_dir_all(repo.path().join("src")).unwrap();
    // 1. Binary NUL file must be rejected completely (empty snippet).
    std::fs::write(
        repo.path().join("src/blob.bin"),
        b"\x00\xff\xfe\x1b[31mRAW_ESC\x07line1\n",
    )
    .unwrap();
    // 2. Non-binary file containing ANSI escapes, BEL, and bidi override must be sanitized.
    std::fs::write(
        repo.path().join("src/evil.rs"),
        "fn safe() {}\n\x1b[31mRED\x07\u{202e}evil\u{2066}\n",
    )
    .unwrap();

    let bin_finding = OutputFinding {
        rank: 1,
        title: "\x1b[31mBinary\x07finding\u{202e}".to_owned(),
        severity: "high".to_owned(),
        cwe: vec!["CWE-79".to_owned()],
        locations: vec![OutputLocation {
            path: "src/blob.bin".to_owned(),
            start_line: 1,
            end_line: 1,
            note: None,
        }],
        evidence: "\x07\x1b[31mevidence\r\x08\u{202e}".to_owned(),
        exploit_conditions: "cond\x1b[2J\u{2067}trigger".to_owned(),
        engine: ENGINE_AGENT.to_owned(),
        route: "agent".to_owned(),
        confidence: None,
        verification_verdict: None,
        verification_votes: None,
        tier: 1,
        verification_status: NOT_VERIFIED.to_owned(),
        verification_reason: None,
        unit: Some("unit\x1b[0m".to_owned()),
    };
    let mut text_finding = bin_finding.clone();
    text_finding.rank = 2;
    text_finding.locations[0].path = "src/evil.rs".to_owned();
    text_finding.locations[0].start_line = 2;
    text_finding.locations[0].end_line = 2;

    let mut results = ResultsViewState::new(
        "/tmp/out\x1b[31m".to_owned(),
        "complete\x07".to_owned(),
        "agent\x1b[0m".to_owned(),
        vec![bin_finding, text_finding],
    )
    .with_details(
        Some(1.5),
        Some(10_000),
        vec![("json".to_owned(), "findings\x07.json".to_owned())],
        Some(repo.path().to_path_buf()),
    );
    assert!(
        results.selected_snippet.is_empty(),
        "binary NUL file must produce empty source snippet"
    );
    let bin_rendered = render_text(120, 36, &|f| render_results(f, &results));
    assert!(!bin_rendered.contains("RAW_ESC"));
    assert_clean_terminal_output(&bin_rendered, "results binary finding");

    results.move_down();
    assert!(!results.selected_snippet.is_empty());
    let text_rendered = render_text(120, 36, &|f| render_results(f, &results));
    assert!(text_rendered.contains("evil"));
    assert_clean_terminal_output(&text_rendered, "results sanitized text snippet");

    let home = HomeState::new(
        "openai/gpt-6.1-terra".to_owned(),
        true,
        Some("summary\x1b[31m\u{202e}".to_owned()),
    )
    .with_repo(
        "/tmp/repo\x07",
        Some("main\x1b[31m\u{202e}".to_owned()),
        Some(10),
    )
    .with_auth(Some("Key ✓".to_owned()), Some("env\x1b[31m".to_owned()));
    assert_clean_terminal_output(&render_text(120, 36, &|f| render_home(f, &home)), "home");

    let mut setup = SetupState::new(None);
    setup.codex_source = Some("~/.codex/auth.json\x1b[31m\u{202e}".to_owned());
    setup.codex_account_id = Some("acct\x07".to_owned());
    setup.step = sentrytower_scanner::tui::state::SetupStep::Credentials;
    assert_clean_terminal_output(&render_text(120, 36, &|f| render_setup(f, &setup)), "setup");

    let mut live = LiveAuditState::new("repo\x1b[31m\u{202e}");
    live.apply_event(AuditEvent::FindingDiscovered {
        severity: "high".to_owned(),
        title: "finding\x1b[31m\x07\u{202e}".to_owned(),
        path: "src/evil.rs\x08".to_owned(),
        start_line: 2,
        cwe: vec!["CWE-79".to_owned()],
    });
    live.apply_event(AuditEvent::Warning("warn\x1b[31m\x07".to_owned()));
    assert_clean_terminal_output(
        &render_text(120, 36, &|f| render_live_audit(f, &live)),
        "live audit",
    );
}

#[tokio::test]
async fn open_audit_honors_external_cancel_receiver() {
    use sentrytower_scanner::audit::run_audit_with_profile_cancellable;
    use sentrytower_scanner::strategy::OpenProfile;

    let repo = TempDir::new().unwrap();
    std::fs::create_dir_all(repo.path().join("src")).unwrap();
    std::fs::write(repo.path().join("src/app.py"), "def ok(): return 1\n").unwrap();
    let out = TempDir::new().unwrap();

    let (base, srv, calls) =
        spawn_mock_sse_server("src/app.py".to_owned(), "src/app.py".to_owned()).await;
    let mut cfg = load_config(&ConfigOverrides {
        base_url: Some(base),
        max_cost_micro_usd: Some(1_000_000),
        wall_clock_seconds: Some(60),
        ..ConfigOverrides::default()
    })
    .unwrap();
    cfg.provider.require_api_key = false;

    let (_tx, rx) = tokio::sync::watch::channel(true);
    let outcome = run_audit_with_profile_cancellable(
        &cfg,
        &AuditRequest {
            repository: repo.path().to_path_buf(),
            out_dir: out.path().to_path_buf(),
            formats: vec![OutputFormat::Json],
            sarif_category: DEFAULT_CATEGORY.to_owned(),
            sarif_path_prefix: String::new(),
            change: None,
            fail_on: None,
            quiet: true,
            verbose: false,
        },
        None,
        false,
        Some(rx),
        &OpenProfile,
    )
    .await
    .expect("cancelled audit returns structured outcome");
    srv.abort();

    assert_ne!(outcome.exit_code, EXIT_OK);
    assert_eq!(outcome.run["result"]["stop_reason"], json!("interrupted"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
