<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/National-Compute/sentrytower-scanner/main/docs/assets/header-dark.png">
  <img src="https://raw.githubusercontent.com/National-Compute/sentrytower-scanner/main/docs/assets/header-light.png" width="1280" alt="SentryTower Scanner: find vulnerabilities in source repositories before attackers do.">
</picture>

<h1 align="center">SentryTower Scanner</h1>

<p align="center">
  Single-binary Rust AI code security scanner with read-only sandboxed tools, hard spend caps, PR diff auditing, and SARIF/HTML reporting.
</p>

<p align="center">
  <a href="https://crates.io/crates/sentrytower-scanner"><img alt="Crates.io" src="https://img.shields.io/crates/v/sentrytower-scanner.svg?color=3461f4"></a>
  <a href="https://docs.rs/sentrytower-scanner"><img alt="docs.rs" src="https://img.shields.io/docsrs/sentrytower-scanner?color=3461f4"></a>
  <a href="https://github.com/National-Compute/sentrytower-scanner/blob/main/LICENSE-APACHE"><img alt="License: Apache-2.0 OR MIT" src="https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-3461f4.svg"></a>
  <a href="https://github.com/National-Compute/sentrytower-scanner/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/National-Compute/sentrytower-scanner/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Rust 1.99+ | Edition 2024" src="https://img.shields.io/badge/rust-1.99%2B%20%7C%20edition%202024-121332.svg">
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> &nbsp;·&nbsp;
  <a href="#providers-and-wire-protocol">Providers &amp; Wire Protocol</a> &nbsp;·&nbsp;
  <a href="#ci-and-github-code-scanning">CI &amp; SARIF</a> &nbsp;·&nbsp;
  <a href="#outputs-and-exit-codes">Outputs &amp; Exit Codes</a> &nbsp;·&nbsp;
  <a href="#security-and-sandbox-guarantees">Security</a> &nbsp;·&nbsp;
  <a href="#hosted-platform">Hosted Platform</a> &nbsp;·&nbsp;
  <a href="#license">License</a>
</p>

`sentrytower-scanner` is an open-source static security audit CLI and Rust library (`sentrytower_scanner`) built on [`allen`](https://github.com/National-Compute/allen) `1.7.0`. A language model inspects your repository through four read-only, symlink-confined tools (`ls`, `find`, `grep`, and `read`), stays inside explicit dollar, token, and wall-clock limits, supports interactive terminal or `--plain` CI runs, and writes SARIF 2.1.0, JSON, Markdown, and HTML reports.

## Why SentryTower Scanner

- **Confined read-only inspection (`#![forbid(unsafe_code)]`):** The agent reads source files only through `ConfinedRepoRoot`, which rejects symbolic links, `..` traversal, `.git`, and paths outside the repository root, without running repository code or loading configuration files from inside the audited tree.
- **Exact integer budget, token, and time limits:** Runs enforce exact integer `MicroUsd` cost caps (`--depth quick|standard|deep|max` or `--max-cost-usd`), `--max-tokens` limits, and `--wall-clock` deadlines, reserving in-flight spend before each request and halting new turns at 85% of the cap.
- **PR diff auditing with bounded context:** `--changed BASE[..HEAD]` and `--changes changes.json` focus inspection on changed line ranges with `±8` lines of surrounding context, and filter out-of-scope findings deterministically before writing outputs.
- **Interactive TUI and headless CI mode:** Run `sentrytower-scanner` in a terminal for guided `setup`, live progress, and `last` result browsing, or compile with `--no-default-features` and pass `--plain` in CI workflows.

## Quickstart

Install from [crates.io](https://crates.io/crates/sentrytower-scanner) (Rust `1.99` or newer, edition `2024`):

```sh
cargo install sentrytower-scanner

# Headless binary without terminal UI dependencies (recommended for CI runners):
cargo install sentrytower-scanner --no-default-features
```

Optional: install `ripgrep` (`rg`) on `PATH` for `doctor` checks; the agent's built-in Rust `grep` tool searches repositories directly without external binaries.

Export a provider API key or run the interactive setup wizard:

```sh
export OPENAI_API_KEY="sk-..."          # Default endpoint: https://us.api.openai.com/v1
# Or set OPENROUTER_API_KEY="sk-or-..." with --base-url https://openrouter.ai/api/v1
# Or store settings and keys interactively in a terminal:
sentrytower-scanner setup
```

Verify your environment, run a repository audit, or audit only lines changed against `origin/main`:

```sh
# Check binary version, optional ripgrep, API key presence, and endpoint connectivity
sentrytower-scanner doctor

# Audit the current repository (default standard $2.00 cap; writes ./sentrytower-results)
sentrytower-scanner audit . --plain

# Audit only changed hunks on your branch and exit 1 on high or critical findings
sentrytower-scanner audit . --changed origin/main..HEAD --fail-on high --format sarif,json --plain
```

Inspect active settings, reopen the previous terminal report, or print JSON version metadata:

```sh
sentrytower-scanner settings
sentrytower-scanner last
sentrytower-scanner version --json
```

## Providers and Wire Protocol

`sentrytower-scanner` connects directly over HTTPS/HTTP (`rustls` with `aws-lc-rs`) with no external agent subprocess or nested proxy server.

| Provider | Default `--base-url` | Environment variables | Default `--wire-protocol auto` behavior |
| --- | --- | --- | --- |
| **OpenAI Direct** (default) | `https://us.api.openai.com/v1` | `SENTRYTOWER_API_KEY`, `OPENAI_API_KEY` | Uses `openai_responses` and strips a leading `openai/` model prefix |
| **OpenRouter** | `https://openrouter.ai/api/v1` | `SENTRYTOWER_API_KEY`, `OPENROUTER_API_KEY` | Uses `openai_completions`; optional `us_residency = true` filters US-hosted ZDR providers |
| **Custom OpenAI-compatible** | Passed via `--base-url URL` | `SENTRYTOWER_API_KEY`, `OPENAI_API_KEY`, `OPENROUTER_API_KEY` | Uses `openai_completions` unless `--wire-protocol openai_responses` is set |

Override the wire dialect explicitly with `--wire-protocol auto|openai_completions|openai_responses` (or `SENTRYTOWER_WIRE_PROTOCOL` / `[provider].wire_protocol`):

```sh
# OpenRouter example with explicit model
export OPENROUTER_API_KEY="sk-or-..."
sentrytower-scanner audit . \
  --base-url https://openrouter.ai/api/v1 \
  --model deepseek/deepseek-v4.1-flash-1017 \
  --max-cost-usd 2.00 \
  --plain

# Custom or local OpenAI-compatible server using the Responses wire protocol
SENTRYTOWER_API_KEY=local sentrytower-scanner audit . \
  --base-url http://127.0.0.1:8080/v1 \
  --wire-protocol openai_responses \
  --model gpt-6.1-terra \
  --max-cost-usd 0 \
  --plain
```

## CI and GitHub Code Scanning

Run `sentrytower-scanner` on pull requests with `--changed` and upload `findings.sarif` directly to GitHub Code Scanning:

```yaml
name: Security Audit

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          persist-credentials: false

      - name: Install Rust and sentrytower-scanner
        run: |
          rustup update stable --no-self-update
          cargo install sentrytower-scanner --no-default-features

      - name: Run code security audit
        env:
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
        run: |
          args=(. --out ./sentrytower-results --format sarif,json --fail-on high --plain)
          if [ "${{ github.event_name }}" = "pull_request" ]; then
            args+=(--changed "${{ github.event.pull_request.base.sha }}..${{ github.event.pull_request.head.sha }}")
          fi
          sentrytower-scanner audit "${args[@]}"

      - name: Upload SARIF to GitHub Code Scanning
        if: always() && hashFiles('sentrytower-results/findings.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: sentrytower-results/findings.sarif
          category: sentrytower
```

To scope an audit from an external change manifest instead of git history, pass `--changes changes.json`:

```json
{
  "base": "origin/main",
  "head": "HEAD",
  "files": [
    {
      "path": "src/auth.rs",
      "lines": [[12, 48], [90, 115]]
    }
  ]
}
```

## Outputs and Exit Codes

Every `audit` run writes `run.json` and the selected `--format` artifacts (`all` by default) to `--out DIR` (default `./sentrytower-results`):

| File | Schema / Format | Contents |
| --- | --- | --- |
| `findings.sarif` | SARIF `2.1.0` | Locations, CWE rule metadata, and `sentrytowerFindingHash` partial fingerprints for GitHub Code Scanning |
| `findings.json` | Schema `2.1.0` | Structured findings validated against [schemas/findings-v2.schema.json](https://github.com/National-Compute/sentrytower-scanner/blob/main/schemas/findings-v2.schema.json) |
| `run.json` | Schema `1.2.0` | Status, stop reason, spend (`cost_micro_usd`), token usage, file coverage, and configuration summary |
| `report.md` | Escaped Markdown | Readable summary table and per-finding details with control characters stripped |
| `report.html` | Self-contained HTML | Escaped standalone report restricted by `Content-Security-Policy` |

### Subcommands

| Command | Purpose |
| --- | --- |
| `sentrytower-scanner audit PATH` | Run a read-only audit on `PATH` and write outputs |
| `sentrytower-scanner setup` | Configure model, depth preset, and local credentials interactively |
| `sentrytower-scanner settings` | Display resolved model, endpoint, key source, budget, and config sources |
| `sentrytower-scanner last` | Display the summary or TUI view of the most recent audit |
| `sentrytower-scanner doctor` | Check binary version, `rg`, API key presence, and endpoint reachability (`--offline` skips network checks) |
| `sentrytower-scanner version` | Print scanner version, `allen` version, and findings schema version (`--json`) |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Audit finished (`complete` or `partial` under budget/token/wall-clock limits), with all findings below `--fail-on` |
| `1` | At least one finding met or exceeded `--fail-on` (`critical`, `high`, `medium`, or `low`) |
| `2` | Invalid arguments, configuration error, or refused `--out` symlink/non-regular target |
| `3` | Missing API key or unreadable environment prerequisite |
| `4` | Fatal provider refusal (`HTTP 401`, `HTTP 402`, `HTTP 403`, `HTTP 404`) or incomplete engine output |
| `130` | Interrupted by `SIGINT` or `SIGTERM` |

## Configuration

Settings load in ascending precedence: built-in defaults (`openai/gpt-6.1-terra`, standard `$2.00` cap, `20,000,000` tokens, `14,400` s wall clock), TOML config (`--config FILE`, `SENTRYTOWER_CONFIG`, `~/.config/sentrytower/profiles/<NAME>.toml`, or `~/.config/sentrytower/config.toml`), `SENTRYTOWER_*` environment variables, and CLI flags.

Built-in `--depth` presets map to exact spend caps: `quick` (`$0.50`), `standard` (`$2.00`), `deep` (`$6.00`), and `max` (`$16.00`). Pass `--max-cost-usd 0` to disable the dollar cap.

Example `~/.config/sentrytower/config.toml` (literal keys and secret headers are rejected):

```toml
[models]
default = "openai/gpt-6.1-terra"

[provider]
base_url = "https://openrouter.ai/api/v1"
wire_protocol = "auto"
require_api_key = true
us_residency = true

[budget]
max_cost_usd = 2.00
max_tokens = 20000000
wall_clock_seconds = 14400
```

## Security and Sandbox Guarantees

`sentrytower-scanner` treats audited repositories as untrusted input:

- **Read-only confined tools:** The model can call only `read`, `ls`, `find`, and `grep` through `ConfinedRepoRoot`. `RelPath::parse` and `walk_confined` reject `..`, absolute paths, backslashes, null bytes, symbolic links inside the repository, and `.git` segments. File reads cap at `16 MiB` and tool responses cap at `50 KiB`.
- **No repository execution or config loading:** The scanner never executes commands, build hooks, or binaries from the audited repository and never reads configuration files from inside it.
- **Credential isolation and redaction:** TOML files forbid secret keys (`api_key`, `token`, `secret`, `password`, `authorization`, `bearer`) and secret header names. Before model requests leave the process, `ScannerRedactionHook` scrubs credential shapes from `data/credential-shapes.json` and a tripwire rejects requests containing raw API keys.
- **Symlink-safe output writes and report escaping:** `validate_out_dir` refuses symlinked output directories and non-regular output targets before any model call runs. `report.html` escapes untrusted strings under a strict CSP (`default-src 'none'`), `report.md` escapes Markdown/HTML metacharacters, and `findings.sarif` escapes bracket links.
- **No telemetry:** Requests go only to the configured model endpoint.

See [SECURITY.md](https://github.com/National-Compute/sentrytower-scanner/blob/main/SECURITY.md) for the full threat model and private vulnerability reporting instructions. Language-model findings require engineer verification in the cited code before action.

## Library API

Add `sentrytower-scanner` as a library crate (`sentrytower_scanner`) to embed or extend the scanner:

- **`agent::readonly_tools::ConfinedRepoRoot`:** symlink-confined read-only workspace access.
- **`inventory`:** deterministic multi-language code-unit parsing across TypeScript, JavaScript, Python, Rust, Go, Java, Kotlin, C, C++, and Hoon.
- **`budget` and `provider::RunBudgetLedger`:** exact integer `MicroUsd` spend tracking and in-flight cost reservation.
- **`profile::{AuditProfile, AuditStrategy, ProviderAuthExtension, UnitRiskScorer}`:** extension traits with default implementations `strategy::OpenProfile` and `strategy::OpenBaselineStrategy`.

## Hosted Platform

`sentrytower-scanner` handles local, read-only single-agent static audits with your own provider key. Teams running continuous remediation across repositories can use [SentryTower](https://sentrytower.com), which adds continuous repository scanning, multi-stage verification, dependency reachability checks with CycloneDX VEX evidence, isolated sandbox patch generation, and grouped fix pull requests in daily rolling batches.

## License

Dual-licensed under either of:

- [Apache License, Version 2.0](https://github.com/National-Compute/sentrytower-scanner/blob/main/LICENSE-APACHE)
- [MIT License](https://github.com/National-Compute/sentrytower-scanner/blob/main/LICENSE-MIT)

at your option. See [NOTICE](https://github.com/National-Compute/sentrytower-scanner/blob/main/NOTICE), [CHANGELOG.md](https://github.com/National-Compute/sentrytower-scanner/blob/main/CHANGELOG.md), and [CONTRIBUTING.md](https://github.com/National-Compute/sentrytower-scanner/blob/main/CONTRIBUTING.md).
