<p align="center">
  <a href="https://sentrytower.com/blog/open-sourcing-sentrytower-scanner-1-0">
    <img src="https://raw.githubusercontent.com/National-Compute/sentrytower-scanner/main/docs/assets/banner-og.png" width="1200" alt="SentryTower Scanner 1.0: free, open-source read-only Rust security scanner. 5.1x faster (30.9 s), 83% less compute, 46.7% exact-line bugs found, and 0% false alarms on 12 patched commits.">
  </a>
</p>

<h1 align="center">SentryTower Scanner</h1>

<p align="center">
  Free, open-source, read-only Rust security scanner you can run locally on any repository or pull request in about 30 seconds — with ChatGPT Codex OAuth and API-key providers, hard spend caps, a 4-screen terminal UI, and SARIF/HTML reporting.
</p>

<p align="center">
  <a href="https://crates.io/crates/sentrytower-scanner"><img alt="Crates.io" src="https://img.shields.io/crates/v/sentrytower-scanner.svg?color=3461f4"></a>
  <a href="https://docs.rs/sentrytower-scanner"><img alt="docs.rs" src="https://img.shields.io/docsrs/sentrytower-scanner?color=3461f4"></a>
  <a href="https://github.com/National-Compute/sentrytower-scanner/blob/main/LICENSE-APACHE"><img alt="License: Apache-2.0 OR MIT" src="https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-3461f4.svg"></a>
  <a href="https://github.com/National-Compute/sentrytower-scanner/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/National-Compute/sentrytower-scanner/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Rust 1.99+ | Edition 2024" src="https://img.shields.io/badge/rust-1.99%2B%20%7C%20edition%202024-121332.svg">
</p>

<p align="center">
  <a href="#benchmarks-and-eval-driven-development">Benchmarks</a> &nbsp;·&nbsp;
  <a href="#quickstart">Quickstart</a> &nbsp;·&nbsp;
  <a href="#providers-and-wire-protocol">Providers &amp; Codex Auth</a> &nbsp;·&nbsp;
  <a href="#terminal-ui-and-headless-ci-mode">Terminal UI</a> &nbsp;·&nbsp;
  <a href="#ci-and-github-code-scanning">CI &amp; SARIF</a> &nbsp;·&nbsp;
  <a href="#outputs-and-exit-codes">Outputs</a> &nbsp;·&nbsp;
  <a href="#security-and-sandbox-guarantees">Security</a> &nbsp;·&nbsp;
  <a href="#hosted-platform">Hosted Platform</a> &nbsp;·&nbsp;
  <a href="https://sentrytower.com/blog/open-sourcing-sentrytower-scanner-1-0">Blog Post</a>
</p>

`sentrytower-scanner` is the open-source static security audit CLI and Rust library (`sentrytower_scanner`) behind [SentryTower](https://sentrytower.com), built on [`allen`](https://github.com/National-Compute/allen) `1.7.0`. Instead of a multi-stage keyword-slicing pipeline, a language model inspects your codebase through one confined loop with four read-only tools (`ls`, `find`, `grep`, and `read`), enforces explicit dollar, token, and wall-clock limits, runs an interactive 4-screen terminal UI or `--plain` CI output, and writes SARIF 2.1.0, JSON, Markdown, and HTML reports with zero telemetry.

## Why SentryTower Scanner

- **Confined read-only inspection (`#![forbid(unsafe_code)]`):** The model reads code only through `ConfinedRepoRoot`, which blocks symbolic links, `..` traversal, `.git`, and paths outside your repository folder. No repository code or configuration file is ever executed or loaded.
- **Fast, efficient single-loop design:** Replacing our previous 91-call slicing pipeline with one read-only loop ran **5.1x faster** (`30.9 s` vs. `156.8 s`), used **83% less API compute**, found **more vulnerabilities** (`46.7%` vs. `35.6%` exact line), and cleared **12/12 patched commits** with zero false alarms.
- **ChatGPT Codex subscription and API-key providers:** Authenticate via `codex login` (`openai-codex/<model>` or `codex/<model>`) with automatic OAuth refresh through `allen-credentials`, OpenAI Direct (`OPENAI_API_KEY`), OpenRouter (`OPENROUTER_API_KEY`, with optional US residency filtering), or any OpenAI-compatible `--base-url`.
- **Exact integer budget, token, and time limits:** Runs enforce exact integer `MicroUsd` caps (`--depth quick|standard|deep|max` or `--max-cost-usd`), `--max-tokens` limits, and `--wall-clock` deadlines, reserving in-flight spend before each request and wrapping up at 85% of the cap.
- **PR diff auditing and headless CI binary:** `--changed BASE[..HEAD]` and `--changes changes.json` focus the scan on edited lines with `±8` lines of context while keeping full read and grep access to inspect callers and auth checks. Compile with `--no-default-features` and pass `--plain` for fast headless CI runs.

## Benchmarks and Eval-driven Development

To measure real progress instead of memorization, we built a benchmark of **424 security tasks** across seven languages — Python (`152`), Go (`101`), JavaScript (`67`), TypeScript (`47`), C and C++ (`46`), Rust (`9`), and Java (`2`) — split by repository behind a SHA-256 manifest so no repository used during development ever appears in the final test set (`dev ∩ heldout = ∅`).

For the final comparison, we ran one sealed pass across **66 unseen test tasks from 33 repositories**: 45 known bugs (24 full open-source repositories, 4 curated paired repositories, 9 vulnerable commits, and 8 pull request diffs), 12 already-patched commits, and 9 clean synthetic codebases that should produce zero alerts. All three scanner designs ran inside the same read-only container on one frontier coding model under the same `$1.00` cost cap, `300`-second timeout, and single attempt per task (`65` runnable tasks; `1` pull request fixture failed container setup across every run, retained in the `66`-task denominator). Error bars use `10,000` repository-clustered bootstrap and permutation resamples alongside exact McNemar p-values.

We score each bug in two ways: a **strict pass** requires finding the defective file within 5 lines of the bug and naming the matching CWE category; **exact-line bug detection** credits finding the bug within 5 lines even if the model picks a neighboring CWE label. Patched commits and clean codebases measure **false-positive rate (FPR)** and pass only when zero false alarms are reported.

<p align="center">
  <img src="https://raw.githubusercontent.com/National-Compute/sentrytower-scanner/main/docs/assets/eval-pareto.png" width="1040" alt="Pareto frontier chart comparing vulnerabilities found on the exact line against relative API compute per repository across 66 unseen test tasks">
</p>

| Metric (66 unseen tasks, 33 repos) | Previous 91-turn pipeline | **Scanner 1.0 (open)** | Internal private scanner |
| --- | ---: | ---: | ---: |
| Overall strict pass (66, ±1 SE) | 31/66 (47.0% ± 5.0%) | **36/66 (54.5% ± 5.9%)** | 35/66 (53.0% ± 5.8%) |
| Vulnerabilities found: exact line (45, ±1 SE) | 16/45 (35.6% ± 7.9%) | **21/45 (46.7% ± 8.2%)** | **23/45 (51.1% ± 7.9%)** |
| Vulnerabilities found: exact line + CWE (45, ±1 SE) | 14/45 (31.1% ± 7.9%) | **18/45 (40.0% ± 8.4%)** | 17/45 (37.8% ± 8.4%) |
| Real-world full-repo bugs found: exact line (24) | 2/24 (8.3%) | 6/24 (25.0%) | **9/24 (37.5%)** |
| Real-world full-repo bugs found: exact CWE (24) | 2/24 (8.3%) | **5/24 (20.8%)** | 3/24 (12.5%) |
| Patched commits cleared: 0% patch FPR (12) | 12/12 (100%) | **12/12 (100%)** | 12/12 (100%) |
| Clean synthetic repos cleared (9) | 5/9 (55.6%) | **6/9 (66.7%)** | 6/9 (66.7%) |
| Findings per repo: mean (med / max) | 3.08 (2.0 / 6) | **2.85 (2.5 / 9)** | 3.99 (2.0 / 14) |
| Runnable tasks completed (65) | 65/65 (100%) | **65/65 (100%)** | 65/65 (100%) |
| Mean KV cache hit rate | 39.1% | 39.9% | **59.9%** |
| Mean turns (total model calls) | 91.4 (6,030) | **4.1 (272)** | 8.5 (558) |
| Mean wall-clock time | 156.8 s | **30.9 s** | 94.6 s |
| Relative API compute / per verified bug | 1.00x / 1.00x | **0.17x (-83%) / 7.3x better** | 0.29x (-71%) / 4.3x better |

### Why static scanners miss bugs (and measured limits)

A single pass rate hides why a scanner misses a bug. Breaking down all 66 unseen test tasks (zero unattributed runs, zero invalid JSON outputs) shows what changed when we replaced 91-turn slicing with one simple loop:

<p align="center">
  <img src="https://raw.githubusercontent.com/National-Compute/sentrytower-scanner/main/docs/assets/eval-miss-funnel.png" width="1040" alt="Stacked bar chart attributing all 66 unseen test tasks by outcome: strict pass, right bug wrong CWE, wrong line, wrong file, file never opened, false alarm, and environment error">
</p>

- **Fewer wrong guesses:** Our previous 91-turn pipeline opened nearly every file (only `2` unread), yet still pointed to the wrong file or line `26` times (`18` wrong file, `8` wrong line) because slicing code broke cross-file context. One simple loop cut those wrong file and line mistakes by **58%** (`26` to `11`) while making **22x fewer calls**.
- **Large monorepos go unsearched (`0/6`):** Scanner 1.0 left `12` vulnerable targets unopened, including all `6` unseen multi-thousand-file monorepos (`1,948` to `11,711` files). Because an 80-file directory sample covers under 1% of an 11,700-file codebase, runs stopped cleanly around `4` turns before locating auth middleware or routes.
- **False alarms on clean code (`3/9` clean test repos):** Both Scanner 1.0 and our internal private scanner cleared all `12/12` patched commits (`0%` patch FPR), yet raised `4` false alarms across `3` of `9` clean synthetic codebases where static reading alone missed subtle cross-file checks.

### Improving on dev without gaming the test set

We built Scanner 1.0 through **Eval-driven Development**: iterate strictly on a fixed 48-task development panel (`36` bugs, `8` patched commits, `4` clean repos across `28` clusters) while keeping the `66`-task test set sealed until the end.

<p align="center">
  <img src="https://raw.githubusercontent.com/National-Compute/sentrytower-scanner/main/docs/assets/eval-dev-to-heldout.png" width="1040" alt="Two-panel Eval-driven Development chart showing dev exact-line detection climbing from 44.4% to 63.9%, separated by a SHA-256 split barrier from the sealed test pass at 46.7% and 51.1%">
</p>

Three concrete changes lifted Scanner 1.0's exact-line bug detection on the dev panel from `44.4%` (`16/36`) to `63.9%` (`23/36`, `+19.4 pp ± 6.1%`, McNemar `p = 0.0156`):

1. **Keeping the prompt prefix stable for caching:** Locking the static system prompt and schema above the `1,024`-token cache threshold lifted mean KV cache hits from `7.4%` to `42.4%` on dev and from `10.4%` to `39.9%` on the sealed test set.
2. **Removing arbitrary finding caps and tightening deduplication (`15` → `4` lines):** Stopped hiding real bugs while keeping volume bounded at `2.85` mean findings per repo (median `2.5`, max `9`) and `12/12` patched commits cleared.
3. **Retrying transient HTTP 408/429/5xx errors in place:** Lifted runnable test completion to `65/65`.

On the single sealed confirmation pass, exact-line detection landed at `46.7% ± 8.2%` for Scanner 1.0 and `51.1% ± 7.9%` for our internal private scanner (`+15.6 pp` vs. previous pipeline, `p = 0.0391`; `+29.2 pp` on full repositories, `p = 0.0156`). Read the full methodology and discussion in the [launch blog post](https://sentrytower.com/blog/open-sourcing-sentrytower-scanner-1-0).

## Quickstart

Install from [crates.io](https://crates.io/crates/sentrytower-scanner) (Rust `1.99` or newer, edition `2024`):

```sh
cargo install sentrytower-scanner --locked

# Headless binary without terminal UI dependencies (recommended for CI runners):
cargo install sentrytower-scanner --no-default-features --locked
```

Optional: install `ripgrep` (`rg`) on `PATH` for `doctor` checks; the agent's built-in Rust `grep` tool searches repositories directly without external binaries.

Sign in with Codex CLI, export an API key, or run the interactive setup wizard:

```sh
# Option 1: OpenAI Codex subscription OAuth (creates ~/.codex/auth.json)
codex login
sentrytower-scanner audit . --model codex/gpt-6.1-terra --plain

# Option 2: OpenAI API key (default endpoint: https://us.api.openai.com/v1)
export OPENAI_API_KEY="sk-..."
sentrytower-scanner audit . --plain

# Option 3: Interactive 3-step provider, credential, model, and depth setup
sentrytower-scanner setup
```

Verify credentials and endpoint reachability, or audit only lines changed against `origin/main`:

```sh
# Check binary version, optional ripgrep, API key and Codex OAuth status, and endpoint connectivity
sentrytower-scanner doctor

# Audit only changed hunks on your branch and exit 1 on high or critical findings
sentrytower-scanner audit . --changed origin/main..HEAD --fail-on high --format sarif,json --plain
```

Inspect active settings, open the previous audit in the Results Inspector, or print JSON version metadata:

```sh
sentrytower-scanner settings
sentrytower-scanner last
sentrytower-scanner version --json
```

## Providers and Wire Protocol

`sentrytower-scanner` connects directly over HTTPS/HTTP (`rustls` with `aws-lc-rs`) with no external agent subprocess or nested proxy server.

| Provider | Model / Endpoint | Credential sources | Transport & routing |
| --- | --- | --- | --- |
| **OpenAI Codex (ChatGPT subscription)** | `--model openai-codex/<model>` or `codex/<model>` (`https://chatgpt.com/backend-api`) | `OPENAI_CODEX_ACCESS_TOKEN`, `CODEX_AUTH_JSON`, `SENTRYTOWER_CODEX_AUTH_PATH`, `$CODEX_HOME/auth.json`, `~/.codex/auth.json` | Uses `OpenAiCodexResponses`, attaches `chatgpt-account-id`, and refreshes expired OAuth tokens automatically via `allen-credentials` |
| **OpenAI Direct** (default) | `https://us.api.openai.com/v1` | `SENTRYTOWER_API_KEY`, `OPENAI_API_KEY` | `auto` selects `openai_responses` and strips a leading `openai/` prefix |
| **OpenRouter** (OpenAI, Anthropic, DeepSeek, GLM, and more) | `https://openrouter.ai/api/v1` (for example `anthropic/claude-haiku-5-5` or `deepseek/deepseek-v4.1-flash-1017`) | `SENTRYTOWER_API_KEY`, `OPENROUTER_API_KEY` | `auto` selects `openai_completions`; optional `us_residency = true` filters US-hosted ZDR providers |
| **Custom OpenAI-compatible** | Passed via `--base-url URL` | `SENTRYTOWER_API_KEY`, `OPENAI_API_KEY`, `OPENROUTER_API_KEY` | `auto` selects `openai_completions`; override with `--wire-protocol openai_responses` |

Override the wire dialect explicitly with `--wire-protocol auto|openai_completions|openai_responses` (or `SENTRYTOWER_WIRE_PROTOCOL` / `[provider].wire_protocol`):

```sh
# OpenAI Codex subscription example (uses ~/.codex/auth.json or SENTRYTOWER_CODEX_AUTH_PATH)
sentrytower-scanner audit . \
  --model openai-codex/gpt-6.1-terra \
  --plain

# OpenRouter example (Anthropic, DeepSeek, GLM, or OpenAI models)
export OPENROUTER_API_KEY="sk-or-..."
sentrytower-scanner audit . \
  --base-url https://openrouter.ai/api/v1 \
  --model anthropic/claude-haiku-5-5 \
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

### Codex OAuth resolution order

When an `openai-codex/*` or `codex/*` model is active, `sentrytower-scanner` resolves credentials in order:

1. `OPENAI_CODEX_ACCESS_TOKEN` (with optional `OPENAI_CODEX_ACCOUNT_ID` or JWT `chatgpt_account_id` claim).
2. `CODEX_AUTH_JSON` (in-memory `auth.json` payload, refreshing via OAuth when expired and a refresh token is present).
3. `SENTRYTOWER_CODEX_AUTH_PATH` (explicit `auth.json` path).
4. `$CODEX_HOME/auth.json` or `~/.codex/auth.json` (default `codex login` file, refreshed and persisted automatically via `allen-credentials`).

## Terminal UI and Headless CI Mode

Running `sentrytower-scanner` in an interactive terminal launches a 4-screen dark-terminal `ratatui` interface:

1. **Home:** Shows target path, git branch and counted files, active model, provider badge, and credential status, with actions for `Audit this repository`, `Audit changed lines (PR diff)` (resolving the git diff range automatically), `Provider & model setup`, `Doctor check`, and `Quit`, plus a summary bar for the last audit.
2. **Setup (`sentrytower-scanner setup`):** Walks through three steps (`Provider` -> `Credentials` -> `Model & Depth`), selecting between OpenAI Codex, OpenAI API key, OpenRouter API key (with US residency toggle), or a custom OpenAI-compatible URL while checking live environment and `~/.codex/auth.json` status.
3. **Live Audit (`sentrytower-scanner audit`):** Renders a split-pane monitor with the stage checklist (`Index repository`, `Audit source files`, `Write reports`), active read-only tool call (`read`, `grep`, `find`, `ls`), streamed finding previews (`AuditEvent::FindingDiscovered`), committed tokens, `MicroUsd` spend against cap, and prompt-cache hit ratio.
4. **Results Inspector (`sentrytower-scanner last`):** Opens a master-detail inspector with severity counts, scrollable finding evidence, and source context loaded exclusively through `ConfinedRepoRoot` (skipping files with NUL bytes). `sanitize_terminal_text` strips ANSI escape sequences, control characters, and Unicode bidirectional overrides before rendering any repository or model text.

Pass `--plain` (or set `SENTRYTOWER_PLAIN=1`) for line-oriented non-interactive output, pass `--no-open` to skip opening `report.html`, or install with `--no-default-features` to exclude terminal UI crates (`ratatui`, `crossterm`) and local credential-file helpers in CI environments.

## CI and GitHub Code Scanning

Run `sentrytower-scanner` on pull requests with `--changed`, cache the headless binary so checks finish in ~30 seconds, and upload `findings.sarif` directly to GitHub Code Scanning:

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

      - name: Cache sentrytower-scanner binary
        id: scanner-cache
        uses: actions/cache@v4
        with:
          path: ~/.cargo/bin/sentrytower-scanner
          key: sentrytower-scanner-1.0.2-${{ runner.os }}

      - name: Install Rust and headless sentrytower-scanner
        if: steps.scanner-cache.outputs.cache-hit != 'true'
        run: |
          rustup update stable --no-self-update
          cargo install sentrytower-scanner --version 1.0.2 --no-default-features --locked

      - name: Run code security audit
        env:
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
        run: |
          args=(. --max-cost-usd 0.50 --out ./sentrytower-results --format sarif,json --plain)
          if [ "${{ github.event_name }}" = "pull_request" ]; then
            args+=(--changed "${{ github.event.pull_request.base.sha }}..${{ github.event.pull_request.head.sha }}")
          fi
          # Start in report-only mode; add --fail-on high once calibrated on your repo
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
| `sentrytower-scanner setup` | Run interactive 3-step setup for provider (`OpenAI Codex`, `OpenAI`, `OpenRouter`, or custom URL), model, budget depth, and optional local key storage |
| `sentrytower-scanner settings` | Display resolved model, endpoint, key source, budget, and config sources |
| `sentrytower-scanner last` | Display the summary or TUI Results Inspector of the most recent audit |
| `sentrytower-scanner doctor` | Check binary version, `rg`, API key and Codex OAuth presence, and endpoint reachability (`--offline` skips network checks) |
| `sentrytower-scanner version` | Print scanner version, `allen` version, and findings schema version (`--json`) |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Audit finished (`complete` or `partial` under budget/token/wall-clock limits), with all findings below `--fail-on` |
| `1` | At least one finding met or exceeded `--fail-on` (`critical`, `high`, `medium`, or `low`) |
| `2` | Invalid arguments, configuration error, or refused `--out` symlink/non-regular target |
| `3` | Missing API key/Codex credentials or unreadable environment prerequisite |
| `4` | Fatal provider refusal (`HTTP 401`, `HTTP 402`, `HTTP 403`, `HTTP 404`) or incomplete engine output |
| `130` | Interrupted by `SIGINT` or `SIGTERM` |

## Configuration

Settings load in ascending precedence: built-in defaults (`openai/gpt-6.1-terra`, standard `$2.00` cap, `20,000,000` tokens, `14,400` s wall clock), TOML config (`--config FILE`, `SENTRYTOWER_CONFIG`, `~/.config/sentrytower/profiles/<NAME>.toml`, or `~/.config/sentrytower/config.toml`), `SENTRYTOWER_*` environment variables, and CLI flags.

Built-in `--depth` presets map to exact spend caps: `quick` (`$0.50`), `standard` (`$2.00`), `deep` (`$6.00`), and `max` (`$16.00`). Pass `--max-cost-usd 0` to disable the dollar cap. The smallest cap is `$0.000001`.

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
- **Credential isolation and redaction:** TOML files forbid secret keys (`api_key`, `token`, `secret`, `password`, `authorization`, `bearer`) and secret header names. Codex OAuth access/refresh/ID tokens and API keys never appear in `run.json`, `doctor --json`, or TUI views, and before model requests leave the process, the scanner redacts text in prompts and tool results that matches `data/credential-shapes.json` and refuses any request that contains a configured credential of 16 characters or more, raw or in base64 or hex.
- **Symlink-safe output writes and escaping:** `validate_out_dir` refuses symlinked output directories and non-regular output targets before any model call runs. `report.html` escapes untrusted strings under a strict CSP (`default-src 'none'`), `report.md` escapes Markdown/HTML metacharacters, `findings.sarif` escapes bracket links, and the TUI strips ANSI escapes, control bytes, and Unicode bidirectional overrides via `sanitize_terminal_text`.
- **No telemetry:** Requests go only to the configured model endpoint or Codex OAuth token endpoint during token refresh.

See [SECURITY.md](https://github.com/National-Compute/sentrytower-scanner/blob/main/SECURITY.md) for the full threat model and private vulnerability reporting instructions. Language-model findings require engineer verification in the cited code before action.

## Library API

Add `sentrytower-scanner` as a library crate (`sentrytower_scanner`) to embed or extend the scanner:

- **`agent::readonly_tools::ConfinedRepoRoot`:** symlink-confined read-only workspace access.
- **`codex`:** OpenAI Codex OAuth credential status, `allen-credentials` token refresh, and `CodexAuthExtension`.
- **`inventory`:** deterministic multi-language code-unit parsing across TypeScript, JavaScript, Python, Rust, Go, Java, Kotlin, C, C++, and Hoon.
- **`budget` and `provider::RunBudgetLedger`:** exact integer `MicroUsd` spend tracking and in-flight cost reservation.
- **`profile::{AuditProfile, AuditStrategy, ProviderAuthExtension, UnitRiskScorer}`:** extension traits with default implementations `strategy::OpenProfile` and `strategy::OpenBaselineStrategy`.

## Hosted Platform

For single-service repositories under 1,000 files and pull request diffs, `sentrytower-scanner` runs locally in about 30 seconds on your own API key or Codex subscription with no hosted infrastructure.

Teams solving large monorepos, cutting false alarms on clean code, and turning findings into merged fixes can use [SentryTower](https://sentrytower.com), which builds deterministic code maps (AST, routes, middleware, and call graphs) for large monorepos, verifies candidates and tests code and dependency patches inside isolated sandboxes against your build, opens daily batched pull requests with one CI run per repository, locks human approvals to the exact commit SHA, and closes an exposure only after a rescan confirms the fix on your default branch.

## License

Dual-licensed under either of:

- [Apache License, Version 2.0](https://github.com/National-Compute/sentrytower-scanner/blob/main/LICENSE-APACHE)
- [MIT License](https://github.com/National-Compute/sentrytower-scanner/blob/main/LICENSE-MIT)

at your option. See [NOTICE](https://github.com/National-Compute/sentrytower-scanner/blob/main/NOTICE), [CHANGELOG.md](https://github.com/National-Compute/sentrytower-scanner/blob/main/CHANGELOG.md), and [CONTRIBUTING.md](https://github.com/National-Compute/sentrytower-scanner/blob/main/CONTRIBUTING.md).
