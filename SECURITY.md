# Security policy

## Supported versions

| Version | Security fixes |
| --- | --- |
| 1.0.x | Yes |
| < 1.0 | No |

Security fixes ship as patch releases on the `1.0.x` line on crates.io and GitHub.

## Report a vulnerability

Do not report a vulnerability in `sentrytower-scanner` in a public issue or pull request.

Use GitHub private vulnerability reporting on this repository: open the Security tab and select **Report a vulnerability**, or visit [github.com/National-Compute/sentrytower-scanner/security/advisories/new](https://github.com/National-Compute/sentrytower-scanner/security/advisories/new). Only the maintainers can read the report.

Include the output of `sentrytower-scanner version --json`, the command and non-secret flags you ran, the steps to reproduce, and the effect. Do not send API keys, private source code, or model transcripts.

The maintainers acknowledge reports within 5 working days and share status updates until a fix ships. Maintainers publish a security advisory with the patch release and credit reporters who agree.

## Scope

This policy covers the `sentrytower-scanner` binary and `sentrytower_scanner` Rust crate (`src/`, `prompts/`, `schemas/`, and `data/`).

Security issues in `sentrytower-scanner` include:

- a path or symlink in an audited repository that allows `read`, `ls`, `find`, or `grep` to inspect files outside the repository root or inside `.git`;
- leakage of a provider API key or credential into `run.json`, output reports, logs, or outgoing provider error diagnostics;
- output writes to `--out` that follow a symbolic link or write to a non-regular file;
- report output (`report.html`, `report.md`, `findings.sarif`, or terminal progress output) that executes script content or injects terminal control sequences from model output or repository filenames.

The items below are tracked as normal issues or upstream issues rather than vulnerabilities in `sentrytower-scanner`:

- missed findings or false alarms produced by the configured language model (report with a minimal synthetic example);
- vulnerabilities inside an external `rg` binary on `PATH` or inside an upstream model provider service;
- model provider data retention outside `us_residency` or custom `[policies."<model>"]` rules.

## Threat model and sandbox guarantees

`sentrytower-scanner` treats every file inside the audited repository as untrusted input and isolates host credentials, output paths, and tool execution from repository contents.

- **Memory safety (`#![forbid(unsafe_code)]`):** The `sentrytower-scanner` crate and the `allen` `1.7.0` runtime crates enforce `#![forbid(unsafe_code)]`.
- **Confined read-only tools:** During an audit, the model receives only four read-only tools (`read`, `ls`, `find`, and `grep`) backed by `ConfinedRepoRoot`. `RelPath::parse` rejects null bytes, backslashes, `..` traversal, and absolute paths; `walk_confined` checks every path component with `symlink_metadata`, rejects symbolic links inside the repository, verifies canonical paths stay under the canonical repository root, blocks `.git`, caps individual reads at 16 MiB, and caps tool output at 50 KiB.
- **No repository code execution or local config loading:** `sentrytower-scanner` never executes build scripts, hooks, tests, or binaries inside the audited repository, and never reads configuration files from inside the audited repository. Configuration loads only from built-in defaults, an explicit `--config` path, `SENTRYTOWER_CONFIG`, `~/.config/sentrytower/`, `SENTRYTOWER_*` environment variables, and CLI flags.
- **Credential protection and redaction:** TOML configuration files reject secret key names (`api_key`, `token`, `secret`, `password`, `authorization`, `bearer`) and secret-bearing headers under `[provider.headers]`. In TUI builds, saved API keys live in `~/.config/sentrytower/credentials` with `0700` directory and `0600` file permissions (or macOS Keychain when configured) and are excluded from `--no-default-features` headless builds. For `openai-codex/*` and `codex/*` models, `codex` resolves ChatGPT Codex OAuth credentials from `OPENAI_CODEX_ACCESS_TOKEN`, `CODEX_AUTH_JSON`, `SENTRYTOWER_CODEX_AUTH_PATH`, `$CODEX_HOME/auth.json`, or `~/.codex/auth.json` via `allen-credentials`, refreshes expired tokens automatically, never prints or serializes tokens into `run.json` or `doctor --json`, and registers loaded access/refresh/ID tokens with the secret tripwire. Before a request is sent, the scanner redacts text in prompts and tool results that matches `data/credential-shapes.json` and refuses any request that contains a configured credential of 16 characters or more, raw or in base64 or hex.
- **Symlink-safe atomic outputs:** Before any model call runs, `validate_out_dir` rejects symbolic links at `--out`, symbolic links inside the repository along the given path, and existing non-regular files at output targets (`run.json`, `findings.json`, `findings.sarif`, `report.md`, `report.html`). Outputs write to temporary PID-scoped staging files and rename atomically.
- **Report and terminal escaping:** `report.html` HTML-escapes all model text, paths, and run metadata and sets `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'`. `report.md` escapes Markdown and HTML metacharacters and strips control characters other than tabs and newlines. `findings.sarif` escapes Markdown bracket sequences in messages. The `ratatui` TUI strips terminal control characters, ANSI escape sequences, and Unicode bidirectional overrides (`U+202A`–`U+202E`, `U+2066`–`U+2069`) via `sanitize_terminal_text`, and the Results Inspector reads source context exclusively through `ConfinedRepoRoot` while skipping files containing NUL bytes.
- **Bounded execution and US residency:** Runs enforce exact integer `MicroUsd` cost caps, token ceilings, and wall-clock deadlines. When `us_residency = true` is enabled on OpenRouter or OpenAI routes, requests use `allen-model` residency checks and allowlists from `data/provider-headquarters.json`. `openai-codex` models reject `us_residency = true`.
- **No telemetry:** `sentrytower-scanner` sends requests only to the model endpoint you configure (`https://us.api.openai.com/v1` by default, or `--base-url`). No telemetry, crash reporting, or update checks leave the process.

Language-model findings are unverified claims until an engineer inspects the cited code. An audit with zero findings does not prove a repository is free of defects.
