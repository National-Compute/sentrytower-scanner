# Changelog

All notable changes to `sentrytower-scanner` are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this crate uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.2] - 2026-12-30

### Fixed

- A dollar cap that is malformed or below $0.000001, such as `.` or `0.0000009`, is an error. It was read as `0`, which turns the cap off. Contributed by [@QuentinCody](https://github.com/QuentinCody) in [#24](https://github.com/National-Compute/sentrytower-scanner/pull/24).
- Model text can no longer add headings to `report.md`. Contributed by [@QuentinCody](https://github.com/QuentinCody) in [#24](https://github.com/National-Compute/sentrytower-scanner/pull/24).
- Library callers get an invalid SARIF path prefix reported before the audit starts, and a prefix with a NUL byte is refused. Contributed by [@QuentinCody](https://github.com/QuentinCody) in [#24](https://github.com/National-Compute/sentrytower-scanner/pull/24).

### Security

- `--out` refuses a path that goes through a symbolic link in the audited repository, before it creates any folder. Reported by [@QuentinCody](https://github.com/QuentinCody).
- Output files are no longer written through a symbolic link that the audited repository placed under the name of a temporary file.
- Control characters in a file path can no longer end a code span in `report.md`. Reported by [@QuentinCody](https://github.com/QuentinCody).
- `ScannerRedactionHook`, for library users, redacts credentials in the whole request body, such as `instructions` and `input`, and recognizes unpadded and URL-safe base64. The scanner's own requests already had these checks. Reported by [@QuentinCody](https://github.com/QuentinCody).

## [1.0.1] - 2026-12-16

### Added

- OpenAI Codex subscription (`openai-codex/*` and `codex/*` aliases) authentication and Responses transport (`codex` module built on `allen-credentials 1.7.0`), reading `$CODEX_HOME/auth.json` / `~/.codex/auth.json`, `OPENAI_CODEX_ACCESS_TOKEN`, `CODEX_AUTH_JSON`, and `SENTRYTOWER_CODEX_AUTH_PATH`, with automatic OAuth refresh and `chatgpt-account-id` routing.
- `codex` status reporting in `sentrytower-scanner doctor` and OpenAI Codex provider detection in `sentrytower-scanner setup`.
- Redesigned dark-terminal `ratatui` TUI (`tui::theme`) across Home, 3-step Setup (`Provider -> Credentials -> Model & Depth`), split-pane Live Audit Progress (`AuditEvent::FindingDiscovered` previews, stage checklist, tool activity, cache/spend counters), and Results Inspector with confined source context (`ConfinedRepoRoot`).
- `Audit changed lines (PR diff)` menu action on Home resolving git diff ranges automatically.

## [1.0.0] - 2026-12-16

### Changed

- Rewrote `sentrytower-scanner` in static Rust (`edition = "2024"`, `#![forbid(unsafe_code)]`) on `allen 1.7.0`, replacing the legacy `0.2.1` implementation.
- Dual-licensed the crate under `Apache-2.0 OR MIT` (`LICENSE-APACHE`, `LICENSE-MIT`, `NOTICE`).

### Added

- Automatic single-attempt retry using neutral static code-quality framing (`NEUTRAL_QUALITY_SYSTEM_PROMPT`) when an upstream content-filter response (SSE failure or HTTP `400` classified by `OpenProfile::non_schema_400_predicate`) blocks a single turn without prior answers or schema rejections.
- Single-agent read-only static audit strategy (`OpenBaselineStrategy`) and default profile (`OpenProfile`) with a static cacheable system prompt, embedded `open-findings.schema.json` contract, and neutral repository briefing.
- Confined, symlink-safe read-only tools (`read`, `ls`, `find`, `grep`) with session-scoped file-index caching plus `glob`, `context_lines`, and `max_matches` options on `grep`.
- Change-scoped audits (`--changed` and `--changes`) surfacing exact changed line ranges, bounded hunk previews, and deterministic finding path repair and deduplication.
- Multi-format outputs: `findings.json` (schema `2.1.0`), `findings.sarif` (SARIF `2.1.0`), `run.json` (schema `1.2.0`), `report.md`, and CSP-restricted `report.html`, with `MAX_LOCATIONS = 12` per finding and `1–2` specific root-cause CWE identifiers when one defect spans two distinct weaknesses.
- Exact integer `MicroUsd` spend tracking, turn/token/wall-clock wrap-up controls (`EnginePriceFitHook`), `FAILED_SHARE_LIMIT` handling that completes audits when `calls_succeeded > 0`, all planned stages finish, and every failure was transient (`transport`, `HTTP 408`, `HTTP 429`, `HTTP 5xx`), credential redaction, and US provider residency filtering.
- Interactive terminal UI (`audit`, `setup`, `settings`, `last`, `doctor`, `version`) with `--plain` CI mode and headless builds (`--no-default-features`).
- Public Rust library extension seam (`AuditProfile`, `AuditStrategy`, `ProviderAuthExtension`, and `UnitRiskScorer`).
