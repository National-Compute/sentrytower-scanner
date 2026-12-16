# Contributing to SentryTower Scanner

Thank you for contributing. This guide covers local setup, code rules, and verification checks for the `1.0.x` Rust crate.

By contributing, you agree to the [Code of Conduct](CODE_OF_CONDUCT.md). Report security vulnerabilities privately under [SECURITY.md](SECURITY.md).

## Set up

Install Rust `1.99` or newer (edition `2024`) with `rustfmt` and `clippy`. All tests run offline against local mock HTTP/SSE servers with no provider API key.

```sh
git clone https://github.com/National-Compute/sentrytower-scanner.git
cd sentrytower-scanner
cargo fmt --check
cargo clippy --no-default-features --all-targets -- -D warnings
cargo clippy --features tui --all-targets -- -D warnings
cargo test --no-default-features --all-targets
cargo test --features tui --all-targets
```

## Rules for changes

1. **Keep the crate safe and warning-free:** Preserve `#![forbid(unsafe_code)]`, `[lints.clippy] all = "deny"`, and clean `cargo doc --no-deps --all-features` output.
2. **Keep tests offline and secret-free:** Never place real credentials, customer source code, or live API calls in tests or fixtures. Use local mock endpoints and `tempfile::TempDir`.
3. **Preserve read-only confinement and exact accounting:** Changes to `agent::readonly_tools`, `paths`, `audit`, `domain`, or `provider` must keep symlink rejection, canonical root checks, credential redaction, and integer `MicroUsd` accounting intact, with tests that fail without the guard.
4. **Keep docs accurate:** Update `README.md`, `CHANGELOG.md`, and `SECURITY.md` whenever CLI flags, outputs, configuration keys, or guarantees change.

## Pull requests

1. Create a feature branch from `main`.
2. Add tests covering your fix or change.
3. Run the format, Clippy, test, `cargo publish --dry-run`, and `gitleaks dir --no-banner --redact .` checks locally before opening a pull request.
4. Fill in the checklist in [PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md).

## License

`sentrytower-scanner` is dual-licensed under the [Apache License 2.0](LICENSE-APACHE) or the [MIT License](LICENSE-MIT), at your option. Unless you state otherwise, contributions submitted for inclusion are licensed under both licenses, as defined in the Apache License 2.0, without additional terms or conditions.
