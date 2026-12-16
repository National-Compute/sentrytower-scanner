## Summary

<!-- What does this change do, and why? -->

## Checklist

- [ ] `cargo fmt --check`, `cargo clippy --no-default-features --all-targets -- -D warnings`, and `cargo clippy --features tui --all-targets -- -D warnings` pass.
- [ ] `cargo test --no-default-features --all-targets` and `cargo test --features tui --all-targets` pass.
- [ ] New tests cover the change using offline mock endpoints and synthetic fixtures.
- [ ] No API key, customer source code, or model response text appears in the diff, tests, or logs.
- [ ] `README.md`, `CHANGELOG.md`, and `SECURITY.md` match the changed behavior.
