//! Run coverage record conforming to `code-audit-run/1.json` schema 1.2.0.

use crate::change::ChangeSet;
use crate::paths::excluded_reason;
use crate::router::list_files;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const MAX_COVERAGE_FILES: usize = 20_000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnitCoverageEntry {
    pub path: String,
    pub symbol: Option<String>,
    pub start: u64,
    pub end: u64,
    /// One of: `checked`, `failed`, `excluded`, `not_reached`, `over_limit`, `out_of_scope`.
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub deep_checked: bool,
}

#[derive(Clone, Debug, Default)]
pub struct UnitCoverageSummary {
    pub units: Vec<UnitCoverageEntry>,
    pub inventory_files: BTreeMap<String, Option<String>>,
}

/// Deterministic repository and unit-signal summary fields matching `ScopeSignals`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeSignalsSummary {
    pub files_counted: usize,
    pub candidate_units: usize,
    pub weighted_signal_sum_milli: u64,
}

/// Deterministic 10-stack toolchain profile derived purely from listed repository paths ($0 LLM spend).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolyglotToolchainProfile {
    pub stacks: Vec<String>,
    pub toolchains: Vec<String>,
    pub manifests: Vec<String>,
    pub compile_commands: Vec<String>,
    pub lint_commands: Vec<String>,
    pub test_commands: Vec<String>,
    pub single_test_commands: Vec<String>,
    pub runnable_test_command: bool,
    pub ecosystem_writable: bool,
}

#[must_use]
pub fn polyglot_toolchain_ids() -> Vec<(&'static str, &'static str)> {
    POLYGLOT_TOOLCHAIN_SPECS
        .iter()
        .map(|s| (s.stack, s.toolchain))
        .collect()
}

#[derive(Clone, Copy)]
struct ToolchainSpec {
    stack: &'static str,
    toolchain: &'static str,
    manifests: &'static [&'static str],
    requires_cpp_sources: bool,
    ecosystem_writable: bool,
    compile_cmd: Option<&'static str>,
    lint_cmd: Option<&'static str>,
    test_cmd: Option<&'static str>,
    single_test_cmd: Option<&'static str>,
}

const POLYGLOT_TOOLCHAIN_SPECS: &[ToolchainSpec] = &[
    ToolchainSpec {
        stack: "python",
        toolchain: "uv",
        manifests: &["uv.lock"],
        requires_cpp_sources: false,
        ecosystem_writable: true,
        compile_cmd: Some("python3 -m compileall -q ."),
        lint_cmd: Some("uv run --frozen --offline ruff check ."),
        test_cmd: Some("uv run --frozen --offline pytest"),
        single_test_cmd: Some("uv run --frozen --offline pytest {test_path}"),
    },
    ToolchainSpec {
        stack: "python",
        toolchain: "poetry",
        manifests: &["poetry.lock"],
        requires_cpp_sources: false,
        ecosystem_writable: true,
        compile_cmd: Some("python3 -m compileall -q ."),
        lint_cmd: Some("poetry run ruff check ."),
        test_cmd: Some("poetry run pytest"),
        single_test_cmd: Some("poetry run pytest {test_path}"),
    },
    ToolchainSpec {
        stack: "python",
        toolchain: "pip",
        manifests: &[
            "requirements.txt",
            "requirements-dev.txt",
            "Pipfile",
            "Pipfile.lock",
            "setup.py",
            "setup.cfg",
            "pyproject.toml",
        ],
        requires_cpp_sources: false,
        ecosystem_writable: true,
        compile_cmd: Some("python3 -m compileall -q ."),
        lint_cmd: Some("python3 -m ruff check ."),
        test_cmd: Some("python3 -m pytest"),
        single_test_cmd: Some("python3 -m pytest {test_path}"),
    },
    ToolchainSpec {
        stack: "javascript_typescript",
        toolchain: "bun",
        manifests: &["bun.lock", "bun.lockb"],
        requires_cpp_sources: false,
        ecosystem_writable: true,
        compile_cmd: Some("bun run build"),
        lint_cmd: Some("bun run lint"),
        test_cmd: Some("bun test"),
        single_test_cmd: Some("bun test {test_path}"),
    },
    ToolchainSpec {
        stack: "javascript_typescript",
        toolchain: "pnpm",
        manifests: &["pnpm-lock.yaml"],
        requires_cpp_sources: false,
        ecosystem_writable: true,
        compile_cmd: Some("pnpm run build"),
        lint_cmd: Some("pnpm run lint"),
        test_cmd: Some("pnpm test"),
        single_test_cmd: Some("pnpm test -- {test_path}"),
    },
    ToolchainSpec {
        stack: "javascript_typescript",
        toolchain: "yarn",
        manifests: &["yarn.lock"],
        requires_cpp_sources: false,
        ecosystem_writable: true,
        compile_cmd: Some("yarn build"),
        lint_cmd: Some("yarn lint"),
        test_cmd: Some("yarn test"),
        single_test_cmd: Some("yarn test {test_path}"),
    },
    ToolchainSpec {
        stack: "javascript_typescript",
        toolchain: "npm",
        manifests: &["package-lock.json", "package.json"],
        requires_cpp_sources: false,
        ecosystem_writable: true,
        compile_cmd: Some("npm run build"),
        lint_cmd: Some("npm run lint"),
        test_cmd: Some("npm test"),
        single_test_cmd: Some("npm test -- {test_path}"),
    },
    ToolchainSpec {
        stack: "javascript_typescript",
        toolchain: "tsc",
        manifests: &["tsconfig.json"],
        requires_cpp_sources: false,
        ecosystem_writable: false,
        compile_cmd: Some("npx --no-install tsc --noEmit"),
        lint_cmd: None,
        test_cmd: None,
        single_test_cmd: None,
    },
    ToolchainSpec {
        stack: "go",
        toolchain: "go",
        manifests: &["go.mod", "go.sum"],
        requires_cpp_sources: false,
        ecosystem_writable: true,
        compile_cmd: Some("go build ./..."),
        lint_cmd: Some("go vet ./..."),
        test_cmd: Some("go test ./..."),
        single_test_cmd: Some("go test ./{component_dir}"),
    },
    ToolchainSpec {
        stack: "rust",
        toolchain: "cargo",
        manifests: &["Cargo.toml", "Cargo.lock"],
        requires_cpp_sources: false,
        ecosystem_writable: true,
        compile_cmd: Some("cargo check --locked --offline"),
        lint_cmd: Some("cargo clippy --locked --offline --all-targets -- -D warnings"),
        test_cmd: Some("cargo test --locked --offline"),
        single_test_cmd: Some("cargo test --locked --offline {test_target}"),
    },
    ToolchainSpec {
        stack: "java_kotlin",
        toolchain: "maven",
        manifests: &["pom.xml", "mvnw"],
        requires_cpp_sources: false,
        ecosystem_writable: false,
        compile_cmd: Some("mvn -B -o test-compile"),
        lint_cmd: Some("mvn -B -o checkstyle:check"),
        test_cmd: Some("mvn -B -o test"),
        single_test_cmd: Some("mvn -B -o -Dtest={test_name} test"),
    },
    ToolchainSpec {
        stack: "java_kotlin",
        toolchain: "gradle",
        manifests: &[
            "build.gradle",
            "build.gradle.kts",
            "settings.gradle",
            "settings.gradle.kts",
            "gradlew",
        ],
        requires_cpp_sources: false,
        ecosystem_writable: false,
        compile_cmd: Some("./gradlew --offline testClasses"),
        lint_cmd: Some("./gradlew --offline check"),
        test_cmd: Some("./gradlew --offline test"),
        single_test_cmd: Some("./gradlew --offline test --tests {test_name}"),
    },
    ToolchainSpec {
        stack: "dotnet_csharp",
        toolchain: "dotnet",
        manifests: &[
            "*.csproj",
            "*.fsproj",
            "*.vbproj",
            "*.sln",
            "Directory.Build.props",
            "global.json",
            "NuGet.config",
            "packages.config",
            "packages.lock.json",
        ],
        requires_cpp_sources: false,
        ecosystem_writable: true,
        compile_cmd: Some("dotnet build --no-restore"),
        lint_cmd: Some("dotnet format --verify-no-changes"),
        test_cmd: Some("dotnet test --no-restore"),
        single_test_cmd: Some("dotnet test --no-restore --filter {test_name}"),
    },
    ToolchainSpec {
        stack: "ruby",
        toolchain: "bundler",
        manifests: &["Gemfile", "Gemfile.lock", "Rakefile", "*.gemspec"],
        requires_cpp_sources: false,
        ecosystem_writable: true,
        compile_cmd: Some("bundle check --local"),
        lint_cmd: Some("bundle exec rubocop"),
        test_cmd: Some("bundle exec rspec"),
        single_test_cmd: Some("bundle exec rspec {test_path}"),
    },
    ToolchainSpec {
        stack: "php",
        toolchain: "composer",
        manifests: &[
            "composer.json",
            "composer.lock",
            "phpunit.xml",
            "phpunit.xml.dist",
        ],
        requires_cpp_sources: false,
        ecosystem_writable: true,
        compile_cmd: Some("php -l"),
        lint_cmd: Some("vendor/bin/phpstan analyse"),
        test_cmd: Some("vendor/bin/phpunit"),
        single_test_cmd: Some("vendor/bin/phpunit {test_path}"),
    },
    ToolchainSpec {
        stack: "c_cpp",
        toolchain: "cmake",
        manifests: &["CMakeLists.txt", "CMakePresets.json"],
        requires_cpp_sources: false,
        ecosystem_writable: false,
        compile_cmd: Some("cmake --build build"),
        lint_cmd: Some("clang-tidy -p build"),
        test_cmd: Some("ctest --test-dir build --output-on-failure"),
        single_test_cmd: Some("ctest --test-dir build -R {test_name} --output-on-failure"),
    },
    ToolchainSpec {
        stack: "c_cpp",
        toolchain: "make",
        manifests: &["Makefile", "GNUmakefile", "makefile"],
        requires_cpp_sources: true,
        ecosystem_writable: false,
        compile_cmd: Some("make"),
        lint_cmd: Some("make lint"),
        test_cmd: Some("make test"),
        single_test_cmd: Some("make test"),
    },
    ToolchainSpec {
        stack: "containers_iac",
        toolchain: "dockerfile",
        manifests: &[
            "Dockerfile",
            "*.dockerfile",
            "docker-compose.yml",
            "docker-compose.yaml",
            "compose.yml",
            "compose.yaml",
        ],
        requires_cpp_sources: false,
        ecosystem_writable: true,
        compile_cmd: Some("docker build ."),
        lint_cmd: Some("hadolint Dockerfile"),
        test_cmd: None,
        single_test_cmd: None,
    },
    ToolchainSpec {
        stack: "containers_iac",
        toolchain: "terraform",
        manifests: &["*.tf", "*.tftest.hcl"],
        requires_cpp_sources: false,
        ecosystem_writable: true,
        compile_cmd: Some("terraform validate"),
        lint_cmd: Some("terraform fmt -check -recursive"),
        test_cmd: Some("terraform test"),
        single_test_cmd: Some("terraform test -filter={test_path}"),
    },
    ToolchainSpec {
        stack: "containers_iac",
        toolchain: "helm",
        manifests: &["Chart.yaml", "Chart.yml"],
        requires_cpp_sources: false,
        ecosystem_writable: true,
        compile_cmd: Some("helm template ."),
        lint_cmd: Some("helm lint ."),
        test_cmd: None,
        single_test_cmd: None,
    },
];

fn manifest_matches(file_path: &str, pattern: &str) -> bool {
    let base = file_path.rsplit('/').next().unwrap_or(file_path);
    if let Some(suffix) = pattern.strip_prefix('*') {
        base.to_ascii_lowercase()
            .ends_with(&suffix.to_ascii_lowercase())
    } else {
        base.eq_ignore_ascii_case(pattern)
    }
}

fn push_unique(target: &mut Vec<String>, value: &str) {
    if !target.iter().any(|existing| existing == value) {
        target.push(value.to_owned());
    }
}

/// Detects toolchains and deterministic compile/lint/test commands across all 10 stacks
/// strictly from listed repository file paths ($0 LLM spend).
#[must_use]
pub fn detect_polyglot_toolchains(files: &[String]) -> PolyglotToolchainProfile {
    let cpp_exts = [".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"];
    let has_cpp_sources = files.iter().any(|path| {
        let lower = path.to_ascii_lowercase();
        cpp_exts.iter().any(|ext| lower.ends_with(ext))
    });
    let has_tftest = files
        .iter()
        .any(|path| manifest_matches(path, "*.tftest.hcl"));

    let mut by_dir: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for path in files {
        let dir = path.rsplit_once('/').map_or(".", |(parent, _)| parent);
        by_dir.entry(dir).or_default().push(path.as_str());
    }

    let mut profile = PolyglotToolchainProfile::default();
    for dir_files in by_dir.values() {
        let has_package_json = dir_files
            .iter()
            .any(|p| manifest_matches(p, "package.json"));
        let mut matched_stacks_in_dir: BTreeSet<&str> = BTreeSet::new();

        for spec in POLYGLOT_TOOLCHAIN_SPECS {
            if matched_stacks_in_dir.contains(spec.stack) {
                continue;
            }
            if spec.toolchain == "tsc" && has_package_json {
                continue;
            }
            if spec.requires_cpp_sources && !has_cpp_sources {
                continue;
            }
            let hits: Vec<&str> = dir_files
                .iter()
                .copied()
                .filter(|path| spec.manifests.iter().any(|pat| manifest_matches(path, pat)))
                .collect();
            if hits.is_empty() {
                continue;
            }
            matched_stacks_in_dir.insert(spec.stack);
            push_unique(&mut profile.stacks, spec.stack);
            push_unique(&mut profile.toolchains, spec.toolchain);
            for hit in hits {
                push_unique(&mut profile.manifests, hit);
            }
            if let Some(cmd) = spec.compile_cmd {
                push_unique(&mut profile.compile_commands, cmd);
            }
            if let Some(cmd) = spec.lint_cmd {
                push_unique(&mut profile.lint_commands, cmd);
            }
            let terraform_has_tests = spec.toolchain != "terraform" || has_tftest;
            if terraform_has_tests {
                if let Some(cmd) = spec.test_cmd {
                    push_unique(&mut profile.test_commands, cmd);
                }
                if let Some(cmd) = spec.single_test_cmd {
                    push_unique(&mut profile.single_test_commands, cmd);
                }
            }
            if spec.ecosystem_writable {
                profile.ecosystem_writable = true;
            }
        }
    }

    profile.runnable_test_command = !profile.test_commands.is_empty();
    profile
}

/// Fraction of reachable eligible units checked: `checked / (checked + not_reached + over_limit)`.
/// Returns `0.0` when the denominator is zero.
#[must_use]
pub fn checked_unit_fraction(checked: usize, not_reached: usize, over_limit: usize) -> f64 {
    let denom = (checked as u128)
        .saturating_add(not_reached as u128)
        .saturating_add(over_limit as u128);
    if denom == 0 {
        return 0.0;
    }
    ((checked as f64) / (denom as f64)).clamp(0.0, 1.0)
}

/// Computes `checked_unit_fraction` from unit coverage entries, returning `0.0` when absent.
#[must_use]
pub fn unit_coverage_fraction(unit_summary: Option<&UnitCoverageSummary>) -> f64 {
    let Some(f) = unit_summary else {
        return 0.0;
    };
    let mut checked = 0usize;
    let mut not_reached = 0usize;
    let mut over_limit = 0usize;
    for u in &f.units {
        match u.state.as_str() {
            "checked" => checked += 1,
            "not_reached" => not_reached += 1,
            "over_limit" => over_limit += 1,
            _ => {}
        }
    }
    checked_unit_fraction(checked, not_reached, over_limit)
}

/// Prompt-cache hit ratio across all prompt input tokens:
/// `cache_read_tokens / (input_tokens + cache_read_tokens)`.
///
/// `RunBudgetLedger::input_tokens()` stores disjoint uncached prompt tokens per `allen_types::TokenUsage`,
/// so total prompt tokens read across fresh and cached input are `input_tokens + cache_read_tokens`.
/// Returns `0.0` when that denominator is zero.
#[must_use]
pub fn cache_hit_ratio(cache_read_tokens: u64, input_tokens: u64) -> f64 {
    let total_input = (input_tokens as u128).saturating_add(cache_read_tokens as u128);
    if total_input == 0 {
        return 0.0;
    }
    ((cache_read_tokens as f64) / (total_input as f64)).clamp(0.0, 1.0)
}

pub fn build_coverage_record(
    repository: &Path,
    read_paths: &BTreeSet<String>,
    unit_summary: Option<&UnitCoverageSummary>,
    change: Option<&ChangeSet>,
) -> Value {
    let listing = list_files(repository, MAX_COVERAGE_FILES);
    let mut by_path: BTreeMap<&str, Vec<&UnitCoverageEntry>> = BTreeMap::new();
    if let Some(f) = unit_summary {
        for u in &f.units {
            by_path.entry(u.path.as_str()).or_default().push(u);
        }
    }

    let mut all_paths: BTreeSet<String> = listing.files.iter().cloned().collect();
    all_paths.extend(read_paths.iter().cloned());

    let mut file_list = Vec::with_capacity(all_paths.len());
    let mut examined_count = 0usize;
    let mut not_examined_count = 0usize;

    for path in all_paths {
        let own = by_path.get(path.as_str()).map(Vec::as_slice).unwrap_or(&[]);
        let mut by: Vec<&'static str> = Vec::new();
        if own.iter().any(|u| u.state == "checked") {
            by.push("unit_check");
        }
        if own.iter().any(|u| u.deep_checked) {
            by.push("deep_check");
        }
        if read_paths.contains(&path) {
            by.push("agent_read");
        }
        if !by.is_empty() {
            examined_count += 1;
            file_list.push(json!({
                "path": path,
                "state": "examined",
                "by": by,
            }));
        } else {
            not_examined_count += 1;
            let mut reason = file_not_examined_reason(&path, own, unit_summary);
            if let Some(chg) = change
                && !chg.files.contains_key(&path)
            {
                reason = "unchanged".to_owned();
            } else if reason == "not_in_inventory"
                && let Some(excl) = excluded_reason(&path)
            {
                reason = excl;
            }
            file_list.push(json!({
                "path": path,
                "state": "not_examined",
                "reason": reason,
            }));
        }
    }

    let skipped_folders: Vec<Value> = listing
        .skipped
        .iter()
        .map(|(path, files)| json!({ "path": path, "files": files }))
        .collect();
    let toolchain_profile = detect_polyglot_toolchains(&listing.files);

    let mut record = serde_json::Map::new();
    record.insert(
        "files".to_owned(),
        json!({
            "listed": file_list.len(),
            "examined": examined_count,
            "not_examined": not_examined_count,
            "complete": listing.complete,
        }),
    );
    record.insert("file_list".to_owned(), Value::Array(file_list));
    record.insert("skipped_folders".to_owned(), Value::Array(skipped_folders));
    record.insert(
        "toolchains".to_owned(),
        serde_json::to_value(&toolchain_profile).unwrap_or_else(|_| json!({})),
    );

    if let Some(f) = unit_summary {
        let mut checked = 0usize;
        let mut failed = 0usize;
        let mut excluded = 0usize;
        let mut not_reached = 0usize;
        let mut over_limit = 0usize;
        let mut out_of_scope = 0usize;
        let mut deep_checked = 0usize;
        for u in &f.units {
            match u.state.as_str() {
                "checked" => checked += 1,
                "failed" => failed += 1,
                "excluded" => excluded += 1,
                "not_reached" => not_reached += 1,
                "over_limit" => over_limit += 1,
                "out_of_scope" => out_of_scope += 1,
                _ => {}
            }
            if u.deep_checked {
                deep_checked += 1;
            }
        }
        let unit_fraction = checked_unit_fraction(checked, not_reached, over_limit);
        record.insert(
            "units".to_owned(),
            json!({
                "total": f.units.len(),
                "checked": checked,
                "failed": failed,
                "excluded": excluded,
                "not_reached": not_reached,
                "over_limit": over_limit,
                "out_of_scope": out_of_scope,
                "deep_checked": deep_checked,
                "checked_unit_fraction": unit_fraction,
            }),
        );
        record.insert(
            "unit_list".to_owned(),
            serde_json::to_value(&f.units).unwrap_or_else(|_| json!([])),
        );
    }

    Value::Object(record)
}

fn file_not_examined_reason(
    path: &str,
    units: &[&UnitCoverageEntry],
    unit_summary: Option<&UnitCoverageSummary>,
) -> String {
    let Some(f) = unit_summary else {
        return "not_read".to_owned();
    };
    let Some(excl_opt) = f.inventory_files.get(path) else {
        return "not_in_inventory".to_owned();
    };
    if let Some(excl) = excl_opt {
        return excl.clone();
    }
    if units.is_empty() {
        return "no_unit".to_owned();
    }
    for state in ["not_reached", "over_limit", "failed"] {
        if units.iter().any(|u| u.state == state) {
            return state.to_owned();
        }
    }
    "no_unit".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn unit_entry(path: &str, state: &str) -> UnitCoverageEntry {
        UnitCoverageEntry {
            path: path.to_owned(),
            symbol: Some("handler".to_owned()),
            start: 1,
            end: 10,
            state: state.to_owned(),
            reason: None,
            deep_checked: false,
        }
    }

    #[test]
    fn checked_unit_fraction_handles_zero_and_mixed_states() {
        assert_eq!(checked_unit_fraction(0, 0, 0), 0.0);
        assert_eq!(checked_unit_fraction(4, 0, 0), 1.0);
        assert!((checked_unit_fraction(3, 1, 0) - 0.75).abs() < 1e-12);
        assert!((checked_unit_fraction(2, 1, 1) - 0.5).abs() < 1e-12);
        // Only checked + not_reached + over_limit enter the denominator.
        let summary = UnitCoverageSummary {
            units: vec![
                unit_entry("a.py", "checked"),
                unit_entry("b.py", "not_reached"),
                unit_entry("c.py", "over_limit"),
                unit_entry("d.py", "excluded"),
                unit_entry("e.py", "failed"),
                unit_entry("f.py", "out_of_scope"),
            ],
            inventory_files: BTreeMap::new(),
        };
        assert!((unit_coverage_fraction(Some(&summary)) - (1.0 / 3.0)).abs() < 1e-12);
        assert_eq!(unit_coverage_fraction(None), 0.0);
    }

    #[test]
    fn cache_hit_ratio_handles_zero_and_disjoint_token_buckets() {
        assert_eq!(cache_hit_ratio(0, 0), 0.0);
        assert_eq!(cache_hit_ratio(0, 1000), 0.0);
        assert!((cache_hit_ratio(60, 60) - 0.5).abs() < 1e-12);
        assert!((cache_hit_ratio(750, 250) - 0.75).abs() < 1e-12);
        assert_eq!(cache_hit_ratio(500, 0), 1.0);
    }

    #[test]
    fn build_coverage_record_emits_unit_fraction_when_present_and_omits_when_absent() {
        let dir = TempDir::new().expect("tmp repo");
        std::fs::write(dir.path().join("app.py"), "def run():\n    pass\n").expect("write");

        let mut inv_files = BTreeMap::new();
        inv_files.insert("app.py".to_owned(), None);
        let summary = UnitCoverageSummary {
            units: vec![
                unit_entry("app.py", "checked"),
                unit_entry("app.py", "not_reached"),
                unit_entry("app.py", "excluded"),
            ],
            inventory_files: inv_files,
        };
        let read_paths = BTreeSet::from(["app.py".to_owned()]);
        let cov_with_units = build_coverage_record(dir.path(), &read_paths, Some(&summary), None);
        assert_eq!(cov_with_units["units"]["checked_unit_fraction"], json!(0.5));

        let cov_agent = build_coverage_record(dir.path(), &read_paths, None, None);
        assert!(
            cov_agent.get("units").is_none(),
            "agent-only coverage must omit units"
        );
        assert_eq!(
            cov_agent["toolchains"]["runnable_test_command"],
            json!(false)
        );
    }

    #[test]
    fn detect_polyglot_toolchains_covers_all_10_stacks_without_llm_calls() {
        let cases: &[(&[&str], &str, &str, bool)] = &[
            (
                &["uv.lock", "pyproject.toml", "app.py"],
                "python",
                "uv",
                true,
            ),
            (&["poetry.lock", "pyproject.toml"], "python", "poetry", true),
            (&["requirements.txt", "app.py"], "python", "pip", true),
            (
                &["bun.lock", "package.json"],
                "javascript_typescript",
                "bun",
                true,
            ),
            (
                &["pnpm-lock.yaml", "package.json"],
                "javascript_typescript",
                "pnpm",
                true,
            ),
            (
                &["yarn.lock", "package.json"],
                "javascript_typescript",
                "yarn",
                true,
            ),
            (&["package.json"], "javascript_typescript", "npm", true),
            (
                &["tsconfig.json", "src/index.ts"],
                "javascript_typescript",
                "tsc",
                false,
            ),
            (&["go.mod", "main.go"], "go", "go", true),
            (&["Cargo.toml", "src/lib.rs"], "rust", "cargo", true),
            (&["pom.xml", "src/App.java"], "java_kotlin", "maven", true),
            (&["build.gradle.kts"], "java_kotlin", "gradle", true),
            (
                &["App.csproj", "Program.cs"],
                "dotnet_csharp",
                "dotnet",
                true,
            ),
            (&["Gemfile", "app.rb"], "ruby", "bundler", true),
            (&["composer.json", "index.php"], "php", "composer", true),
            (&["CMakeLists.txt", "src/lib.cpp"], "c_cpp", "cmake", true),
            (&["Makefile", "src/main.c"], "c_cpp", "make", true),
            (&["Dockerfile"], "containers_iac", "dockerfile", false),
            (&["main.tf"], "containers_iac", "terraform", false),
            (
                &["main.tf", "tests/vpc.tftest.hcl"],
                "containers_iac",
                "terraform",
                true,
            ),
            (&["Chart.yaml"], "containers_iac", "helm", false),
        ];

        for (files, expected_stack, expected_tc, expected_runnable) in cases {
            let owned: Vec<String> = files.iter().map(|f| (*f).to_owned()).collect();
            let profile = detect_polyglot_toolchains(&owned);
            assert!(
                profile.stacks.iter().any(|s| s == expected_stack),
                "expected stack {expected_stack} for {files:?}, got {:?}",
                profile.stacks
            );
            assert!(
                profile.toolchains.iter().any(|t| t == expected_tc),
                "expected toolchain {expected_tc} for {files:?}, got {:?}",
                profile.toolchains
            );
            assert_eq!(
                profile.runnable_test_command, *expected_runnable,
                "runnable mismatch for {files:?}"
            );
        }

        // Helper Makefile inside a Rust repo must not falsely report c_cpp/make.
        let rust_with_make = detect_polyglot_toolchains(&[
            "Cargo.toml".to_owned(),
            "Makefile".to_owned(),
            "src/lib.rs".to_owned(),
        ]);
        assert_eq!(rust_with_make.stacks, vec!["rust"]);
        assert_eq!(rust_with_make.toolchains, vec!["cargo"]);
        assert!(rust_with_make.runnable_test_command);

        let empty = detect_polyglot_toolchains(&["README.md".to_owned()]);
        assert!(!empty.runnable_test_command);
        assert!(empty.stacks.is_empty());
    }
}
