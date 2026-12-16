//! Path classification: language detection, path tags (test/docs/vendor/generated/build),
//! and exclusion rules shared by the router, inventory, and coverage record.

use regex::Regex;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::LazyLock;

pub const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".bzr",
    "node_modules",
    "bower_components",
    "jspm_packages",
    "__pycache__",
    ".venv",
    "site-packages",
    "dist-packages",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".gradle",
    ".idea",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".yarn",
    ".pnpm-store",
    ".turbo",
    ".parcel-cache",
    ".angular",
    ".dart_tool",
    ".terraform",
    ".cache",
    "Pods",
    "Carthage",
    ".bundle",
    ".cargo",
    ".m2",
    ".stack-work",
    "_build",
    "deps",
    ".elixir_ls",
    ".ccls-cache",
    ".vs",
];

pub const EXCLUDED_TAGS: &[&str] = &[
    "test",
    "docs",
    "example",
    "fixtures",
    "generated",
    "declarations",
    "benchmark",
];

pub const NON_CODE_LANGUAGES: &[&str] = &[
    "markdown",
    "rst",
    "asciidoc",
    "text",
    "json",
    "yaml",
    "toml",
    "xml",
    "ini",
    "conf",
    "properties",
    "lock",
    "data",
    "binary",
    "svg",
    "css",
    "sourcemap",
];

pub const BUILD_FOLDERS: &[&str] = &[
    "dist",
    "build",
    "out",
    "target",
    "obj",
    "coverage",
    ".next",
    "cmake-build-debug",
    "cmake-build-release",
    "_site",
    "htmlcov",
];

const SOURCE_DIRS: &[&str] = &[
    "src", "source", "sources", "lib", "pkg", "internal", "app", "packages",
];

const WORKFLOW_FOLDER: &str = ".github/workflows/";

static TEST_FILE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?:test_.+\.py|.+_test\.py|conftest\.py|.+_test\.go|.+\.(?:test|spec|e2e|cy|stories|story)\.[cm]?[jt]sx?",
        r"|.+(?:Test|Tests|TestCase|IT|Spec)\.(?:java|kt|scala|groovy|cs|swift|php)|.+_(?:spec|test)\.rb",
        r"|(?:test_.+|.+_test|.+_unittest|.+_tests)\.(?:c|cc|cpp|cxx|h|hpp)|.+_test\.(?:exs|dart|rs)|tests\.rs",
        r"|.+\.t|test\..+|mock_.+|.+_mock\.\w+|.+\.mock\.[jt]sx?|fake_.+|.+_fake\.\w+)$"
    ))
    .expect("valid regex")
});

static GENERATED_FILE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?:.+\.(?:min\.js|min\.css|min\.mjs|bundle\.js|chunk\.js|pb\.go|pb\.gw\.go|pb\.cc|pb\.h|pb2\.py|pb2_grpc\.py",
        r"|generated\.\w+|g\.dart|freezed\.dart|designer\.cs|d\.ts)|.+_pb2\.py|.+_pb2_grpc\.py|zz_generated.+",
        r"|.+_generated\.\w+|.+\.generated\.\w+|.+-generated\.\w+|bindata\.go|.+_string\.go|mock_.+\.go",
        r"|.+\.pb\.\w+|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|composer\.lock|cargo\.lock|go\.sum)$"
    ))
    .expect("valid regex")
});

static DOC_FILE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?:readme|changelog|changes|history|news|authors|contributors|security|license|licence|copying",
        r"|notice|code_of_conduct|contributing|release-notes|release_notes|releasenotes)(?:\..*)?$"
    ))
    .expect("valid regex")
});

const BINARY_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "bmp", "ico", "icns", "tif", "tiff", "webp", "psd", "ai", "eps",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "zip", "gz", "tgz", "bz2", "xz", "7z",
    "rar", "tar", "zst", "jar", "war", "ear", "apk", "class", "dex", "so", "dylib", "dll", "exe",
    "o", "a", "lib", "obj", "pyc", "pyo", "whl", "wasm", "bin", "dat", "db", "sqlite", "sqlite3",
    "woff", "woff2", "ttf", "otf", "eot", "mp3", "mp4", "m4a", "wav", "ogg", "flac", "avi", "mov",
    "mkv", "webm", "iso", "img", "dmg", "pkg", "p12", "pfx", "der", "onnx", "pt", "pth", "npz",
    "parquet",
];

pub fn path_tags(rel_path: &str) -> BTreeSet<&'static str> {
    let mut tags = BTreeSet::new();
    let lower = rel_path.replace('\\', "/");
    let parts: Vec<&str> = lower.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return tags;
    }
    let dir_parts = &parts[..parts.len().saturating_sub(1)];
    let file_name = parts[parts.len() - 1];
    let file_lower = file_name.to_ascii_lowercase();

    let mut seen_source = false;
    for seg in dir_parts {
        let s = seg.to_ascii_lowercase();
        if SOURCE_DIRS.contains(&s.as_str()) {
            seen_source = true;
        }
        match s.as_str() {
            "test" | "tests" | "__tests__" | "__test__" | "spec" | "specs" | "testing" | "e2e"
            | "unittests" | "unit_tests" | "unittest" | "integration_tests"
            | "integration-tests" | "testsuite" | "test-suite" | "testcases" | "testutil"
            | "testutils" | "test_utils" | "test-utils" | "testhelpers" | "test_helpers"
            | "mocks" | "__mocks__" | "mock" | "cypress" | "playwright" | "selenium" => {
                tags.insert("test");
            }
            "fixtures" | "fixture" | "__fixtures__" | "testdata" | "test-data" | "test_data"
            | "test-fixtures" | "test_fixtures" | "golden" | "snapshots" | "__snapshots__"
            | "corpus" | "corpora" | "stubs" => {
                tags.insert("fixtures");
            }
            "example" | "examples" | "sample" | "samples" | "demo" | "demos" | "playground"
            | "tutorial" | "tutorials" | "quickstart" | "cookbook" | "showcase" | "sandbox" => {
                tags.insert("example");
            }
            "doc" | "docs" | "documentation" | "man" | "manual" | "website" | "site-docs"
            | "docs-site" => {
                tags.insert("docs");
            }
            "vendor" | "vendors" | "vendored" | "_vendor" | "third_party" | "third-party"
            | "thirdparty" | "3rdparty" | "external" | "externals" | "extern" | "node_modules"
            | "bower_components" | "jspm_packages" | "site-packages" | "pods" | "carthage" => {
                tags.insert("vendor");
            }
            "generated" | "__generated__" | "autogen" | "auto-generated" | "gen-src" | "gensrc" => {
                tags.insert("generated");
            }
            seg if BUILD_FOLDERS.contains(&seg) => {
                if !seen_source {
                    tags.insert("build");
                }
            }
            "bench" | "benchmark" | "benchmarks" | "benches" | "perf" | "jmh" => {
                tags.insert("benchmark");
            }
            "scripts" | "script" | "tools" | "tool" | "hack" | "ci" | "devtools" | "dev-tools"
            | ".github" | ".circleci" | ".buildkite" => {
                tags.insert("tooling");
            }
            _ => {}
        }
    }

    if TEST_FILE_RE.is_match(file_name) || TEST_FILE_RE.is_match(&file_lower) {
        tags.insert("test");
    }
    if file_lower.ends_with(".d.ts") {
        tags.insert("declarations");
    }
    if GENERATED_FILE_RE.is_match(&file_lower) {
        tags.insert("generated");
    }
    if DOC_FILE_RE.is_match(&file_lower) {
        tags.insert("docs");
    }
    tags
}

pub fn detect_language(rel_path: &str) -> &'static str {
    let normalized = rel_path.replace('\\', "/");
    if (normalized.starts_with(WORKFLOW_FOLDER)
        || normalized.contains(&format!("/{WORKFLOW_FOLDER}")))
        && (normalized.ends_with(".yml") || normalized.ends_with(".yaml"))
    {
        return "gha";
    }
    let file_name = normalized.rsplit('/').next().unwrap_or(&normalized);
    let lower = file_name.to_ascii_lowercase();
    match lower.as_str() {
        "dockerfile" => return "dockerfile",
        "makefile" | "gnumakefile" => return "make",
        "rakefile" | "gemfile" | "vagrantfile" | "guardfile" | "podfile" | "brewfile" => {
            return "ruby";
        }
        "jenkinsfile" => return "groovy",
        _ => {}
    }
    let ext = match lower.rsplit_once('.') {
        Some((_, ext)) => ext,
        None => return "other",
    };
    if BINARY_EXTENSIONS.contains(&ext) {
        return "binary";
    }
    match ext {
        "py" | "pyw" | "pyi" => "python",
        "js" | "mjs" | "cjs" | "jsx" | "astro" => "javascript",
        "ts" | "tsx" | "mts" | "cts" => "typescript",
        "vue" => "vue",
        "svelte" => "svelte",
        "php" | "phtml" | "php3" | "php4" | "php5" | "php7" | "phps" => "php",
        "go" => "go",
        "java" => "java",
        "kt" | "kts" => "kotlin",
        "scala" | "sc" => "scala",
        "groovy" | "gvy" => "groovy",
        "jsp" | "jspx" | "jspf" => "jsp",
        "c" | "h" => "c",
        "cc" | "cpp" | "cxx" | "c++" | "hh" | "hpp" | "hxx" | "ipp" | "inl" | "cu" | "cuh" => "cpp",
        "m" | "mm" => "objc",
        "cs" => "csharp",
        "cshtml" | "razor" => "razor",
        "rb" | "rake" | "gemspec" | "ru" => "ruby",
        "erb" => "erb",
        "haml" => "haml",
        "slim" => "slim",
        "rs" => "rust",
        "hoon" => "hoon",
        "ex" | "exs" => "elixir",
        "heex" | "eex" | "leex" => "heex",
        "erl" | "hrl" => "erlang",
        "clj" | "cljs" | "cljc" => "clojure",
        "pl" | "pm" | "cgi" | "psgi" => "perl",
        "swift" => "swift",
        "lua" => "lua",
        "dart" => "dart",
        "sh" | "bash" | "zsh" | "ksh" => "shell",
        "html" | "htm" | "xhtml" => "html",
        "ejs" | "hbs" | "handlebars" | "mustache" | "twig" | "jinja" | "jinja2" | "j2" | "njk"
        | "liquid" | "tpl" | "pug" | "jade" => "template",
        "yaml" | "yml" => "yaml",
        "json" => "json",
        "toml" => "toml",
        "xml" => "xml",
        "ini" | "cfg" => "ini",
        "conf" => "conf",
        "properties" => "properties",
        "sql" => "sql",
        "md" | "markdown" => "markdown",
        "rst" => "rst",
        "txt" => "text",
        "adoc" => "asciidoc",
        "tf" => "terraform",
        "css" | "scss" | "less" => "css",
        "svg" => "svg",
        "csv" | "tsv" => "data",
        "lock" => "lock",
        "map" => "sourcemap",
        "zig" => "zig",
        "sol" => "solidity",
        _ => "other",
    }
}

/// Returns `true` when `rel_path` is a CI/CD workflow or pipeline configuration file
/// (such as `.github/workflows/*.yml`, `.circleci/config.yml`, `.gitlab-ci.yml`, `.buildkite/*.yml`).
pub fn is_ci_workflow_path(rel_path: &str) -> bool {
    let lower = rel_path.replace('\\', "/").to_ascii_lowercase();
    let padded = format!("/{lower}");
    let is_yaml = lower.ends_with(".yml") || lower.ends_with(".yaml");
    (is_yaml
        && (padded.contains("/.github/workflows/")
            || padded.contains("/.circleci/")
            || padded.contains("/.buildkite/")))
        || lower == ".gitlab-ci.yml"
        || lower.ends_with("/.gitlab-ci.yml")
}

pub fn excluded_reason(rel_path: &str) -> Option<String> {
    let tags = path_tags(rel_path);
    for tag in EXCLUDED_TAGS {
        if tags.contains(tag) {
            return Some(format!("tag-{tag}"));
        }
    }
    let lang = detect_language(rel_path);
    let normalized = format!("/{}", rel_path.replace('\\', "/"));
    if NON_CODE_LANGUAGES.contains(&lang) && !normalized.contains(&format!("/{WORKFLOW_FOLDER}")) {
        return Some(format!("language-{lang}"));
    }
    None
}

/// Returns `true` when `rel_path` belongs to a non-production directory or file class
/// (`examples/`, `samples/`, `demos/`, `tests/`, `benchmarks/`, `fixtures/`, `docs/`, generated).
pub fn is_excluded_non_production_path(rel_path: &str) -> bool {
    let tags = path_tags(rel_path);
    EXCLUDED_TAGS.iter().any(|tag| tags.contains(tag))
}

pub fn is_probably_binary_file(path: &Path) -> bool {
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 4096];
    let Ok(n) = std::io::Read::read(&mut file, &mut buf) else {
        return false;
    };
    buf[..n].contains(&0)
}
