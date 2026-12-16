//! Read-only, symlink-confined repository tools (`read`, `ls`, `find`, `grep`) built directly
//! over `allen_runtime::tools::{Tool, ToolDescribeError, ToolOutput}`.

use allen_policy::policy::{ActionDescriptor, EffectClass, Permit, PolicyGate, ToolIdentity};
use allen_runtime::tools::{ExecutionMode, Tool, ToolDescribeError, ToolOutput};
use allen_types::tool::ToolDeclaration;
use futures_util::future::BoxFuture;
use std::fs::{self, File};
use std::io::Read as _;
use std::num::NonZeroUsize;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

const DEFAULT_MAX_READ_BYTES: u64 = 16 * 1024 * 1024;
const DEFAULT_IGNORED_DIRS: &[&str] = &["node_modules", "target", ".next"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelPath(PathBuf);

impl RelPath {
    #[must_use]
    pub fn root() -> Self {
        Self(PathBuf::new())
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.as_bytes().contains(&0) {
            return Err("relative path contains null byte".to_owned());
        }
        if raw.contains('\\') {
            return Err("relative path must not contain backslashes".to_owned());
        }
        let mut normalized = PathBuf::new();
        for component in Path::new(raw).components() {
            match component {
                Component::CurDir => {}
                Component::Normal(name) => normalized.push(name),
                Component::ParentDir => {
                    return Err("relative path must not contain '..'".to_owned());
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err("path must be relative to repository root".to_owned());
                }
            }
        }
        Ok(Self(normalized))
    }

    #[must_use]
    pub fn is_root(&self) -> bool {
        self.0.as_os_str().is_empty()
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    pub fn join_str(&self, child: &str) -> Result<Self, String> {
        let parsed = Self::parse(child)?;
        if parsed.is_root() {
            return Ok(self.clone());
        }
        if self.is_root() {
            return Ok(parsed);
        }
        Ok(Self(self.0.join(parsed.0)))
    }
}

impl std::fmt::Display for RelPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_root() {
            f.write_str(".")
        } else {
            f.write_str(&self.0.to_string_lossy())
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DirEntryKind {
    Dir,
    File,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DirEntry {
    name: String,
    kind: DirEntryKind,
}

impl DirEntry {
    const fn is_dir(&self) -> bool {
        matches!(self.kind, DirEntryKind::Dir)
    }
}

/// Confined read-only repository root blocking path traversal and symlinks.
#[derive(Clone, Debug)]
pub struct ConfinedRepoRoot {
    root: PathBuf,
    max_read_bytes: u64,
}

impl ConfinedRepoRoot {
    pub fn open(root: &Path) -> Result<Self, String> {
        let canon =
            fs::canonicalize(root).map_err(|e| format!("cannot resolve repository root: {e}"))?;
        let meta = fs::metadata(&canon).map_err(|e| format!("cannot stat repository root: {e}"))?;
        if !meta.is_dir() {
            return Err("repository root is not a directory".to_owned());
        }
        Ok(Self {
            root: canon,
            max_read_bytes: DEFAULT_MAX_READ_BYTES,
        })
    }

    fn walk_confined(&self, rel: &RelPath, expect_file: bool) -> Result<PathBuf, String> {
        if expect_file && rel.is_root() {
            return Err("cannot read repository root as a file".to_owned());
        }
        let mut cur = self.root.clone();
        let mut meta =
            fs::symlink_metadata(&cur).map_err(|e| format!("cannot stat repository root: {e}"))?;
        for component in rel.as_path().components() {
            match component {
                Component::CurDir => {}
                Component::Normal(seg) => {
                    cur.push(seg);
                    meta = fs::symlink_metadata(&cur)
                        .map_err(|e| format!("cannot access {rel}: {e}"))?;
                    if meta.file_type().is_symlink() {
                        return Err(format!("symlinks are disallowed inside repository: {rel}"));
                    }
                }
                _ => return Err(format!("unsupported path component in {rel}")),
            }
        }
        if expect_file && !meta.is_file() {
            return Err(format!("path is not a regular file: {rel}"));
        }
        if !expect_file && !meta.is_dir() {
            return Err(format!("path is not a directory: {rel}"));
        }
        let canon = fs::canonicalize(&cur).map_err(|e| format!("cannot resolve {rel}: {e}"))?;
        if !canon.starts_with(&self.root) {
            return Err(format!(
                "resolved path escaped confined repository root: {rel}"
            ));
        }
        Ok(canon)
    }

    /// Reads a regular, symlink-free file confined beneath the workspace root.
    pub fn read_bytes_confined(&self, rel: &RelPath) -> Result<Vec<u8>, String> {
        self.read_bytes_sync(rel)
    }

    fn read_bytes_sync(&self, rel: &RelPath) -> Result<Vec<u8>, String> {
        let canon = self.walk_confined(rel, true)?;
        let file = File::open(&canon).map_err(|e| format!("cannot open {rel}: {e}"))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot stat {rel}: {e}"))?;
        if !meta.is_file() {
            return Err(format!("path is not a regular file: {rel}"));
        }
        if meta.len() > self.max_read_bytes {
            return Err(format!(
                "file size {} bytes exceeds max_read_bytes {}",
                meta.len(),
                self.max_read_bytes
            ));
        }
        let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(64 * 1024));
        let mut limited = file.take(self.max_read_bytes.saturating_add(1));
        limited
            .read_to_end(&mut buf)
            .map_err(|e| format!("cannot read {rel}: {e}"))?;
        if (buf.len() as u64) > self.max_read_bytes {
            return Err(format!(
                "file size exceeds max_read_bytes {}",
                self.max_read_bytes
            ));
        }
        Ok(buf)
    }

    fn list_dir_sync(&self, rel: &RelPath) -> Result<Vec<DirEntry>, String> {
        let canon = self.walk_confined(rel, false)?;
        let entries = fs::read_dir(&canon).map_err(|e| format!("cannot read dir {rel}: {e}"))?;
        let mut out = Vec::new();
        for item in entries {
            let entry = item.map_err(|e| format!("cannot read dir entry in {rel}: {e}"))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let ft = entry
                .file_type()
                .map_err(|e| format!("cannot inspect entry {name}: {e}"))?;
            let kind = if ft.is_symlink() {
                DirEntryKind::Other
            } else if ft.is_dir() {
                DirEntryKind::Dir
            } else if ft.is_file() {
                DirEntryKind::File
            } else {
                DirEntryKind::Other
            };
            out.push(DirEntry { name, kind });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    async fn read_bytes(self: &Arc<Self>, rel: RelPath) -> Result<Vec<u8>, String> {
        let ws = Arc::clone(self);
        tokio::task::spawn_blocking(move || ws.read_bytes_sync(&rel))
            .await
            .map_err(|e| format!("read task failed: {e}"))?
    }

    async fn list_dir(self: &Arc<Self>, rel: RelPath) -> Result<Vec<DirEntry>, String> {
        let ws = Arc::clone(self);
        tokio::task::spawn_blocking(move || ws.list_dir_sync(&rel))
            .await
            .map_err(|e| format!("list_dir task failed: {e}"))?
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrepFormat {
    Compact,
    FileLineText,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadonlyToolConfig {
    pub max_walk_files: usize,
    pub max_read_lines: usize,
    pub max_output_bytes: usize,
    pub blocked_segments: Vec<String>,
    pub exclude_symlinks_and_special: bool,
    pub grep_format: GrepFormat,
    pub byte_truncation_hint: bool,
}

impl ReadonlyToolConfig {
    #[must_use]
    pub fn large_repo() -> Self {
        Self {
            max_walk_files: 100_000,
            max_read_lines: 2_000,
            max_output_bytes: 50 * 1024,
            blocked_segments: vec![".git".to_owned()],
            exclude_symlinks_and_special: true,
            grep_format: GrepFormat::FileLineText,
            byte_truncation_hint: true,
        }
    }

    #[must_use]
    pub fn is_segment_blocked(&self, segment: &str) -> bool {
        self.blocked_segments
            .iter()
            .any(|blocked| segment.eq_ignore_ascii_case(blocked))
    }

    #[must_use]
    pub fn has_blocked_segment(&self, rel: &RelPath) -> bool {
        rel.as_path().components().any(|c| match c {
            Component::Normal(name) => self.is_segment_blocked(&name.to_string_lossy()),
            _ => false,
        })
    }
}

fn format_numbered_lines(start_line_1based: NonZeroUsize, lines: &[&str]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for (idx, line) in lines.iter().enumerate() {
        let line_no = start_line_1based.get().saturating_add(idx);
        let _ = writeln!(out, "{line_no:>5}│{line}");
    }
    out
}

fn make_identity(decl: &ToolDeclaration, impl_id: &str) -> ToolIdentity {
    ToolIdentity {
        name: decl.name.clone(),
        implementation_id: impl_id.to_owned(),
        schema_sha256: decl.schema_sha256(),
    }
}

fn require_str_arg<'a>(
    arguments: &'a serde_json::Value,
    name: &'static str,
) -> Result<&'a str, ToolDescribeError> {
    match arguments.get(name) {
        None | Some(serde_json::Value::Null) => Err(ToolDescribeError::MissingArgument(name)),
        Some(value) => value
            .as_str()
            .ok_or_else(|| ToolDescribeError::InvalidArgument {
                name,
                reason: "expected string".to_owned(),
            }),
    }
}

fn optional_str_arg<'a>(
    arguments: &'a serde_json::Value,
    name: &'static str,
    default: &'a str,
) -> Result<&'a str, ToolDescribeError> {
    match arguments.get(name) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(value) => value
            .as_str()
            .map(|s| if s.trim().is_empty() { default } else { s })
            .ok_or_else(|| ToolDescribeError::InvalidArgument {
                name,
                reason: "expected string".to_owned(),
            }),
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (format!("{}…\n[truncated]", &s[..end]), true)
}

async fn wait_cancelled(cancel: &mut tokio::sync::watch::Receiver<bool>) {
    while !*cancel.borrow() {
        if cancel.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

struct ReadTool {
    workspace: Arc<ConfinedRepoRoot>,
    config: Arc<ReadonlyToolConfig>,
    decl: ToolDeclaration,
    ident: ToolIdentity,
}

impl ReadTool {
    fn new(workspace: Arc<ConfinedRepoRoot>, config: Arc<ReadonlyToolConfig>) -> Self {
        let decl = ToolDeclaration {
            name: "read".to_owned(),
            description: "Read a UTF-8 text file relative to the workspace root with 1-based line numbers. Always use this instead of bash cat, head, tail, or sed.".to_owned(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Workspace-relative path to the file (e.g. 'src/lib.rs')."
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional 1-based starting line number (default: 1). Use the offset from truncation hints to read later slices of large files."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional maximum number of lines to return from offset."
                    }
                },
                "required": ["path"]
            }),
            strict: Some(false),
        };
        let ident = make_identity(&decl, "sentrytower::read");
        Self {
            workspace,
            config,
            decl,
            ident,
        }
    }
}

impl Tool for ReadTool {
    fn declaration(&self) -> &ToolDeclaration {
        &self.decl
    }

    fn identity(&self) -> &ToolIdentity {
        &self.ident
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::ReadFs
    }

    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Parallel
    }

    fn describe(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<ActionDescriptor, ToolDescribeError> {
        let path = require_str_arg(arguments, "path")?;
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::ReadFs,
            vec![path.to_owned()],
            arguments,
        ))
    }

    fn execute(
        &self,
        arguments: serde_json::Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        mut cancel: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let action = match self.describe(&arguments) {
            Ok(a) => a,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        if let Err(e) = gate.verify_permit(&permit, &action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }
        let ws = Arc::clone(&self.workspace);
        let config = Arc::clone(&self.config);
        Box::pin(async move {
            if *cancel.borrow() {
                return ToolOutput::err("cancelled");
            }
            let raw_path = arguments["path"].as_str().unwrap_or("");
            let rel_path = match RelPath::parse(raw_path) {
                Ok(p) => p,
                Err(e) => return ToolOutput::err(e),
            };
            if config.has_blocked_segment(&rel_path) {
                return ToolOutput::err(format!(
                    "access to blocked path segment is refused: {rel_path}"
                ));
            }
            let max_lines = config.max_read_lines.max(1);
            let offset = arguments
                .get("offset")
                .and_then(|v| v.as_u64())
                .map(|v| usize::try_from(v).unwrap_or(usize::MAX))
                .and_then(NonZeroUsize::new)
                .unwrap_or(NonZeroUsize::MIN);
            let limit = arguments
                .get("limit")
                .and_then(|v| v.as_u64())
                .map(|v| usize::try_from(v).unwrap_or(max_lines))
                .unwrap_or(max_lines)
                .clamp(1, max_lines);
            let read_res = tokio::select! {
                biased;
                () = wait_cancelled(&mut cancel) => return ToolOutput::err("cancelled"),
                res = ws.read_bytes(rel_path.clone()) => res,
            };
            match read_res {
                Ok(bytes) => {
                    if bytes.contains(&0) {
                        return ToolOutput::err(format!(
                            "binary file cannot be read as UTF-8 text: {rel_path} ({} bytes)",
                            bytes.len()
                        ));
                    }
                    let content = String::from_utf8_lossy(&bytes);
                    let all_lines: Vec<&str> = content.lines().collect();
                    let total = all_lines.len();
                    if total > 0 && offset.get() > total {
                        return ToolOutput::ok(
                            format!(
                                "[offset {} is past end of file ({total} total lines)]",
                                offset.get()
                            ),
                            false,
                        );
                    }
                    let start_idx = offset.get().saturating_sub(1).min(total);
                    let end_idx = start_idx.saturating_add(limit).min(total);
                    let slice = &all_lines[start_idx..end_idx];
                    let mut formatted = format_numbered_lines(offset, slice);
                    let line_trunc = end_idx < total;
                    let (mut out, byte_trunc) = if formatted.len() <= config.max_output_bytes {
                        (std::mem::take(&mut formatted), false)
                    } else if config.byte_truncation_hint {
                        let mut end = config.max_output_bytes;
                        while end > 0 && !formatted.is_char_boundary(end) {
                            end -= 1;
                        }
                        let prefix = &formatted[..end];
                        let (kept, next_line) = if let Some(last_nl) = prefix.rfind('\n') {
                            let kept_slice = &prefix[..=last_nl];
                            let lines_shown = kept_slice.bytes().filter(|&b| b == b'\n').count();
                            let next = offset.get().saturating_add(lines_shown.max(1));
                            (kept_slice, next)
                        } else {
                            (prefix, offset.get().saturating_add(1))
                        };
                        let separator = if kept.ends_with('\n') || kept.is_empty() {
                            ""
                        } else {
                            "…\n"
                        };
                        (
                            format!(
                                "{kept}{separator}[truncated at {} bytes. Use offset={next_line} to continue.]",
                                config.max_output_bytes
                            ),
                            true,
                        )
                    } else {
                        truncate_utf8(&formatted, config.max_output_bytes)
                    };
                    if line_trunc && !byte_trunc {
                        let sep = if out.is_empty() || out.ends_with('\n') {
                            ""
                        } else {
                            "\n"
                        };
                        out.push_str(&format!(
                            "{sep}[showing lines {}-{} of {total}. Use offset={} to continue.]",
                            offset.get(),
                            end_idx,
                            end_idx + 1
                        ));
                    }
                    ToolOutput::ok(out, byte_trunc || line_trunc)
                }
                Err(e) => ToolOutput::err(e),
            }
        })
    }
}

struct LsTool {
    workspace: Arc<ConfinedRepoRoot>,
    config: Arc<ReadonlyToolConfig>,
    decl: ToolDeclaration,
    ident: ToolIdentity,
}

impl LsTool {
    fn new(workspace: Arc<ConfinedRepoRoot>, config: Arc<ReadonlyToolConfig>) -> Self {
        let decl = ToolDeclaration {
            name: "ls".to_owned(),
            description: "List entries in a directory relative to the workspace root. Always use this instead of bash ls.".to_owned(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Optional workspace-relative directory path (default: '.')."
                    }
                }
            }),
            strict: Some(false),
        };
        let ident = make_identity(&decl, "sentrytower::ls");
        Self {
            workspace,
            config,
            decl,
            ident,
        }
    }
}

impl Tool for LsTool {
    fn declaration(&self) -> &ToolDeclaration {
        &self.decl
    }

    fn identity(&self) -> &ToolIdentity {
        &self.ident
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::ReadFs
    }

    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Parallel
    }

    fn describe(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<ActionDescriptor, ToolDescribeError> {
        let path = optional_str_arg(arguments, "path", ".")?;
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::ReadFs,
            vec![path.to_owned()],
            arguments,
        ))
    }

    fn execute(
        &self,
        arguments: serde_json::Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        mut cancel: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let action = match self.describe(&arguments) {
            Ok(a) => a,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        if let Err(e) = gate.verify_permit(&permit, &action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }
        let ws = Arc::clone(&self.workspace);
        let config = Arc::clone(&self.config);
        Box::pin(async move {
            if *cancel.borrow() {
                return ToolOutput::err("cancelled");
            }
            let raw_path = optional_str_arg(&arguments, "path", ".").unwrap_or(".");
            let rel_path = match RelPath::parse(raw_path) {
                Ok(p) => p,
                Err(e) => return ToolOutput::err(e),
            };
            if config.has_blocked_segment(&rel_path) {
                return ToolOutput::err(format!(
                    "access to blocked path segment is refused: {rel_path}"
                ));
            }
            let list_res = tokio::select! {
                biased;
                () = wait_cancelled(&mut cancel) => return ToolOutput::err("cancelled"),
                res = ws.list_dir(rel_path) => res,
            };
            match list_res {
                Ok(entries) => {
                    let mut lines = Vec::with_capacity(entries.len());
                    for e in entries {
                        if config.is_segment_blocked(&e.name) {
                            continue;
                        }
                        if config.exclude_symlinks_and_special
                            && matches!(e.kind, DirEntryKind::Other)
                        {
                            continue;
                        }
                        if e.is_dir() {
                            lines.push(format!("{}/", e.name));
                        } else {
                            lines.push(e.name);
                        }
                    }
                    let (out, trunc) = truncate_utf8(&lines.join("\n"), config.max_output_bytes);
                    ToolOutput::ok(out, trunc)
                }
                Err(e) => ToolOutput::err(e),
            }
        })
    }
}

#[derive(Clone, Debug)]
struct GitignoreRule {
    scope_prefix: String,
    pattern: String,
    dir_only: bool,
    negated: bool,
}

fn parse_gitignore_rules(scope_prefix: &str, bytes: &[u8]) -> Vec<GitignoreRule> {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|raw| {
            let (negated, rest) = match raw.strip_prefix('!') {
                Some(r) => (true, r),
                None => (false, raw),
            };
            let dir_only = rest.ends_with('/');
            let pat = rest.trim_start_matches('/').trim_end_matches('/');
            (!pat.is_empty()).then(|| GitignoreRule {
                scope_prefix: scope_prefix.to_owned(),
                pattern: pat.to_owned(),
                dir_only,
                negated,
            })
        })
        .collect()
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn path_glob_match(pattern: &str, path: &str) -> bool {
    let normalized = pattern.trim_start_matches("./");
    if normalized.is_empty() {
        return true;
    }
    if !normalized.contains('/') {
        let basename = path.rsplit('/').next().unwrap_or(path);
        return glob_match(normalized, basename);
    }
    let p_segs: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
    let t_segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let rows = p_segs.len() + 1;
    let cols = t_segs.len() + 1;
    let mut dp = vec![false; rows * cols];
    dp[0] = true;
    for pi in 0..p_segs.len() {
        for ti in 0..=t_segs.len() {
            if !dp[pi * cols + ti] {
                continue;
            }
            if p_segs[pi] == "**" {
                dp[(pi + 1) * cols + ti] = true;
                if ti < t_segs.len() {
                    dp[pi * cols + (ti + 1)] = true;
                    dp[(pi + 1) * cols + (ti + 1)] = true;
                }
            } else if ti < t_segs.len() && glob_match(p_segs[pi], t_segs[ti]) {
                dp[(pi + 1) * cols + (ti + 1)] = true;
            }
        }
    }
    dp[p_segs.len() * cols + t_segs.len()]
}

fn is_ignored_entry(name: &str, rel: &str, is_dir: bool, rules: &[GitignoreRule]) -> bool {
    if is_dir && DEFAULT_IGNORED_DIRS.contains(&name) {
        return true;
    }
    let mut ignored = false;
    for rule in rules {
        if rule.dir_only && !is_dir {
            continue;
        }
        let scoped_rel = if rule.scope_prefix.is_empty() {
            rel
        } else if let Some(stripped) = rel.strip_prefix(&format!("{}/", rule.scope_prefix)) {
            stripped
        } else {
            continue;
        };
        let matched = if rule.pattern.contains('/') {
            glob_match(&rule.pattern, scoped_rel)
        } else {
            glob_match(&rule.pattern, name) || glob_match(&rule.pattern, scoped_rel)
        };
        if matched {
            ignored = !rule.negated;
        }
    }
    ignored
}

fn pattern_looks_like_regex(pattern: &str) -> bool {
    pattern.contains('|')
        || pattern.contains(".*")
        || pattern.contains(".+")
        || pattern.contains("\\d")
        || pattern.contains("\\w")
        || pattern.contains("\\s")
        || pattern.contains("\\b")
        || pattern.contains("[^")
        || pattern.contains("[0-9")
        || pattern.contains("[a-z")
        || pattern.contains("[A-Z")
        || pattern.starts_with('^')
        || pattern.ends_with('$')
}

enum WalkError {
    Fs(String),
    Cancelled,
}

async fn walk_workspace_files(
    ws: &Arc<ConfinedRepoRoot>,
    root: &RelPath,
    config: &ReadonlyToolConfig,
    cancel: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<(Vec<RelPath>, bool), WalkError> {
    if *cancel.borrow() {
        return Err(WalkError::Cancelled);
    }
    let root_gi = RelPath::parse(".gitignore").map_err(WalkError::Fs)?;
    let root_rules = tokio::select! {
        biased;
        () = wait_cancelled(cancel) => return Err(WalkError::Cancelled),
        res = ws.read_bytes(root_gi) => res
            .map(|b| parse_gitignore_rules("", &b))
            .unwrap_or_default(),
    };
    let mut stack: Vec<(RelPath, Vec<GitignoreRule>)> = vec![(root.clone(), root_rules)];
    let mut files = Vec::new();
    let max_walk = config.max_walk_files;
    let mut walk_truncated = false;
    while let Some((dir, mut rules)) = stack.pop() {
        if *cancel.borrow() {
            return Err(WalkError::Cancelled);
        }
        if files.len() >= max_walk {
            walk_truncated = true;
            break;
        }
        if !dir.is_root()
            && let Ok(nested_gi) = dir.join_str(".gitignore")
        {
            let nested_res = tokio::select! {
                biased;
                () = wait_cancelled(cancel) => return Err(WalkError::Cancelled),
                res = ws.read_bytes(nested_gi) => res,
            };
            if let Ok(bytes) = nested_res {
                let scope = dir.as_path().to_string_lossy();
                rules.extend(parse_gitignore_rules(&scope, &bytes));
            }
        }
        let entries = tokio::select! {
            biased;
            () = wait_cancelled(cancel) => return Err(WalkError::Cancelled),
            res = ws.list_dir(dir.clone()) => res.map_err(WalkError::Fs)?,
        };
        let mut child_dirs = Vec::new();
        for e in entries {
            if *cancel.borrow() {
                return Err(WalkError::Cancelled);
            }
            if config.is_segment_blocked(&e.name) {
                continue;
            }
            if config.exclude_symlinks_and_special && matches!(e.kind, DirEntryKind::Other) {
                continue;
            }
            let Ok(rel) = dir.join_str(&e.name) else {
                continue;
            };
            let rel_str = rel.as_path().to_string_lossy();
            let is_dir = e.is_dir();
            if is_ignored_entry(&e.name, &rel_str, is_dir, &rules) {
                continue;
            }
            if is_dir {
                child_dirs.push(rel);
            } else {
                if files.len() >= max_walk {
                    walk_truncated = true;
                    break;
                }
                files.push(rel);
            }
        }
        if walk_truncated {
            break;
        }
        for sub in child_dirs.into_iter().rev() {
            stack.push((sub, rules.clone()));
        }
    }
    files.sort_by(|a, b| a.as_path().cmp(b.as_path()));
    Ok((files, walk_truncated))
}

struct WorkspaceFileIndex {
    workspace: Arc<ConfinedRepoRoot>,
    config: Arc<ReadonlyToolConfig>,
    root_walk: tokio::sync::OnceCell<(Vec<RelPath>, bool)>,
}

impl WorkspaceFileIndex {
    fn new(workspace: Arc<ConfinedRepoRoot>, config: Arc<ReadonlyToolConfig>) -> Self {
        Self {
            workspace,
            config,
            root_walk: tokio::sync::OnceCell::new(),
        }
    }

    async fn walk_root_cached(
        &self,
        cancel: &mut tokio::sync::watch::Receiver<bool>,
    ) -> Result<&(Vec<RelPath>, bool), WalkError> {
        let mut cancel_clone = cancel.clone();
        self.root_walk
            .get_or_try_init(|| async move {
                walk_workspace_files(
                    &self.workspace,
                    &RelPath::root(),
                    &self.config,
                    &mut cancel_clone,
                )
                .await
            })
            .await
    }

    async fn list_files_under(
        &self,
        root: &RelPath,
        cancel: &mut tokio::sync::watch::Receiver<bool>,
    ) -> Result<(Vec<RelPath>, bool), WalkError> {
        if *cancel.borrow() {
            return Err(WalkError::Cancelled);
        }
        if !root.is_root() {
            let ws = Arc::clone(&self.workspace);
            let root_check = root.clone();
            let dir_check = tokio::select! {
                biased;
                () = wait_cancelled(cancel) => return Err(WalkError::Cancelled),
                res = tokio::task::spawn_blocking(move || ws.walk_confined(&root_check, false)) => {
                    res.map_err(|e| WalkError::Fs(format!("walk check failed: {e}")))?
                }
            };
            if let Err(err) = dir_check {
                return Err(WalkError::Fs(err));
            }
        }
        let (all_files, root_truncated) = self.walk_root_cached(cancel).await?;
        if root.is_root() {
            return Ok((all_files.clone(), *root_truncated));
        }
        if !*root_truncated {
            let prefix = root.as_path();
            let filtered = all_files
                .iter()
                .filter(|rel| rel.as_path().starts_with(prefix))
                .cloned()
                .collect();
            return Ok((filtered, false));
        }
        walk_workspace_files(&self.workspace, root, &self.config, cancel).await
    }
}

struct FindTool {
    index: Arc<WorkspaceFileIndex>,
    config: Arc<ReadonlyToolConfig>,
    decl: ToolDeclaration,
    ident: ToolIdentity,
}

impl FindTool {
    fn new(index: Arc<WorkspaceFileIndex>, config: Arc<ReadonlyToolConfig>) -> Self {
        let decl = ToolDeclaration {
            name: "find".to_owned(),
            description: "Recursively find workspace files matching an optional substring pattern and/or glob (e.g. '*.py' or 'src/**/*.rs'). Always use this instead of bash find.".to_owned(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Optional workspace-relative starting directory (default: '.')."
                    },
                    "pattern": {
                        "type": "string",
                        "description": "Optional case-sensitive substring matched against relative file paths."
                    },
                    "glob": {
                        "type": "string",
                        "description": "Optional glob pattern matched against relative paths (supports '*', '?', and '**')."
                    }
                }
            }),
            strict: Some(false),
        };
        let ident = make_identity(&decl, "sentrytower::find");
        Self {
            index,
            config,
            decl,
            ident,
        }
    }
}

impl Tool for FindTool {
    fn declaration(&self) -> &ToolDeclaration {
        &self.decl
    }

    fn identity(&self) -> &ToolIdentity {
        &self.ident
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::ReadFs
    }

    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Parallel
    }

    fn describe(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<ActionDescriptor, ToolDescribeError> {
        let path = optional_str_arg(arguments, "path", ".")?;
        let _pattern = optional_str_arg(arguments, "pattern", "")?;
        let _glob = optional_str_arg(arguments, "glob", "")?;
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::ReadFs,
            vec![path.to_owned()],
            arguments,
        ))
    }

    fn execute(
        &self,
        arguments: serde_json::Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        mut cancel: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let action = match self.describe(&arguments) {
            Ok(a) => a,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        if let Err(e) = gate.verify_permit(&permit, &action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }
        let index = Arc::clone(&self.index);
        let config = Arc::clone(&self.config);
        Box::pin(async move {
            let raw_root = optional_str_arg(&arguments, "path", ".").unwrap_or(".");
            let root = match RelPath::parse(raw_root) {
                Ok(p) => p,
                Err(e) => return ToolOutput::err(e),
            };
            if config.has_blocked_segment(&root) {
                return ToolOutput::err(format!(
                    "access to blocked path segment is refused: {root}"
                ));
            }
            let pattern = arguments
                .get("pattern")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let glob = arguments.get("glob").and_then(|v| v.as_str()).unwrap_or("");
            match index.list_files_under(&root, &mut cancel).await {
                Ok((files, walk_truncated)) => {
                    let matched: Vec<String> = files
                        .into_iter()
                        .map(|f| f.as_path().to_string_lossy().into_owned())
                        .filter(|f| pattern.is_empty() || f.contains(pattern))
                        .filter(|f| glob.is_empty() || path_glob_match(glob, f))
                        .collect();
                    let (mut out, trunc) =
                        truncate_utf8(&matched.join("\n"), config.max_output_bytes);
                    if walk_truncated && !trunc {
                        let sep = if out.is_empty() { "" } else { "\n" };
                        out.push_str(&format!(
                            "{sep}[walk truncated at {} files]",
                            config.max_walk_files
                        ));
                    }
                    ToolOutput::ok(out, trunc || walk_truncated)
                }
                Err(WalkError::Cancelled) => ToolOutput::err("cancelled"),
                Err(WalkError::Fs(e)) => ToolOutput::err(e),
            }
        })
    }
}

const DEFAULT_GREP_MAX_MATCHES: usize = 200;
const MAX_GREP_MAX_MATCHES: usize = 500;
const MAX_GREP_CONTEXT_LINES: usize = 5;

struct GrepTool {
    workspace: Arc<ConfinedRepoRoot>,
    index: Arc<WorkspaceFileIndex>,
    config: Arc<ReadonlyToolConfig>,
    decl: ToolDeclaration,
    ident: ToolIdentity,
}

impl GrepTool {
    fn new(
        workspace: Arc<ConfinedRepoRoot>,
        index: Arc<WorkspaceFileIndex>,
        config: Arc<ReadonlyToolConfig>,
    ) -> Self {
        let decl = ToolDeclaration {
            name: "grep".to_owned(),
            description: "Search text files (or a single file path) under the workspace for a literal substring or regex pattern, with optional glob filtering, context lines, and match limits. Always use this instead of bash grep or rg.".to_owned(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "pattern": {
                        "type": "string",
                        "description": "Text or regex pattern to search for."
                    },
                    "path": {
                        "type": "string",
                        "description": "Optional workspace-relative directory OR single file path to search (default: '.')."
                    },
                    "glob": {
                        "type": "string",
                        "description": "Optional glob pattern filtering relative paths (e.g. '*.rs' or 'src/**/*.py')."
                    },
                    "regex": {
                        "type": "boolean",
                        "description": "Set true to treat `pattern` as a regular expression; defaults to false (literal substring)."
                    },
                    "case_insensitive": {
                        "type": "boolean",
                        "description": "Set true for case-insensitive matching (default: false)."
                    },
                    "context_lines": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 5,
                        "description": "Optional number of surrounding lines before and after each match (0..=5, default: 0)."
                    },
                    "max_matches": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 500,
                        "description": "Optional maximum matching lines to return (1..=500, default: 200)."
                    }
                },
                "required": ["pattern"]
            }),
            strict: Some(false),
        };
        let ident = make_identity(&decl, "sentrytower::grep");
        Self {
            workspace,
            index,
            config,
            decl,
            ident,
        }
    }
}

impl Tool for GrepTool {
    fn declaration(&self) -> &ToolDeclaration {
        &self.decl
    }

    fn identity(&self) -> &ToolIdentity {
        &self.ident
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::ReadFs
    }

    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Parallel
    }

    fn describe(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<ActionDescriptor, ToolDescribeError> {
        let _pattern = require_str_arg(arguments, "pattern")?;
        let path = optional_str_arg(arguments, "path", ".")?;
        let _glob = optional_str_arg(arguments, "glob", "")?;
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::ReadFs,
            vec![path.to_owned()],
            arguments,
        ))
    }

    fn execute(
        &self,
        arguments: serde_json::Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        mut cancel: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let action = match self.describe(&arguments) {
            Ok(a) => a,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        if let Err(e) = gate.verify_permit(&permit, &action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }
        let ws = Arc::clone(&self.workspace);
        let index = Arc::clone(&self.index);
        let config = Arc::clone(&self.config);
        Box::pin(async move {
            let pattern = arguments["pattern"].as_str().unwrap_or("");
            if pattern.is_empty() {
                return ToolOutput::err("pattern must not be empty");
            }
            let glob = arguments.get("glob").and_then(|v| v.as_str()).unwrap_or("");
            let use_regex = arguments
                .get("regex")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let case_insensitive = arguments
                .get("case_insensitive")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let context_lines = arguments
                .get("context_lines")
                .and_then(|v| v.as_u64())
                .map(|n| usize::try_from(n).unwrap_or(MAX_GREP_CONTEXT_LINES))
                .unwrap_or(0)
                .min(MAX_GREP_CONTEXT_LINES);
            let max_matches = arguments
                .get("max_matches")
                .and_then(|v| v.as_u64())
                .map(|n| usize::try_from(n).unwrap_or(MAX_GREP_MAX_MATCHES))
                .unwrap_or(DEFAULT_GREP_MAX_MATCHES)
                .clamp(1, MAX_GREP_MAX_MATCHES);
            let compiled_re = if use_regex {
                let pat = if case_insensitive {
                    format!("(?i){pattern}")
                } else {
                    pattern.to_owned()
                };
                match regex::Regex::new(&pat) {
                    Ok(re) => Some(re),
                    Err(err) => return ToolOutput::err(format!("invalid regex: {err}")),
                }
            } else {
                None
            };
            let needle_lower = case_insensitive.then(|| pattern.to_lowercase());
            let raw_root = optional_str_arg(&arguments, "path", ".").unwrap_or(".");
            let root = match RelPath::parse(raw_root) {
                Ok(p) => p,
                Err(e) => return ToolOutput::err(e),
            };
            if config.has_blocked_segment(&root) {
                return ToolOutput::err(format!(
                    "access to blocked path segment is refused: {root}"
                ));
            }
            let (files, walk_truncated) = match index.list_files_under(&root, &mut cancel).await {
                Ok(res) => res,
                Err(WalkError::Cancelled) => return ToolOutput::err("cancelled"),
                Err(WalkError::Fs(walk_err)) => {
                    if !root.is_root() && ws.read_bytes(root.clone()).await.is_ok() {
                        (vec![root], false)
                    } else {
                        return ToolOutput::err(walk_err);
                    }
                }
            };
            let mut output_lines = Vec::new();
            let mut accumulated_bytes: usize = 0;
            let mut total_matches: usize = 0;
            let mut hit_byte_cap = false;
            let mut hit_match_cap = false;
            for file in files {
                if *cancel.borrow() {
                    return ToolOutput::err("cancelled");
                }
                if !glob.is_empty() {
                    let rel_str = file.as_path().to_string_lossy();
                    if !path_glob_match(glob, &rel_str) {
                        continue;
                    }
                }
                let read_res = tokio::select! {
                    biased;
                    () = wait_cancelled(&mut cancel) => return ToolOutput::err("cancelled"),
                    res = ws.read_bytes(file.clone()) => res,
                };
                let Ok(bytes) = read_res else {
                    continue;
                };
                if bytes.contains(&0) {
                    continue;
                }
                let text = String::from_utf8_lossy(&bytes);
                let lines: Vec<&str> = text.lines().collect();
                let mut matched_indices: Vec<usize> = Vec::new();
                for (idx, line) in lines.iter().enumerate() {
                    let is_match = match (&compiled_re, &needle_lower) {
                        (Some(re), _) => re.is_match(line),
                        (None, Some(lower)) => line.to_lowercase().contains(lower.as_str()),
                        (None, None) => line.contains(pattern),
                    };
                    if is_match {
                        matched_indices.push(idx);
                        total_matches += 1;
                        if total_matches >= max_matches {
                            hit_match_cap = true;
                            break;
                        }
                    }
                }
                if matched_indices.is_empty() {
                    continue;
                }

                let push_line = |formatted: String,
                                 out_lines: &mut Vec<String>,
                                 acc_bytes: &mut usize|
                 -> bool {
                    *acc_bytes = acc_bytes.saturating_add(formatted.len()).saturating_add(1);
                    out_lines.push(formatted);
                    *acc_bytes <= config.max_output_bytes
                };

                if context_lines == 0 {
                    for idx in matched_indices {
                        let line = lines[idx];
                        let formatted = match config.grep_format {
                            GrepFormat::Compact => format!("{file}:{}:{line}", idx + 1),
                            GrepFormat::FileLineText => format!("{file}:{}: {line}", idx + 1),
                        };
                        if !push_line(formatted, &mut output_lines, &mut accumulated_bytes) {
                            hit_byte_cap = true;
                            break;
                        }
                    }
                } else {
                    let max_idx = lines.len().saturating_sub(1);
                    let mut hunks: Vec<(usize, usize)> = Vec::new();
                    for &m in &matched_indices {
                        let lo = m.saturating_sub(context_lines);
                        let hi = m.saturating_add(context_lines).min(max_idx);
                        if let Some(last) = hunks.last_mut()
                            && lo <= last.1.saturating_add(1)
                        {
                            last.1 = last.1.max(hi);
                        } else {
                            hunks.push((lo, hi));
                        }
                    }
                    for (hunk_idx, (lo, hi)) in hunks.into_iter().enumerate() {
                        if hunk_idx > 0
                            && !push_line(
                                "--".to_owned(),
                                &mut output_lines,
                                &mut accumulated_bytes,
                            )
                        {
                            hit_byte_cap = true;
                            break;
                        }
                        for (idx, line) in lines.iter().enumerate().take(hi + 1).skip(lo) {
                            let is_hit = matched_indices.binary_search(&idx).is_ok();
                            let formatted = match (config.grep_format, is_hit) {
                                (GrepFormat::Compact, true) => {
                                    format!("{file}:{}:{line}", idx + 1)
                                }
                                (GrepFormat::Compact, false) => {
                                    format!("{file}-{}-{line}", idx + 1)
                                }
                                (GrepFormat::FileLineText, true) => {
                                    format!("{file}:{}: {line}", idx + 1)
                                }
                                (GrepFormat::FileLineText, false) => {
                                    format!("{file}-{}- {line}", idx + 1)
                                }
                            };
                            if !push_line(formatted, &mut output_lines, &mut accumulated_bytes) {
                                hit_byte_cap = true;
                                break;
                            }
                        }
                        if hit_byte_cap {
                            break;
                        }
                    }
                }
                if hit_byte_cap || hit_match_cap {
                    break;
                }
            }
            if total_matches == 0 && !use_regex && pattern_looks_like_regex(pattern) {
                return ToolOutput::ok(
                    "No literal matches found. Pattern contains regex syntax — retry with regex: true.".to_owned(),
                    false,
                );
            }
            let (mut out, byte_trunc) =
                truncate_utf8(&output_lines.join("\n"), config.max_output_bytes);
            if hit_byte_cap || byte_trunc {
                let sep = if out.is_empty() || out.ends_with('\n') {
                    ""
                } else {
                    "\n"
                };
                out.push_str(&format!(
                    "{sep}[matches truncated at {} bytes; narrow `path`, `glob`, or refine `pattern`]",
                    config.max_output_bytes
                ));
            } else if hit_match_cap {
                let sep = if out.is_empty() || out.ends_with('\n') {
                    ""
                } else {
                    "\n"
                };
                out.push_str(&format!(
                    "{sep}[matches truncated at {max_matches} matches; narrow `path`, `glob`, or increase `max_matches`]"
                ));
            }
            if walk_truncated && !byte_trunc && !hit_byte_cap && !hit_match_cap {
                let sep = if out.is_empty() { "" } else { "\n" };
                out.push_str(&format!(
                    "{sep}[walk truncated at {} files]",
                    config.max_walk_files
                ));
            }
            ToolOutput::ok(
                out,
                hit_byte_cap || hit_match_cap || byte_trunc || walk_truncated,
            )
        })
    }
}

/// Builds the four read-only repository tools (`read`, `grep`, `find`, `ls`) confined to
/// `workspace` under `config`.
#[must_use]
pub fn readonly_tools_with_config(
    workspace: Arc<ConfinedRepoRoot>,
    config: ReadonlyToolConfig,
) -> Vec<Arc<dyn Tool>> {
    let config = Arc::new(config);
    let index = Arc::new(WorkspaceFileIndex::new(
        Arc::clone(&workspace),
        Arc::clone(&config),
    ));
    vec![
        Arc::new(ReadTool::new(Arc::clone(&workspace), Arc::clone(&config))),
        Arc::new(GrepTool::new(
            Arc::clone(&workspace),
            Arc::clone(&index),
            Arc::clone(&config),
        )),
        Arc::new(FindTool::new(Arc::clone(&index), Arc::clone(&config))),
        Arc::new(LsTool::new(workspace, config)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_policy::policy::{Allowlist, ExecutionRole, PolicyCeiling, StaticPolicyGate};
    use serde_json::json;

    fn test_gate() -> Arc<dyn PolicyGate> {
        let ceiling = PolicyCeiling {
            role: ExecutionRole::Auditor,
            allowed_effects: vec![EffectClass::ReadFs],
            allowed_tools: Allowlist::Only(vec![
                "read".to_owned(),
                "ls".to_owned(),
                "find".to_owned(),
                "grep".to_owned(),
            ]),
            read_roots: Allowlist::Any,
            write_roots: Allowlist::deny_all(),
            max_spend: None,
            max_depth: 0,
        };
        Arc::new(StaticPolicyGate::new(ceiling, 1))
    }

    fn write_restricted_gate() -> Arc<dyn PolicyGate> {
        let ceiling = PolicyCeiling {
            role: ExecutionRole::Auditor,
            allowed_effects: vec![EffectClass::ReadFs],
            allowed_tools: Allowlist::Only(vec!["ls".to_owned()]),
            read_roots: Allowlist::Any,
            write_roots: Allowlist::deny_all(),
            max_spend: None,
            max_depth: 0,
        };
        Arc::new(StaticPolicyGate::new(ceiling, 1))
    }

    #[tokio::test]
    async fn read_ls_find_grep_respect_confinement_gitignore_and_permits() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let outside = tempfile::tempdir().expect("outside tempdir");
        let secret_outside = outside.path().join("secret.txt");
        fs::write(&secret_outside, "SECRET_OUTSIDE\n").unwrap();

        let repo = tmp.path();
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir_all(repo.join("ignored_dir")).unwrap();
        fs::write(repo.join(".gitignore"), "ignored_dir/\n*.log\n").unwrap();
        fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(repo.join("ignored_dir/skip.rs"), "fn skip() {}\n").unwrap();
        fs::write(repo.join("debug.log"), "noise\n").unwrap();
        fs::write(
            repo.join("src/lib.rs"),
            "pub fn alpha() {}\npub fn beta() {}\npub fn gamma() {}\n",
        )
        .unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&secret_outside, repo.join("escape_link.txt")).unwrap();
            std::os::unix::fs::symlink(outside.path(), repo.join("escape_dir")).unwrap();
        }

        let ws = Arc::new(ConfinedRepoRoot::open(repo).expect("open root"));
        let cfg = ReadonlyToolConfig::large_repo();
        let tools = readonly_tools_with_config(Arc::clone(&ws), cfg.clone());
        let gate = test_gate();
        let (_tx, cancel) = tokio::sync::watch::channel(false);

        let find_tool = |name: &str| {
            tools
                .iter()
                .find(|t| t.declaration().name == name)
                .unwrap()
                .clone()
        };

        let read_t = find_tool("read");
        let ls_t = find_tool("ls");
        let find_t = find_tool("find");
        let grep_t = find_tool("grep");

        // 1. Authorized read with offset/limit formats numbered lines.
        let read_args = json!({"path": "src/lib.rs", "offset": 2, "limit": 1});
        let action = read_t.describe(&read_args).unwrap();
        let permit = gate.authorize(&action).unwrap();
        let out = read_t
            .execute(read_args, permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(!out.is_error(), "{}", out.text());
        assert!(out.text().contains("    2│pub fn beta() {}"));
        assert!(out.text().contains("Use offset=3 to continue."));

        // 2. Traversal, absolute, NUL, backslash, .git, and symlink escapes fail closed
        //    at both the policy gate / execute layer and direct ConfinedRepoRoot checks.
        for bad_path in [
            "../outside.txt",
            "/etc/passwd",
            "src\0/lib.rs",
            "src\\lib.rs",
            ".git/HEAD",
            ".GIT/HEAD",
            #[cfg(unix)]
            "escape_link.txt",
            #[cfg(unix)]
            "escape_dir/secret.txt",
        ] {
            let direct_refused = match RelPath::parse(bad_path) {
                Err(_) => true,
                Ok(rel) => cfg.has_blocked_segment(&rel) || ws.read_bytes_sync(&rel).is_err(),
            };
            assert!(
                direct_refused,
                "expected ConfinedRepoRoot to refuse {bad_path:?}"
            );

            let args = json!({"path": bad_path});
            let act = read_t.describe(&args).unwrap();
            match gate.authorize(&act) {
                Err(_) => {}
                Ok(perm) => {
                    let res = read_t
                        .execute(args, perm, Arc::clone(&gate), cancel.clone())
                        .await;
                    assert!(res.is_error(), "expected {bad_path:?} to be refused");
                }
            }
        }

        // 3. Permit mismatch / denied tool fails synchronously.
        let restricted = write_restricted_gate();
        let ls_act = ls_t.describe(&json!({})).unwrap();
        let ls_perm = restricted.authorize(&ls_act).unwrap();
        let denied = read_t
            .execute(
                json!({"path": "src/lib.rs"}),
                ls_perm,
                restricted,
                cancel.clone(),
            )
            .await;
        assert!(denied.is_error());
        assert!(denied.text().contains("policy denied"));

        // 4. ls omits .git and symlinks.
        let ls_act = ls_t.describe(&json!({})).unwrap();
        let ls_perm = gate.authorize(&ls_act).unwrap();
        let ls_out = ls_t
            .execute(json!({}), ls_perm, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(!ls_out.is_error());
        assert!(ls_out.text().contains("src/"));
        assert!(!ls_out.text().lines().any(|l| l == ".git" || l == ".git/"));
        assert!(!ls_out.text().contains("escape_link"));

        // 5. find honors .gitignore and glob.
        let find_act = find_t.describe(&json!({"glob": "**/*.rs"})).unwrap();
        let find_perm = gate.authorize(&find_act).unwrap();
        let find_out = find_t
            .execute(
                json!({"glob": "**/*.rs"}),
                find_perm,
                Arc::clone(&gate),
                cancel.clone(),
            )
            .await;
        assert!(!find_out.is_error());
        assert_eq!(find_out.text().trim(), "src/lib.rs");

        // 6. grep matches literal and regex, and supports single file path.
        let grep_act = grep_t
            .describe(&json!({"pattern": "beta|gamma", "regex": true, "path": "src/lib.rs"}))
            .unwrap();
        let grep_perm = gate.authorize(&grep_act).unwrap();
        let grep_out = grep_t
            .execute(
                json!({"pattern": "beta|gamma", "regex": true, "path": "src/lib.rs"}),
                grep_perm,
                Arc::clone(&gate),
                cancel.clone(),
            )
            .await;
        assert!(!grep_out.is_error());
        assert!(grep_out.text().contains("src/lib.rs:2: pub fn beta() {}"));
        assert!(grep_out.text().contains("src/lib.rs:3: pub fn gamma() {}"));

        // 7. grep supports glob filtering, context_lines, max_matches, and cached walk index.
        fs::write(
            repo.join("src/extra.py"),
            "line1\nmatch_here_a\nline3\nline4\nline5\nmatch_here_b\nline7\n",
        )
        .unwrap();
        fs::write(repo.join("src/skip.txt"), "match_here_a\n").unwrap();

        // Build a fresh toolset so WorkspaceFileIndex caches the new files cleanly.
        let tools2 = readonly_tools_with_config(Arc::clone(&ws), cfg);
        let grep2 = tools2
            .iter()
            .find(|t| t.declaration().name == "grep")
            .unwrap()
            .clone();
        let find2 = tools2
            .iter()
            .find(|t| t.declaration().name == "find")
            .unwrap()
            .clone();

        let g_args = json!({
            "pattern": "match_here",
            "glob": "*.py",
            "context_lines": 1,
            "max_matches": 1
        });
        let g_act = grep2.describe(&g_args).unwrap();
        let g_perm = gate.authorize(&g_act).unwrap();
        let g_out = grep2
            .execute(g_args, g_perm, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(!g_out.is_error(), "{}", g_out.text());
        assert!(g_out.text().contains("src/extra.py-1- line1"));
        assert!(g_out.text().contains("src/extra.py:2: match_here_a"));
        assert!(g_out.text().contains("src/extra.py-3- line3"));
        assert!(!g_out.text().contains("skip.txt"));
        assert!(!g_out.text().contains("match_here_b"));
        assert!(g_out.text().contains("truncated at 1 matches"));

        // Cached index serves subtree find queries and ignores non-matching files.
        let f_args = json!({"path": "src", "glob": "*.py"});
        let f_act = find2.describe(&f_args).unwrap();
        let f_perm = gate.authorize(&f_act).unwrap();
        let f_out = find2
            .execute(f_args, f_perm, Arc::clone(&gate), cancel)
            .await;
        assert!(!f_out.is_error(), "{}", f_out.text());
        assert_eq!(f_out.text().trim(), "src/extra.py");
    }
}
