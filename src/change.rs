//! Change-scoped auditing: `--changes <json>` and `--changed <base[..head]>`.

use crate::agent::readonly_tools::{ConfinedRepoRoot, RelPath};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::LazyLock;

pub const MAX_FILES: usize = 5_000;
pub const MAX_RANGES: usize = 100_000;
pub const MAX_LINE: u64 = 10_000_000;
pub const MAX_CHANGE_FILE_BYTES: u64 = 64 << 20;

static REVISION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9A-Za-z][0-9A-Za-z._/~^@{}-]{0,199}$").expect("valid regex"));
static HUNK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@").expect("valid regex"));

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ChangeError(pub String);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeSet {
    pub files: BTreeMap<String, Vec<(u64, u64)>>,
    pub base: Option<String>,
    pub head: Option<String>,
}

impl ChangeSet {
    pub fn total_lines(&self) -> u64 {
        self.files
            .values()
            .flat_map(|ranges| ranges.iter())
            .map(|(start, end)| end.saturating_sub(*start).saturating_add(1))
            .sum()
    }

    pub fn overlaps(&self, path: &str, start: u64, end: u64) -> bool {
        self.overlaps_within(path, start, end, 0)
    }

    pub fn overlaps_within(&self, path: &str, start: u64, end: u64, margin: u64) -> bool {
        self.files.get(path).is_some_and(|ranges| {
            ranges.iter().any(|&(low, high)| {
                start <= high.saturating_add(margin) && low.saturating_sub(margin) <= end
            })
        })
    }

    /// Renders bounded numbered context excerpts (`±8` lines) around changed ranges,
    /// enforcing symlink confinement beneath `repo_root`.
    pub fn render_hunk_excerpts(
        &self,
        repo_root: &Path,
        max_files: usize,
        max_total_lines: usize,
        max_bytes: usize,
    ) -> Option<String> {
        const CONTEXT_LINES: u64 = 8;
        const MAX_EXCERPT_FILE_BYTES: usize = 1024 * 1024;
        let confined = ConfinedRepoRoot::open(repo_root).ok()?;
        let mut out = String::new();
        let mut emitted_lines = 0usize;
        let mut truncated = false;

        for (path, ranges) in self.files.iter().take(max_files) {
            let Ok(rel) = RelPath::parse(path) else {
                continue;
            };
            let Ok(bytes) = confined.read_bytes_confined(&rel) else {
                continue;
            };
            if bytes.is_empty() || bytes.len() > MAX_EXCERPT_FILE_BYTES || bytes.contains(&0) {
                continue;
            }
            let text = String::from_utf8_lossy(&bytes);
            let lines: Vec<&str> = text.lines().collect();
            if lines.is_empty() {
                continue;
            }
            let total = lines.len() as u64;
            let mut windows: Vec<(u64, u64)> = Vec::new();
            for &(s, e) in ranges {
                if s > total {
                    continue;
                }
                let lo = s.saturating_sub(CONTEXT_LINES).max(1);
                let hi = e.saturating_add(CONTEXT_LINES).min(total);
                if let Some(last) = windows.last_mut()
                    && lo <= last.1.saturating_add(1)
                {
                    last.1 = last.1.max(hi);
                } else {
                    windows.push((lo, hi));
                }
            }
            if windows.is_empty() {
                continue;
            }
            let header = format!("\nFile: {path}\n");
            if out.len().saturating_add(header.len()) > max_bytes {
                truncated = true;
                break;
            }
            out.push_str(&header);

            for (lo, hi) in windows {
                let hunk_header = format!("@@ lines {lo}-{hi} @@\n");
                if out.len().saturating_add(hunk_header.len()) > max_bytes {
                    truncated = true;
                    break;
                }
                out.push_str(&hunk_header);
                for ln in lo..=hi {
                    if emitted_lines >= max_total_lines {
                        truncated = true;
                        break;
                    }
                    let line_text = lines[(ln - 1) as usize];
                    let marker = if self.overlaps(path, ln, ln) {
                        '*'
                    } else {
                        ' '
                    };
                    let row = format!("{marker}{ln:>5}│{line_text}\n");
                    if out.len().saturating_add(row.len()) > max_bytes {
                        truncated = true;
                        break;
                    }
                    out.push_str(&row);
                    emitted_lines += 1;
                }
                if truncated {
                    break;
                }
            }
            if truncated {
                break;
            }
        }

        if out.is_empty() {
            return None;
        }
        if truncated {
            out.push_str(
                "\n[changed excerpts truncated; use `read` with offset/limit to inspect remaining changed ranges]\n",
            );
        }
        Some(out)
    }

    pub fn note(&self, limit: usize) -> String {
        let mut rows = Vec::new();
        for (path, ranges) in self.files.iter().take(limit) {
            let spans: Vec<String> = ranges
                .iter()
                .take(20)
                .map(|&(s, e)| {
                    if e > s {
                        format!("{s}-{e}")
                    } else {
                        s.to_string()
                    }
                })
                .collect();
            let suffix = if ranges.len() > 20 { " and more" } else { "" };
            rows.push(format!("- {path}: lines {}{suffix}", spans.join(", ")));
        }
        let more = if self.files.len() > limit {
            format!("\n- and {} more files", self.files.len() - limit)
        } else {
            String::new()
        };
        format!(
            "This audit covers a change to the repository. Start from the changed lines below; read the code around \
             them (callers, callees, configuration) as you need, and report only vulnerabilities that the changed \
             code creates or reaches.\n{}{more}",
            rows.join("\n")
        )
    }
}

fn clean_path(raw: &str) -> Result<String, ChangeError> {
    if raw.is_empty() || raw.len() > 1024 || raw.contains('\0') {
        return Err(ChangeError("each changed file needs a path".to_owned()));
    }
    let replaced = raw.replace('\\', "/");
    if replaced.starts_with('/') {
        return Err(ChangeError(format!(
            "the changed path {:?} leaves the repository",
            &raw[..raw.len().min(100)]
        )));
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(ChangeError(format!(
                "the changed path {:?} leaves the repository",
                &raw[..raw.len().min(100)]
            )));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(ChangeError("each changed file needs a path".to_owned()));
    }
    Ok(parts.join("/"))
}

fn merge_ranges(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(end);
            continue;
        }
        merged.push((start, end));
    }
    merged
}

pub fn from_document(document: &Value) -> Result<ChangeSet, ChangeError> {
    let Some(obj) = document.as_object() else {
        return Err(ChangeError(
            "the change must be an object with a list of files".to_owned(),
        ));
    };
    let Some(file_list) = obj.get("files").and_then(Value::as_array) else {
        return Err(ChangeError(
            "the change must be an object with a list of files".to_owned(),
        ));
    };
    if file_list.len() > MAX_FILES {
        return Err(ChangeError(format!(
            "the change has more than {MAX_FILES} files"
        )));
    }
    let mut files: BTreeMap<String, Vec<(u64, u64)>> = BTreeMap::new();
    for item in file_list {
        let Some(item_obj) = item.as_object() else {
            return Err(ChangeError(
                "each changed file must be an object".to_owned(),
            ));
        };
        let path_raw = item_obj
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| ChangeError("each changed file needs a path".to_owned()))?;
        let path = clean_path(path_raw)?;
        let lines_arr = item_obj
            .get("lines")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                ChangeError(
                    "the lines of a changed file must be a list of [start, end] pairs".to_owned(),
                )
            })?;
        let mut parsed = Vec::with_capacity(lines_arr.len());
        for pair in lines_arr {
            let Some(arr) = pair.as_array() else {
                return Err(ChangeError(
                    "each changed range must be [start, end] with 1 <= start <= end".to_owned(),
                ));
            };
            if arr.len() != 2 {
                return Err(ChangeError(
                    "each changed range must be [start, end] with 1 <= start <= end".to_owned(),
                ));
            }
            let start = arr[0].as_u64();
            let end = arr[1].as_u64();
            match (start, end) {
                (Some(s), Some(e)) if s >= 1 && s <= e && e <= MAX_LINE => parsed.push((s, e)),
                _ => {
                    return Err(ChangeError(
                        "each changed range must be [start, end] with 1 <= start <= end".to_owned(),
                    ));
                }
            }
        }
        if parsed.is_empty() {
            return Err(ChangeError(format!(
                "the changed file {:?} has no changed range",
                &path[..path.len().min(100)]
            )));
        }
        let entry = files.entry(path).or_default();
        entry.extend(parsed);
        *entry = merge_ranges(std::mem::take(entry));
    }
    let total_ranges: usize = files.values().map(Vec::len).sum();
    if total_ranges > MAX_RANGES {
        return Err(ChangeError(format!(
            "the change has more than {MAX_RANGES} line ranges"
        )));
    }
    let parse_rev = |key: &str| -> Result<Option<String>, ChangeError> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) if REVISION_RE.is_match(s) => Ok(Some(s.clone())),
            _ => Err(ChangeError(format!(
                "the {key} revision is not a revision name"
            ))),
        }
    };
    Ok(ChangeSet {
        files,
        base: parse_rev("base")?,
        head: parse_rev("head")?,
    })
}

pub fn load_changes(path: &Path) -> Result<ChangeSet, ChangeError> {
    let meta = std::fs::metadata(path)
        .map_err(|e| ChangeError(format!("the change file cannot be read: {e}")))?;
    if meta.len() > MAX_CHANGE_FILE_BYTES {
        return Err(ChangeError(
            "the change file is larger than 64 MiB".to_owned(),
        ));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| ChangeError(format!("the change file cannot be read: {e}")))?;
    let doc: Value = serde_json::from_str(&text)
        .map_err(|_| ChangeError("the change file is not JSON".to_owned()))?;
    from_document(&doc)
}

pub fn parse_unified_diff(text: &str) -> Result<BTreeMap<String, Vec<(u64, u64)>>, ChangeError> {
    let mut files: BTreeMap<String, Vec<(u64, u64)>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if let Some(target_raw) = line.strip_prefix("+++ ") {
            let target = target_raw.trim();
            if target == "/dev/null" {
                current = None;
            } else {
                let stripped = target.strip_prefix("b/").unwrap_or(target);
                current = Some(clean_path(stripped)?);
            }
        } else if line.starts_with("@@")
            && let Some(ref cur) = current
            && let Some(caps) = HUNK_RE.captures(line)
        {
            let start: u64 = caps[1].parse().unwrap_or(0);
            let count: u64 = caps
                .get(2)
                .and_then(|m| m.as_str().parse().ok())
                .unwrap_or(1);
            if start >= 1 && count > 0 {
                let end = start.saturating_add(count - 1).min(MAX_LINE);
                files.entry(cur.clone()).or_default().push((start, end));
            }
        }
    }
    let out = files
        .into_iter()
        .filter_map(|(path, ranges)| {
            let m = merge_ranges(ranges);
            (!m.is_empty()).then_some((path, m))
        })
        .collect();
    Ok(out)
}

pub fn git_changes(repository: &Path, revisions: &str) -> Result<ChangeSet, ChangeError> {
    let (base, head) = match revisions.split_once("..") {
        Some((b, h)) => (b, Some(h).filter(|s| !s.is_empty())),
        None => (revisions, None),
    };
    if base.is_empty() {
        return Err(ChangeError(
            "--changed needs a base revision: BASE or BASE..HEAD".to_owned(),
        ));
    }
    if !REVISION_RE.is_match(base) {
        return Err(ChangeError(format!(
            "{:?} is not a revision name",
            &base[..base.len().min(100)]
        )));
    }
    if let Some(h) = head
        && !REVISION_RE.is_match(h)
    {
        return Err(ChangeError(format!(
            "{:?} is not a revision name",
            &h[..h.len().min(100)]
        )));
    }
    let mut cmd = std::process::Command::new("git");
    cmd.arg("-C")
        .arg(repository)
        .args([
            "diff",
            "--unified=0",
            "--no-color",
            "--no-ext-diff",
            "--find-renames",
        ])
        .arg(base);
    if let Some(h) = head {
        cmd.arg(h);
    }
    cmd.arg("--");
    let output = cmd
        .output()
        .map_err(|e| ChangeError(format!("git diff did not run: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let first_line = stderr.lines().next().unwrap_or("git diff failed");
        return Err(ChangeError(format!(
            "git diff failed: {}",
            &first_line[..first_line.len().min(200)]
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let files = parse_unified_diff(&stdout)?;
    if files.len() > MAX_FILES {
        return Err(ChangeError(format!(
            "the change has more than {MAX_FILES} files"
        )));
    }
    Ok(ChangeSet {
        files,
        base: Some(base.to_owned()),
        head: head.map(str::to_owned),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    #[test]
    fn overlaps_within_and_render_hunk_excerpts_enforce_confinement() {
        let dir = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let outside_file = outside.path().join("secret.py");
        std::fs::write(&outside_file, "SECRET=1\n").unwrap();

        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/parser.py"),
            "def parse(x):\n    a = 1\n    b = 2\n    c = eval(x)\n    return c\n",
        )
        .unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside_file, dir.path().join("link.py")).unwrap();

        let doc = json!({
            "base": "a",
            "head": "b",
            "files": [
                { "path": "src/parser.py", "lines": [[2, 2]] },
                { "path": "link.py", "lines": [[1, 1]] }
            ]
        });
        let chg = from_document(&doc).unwrap();
        assert!(chg.overlaps("src/parser.py", 2, 2));
        assert!(!chg.overlaps("src/parser.py", 4, 4));
        assert!(chg.overlaps_within("src/parser.py", 4, 4, 2));
        assert!(!chg.overlaps_within("src/parser.py", 5, 5, 2));

        let note = chg.note(80);
        assert!(note.contains("- src/parser.py: lines 2"));

        let excerpts = chg
            .render_hunk_excerpts(dir.path(), 8, 50, 4096)
            .expect("render excerpts");
        assert!(excerpts.contains("File: src/parser.py"));
        assert!(excerpts.contains("*    2│    a = 1"));
        assert!(excerpts.contains("     4│    c = eval(x)"));
        assert!(!excerpts.contains("SECRET=1"));
        assert!(!excerpts.contains("File: link.py"));
    }
}
