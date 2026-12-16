//! Deterministic repository file counter, filter, and audit router.

use crate::paths::{BUILD_FOLDERS, SKIP_DIRS, path_tags};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Instant;

pub const LARGE_REPO_FILES: usize = 1_000;
pub const RULE: &str = "size-route-v2";
pub const ROUTE_AGENT: &str = "agent";

const EXTRA_SKIPPED: &[&str] = &["_darcs", "CVS", ".jj", ".pijul", ".sl", "venv"];
const SKIPPED_TAGS: &[&str] = &["vendor", "generated", "build"];
const BUILD_FILES: &[&str] = &[
    "package.json",
    "build.gradle",
    "build.gradle.kts",
    "pom.xml",
    "Cargo.toml",
    "build.sbt",
    "setup.py",
    "pyproject.toml",
];
const BUILD_FILE_SUFFIXES: &[&str] = &[".csproj", ".fsproj", ".vbproj"];
const VENV_MARKER: &str = "pyvenv.cfg";
const MAX_SKIPPED_NAMES: usize = 50;

pub fn route_of(_files: usize, _threshold: usize) -> &'static str {
    ROUTE_AGENT
}

pub fn skipped_folder(name: &str, relative: &str, beside: &BTreeSet<String>) -> bool {
    if SKIP_DIRS.contains(&name) || EXTRA_SKIPPED.contains(&name) {
        return true;
    }
    let tags = path_tags(&format!("{relative}/_"));
    if SKIPPED_TAGS.iter().any(|t| tags.contains(t)) {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    BUILD_FOLDERS.contains(&lower.as_str())
        && beside.iter().any(|item| {
            BUILD_FILES.contains(&item.as_str())
                || BUILD_FILE_SUFFIXES.iter().any(|suf| item.ends_with(suf))
        })
}

#[derive(Clone, Debug)]
pub struct FileCount {
    pub files: usize,
    pub skipped_folders: usize,
    pub skipped_files: usize,
    pub skipped_names: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct FileList {
    pub files: Vec<String>,
    pub skipped: Vec<(String, usize)>,
    pub complete: bool,
}

#[derive(Clone, Debug)]
pub struct RouteDecision {
    pub route: String,
    pub files_counted: usize,
    pub counted_up_to: usize,
    pub threshold: usize,
    pub seconds: f64,
    pub skipped_folders: usize,
    pub skipped_files: usize,
    pub skipped_names: Vec<String>,
}

impl RouteDecision {
    pub fn record(&self) -> Value {
        json!({
            "rule": RULE,
            "route": self.route,
            "files_counted": self.files_counted,
            "counted_up_to": self.counted_up_to,
            "large_repo_files": self.threshold,
            "skipped": {
                "folders": self.skipped_folders,
                "files": self.skipped_files,
                "names": self.skipped_names,
            },
            "seconds": (self.seconds * 10_000.0).round() / 10_000.0,
        })
    }
}

fn files_below(folders: &[std::path::PathBuf], limit: usize) -> usize {
    let mut count = 0usize;
    let mut stack = folders.to_vec();
    let mut visits = limit.saturating_mul(10).max(100);
    while let Some(dir) = stack.pop() {
        if count >= limit || visits == 0 {
            break;
        }
        visits -= 1;
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                count += 1;
                if count >= limit {
                    return limit;
                }
            }
        }
    }
    count.min(limit)
}

pub fn count_files(root: &Path, limit: usize) -> FileCount {
    let mut count = 0usize;
    let mut skipped_dirs = Vec::new();
    let mut skipped_names = BTreeSet::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];

    while let Some((folder, relative)) = stack.pop() {
        if count >= limit {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&folder) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        let beside: BTreeSet<String> = entries
            .iter()
            .filter_map(|e| e.file_name().to_str().map(str::to_owned))
            .collect();
        if !relative.is_empty()
            && beside.contains(VENV_MARKER)
            && folder.join(VENV_MARKER).is_file()
        {
            skipped_dirs.push(folder);
            if let Some(name) = relative.rsplit('/').next() {
                skipped_names.insert(name.to_owned());
            }
            continue;
        }
        for entry in entries {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let rel = if relative.is_empty() {
                name.clone()
            } else {
                format!("{relative}/{name}")
            };
            if ft.is_dir() {
                if skipped_folder(&name, &rel, &beside) {
                    skipped_dirs.push(entry.path());
                    skipped_names.insert(name);
                } else {
                    stack.push((entry.path(), rel));
                }
            } else if ft.is_file() {
                count += 1;
                if count >= limit {
                    break;
                }
            }
        }
    }

    let skipped_files = files_below(&skipped_dirs, limit);
    FileCount {
        files: count,
        skipped_folders: skipped_dirs.len(),
        skipped_files,
        skipped_names: skipped_names.into_iter().take(MAX_SKIPPED_NAMES).collect(),
    }
}

pub fn list_files(root: &Path, limit: usize) -> FileList {
    let mut files = Vec::new();
    let mut skipped = Vec::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];

    while let Some((folder, relative)) = stack.pop() {
        if files.len() >= limit {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&folder) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        let beside: BTreeSet<String> = entries
            .iter()
            .filter_map(|e| e.file_name().to_str().map(str::to_owned))
            .collect();
        if !relative.is_empty()
            && beside.contains(VENV_MARKER)
            && folder.join(VENV_MARKER).is_file()
        {
            let cnt = files_below(&[folder], limit);
            skipped.push((relative, cnt));
            continue;
        }
        for entry in entries {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let rel = if relative.is_empty() {
                name.clone()
            } else {
                format!("{relative}/{name}")
            };
            if ft.is_dir() {
                if skipped_folder(&name, &rel, &beside) {
                    let cnt = files_below(&[entry.path()], limit);
                    skipped.push((rel, cnt));
                } else {
                    stack.push((entry.path(), rel));
                }
            } else if ft.is_file() {
                files.push(rel);
                if files.len() >= limit {
                    break;
                }
            }
        }
    }

    let complete = stack.is_empty() && files.len() < limit;
    files.sort();
    skipped.sort();
    FileList {
        files,
        skipped,
        complete,
    }
}

pub fn decide_with<F>(
    repository: &Path,
    threshold: usize,
    choose_route: F,
) -> Result<RouteDecision, String>
where
    F: FnOnce(usize, usize) -> String,
{
    if threshold == 0 {
        return Err("the threshold of the router must be positive".to_owned());
    }
    let started = Instant::now();
    let limit = threshold.saturating_add(1);
    let found = count_files(repository, limit);
    Ok(RouteDecision {
        route: choose_route(found.files, threshold),
        files_counted: found.files,
        counted_up_to: limit,
        threshold,
        seconds: started.elapsed().as_secs_f64(),
        skipped_folders: found.skipped_folders,
        skipped_files: found.skipped_files,
        skipped_names: found.skipped_names,
    })
}

pub fn decide(repository: &Path, threshold: usize) -> Result<RouteDecision, String> {
    decide_with(repository, threshold, |files, t| {
        route_of(files, t).to_owned()
    })
}
