//! Deterministic repository inventory: file census, multi-language enclosing unit
//! extraction (TS/JS, Python, Rust, Go, Java/Kotlin, C/C++, Hoon), and pluggable unit scoring.

use crate::change::ChangeSet;
use crate::coverage::ScopeSignalsSummary;
use crate::paths::{detect_language, excluded_reason, is_probably_binary_file, path_tags};
use crate::profile::{NeutralUnitScorer, UnitRiskScorer};
use crate::router::list_files;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::LazyLock;

pub const MAX_SCAN_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_FILES_INVENTORY: usize = 20_000;
pub const MAX_FUNCTION_LINES: u64 = 600;
pub const WINDOW_PAD: u64 = 15;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionBlock {
    pub name: String,
    pub start: u64,
    pub end: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignalHit {
    pub rule_id: String,
    pub kind: String,
    pub class: String,
    pub cwe: Option<String>,
    pub line: u64,
    pub weight: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CodeUnit {
    pub id: String,
    pub path: String,
    pub language: String,
    pub symbol: Option<String>,
    pub start: u64,
    pub end: u64,
    pub score: f64,
    pub signals: Vec<SignalHit>,
    pub tags: Vec<String>,
    pub excluded: Option<String>,
    pub in_change_scope: bool,
}

#[derive(Clone, Debug, Default)]
pub struct InventoryResult {
    pub files: BTreeMap<String, Option<String>>,
    pub units: Vec<CodeUnit>,
    pub signals_by_path: BTreeMap<String, Vec<SignalHit>>,
    pub units_changed: usize,
    pub units_context: usize,
}

static PY_DEF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([ \t]*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(").expect("valid regex")
});
static PY_CLASS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([ \t]*)class\s+([A-Za-z_][A-Za-z0-9_]*)").expect("valid regex")
});
static BRACE_FN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?:^\s*(?:export\s+)?(?:default\s+)?(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?",
        r"(?:function|fn|func|def)\s+(?:\([^)]*\)\s+)?([A-Za-z_$][A-Za-z0-9_$]*))",
        r"|(?:^\s*(?:public|private|protected|static|final|override|async|virtual|\s)+[A-Za-z0-9_<>\[\],\s]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*$)"
    ))
    .expect("valid regex")
});

static JS_TS_FN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?:^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:\s*[^=]+)?\s*=\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*(?::[^=]+)?=>|[A-Za-z_$][A-Za-z0-9_$]*\s*=>))",
        r"|(?:^\s*(?:(?:public|private|protected|readonly|static|override|async|get|set)\s+)*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>)?\s*\([^;]*\)\s*(?::\s*[^={;]+)?\{\s*$)"
    ))
    .expect("valid regex")
});

static HOON_ARM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([ \t]*)(?:\+\+|\+-|\+\$|\+\*)\s+([a-z][a-z0-9-]*)\b").expect("valid regex")
});
static C_FN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^[ \t]*(?:(?:static|inline|extern|const|unsigned|signed|volatile|register|struct|enum|union|virtual|constexpr|explicit|friend|typename|auto)\s+)*[A-Za-z_][A-Za-z0-9_:*&<>,\s]*?[\s*&]+([A-Za-z_][A-Za-z0-9_:~]*)\s*\([^;]*$",
    )
    .expect("valid regex")
});
static C_GNU_FN_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Za-z_][A-Za-z0-9_:~]*)\s*\([^;]*$").expect("valid regex"));

/// Extracts function/method/arm blocks for Python, Hoon, C/C++, JS/TS, and brace-delimited languages.
pub fn function_blocks(text: &str, lang: &str) -> Vec<FunctionBlock> {
    match lang {
        "python" => python_function_blocks(text),
        "hoon" => hoon_arm_blocks(text),
        "c" | "cpp" => c_cpp_function_blocks(text),
        "javascript" | "typescript" | "vue" | "svelte" => brace_function_blocks(text, true),
        _ => brace_function_blocks(text, false),
    }
}

fn hoon_arm_blocks(text: &str) -> Vec<FunctionBlock> {
    let lines: Vec<&str> = text.lines().collect();
    let mut blocks = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let Some(caps) = HOON_ARM_RE.captures(line) else {
            continue;
        };
        let indent = caps[1].len();
        let name = caps[2].to_owned();
        let start = (idx + 1) as u64;
        let mut end = start;
        for (j, next_line) in lines.iter().enumerate().skip(idx + 1) {
            let trimmed = next_line.trim();
            if trimmed.is_empty() || trimmed.starts_with("::") {
                continue;
            }
            let next_indent = next_line.len() - next_line.trim_start_matches([' ', '\t']).len();
            if next_indent <= indent
                && (trimmed.starts_with("++")
                    || trimmed.starts_with("+-")
                    || trimmed.starts_with("+$")
                    || trimmed.starts_with("+*")
                    || trimmed == "--")
            {
                break;
            }
            end = (j + 1) as u64;
            if end.saturating_sub(start) >= MAX_FUNCTION_LINES {
                break;
            }
        }
        blocks.push(FunctionBlock { name, start, end });
    }
    blocks
}

fn c_cpp_function_blocks(text: &str) -> Vec<FunctionBlock> {
    let lines: Vec<&str> = text.lines().collect();
    let mut blocks = Vec::new();
    let mut idx = 0usize;
    while idx < lines.len() {
        let line = lines[idx];
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
            || trimmed.ends_with(';')
        {
            idx += 1;
            continue;
        }
        let raw_name = if let Some(caps) = C_FN_RE.captures(line) {
            caps[1].to_owned()
        } else if idx > 0
            && !line.starts_with([' ', '\t'])
            && let Some(caps) = C_GNU_FN_NAME_RE.captures(line)
            && !lines[idx - 1].trim().is_empty()
            && !lines[idx - 1].trim().ends_with([';', '{', '}', ':'])
            && !lines[idx - 1].trim().starts_with('#')
            && !lines[idx - 1].trim().starts_with("//")
        {
            caps[1].to_owned()
        } else {
            idx += 1;
            continue;
        };
        let name = raw_name.rsplit("::").next().unwrap_or(&raw_name);
        if matches!(
            name,
            "if" | "for"
                | "while"
                | "switch"
                | "catch"
                | "return"
                | "sizeof"
                | "typeof"
                | "else"
                | "do"
                | "case"
                | "typedef"
                | "struct"
                | "enum"
                | "union"
                | "defined"
        ) {
            idx += 1;
            continue;
        }

        // Verify a `{` opens the function body before any top-level `;` within 8 lines.
        let mut open_line = None;
        let mut saw_semi = false;
        for (j, scan) in lines.iter().enumerate().skip(idx).take(8) {
            let s_trim = scan.trim();
            if s_trim.starts_with("//") {
                continue;
            }
            let code_part = s_trim.split("//").next().unwrap_or(s_trim);
            let semi_pos = code_part.find(';');
            let brace_pos = code_part.find('{');
            match (brace_pos, semi_pos) {
                (Some(bp), Some(sp)) if sp < bp => {
                    saw_semi = true;
                    break;
                }
                (Some(_), _) => {
                    open_line = Some(j);
                    break;
                }
                (None, Some(_)) => {
                    saw_semi = true;
                    break;
                }
                (None, None) => {}
            }
        }
        if saw_semi || open_line.is_none() {
            idx += 1;
            continue;
        }

        let start = (idx + 1) as u64;
        let mut depth: i32 = 0;
        let mut opened = false;
        let mut end = start;
        let mut end_idx = idx;
        for (j, scan) in lines.iter().enumerate().skip(idx) {
            let code_part = scan.split("//").next().unwrap_or(scan);
            for ch in code_part.chars() {
                if ch == '{' {
                    depth += 1;
                    opened = true;
                } else if ch == '}' {
                    depth -= 1;
                }
            }
            end = (j + 1) as u64;
            end_idx = j;
            if opened && depth <= 0 {
                break;
            }
        }
        if opened {
            blocks.push(FunctionBlock {
                name: name.to_owned(),
                start,
                end,
            });
            idx = end_idx + 1;
        } else {
            idx += 1;
        }
    }
    blocks
}

fn python_function_blocks(text: &str) -> Vec<FunctionBlock> {
    let lines: Vec<&str> = text.lines().collect();
    let mut blocks = Vec::new();
    let mut active_classes: Vec<(usize, String)> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
        active_classes.retain(|(ci, _)| *ci < indent);
        if let Some(caps) = PY_CLASS_RE.captures(line) {
            active_classes.push((indent, caps[2].to_owned()));
            continue;
        }
        if let Some(caps) = PY_DEF_RE.captures(line) {
            let fn_name = &caps[2];
            let qualified = if active_classes.is_empty() {
                fn_name.to_owned()
            } else {
                let prefix: Vec<&str> = active_classes.iter().map(|(_, c)| c.as_str()).collect();
                format!("{}.{fn_name}", prefix.join("."))
            };
            let start = (idx + 1) as u64;
            let mut end = start;
            for (j, next_line) in lines.iter().enumerate().skip(idx + 1) {
                let nt = next_line.trim();
                if nt.is_empty() || nt.starts_with('#') {
                    continue;
                }
                let next_indent = next_line.len() - next_line.trim_start_matches([' ', '\t']).len();
                if next_indent <= indent {
                    break;
                }
                end = (j + 1) as u64;
            }
            blocks.push(FunctionBlock {
                name: qualified,
                start,
                end,
            });
        }
    }
    blocks
}

fn brace_function_blocks(text: &str, include_js_ts: bool) -> Vec<FunctionBlock> {
    let lines: Vec<&str> = text.lines().collect();
    let mut blocks = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let matched_name = BRACE_FN_RE
            .captures(line)
            .and_then(|caps| caps.get(1).or_else(|| caps.get(2)).map(|m| m.as_str()))
            .or_else(|| {
                if include_js_ts {
                    JS_TS_FN_RE
                        .captures(line)
                        .and_then(|caps| caps.get(1).or_else(|| caps.get(2)).map(|m| m.as_str()))
                } else {
                    None
                }
            });
        let Some(name) = matched_name else {
            continue;
        };
        if matches!(
            name,
            "if" | "for" | "while" | "switch" | "catch" | "match" | "return" | "else" | "try"
        ) {
            continue;
        }
        let start = (idx + 1) as u64;
        let mut depth: i32 = 0;
        let mut opened = false;
        let mut end = start;
        for (j, scan) in lines.iter().enumerate().skip(idx) {
            for ch in scan.chars() {
                if ch == '{' {
                    depth += 1;
                    opened = true;
                } else if ch == '}' {
                    depth -= 1;
                }
            }
            end = (j + 1) as u64;
            if opened && depth <= 0 {
                break;
            }
            if !opened && j > idx + 5 {
                break;
            }
        }
        if opened {
            blocks.push(FunctionBlock {
                name: name.to_owned(),
                start,
                end,
            });
        }
    }
    blocks
}

/// Scans `repo_root` deterministically using the supplied [`UnitRiskScorer`]
/// and returns language-parsed code units and coverage metadata.
pub fn build_inventory_with_scorer(
    repo_root: &Path,
    max_units: usize,
    change: Option<&ChangeSet>,
    scorer: &dyn UnitRiskScorer,
) -> InventoryResult {
    let listing = list_files(repo_root, MAX_FILES_INVENTORY);
    let mut result = InventoryResult::default();
    let mut raw_units: Vec<CodeUnit> = Vec::new();

    for rel_path in &listing.files {
        let excl = excluded_reason(rel_path);
        result.files.insert(rel_path.clone(), excl.clone());
        let lang = detect_language(rel_path);
        if matches!(lang, "binary") {
            continue;
        }
        let full = repo_root.join(rel_path);
        let Ok(meta) = std::fs::symlink_metadata(&full) else {
            continue;
        };
        if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_SCAN_BYTES {
            continue;
        }
        if is_probably_binary_file(&full) {
            continue;
        }
        let Ok(bytes) = std::fs::read(&full) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let total_lines = text.lines().count().max(1) as u64;

        let mut file_signals = Vec::new();
        for (line_idx, line) in text.lines().enumerate() {
            let line_no = (line_idx + 1) as u64;
            file_signals.extend(scorer.extract_signals(line, line_no));
        }
        if !file_signals.is_empty() {
            result
                .signals_by_path
                .insert(rel_path.clone(), file_signals.clone());
        }

        let tags: Vec<String> = path_tags(rel_path).into_iter().map(str::to_owned).collect();
        let blocks = function_blocks(&text, lang);

        let mut file_units: Vec<CodeUnit> = Vec::new();
        if !blocks.is_empty() {
            for blk in &blocks {
                let end = blk.end.min(blk.start.saturating_add(MAX_FUNCTION_LINES));
                let unit_signals: Vec<SignalHit> = file_signals
                    .iter()
                    .filter(|s| s.line >= blk.start && s.line <= end)
                    .cloned()
                    .collect();
                let in_change = change.is_none_or(|c| c.overlaps(rel_path, blk.start, end));
                let score =
                    scorer.score_unit(rel_path, Some(&blk.name), &unit_signals, &tags, in_change);
                if unit_signals.is_empty() && excl.is_some() && !in_change {
                    continue;
                }
                file_units.push(CodeUnit {
                    id: String::new(),
                    path: rel_path.clone(),
                    language: lang.to_owned(),
                    symbol: Some(blk.name.clone()),
                    start: blk.start,
                    end,
                    score,
                    signals: unit_signals,
                    tags: tags.clone(),
                    excluded: excl.clone(),
                    in_change_scope: in_change,
                });
            }
        }

        if file_units.is_empty() && excl.is_none() {
            if !file_signals.is_empty() {
                const MAX_FALLBACK_WINDOWS: usize = 12;
                let mut windows: Vec<(u64, u64)> = Vec::new();
                for sig in &file_signals {
                    let s = sig.line.saturating_sub(WINDOW_PAD).max(1);
                    let e = (sig.line + WINDOW_PAD + 40).min(total_lines);
                    if let Some(last) = windows.last_mut()
                        && s <= last.1.saturating_add(WINDOW_PAD)
                    {
                        last.1 = last.1.max(e).min(last.0.saturating_add(MAX_FUNCTION_LINES));
                    } else if windows.len() < MAX_FALLBACK_WINDOWS {
                        windows.push((s, e));
                    }
                }
                for (start, end) in windows {
                    let unit_signals: Vec<SignalHit> = file_signals
                        .iter()
                        .filter(|s| s.line >= start && s.line <= end)
                        .cloned()
                        .collect();
                    let in_change = change.is_none_or(|c| c.overlaps(rel_path, start, end));
                    let score = scorer
                        .score_unit(rel_path, None, &unit_signals, &tags, in_change)
                        .max(0.2);
                    file_units.push(CodeUnit {
                        id: String::new(),
                        path: rel_path.clone(),
                        language: lang.to_owned(),
                        symbol: None,
                        start,
                        end,
                        score,
                        signals: unit_signals,
                        tags: tags.clone(),
                        excluded: excl.clone(),
                        in_change_scope: in_change,
                    });
                }
            } else {
                let (start, end) = (1, total_lines.min(MAX_FUNCTION_LINES));
                let in_change = change.is_none_or(|c| c.overlaps(rel_path, start, end));
                let score = scorer
                    .score_unit(rel_path, None, &file_signals, &tags, in_change)
                    .max(0.2);
                file_units.push(CodeUnit {
                    id: String::new(),
                    path: rel_path.clone(),
                    language: lang.to_owned(),
                    symbol: None,
                    start,
                    end,
                    score,
                    signals: file_signals,
                    tags,
                    excluded: excl,
                    in_change_scope: in_change,
                });
            }
        }

        raw_units.extend(file_units);
    }

    if let Some(chg) = change {
        let mut changed_symbols: Vec<String> = Vec::new();
        for u in &raw_units {
            if u.in_change_scope {
                result.units_changed += 1;
                if let Some(ref sym) = u.symbol {
                    let short = sym.rsplit('.').next().unwrap_or(sym);
                    if short.len() >= 3 {
                        changed_symbols.push(short.to_owned());
                    }
                }
            }
        }
        if !changed_symbols.is_empty() {
            for u in &mut raw_units {
                if u.in_change_scope || u.excluded.is_some() {
                    continue;
                }
                if let Ok(content) = std::fs::read_to_string(repo_root.join(&u.path)) {
                    let slice: String = content
                        .lines()
                        .skip(u.start.saturating_sub(1) as usize)
                        .take((u.end.saturating_sub(u.start) + 1) as usize)
                        .collect::<Vec<_>>()
                        .join("\n");
                    if changed_symbols
                        .iter()
                        .any(|sym| slice.contains(sym.as_str()))
                    {
                        u.in_change_scope = true;
                        result.units_context += 1;
                    }
                }
            }
        }
        let _ = chg;
    }

    scorer.apply_batch_ordering(&mut raw_units);

    raw_units.truncate(max_units);
    for (idx, u) in raw_units.iter_mut().enumerate() {
        u.id = format!("U{:04}", idx + 1);
    }
    result.units = raw_units;
    result
}

/// Scans `repo_root` deterministically using neutral open-core unit ordering.
pub fn build_inventory(
    repo_root: &Path,
    max_units: usize,
    change: Option<&ChangeSet>,
) -> InventoryResult {
    build_inventory_with_scorer(repo_root, max_units, change, &NeutralUnitScorer)
}

/// Computes deterministic `ScopeSignals` summary fields from repository inventory.
/// Sums weights of non-excluded candidate units (restricted to `in_change_scope` when `scoped`).
#[must_use]
pub fn summarize_scope_signals(
    files_counted: usize,
    units: &[CodeUnit],
    scoped: bool,
) -> ScopeSignalsSummary {
    let mut candidate_units = 0usize;
    let mut weighted_signal_sum_milli = 0u64;
    for u in units {
        if u.excluded.is_some() || (scoped && !u.in_change_scope) {
            continue;
        }
        candidate_units += 1;
        for sig in &u.signals {
            if sig.weight.is_finite() && sig.weight > 0.0 {
                let milli = (sig.weight * 1000.0).round() as u64;
                weighted_signal_sum_milli = weighted_signal_sum_milli.saturating_add(milli);
            }
        }
    }
    ScopeSignalsSummary {
        files_counted,
        candidate_units,
        weighted_signal_sum_milli,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit_with(weight: f64, excluded: Option<&str>, in_change_scope: bool) -> CodeUnit {
        CodeUnit {
            id: "U1".to_owned(),
            path: "src/app.py".to_owned(),
            language: "python".to_owned(),
            symbol: Some("f".to_owned()),
            start: 1,
            end: 5,
            score: weight,
            signals: vec![SignalHit {
                rule_id: "sink.exec".to_owned(),
                kind: "sink".to_owned(),
                class: "cmd".to_owned(),
                cwe: Some("CWE-78".to_owned()),
                line: 2,
                weight,
            }],
            tags: Vec::new(),
            excluded: excluded.map(ToOwned::to_owned),
            in_change_scope,
        }
    }

    #[test]
    fn summarize_scope_signals_filters_excluded_and_scope() {
        let units = vec![
            unit_with(1.25, None, true),
            unit_with(0.5, None, false),
            unit_with(3.0, Some("test"), true),
            unit_with(f64::NAN, None, true),
            unit_with(-2.0, None, true),
        ];
        assert_eq!(
            summarize_scope_signals(42, &units, false),
            ScopeSignalsSummary {
                files_counted: 42,
                candidate_units: 4,
                weighted_signal_sum_milli: 1750,
            }
        );
        assert_eq!(
            summarize_scope_signals(42, &units, true),
            ScopeSignalsSummary {
                files_counted: 42,
                candidate_units: 3,
                weighted_signal_sum_milli: 1250,
            }
        );
    }
}
