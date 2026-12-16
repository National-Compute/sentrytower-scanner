//! Canonical finding identity (`sentrytowerFindingHash/v2`) and CWE normalization helpers.

use crate::inventory::function_blocks;
use crate::paths::detect_language;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

pub const IDENTITY_SCHEME: &str = "sentrytowerFindingHash/v2";
pub const UNIT_PARSE_MAX_BYTES: u64 = 3 * 1024 * 1024;

pub fn parse_cwe_number(label: &str) -> Option<u32> {
    let upper = label.trim().to_ascii_uppercase();
    let rest = upper.strip_prefix("CWE-")?;
    if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    rest.parse::<u32>().ok().filter(|&n| n > 0)
}

pub fn normalize_cwe(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_uppercase();
    let digits = trimmed
        .strip_prefix("CWE")
        .unwrap_or(&trimmed)
        .trim_start_matches(['-', '_', ' ']);
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let num: u32 = digits.parse().ok()?;
    (num > 0).then(|| format!("CWE-{num}"))
}

/// Resolves the CWE-1000 pillar (`CWE-<pillar>`) using a supplied lookup table.
pub fn cwe_family_from_table(cwes: &[String], table: &BTreeMap<u32, u32>) -> Option<String> {
    for label in cwes {
        if let Some(num) = parse_cwe_number(label)
            && let Some(&pillar) = table.get(&num)
        {
            return Some(format!("CWE-{pillar}"));
        }
    }
    None
}

/// Default open-core CWE family resolution: returns the first normalized `CWE-<num>` label.
pub fn cwe_family(cwes: &[String]) -> Option<String> {
    cwes.iter().find_map(|label| normalize_cwe(label))
}

pub fn clean_identity_path(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
            continue;
        }
        parts.push(seg);
    }
    parts.join("/")
}

/// Computes the 32-hex-char SHA-256 `sentrytowerFindingHash/v2` identity over
/// `[scheme, normalized_path, unit_or_empty, family_or_empty]`.
pub fn finding_identity(path: &str, unit: Option<&str>, family: Option<&str>) -> String {
    let arr = serde_json::json!([
        IDENTITY_SCHEME,
        clean_identity_path(path),
        unit.unwrap_or(""),
        family.unwrap_or(""),
    ]);
    let material = serde_json::to_string(&arr).unwrap_or_default();
    let digest = Sha256::digest(material.as_bytes());
    allen_types::text::hex_lower(&digest)[..32].to_owned()
}

/// Resolves the enclosing function/method symbol at 1-based `line` in `rel_path` under `root`.
pub fn enclosing_unit(root: &Path, rel_path: &str, line: u64) -> Option<String> {
    if line == 0 || rel_path.starts_with('/') || rel_path.contains("..") {
        return None;
    }
    let full = root.join(rel_path);
    let meta = std::fs::symlink_metadata(&full).ok()?;
    if !meta.is_file() || meta.len() > UNIT_PARSE_MAX_BYTES {
        return None;
    }
    let bytes = std::fs::read(&full).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let lang = detect_language(rel_path);
    let blocks = function_blocks(&text, lang);
    let mut best: Option<(u64, &str)> = None;
    for blk in &blocks {
        if blk.start <= line && line <= blk.end {
            let span = blk.end.saturating_sub(blk.start);
            if best.is_none_or(|(bspan, _)| span < bspan) {
                best = Some((span, &blk.name));
            }
        }
    }
    best.map(|(_, name)| name.to_owned())
}
