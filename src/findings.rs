//! Findings model, JSON extraction (`FindingsJsonCheck`), and `findings.json` (schema 2.1.0).

use crate::identity::{IDENTITY_SCHEME, cwe_family, finding_identity, normalize_cwe};
use allen_model::provider::CompletionResponse;
use allen_runtime::{AnswerCheckVerdict, FinalAnswerCheck};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
    Unknown,
}

impl Severity {
    pub const fn rank(self) -> u8 {
        match self {
            Self::Critical => 0,
            Self::High => 1,
            Self::Medium => 2,
            Self::Low => 3,
            Self::Info => 4,
            Self::Unknown => 5,
        }
    }

    pub fn from_name(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "critical" => Self::Critical,
            "high" => Self::High,
            "moderate" | "medium" => Self::Medium,
            "low" => Self::Low,
            "info" | "informational" | "negligible" => Self::Info,
            _ => Self::Unknown,
        }
    }
}

pub const SCHEMA_VERSION: &str = "2.1.0";
pub const SCHEMA_URL: &str = "https://raw.githubusercontent.com/National-Compute/sentrytower-scanner/main/schemas/findings-v2.schema.json";
pub const TOOL_NAME: &str = "SentryTower";
pub const FINGERPRINT_SCHEME: &str = "sentrytowerFindingHash/v1";
pub const CONDITIONS_LABEL: &str = "Exploit conditions";
pub const ENGINE_AGENT: &str = "single-agent";
pub const MAX_LOCATIONS: usize = 12;
pub const MAX_LINE: u64 = 10_000_000;

pub const VERIFIED: &str = "verified";
pub const UNVERIFIED: &str = "unverified";
pub const NOT_VERIFIED: &str = "none";
pub const NOT_RUN: &str = "not_run";
/// The reason `findings.json` gives for a finding this run did not verify.
pub const NOT_VERIFIED_REASON: &str = "this run did not verify the finding";

/// Verification status enum emitted on finding evidence records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VerificationStatus {
    Verified,
    Unverified,
    None,
    Unknown,
}

impl VerificationStatus {
    pub const ALL: [Self; 4] = [Self::Verified, Self::Unverified, Self::None, Self::Unknown];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Unverified => "unverified",
            Self::None => "none",
            Self::Unknown => "unknown",
        }
    }
}

pub const SEVERITIES: &[&str] = &["critical", "high", "medium", "low", "unknown"];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputLocation {
    pub path: String,
    pub start_line: u64,
    pub end_line: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl OutputLocation {
    pub fn record(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("path".to_owned(), Value::String(self.path.clone()));
        obj.insert("startLine".to_owned(), json!(self.start_line));
        obj.insert("endLine".to_owned(), json!(self.end_line));
        if let Some(ref note) = self.note
            && !note.is_empty()
        {
            obj.insert("note".to_owned(), Value::String(note.clone()));
        }
        Value::Object(obj)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OutputFinding {
    pub rank: usize,
    pub title: String,
    pub severity: String,
    pub cwe: Vec<String>,
    pub locations: Vec<OutputLocation>,
    pub evidence: String,
    pub exploit_conditions: String,
    pub engine: String,
    pub route: String,
    pub confidence: Option<f64>,
    pub verification_verdict: Option<String>,
    pub verification_votes: Option<Vec<String>>,
    pub tier: u8,
    pub verification_status: String,
    pub verification_reason: Option<String>,
    pub unit: Option<String>,
}

impl OutputFinding {
    pub fn id(&self) -> String {
        format!("ST-{:03}", self.rank)
    }

    pub fn primary_location(&self) -> Option<&OutputLocation> {
        self.locations.first()
    }

    pub fn explanation(&self) -> String {
        let base = self.evidence.trim();
        let cond = self.exploit_conditions.trim();
        if cond.is_empty() {
            base.to_owned()
        } else if base.is_empty() {
            format!("{CONDITIONS_LABEL}: {cond}")
        } else {
            format!("{base}\n\n{CONDITIONS_LABEL}: {cond}")
        }
    }

    pub fn fingerprint_v1(&self) -> String {
        let path = self
            .primary_location()
            .map(|l| l.path.as_str())
            .unwrap_or("");
        let first_cwe = self.cwe.first().map(String::as_str).unwrap_or("");
        let words: String = self
            .title
            .to_ascii_lowercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let material = format!("{path}|{first_cwe}|{words}");
        let digest = Sha256::digest(material.as_bytes());
        allen_types::text::hex_lower(&digest)[..32].to_owned()
    }

    pub fn identity_record_with(
        &self,
        resolve_family: &dyn Fn(&[String]) -> Option<String>,
    ) -> Value {
        let family = resolve_family(&self.cwe);
        let path = self
            .primary_location()
            .map(|l| l.path.as_str())
            .unwrap_or("");
        let value = finding_identity(path, self.unit.as_deref(), family.as_deref());
        json!({
            "scheme": IDENTITY_SCHEME,
            "value": value,
            "unit": self.unit,
            "family": family,
        })
    }

    pub fn identity_record(&self) -> Value {
        self.identity_record_with(&|cwes| cwe_family(cwes))
    }

    pub fn verification_label(&self) -> Option<String> {
        if self.verification_status != UNVERIFIED {
            return None;
        }
        match &self.verification_reason {
            Some(reason) if !reason.is_empty() => Some(format!("unverified: {reason}")),
            _ => Some("unverified".to_owned()),
        }
    }

    /// Maps an internal verification status to the normalized evidence verification
    /// status (`verified`, `unverified`, or `unknown`) and its reason.
    pub fn contract_verification(&self) -> (VerificationStatus, Option<&str>) {
        let given_reason = self
            .verification_reason
            .as_deref()
            .filter(|reason| !reason.is_empty());
        match self.verification_status.as_str() {
            VERIFIED => (VerificationStatus::Verified, None),
            UNVERIFIED => (VerificationStatus::Unverified, given_reason),
            NOT_RUN | NOT_VERIFIED => (
                VerificationStatus::Unverified,
                Some(given_reason.unwrap_or(NOT_VERIFIED_REASON)),
            ),
            _ => (VerificationStatus::Unknown, given_reason),
        }
    }

    pub fn evidence_record_with_status(
        &self,
        status: VerificationStatus,
        reason: Option<&str>,
    ) -> Value {
        let class = if status == VerificationStatus::Verified
            && self.verification_verdict.as_deref() == Some("exploitable")
        {
            "defective"
        } else {
            "suspected"
        };
        let mut ver = Map::new();
        ver.insert(
            "status".to_owned(),
            Value::String(status.as_str().to_owned()),
        );
        if let Some(ref verdict) = self.verification_verdict {
            let outcome = match verdict.as_str() {
                "exploitable" => "supports",
                "safe" => "refutes",
                _ => "inconclusive",
            };
            ver.insert("outcome".to_owned(), Value::String(outcome.to_owned()));
        }
        if let Some(score) = self.confidence {
            ver.insert("score".to_owned(), json!(score));
        }
        if let Some(reason) = reason.filter(|r| !r.is_empty()) {
            ver.insert("reason".to_owned(), Value::String(reason.to_owned()));
        }
        json!({
            "class": class,
            "verification": Value::Object(ver),
        })
    }

    pub fn evidence_record(&self) -> Value {
        let (mapped_status, reason) = self.contract_verification();
        self.evidence_record_with_status(mapped_status, reason)
    }

    pub fn record(&self, target: Option<&Value>, tool_version: &str) -> Value {
        self.record_with(target, tool_version, &|cwes| cwe_family(cwes))
    }

    pub fn record_with(
        &self,
        target: Option<&Value>,
        tool_version: &str,
        resolve_family: &dyn Fn(&[String]) -> Option<String>,
    ) -> Value {
        let mut obj = Map::new();
        obj.insert("id".to_owned(), Value::String(self.id()));
        obj.insert(
            "fingerprint".to_owned(),
            json!({
                "scheme": FINGERPRINT_SCHEME,
                "value": self.fingerprint_v1(),
            }),
        );
        obj.insert("kind".to_owned(), Value::String("code".to_owned()));
        obj.insert("title".to_owned(), Value::String(self.title.clone()));
        let expl = self.explanation();
        if !expl.is_empty() {
            obj.insert("description".to_owned(), Value::String(expl));
        }
        obj.insert(
            "severity".to_owned(),
            Value::String(normalize_severity(&self.severity).to_owned()),
        );
        obj.insert("evidence".to_owned(), self.evidence_record());
        obj.insert(
            "engine".to_owned(),
            json!({
                "name": TOOL_NAME,
                "version": tool_version,
                "mode": self.engine,
            }),
        );
        if let Some(first_cwe) = self.cwe.first() {
            obj.insert("ruleId".to_owned(), Value::String(first_cwe.clone()));
        }
        if let Some(t) = target {
            obj.insert("target".to_owned(), t.clone());
        }
        if let Some(first_loc) = self.primary_location() {
            obj.insert("location".to_owned(), first_loc.record());
        }
        if self.locations.len() > 1 {
            obj.insert(
                "relatedLocations".to_owned(),
                Value::Array(
                    self.locations[1..]
                        .iter()
                        .map(OutputLocation::record)
                        .collect(),
                ),
            );
        }
        obj.insert("cwe".to_owned(), json!(self.cwe));
        let mut props = Map::new();
        props.insert("rank".to_owned(), json!(self.rank));
        props.insert("route".to_owned(), Value::String(self.route.clone()));
        props.insert("tier".to_owned(), json!(self.tier));
        props.insert(
            "identity".to_owned(),
            self.identity_record_with(resolve_family),
        );
        if let Some(ref votes) = self.verification_votes {
            props.insert("votes".to_owned(), json!(votes));
        }
        obj.insert("properties".to_owned(), Value::Object(props));
        Value::Object(obj)
    }
}

pub fn normalize_severity(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => "critical",
        "high" => "high",
        "medium" | "moderate" => "medium",
        "low" => "low",
        _ => "unknown",
    }
}

pub fn severity_order(sev: &str) -> usize {
    match normalize_severity(sev) {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

pub fn severity_counts(findings: &[OutputFinding]) -> BTreeMap<&'static str, usize> {
    let mut counts: BTreeMap<&'static str, usize> =
        SEVERITIES.iter().map(|&s| (s, 0usize)).collect();
    for f in findings {
        let key = normalize_severity(&f.severity);
        *counts.entry(key).or_insert(0) += 1;
    }
    counts
}

pub fn at_or_above<'a>(findings: &'a [OutputFinding], threshold: &str) -> Vec<&'a OutputFinding> {
    let limit = Severity::from_name(threshold).rank();
    findings
        .iter()
        .filter(|f| {
            let sev = Severity::from_name(&f.severity);
            let effective = if sev == Severity::Unknown {
                Severity::Medium
            } else {
                sev
            };
            effective.rank() <= limit
        })
        .collect()
}

pub fn repository_target(run: &Value) -> Option<Value> {
    let name = run
        .get("repository")
        .and_then(|r| r.get("name"))
        .and_then(Value::as_str)?;
    if name.is_empty() {
        return None;
    }
    Some(json!({ "kind": "repository", "locator": name }))
}

pub fn findings_document(findings: &[OutputFinding], run: &Value, tool_version: &str) -> Value {
    findings_document_with(findings, run, tool_version, &|cwes| cwe_family(cwes))
}

pub fn findings_document_with(
    findings: &[OutputFinding],
    run: &Value,
    tool_version: &str,
    resolve_family: &dyn Fn(&[String]) -> Option<String>,
) -> Value {
    let repo = run.get("repository").and_then(Value::as_object);
    let mut run_part = Map::new();
    run_part.insert(
        "id".to_owned(),
        run.get("run_id").cloned().unwrap_or(Value::Null),
    );
    run_part.insert(
        "route".to_owned(),
        run.get("route").cloned().unwrap_or(Value::Null),
    );
    run_part.insert(
        "started_at".to_owned(),
        run.get("started_at").cloned().unwrap_or(Value::Null),
    );
    run_part.insert(
        "repository".to_owned(),
        repo.and_then(|r| r.get("name"))
            .cloned()
            .unwrap_or(Value::Null),
    );
    run_part.insert(
        "files_counted".to_owned(),
        repo.and_then(|r| r.get("files_counted"))
            .cloned()
            .unwrap_or(Value::Null),
    );
    if let Some(res) = run.get("result")
        && res.is_object()
    {
        run_part.insert("result".to_owned(), res.clone());
    }
    let target = repository_target(run);
    let counts = severity_counts(findings);
    let by_sev = json!({
        "critical": counts["critical"],
        "high": counts["high"],
        "medium": counts["medium"],
        "low": counts["low"],
        "unknown": counts["unknown"],
    });
    json!({
        "$schema": SCHEMA_URL,
        "schema_version": SCHEMA_VERSION,
        "tool": { "name": TOOL_NAME, "version": tool_version },
        "run": Value::Object(run_part),
        "summary": {
            "findings": findings.len(),
            "by_severity": by_sev,
        },
        "findings": findings.iter().map(|f| f.record_with(target.as_ref(), tool_version, resolve_family)).collect::<Vec<_>>(),
    })
}

/// Parses a `findings.json` contract array back into `OutputFinding`s (for `sentrytower last`).
pub fn from_findings_document(doc: &Value) -> Vec<OutputFinding> {
    let Some(items) = doc.get("findings").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let props = obj.get("properties").and_then(Value::as_object);
        let rank = props
            .and_then(|p| p.get("rank"))
            .and_then(Value::as_u64)
            .map(|r| r as usize)
            .unwrap_or(idx + 1);
        let mut locations = Vec::new();
        if let Some(loc) = obj.get("location").and_then(parse_contract_location) {
            locations.push(loc);
        }
        if let Some(rel) = obj.get("relatedLocations").and_then(Value::as_array) {
            for r in rel {
                if let Some(loc) = parse_contract_location(r) {
                    locations.push(loc);
                }
            }
        }
        let ver = obj
            .get("evidence")
            .and_then(|e| e.get("verification"))
            .and_then(Value::as_object);
        let status = match ver.and_then(|v| v.get("status")).and_then(Value::as_str) {
            Some("verified") => VERIFIED,
            Some("unverified" | "not_run") => UNVERIFIED,
            _ => NOT_VERIFIED,
        }
        .to_owned();
        let verdict = ver
            .and_then(|v| v.get("outcome"))
            .and_then(Value::as_str)
            .map(|o| match o {
                "supports" => "exploitable".to_owned(),
                "refutes" => "safe".to_owned(),
                _ => "unclear".to_owned(),
            });
        let confidence = ver.and_then(|v| v.get("score")).and_then(Value::as_f64);
        let reason = ver
            .and_then(|v| v.get("reason"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let cwe = obj
            .get("cwe")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let unit = props
            .and_then(|p| p.get("identity"))
            .and_then(|i| i.get("unit"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        out.push(OutputFinding {
            rank,
            title: obj
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("Finding")
                .to_owned(),
            severity: normalize_severity(
                obj.get("severity")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown"),
            )
            .to_owned(),
            cwe,
            locations,
            evidence: obj
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            exploit_conditions: String::new(),
            engine: obj
                .get("engine")
                .and_then(|e| e.get("mode"))
                .and_then(Value::as_str)
                .unwrap_or(ENGINE_AGENT)
                .to_owned(),
            route: props
                .and_then(|p| p.get("route"))
                .and_then(Value::as_str)
                .unwrap_or("agent")
                .to_owned(),
            confidence,
            verification_verdict: verdict,
            verification_votes: None,
            tier: props
                .and_then(|p| p.get("tier"))
                .and_then(Value::as_u64)
                .map(|t| if t == 2 { 2 } else { 1 })
                .unwrap_or(1),
            verification_status: status,
            verification_reason: reason,
            unit,
        });
    }
    out
}

fn parse_contract_location(val: &Value) -> Option<OutputLocation> {
    let obj = val.as_object()?;
    let path = obj.get("path")?.as_str()?;
    if path.is_empty() {
        return None;
    }
    let start = obj
        .get("startLine")
        .and_then(Value::as_u64)
        .filter(|n| (1..=MAX_LINE).contains(n))
        .unwrap_or(1);
    let end = obj
        .get("endLine")
        .and_then(Value::as_u64)
        .filter(|n| (1..=MAX_LINE).contains(n))
        .unwrap_or(start)
        .max(start);
    let note = obj
        .get("note")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Some(OutputLocation {
        path: path.to_owned(),
        start_line: start,
        end_line: end,
        note,
    })
}

/// Converts raw JSON items from an agent's `{"findings": [...]}` answer into `OutputFinding`s.
pub fn parse_agent_findings_array(
    doc: &Value,
    route: &str,
    engine: &str,
    repo_root_prefixes: &[String],
    start_rank: usize,
) -> Vec<OutputFinding> {
    let Some(items) = doc.get("findings").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let title_raw = obj
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Finding");
        let title: String = title_raw.chars().take(300).collect();
        let severity = normalize_severity(
            obj.get("severity")
                .and_then(Value::as_str)
                .unwrap_or("medium"),
        )
        .to_owned();
        let mut cwes = Vec::new();
        if let Some(arr) = obj.get("cwe").and_then(Value::as_array) {
            for c in arr {
                if let Some(s) = c.as_str()
                    && let Some(norm) = normalize_cwe(s)
                    && !cwes.contains(&norm)
                {
                    cwes.push(norm);
                }
            }
        } else if let Some(s) = obj.get("cwe").and_then(Value::as_str)
            && let Some(norm) = normalize_cwe(s)
        {
            cwes.push(norm);
        }
        let mut locations = Vec::new();
        if let Some(locs) = obj.get("locations").and_then(Value::as_array) {
            for loc in locs {
                if locations.len() >= MAX_LOCATIONS {
                    break;
                }
                let Some(lobj) = loc.as_object() else {
                    continue;
                };
                let Some(raw_path) = lobj.get("path").and_then(Value::as_str) else {
                    continue;
                };
                let cleaned = normalize_repo_path(raw_path, repo_root_prefixes);
                if cleaned.is_empty() {
                    continue;
                }
                let Some(ls) = lobj
                    .get("line_start")
                    .or_else(|| lobj.get("start_line"))
                    .and_then(Value::as_u64)
                else {
                    continue;
                };
                let le = lobj
                    .get("line_end")
                    .or_else(|| lobj.get("end_line"))
                    .and_then(Value::as_u64)
                    .unwrap_or(ls);
                if ls == 0 || le == 0 || ls > MAX_LINE || le > MAX_LINE {
                    continue;
                }
                let (s, e) = if ls <= le { (ls, le) } else { (le, ls) };
                let note = lobj
                    .get("note")
                    .and_then(Value::as_str)
                    .filter(|n| !n.trim().is_empty())
                    .map(|n| n.trim().to_owned());
                locations.push(OutputLocation {
                    path: cleaned,
                    start_line: s,
                    end_line: e,
                    note,
                });
            }
        }
        let evidence = obj
            .get("evidence")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let exploit_conditions = obj
            .get("exploit_conditions")
            .or_else(|| obj.get("trigger_conditions"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        out.push(OutputFinding {
            rank: start_rank + out.len(),
            title,
            severity,
            cwe: cwes,
            locations,
            evidence,
            exploit_conditions,
            engine: engine.to_owned(),
            route: route.to_owned(),
            confidence: None,
            verification_verdict: None,
            verification_votes: None,
            tier: 1,
            verification_status: NOT_VERIFIED.to_owned(),
            verification_reason: None,
            unit: None,
        });
    }
    out
}

pub fn normalize_repo_path(raw: &str, repo_prefixes: &[String]) -> String {
    let mut text = raw.trim().replace('\\', "/");
    let mut changed = true;
    while changed {
        changed = false;
        for prefix in ["/workspace/repo/", "workspace/repo/", "./", "a/", "b/"] {
            if let Some(rest) = text.strip_prefix(prefix)
                && !rest.is_empty()
            {
                text = rest.to_owned();
                changed = true;
            }
        }
        for prefix in repo_prefixes {
            if let Some(rest) = text.strip_prefix(prefix.as_str())
                && !rest.is_empty()
            {
                text = rest.to_owned();
                changed = true;
            }
        }
    }
    let trimmed = text.trim_start_matches('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return String::new();
        }
        parts.push(seg);
    }
    parts.join("/")
}

/// Extracted findings document and extraction method name.
#[derive(Clone, Debug, PartialEq)]
pub struct ExtractedFindings {
    pub document: Value,
    pub method: String,
}

fn fenced_block_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?s)```[A-Za-z]*[ \t]*\n(.*?)```").expect("fenced block regex is valid")
    })
}

fn normalize_candidate(value: Value, method: &str) -> Option<ExtractedFindings> {
    match value {
        Value::Object(ref obj) if obj.get("findings").is_some_and(Value::is_array) => {
            Some(ExtractedFindings {
                document: value,
                method: method.to_owned(),
            })
        }
        Value::Array(items) if items.iter().all(Value::is_object) => {
            let mut map = Map::new();
            map.insert("findings".to_owned(), Value::Array(items));
            Some(ExtractedFindings {
                document: Value::Object(map),
                method: format!("{method}-list"),
            })
        }
        _ => None,
    }
}

/// Extracts a JSON object containing `required_key` from raw model output (whole, fenced, or embedded).
pub fn extract_json_object_with_key(text: &str, required_key: &str) -> Result<Value, String> {
    let trimmed = text.trim();
    if let Ok(val) = serde_json::from_str::<Value>(trimmed)
        && val
            .as_object()
            .is_some_and(|o| o.contains_key(required_key))
    {
        return Ok(val);
    }
    let fenced: Vec<&str> = fenced_block_re()
        .captures_iter(text)
        .filter_map(|cap| cap.get(1).map(|m| m.as_str()))
        .collect();
    for block in fenced.into_iter().rev() {
        if let Ok(val) = serde_json::from_str::<Value>(block.trim())
            && val
                .as_object()
                .is_some_and(|o| o.contains_key(required_key))
        {
            return Ok(val);
        }
    }
    let mut embedded = Vec::new();
    for (byte_idx, ch) in text.char_indices() {
        if ch != '{' {
            continue;
        }
        let mut de = serde_json::Deserializer::from_str(&text[byte_idx..]).into_iter::<Value>();
        if let Some(Ok(val)) = de.next()
            && val
                .as_object()
                .is_some_and(|o| o.contains_key(required_key))
        {
            embedded.push(val);
        }
    }
    if let Some(last) = embedded.pop() {
        return Ok(last);
    }
    Err(format!(
        "model answer contains no JSON object with key {required_key:?}"
    ))
}

/// Extracts the findings JSON document from the model's final text answer.
pub fn extract_findings_document(text: &str) -> Result<ExtractedFindings, String> {
    let mut candidates: Vec<(&'static str, Value)> = Vec::new();

    if let Ok(val) = serde_json::from_str::<Value>(text.trim()) {
        candidates.push(("whole", val));
    }

    let fenced: Vec<&str> = fenced_block_re()
        .captures_iter(text)
        .filter_map(|cap| cap.get(1).map(|m| m.as_str()))
        .collect();
    for block in fenced.into_iter().rev() {
        if let Ok(val) = serde_json::from_str::<Value>(block.trim()) {
            candidates.push(("fenced", val));
        }
    }

    let mut embedded: Vec<Value> = Vec::new();
    for (byte_idx, ch) in text.char_indices() {
        if ch != '{' {
            continue;
        }
        let mut de = serde_json::Deserializer::from_str(&text[byte_idx..]).into_iter::<Value>();
        if let Some(Ok(val)) = de.next()
            && val
                .as_object()
                .and_then(|o| o.get("findings"))
                .is_some_and(Value::is_array)
        {
            embedded.push(val);
        }
    }
    for val in embedded.into_iter().rev() {
        candidates.push(("embedded", val));
    }

    for (method, val) in candidates {
        if let Some(found) = normalize_candidate(val, method) {
            return Ok(found);
        }
    }

    Err("the final answer of the agent has no findings JSON object".to_owned())
}

/// Triggers at most one bounded follow-up synthesis turn when the model stops
/// without emitting a valid findings JSON document.
pub struct FindingsJsonCheck {
    final_message: String,
    retried: AtomicBool,
}

impl FindingsJsonCheck {
    pub fn new(final_message: impl Into<String>) -> Self {
        Self {
            final_message: final_message.into(),
            retried: AtomicBool::new(false),
        }
    }
}

impl FinalAnswerCheck for FindingsJsonCheck {
    fn check(&self, last_response: &CompletionResponse) -> AnswerCheckVerdict {
        if extract_findings_document(&last_response.text()).is_ok() {
            return AnswerCheckVerdict::Complete;
        }
        if !self.retried.swap(true, Ordering::SeqCst) {
            AnswerCheckVerdict::RetryWithPrompt(self.final_message.clone())
        } else {
            AnswerCheckVerdict::Complete
        }
    }
}
