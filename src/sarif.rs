//! SARIF 2.1.0 output generator (`findings.sarif`), ready for GitHub code scanning.

use crate::config::PROJECT_URL;
use crate::findings::{FINGERPRINT_SCHEME, OutputFinding, normalize_severity, repository_target};
use crate::identity::IDENTITY_SCHEME;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

pub const DEFAULT_CATEGORY: &str = "sentrytower";
pub const SARIF_VERSION: &str = "2.1.0";
pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const UNCLASSIFIED_RULE: &str = "SENTRYTOWER-UNCLASSIFIED";

/// Characters to percent-encode in relative SARIF artifact URIs (keeping `/` intact).
const URI_PATH_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

pub fn cwe_name(identifier: &str) -> &'static str {
    match identifier {
        "CWE-20" => "Improper Input Validation",
        "CWE-22" => "Path Traversal",
        "CWE-23" => "Relative Path Traversal",
        "CWE-59" => "Link Following",
        "CWE-73" => "External Control of File Name or Path",
        "CWE-74" => "Injection",
        "CWE-77" => "Command Injection",
        "CWE-78" => "OS Command Injection",
        "CWE-79" => "Cross-site Scripting",
        "CWE-88" => "Argument Injection",
        "CWE-89" => "SQL Injection",
        "CWE-90" => "LDAP Injection",
        "CWE-94" => "Code Injection",
        "CWE-113" => "HTTP Response Splitting",
        "CWE-117" => "Log Injection",
        "CWE-119" => "Improper Restriction of Operations within the Bounds of a Memory Buffer",
        "CWE-120" => "Classic Buffer Overflow",
        "CWE-125" => "Out-of-bounds Read",
        "CWE-134" => "Use of Externally-Controlled Format String",
        "CWE-190" => "Integer Overflow or Wraparound",
        "CWE-200" => "Exposure of Sensitive Information",
        "CWE-209" => "Information Exposure Through an Error Message",
        "CWE-269" => "Improper Privilege Management",
        "CWE-276" => "Incorrect Default Permissions",
        "CWE-284" => "Improper Access Control",
        "CWE-285" => "Improper Authorization",
        "CWE-287" => "Improper Authentication",
        "CWE-295" => "Improper Certificate Validation",
        "CWE-306" => "Missing Authentication for Critical Function",
        "CWE-307" => "Improper Restriction of Excessive Authentication Attempts",
        "CWE-327" => "Use of a Broken or Risky Cryptographic Algorithm",
        "CWE-330" => "Use of Insufficiently Random Values",
        "CWE-338" => "Use of Cryptographically Weak PRNG",
        "CWE-345" => "Insufficient Verification of Data Authenticity",
        "CWE-346" => "Origin Validation Error",
        "CWE-347" => "Improper Verification of Cryptographic Signature",
        "CWE-352" => "Cross-Site Request Forgery",
        "CWE-362" => "Race Condition",
        "CWE-367" => "Time-of-check Time-of-use Race Condition",
        "CWE-377" => "Insecure Temporary File",
        "CWE-384" => "Session Fixation",
        "CWE-400" => "Uncontrolled Resource Consumption",
        "CWE-401" => "Missing Release of Memory after Effective Lifetime",
        "CWE-415" => "Double Free",
        "CWE-416" => "Use After Free",
        "CWE-434" => "Unrestricted Upload of File with Dangerous Type",
        "CWE-476" => "NULL Pointer Dereference",
        "CWE-489" => "Active Debug Code",
        "CWE-502" => "Deserialization of Untrusted Data",
        "CWE-532" => "Insertion of Sensitive Information into Log File",
        "CWE-601" => "Open Redirect",
        "CWE-611" => "XML External Entity Reference",
        "CWE-617" => "Reachable Assertion",
        "CWE-639" => "Authorization Bypass Through User-Controlled Key",
        "CWE-643" => "XPath Injection",
        "CWE-668" => "Exposure of Resource to Wrong Sphere",
        "CWE-674" => "Uncontrolled Recursion",
        "CWE-732" => "Incorrect Permission Assignment for Critical Resource",
        "CWE-770" => "Allocation of Resources Without Limits or Throttling",
        "CWE-787" => "Out-of-bounds Write",
        "CWE-798" => "Use of Hard-coded Credentials",
        "CWE-835" => "Infinite Loop",
        "CWE-862" => "Missing Authorization",
        "CWE-863" => "Incorrect Authorization",
        "CWE-915" => {
            "Improperly Controlled Modification of Dynamically-Determined Object Attributes"
        }
        "CWE-918" => "Server-Side Request Forgery",
        "CWE-942" => "Permissive Cross-domain Policy with Untrusted Domains",
        "CWE-943" => "Improper Neutralization of Special Elements in Data Query Logic",
        "CWE-1004" => "Sensitive Cookie Without HttpOnly Flag",
        "CWE-1321" => "Prototype Pollution",
        "CWE-1333" => "Inefficient Regular Expression Complexity",
        "CWE-1336" => "Server-Side Template Injection",
        _ => "",
    }
}

/// Escapes square brackets and backslashes before brackets/backslashes per SARIF 2.1.0 §3.11.6.
pub fn escape_sarif_message(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        match ch {
            '[' | ']' => {
                out.push('\\');
                out.push(ch);
            }
            '\\' => {
                let next = chars.get(idx + 1).copied();
                if matches!(next, Some('[' | ']' | '\\')) {
                    out.push('\\');
                }
                out.push('\\');
            }
            _ => out.push(ch),
        }
    }
    out
}

pub fn normalize_prefix(prefix: &str) -> Result<String, String> {
    let replaced = prefix.trim().replace('\\', "/");
    if replaced.is_empty() || replaced == "." {
        return Ok(String::new());
    }
    if replaced.starts_with('/') || replaced.contains('\0') {
        return Err(
            "the SARIF path prefix must be a folder in the repository (a relative path)".to_owned(),
        );
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(
                "the SARIF path prefix must be a folder in the repository (a relative path)"
                    .to_owned(),
            );
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        Ok(String::new())
    } else {
        Ok(format!("{}/", parts.join("/")))
    }
}

pub fn repository_path(path: &str, prefix: &str) -> Option<String> {
    let text = path.trim().replace('\\', "/");
    if text.is_empty() || text.starts_with('/') || text.contains('\0') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in text.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!("{prefix}{}", parts.join("/")))
}

fn security_severity_score(sev: &str) -> f64 {
    match normalize_severity(sev) {
        "critical" => 9.5,
        "high" => 8.0,
        "medium" => 5.5,
        "low" => 3.0,
        _ => 5.5,
    }
}

fn sarif_level(sev: &str) -> &'static str {
    match normalize_severity(sev) {
        "critical" | "high" => "error",
        "low" => "note",
        _ => "warning",
    }
}

fn rule_id_of(finding: &OutputFinding) -> &str {
    finding
        .cwe
        .first()
        .map(String::as_str)
        .unwrap_or(UNCLASSIFIED_RULE)
}

fn build_rule(identifier: &str, findings: &[&OutputFinding]) -> Value {
    let worst = findings
        .iter()
        .map(|f| security_severity_score(&f.severity))
        .fold(5.5_f64, f64::max);
    let level = if worst >= 7.0 {
        "error"
    } else if worst >= 4.0 {
        "warning"
    } else {
        "note"
    };
    let (name_str, tags, help_uri) = if identifier == UNCLASSIFIED_RULE {
        (
            "Unclassified vulnerability".to_owned(),
            vec!["security".to_owned()],
            format!("{PROJECT_URL}/blob/main/docs/output-format.md"),
        )
    } else {
        let number = identifier.split_once('-').map(|(_, n)| n).unwrap_or("0");
        let looked = cwe_name(identifier);
        let name = if looked.is_empty() {
            identifier.to_owned()
        } else {
            looked.to_owned()
        };
        (
            name,
            vec!["security".to_owned(), format!("external/cwe/cwe-{number}")],
            format!("https://cwe.mitre.org/data/definitions/{number}.html"),
        )
    };
    let pascal: String = name_str
        .replace('-', " ")
        .split_whitespace()
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect();
    let rule_name = if pascal.is_empty() {
        identifier.to_owned()
    } else {
        pascal
    };
    let full_desc = if identifier == UNCLASSIFIED_RULE {
        name_str.clone()
    } else {
        format!("{name_str} ({identifier})")
    };
    json!({
        "id": identifier,
        "name": rule_name,
        "shortDescription": { "text": name_str },
        "fullDescription": { "text": full_desc },
        "helpUri": help_uri,
        "help": { "text": format!("{name_str}. See {help_uri}.") },
        "defaultConfiguration": { "level": level },
        "properties": {
            "tags": tags,
            "security-severity": format!("{worst:.1}"),
            "precision": "medium",
            "problem.severity": if worst >= 7.0 { "error" } else { "warning" },
        }
    })
}

fn encode_uri(path: &str) -> String {
    utf8_percent_encode(path, URI_PATH_ENCODE_SET).to_string()
}

pub fn sarif_document(
    findings: &[OutputFinding],
    run: &Value,
    tool_version: &str,
    category: &str,
    path_prefix: &str,
) -> Result<Value, String> {
    sarif_document_with(
        findings,
        run,
        tool_version,
        category,
        path_prefix,
        &|cwes| crate::identity::cwe_family(cwes),
    )
}

pub fn sarif_document_with(
    findings: &[OutputFinding],
    run: &Value,
    tool_version: &str,
    category: &str,
    path_prefix: &str,
    resolve_family: &dyn Fn(&[String]) -> Option<String>,
) -> Result<Value, String> {
    let prefix = normalize_prefix(path_prefix)?;
    let cat_clean = category.trim().trim_matches('/');
    let automation_id = format!(
        "{}/",
        if cat_clean.is_empty() {
            DEFAULT_CATEGORY
        } else {
            cat_clean
        }
    );
    let target = repository_target(run);

    let mut located: Vec<(&OutputFinding, String)> = Vec::new();
    for f in findings {
        if let Some(first) = f.primary_location()
            && let Some(rel) = repository_path(&first.path, &prefix)
        {
            located.push((f, rel));
        }
    }

    let mut rule_order: Vec<String> = Vec::new();
    let mut rule_groups: BTreeMap<String, Vec<&OutputFinding>> = BTreeMap::new();
    for (f, _) in &located {
        let rid = rule_id_of(f).to_owned();
        if !rule_groups.contains_key(&rid) {
            rule_order.push(rid.clone());
        }
        rule_groups.entry(rid).or_default().push(*f);
    }

    let rules: Vec<Value> = rule_order
        .iter()
        .map(|rid| build_rule(rid, &rule_groups[rid]))
        .collect();
    let rule_index: BTreeMap<&str, usize> = rule_order
        .iter()
        .enumerate()
        .map(|(i, rid)| (rid.as_str(), i))
        .collect();

    let mut results = Vec::with_capacity(located.len());
    for (f, primary_path) in &located {
        let rid = rule_id_of(f);
        let ridx = rule_index[rid];
        let first = f.primary_location().expect("located finding has primary");
        let expl = f.explanation();
        let message_raw = if expl.is_empty() {
            f.title.clone()
        } else {
            format!("{}\n\n{expl}", f.title)
        };

        let mut related_locs = Vec::new();
        for (rel_idx, loc) in f.locations.iter().skip(1).enumerate() {
            if let Some(rp) = repository_path(&loc.path, &prefix) {
                let mut rel_obj = Map::new();
                rel_obj.insert("id".to_owned(), json!(rel_idx + 1));
                rel_obj.insert(
                    "physicalLocation".to_owned(),
                    json!({
                        "artifactLocation": { "uri": encode_uri(&rp), "uriBaseId": "%SRCROOT%" },
                        "region": { "startLine": loc.start_line, "endLine": loc.end_line },
                    }),
                );
                if let Some(ref note) = loc.note
                    && !note.is_empty()
                {
                    rel_obj.insert(
                        "message".to_owned(),
                        json!({ "text": escape_sarif_message(note) }),
                    );
                }
                related_locs.push(Value::Object(rel_obj));
            }
        }

        let ident = f.identity_record_with(resolve_family);
        let mut partial_fps = Map::new();
        partial_fps.insert(
            FINGERPRINT_SCHEME.to_owned(),
            Value::String(f.fingerprint_v1()),
        );
        if let Some(v2_val) = ident.get("value").and_then(Value::as_str) {
            partial_fps.insert(IDENTITY_SCHEME.to_owned(), Value::String(v2_val.to_owned()));
        }

        let sev = normalize_severity(&f.severity);
        let mut props = Map::new();
        props.insert("id".to_owned(), Value::String(f.id()));
        props.insert("severity".to_owned(), Value::String(sev.to_owned()));
        props.insert(
            "security-severity".to_owned(),
            Value::String(format!("{:.1}", security_severity_score(sev))),
        );
        props.insert("cwe".to_owned(), json!(f.cwe));
        props.insert("engine".to_owned(), Value::String(f.engine.clone()));
        let (mapped_status, mapped_reason) = f.contract_verification();
        props.insert(
            "verification".to_owned(),
            Value::String(mapped_status.as_str().to_owned()),
        );
        if let Some(reason) = f.verification_reason.as_deref().or(mapped_reason)
            && !reason.is_empty()
        {
            props.insert(
                "verificationReason".to_owned(),
                Value::String(reason.to_owned()),
            );
        }
        if let Some(conf) = f.confidence {
            props.insert("confidence".to_owned(), json!(conf));
        }
        props.insert("rank".to_owned(), json!(f.rank));
        props.insert("route".to_owned(), Value::String(f.route.clone()));
        props.insert("tier".to_owned(), json!(f.tier));
        props.insert(
            "nationalcompute/finding".to_owned(),
            f.record_with(target.as_ref(), tool_version, resolve_family),
        );

        let mut res_obj = Map::new();
        res_obj.insert("ruleId".to_owned(), Value::String(rid.to_owned()));
        res_obj.insert("ruleIndex".to_owned(), json!(ridx));
        res_obj.insert(
            "level".to_owned(),
            Value::String(sarif_level(sev).to_owned()),
        );
        res_obj.insert(
            "message".to_owned(),
            json!({ "text": escape_sarif_message(&message_raw) }),
        );
        res_obj.insert(
            "locations".to_owned(),
            json!([{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": encode_uri(primary_path),
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": {
                        "startLine": first.start_line,
                        "endLine": first.end_line,
                    }
                }
            }]),
        );
        if !related_locs.is_empty() {
            res_obj.insert("relatedLocations".to_owned(), Value::Array(related_locs));
        }
        res_obj.insert("partialFingerprints".to_owned(), Value::Object(partial_fps));
        res_obj.insert("properties".to_owned(), Value::Object(props));
        results.push(Value::Object(res_obj));
    }

    let files_counted = run
        .get("repository")
        .and_then(|r| r.get("files_counted"))
        .cloned()
        .unwrap_or(Value::Null);
    let models = run.get("models").cloned().unwrap_or_else(|| json!({}));

    Ok(json!({
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SentryTower",
                    "semanticVersion": tool_version,
                    "version": tool_version,
                    "informationUri": PROJECT_URL,
                    "rules": rules,
                }
            },
            "automationDetails": { "id": automation_id },
            "originalUriBaseIds": {
                "%SRCROOT%": {
                    "description": { "text": "The root of the audited repository." }
                }
            },
            "results": results,
            "properties": {
                "route": run.get("route").cloned().unwrap_or(Value::Null),
                "filesCounted": files_counted,
                "findingsWithoutLocation": findings.len().saturating_sub(located.len()),
                "models": models,
            }
        }]
    }))
}

#[cfg(test)]
mod tests {
    use super::{escape_sarif_message, normalize_prefix, repository_path, sarif_document};
    use crate::audit::{AuditRequest, EXIT_USAGE, OutputFormat, run_audit};
    use crate::config::Config;
    use serde_json::json;
    use tempfile::TempDir;

    #[test]
    fn normalize_prefix_and_repository_path_reject_unsafe_paths() {
        assert_eq!(normalize_prefix(""), Ok(String::new()));
        assert_eq!(normalize_prefix("."), Ok(String::new()));
        assert_eq!(
            normalize_prefix("pkg/sub\\dir"),
            Ok("pkg/sub/dir/".to_owned())
        );
        for bad in ["/abs", "../escape", "a/../b", "sub\0dir", "\0"] {
            assert!(
                normalize_prefix(bad).is_err(),
                "expected Err for prefix {bad:?}"
            );
            assert!(
                sarif_document(&[], &json!({}), "1.0.1", "sentrytower", bad).is_err(),
                "expected sarif_document Err for prefix {bad:?}"
            );
        }
        for bad in ["", "/etc/passwd", "../a", "a/../../b", "a\0b"] {
            assert!(
                repository_path(bad, "").is_none(),
                "expected None for path {bad:?}"
            );
        }
        assert_eq!(
            repository_path("src/app.rs", "pkg/"),
            Some("pkg/src/app.rs".to_owned())
        );
        assert_eq!(escape_sarif_message("a[0]\\[1]"), "a\\[0\\]\\\\\\[1\\]");
    }

    #[tokio::test]
    async fn run_audit_rejects_invalid_sarif_prefix_during_preflight() {
        let repo = TempDir::new().unwrap();
        std::fs::write(repo.path().join("app.rs"), "fn main() {}\n").unwrap();
        let out = TempDir::new().unwrap();
        let mut config = Config::default();
        config.provider.require_api_key = true;
        config.provider.api_key_env = vec!["SENTRYTOWER_TEST_UNSET_KEY".to_owned()];

        for bad in ["sub\0dir", "../escape", "/abs"] {
            let req = AuditRequest {
                repository: repo.path().to_path_buf(),
                out_dir: out.path().to_path_buf(),
                formats: vec![OutputFormat::Sarif],
                sarif_category: "sentrytower".to_owned(),
                sarif_path_prefix: bad.to_owned(),
                change: None,
                fail_on: None,
                quiet: true,
                verbose: false,
            };
            let err = run_audit(&config, &req, None, false)
                .await
                .expect_err("invalid sarif_path_prefix must fail preflight");
            assert_eq!(err.exit_code, EXIT_USAGE);
            assert!(
                err.message.contains("SARIF path prefix"),
                "expected SARIF path prefix error, got: {}",
                err.message
            );
            assert!(!out.path().join("run.json").exists());
        }

        // Non-SARIF runs must ignore sarif_path_prefix during preflight and advance
        // cleanly to the missing-API-key check without touching the network.
        let non_sarif_req = AuditRequest {
            repository: repo.path().to_path_buf(),
            out_dir: out.path().to_path_buf(),
            formats: vec![OutputFormat::Json],
            sarif_category: "sentrytower".to_owned(),
            sarif_path_prefix: "../escape".to_owned(),
            change: None,
            fail_on: None,
            quiet: true,
            verbose: false,
        };
        let err = run_audit(&config, &non_sarif_req, None, false)
            .await
            .expect_err("missing API key should fail after skipping SARIF prefix check");
        assert!(
            err.message.contains("no provider API key found"),
            "non-SARIF run must skip SARIF prefix validation, got: {}",
            err.message
        );
        assert!(!out.path().join("run.json").exists());
    }
}
