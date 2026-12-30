//! Escaped Markdown report generator (`report.md`).

use crate::findings::{CONDITIONS_LABEL, OutputFinding, severity_counts};
use crate::profile::ReportFormattingOptions;
use crate::result::result_lines_with;
use serde_json::Value;
use std::collections::BTreeSet;

pub const CLAIM: &str =
    "Each finding is a claim of a language model. Confirm it in the code before you act on it.";
pub const EMPTY: &str = "This is not proof that the code is safe: the engines read a part of the code within a budget, and a language model can miss a vulnerability.";

pub fn engine_display_name<'a>(
    engine: &'a str,
    overrides: &'a std::collections::BTreeMap<String, String>,
) -> &'a str {
    if let Some(custom) = overrides.get(engine) {
        return custom.as_str();
    }
    match engine {
        "single-agent" => "single agent",
        other => other,
    }
}

pub fn strip_control_chars(text: &str) -> String {
    text.chars()
        .filter(|&c| c == '\n' || c == '\t' || !c.is_control())
        .collect()
}

fn escape_inline(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if matches!(
            ch,
            '\\' | '`' | '*' | '_' | '~' | '[' | ']' | '<' | '>' | '&' | '|' | '$' | '#'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn escape_markdown_block_line(line: &str) -> String {
    let stripped = strip_control_chars(line);
    let trimmed = stripped.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let escaped = escape_inline(trimmed);
    if trimmed.chars().all(|c| c == '-') || trimmed.chars().all(|c| c == '=') {
        format!("\\{escaped}")
    } else {
        escaped
    }
}

fn inline_code(text: &str, in_table: bool) -> String {
    let collapsed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if in_table && (collapsed.contains('|') || collapsed.contains('\\')) {
        return escape_inline(&collapsed);
    }
    let mut max_run = 0usize;
    let mut cur_run = 0usize;
    for ch in collapsed.chars() {
        if ch == '`' {
            cur_run += 1;
            max_run = max_run.max(cur_run);
        } else {
            cur_run = 0;
        }
    }
    let delim = "`".repeat(max_run + 1);
    if collapsed.starts_with('`') || collapsed.ends_with('`') {
        format!("{delim} {collapsed} {delim}")
    } else {
        format!("{delim}{collapsed}{delim}")
    }
}

fn markdown_cell(text: &str) -> String {
    let collapsed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    escape_inline(&collapsed)
}

fn location_md(finding: &OutputFinding, in_table: bool) -> String {
    let Some(first) = finding.primary_location() else {
        return "(no location)".to_owned();
    };
    let span = if first.start_line == first.end_line {
        first.start_line.to_string()
    } else {
        format!("{}-{}", first.start_line, first.end_line)
    };
    inline_code(&format!("{}:{span}", first.path), in_table)
}

fn render_findings_section(
    findings: &[&OutputFinding],
    opts: &ReportFormattingOptions,
) -> Vec<String> {
    let mut lines = vec![
        "| # | Severity | CWE | Location | Title | Engine |".to_owned(),
        "| --- | --- | --- | --- | --- | --- |".to_owned(),
    ];
    for f in findings {
        let cwe_cell = if f.cwe.is_empty() {
            "-".to_owned()
        } else {
            markdown_cell(&f.cwe.join(", "))
        };
        lines.push(format!(
            "| {} | {} | {} | {} | {} | {} |",
            f.rank,
            markdown_cell(&f.severity),
            cwe_cell,
            location_md(f, true),
            markdown_cell(&f.title),
            markdown_cell(engine_display_name(
                &f.engine,
                &opts.engine_display_overrides
            )),
        ));
    }
    lines.push(String::new());
    for f in findings {
        lines.push(format!(
            "### {}: {}",
            markdown_cell(&f.id()),
            markdown_cell(&f.title)
        ));
        lines.push(String::new());
        let cwe_part = if f.cwe.is_empty() {
            String::new()
        } else {
            format!("; CWE: {}", markdown_cell(&f.cwe.join(", ")))
        };
        lines.push(format!(
            "- Severity: **{}**{cwe_part}",
            markdown_cell(&f.severity)
        ));
        lines.push(format!("- Location: {}", location_md(f, false)));
        for loc in f.locations.iter().skip(1) {
            let span = if loc.start_line == loc.end_line {
                loc.start_line.to_string()
            } else {
                format!("{}-{}", loc.start_line, loc.end_line)
            };
            let note = loc
                .note
                .as_deref()
                .map(|n| format!(" ({})", markdown_cell(n)))
                .unwrap_or_default();
            lines.push(format!(
                "- Related: {}{note}",
                inline_code(&format!("{}:{span}", loc.path), false)
            ));
        }
        let mut engine_line = markdown_cell(engine_display_name(
            &f.engine,
            &opts.engine_display_overrides,
        ));
        if let Some(conf) = f.confidence {
            engine_line.push_str(&format!("; model review score {conf:.2}"));
        }
        lines.push(format!("- Engine: {engine_line}"));
        if let Some(label) = f.verification_label() {
            lines.push(format!("- Verification: {}", markdown_cell(&label)));
        }
        lines.push(String::new());
        if !f.evidence.trim().is_empty() {
            for para in f.evidence.trim().split("\n\n") {
                let cleaned: Vec<String> = para
                    .lines()
                    .map(escape_markdown_block_line)
                    .filter(|l| !l.is_empty())
                    .collect();
                if !cleaned.is_empty() {
                    lines.push(cleaned.join("  \n"));
                    lines.push(String::new());
                }
            }
        }
        if !f.exploit_conditions.trim().is_empty() {
            let cond_lines: Vec<String> = f
                .exploit_conditions
                .trim()
                .lines()
                .map(escape_markdown_block_line)
                .filter(|l| !l.is_empty())
                .collect();
            if !cond_lines.is_empty() {
                lines.push(format!(
                    "**{CONDITIONS_LABEL}.** {}",
                    cond_lines.join("  \n")
                ));
                lines.push(String::new());
            }
        }
    }
    lines
}

pub fn markdown_report(findings: &[OutputFinding], run: &Value, tool_version: &str) -> String {
    markdown_report_with(
        findings,
        run,
        tool_version,
        &ReportFormattingOptions::default(),
    )
}

pub fn markdown_report_with(
    findings: &[OutputFinding],
    run: &Value,
    tool_version: &str,
    opts: &ReportFormattingOptions,
) -> String {
    let counts = severity_counts(findings);
    let repo = run.get("repository").and_then(Value::as_object);
    let repo_name = repo
        .and_then(|r| r.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("repository");
    let files_counted = repo
        .and_then(|r| r.get("files_counted"))
        .and_then(Value::as_u64);
    let counted_up_to = repo
        .and_then(|r| r.get("counted_up_to"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let more_suffix = if files_counted.is_some_and(|c| counted_up_to > 0 && c >= counted_up_to) {
        " or more"
    } else {
        ""
    };
    let route = run.get("route").and_then(Value::as_str).unwrap_or("agent");
    let models: BTreeSet<&str> = run
        .get("models")
        .and_then(Value::as_object)
        .map(|m| m.values().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let models_str = if models.is_empty() {
        "n/a".to_owned()
    } else {
        models
            .into_iter()
            .map(|m| inline_code(m, false))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let usage = run
        .get("usage")
        .and_then(|u| u.get("total"))
        .and_then(Value::as_object);
    let total_tokens = usage
        .and_then(|u| u.get("total_tokens"))
        .and_then(Value::as_u64)
        .map(|n| n.to_string())
        .unwrap_or_else(|| "n/a".to_owned());
    let cost_part = usage
        .and_then(|u| u.get("cost_usd"))
        .and_then(Value::as_f64)
        .map(|c| format!("; cost: \\${c:.4}"))
        .unwrap_or_default();
    let seconds = run.get("seconds").and_then(Value::as_f64).unwrap_or(0.0);
    let stop = run.get("stop").and_then(Value::as_str).unwrap_or("n/a");

    let sev_summary: Vec<String> = ["critical", "high", "medium", "low", "unknown"]
        .iter()
        .filter_map(|&s| {
            let c = *counts.get(s).unwrap_or(&0);
            (c > 0).then(|| format!("{c} {s}"))
        })
        .collect();
    let sev_text = if findings.is_empty() {
        "none".to_owned()
    } else {
        sev_summary.join(", ")
    };

    let mut lines = vec!["# SentryTower security audit".to_owned(), String::new()];
    if findings.is_empty() {
        lines.push(format!("SentryTower reported no finding. {EMPTY}"));
    } else {
        lines.push(CLAIM.to_owned());
    }
    lines.push(String::new());
    lines.push(format!(
        "- Repository: {} ({} files counted{more_suffix})",
        inline_code(repo_name, false),
        files_counted
            .map(|n| n.to_string())
            .unwrap_or_else(|| "n/a".to_owned()),
    ));
    lines.push(format!(
        "- Route: **{}** ({})",
        markdown_cell(route),
        opts.markdown_route_engine
            .as_deref()
            .unwrap_or("single-agent engine")
    ));
    lines.push(format!("- Models: {models_str}"));
    lines.push(format!("- Tokens: {total_tokens}{cost_part}"));
    lines.push(format!(
        "- Duration: {seconds:.0} s; stop: {}",
        markdown_cell(stop)
    ));
    lines.push(format!("- Findings: {} ({sev_text})", findings.len()));
    lines.push(String::new());

    if let Some(res) = run.get("result")
        && res.is_object()
    {
        lines.push("## Result".to_owned());
        lines.push(String::new());
        for line in result_lines_with(res, opts.skipped_step_label) {
            lines.push(format!("- {}", markdown_cell(&line)));
        }
        lines.push(String::new());
    }

    if !findings.is_empty() {
        let tier1: Vec<&OutputFinding> = findings.iter().filter(|f| f.tier != 2).collect();
        let tier2: Vec<&OutputFinding> = findings.iter().filter(|f| f.tier == 2).collect();
        lines.push("## Findings".to_owned());
        lines.push(String::new());
        if tier1.is_empty() {
            lines.push("The standard run of the audit reported no vulnerability.".to_owned());
            lines.push(String::new());
        } else {
            lines.extend(render_findings_section(&tier1, opts));
        }
        if !tier2.is_empty() {
            match opts.tier2_heading_suffix.as_deref() {
                Some(sfx) => lines.push(format!("## More findings ({sfx})")),
                None => lines.push("## More findings".to_owned()),
            }
            lines.push(String::new());
            lines.extend(render_findings_section(&tier2, opts));
        }
    }

    lines.push("---".to_owned());
    lines.push(String::new());
    lines.push(format!(
        "Generated by SentryTower {tool_version}. The findings files are `findings.json` and `findings.sarif`."
    ));
    lines.push(String::new());

    strip_control_chars(&lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::markdown_report;
    use crate::findings::{CONDITIONS_LABEL, OutputFinding, OutputLocation, UNVERIFIED};
    use serde_json::json;

    #[test]
    fn markdown_report_collapses_newlines_and_escapes_inline_metacharacters() {
        let finding = OutputFinding {
            rank: 1,
            title: "Bug <script>*x*\n## Injected Heading".to_owned(),
            severity: "high\n- forged".to_owned(),
            cwe: vec!["CWE-78\n## CweInject".to_owned()],
            locations: vec![
                OutputLocation {
                    path: "src/app.rs".to_owned(),
                    start_line: 1,
                    end_line: 2,
                    note: None,
                },
                OutputLocation {
                    path: "src/lib.rs".to_owned(),
                    start_line: 5,
                    end_line: 5,
                    note: Some("note\n## NoteInject".to_owned()),
                },
            ],
            evidence: "Uses `eval` with [untrusted] & $var\n## EvidenceHeading\n-\x00--\n==="
                .to_owned(),
            exploit_conditions: "Requires admin\n## ConditionsHeading\n---".to_owned(),
            engine: "single-agent".to_owned(),
            route: "agent".to_owned(),
            confidence: None,
            verification_verdict: None,
            verification_votes: None,
            tier: 1,
            verification_status: UNVERIFIED.to_owned(),
            verification_reason: Some("reason\n## ReasonInject".to_owned()),
            unit: None,
        };
        let run = json!({
            "route": "agent\n## RouteInject",
            "stop": "done\n## StopInject",
            "repository": { "name": "demo", "files_counted": 1 },
            "result": { "stop_text": "## BulletHeading\n## ResultInject" }
        });
        let md = markdown_report(&[finding], &run, "1.0.1");
        for forbidden in [
            "## Injected",
            "- forged",
            "## CweInject",
            "## NoteInject",
            "## ReasonInject",
            "## RouteInject",
            "## StopInject",
            "## ResultInject",
            "## EvidenceHeading",
            "## ConditionsHeading",
            "- ## BulletHeading",
        ] {
            assert!(
                !md.lines().any(|l| l.starts_with(forbidden)),
                "unexpected unescaped Markdown block line starting with {forbidden:?} in:\n{md}"
            );
        }
        assert!(md.contains("### ST-001: Bug \\<script\\>\\*x\\* \\#\\# Injected Heading"));
        assert!(md.contains("- Severity: **high - forged**; CWE: CWE-78 \\#\\# CweInject"));
        assert!(md.contains("- Related: `src/lib.rs:5` (note \\#\\# NoteInject)"));
        assert!(md.contains("- Verification: unverified: reason \\#\\# ReasonInject"));
        assert!(md.contains("- Route: **agent \\#\\# RouteInject**"));
        assert!(md.contains("stop: done \\#\\# StopInject"));
        assert!(md.contains("- \\#\\# BulletHeading \\#\\# ResultInject"));
        assert!(
            md.lines()
                .any(|l| l == "Uses \\`eval\\` with \\[untrusted\\] \\& \\$var  ")
        );
        assert!(md.contains(&format!("**{CONDITIONS_LABEL}.** Requires admin  ")));
        assert!(md.contains("\\#\\# EvidenceHeading"));
        assert_eq!(md.matches("\\---").count(), 2);
        assert!(md.contains("\\==="));
        assert!(md.contains("\\#\\# ConditionsHeading"));
    }

    #[test]
    fn markdown_report_omits_control_only_evidence_and_conditions_lines() {
        let finding = OutputFinding {
            rank: 1,
            title: "Plain title".to_owned(),
            severity: "low".to_owned(),
            cwe: vec![],
            locations: vec![],
            evidence: "First line\n\x07\x08\nSecond line".to_owned(),
            exploit_conditions: "\x07\x1b".to_owned(),
            engine: "single-agent".to_owned(),
            route: "agent".to_owned(),
            confidence: None,
            verification_verdict: None,
            verification_votes: None,
            tier: 1,
            verification_status: UNVERIFIED.to_owned(),
            verification_reason: None,
            unit: None,
        };
        let run = json!({
            "route": "agent",
            "stop": "done",
            "repository": { "name": "demo", "files_counted": 1 },
            "result": { "stop_text": "completed" }
        });
        let md = markdown_report(&[finding], &run, "1.0.1");
        assert!(md.contains("First line  \nSecond line"));
        assert!(!md.lines().any(|l| l.trim() == "\\"));
        assert!(!md.contains(&format!("**{CONDITIONS_LABEL}.**")));
    }
}
