//! Self-contained, XSS-safe HTML report generator (`report.html`) with strict CSP.

use crate::findings::{
    CONDITIONS_LABEL, OutputFinding, normalize_severity, severity_counts, severity_order,
};
use crate::profile::ReportFormattingOptions;
use crate::report::{CLAIM, EMPTY, engine_display_name};
use crate::result::result_lines_with;
use serde_json::Value;
use std::collections::BTreeSet;

pub const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'";

const STYLE: &str = r#"
:root {
  --bg: #f6f5f2; --panel: #ffffff; --text: #1d1d22; --muted: #5f5f6b; --line: #e3e1db; --code: #f0eee9;
  --accent: #b89860; --accent-text: #7d6232;
  --critical: #c92a2a; --high: #d9480f; --medium: #b07d00; --low: #3b5bdb; --unknown: #6b6b76;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #131317; --panel: #1c1c22; --text: #ececf1; --muted: #a3a3b0; --line: #2e2e37; --code: #24242c;
    --accent-text: #dfbe82;
    --critical: #ff6b6b; --high: #ff8a5c; --medium: #f2c14e; --low: #8fb3ff; --unknown: #a8a8b3;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font: 15px/1.55 ui-sans-serif, system-ui, -apple-system, sans-serif; }
main { max-width: 980px; margin: 0 auto; padding: 32px 16px 48px; }
a { color: var(--accent-text); }
code, pre { font: 13px/1.5 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
code { background: var(--code); padding: 1px 5px; border-radius: 4px; overflow-wrap: anywhere; }
pre { background: var(--code); padding: 12px 14px; border-radius: 8px; overflow-x: auto; }
.brand { color: var(--muted); font-size: 13px; letter-spacing: .04em; text-transform: uppercase; }
h1 { font-size: 26px; line-height: 1.25; margin: 4px 0 0; }
h1 .agent { color: var(--accent-text); }
h2 { font-size: 18px; margin: 32px 0 12px; }
.facts { display: grid; grid-template-columns: repeat(auto-fill, minmax(170px, 1fr)); margin: 20px 0 0; background: var(--panel); border: 1px solid var(--line); border-radius: 10px; overflow: hidden; }
.facts div { padding: 10px 14px; box-shadow: 1px 0 0 var(--line), 0 1px 0 var(--line); }
.facts dt { color: var(--muted); font-size: 12px; }
.facts dd { margin: 2px 0 0; font-weight: 600; overflow-wrap: anywhere; }
.counts { display: flex; flex-wrap: wrap; gap: 8px; margin: 20px 0 0; padding: 0; list-style: none; }
.counts li { border: 1px solid var(--line); background: var(--panel); border-radius: 999px; padding: 4px 12px; font-size: 14px; }
.counts b { color: var(--sev); }
.note { border-left: 4px solid var(--accent); background: var(--panel); padding: 12px 16px; border-radius: 6px; margin: 20px 0 0; }
.note.bad { border-color: var(--critical); }
.note ul { margin: 6px 0 0; padding-left: 20px; }
table { width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--line); border-radius: 10px; overflow: hidden; font-size: 14px; }
th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: 12px; }
td.where { font: 13px/1.5 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; overflow-wrap: anywhere; }
.sev { display: inline-block; min-width: 64px; text-align: center; font-size: 12px; font-weight: 700; color: #fff; background: var(--sev); border-radius: 999px; padding: 1px 8px; }
.critical { --sev: var(--critical); } .high { --sev: var(--high); } .medium { --sev: var(--medium); } .low { --sev: var(--low); } .unknown { --sev: var(--unknown); }
article { background: var(--panel); border: 1px solid var(--line); border-left: 4px solid var(--sev); border-radius: 10px; padding: 16px 20px; margin: 0 0 16px; }
article h3 { margin: 0 0 8px; font-size: 17px; }
article h3 small { color: var(--muted); font-weight: 600; margin-right: 6px; }
article .meta { display: flex; flex-wrap: wrap; gap: 6px 16px; color: var(--muted); font-size: 13px; margin-bottom: 8px; }
article ul.where { list-style: none; padding: 0; margin: 8px 0; }
article .label { font-weight: 700; }
footer { color: var(--muted); font-size: 13px; margin-top: 40px; border-top: 1px solid var(--line); padding-top: 16px; }
"#;

pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn severity_label(sev: &str) -> &'static str {
    match normalize_severity(sev) {
        "critical" => "Critical",
        "high" => "High",
        "medium" => "Medium",
        "low" => "Low",
        _ => "Info",
    }
}

fn format_span(start: u64, end: u64) -> String {
    if start == end {
        start.to_string()
    } else {
        format!("{start}-{end}")
    }
}

fn cwe_links_html(cwes: &[String]) -> String {
    cwes.iter()
        .map(|c| {
            if let Some(num) = c.strip_prefix("CWE-")
                && !num.is_empty()
                && num.chars().all(|ch| ch.is_ascii_digit())
            {
                format!(
                    r#"<a href="https://cwe.mitre.org/data/definitions/{num}.html" rel="noopener noreferrer">{}</a>"#,
                    escape_html(c)
                )
            } else {
                escape_html(c)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_paragraphs_html(text: &str) -> String {
    text.trim()
        .split("\n\n")
        .filter_map(|block| {
            let lines: Vec<String> = block
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(escape_html)
                .collect();
            (!lines.is_empty()).then(|| format!("<p>{}</p>", lines.join("<br>")))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn render_table(findings: &[&OutputFinding]) -> String {
    let mut rows = String::new();
    for f in findings {
        let sev = normalize_severity(&f.severity);
        let where_str = match f.primary_location() {
            Some(first) => format!(
                "{}:{}",
                escape_html(&first.path),
                format_span(first.start_line, first.end_line)
            ),
            None => "none".to_owned(),
        };
        let cwes = if f.cwe.is_empty() {
            "-".to_owned()
        } else {
            cwe_links_html(&f.cwe)
        };
        rows.push_str(&format!(
            r##"<tr class="{sev}"><td>{}</td><td><span class="sev">{}</span></td><td>{cwes}</td><td class="where">{where_str}</td><td><a href="#{}">{}</a></td></tr>"##,
            escape_html(&f.id()),
            severity_label(sev),
            escape_html(&f.id()),
            escape_html(&f.title),
        ));
    }
    format!(
        "<table><thead><tr><th>ID</th><th>Severity</th><th>CWE</th><th>Location</th><th>Title</th></tr></thead><tbody>{rows}</tbody></table>"
    )
}

fn render_article(f: &OutputFinding, opts: &ReportFormattingOptions) -> String {
    let sev = normalize_severity(&f.severity);
    let mut meta = vec![format!(
        r#"<span class="sev">{}</span>"#,
        severity_label(sev)
    )];
    if !f.cwe.is_empty() {
        meta.push(format!("<span>{}</span>", cwe_links_html(&f.cwe)));
    }
    meta.push(format!(
        "<span>{}</span>",
        escape_html(engine_display_name(
            &f.engine,
            &opts.engine_display_overrides
        ))
    ));
    if let Some(conf) = f.confidence {
        meta.push(format!("<span>model review score {conf:.2}</span>"));
    }
    if let Some(label) = f.verification_label() {
        meta.push(format!(
            r#"<span class="label">{}</span>"#,
            escape_html(&label)
        ));
    }
    let mut places = Vec::new();
    for (idx, loc) in f.locations.iter().enumerate() {
        let label = if idx == 0 { "Location" } else { "Related" };
        let note = loc
            .note
            .as_deref()
            .map(|n| format!(" ({})", escape_html(n)))
            .unwrap_or_default();
        places.push(format!(
            r#"<li><span class="label">{label}:</span> <code>{}:{}</code>{note}</li>"#,
            escape_html(&loc.path),
            format_span(loc.start_line, loc.end_line),
        ));
    }
    if places.is_empty() {
        places.push(r#"<li><span class="label">Location:</span> none given</li>"#.to_owned());
    }
    let mut parts = vec![
        format!(r#"<article id="{}" class="{sev}">"#, escape_html(&f.id())),
        format!(
            "<h3><small>{}</small>{}</h3>",
            escape_html(&f.id()),
            escape_html(&f.title)
        ),
        format!(r#"<div class="meta">{}</div>"#, meta.join("")),
        format!(r#"<ul class="where">{}</ul>"#, places.join("")),
    ];
    if !f.evidence.trim().is_empty() {
        parts.push(render_paragraphs_html(&f.evidence));
    }
    if !f.exploit_conditions.trim().is_empty() {
        parts.push(format!(
            r#"<p><span class="label">{CONDITIONS_LABEL}.</span></p>"#
        ));
        parts.push(render_paragraphs_html(&f.exploit_conditions));
    }
    parts.push("</article>".to_owned());
    parts.join("\n")
}

pub fn html_report(findings: &[OutputFinding], run: &Value, tool_version: &str) -> String {
    html_report_with(
        findings,
        run,
        tool_version,
        &ReportFormattingOptions::default(),
    )
}

pub fn html_report_with(
    findings: &[OutputFinding],
    run: &Value,
    tool_version: &str,
    opts: &ReportFormattingOptions,
) -> String {
    let agent_name = run
        .get("configuration")
        .and_then(|c| c.get("agent"))
        .and_then(|a| a.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("Juno");
    let repo = run.get("repository").and_then(Value::as_object);
    let repo_name = repo
        .and_then(|r| r.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("the repository");
    let status = run
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("complete");

    let mut sorted: Vec<&OutputFinding> = findings.iter().collect();
    sorted.sort_by_key(|f| (severity_order(&f.severity), f.rank));

    let count = sorted.len();
    let plural = if count == 1 { "" } else { "s" };
    let headline = match status {
        "complete" | "partial" => {
            if count > 0 {
                format!(
                    r#"<span class="agent">{}</span> found {count} issue{plural} in {}"#,
                    escape_html(agent_name),
                    escape_html(repo_name)
                )
            } else {
                format!(
                    r#"<span class="agent">{}</span> reported no finding in {}"#,
                    escape_html(agent_name),
                    escape_html(repo_name)
                )
            }
        }
        "interrupted" => format!(
            r#"<span class="agent">{}</span> stopped early: {count} finding{plural} so far"#,
            escape_html(agent_name)
        ),
        _ => format!(
            r#"<span class="agent">{}</span> could not finish the audit of {}"#,
            escape_html(agent_name),
            escape_html(repo_name)
        ),
    };

    let known = if !sorted.is_empty() {
        format!(r#"<p class="known">{CLAIM}</p>"#)
    } else if status == "complete" {
        format!(r#"<p class="known">{EMPTY}</p>"#)
    } else {
        String::new()
    };

    let usage = run
        .get("usage")
        .and_then(|u| u.get("total"))
        .and_then(Value::as_object);
    let models: BTreeSet<&str> = run
        .get("models")
        .and_then(Value::as_object)
        .map(|m| m.values().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let models_text = if models.is_empty() {
        "n/a".to_owned()
    } else {
        models.into_iter().collect::<Vec<_>>().join(", ")
    };
    let files_str = repo
        .and_then(|r| r.get("files_counted"))
        .and_then(Value::as_u64)
        .map(|n| n.to_string())
        .unwrap_or_else(|| "n/a".to_owned());
    let tokens_str = usage
        .and_then(|u| u.get("total_tokens"))
        .and_then(Value::as_u64)
        .map(|n| n.to_string())
        .unwrap_or_else(|| "n/a".to_owned());
    let cost_str = usage
        .and_then(|u| u.get("cost_usd"))
        .and_then(Value::as_f64)
        .map(|c| format!("${c:.4}"))
        .unwrap_or_else(|| "n/a".to_owned());
    let dur_secs = run.get("seconds").and_then(Value::as_f64).unwrap_or(0.0) as u64;

    let facts = [
        ("Repository", repo_name.to_owned()),
        ("Files", files_str),
        (
            "Engine",
            opts.html_route_engine
                .clone()
                .unwrap_or_else(|| "single agent".to_owned()),
        ),
        ("Models", models_text),
        ("Tokens", tokens_str),
        ("Cost", cost_str),
        ("Duration", format!("{dur_secs} s")),
    ];
    let facts_html: String = facts
        .iter()
        .map(|(k, v)| format!("<div><dt>{k}</dt><dd>{}</dd></div>", escape_html(v)))
        .collect();

    let counts = severity_counts(findings);
    let chips: String = ["critical", "high", "medium", "low", "unknown"]
        .iter()
        .filter_map(|&sev| {
            let c = *counts.get(sev).unwrap_or(&0);
            (c > 0).then(|| {
                format!(
                    r#"<li class="{sev}"><b>{c}</b> {}</li>"#,
                    severity_label(sev).to_ascii_lowercase()
                )
            })
        })
        .collect();

    let mut parts = vec![
        "<!doctype html>".to_owned(),
        r#"<html lang="en">"#.to_owned(),
        "<head>".to_owned(),
        r#"<meta charset="utf-8">"#.to_owned(),
        format!(r#"<meta http-equiv="Content-Security-Policy" content="{CSP}">"#),
        r#"<meta name="viewport" content="width=device-width, initial-scale=1">"#.to_owned(),
        r#"<meta name="referrer" content="no-referrer">"#.to_owned(),
        format!(
            "<title>SentryTower audit of {}</title>",
            escape_html(repo_name)
        ),
        format!("<style>{STYLE}</style>"),
        "</head>".to_owned(),
        "<body><main>".to_owned(),
        format!(
            r#"<header class="top"><div><div class="brand">SentryTower security audit</div><h1>{headline}</h1>{known}</div></header>"#
        ),
        format!(r#"<dl class="facts">{facts_html}</dl>"#),
    ];

    if !chips.is_empty() {
        parts.push(format!(r#"<ul class="counts">{chips}</ul>"#));
    }

    if let Some(res) = run.get("result")
        && res.is_object()
    {
        let bad = if matches!(status, "complete" | "interrupted") {
            ""
        } else {
            " bad"
        };
        let heading = if status == "partial" {
            "The audit is partial."
        } else if !bad.is_empty() {
            "The audit did not finish."
        } else {
            "Result"
        };
        let items: String = result_lines_with(res, opts.skipped_step_label)
            .into_iter()
            .map(|l| format!("<li>{}</li>", escape_html(&l)))
            .collect();
        parts.push(format!(
            r#"<div class="note{bad}"><b>{heading}</b><ul>{items}</ul></div>"#
        ));
    }

    if !sorted.is_empty() {
        let tier1: Vec<&OutputFinding> = sorted.iter().copied().filter(|f| f.tier != 2).collect();
        let tier2: Vec<&OutputFinding> = sorted.iter().copied().filter(|f| f.tier == 2).collect();
        parts.push("<h2>Findings</h2>".to_owned());
        if tier1.is_empty() {
            parts
                .push("<p>The standard run of the audit reported no vulnerability.</p>".to_owned());
        } else {
            parts.push(render_table(&tier1));
        }
        if !tier2.is_empty() {
            match opts.tier2_heading_suffix.as_deref() {
                Some(sfx) => parts.push(format!(
                    "<h2>More findings <small>({})</small></h2>",
                    escape_html(sfx)
                )),
                None => parts.push("<h2>More findings</h2>".to_owned()),
            }
            parts.push(render_table(&tier2));
        }
        parts.push("<h2>Details</h2>".to_owned());
        for f in &tier1 {
            parts.push(render_article(f, opts));
        }
        if !tier2.is_empty() {
            match opts.tier2_heading_suffix.as_deref() {
                Some(sfx) => parts.push(format!(
                    "<h2>Details of the more findings <small>({})</small></h2>",
                    escape_html(sfx)
                )),
                None => parts.push("<h2>Details of the more findings</h2>".to_owned()),
            }
            for f in &tier2 {
                parts.push(render_article(f, opts));
            }
        }
    }

    parts.push(format!(
        "<footer><p>Generated by SentryTower {}.</p></footer>",
        escape_html(tool_version)
    ));
    parts.push("</main></body></html>".to_owned());
    parts.join("\n") + "\n"
}
