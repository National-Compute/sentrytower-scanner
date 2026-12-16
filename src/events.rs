//! In-process live progress event bus carrying `allen_runtime::events::RuntimeEvent`
//! and audit stage transitions directly to the interactive TUI or plain log
//! without `session.jsonl` file polling.

use crate::coverage::ScopeSignalsSummary;
use allen_runtime::EventSink;
use allen_runtime::events::RuntimeEvent;
use tokio::sync::broadcast;

#[derive(Clone, Debug)]
pub enum AuditEvent {
    RouteDecided {
        route: String,
        files_counted: usize,
        more: bool,
    },
    StageStarted {
        stage: String,
        detail: String,
    },
    StageProgress {
        stage: String,
        completed: usize,
        total: usize,
    },
    StageCompleted {
        stage: String,
        detail: String,
    },
    FindingDiscovered {
        severity: String,
        title: String,
        path: String,
        start_line: u64,
        cwe: Vec<String>,
    },
    BudgetSnapshot {
        committed_tokens: u64,
        spent_micro_usd: u64,
        hard_cap_micro_usd: Option<u64>,
        findings_count: usize,
        calls_succeeded: u64,
        calls_failed: u64,
    },
    Runtime {
        session_label: String,
        event: RuntimeEvent,
    },
    Warning(String),
    Info(String),
    Telemetry {
        checked_unit_fraction: f64,
        scope_signals: ScopeSignalsSummary,
        cache_read_tokens: u64,
        input_tokens: u64,
        cache_hit_ratio: f64,
    },
    Finished {
        status: String,
        findings_count: usize,
    },
}

#[derive(Clone)]
pub struct AuditEventBus {
    tx: broadcast::Sender<AuditEvent>,
}

impl AuditEventBus {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(64));
        Self { tx }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<AuditEvent> {
        self.tx.subscribe()
    }

    pub fn emit(&self, event: AuditEvent) {
        let _ = self.tx.send(event);
    }
}

/// Bridges `allen_runtime::EventSink` directly into [`AuditEventBus`] and also captures
/// read file paths and provider errors in-process (zero `session.jsonl` polling).
pub struct InProcessEventSink {
    session_label: String,
    bus: Option<AuditEventBus>,
    read_paths: std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
    pending_reads: std::sync::Mutex<std::collections::BTreeMap<String, String>>,
    last_provider_error: Option<std::sync::Arc<std::sync::Mutex<Option<String>>>>,
}

impl InProcessEventSink {
    pub fn new(
        session_label: impl Into<String>,
        bus: Option<AuditEventBus>,
        read_paths: std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
    ) -> Self {
        Self {
            session_label: session_label.into(),
            bus,
            read_paths,
            pending_reads: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            last_provider_error: None,
        }
    }

    pub fn with_provider_error_slot(
        mut self,
        slot: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    ) -> Self {
        self.last_provider_error = Some(slot);
        self
    }
}

impl EventSink for InProcessEventSink {
    fn emit(&self, event: RuntimeEvent) {
        if let RuntimeEvent::ProviderError { ref message } = event
            && let Some(ref slot) = self.last_provider_error
            && let Ok(mut guard) = slot.lock()
        {
            *guard = Some(message.clone());
        }
        if let RuntimeEvent::ToolStarted {
            ref call_id,
            ref tool_name,
            ref input,
        } = event
            && tool_name == "read"
            && let Some(path) = input.get("path").and_then(serde_json::Value::as_str)
        {
            let cleaned = path.trim().replace('\\', "/");
            let trimmed = cleaned.strip_prefix("./").unwrap_or(&cleaned);
            if !trimmed.is_empty()
                && !trimmed.starts_with('/')
                && !trimmed.contains("..")
                && let Ok(mut pending) = self.pending_reads.lock()
            {
                pending.insert(call_id.clone(), trimmed.to_owned());
            }
        }
        if let RuntimeEvent::ToolFinished {
            ref call_id,
            is_error,
            ..
        } = event
            && let Ok(mut pending) = self.pending_reads.lock()
            && let Some(path) = pending.remove(call_id)
            && !is_error
            && let Ok(mut guard) = self.read_paths.lock()
        {
            guard.insert(path);
        }
        if let Some(ref bus) = self.bus {
            bus.emit(AuditEvent::Runtime {
                session_label: self.session_label.clone(),
                event,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::sync::{Arc, Mutex};

    #[test]
    fn sink_records_only_successful_reads() {
        let read_paths = Arc::new(Mutex::new(BTreeSet::new()));
        let sink = InProcessEventSink::new("test", None, Arc::clone(&read_paths));

        sink.emit(RuntimeEvent::ToolStarted {
            call_id: "c1".to_owned(),
            tool_name: "read".to_owned(),
            input: serde_json::json!({ "path": "repo/src/lib.rs" }),
        });
        sink.emit(RuntimeEvent::ToolFinished {
            call_id: "c1".to_owned(),
            tool_name: "read".to_owned(),
            is_error: true,
            output_text: "cannot access repo/src/lib.rs".to_owned(),
        });

        sink.emit(RuntimeEvent::ToolStarted {
            call_id: "c2".to_owned(),
            tool_name: "read".to_owned(),
            input: serde_json::json!({ "path": "./src/lib.rs" }),
        });
        sink.emit(RuntimeEvent::ToolFinished {
            call_id: "c2".to_owned(),
            tool_name: "read".to_owned(),
            is_error: false,
            output_text: "    1│pub fn ok() {}".to_owned(),
        });

        let recorded = read_paths.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert!(recorded.contains("src/lib.rs"));
    }
}
