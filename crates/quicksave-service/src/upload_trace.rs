// SPDX-License-Identifier: GPL-3.0-only
use crate::interfaces::PublishGuard;
use quicksave_noland::NativeUploadFailure;
use std::{
    io::Write,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Instant,
};
use uuid::Uuid;

const MAX_STATUS_OUTAGES: u8 = 3;

pub(crate) enum StatusOutage {
    Unavailable,
    InvalidProjection,
}

pub(crate) enum NativeCancelCause {
    Requested,
    #[cfg(test)]
    PublicationGuard,
}

/// Native upload diagnostics only. Never emits selections, account IDs, or raw errors.
#[doc(hidden)]
pub struct UploadTrace(Option<Trace>);

struct Trace {
    context: Arc<TraceContext>,
    stage: &'static str,
    status_outage: bool,
    status_outages: u8,
    cancel_reported: bool,
}

struct TraceContext {
    id: Uuid,
    action: &'static str,
    started: Instant,
    #[cfg(test)]
    output: Option<Arc<std::sync::Mutex<Vec<u8>>>>,
}

impl UploadTrace {
    pub fn start(action: &str, stage: &'static str) -> Self {
        Self::start_with_id(action, stage, Uuid::new_v4())
    }

    pub(crate) fn start_for_operation(action: &str, stage: &'static str, operation: &str) -> Self {
        Self::start_with_id(
            action,
            stage,
            Uuid::parse_str(operation).unwrap_or_else(|_| Uuid::new_v4()),
        )
    }

    fn start_with_id(action: &str, stage: &'static str, id: Uuid) -> Self {
        let trace = Self::new(action, stage, id);
        if let Some(trace) = &trace.0 {
            trace.event("started");
        }
        trace
    }

    fn new(action: &str, stage: &'static str, id: Uuid) -> Self {
        let action = match action {
            "upload" => "upload",
            "preview_upload_all" => "preview_upload_all",
            "upload_all" => "upload_all",
            _ => return Self(None),
        };
        Self(Some(Trace {
            context: Arc::new(TraceContext {
                id,
                action,
                started: Instant::now(),
                #[cfg(test)]
                output: None,
            }),
            stage,
            status_outage: false,
            status_outages: 0,
            cancel_reported: false,
        }))
    }

    pub fn stage(&mut self, stage: &'static str) {
        if let Some(trace) = &mut self.0 {
            trace.stage = stage;
            trace.event("started");
        }
    }

    pub fn complete(mut self) {
        if let Some(trace) = self.0.take() {
            trace.event("ok");
        }
    }

    pub(crate) fn stage_failed(&self) {
        self.stage_failed_with_reason(None);
    }

    pub(crate) fn stage_failed_with_reason(&self, reason: Option<&'static str>) {
        if let Some(trace) = &self.0 {
            trace
                .context
                .event_with_reason(trace.stage, "failed", reason);
        }
    }

    pub(crate) fn watch_native_guard(&self, guard: PublishGuard) -> PublishGuard {
        let Some(trace) = &self.0 else { return guard };
        let context = Arc::downgrade(&trace.context);
        let rejected = AtomicBool::new(false);
        Arc::new(move || {
            let result = guard();
            if result.is_err() && !rejected.swap(true, Ordering::Relaxed) {
                if let Some(context) = context.upgrade() {
                    context.event("native_publication_guard", "rejected");
                }
            }
            result
        })
    }

    pub(crate) fn native_cancel_requested(&mut self, cause: NativeCancelCause) {
        if let Some(trace) = &mut self.0 {
            if !trace.cancel_reported {
                trace.cancel_reported = true;
                trace.context.event(
                    "native_cancel_request",
                    match cause {
                        NativeCancelCause::Requested => "requested",
                        #[cfg(test)]
                        NativeCancelCause::PublicationGuard => "publication_guard",
                    },
                );
            }
        }
    }

    pub(crate) fn status_unavailable(&mut self, cause: StatusOutage) {
        if let Some(trace) = &mut self.0 {
            // Bound the output even if status flaps for the rest of the transfer.
            if trace.status_outage || trace.status_outages > MAX_STATUS_OUTAGES {
                return;
            }
            trace.status_outage = true;
            trace.status_outages += 1;
            let outcome = if trace.status_outages > MAX_STATUS_OUTAGES {
                "outage_reporting_limited"
            } else {
                match cause {
                    StatusOutage::Unavailable => "unavailable",
                    StatusOutage::InvalidProjection => "invalid_projection",
                }
            };
            trace.context.event("native_status", outcome);
        }
    }

    pub(crate) fn status_available(&mut self) {
        if let Some(trace) = &mut self.0 {
            if std::mem::take(&mut trace.status_outage)
                && trace.status_outages <= MAX_STATUS_OUTAGES
            {
                trace.context.event("native_status", "recovered");
            }
        }
    }

    pub(crate) fn native_terminal(&self, state: &str, failure: Option<NativeUploadFailure>) {
        if let (Some(trace), Some(state)) = (&self.0, terminal_token(state)) {
            let reason = failure
                .filter(|_| state == "failed")
                .map(NativeUploadFailure::reason);
            trace
                .context
                .event_with_reason("native_terminal", state, reason);
        }
    }

    pub(crate) fn worker_result(mut self, state: &str) {
        if let (Some(trace), Some(state)) = (self.0.take(), terminal_token(state)) {
            let outcome = if state == "completed" {
                "verified"
            } else {
                state
            };
            trace.context.event("upload_result", outcome);
        }
    }

    #[cfg(test)]
    pub(crate) fn recording() -> (Self, Arc<std::sync::Mutex<Vec<u8>>>) {
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut wrapper = Self::new("upload", "validate_source_scope", Uuid::new_v4());
        let trace = wrapper.0.as_mut().unwrap();
        Arc::get_mut(&mut trace.context).unwrap().output = Some(output.clone());
        trace.event("started");
        (wrapper, output)
    }
}

fn terminal_token(state: &str) -> Option<&'static str> {
    Some(match state {
        "completed" => "completed",
        "failed" => "failed",
        "cancelled" => "cancelled",
        "interrupted" => "interrupted",
        _ => return None,
    })
}

impl Drop for UploadTrace {
    fn drop(&mut self) {
        if let Some(trace) = &self.0 {
            trace.event("stopped");
        }
    }
}

impl Trace {
    fn event(&self, outcome: &'static str) {
        self.context.event(self.stage, outcome);
    }
}

impl TraceContext {
    fn event(&self, stage: &'static str, outcome: &'static str) {
        self.event_with_reason(stage, outcome, None);
    }

    fn event_with_reason(
        &self,
        stage: &'static str,
        outcome: &'static str,
        reason: Option<&'static str>,
    ) {
        #[cfg(test)]
        if let Some(output) = &self.output {
            self.write_event(&mut *output.lock().unwrap(), stage, outcome, reason);
            return;
        }
        self.write_event(std::io::stderr().lock(), stage, outcome, reason);
    }

    fn write_event(
        &self,
        mut output: impl Write,
        stage: &'static str,
        outcome: &'static str,
        reason: Option<&'static str>,
    ) {
        let _ = writeln!(
            output,
            "[QuickSave upload] {} trace={} action={} stage={} outcome={} elapsed_ms={}{}{}",
            chrono::Utc::now().to_rfc3339(),
            self.id,
            self.action,
            stage,
            outcome,
            self.started.elapsed().as_millis(),
            if reason.is_some() { " reason=" } else { "" },
            reason.unwrap_or_default(),
        );
    }
}
