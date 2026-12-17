// SPDX-License-Identifier: GPL-3.0-only
//! Windows completion uses the source projection and original signed Tracker work.
//! Only historical transfer retries have a persisted locator.
use crate::{dto, OperationGuard, RetryPlan, ServiceTracking, WorkspaceService};
use anyhow::{ensure, Context, Result};
use quicksave_noland::capture_control::{
    CaptureScope, FrozenCaptureNode, NativeCaptureController, NativeFullScopeAuthority,
    PreparedCaptureReceipt,
};
use quicksave_tracking::{NativeCaptureReceipt, NativeFrozenWork};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use uuid::Uuid;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Locator {
    pub binding: Value,
    scope: String,
}

impl Locator {
    pub(super) fn from_source(
        id: Uuid,
        mut binding: Value,
        snapshot: &Value,
    ) -> Result<Option<Self>> {
        let record = dto::software_record(snapshot, dto::id(&binding, "softwareId")?)?;
        let provider = dto::id(&binding, "providerId")?;
        let Some(reference) = crate::ordinary_retry::pending_reference(record, provider) else {
            return Ok(None);
        };
        let pending = &reference["scope"];
        if pending["stage"] != "source_receipt_accepted" || pending["workId"] != binding["workId"] {
            return Ok(None);
        }
        binding["sourceId"] = json!(id);
        binding["version"] = json!(1);
        for key in ["generation", "automatic", "originalReferenceHash"] {
            binding[key] = pending[key].clone();
        }
        let mut locator = Self {
            binding,
            scope: String::new(),
        };
        locator.scope = WorkspaceService::transfer_scope_from(snapshot, &locator.params())?;
        Ok(Some(locator))
    }

    #[cfg(test)]
    pub(super) fn freeze(id: Uuid, plan: &RetryPlan, original: &NativeFrozenWork) -> Result<Self> {
        original.revalidate()?;
        let work = original.work()?;
        dto::bounded(&work, dto::MAX_WORK_BYTES)?;
        ensure!(
            work["captureSource"]["stage"] == "awaiting_native_capture_receipt"
                && original.accepted_receipt()?.is_none()
                && work["softwareId"] == plan.params["softwareId"]
                && work["providerId"] == plan.params["providerId"]
                && work["automatic"].as_bool()
                    == Some(plan.params.get("_manualUploadScope").is_none()),
            "Windows retry locator does not bind the original native work"
        );
        let locator = Self {
            binding: json!({
                "version":1,"sourceId":id,"softwareId":work["softwareId"],"providerId":work["providerId"],
                "automatic":work["automatic"],"workId":work["workId"],"generation":work["generation"],
                "workDigest":dto::fingerprint(&work)?,
                "originalReferenceHash":dto::fingerprint(&original.header()?["frameReference"])?
            }),
            scope: plan.scope.clone(),
        };
        locator.validate(id)?;
        Ok(locator)
    }

    pub(super) fn validate(&self, id: Uuid) -> Result<()> {
        ensure!(
            self.binding["version"] == 1
                && self.binding["sourceId"] == id.to_string()
                && self.binding["generation"].as_u64().is_some()
                && self.binding["automatic"].as_bool().is_some(),
            "Invalid original Windows capture locator"
        );
        for field in ["workId", "softwareId", "providerId"] {
            dto::id(&self.binding, field)?;
        }
        Ok(())
    }

    pub(super) fn params(&self) -> Value {
        let mut params = dto::copy_fields(&self.binding, &["softwareId", "providerId"]);
        params["_nativeOrdinarySource"] = self.binding["sourceId"].clone();
        if self.binding["automatic"] == false {
            params["_manualUploadScope"] = json!(self.scope);
        }
        params
    }

    pub(super) fn scope(&self) -> &str {
        &self.scope
    }

    pub(super) fn check_snapshot(&self, snapshot: &Value) -> Result<()> {
        ensure!(
            self.scope() == WorkspaceService::transfer_scope_from(snapshot, &self.params())?,
            "The original approved provider/root scope changed; obtain a new native approval"
        );
        Ok(())
    }

    pub(super) fn kind(&self) -> &'static str {
        if self.binding["automatic"] == true {
            "autosave"
        } else {
            "upload"
        }
    }

    /// Cheap projection only. A persisted stage/ID is not a receipt or an
    /// acknowledgement; native dispatch reloads the authenticated frame.
    pub(super) fn pending_completion_hint(&self, snapshot: &Value) -> Result<bool> {
        self.check_snapshot(snapshot)?;
        let record = dto::software_record(snapshot, dto::id(&self.binding, "softwareId")?)?;
        let provider = dto::id(&self.binding, "providerId")?;
        Ok([
            &record["pendingWork"],
            &record["backupDestinations"][provider]["pendingWork"],
        ]
        .iter()
        .any(|reference| {
            let scope = &reference["scope"];
            scope["stage"] == "source_receipt_accepted"
                && scope["providerId"] == provider
                && scope["workId"] == self.binding["workId"]
                && scope["generation"] == self.binding["generation"]
                && scope["originalReferenceHash"] == self.binding["originalReferenceHash"]
        }))
    }

    pub(super) fn original(
        &self,
        tracking: &dyn ServiceTracking,
        record: &Value,
    ) -> Result<Arc<NativeFrozenWork>> {
        let work_id = dto::id(&self.binding, "workId")?;
        let generation = self.binding["generation"]
            .as_u64()
            .context("Original generation is missing")?;
        let original = tracking.original_work(record, work_id, generation)?;
        original.revalidate()?;
        let header = original.header()?;
        let reference = &header["frameReference"];
        let original_reference = if original.accepted_receipt()?.is_some() {
            reference["scope"]["originalReferenceHash"].clone()
        } else {
            json!(dto::fingerprint(reference)?)
        };
        ensure!(
            (if let Some(digest) = self.binding.get("workDigest") {
                digest == &dto::fingerprint(original.request())?
            } else {
                original.accepted_receipt()?.is_some()
            }) && self.binding["originalReferenceHash"] == original_reference,
            "Original Windows Tracker frame changed"
        );
        Ok(original)
    }

    pub(super) fn load_work(
        &self,
        tracking: &dyn ServiceTracking,
        record: &Value,
    ) -> Result<Value> {
        self.original(tracking, record)?.work()
    }
}

impl WorkspaceService {
    pub(super) async fn run_windows_completion(
        &self,
        attempt: &str,
        plan: RetryPlan,
        mut lifetime: OperationGuard,
    ) {
        self.patch_operation(
            attempt,
            json!({"state":"running","phase":"reconciling","canCancel":false,"canRetry":false}),
        );
        let result = self.reattach_windows_completion(attempt, &plan).await;
        match result {
            Ok((work, guard, _lease)) => {
                // Keep the current native source pin/grants through local ack.
                let verified = Self::check_publication_guard(&guard).await;
                if verified.is_err() {
                    self.finish_with_message(
                        attempt,
                        "failed",
                        true,
                        Some(dto::UNVERIFIED_CAPTURE_COMPLETION),
                    );
                } else if self.acknowledge_windows_retry(&plan, &work).await.is_ok() {
                    self.finish_with_message(attempt, "completed", false, None);
                } else {
                    self.lifetime
                        .finalization_blocked
                        .store(true, Ordering::Release);
                    self.patch_operation(attempt, json!({"state":"failed","phase":"durable_finalization_required",
                        "canCancel":false,"canRetry":false,"error":dto::UNVERIFIED_CAPTURE_COMPLETION}));
                }
            }
            Err(_) => self.finish_with_message(
                attempt,
                "failed",
                true,
                Some(dto::UNVERIFIED_CAPTURE_COMPLETION),
            ),
        }
        lifetime.finalized = !self.lifetime.finalization_blocked.load(Ordering::Acquire);
    }

    async fn reattach_windows_completion(
        &self,
        attempt: &str,
        plan: &RetryPlan,
    ) -> Result<(Value, crate::PublishGuard, crate::PublicationLease)> {
        let source = dto::id(&plan.params, "_nativeOrdinarySource")?;
        let operation = dto::canonical_operation_uuid(source)?;
        let locator = self
            .read_ordinary_retry(source)
            .await?
            .context("Original Windows locator unavailable")?;
        let snapshot = self.snapshot()?;
        locator.check_snapshot(&snapshot)?;
        ensure!(
            locator.scope() == plan.scope
                && self
                    .engine
                    .original_windows_completion_ready(operation)
                    .await?,
            "Original Windows source operation is not terminal and drained"
        );
        let record = dto::software_record(&snapshot, dto::id(&plan.params, "softwareId")?)?.clone();
        let tracking = self.tracking.clone();
        let lookup_record = record.clone();
        let original = tokio::task::spawn_blocking(move || {
            locator.original(tracking.as_ref(), &lookup_record)
        })
        .await
        .context("Windows completion Tracker reader did not join")??;
        let seal = original
            .accepted_receipt()?
            .context("The original Windows receipt was not previously accepted")?;
        let work = original.work()?;
        let pin = self.pin(record).await?;
        let (guard, lease) = self.publication_guard(attempt, plan, &work, pin);
        Self::check_publication_guard(&guard).await?;
        let access = self
            .completion_access(dto::id(&work, "providerId")?, source)
            .await?;
        let receipt = self
            .engine
            .recover_completed_windows_capture(access, operation, original.clone(), guard.clone())
            .await?;
        Self::check_publication_guard(&guard).await?;
        attach_completed(self.tracking.clone(), original, receipt, seal, operation).await?;
        Ok((work, guard, lease))
    }
}

pub(super) async fn attach_completed(
    tracking: Arc<dyn ServiceTracking>,
    original: Arc<NativeFrozenWork>,
    receipt: Arc<dyn quicksave_tracking::NativeCaptureReceipt>,
    seal: Value,
    operation: Uuid,
) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        receipt.verify_committed()?;
        let evidence = receipt.evidence()?;
        let auth = &evidence["sourceExpectedManifestAuth"];
        ensure!(
            auth["operationId"] == operation.to_string()
                && seal["scope"]["sourceExpectedManifestAuthHash"] == dto::fingerprint(auth)?,
            "Windows COMMITTED proof differs from the original accepted source envelope"
        );
        let attached = tracking.resume_pending(original, receipt)?;
        ensure!(
            attached["originalWorkRestored"] == true
                && attached["workId"] == seal["scope"]["workId"]
                && attached["generation"] == seal["scope"]["generation"]
                && attached["captureSource"]["captureReceipt"] == seal,
            "Completion-only recovery changed the original Tracker identity or receipt"
        );
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("Windows completion Tracker reattachment did not join")?
}

pub(super) struct RecoveredController {
    tracking: Arc<dyn ServiceTracking>,
    original: Arc<NativeFrozenWork>,
    work_id: String,
    generation: u64,
    metadata_identity: String,
    full: Option<Arc<FrozenFullScope>>,
    committed: Arc<AtomicBool>,
}

impl RecoveredController {
    pub(super) fn new(
        tracking: Arc<dyn ServiceTracking>,
        original: Arc<NativeFrozenWork>,
        committed: Arc<AtomicBool>,
    ) -> Result<Self> {
        let header = original.header()?;
        let full = if header["fullScope"] == true {
            Some(Arc::new(FrozenFullScope(
                original.clone(),
                original.full_scope_evidence()?,
            )))
        } else {
            None
        };
        Ok(Self {
            tracking,
            original,
            work_id: dto::id(&header, "workId")?.into(),
            generation: header["generation"]
                .as_u64()
                .context("Original generation is missing")?,
            metadata_identity: dto::text(&header, "metadataIdentity", 512)?.into(),
            full,
            committed,
        })
    }
}

struct FrozenFullScope(Arc<NativeFrozenWork>, Value);
impl NativeFullScopeAuthority for FrozenFullScope {
    fn evidence(&self) -> Result<Value> {
        Ok(self.1.clone())
    }
    fn revalidate(&self) -> Result<()> {
        self.0.revalidate()
    }
}

struct RecoveredReceipt(Arc<PreparedCaptureReceipt>, Arc<AtomicBool>);
impl NativeCaptureReceipt for RecoveredReceipt {
    fn evidence(&self) -> Result<Value> {
        self.0.evidence()
    }
    fn revalidate(&self) -> Result<()> {
        self.0.revalidate()
    }
    fn immutable_prepared_capture(&self) -> bool {
        true
    }
    fn verify_committed(&self) -> Result<()> {
        // Private per-attempt latch, set by WorkspaceService only after the
        // actual Windows COMMITTED/drained verifier returns this exact work.
        ensure!(
            self.1.load(Ordering::Acquire),
            "The exact Windows COMMITTED capture has not been authenticated"
        );
        self.0.revalidate()
    }
}

impl NativeCaptureController for RecoveredController {
    fn node_page(&self, _: &CaptureScope, _: usize, _: usize) -> Result<Vec<FrozenCaptureNode>> {
        anyhow::bail!("Windows retry must not freeze a replacement selection")
    }

    fn full_scope_authority(
        &self,
        scope: &CaptureScope,
    ) -> Result<Option<Arc<dyn NativeFullScopeAuthority>>> {
        ensure!(
            scope.work_id == self.work_id && scope.metadata_identity == self.metadata_identity,
            "Windows retry requested a different full scope"
        );
        Ok(self
            .full
            .clone()
            .map(|owner| owner as Arc<dyn NativeFullScopeAuthority>))
    }

    fn accept(&self, receipt: Arc<PreparedCaptureReceipt>) -> Result<()> {
        receipt.revalidate()?;
        let attached = self.tracking.resume_pending(
            self.original.clone(),
            Arc::new(RecoveredReceipt(receipt, self.committed.clone())),
        )?;
        ensure!(
            attached["workId"] == self.work_id
                && attached["generation"] == self.generation
                && attached["originalWorkRestored"] == true,
            "Windows retry did not restore the exact Tracker work"
        );
        if let Some(seal) = self.original.accepted_receipt()? {
            ensure!(
                attached["captureSource"]["captureReceipt"] == seal,
                "Windows retry replaced its original Tracker receipt"
            );
        }
        Ok(())
    }

    fn verify_publication(&self) -> Result<()> {
        self.original.revalidate()?;
        let verified = self
            .tracking
            .call("verify_capture_receipt", &json!({"workId":self.work_id}))?;
        ensure!(
            verified["verified"] == true
                && verified["workId"] == self.work_id
                && verified["generation"] == self.generation,
            "Windows retry receipt did not verify for publication"
        );
        Ok(())
    }
}
