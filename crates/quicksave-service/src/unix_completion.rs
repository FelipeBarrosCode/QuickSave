// SPDX-License-Identifier: GPL-3.0-only
//! Ordinary Unix completion-only recovery, separate from capture retry admission.
use crate::{
    dto, ordinary_retry::Locator, OperationGuard, PublicationLease, PublishGuard, RetryPlan,
    WorkspaceService,
};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;

/// Cheap projection from a device-authenticated locator and the workspace
/// reference. This never opens Tracker frames or reads provider state.
pub(super) fn pending_completion_hint(locator: &Locator, snapshot: &Value) -> Result<bool> {
    locator.check_snapshot(snapshot)?;
    let record = dto::software_record(snapshot, dto::id(&locator.binding, "softwareId")?)?;
    let provider = dto::id(&locator.binding, "providerId")?;
    let capture = &locator.binding["capture"];
    Ok([
        &record["pendingWork"],
        &record["backupDestinations"][provider]["pendingWork"],
    ]
    .iter()
    .any(|reference| {
        let scope = &reference["scope"];
        scope["stage"] == "source_receipt_accepted"
            && scope["providerId"] == provider
            && scope["workId"] == capture["workId"]
            && scope["generation"] == capture["generation"]
            && scope["originalReferenceHash"] == capture["metadataFrameDigest"]
    }))
}

impl WorkspaceService {
    pub(super) async fn run_unix_completion(
        &self,
        attempt: &str,
        plan: RetryPlan,
        mut lifetime: OperationGuard,
    ) {
        self.patch_operation(
            attempt,
            json!({"state":"running","phase":"reconciling","canCancel":false,"canRetry":false}),
        );
        match self.reattach_unix_completion(attempt, &plan).await {
            Ok((work, guard, _lease)) => {
                if Self::check_publication_guard(&guard).await.is_err() {
                    self.finish_with_message(
                        attempt,
                        "failed",
                        true,
                        Some(dto::UNVERIFIED_CAPTURE_COMPLETION),
                    );
                } else if self.acknowledge_unix_completion(&plan, &work).await.is_ok() {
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

    async fn reattach_unix_completion(
        &self,
        attempt: &str,
        plan: &RetryPlan,
    ) -> Result<(Value, PublishGuard, PublicationLease)> {
        let source = dto::id(&plan.params, "_nativeOrdinarySource")?;
        let operation = dto::canonical_operation_uuid(source)?;
        let locator = self
            .read_ordinary_retry(source)
            .await?
            .context("Original ordinary locator is missing")?;
        let snapshot = self.snapshot()?;
        locator.check_snapshot(&snapshot)?;
        ensure!(
            locator.scope() == plan.scope
                && self
                    .engine
                    .original_unix_completion_ready(operation)
                    .await?,
            "Original ordinary source operation is not terminal and drained"
        );
        let record = dto::software_record(&snapshot, dto::id(&plan.params, "softwareId")?)?.clone();
        let tracking = self.tracking.clone();
        let locate = locator.clone();
        let lookup_record = record.clone();
        let (original, work) = tokio::task::spawn_blocking(move || {
            let capture = &locate.binding["capture"];
            let generation = capture["generation"]
                .as_u64()
                .context("Original capture generation missing")?;
            let original =
                tracking.original_work(&lookup_record, dto::id(capture, "workId")?, generation)?;
            let work = locate.check_work(&original)?;
            ensure!(
                original.accepted_receipt()?.is_some(),
                "The original Unix receipt was not previously accepted"
            );
            Ok::<_, anyhow::Error>((original, work))
        })
        .await
        .context("Unix completion Tracker reader did not join")??;
        let pin = self.pin(record).await?;
        let (guard, lease) = self.publication_guard(attempt, plan, &work, pin);
        Self::check_publication_guard(&guard).await?;
        let mut access = self
            .completion_access(dto::id(&work, "providerId")?, source)
            .await?;
        locator.permit_provider(self.engine.retry_provider_binding(&access)?)?;
        // Retain the live writability check for Tracker authority, but never
        // hand the completion-only bridge a write-enabled session.
        access.read_only = true;
        self.engine
            .recover_completed_ordinary_capture(
                access,
                locator.binding,
                original,
                self.tracking.clone(),
                guard.clone(),
            )
            .await?;
        Ok((work, guard, lease))
    }

    async fn acknowledge_unix_completion(&self, plan: &RetryPlan, work: &Value) -> Result<()> {
        ensure!(
            plan.scope == self.source_scope(&plan.params)?,
            "Original Unix source/provider authority changed before Tracker acknowledgement"
        );
        let work_id = dto::id(work, "workId")?;
        let generation = work["generation"]
            .as_u64()
            .context("Original Unix generation is missing")?;
        let ack = self
            .tracking_call(
                "complete_upload",
                json!({"workId":work_id,"generation":generation,"success":true}),
            )
            .await?;
        ensure!(
            ack["workId"] == work_id
                && ack["generation"].as_u64() == Some(generation)
                && ack["sourceConfirmed"] == true
                && ack["historicalBaselineConfirmed"] == true
                && ack["currentGenerationConfirmed"] == false
                && ack["reconciliationRequired"] == true,
            "Tracker did not acknowledge the exact historical Unix capture"
        );
        Ok(())
    }
}
