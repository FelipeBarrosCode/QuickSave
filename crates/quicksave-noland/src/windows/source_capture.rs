// SPDX-License-Identifier: GPL-3.0-only
//! Native authority adapter for No Land's original-capture recovery.
//! The source resume implementation owns proof reconstruction and validation.
use super::*;
use noland_state_agent::native_capture::{
    self, resume::NativeOriginalCaptureAuthority, NativeCaptureNode, NativeCaptureReceipt,
    NativeCaptureScope, NativeCaptureSink,
};
use quicksave_tracking::{NativeFrozenWork, NativeMetadataNodeKind};

impl CaptureOrigin {
    pub(super) fn from_work(work: &Value) -> Result<Self> {
        Ok(Self {
            generation: work["generation"]
                .as_u64()
                .context("original generation missing")?,
            automatic: work["automatic"]
                .as_bool()
                .context("original trigger missing")?,
            authorization: work["authorization"].clone(),
        })
    }
}

impl RootSpec {
    pub(super) fn approved_root(&self) -> noland_state_agent::native_host::ApprovedNativeRoot {
        noland_state_agent::native_host::ApprovedNativeRoot {
            id: self.id.clone(),
            path: self.path.clone(),
            role: self.role,
            allowed_files: self.allowed_files.clone(),
            expected_identity: Some(noland_restore::NativeObjectId {
                device: self.identity.device,
                file_id: self.identity.file_id,
            }),
        }
    }
}

struct Original {
    work: Arc<NativeFrozenWork>,
    evidence: Arc<Value>,
    app: AppId,
    scope: CaptureScope,
}

fn recovery_error(_: anyhow::Error) -> StateError {
    StateError::Conflict("original native capture authority changed".into())
}

impl NativeOriginalCaptureAuthority for Original {
    fn revalidate(&self) -> noland_state_core::Result<()> {
        self.work.revalidate().map_err(recovery_error)
    }
    fn original_evidence(&self) -> noland_state_core::Result<Arc<Value>> {
        self.revalidate()?;
        Ok(self.evidence.clone())
    }
    fn verify_recovered(&self, evidence: &Value) -> noland_state_core::Result<()> {
        self.revalidate()?;
        if evidence != self.evidence.as_ref() {
            return Err(StateError::Integrity(
                "original capture evidence changed".into(),
            ));
        }
        Ok(())
    }
}

struct FullScope(Arc<NativeFrozenWork>);
impl native_capture::NativeFullScopeAuthority for FullScope {
    fn evidence(&self) -> noland_state_core::Result<Value> {
        self.0.full_scope_evidence().map_err(recovery_error)
    }
    fn revalidate(&self) -> noland_state_core::Result<()> {
        self.0.revalidate().map_err(recovery_error)
    }
}

impl NativeCaptureSink for Original {
    fn node_page(
        &self,
        scope: &NativeCaptureScope,
        offset: usize,
        limit: usize,
    ) -> noland_state_core::Result<Vec<NativeCaptureNode>> {
        if scope != &self.scope {
            return Err(StateError::Conflict(
                "original capture scope changed".into(),
            ));
        }
        self.work
            .typed_node_page(offset, limit)
            .map_err(recovery_error)?
            .into_iter()
            .map(|node| {
                Ok(NativeCaptureNode {
                    id: node.id.into(),
                    root_id: node.root_id.into(),
                    logical_root: noland_state_agent::native_host::native_root_token(
                        &self.app,
                        node.root_id,
                    ),
                    path: node.path.into(),
                    kind: match node.kind {
                        NativeMetadataNodeKind::File => "file",
                        NativeMetadataNodeKind::Directory => "directory",
                        NativeMetadataNodeKind::Symlink => "symlink",
                    }
                    .into(),
                    size: node.size,
                    stamp: node.stamp.clone().into(),
                    link_target_hash: node
                        .link_target_hash
                        .map(|hash| blake3::Hash::from(hash).to_hex().to_string()),
                })
            })
            .collect()
    }
    fn full_scope_authority(
        &self,
        scope: &NativeCaptureScope,
    ) -> noland_state_core::Result<Option<Arc<dyn native_capture::NativeFullScopeAuthority>>> {
        if scope != &self.scope {
            return Err(StateError::Conflict("original full scope changed".into()));
        }
        Ok(scope.full_scope.as_ref().map(|_| {
            Arc::new(FullScope(self.work.clone()))
                as Arc<dyn native_capture::NativeFullScopeAuthority>
        }))
    }
    fn accept(&self, receipt: Arc<NativeCaptureReceipt>) -> noland_state_core::Result<()> {
        // Completion-only: verify the existing Tracker capability before the
        // caller reattaches the returned receipt. Never mint replacement grants.
        receipt.revalidate()?;
        self.verify_recovered(&receipt.evidence()?)
    }
}

impl NativeEngine {
    pub fn failed_capture_can_be_replaced(&self, app: &str, work: Uuid) -> Result<bool> {
        self.inner
            .native_failed_capture_can_be_replaced(&AppId(app.into()), work)
            .map_err(source_error)
    }

    pub(super) fn recover_source_capture(
        &self,
        mut private: PrivateAccess,
        row: OperationRecord,
        original: Arc<NativeFrozenWork>,
        guard: PublishGuard,
        seal: &Value,
    ) -> Result<Arc<dyn quicksave_tracking::NativeCaptureReceipt>> {
        // No second Windows plan: the source cache authenticates the exact
        // selection, and the original device grant owns the root identities.
        let operation = row.operation_id;
        let manifest = self
            .inner
            .native_completed_capture_manifest(operation, &private.session, &private.master)
            .map_err(source_error)?;
        let selection =
            <noland_state_agent::native_host::NativeSelection as serde::Deserialize>::deserialize(
                &manifest.environment["quicksave_native"]["selection"],
            )?;
        let scope = selection
            .capture_scope
            .as_ref()
            .context("original capture scope missing")?;
        let work = original.request();
        ensure!(
            work["appId"].as_str() == selection.software_instance_id.as_deref()
                && work["providerId"] == private.provider
                && work["workId"] == scope.work_id
                && work["captureSource"]["metadataSelection"]["metadataIdentity"]
                    == scope.metadata_identity
                && capture_coverage(work)? == selection.coverage,
            "original source capture differs from device-authenticated work"
        );
        let app = &manifest.app.app_id;
        let roots = work["roots"]
            .as_array()
            .context("original roots missing")?
            .iter()
            .map(|value| {
                let id = identifier(value, "id")?;
                Ok(RootSpec {
                    logical: logical_token(app.as_str(), &id),
                    id,
                    path: serde_json::from_value(value["path"].clone())?,
                    identity: serde_json::from_value(value["identity"].clone())?,
                    allowed_files: serde_json::from_value(value["allowedFiles"].clone())?,
                    role: NativeRootRole::parse(
                        value["role"].as_str().context("root role missing")?,
                    )?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let plan = FrozenPlan {
            version: 1,
            api: 22,
            operation,
            instance: manifest.source.instance_id,
            provider: private.provider.clone(),
            storage: private.session.root_cache_key(),
            created_at: row.created_at,
            work: Work::SourceUpload {
                software: identifier(work, "softwareId")?,
                software_instance_id: work["appId"]
                    .as_str()
                    .context("original instance missing")?
                    .into(),
                app: app.clone(),
                name: manifest.app.display_name.clone(),
                source_identity: serde_json::from_value(work["sourceIdentity"].clone())?,
                roots,
                scope: scope.clone(),
                origin: CaptureOrigin::from_work(work)?,
            },
        };
        let store = completion::workspace(&self.inner)?;
        completion::check_current(&store, &plan, &private, seal, &|kind, scope, grant| {
            store.verify_grant(kind, scope, grant)
        })?;
        let evidence =
            read_accepted_capture_evidence(&self.inner, &plan, seal, Some(manifest.bundle_id))?;
        let owner = Arc::new(Original {
            work: original,
            evidence: Arc::new(evidence.clone()),
            app: app.clone(),
            scope: scope.clone(),
        });
        let Work::SourceUpload {
            roots,
            source_identity,
            name,
            ..
        } = &plan.work
        else {
            unreachable!()
        };
        self.inner
            .native_register_for_child(
                source_identity
                    .clone()
                    .unwrap_or_else(|| AppIdentity::new(app.clone(), name)),
                roots.iter().map(RootSpec::approved_root).collect(),
                Some(operation),
            )
            .map_err(source_error)?;
        let receipt = native_capture::resume::reattach_original_capture(
            &self.inner,
            operation,
            &selection,
            &private.master,
            &manifest,
            owner.clone(),
            owner,
        )
        .map_err(source_error)?;
        if let Some(lifecycle) = private.lifecycle.take() {
            lifecycle.invalidate()?;
        }
        if let Some(sink) = private._sink.take() {
            sink.invalidate().map_err(source_error)?;
        }
        guard()?;
        let revalidate: PublishGuard = Arc::new(move || {
            guard()?;
            receipt.revalidate().map_err(source_error)
        });
        Ok(Arc::new(VerifiedCompletedCapture {
            evidence,
            revalidate,
        }))
    }
}
