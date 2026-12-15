// SPDX-License-Identifier: GPL-3.0-only
// Derived integration: No Land e81238a7536aae201540956ce76981364fd36595.
//! Trusted in-process bridge to actual source capture. This module intentionally
//! has no Deserialize implementation for controllers, callbacks or receipts.
//! Service code wraps PreparedCaptureReceipt in the tracker's receipt trait;
//! there is no dependency from this engine adapter back into the tracking engine.

use std::sync::Arc;

use anyhow::{ensure, Context, Result};
use noland_state_agent::{
    native_capture::{
        self, NativeCaptureNode, NativeCaptureReceipt, NativeCaptureScope, NativeCaptureSink,
    },
    native_host::{NativeCoverage, NativeFileKey, NativeSelection},
    StateAgent,
};
use noland_state_core::{AppId, StateError};
use serde_json::Value;
use uuid::Uuid;

pub use noland_state_agent::native_capture::{
    NativeCaptureNode as FrozenCaptureNode, NativeCaptureScope as CaptureScope,
    NativeCaptureStamp as CaptureStamp, NativeFullScopeBinding,
    NativeFullScopeBinding as FullScopeBinding,
};

/// Platform-neutral native Rust authority shared by both native hosts.
///
/// Obtain evidence from the SAME Tracker owner/work ID that issued its original
/// full-scope and baseline grants. Revalidate their MACs, authorization, roots,
/// provider scope and unchanged frozen evidence; never wrap incoming UI JSON.
/// Later live changes after completed stable capture must remain dirty, not be
/// treated as if this older generation saved them.
pub trait NativeFullScopeAuthority: Send + Sync + 'static {
    fn evidence(&self) -> Result<Value>;
    fn revalidate(&self) -> Result<()>;
}

/// Free-function counterpart of CaptureScope::full_scope_from_evidence.
/// Both use the exact source bounded serde-JSON/BLAKE3 binding algorithm.
pub fn full_scope_from_evidence(evidence: &Value) -> Result<FullScopeBinding> {
    CaptureScope::full_scope_from_evidence(evidence)
        .context("bind original native full-scope evidence")
}

/// The service retains its exact tracker work/provider/root authority here.
/// Pages come from Tracker::prepared_node_listing, not webview file metadata.
pub trait NativeCaptureController: Send + Sync + 'static {
    fn node_page(
        &self,
        scope: &CaptureScope,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<FrozenCaptureNode>>;
    /// An opaque native tracker-instance + uncertainty-generation proof. Never
    /// forward a webview field here. Default None keeps full content validation.
    fn reuse_epoch(&self, _scope: &CaptureScope) -> Result<Option<String>> {
        Ok(None)
    }
    /// Selected-node controllers may return None. A full scope MUST return its
    /// original native grant owner; the source refuses a missing owner, even for
    /// zero nodes. The default is absence, never successful full-scope authority.
    fn full_scope_authority(
        &self,
        _scope: &CaptureScope,
    ) -> Result<Option<Arc<dyn NativeFullScopeAuthority>>> {
        Ok(None)
    }
    /// Only an authenticated original Tracker owner may stage a pre-receipt
    /// restart. Ordinary/incoming controllers cannot assert recovery authority.
    fn revalidate_pending(&self) -> Result<()> {
        anyhow::bail!("Controller has no original pending restart authority")
    }
    fn accept(&self, receipt: Arc<PreparedCaptureReceipt>) -> Result<()>;
    /// Mandatory post-acceptance publication authority. The service implements
    /// this with Tracker::verify_capture_receipt. Call only at actual source
    /// COMMITTED/LATEST barriers, never at admission or a 4 Hz revocation poll.
    /// There is deliberately no default successful implementation.
    fn verify_publication(&self) -> Result<()>;
}

pub struct PreparedCaptureReceipt {
    owner: ReceiptOwner,
}

enum ReceiptOwner {
    Source(Arc<NativeCaptureReceipt>),
    // Explicit adapter for the existing Windows receipt format during execution
    // migration. Only the Windows engine can construct this owner.
    #[cfg(windows)]
    Windows {
        evidence: Arc<Value>,
        revalidate: Arc<dyn Fn() -> Result<()> + Send + Sync>,
    },
}

impl PreparedCaptureReceipt {
    /// Only an actual source-owned Rust receipt can enter this wrapper. The
    /// normal acceptance/publication paths still call its real revalidation.
    pub(crate) fn from_source_receipt(source: Arc<NativeCaptureReceipt>) -> Self {
        Self {
            owner: ReceiptOwner::Source(source),
        }
    }

    #[cfg(windows)]
    pub(crate) fn from_windows_receipt(
        evidence: Value,
        revalidate: Arc<dyn Fn() -> Result<()> + Send + Sync>,
    ) -> Self {
        Self {
            owner: ReceiptOwner::Windows {
                evidence: Arc::new(evidence),
                revalidate,
            },
        }
    }

    pub fn evidence(&self) -> Result<Value> {
        match &self.owner {
            ReceiptOwner::Source(source) => source
                .evidence()
                .context("read actual source capture evidence"),
            #[cfg(windows)]
            ReceiptOwner::Windows { evidence, .. } => Ok((**evidence).clone()),
        }
    }

    /// Never calls the service publication guard. That guard may itself call
    /// Tracker::verify_capture_receipt, so doing so would recurse/deadlock.
    pub fn revalidate(&self) -> Result<()> {
        match &self.owner {
            ReceiptOwner::Source(source) => source
                .revalidate()
                .context("revalidate authenticated capture proof and native root identities"),
            #[cfg(windows)]
            ReceiptOwner::Windows { revalidate, .. } => revalidate(),
        }
    }
}

pub(super) struct Sink {
    pub(super) controller: Arc<dyn NativeCaptureController>,
}

struct SourceFullScopeAuthority {
    owner: Arc<dyn NativeFullScopeAuthority>,
}

impl native_capture::NativeFullScopeAuthority for SourceFullScopeAuthority {
    fn evidence(&self) -> noland_state_core::Result<Value> {
        self.owner.evidence().map_err(|_| {
            StateError::Conflict("original native full-scope evidence is unavailable".into())
        })
    }
    fn revalidate(&self) -> noland_state_core::Result<()> {
        self.owner.revalidate().map_err(|_| {
            StateError::Conflict(
                "original native full-scope/baseline authority was revoked or changed".into(),
            )
        })
    }
}

impl NativeCaptureSink for Sink {
    fn node_page(
        &self,
        scope: &NativeCaptureScope,
        offset: usize,
        limit: usize,
    ) -> noland_state_core::Result<Vec<NativeCaptureNode>> {
        self.controller
            .node_page(scope, offset, limit)
            .map_err(|_| {
                StateError::Conflict(
                    "trusted native frozen-node authority is unavailable or changed".into(),
                )
            })
    }

    fn reuse_epoch(&self, scope: &NativeCaptureScope) -> noland_state_core::Result<Option<String>> {
        self.controller.reuse_epoch(scope).map_err(|_| {
            StateError::Conflict("native capture reuse-generation proof is unavailable".into())
        })
    }

    fn full_scope_authority(
        &self,
        scope: &NativeCaptureScope,
    ) -> noland_state_core::Result<Option<Arc<dyn native_capture::NativeFullScopeAuthority>>> {
        let authority = self.controller.full_scope_authority(scope).map_err(|_| {
            StateError::Conflict("trusted full-scope tracker authority is unavailable".into())
        })?;
        Ok(authority.map(|owner| {
            Arc::new(SourceFullScopeAuthority { owner })
                as Arc<dyn native_capture::NativeFullScopeAuthority>
        }))
    }

    fn accept(&self, receipt: Arc<NativeCaptureReceipt>) -> noland_state_core::Result<()> {
        self.controller
            .accept(Arc::new(PreparedCaptureReceipt::from_source_receipt(
                receipt,
            )))
            .map_err(|_| {
                StateError::Conflict(
                    "tracker refused the actual source capture receipt before publication".into(),
                )
            })
    }
}

/// Parent NativeEngine calls this before StartBackup, then persists these exact
/// returned keys and `scope` in NativeSelection. No local_files reconciliation,
/// tracker prehash, provider lookup or vault lookup occurs per node/chunk.
pub fn install(
    agent: &StateAgent,
    operation: Uuid,
    app: &AppId,
    scope: CaptureScope,
    controller: Arc<dyn NativeCaptureController>,
) -> Result<Vec<NativeFileKey>> {
    native_capture::install(agent, operation, app, scope, Arc::new(Sink { controller }))
        .context("install exact native source capture coordinator")
}

pub fn install_from_current_index(
    agent: &StateAgent,
    operation: Uuid,
    app: &AppId,
    scope: CaptureScope,
    controller: Arc<dyn NativeCaptureController>,
) -> Result<Vec<NativeFileKey>> {
    native_capture::install_from_current_index(
        agent,
        operation,
        app,
        scope,
        Arc::new(Sink { controller }),
    )
    .context("install current native index selection")
}

/// Use only after the source has verified absence of any prepared boundary.
/// Installation consumes original Tracker pages and checks live metadata against
/// them; it never derives new keys or scope from discovery or reconciliation.
pub(super) fn install_pending_never_prepared(
    agent: &StateAgent,
    operation: Uuid,
    app: &AppId,
    selection: &NativeSelection,
    controller: Arc<dyn NativeCaptureController>,
) -> Result<()> {
    let scope = selection
        .capture_scope
        .as_ref()
        .context("Original pending capture scope is missing")?;
    let keys = selection
        .file_keys
        .as_deref()
        .context("Original pending capture keys are missing")?;
    ensure!(
        selection.destination.is_none()
            && selection.destination_identity.is_none()
            && selection.expected_files.is_none()
            && selection.software_instance_id.is_some()
            && selection.snapshot_identity.as_deref() == Some(scope.metadata_identity.as_str())
            && selection.coverage
                == if scope.full_scope.is_some() {
                    NativeCoverage::FullApprovedScope
                } else {
                    NativeCoverage::SelectedNodes
                },
        "Original pending selection is not an exact native capture"
    );
    ensure!(
        agent.native_binding_fingerprint(app)? == selection.roots_fingerprint,
        "Original pending capture roots changed"
    );
    install(agent, operation, app, scope.clone(), controller)?;
    // Validate against the installed coordinator, not just the page count. This
    // compares every sorted key and binds the original installation identity.
    if let Err(error) = native_capture::validate_selection(
        agent,
        operation,
        scope,
        keys,
        &selection.roots_fingerprint,
        selection.coverage,
        selection.software_instance_id.as_deref(),
    ) {
        native_capture::remove(agent, operation).context("discard mismatched retry coordinator")?;
        return Err(error).context("verify original pending capture selection");
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use noland_state_agent::{
        native_host::{native_file_id, native_root_token, ApprovedNativeRoot, NativeRootRole},
        AgentConfig,
    };
    use noland_state_core::AppIdentity;
    use std::{
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt},
        sync::atomic::{AtomicUsize, Ordering},
    };

    struct FrozenPage(CaptureScope, FrozenCaptureNode, AtomicUsize);

    impl NativeCaptureController for FrozenPage {
        fn node_page(
            &self,
            scope: &CaptureScope,
            offset: usize,
            limit: usize,
        ) -> Result<Vec<FrozenCaptureNode>> {
            assert!(scope == &self.0);
            assert_eq!((offset, limit), (0, 1));
            self.2.fetch_add(1, Ordering::Relaxed);
            Ok(vec![self.1.clone()])
        }

        fn accept(&self, _: Arc<PreparedCaptureReceipt>) -> Result<()> {
            panic!("staging must not accept a receipt")
        }

        fn verify_publication(&self) -> Result<()> {
            panic!("staging must not publish")
        }
    }

    #[test]
    fn never_prepared_staging_rejects_changed_roots_and_same_count_different_keys() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?;
        let root = base.join("source");
        fs::create_dir(&root)?;
        fs::write(root.join("original"), b"frozen")?;
        let mut config = AgentConfig::isolated(base.join("agent"));
        config.native_host = true;
        config.converge_complete_backups = false;
        config.paths.ensure_dirs()?;
        for path in [&config.paths.state_root, &config.paths.packs] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
        let agent = StateAgent::boot(config)?;
        let app = AppId("quicksave:never-prepared-fixture".into());
        let root_metadata = fs::metadata(&root)?;
        let metadata = fs::metadata(root.join("original"))?;
        agent.native_register(
            AppIdentity::new(app.clone(), "Never prepared fixture"),
            vec![ApprovedNativeRoot {
                id: "data".into(),
                path: root,
                allowed_files: None,
                expected_identity: Some((root_metadata.dev(), root_metadata.ino())),
                role: NativeRootRole::Data,
            }],
        )?;
        let operation = Uuid::new_v4();
        let logical_root = native_root_token(&app, "data");
        let scope = CaptureScope {
            version: 1,
            work_id: Uuid::new_v4().to_string(),
            metadata_identity: "3".repeat(64),
            node_count: 1,
            full_scope: None,
        };
        let controller = Arc::new(FrozenPage(
            scope.clone(),
            FrozenCaptureNode {
                id: native_file_id(&logical_root, "original"),
                root_id: "data".into(),
                logical_root: logical_root.clone(),
                path: "original".into(),
                kind: "file".into(),
                size: metadata.len(),
                stamp: CaptureStamp::from_metadata(&metadata)?,
                link_target_hash: None,
            },
            AtomicUsize::new(0),
        ));
        let exact = NativeSelection {
            version: 1,
            file_keys: Some(vec![NativeFileKey {
                logical_root: logical_root.clone(),
                relative_path: "original".into(),
            }]),
            roots_fingerprint: agent.native_binding_fingerprint(&app)?,
            destination: None,
            destination_identity: None,
            snapshot_identity: Some(scope.metadata_identity.clone()),
            expected_files: None,
            capture_scope: Some(scope),
            coverage: NativeCoverage::SelectedNodes,
            software_instance_id: Some("fixture-instance".into()),
        };
        let install = |selection| {
            install_pending_never_prepared(&agent, operation, &app, selection, controller.clone())
        };
        let mut changed_roots = exact.clone();
        changed_roots.roots_fingerprint = "0".repeat(64);
        assert!(install(&changed_roots).is_err());
        assert_eq!(controller.2.load(Ordering::Relaxed), 0);
        let mut changed_keys = exact.clone();
        changed_keys.file_keys = Some(vec![NativeFileKey {
            logical_root,
            relative_path: "replacement".into(),
        }]);
        assert!(install(&changed_keys).is_err());
        assert_eq!(controller.2.load(Ordering::Relaxed), 1);
        assert!(!native_capture::is_installed(&agent, operation));
        install(&exact)?;
        assert!(native_capture::is_installed(&agent, operation));
        assert!(!agent.operations.is_running(operation));
        assert!(agent.db.get_operation(operation)?.is_none());
        Ok(())
    }
}
