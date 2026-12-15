// SPDX-License-Identifier: GPL-3.0-only
//! Trusted Rust-only source receipt handoff. No webview implements these traits.

use crate::{boundary as dto, interfaces::ServiceTracking};
use anyhow::{ensure, Context, Result};
use quicksave_noland::capture_control::{
    CaptureScope, FrozenCaptureNode, NativeCaptureController, NativeFullScopeAuthority,
    PreparedCaptureReceipt,
};
use serde_json::{json, Value};
use std::sync::Arc;

pub(super) struct CaptureController {
    tracking: Arc<dyn ServiceTracking>,
    work_id: String,
    app_id: String,
    metadata_identity: String,
    full_scope: Option<Arc<FullScopeOwner>>,
    original: Option<Arc<quicksave_tracking::NativeFrozenWork>>,
}

impl CaptureController {
    pub fn new(tracking: Arc<dyn ServiceTracking>, work: &Value) -> Result<Self> {
        ensure!(
            work["captureSource"]["stage"] == "awaiting_native_capture_receipt",
            "Source capture requires metadata-only frozen work"
        );
        let work_id = dto::id(work, "workId")?.to_owned();
        let app_id = source_app_key(work)?.to_owned();
        let selection = &work["captureSource"]["selectionKind"];
        ensure!(
            !work["sourceIdentity"].is_null()
                || selection == "full_scope"
                || (selection == "selected_nodes" && work["automatic"] == false),
            "Manual backups require approved whole-root authority or an explicit selected-node capture"
        );
        let full_scope = if selection == "full_scope" {
            let evidence = tracking.call("full_scope_evidence", &json!({"workId":work_id}))?;
            dto::bounded(&evidence, dto::MAX_WORK_BYTES)?;
            Some(Arc::new(FullScopeOwner {
                tracking: tracking.clone(),
                work_id: work_id.clone(),
                evidence,
            }))
        } else {
            None
        };
        Ok(Self {
            tracking,
            original: None,
            full_scope,
            work_id,
            app_id,
            metadata_identity: dto::text(
                &work["captureSource"]["metadataSelection"],
                "metadataIdentity",
                512,
            )?
            .into(),
        })
    }

    pub fn with_original(mut self, original: Arc<quicksave_tracking::NativeFrozenWork>) -> Self {
        self.original = Some(original);
        self
    }
}

pub(super) fn source_app_key(work: &Value) -> Result<&str> {
    // Registry product keys can contain backslashes. Use the exact canonical
    // identity when present; only the reserved manual namespace may lack it.
    let instance = dto::text(work, "appId", 512)?;
    let source = work.get("sourceIdentity").filter(|value| !value.is_null());
    let key = quicksave_tracking::capture_storage_key(instance, source)?;
    if source.is_none() {
        let authorization = &work["authorization"];
        let scope = &authorization["trackingScope"];
        ensure!(
            scope["appId"] == instance
                && scope["softwareId"] == work["softwareId"]
                && scope["sourceIdentity"].is_null()
                && scope["autoEnrollment"].is_null()
                && authorization["trackingGrant"].is_object(),
            "manual capture namespace differs from the frozen tracking approval"
        );
    }
    Ok(key)
}

struct FullScopeOwner {
    tracking: Arc<dyn ServiceTracking>,
    work_id: String,
    evidence: Value,
}
impl NativeFullScopeAuthority for FullScopeOwner {
    fn evidence(&self) -> Result<Value> {
        Ok(self.evidence.clone())
    }
    fn revalidate(&self) -> Result<()> {
        let current = self
            .tracking
            .call("full_scope_evidence", &json!({"workId":self.work_id}))?;
        ensure!(
            current == self.evidence,
            "The original native full-snapshot work/omission authority changed"
        );
        Ok(())
    }
}

struct Receipt(Arc<PreparedCaptureReceipt>);
impl quicksave_tracking::NativeCaptureReceipt for Receipt {
    fn evidence(&self) -> Result<Value> {
        self.0.evidence()
    }
    fn revalidate(&self) -> Result<()> {
        self.0.revalidate()
    }
    fn immutable_prepared_capture(&self) -> bool {
        // Only constructed below after the actual source authenticates its
        // immutable prepared revision. Every use still calls revalidate().
        true
    }
}

impl NativeCaptureController for CaptureController {
    fn full_scope_authority(
        &self,
        scope: &CaptureScope,
    ) -> Result<Option<Arc<dyn NativeFullScopeAuthority>>> {
        ensure!(
            scope.work_id == self.work_id && scope.metadata_identity == self.metadata_identity,
            "Native full-scope work identity changed"
        );
        Ok(self
            .full_scope
            .clone()
            .map(|authority| authority as Arc<dyn NativeFullScopeAuthority>))
    }
    fn node_page(
        &self,
        scope: &CaptureScope,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<FrozenCaptureNode>> {
        ensure!(
            scope.work_id == self.work_id && scope.metadata_identity == self.metadata_identity,
            "The source requested a different frozen tracker scope"
        );
        if let Some(original) = &self.original {
            return original
                .typed_node_page(offset, limit)?
                .into_iter()
                .map(|node| typed_capture_node(&self.app_id, node))
                .collect();
        }
        let page = self.tracking.call("prepared_node_listing", &json!({
            "workId":self.work_id,
            "cursor":format!("{}:{}:{offset}",self.work_id,self.metadata_identity),"limit":limit,
        }))?;
        let nodes = page["nodes"]
            .as_array()
            .context("Frozen native node page is unavailable")?;
        ensure!(
            nodes.len() <= limit && page["metadataIdentity"] == self.metadata_identity,
            "Native frozen node page changed scope or exceeded its bound"
        );
        nodes
            .iter()
            .map(|node| {
                let root = dto::id(node, "rootId")?;
                Ok(FrozenCaptureNode {
                    id: dto::id(node, "id")?.into(),
                    root_id: root.into(),
                    logical_root: quicksave_noland::native_capture_root_token(&self.app_id, root)?,
                    path: dto::text(node, "path", 32_768)?.into(),
                    kind: dto::text(node, "kind", 32)?.into(),
                    size: node["size"]
                        .as_u64()
                        .context("Native node size is missing")?,
                    link_target_hash: node
                        .get("linkTargetHash")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    stamp: serde_json::from_value(node["stamp"].clone())
                        .context("Complete native source stamp is missing")?,
                })
            })
            .collect()
    }
    fn reuse_epoch(&self, scope: &CaptureScope) -> Result<Option<String>> {
        ensure!(scope.work_id == self.work_id, "Native reuse scope changed");
        let result = self
            .tracking
            .call("capture_reuse_epoch", &json!({"workId":self.work_id}))?;
        Ok(result["epoch"].as_str().map(str::to_owned))
    }
    fn accept(&self, receipt: Arc<PreparedCaptureReceipt>) -> Result<()> {
        receipt.revalidate()?;
        self.tracking
            .accept_capture_receipt(&self.work_id, Arc::new(Receipt(receipt)))
            .map_err(|error| {
                if std::env::var_os("QUICKSAVE_DEV_UPLOAD_TIMING").as_deref()
                    == Some(std::ffi::OsStr::new("1"))
                {
                    // Only fixed categories cross the diagnostics boundary.
                    // Never print a receipt, source path or arbitrary error text.
                    let reason = error.chain().find_map(|cause| match cause.to_string().as_str() {
                        "indexed native metadata changed while the source prepared its initial frozen capture" => Some("live_metadata_changed"),
                        "source events/uncertainty changed while the engine prepared capture" => Some("observation_epoch_changed"),
                        "source receipt identity/path/kind/size/stamp differs from frozen native metadata" => Some("selected_node_mismatch"),
                        "actual prepared source added/omitted selected nodes" => Some("selected_node_count"),
                        "source capture selection/provider changed" => Some("scope_changed"),
                        "native capture tracking grant was revoked" => Some("grant_revoked"),
                        "capture receipt is already frozen for this work" => Some("receipt_already_accepted"),
                        _ => None,
                    }).unwrap_or("receipt_validation_failed");
                    eprintln!("[QuickSave capture receipt] work={} outcome=rejected reason={reason}", self.work_id);
                }
                error
            })?;
        Ok(())
    }
    fn verify_publication(&self) -> Result<()> {
        self.tracking
            .call("verify_capture_receipt", &json!({"workId":self.work_id}))?;
        Ok(())
    }
}

pub(super) fn typed_capture_node(
    app: &str,
    node: quicksave_tracking::NativeMetadataNode<'_>,
) -> Result<FrozenCaptureNode> {
    use quicksave_tracking::NativeMetadataNodeKind;
    Ok(FrozenCaptureNode {
        id: node.id.into(),
        root_id: node.root_id.into(),
        logical_root: quicksave_noland::native_capture_root_token(app, node.root_id)?,
        path: node.path.into(),
        kind: match node.kind {
            NativeMetadataNodeKind::File => "file",
            NativeMetadataNodeKind::Directory => "directory",
            NativeMetadataNodeKind::Symlink => "symlink",
        }
        .into(),
        size: node.size,
        stamp: quicksave_noland::capture_control::CaptureStamp {
            device: node.stamp.device,
            file_id: node.stamp.file_id,
            size: node.stamp.size,
            modified_seconds: node.stamp.modified_seconds,
            modified_nanoseconds: node.stamp.modified_nanoseconds,
            changed_seconds: node.stamp.changed_seconds,
            changed_nanoseconds: node.stamp.changed_nanoseconds,
        },
        link_target_hash: node
            .link_target_hash
            .map(|hash| blake3::Hash::from(hash).to_hex().to_string()),
    })
}
