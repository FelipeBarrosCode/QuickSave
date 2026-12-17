// SPDX-License-Identifier: GPL-3.0-only
//! Private, exact-ID locator for ordinary native capture recovery.
#[cfg(windows)]
pub(super) use crate::windows_retry::Locator;
#[cfg(all(unix, test))]
use crate::RetryPlan;
#[cfg(unix)]
use crate::ServiceTracking;
use crate::{
    dto, native_plans::WorkspaceOperationSigner, operations::StoreSigner, WorkspaceService,
};
use anyhow::{ensure, Context, Result};
#[cfg(unix)]
use quicksave_noland::retry_control::{supported_retry_policy, RetryProviderBinding};
use quicksave_platform::{ensure_private_directory, verify_private_file, SafeRoot};
use quicksave_state::WorkspaceStore;
#[cfg(unix)]
use quicksave_tracking::NativeFrozenWork;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
#[cfg(test)]
use std::io::Write;
use std::{io::Read, path::Path};

#[cfg(any(unix, windows))]
pub(super) fn pending_reference<'a>(record: &'a Value, provider: &str) -> Option<&'a Value> {
    [
        &record["pendingWork"],
        &record["backupDestinations"][provider]["pendingWork"],
    ]
    .into_iter()
    .find(|reference| reference["scope"]["providerId"] == provider)
}
use uuid::Uuid;

#[cfg(all(unix, test))]
use std::collections::BTreeSet;

#[cfg(unix)]
const DOMAIN: &str = "QuickSave/ordinary-capture-locator/v1";
#[cfg(windows)]
const DOMAIN: &str = "QuickSave/windows-ordinary-capture-locator/v1";
const MAX_BYTES: usize = 1024 * 1024;

pub(super) struct Store {
    root: SafeRoot,
    signer: WorkspaceOperationSigner,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    scope: Value,
    signature: Value,
}

#[cfg(unix)]
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Locator {
    pub binding: Value,
    pub policy: Value,
    scope: String,
    manual_revision: Option<String>,
    provider: [[u8; 32]; 3],
}

impl Store {
    pub(super) fn open(data: &Path, store: WorkspaceStore) -> Result<Self> {
        const DIRECTORY: &str = "ordinary-retry-v1";
        SafeRoot::open(data)?.create_dir(DIRECTORY)?; // Flush the new parent entry too.
        let path = data.join(DIRECTORY);
        ensure_private_directory(&path)?;
        let root = SafeRoot::open(&path)?;
        root.identity()?;
        Ok(Self {
            root,
            signer: WorkspaceOperationSigner::new(store),
        })
    }

    fn scope(&self, id: Uuid, payload: Value) -> Result<Value> {
        Ok(json!({"domain":DOMAIN,"operation":id,"root":self.root.identity()?,"payload":payload}))
    }

    #[cfg(test)]
    pub(super) fn write(&self, id: Uuid, locator: &Locator) -> Result<()> {
        locator.validate(id)?;
        let scope = self.scope(id, serde_json::to_value(locator)?)?;
        dto::bounded(&scope, MAX_BYTES)?;
        // Tracker has already issued this work's device grants. Do not create a
        // new signer that could hide a missing/replaced existing device key.
        let signature = self.signer.seal_existing(&scope)?;
        let bytes = serde_json::to_vec(&Envelope { scope, signature })?;
        ensure!(
            bytes.len() <= MAX_BYTES,
            "Ordinary retry locator exceeds its bound"
        );
        self.root.write_new(&format!("{id}.json"), |file| {
            verify_private_file(file)?;
            file.write_all(&bytes)?;
            Ok(())
        })?;
        ensure!(
            self.read(id)?.is_some(),
            "Durable ordinary retry locator readback failed"
        );
        Ok(())
    }

    pub(super) fn read(&self, id: Uuid) -> Result<Option<Locator>> {
        let name = format!("{id}.json");
        let (mut file, stamp) = match self.root.read_file(&name) {
            Ok(file) => file,
            Err(error)
                if error.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
                }) =>
            {
                return Ok(None)
            }
            Err(error) => return Err(error),
        };
        verify_private_file(&file)?;
        ensure!(
            stamp.size <= MAX_BYTES as u64,
            "Ordinary retry locator exceeds its bound"
        );
        let mut bytes = Vec::new();
        (&mut file)
            .take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == stamp.size,
            "Ordinary retry locator changed during read"
        );
        verify_private_file(&file)?;
        self.root.verify_file(&name, &stamp)?;
        let envelope: Envelope =
            serde_json::from_slice(&bytes).context("Invalid ordinary retry locator")?;
        let payload = &envelope.scope["payload"];
        ensure!(
            envelope.scope == self.scope(id, payload.clone())?
                && self.signer.verify(&envelope.scope, &envelope.signature)?,
            "Original ordinary retry locator authentication failed"
        );
        let locator: Locator = serde_json::from_value(payload.clone())?;
        locator.validate(id)?;
        Ok(Some(locator))
    }
}

#[cfg(unix)]
impl Locator {
    #[cfg(test)]
    pub(super) fn freeze(
        id: Uuid,
        plan: &RetryPlan,
        registration: &Value,
        original: &NativeFrozenWork,
        roots: &str,
        provider_digest: &str,
        provider: RetryProviderBinding,
    ) -> Result<Self> {
        original.revalidate()?;
        let work = original.work()?;
        dto::bounded(&work, dto::MAX_WORK_BYTES)?;
        let header = original.header()?;
        ensure!(
            original.accepted_receipt()?.is_none(),
            "Ordinary locator must precede source admission"
        );
        let ids = work["fileIds"]
            .as_array()
            .context("Original selection unavailable")?;
        let source = &work["captureSource"];
        let mode = match source["selectionKind"].as_str() {
            Some("full_scope") => "complete_application",
            Some("selected_nodes") => "custom",
            _ => anyhow::bail!("Unknown ordinary native capture mode"),
        };
        ensure!(
            source["stage"] == "awaiting_native_capture_receipt"
                && work["softwareId"] == plan.params["softwareId"]
                && work["providerId"] == plan.params["providerId"]
                && work["appId"] == registration["appId"]
                && work["automatic"].as_bool().is_some()
                && (work["automatic"] == false) == plan.params.get("_manualUploadScope").is_some()
                && source["metadataSelection"]["nodeCount"] == ids.len()
                && (mode == "complete_application" || !ids.is_empty())
                && ids.len() <= 250_000,
            "Ordinary retry must bind the exact original authenticated native work"
        );
        let canonical_ids = ids
            .iter()
            .map(|id| id.as_str().context("Original native node ID is not text"))
            .collect::<Result<BTreeSet<_>>>()?;
        ensure!(
            canonical_ids.len() == ids.len(),
            "Original native selection contains duplicate IDs"
        );
        let capture = json!({
            "version":1,"sourceId":id,"workId":dto::id(&work,"workId")?,
            "generation":work["generation"],"snapshotIdentity":source["snapshotIdentity"],
            "metadataIdentity":source["metadataSelection"]["metadataIdentity"],
            "fileCount":ids.len(),"selectionDigest":dto::fingerprint(&json!(canonical_ids))?,
            "workDigest":dto::fingerprint(&work)?,
            "metadataFrameDigest":dto::fingerprint(&header["frameReference"])?,
        });
        let registration = dto::copy_fields(
            registration,
            &[
                "id",
                "name",
                "appId",
                "sourceIdentity",
                "providerId",
                "tracked",
                "roots",
                "trackingGrant",
                "autoEnrollment",
                "revisionId",
            ],
        );
        let binding = json!({
            "version":2,"sourceId":id,"mode":mode,"softwareId":work["softwareId"],
            "canonicalAppId":crate::capture::source_app_key(&work)?,"trackerAppId":work["appId"],
            "providerId":work["providerId"],"providerDigest":provider_digest,
            "rootAuthorityRevision":header["trackingScopeHash"],"nativeRootsFingerprint":roots,
            "registration":registration,"captureDigest":dto::fingerprint(&capture)?,
            "capture":capture,"automatic":work["automatic"],
        });
        let result = Self {
            binding,
            policy: plan.params["_nativeRetryPolicy"].clone(),
            scope: plan.scope.clone(),
            manual_revision: plan.params["_manualUploadRevision"]
                .as_str()
                .map(str::to_owned),
            provider: [
                provider.repository,
                provider.provider_identity,
                provider.key_binding,
            ],
        };
        result.validate(id)?;
        Ok(result)
    }

    fn validate(&self, id: Uuid) -> Result<()> {
        let capture = &self.binding["capture"];
        ensure!(
            self.binding["version"] == 2
                && self.binding["sourceId"] == id.to_string()
                && capture["sourceId"] == id.to_string()
                && capture["generation"].as_u64().is_some()
                && self.binding["automatic"].as_bool().is_some()
                && supported_retry_policy(&self.policy),
            "Unsupported ordinary retry binding or policy"
        );
        dto::id(&self.binding, "softwareId")?;
        dto::id(&self.binding, "providerId")?;
        dto::id(capture, "workId")?;
        ensure!(
            self.binding["captureDigest"] == dto::fingerprint(capture)?,
            "Ordinary retry capture digest changed"
        );
        Ok(())
    }

    pub(super) fn permit_provider(&self, binding: RetryProviderBinding) -> Result<()> {
        use quicksave_noland::NativeUploadFailure as Failure;
        ensure!(
            self.provider[2] == binding.key_binding,
            Failure::RetryRepositoryKeyChanged
        );
        ensure!(
            self.provider[1] == binding.provider_identity,
            Failure::RetryProviderSessionChanged
        );
        ensure!(
            self.provider[0] == binding.repository,
            Failure::RetryProviderBindingChanged
        );
        Ok(())
    }

    pub(super) fn params(&self) -> Value {
        let mut params = dto::copy_fields(&self.binding, &["softwareId", "providerId"]);
        params["_nativeRetryPolicy"] = self.policy.clone();
        params["_nativeOrdinarySource"] = self.binding["sourceId"].clone();
        if self.binding["automatic"] == false {
            params["_manualUploadScope"] = json!(self.scope);
        }
        if let Some(revision) = &self.manual_revision {
            params["_manualUploadRevision"] = json!(revision);
        }
        params
    }

    pub(super) fn scope(&self) -> &str {
        &self.scope
    }

    pub(super) fn check_snapshot(&self, snapshot: &Value) -> Result<()> {
        let params = self.params();
        let provider = dto::provider_record(snapshot, dto::id(&params, "providerId")?)?;
        ensure!(
            self.scope() == WorkspaceService::transfer_scope_from(snapshot, &params)?
                && self.binding["providerDigest"]
                    == quicksave_noland::retry_control::ordinary_retry_provider_digest(provider)?,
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

    pub(super) fn check_work(&self, original: &NativeFrozenWork) -> Result<Value> {
        original.revalidate()?;
        let work = original.work()?;
        dto::bounded(&work, dto::MAX_WORK_BYTES)?;
        let header = original.header()?;
        let reference = &header["frameReference"];
        // The accepted frame is a signed successor of the original metadata
        // frame; its own artifact hash necessarily changes on receipt admission.
        let original_frame = if original.accepted_receipt()?.is_some() {
            reference["scope"]["originalReferenceHash"].clone()
        } else {
            json!(dto::fingerprint(reference)?)
        };
        ensure!(
            self.binding["capture"]["workDigest"] == dto::fingerprint(&work)?
                && self.binding["capture"]["metadataFrameDigest"] == original_frame
                && self.binding["rootAuthorityRevision"] == header["trackingScopeHash"],
            "Original ordinary Tracker frame changed"
        );
        Ok(work)
    }

    pub(super) fn load_work(
        &self,
        tracking: &dyn ServiceTracking,
        record: &Value,
    ) -> Result<Value> {
        let capture = &self.binding["capture"];
        let original = tracking.original_work(
            record,
            dto::id(capture, "workId")?,
            capture["generation"]
                .as_u64()
                .context("Original work generation missing")?,
        )?;
        self.check_work(&original)
    }
}

impl WorkspaceService {
    pub(super) async fn read_ordinary_retry(&self, id: &str) -> Result<Option<Locator>> {
        let Some(store) = self.ordinary_retry.get() else {
            return Ok(None);
        };
        let id = dto::canonical_operation_uuid(id)?;
        #[cfg(windows)]
        if let Some(keys) = self.engine.windows_capture_lookup(id)? {
            if keys.is_null() {
                return Ok(None);
            }
            return Locator::from_source(id, keys, &self.snapshot()?);
        }
        let store = store.clone();
        tokio::task::spawn_blocking(move || store.read(id))
            .await
            .context("Ordinary retry locator reader did not join")?
            .map_err(|_| {
                anyhow::anyhow!("The original ordinary retry locator could not be authenticated")
            })
    }

    pub(super) async fn dispatch_ordinary_retry(
        &self,
        id: &str,
        locator: Locator,
        #[cfg(any(unix, windows))] approved_completion_only: Option<bool>,
    ) -> Result<Value> {
        let id = dto::canonical_operation_uuid(id)?;
        locator.validate(id)?;
        let params = locator.params();
        let snapshot = self.snapshot()?;
        locator.check_snapshot(&snapshot)?;
        #[cfg(unix)]
        {
            let completion_only = self.engine.original_unix_completion_ready(id).await?;
            ensure!(
                approved_completion_only.is_none_or(|approved| approved == completion_only),
                "The original Unix operation changed after native approval"
            );
            if completion_only {
                ensure!(
                    crate::unix_completion::pending_completion_hint(&locator, &snapshot)?,
                    "The original completed capture has no pending Tracker acknowledgement"
                );
                let mut params = params;
                // Historical acknowledgement does not review today’s browse revision.
                if let Some(params) = params.as_object_mut() {
                    params.remove("_manualUploadRevision");
                }
                params["_unixCompletionOnly"] = json!(true);
                return self.start_operation(
                    locator.kind(),
                    "upload",
                    params,
                    None,
                    Some(id.to_string()),
                    None,
                );
            }
        }
        #[cfg(windows)]
        {
            let completion_only = self.engine.original_windows_completion_ready(id).await?;
            ensure!(
                approved_completion_only.is_none_or(|approved| approved == completion_only),
                "The original Windows operation changed after native approval"
            );
            if completion_only {
                ensure!(
                    locator.pending_completion_hint(&snapshot)?,
                    "The original completed capture has no pending Tracker acknowledgement"
                );
                let mut params = params;
                params["_windowsCompletionOnly"] = json!(true);
                return self.start_operation(
                    locator.kind(),
                    "upload",
                    params,
                    None,
                    Some(id.to_string()),
                    None,
                );
            }
        }
        ensure!(
            self.engine.original_capture_retryable(id).await?,
            "The exact original source operation is missing, running or not retryable"
        );
        let record = dto::software_record(&snapshot, dto::id(&params, "softwareId")?)?.clone();
        let kind = locator.kind();
        let tracking = self.tracking.clone();
        let work =
            tokio::task::spawn_blocking(move || locator.load_work(tracking.as_ref(), &record))
                .await
                .context("Original ordinary retry work reader did not join")?
                .map_err(|_| {
                    anyhow::anyhow!("The original native Tracker work could not be authenticated")
                })?;
        let expected = crate::capture_summary(&work, &params)?;
        self.start_operation(
            kind,
            "upload",
            params,
            Some(work),
            Some(id.to_string()),
            Some(expected),
        )
    }
}
