// SPDX-License-Identifier: GPL-3.0-only
//! Native compare-and-publish for an already approved tracking observation.
use super::*;
use std::cell::Cell;

pub type TrackingReconcileSigner<'a> = dyn Fn(&str, &Value) -> Result<Value> + 'a;
pub type TrackingReconcileBuilder<'a> =
    dyn FnMut(&TrackingReconcileSigner<'_>) -> Result<Value> + 'a;

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Observation {
    dirty: bool,
    dirty_generation: u64,
    status: String,
    error: Option<String>,
    file_count: Option<u64>,
    logical_bytes: Option<u64>,
    bundle_index_source: Value,
}

impl WorkspaceStore {
    /// Native only. `expected` must be the complete durable software row read
    /// before capture, not a DTO or a merge patch. Lock order: Tracker apps ->
    /// workspace operation -> state file. Neither callback may reenter those
    /// owners. The builder returns observation fields only; it cannot change
    /// policy, grants, provider, baselines, or pending work.
    pub fn commit_tracking_reconcile(
        &self,
        expected: &Value,
        is_current: &dyn Fn() -> bool,
        build: &mut TrackingReconcileBuilder<'_>,
    ) -> Result<bool> {
        bounded_json(expected, 3 * 1024 * 1024)?;
        let id = required_str(expected, "id")?;
        validate_id(id)?;
        Ok(self
            .transaction_with_secrets_if(is_current, |document, vault| {
                let Some(position) = document.software.iter().position(|row| row.id == id) else {
                    return Ok(false);
                };
                let row = &document.software[position];
                if !is_current()
                    || serde_json::to_value(row)? != *expected
                    || !row.tracked
                    || !self.verify_tracking_in_document(vault, document, id)?
                {
                    return Ok(false);
                }
                if let Some(enrollment) = &row.auto_enrollment {
                    let Some(policy) = &document.settings.app_tracking else {
                        return Ok(false);
                    };
                    if !policy.policy_scope.enabled
                        || serde_json::to_value(&policy.policy_scope)? != enrollment.policy_scope
                        || policy.policy_grant != enrollment.policy_grant
                    {
                        return Ok(false);
                    }
                }
                if row.autosave {
                    let Some(provider) = document
                        .providers
                        .iter()
                        .find(|p| Some(p.id.as_str()) == row.provider_id.as_deref())
                    else {
                        return Ok(false);
                    };
                    let Some(signature) = &row.autosave_grant else {
                        return Ok(false);
                    };
                    if !self.verify_bound(
                        vault,
                        document,
                        &grant::autosave_scope(row, provider)?,
                        signature,
                    )? {
                        return Ok(false);
                    }
                }
                let tracking = grant::tracking_scope(row)?;
                if let Some(source) = &row.bundle_index_source {
                    if !self.verify_reconcile_sidecars(vault, document, &tracking, source)? {
                        return Ok(false);
                    }
                }
                if !is_current() {
                    return Ok(false);
                }
                let issued = Cell::new(0_u8);
                let signer = |kind: &str, scope: &Value| {
                    let (flag, label) = match kind {
                        "bundle_index" => (1, "index"),
                        "bundle_manifest" => (2, "manifest"),
                        _ => bail!("not a reconcile sidecar purpose"),
                    };
                    ensure!(
                        is_current()
                            && issued.get() & flag == 0
                            && scope["version"] == 1
                            && scope["tracking"] == tracking
                            && scope["kind"] == label,
                        "invalid reconcile sidecar scope or duplicate signature request"
                    );
                    issued.set(issued.get() | flag);
                    self.seal_bundle_sidecar(vault, document, kind, scope, false)
                };
                let change = build(&signer)?;
                bounded_json(&change, 3 * 1024 * 1024)?;
                let change: Observation = serde_json::from_value(change)?;
                if !is_current()
                    || !self.verify_reconcile_sidecars(
                        vault,
                        document,
                        &tracking,
                        &change.bundle_index_source,
                    )?
                {
                    return Ok(false);
                }
                ensure!(
                    change.dirty_generation >= row.dirty_generation,
                    "reconcile generation moved backwards"
                );
                let mut next = row.clone();
                next.dirty = change.dirty;
                next.dirty_generation = change.dirty_generation;
                next.status = if change.status == "saved" && next.reconciliation_required {
                    "checking".into()
                } else if change.status == "saved" && next.dirty {
                    "needs_backup".into()
                } else {
                    change.status
                };
                next.error = change.error;
                next.file_count = change.file_count;
                next.logical_bytes = change.logical_bytes;
                next.bundle_index_source = Some(change.bundle_index_source);
                next.previous_bundle_manifest = None;
                next.confirmed_generation = next.current_confirmation();
                next.validate()?;
                document.software[position] = next;
                Ok(true)
            })?
            .unwrap_or(false))
    }

    /// Native only, after Tracker obtains explicit consent for a fresh discovery
    /// report. The caller fences the pinned roots and source epochs. `expected`
    /// is the full durable row and `replacement` is Tracker's proposed record
    /// before signing. Windows install trees may narrow to explicit file leaves
    /// with partial coverage. A replaced Linux policy may retain its exact old
    /// roots and add installation/runtime roots to a metadata-only enrollment.
    /// The builder must stage immutable sidecars and must not reenter Tracker
    /// or workspace state. Its signatures are provisional. A declined
    /// publication leaves the durable row and authority slots alone.
    pub fn commit_metadata_reenrollment(
        &self,
        expected: &Value,
        replacement: &Value,
        is_current: &dyn Fn() -> bool,
        build: &mut TrackingReconcileBuilder<'_>,
    ) -> Result<Option<NewTrackingBundleGrants>> {
        bounded_json(expected, 3 * 1024 * 1024)?;
        bounded_json(replacement, 3 * 1024 * 1024)?;
        let id = required_str(expected, "id")?;
        validate_id(id)?;
        let replacement: StateSoftware = serde_json::from_value(replacement.clone())?;
        replacement.validate()?;
        Ok(self
            .transaction_with_secrets_if(is_current, |document, vault| {
                let Some(position) = document.software.iter().position(|row| row.id == id) else {
                    return Ok(None);
                };
                let row = &document.software[position];
                if !is_current()
                    || serde_json::to_value(row)? != *expected
                    || !pristine_paused_enrollment(row)
                    || row.id != replacement.id
                    || row.app_id != replacement.app_id
                    || row.source_identity != replacement.source_identity
                    || row.provider_id != replacement.provider_id
                    || replacement.dirty_generation < row.dirty_generation
                {
                    return Ok(None);
                }
                let (Some(old_grant), Some(old_enrollment), Some(enrollment), Some(policy)) = (
                    &row.tracking_grant,
                    &row.auto_enrollment,
                    &replacement.auto_enrollment,
                    &document.settings.app_tracking,
                ) else {
                    return Ok(None);
                };
                let old_tracking = grant::tracking_scope(row)?;
                let tracking = grant::tracking_scope(&replacement)?;
                let roots_changed = tracking["roots"] != old_tracking["roots"];
                let projects_installation = cfg!(windows) && roots_changed;
                if tracking == old_tracking
                    || (roots_changed
                        && !cfg!(any(target_os = "linux", target_os = "macos", windows)))
                    || !policy.policy_scope.enabled
                    || serde_json::to_value(&policy.policy_scope)? != enrollment.policy_scope
                    || policy.policy_grant != enrollment.policy_grant
                {
                    return Ok(None);
                }
                // The latch and superseded enrollment grants deny ordinary
                // tracking. Only the original standalone root authority carries
                // forward; the new enrollment must verify independently.
                if !self.verify_bound(vault, document, &old_tracking, old_grant)?
                    || !self.verify_bound(
                        vault,
                        document,
                        &json!({"kind":"app_tracking_policy","scope":enrollment.policy_scope}),
                        &enrollment.policy_grant,
                    )?
                    || !self.verify_bound(
                        vault,
                        document,
                        &json!({"kind":"bundle_discovery","scope":enrollment.discovery_scope}),
                        &enrollment.discovery_grant,
                    )?
                    || !is_current()
                    || (projects_installation
                        && !admits_installation_projection(
                            &row.roots,
                            &replacement.roots,
                            enrollment,
                        ))
                {
                    return Ok(None);
                }
                let native_roots = if cfg!(any(target_os = "linux", target_os = "macos")) {
                    // Superseded enrollment grants may fail, but the old index
                    // and manifest must still authenticate under the old scope.
                    let Some(old_source) = &row.bundle_index_source else {
                        return Ok(None);
                    };
                    if old_enrollment.policy_scope == enrollment.policy_scope
                        || row
                            .backup_destinations
                            .values()
                            .any(|history| history != &BackupDestinationState::default())
                        || !self.verify_reconcile_sidecars(
                            vault,
                            document,
                            &old_tracking,
                            old_source,
                        )?
                    {
                        return Ok(None);
                    }
                    let Some(roots) = retain_native_policy_roots(
                        &row.roots,
                        &replacement.roots,
                        &policy.policy_scope,
                    ) else {
                        return Ok(None);
                    };
                    Some(roots)
                } else {
                    None
                };
                let account = authority_account("tracking", &tracking)?;
                ensure!(
                    old_grant["authorityRef"] == account,
                    "tracking authority slot changed"
                );
                let nonce = required_str(old_grant, "nonce")?;
                let key = read_device_key(vault)?.context("tracking device key is missing")?;
                // Both exact scopes keep their own MAC with the verified nonce.
                // One revoke invalidates both, even if publication is abandoned.
                let (_, tracking_grant) =
                    seal_bound_grant(&key, document, "tracking", &tracking, nonce, &account)?;
                let issued = Cell::new(0_u8);
                let source = build(&|kind, scope| {
                    let (flag, label) = match kind {
                        "bundle_index" => (1, "index"),
                        "bundle_manifest" => (2, "manifest"),
                        _ => bail!("not a re-enrollment sidecar purpose"),
                    };
                    bounded_json(scope, 2 * 1024 * 1024)?;
                    ensure!(
                        is_current()
                            && issued.get() & flag == 0
                            && scope.as_object().is_some_and(|fields| fields.len() == 7)
                            && scope["version"] == 1
                            && scope["tracking"] == tracking
                            && scope["kind"] == label,
                        "invalid re-enrollment sidecar scope or duplicate signature request"
                    );
                    validate_id(required_str(scope, "revisionId")?)?;
                    let name = required_str(scope, "name")?;
                    validate_id(name)?;
                    ensure!(
                        name.strip_prefix(label).is_some_and(
                            |suffix| suffix.starts_with('-') && suffix.ends_with(".json")
                        ) && ["snapshotIdentity", "hash"].into_iter().all(|field| {
                            scope[field].as_str().is_some_and(|digest| {
                                digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())
                            })
                        }),
                        "invalid re-enrollment sidecar file or snapshot identity"
                    );
                    let signature = seal_with_active_sidecar_nonce(
                        vault,
                        document,
                        kind,
                        scope,
                        false,
                        || Ok(Zeroizing::new(*key)),
                    )?
                    .context("re-enrollment sidecar authority slot is missing")?;
                    issued.set(issued.get() | flag);
                    Ok(signature)
                })?;
                bounded_json(&source, 512 * 1024)?;
                if !is_current()
                    || issued.get() != 3
                    || !metadata_only_source(&source)
                    || (projects_installation && source["coverage"] != "partial")
                    || !self.verify_reconcile_sidecars(vault, document, &tracking, &source)?
                {
                    return Ok(None);
                }
                let mut next = row.clone();
                if let Some(roots) = native_roots {
                    next.roots = roots;
                } else {
                    for (root, replacement_root) in next.roots.iter_mut().zip(&replacement.roots) {
                        root.allowed_files
                            .clone_from(&replacement_root.allowed_files);
                        // The new enrollment authenticates this provenance, including
                        // refreshed evidence for roots whose capture scope did not change.
                        root.source.clone_from(&replacement_root.source);
                    }
                }
                next.auto_enrollment = Some(enrollment.clone());
                next.tracking_grant = Some(tracking_grant.clone());
                next.file_count = Some(source["fileCount"].as_u64().context("invalid file count")?);
                next.logical_bytes = Some(
                    source["logicalBytes"]
                        .as_u64()
                        .context("invalid logical byte count")?,
                );
                next.bundle_index_source = Some(source.clone());
                next.dirty = true;
                next.dirty_generation = replacement.dirty_generation;
                next.status = "needs_backup".into();
                next.error = replacement.error.clone();
                next.authorization_pending = false;
                next.validate()?;
                ensure!(
                    grant::tracking_scope(&next)? == tracking,
                    "published re-enrollment must match the signed tracking scope"
                );
                document.software[position] = next;
                Ok(Some(NewTrackingBundleGrants {
                    tracking_grant,
                    bundle_index_source: source,
                }))
            })?
            .flatten())
    }

    fn verify_reconcile_sidecars(
        &self,
        vault: &dyn SecretAccess,
        document: &WorkspaceDocument,
        tracking: &Value,
        source: &Value,
    ) -> Result<bool> {
        if source["version"] != 1
            || source["trackingScopeHash"]
                != blake3::hash(&serde_json::to_vec(tracking)?)
                    .to_hex()
                    .as_str()
        {
            return Ok(false);
        }
        for (kind, label) in [("bundle_index", "index"), ("bundle_manifest", "manifest")] {
            let sidecar = &source[label];
            let scope = json!({
                "version": 1, "tracking": tracking,
                "revisionId": source["revisionId"], "snapshotIdentity": source["snapshotIdentity"],
                "kind": label, "name": sidecar["name"], "hash": sidecar["hash"],
            });
            if !self.verify_bound(
                vault,
                document,
                &json!({"kind":kind,"scope":scope}),
                &sidecar["grant"],
            )? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// These scopes describe immutable files. Reuse the active per-purpose
    /// nonce without rotating it, so signing another file cannot invalidate a
    /// previously published reference. Revoke still invalidates the entire
    /// purpose. Only an ordinary explicit issue can reactivate a revoked slot.
    pub(super) fn seal_bundle_sidecar(
        &self,
        vault: &dyn SecretAccess,
        document: &WorkspaceDocument,
        kind: &str,
        scope: &Value,
        allow_renewal: bool,
    ) -> Result<Value> {
        if let Some(signature) =
            seal_with_active_sidecar_nonce(vault, document, kind, scope, allow_renewal, || {
                self.device_key(vault, false)?
                    .context("sidecar device key is missing")
            })?
        {
            return Ok(signature);
        }
        // First use creates at most one slot per purpose. No existing reference
        // can be invalidated if a later admission or state write fails.
        self.issue_bound(vault, document, kind, scope)
    }
}

fn retain_native_policy_roots(
    old_roots: &[StateRoot],
    proposed_roots: &[StateRoot],
    policy: &AppTrackingPolicyScope,
) -> Option<Vec<StateRoot>> {
    // IDs are unique in both validated rows. Follow the proposed signing
    // order, but retain the old authority and stamp for every existing ID.
    let mut roots = Vec::with_capacity(proposed_roots.len());
    let mut retained = 0;
    for proposed in proposed_roots {
        if let Some(old) = old_roots.iter().find(|old| old.id == proposed.id) {
            if old.path != proposed.path
                || old.identity != proposed.identity
                || old.role != proposed.role
                || old.directory != proposed.directory
                || old.allowed_files != proposed.allowed_files
            {
                return None;
            }
            let mut root = old.clone();
            root.source.clone_from(&proposed.source);
            roots.push(root);
            retained += 1;
        } else {
            let role @ ("installation" | "runtime") = proposed.role.as_deref()? else {
                return None;
            };
            // Only Tracker's pinned root checks establish native containment
            // and ownership; this rejects additions outside the policy routing.
            let path = Path::new(&proposed.path);
            if !policy.base_directories.iter().any(|base| {
                let base_path = Path::new(&base.path);
                path.starts_with(base_path)
                    && (path != base_path || proposed.allowed_files.is_some())
                    && base.allowed_roles.iter().any(|allowed| allowed == role)
            }) {
                return None;
            }
            roots.push(proposed.clone());
        }
    }
    (retained == old_roots.len()).then_some(roots)
}

fn admits_installation_projection(
    old_roots: &[StateRoot],
    proposed_roots: &[StateRoot],
    enrollment: &StateAutoEnrollment,
) -> bool {
    let Some(unresolved) = enrollment.unresolved_roots.as_array() else {
        return false;
    };
    if enrollment.roots_complete || old_roots.len() != proposed_roots.len() {
        return false;
    }
    let mut narrowed = Vec::new();
    for (old, proposed) in old_roots.iter().zip(proposed_roots) {
        if old.id != proposed.id
            || old.path != proposed.path
            || old.identity != proposed.identity
            || old.directory != proposed.directory
            || old.role != proposed.role
        {
            return false;
        }
        if old.allowed_files == proposed.allowed_files {
            continue;
        }
        let Some(files) = &proposed.allowed_files else {
            return false;
        };
        if old.allowed_files.is_some()
            || !old.directory
            || old.role.as_deref() != Some("installation")
            || files.is_empty()
            || !unresolved.iter().any(|entry| {
                entry["code"] == "windows_installation_projected"
                    && entry["rootId"] == proposed.id.as_str()
                    && entry["preventsFullScopeCapture"] == true
            })
        {
            return false;
        }
        narrowed.push((old, files));
    }
    // StateSoftware::validate already confines each name to a single leaf.
    // Check only selected metadata, not the tree or any file contents.
    #[cfg(windows)]
    return !narrowed.is_empty()
        && narrowed.into_iter().all(|(root, files)| {
            quicksave_platform::SafeRoot::open(Path::new(&root.path)).is_ok_and(|safe| {
                let identity = quicksave_platform::RootIdentity {
                    device: root.identity.device,
                    file_id: root.identity.file_id,
                };
                safe.visit_windows_file_metadata(
                    &identity,
                    files.iter().map(String::as_str),
                    |_, observed| {
                        let native = observed?.context("projected Windows file is missing")?;
                        ensure!(
                            native.kind == quicksave_platform::EntryKind::File
                                && native.link_count == 1,
                            "projected Windows file is not a single-link regular file"
                        );
                        Ok(())
                    },
                )
                .is_ok()
            })
        });
    #[cfg(not(windows))]
    false
}

fn pristine_paused_enrollment(row: &StateSoftware) -> bool {
    row.tracked
        && row.authorization_pending
        && row.auto_enrollment.is_some()
        && !row.autosave
        && row.autosave_grant.is_none()
        && row.pending_work.is_none()
        && row.last_saved_at.is_none()
        && row.last_confirmed_version.is_none()
        && row.last_confirmed_uploaded_generation == 0
        && row.confirmed_generation.is_none()
        && row.baseline.is_none()
        && !row.baseline_full_scope
        && row.capture_receipt.is_none()
        && row.previous_bundle_manifest.is_none()
        && row.revision_id.is_none()
        && row.bundle_index_ref.is_none()
        && row.bundle_index_hash.is_none()
        && row
            .bundle_index_source
            .as_ref()
            .is_none_or(metadata_only_source)
}

fn metadata_only_source(source: &Value) -> bool {
    source["version"] == 1
        && source["contentState"] == "metadata_indexed"
        && source["captureReceiptHash"].is_null()
}

fn seal_with_active_sidecar_nonce(
    vault: &dyn SecretAccess,
    document: &WorkspaceDocument,
    kind: &str,
    scope: &Value,
    allow_renewal: bool,
    key: impl FnOnce() -> Result<Zeroizing<[u8; 32]>>,
) -> Result<Option<Value>> {
    let account = authority_account(kind, scope)?;
    let encoded = match vault.read(QUICKSAVE_VAULT_SERVICE, &account) {
        Ok(encoded) => encoded,
        // Explicit native reenrollment can issue a new local metadata slot.
        // A deferred slot is never evidence for authenticating old metadata.
        Err(error) if allow_renewal && crate::is_legacy_credential_deferred(&error) => {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let Some(encoded) = encoded else {
        return Ok(None);
    };
    let registry: Value =
        serde_json::from_str(&encoded).context("invalid sidecar authority slot")?;
    ensure!(registry["version"] == 1, "invalid sidecar authority slot");
    if registry["active"] != true {
        ensure!(
            allow_renewal && registry["active"] == false,
            "sidecar authority is revoked"
        );
        return Ok(None);
    }
    let nonce = registry["nonce"]
        .as_str()
        .context("sidecar authority nonce is missing")?;
    ensure!(
        nonce.len() == 64 && nonce.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid sidecar authority nonce"
    );
    let key = key()?;
    let (_, signature) = seal_bound_grant(&key, document, kind, scope, nonce, &account)?;
    Ok(Some(signature))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(tracking: &Value, revision: &str, label: &str) -> Value {
        json!({"version":1,"tracking":tracking,"revisionId":revision,
            "snapshotIdentity":"ab".repeat(32),"kind":label,
            "name":format!("{label}-{revision}.json"),"hash":"cd".repeat(32)})
    }

    #[test]
    fn signing_an_unpublished_candidate_never_rotates_an_active_sidecar_slot() -> Result<()> {
        let memory = MemoryVault::default();
        let vault = LegacySecretAccess(&memory);
        let document = WorkspaceDocument::default();
        let tracking = json!({"softwareId":"isolated-tracking"});
        for (kind, label) in [("bundle_index", "index"), ("bundle_manifest", "manifest")] {
            let old = scope(&tracking, "old", label);
            let new = scope(&tracking, "new", label);
            let account = authority_account(kind, &old)?;
            assert_eq!(account, authority_account(kind, &new)?);
            let registry = json!({"version":1,"active":true,"nonce":"12".repeat(32)}).to_string();
            vault.write(QUICKSAVE_VAULT_SERVICE, &account, &registry)?;
            let key = [17; 32];
            let prior =
                seal_with_active_sidecar_nonce(&vault, &document, kind, &old, false, || {
                    Ok(Zeroizing::new(key))
                })?
                .unwrap();
            let candidate =
                seal_with_active_sidecar_nonce(&vault, &document, kind, &new, false, || {
                    Ok(Zeroizing::new(key))
                })?
                .unwrap();
            assert_eq!(candidate["nonce"], prior["nonce"]);
            assert_ne!(candidate["mac"], prior["mac"]);
            assert_eq!(
                &**vault.read(QUICKSAVE_VAULT_SERVICE, &account)?.unwrap(),
                registry
            );
            assert!(grant::verify(
                &key,
                &signature_payload(&document, kind, &old, &prior)?,
                &prior
            )?);
            assert!(!grant::verify(
                &key,
                &signature_payload(&document, kind, &new, &prior)?,
                &prior
            )?);
            vault.write(
                QUICKSAVE_VAULT_SERVICE,
                &account,
                r#"{"version":1,"active":false}"#,
            )?;
            assert!(seal_with_active_sidecar_nonce(
                &vault,
                &document,
                kind,
                &new,
                false,
                || panic!("revoked slot must not sign")
            )
            .is_err());
        }
        Ok(())
    }

    fn observation(
        tracking: &Value,
        revision: &str,
        seal: &TrackingReconcileSigner<'_>,
    ) -> Result<Value> {
        let sidecar = |kind: &str, label| -> Result<Value> {
            let scope = scope(tracking, revision, label);
            Ok(json!({"name":scope["name"], "hash":scope["hash"], "grant":seal(kind, &scope)?}))
        };
        Ok(
            json!({"dirty":true, "dirtyGeneration":1, "status":"needs_backup", "error":null,
            "fileCount":1, "logicalBytes":42, "bundleIndexSource":{
                "version":1,"revisionId":revision,"snapshotIdentity":"ab".repeat(32),
                "trackingScopeHash":blake3::hash(&serde_json::to_vec(tracking)?).to_hex().to_string(),
                "index":sidecar("bundle_index", "index")?, "manifest":sidecar("bundle_manifest", "manifest")?,
            }}),
        )
    }

    fn metadata_source(
        tracking: &Value,
        revision: &str,
        seal: &TrackingReconcileSigner<'_>,
    ) -> Result<Value> {
        let mut source = observation(tracking, revision, seal)?["bundleIndexSource"].take();
        source["contentState"] = json!("metadata_indexed");
        source["captureReceiptHash"] = Value::Null;
        source["indexedAt"] = json!("2026-11-25T00:00:00Z");
        source["fileCount"] = json!(7);
        source["logicalBytes"] = json!(42);
        source["directoryCount"] = json!(1);
        source["symlinkCount"] = json!(0);
        source["roots"] = json!([]);
        source["coverage"] = json!("partial");
        Ok(source)
    }

    fn paused_row() -> StateSoftware {
        serde_json::from_value(json!({
            "id":"isolated-app", "name":"Fixture", "tracked":true, "authorizationPending":true,
            "autoEnrollment":{
                "policyScope":{}, "policyGrant":{}, "discoveryScope":{}, "discoveryGrant":{},
                "appEvidenceHash":"", "identityEvidence":[], "unresolvedRoots":[],
                "unresolvedReasons":[], "rootsComplete":false,
            },
        }))
        .unwrap()
    }

    #[test]
    fn reenrollment_refuses_history_even_with_the_denial_latch() {
        let row = paused_row();
        assert!(pristine_paused_enrollment(&row));
        let row = serde_json::to_value(row).unwrap();
        for (field, value) in [
            ("authorizationPending", json!(false)),
            ("autoEnrollment", Value::Null),
            ("autosave", json!(true)),
            ("autosaveGrant", json!({})),
            ("pendingWork", json!({})),
            ("baseline", json!({})),
            ("baselineFullScope", json!(true)),
            ("captureReceipt", json!({})),
            ("previousBundleManifest", json!({})),
            ("lastConfirmedUploadedGeneration", json!(1)),
            ("confirmedGeneration", json!(0)),
            ("lastConfirmedVersion", json!("history")),
            ("lastSavedAt", json!("history")),
            ("revisionId", json!("history")),
            ("bundleIndexRef", json!("history")),
            ("bundleIndexHash", json!("ab".repeat(32))),
            (
                "bundleIndexSource",
                json!({"version":1, "contentState":"content_verified"}),
            ),
            (
                "bundleIndexSource",
                json!({"version":1, "contentState":"metadata_indexed",
                "captureReceiptHash":"ab".repeat(32)}),
            ),
        ] {
            let mut candidate = row.clone();
            candidate[field] = value;
            assert!(
                !pristine_paused_enrollment(&serde_json::from_value(candidate).unwrap()),
                "{field} must prevent re-enrollment"
            );
        }
    }

    struct ReenrollmentFixture {
        _temp: tempfile::TempDir,
        store: WorkspaceStore,
        vault: MemoryVault,
        old_scope: Value,
        expected: Value,
        replacement: Value,
    }

    impl ReenrollmentFixture {
        fn new(encrypted: bool) -> Result<Self> {
            Self::with_installation(encrypted, false)
        }

        fn with_installation(encrypted: bool, installation: bool) -> Result<Self> {
            Self::with_policy(
                encrypted,
                installation,
                cfg!(any(target_os = "linux", target_os = "macos")),
            )
        }

        fn with_policy(encrypted: bool, installation: bool, replace_policy: bool) -> Result<Self> {
            let temp = tempfile::tempdir()?;
            let root = temp.path().canonicalize()?;
            let vault = MemoryVault::default();
            let store =
                WorkspaceStore::open_with_vault(&root.join("workspace"), Arc::new(vault.clone()))?;
            let root_id = quicksave_platform::SafeRoot::open(&root)?.identity()?;
            let identity = NativeFileStampID {
                device: root_id.device,
                file_id: root_id.file_id,
            };
            let roles = if replace_policy {
                json!(["config", "save"])
            } else {
                json!(["installation", "save"])
            };
            let policy_scope = json!({
                "version":1, "policyId":"fixture-policy", "rolePolicyVersion":1,
                "source":"verified_native_discovery", "enabled":true,
                "baseDirectories":[{"id":"base", "path":root, "identity":identity,
                    "allowedRoles":roles, "ownershipRules":["native_installation_handle"]}],
                "appIdentityPolicy":{"allowedAppIds":["synthetic.app"], "allowNewVerifiedApps":false,
                    "allowedEvidenceKinds":["native_installation_handle"], "allowNativeInstallationOnly":true},
                "excludedPaths":[],
            });
            let policy_grant = store.issue_grant("app_tracking_policy", &policy_scope)?;
            store.set_app_tracking_policy(
                &json!({"policyScope":policy_scope,"policyGrant":policy_grant}),
            )?;
            let policy_hash = blake3::hash(&serde_json::to_vec(&policy_scope)?)
                .to_hex()
                .to_string();
            let old_report = json!({"version":1, "source":"verified_native_discovery",
                "policyHash":policy_hash, "reportHash":"ab".repeat(32)});
            let old_discovery = store.issue_grant("bundle_discovery", &old_report)?;
            let (save_path, save_identity) = if installation || replace_policy {
                let save = root.join("save");
                std::fs::create_dir(&save)?;
                std::fs::write(save.join("save.dat"), b"fixture")?;
                let native = quicksave_platform::SafeRoot::open(&save)?.identity()?;
                (
                    save,
                    NativeFileStampID {
                        device: native.device,
                        file_id: native.file_id,
                    },
                )
            } else {
                (root.clone(), identity)
            };
            let mut roots = vec![
                json!({"id":"root", "path":save_path, "identity":save_identity,
                "role":"save", "allowedFiles":["save.dat"], "source":{"report":"old"}}),
            ];
            if installation {
                let install = root.join("installation");
                std::fs::create_dir(&install)?;
                std::fs::create_dir(install.join("subdir"))?;
                std::fs::write(install.join("app.exe"), b"fixture")?;
                std::fs::write(install.join("config.ini"), b"fixture")?;
                let native = quicksave_platform::SafeRoot::open(&install)?.identity()?;
                roots.insert(
                    0,
                    json!({"id":"install", "path":install, "identity":{
                    "device":native.device, "fileId":native.file_id}, "role":"installation",
                    "allowedFiles":null, "source":{"report":"old"}}),
                );
            }
            store.update_software(&json!({
                "id":"isolated-app", "tracked":true, "name":"Durable name", "appId":"synthetic.app",
                "sourceIdentity":{"app_id":"synthetic.app"}, "dirtyGeneration":5, "unknownGeneration":2,
                "nativeRootRoles":["save"], "roots":roots,
                "autoEnrollment":{
                    "policyScope":policy_scope, "policyGrant":policy_grant,
                    "discoveryScope":old_report, "discoveryGrant":old_discovery,
                    "appEvidenceHash":"bc".repeat(32), "candidateHash":"cd".repeat(32),
                    "identityEvidence":[], "unresolvedRoots":[], "unresolvedReasons":[], "rootsComplete":false,
                },
            }))?;
            store.seal_tracking_grant("isolated-app")?;
            let old_scope = grant::tracking_scope(&store.document()?.software[0])?;
            let old_source = metadata_source(&old_scope, "old", &|kind, scope| {
                store.issue_grant(kind, scope)
            })?;
            store.update_software(&json!({"id":"isolated-app", "bundleIndexSource":old_source}))?;

            let (new_policy_scope, new_policy_grant) = if replace_policy {
                let mut scope = policy_scope.clone();
                scope["policyId"] = json!("expanded-fixture-policy");
                scope["baseDirectories"][0]["allowedRoles"] =
                    json!(["config", "installation", "runtime", "save"]);
                let grant = store.issue_grant("app_tracking_policy", &scope)?;
                store.set_app_tracking_policy(&json!({"policyScope":scope,"policyGrant":grant}))?;
                assert!(!store.verify_grant(
                    "app_tracking_policy",
                    &policy_scope,
                    &policy_grant
                )?);
                (scope, grant)
            } else {
                (policy_scope, policy_grant)
            };
            let mut new_report = old_report.clone();
            new_report["policyHash"] = json!(blake3::hash(&serde_json::to_vec(&new_policy_scope)?)
                .to_hex()
                .to_string());
            new_report["reportHash"] = json!("de".repeat(32));
            let new_discovery = store.issue_grant("bundle_discovery", &new_report)?;
            if !replace_policy {
                store.revoke_grant("bundle_discovery", &old_report)?;
            }
            assert!(!store.verify_tracking_grant("isolated-app")?);
            store.pause_tracking_authorization(&json!({"id":"isolated-app"}))?;
            if encrypted {
                store.migrate_to_encrypted_state()?;
            }
            let expected = store.software_record("isolated-app")?;
            let mut replacement = expected.clone();
            for field in [
                "reconciliationRequired",
                "confirmedGeneration",
                "nativeRootRoles",
                "bundleIndexSource",
            ] {
                replacement.as_object_mut().unwrap().remove(field);
            }
            replacement["name"] = json!("Ignored Tracker name");
            replacement["error"] = Value::Null;
            replacement["tracked"] = json!(false);
            replacement["trackingGrant"] = Value::Null;
            replacement["authorizationPending"] = json!(false);
            replacement["dirtyGeneration"] = json!(6);
            replacement["roots"][0]["source"] = json!({"report":"fresh"});
            if installation {
                replacement["roots"][0]["allowedFiles"] = json!(["app.exe", "config.ini"]);
                replacement["autoEnrollment"]["unresolvedRoots"] = json!([{
                    "code":"windows_installation_projected", "rootId":"install",
                    "preventsFullScopeCapture":true,
                }]);
            }
            replacement["autoEnrollment"]["policyScope"] = new_policy_scope;
            replacement["autoEnrollment"]["policyGrant"] = new_policy_grant;
            replacement["autoEnrollment"]["discoveryScope"] = new_report;
            replacement["autoEnrollment"]["discoveryGrant"] = new_discovery;
            Ok(Self {
                _temp: temp,
                vault,
                store,
                old_scope,
                expected,
                replacement,
            })
        }

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        fn add_installation_roots(&mut self) -> Result<()> {
            let roots = self.replacement["roots"].as_array_mut().unwrap();
            for (index, role, allowed_files) in [
                (0, "installation", Value::Null),
                (2, "runtime", json!(["launcher"])),
            ] {
                let path = self._temp.path().canonicalize()?.join(role);
                std::fs::create_dir(&path)?;
                std::fs::write(path.join("launcher"), b"synthetic")?;
                let identity = quicksave_platform::SafeRoot::open(&path)?.identity()?;
                roots.insert(
                    index,
                    json!({"id":role, "path":path, "role":role,
                    "identity":{"device":identity.device, "fileId":identity.file_id},
                    "allowedFiles":allowed_files}),
                );
            }
            Ok(())
        }
    }

    #[test]
    #[cfg_attr(windows, ignore = "requires real NTFS/ReFS volume-flush permission")]
    fn reenrollment_publishes_only_after_the_final_fence_without_rotating_slots() -> Result<()> {
        for encrypted in [false, true] {
            let ReenrollmentFixture {
                _temp,
                vault,
                store,
                old_scope,
                expected,
                replacement,
            } = ReenrollmentFixture::new(encrypted)?;
            let candidate: StateSoftware = serde_json::from_value(replacement.clone())?;
            let new_scope = grant::tracking_scope(&candidate)?;
            let before = store.document()?;
            let writes = vault.access_log()?["writes"].clone();
            let built = Cell::new(false);
            let after_build = Cell::new(0);
            let fence = || {
                if !built.get() {
                    return true;
                }
                let previous = after_build.get();
                after_build.set(previous + 1);
                previous == 0
            };
            assert!(store
                .commit_metadata_reenrollment(&expected, &replacement, &fence, &mut |seal| {
                    let source = metadata_source(&new_scope, "abandoned", seal)?;
                    built.set(true);
                    Ok(source)
                })?
                .is_none());
            assert_eq!(after_build.get(), 2);
            assert!(store
                .commit_metadata_reenrollment(&expected, &replacement, &|| true, &mut |seal| {
                    let mut source = metadata_source(&new_scope, "invalid", seal)?;
                    source["manifest"]["hash"] = json!("fe".repeat(32));
                    Ok(source)
                })?
                .is_none());
            assert_eq!(store.document()?, before);
            assert_eq!(vault.access_log()?["writes"], writes);
            assert!(store.verify_grant("tracking", &old_scope, &expected["trackingGrant"])?);
            assert!(!store.verify_tracking_grant("isolated-app")?);

            let published = store
                .commit_metadata_reenrollment(&expected, &replacement, &|| true, &mut |seal| {
                    metadata_source(&new_scope, "published", seal)
                })?
                .context("pristine paused enrollment should publish")?;
            let after = store.software_record("isolated-app")?;
            assert_eq!(after["trackingGrant"], published.tracking_grant);
            assert_eq!(after["bundleIndexSource"], published.bundle_index_source);
            assert_eq!(after["autoEnrollment"], replacement["autoEnrollment"]);
            assert_eq!(
                after["roots"][0]["source"],
                replacement["roots"][0]["source"]
            );
            for field in [
                "name",
                "nativeRootRoles",
                "tracked",
                "unknownGeneration",
                "reconciliationRequired",
            ] {
                assert_eq!(after[field], expected[field], "must preserve {field}");
            }
            assert_eq!(after["dirtyGeneration"], 6);
            assert_eq!(after["fileCount"], 7);
            assert_eq!(after["logicalBytes"], 42);
            assert_eq!(after["authorizationPending"], false);
            assert_eq!(after["dirty"], true);
            assert_eq!(after["status"], "needs_backup");
            assert_eq!(vault.access_log()?["writes"], writes);
            assert_eq!(store.document()?.generation, before.generation + 1);
            assert!(store.verify_tracking_grant("isolated-app")?);

            let old_grant = &expected["trackingGrant"];
            let new_grant = &published.tracking_grant;
            assert_eq!(new_grant["nonce"], old_grant["nonce"]);
            assert_eq!(new_grant["authorityRef"], old_grant["authorityRef"]);
            assert_ne!(new_grant["mac"], old_grant["mac"]);
            assert!(store.verify_grant("tracking", &old_scope, old_grant)?);
            assert!(store.verify_grant("tracking", &new_scope, new_grant)?);
            assert!(!store.verify_grant("tracking", &new_scope, old_grant)?);
            assert!(!store.verify_grant("tracking", &old_scope, new_grant)?);
            for (kind, label) in [("bundle_index", "index"), ("bundle_manifest", "manifest")] {
                let old_grant = &expected["bundleIndexSource"][label]["grant"];
                assert_eq!(
                    published.bundle_index_source[label]["grant"]["nonce"],
                    old_grant["nonce"]
                );
                assert!(store.verify_grant(kind, &scope(&old_scope, "old", label), old_grant)?);
            }
            store.revoke_grant("tracking", &old_scope)?;
            assert!(!store.verify_grant("tracking", &old_scope, old_grant)?);
            assert!(!store.verify_grant("tracking", &new_scope, new_grant)?);
        }
        Ok(())
    }

    #[test]
    #[cfg_attr(windows, ignore = "requires real NTFS/ReFS volume-flush permission")]
    fn reenrollment_rejects_changed_authority_and_never_creates_a_missing_slot() -> Result<()> {
        let ReenrollmentFixture {
            _temp,
            vault,
            store,
            old_scope,
            expected,
            replacement,
        } = ReenrollmentFixture::new(false)?;
        let no_build = &mut |_: &TrackingReconcileSigner<'_>| panic!("must reject before signing");
        let mut stale = expected.clone();
        stale["name"] = json!("stale");
        assert!(store
            .commit_metadata_reenrollment(&stale, &replacement, &|| true, no_build)?
            .is_none());
        let mut widened = replacement.clone();
        widened["roots"][0]["allowedFiles"] = Value::Null;
        assert!(store
            .commit_metadata_reenrollment(&expected, &widened, &|| true, no_build)?
            .is_none());
        let mut forged = replacement.clone();
        forged["autoEnrollment"]["discoveryGrant"]["mac"] = json!("00".repeat(32));
        assert!(store
            .commit_metadata_reenrollment(&expected, &forged, &|| true, no_build)?
            .is_none());
        assert!(store
            .commit_metadata_reenrollment(&expected, &expected, &|| true, no_build)?
            .is_none());

        let account = authority_account("bundle_manifest", &old_scope)?;
        vault.delete(QUICKSAVE_VAULT_SERVICE, &account)?;
        let writes = vault.access_log()?["writes"].clone();
        let new_scope = grant::tracking_scope(&serde_json::from_value(replacement.clone())?)?;
        let result =
            store.commit_metadata_reenrollment(&expected, &replacement, &|| true, &mut |seal| {
                metadata_source(&new_scope, "missing-slot", seal)
            });
        if cfg!(any(target_os = "linux", target_os = "macos")) {
            assert!(result?.is_none(), "the old source no longer verifies");
        } else {
            assert!(result
                .err()
                .unwrap()
                .to_string()
                .contains("slot is missing"));
        }
        assert!(vault.read(QUICKSAVE_VAULT_SERVICE, &account)?.is_none());
        assert_eq!(vault.access_log()?["writes"], writes);
        assert_eq!(store.software_record("isolated-app")?, expected);
        store.revoke_grant("tracking", &old_scope)?;
        assert!(store
            .commit_metadata_reenrollment(&expected, &replacement, &|| true, no_build)?
            .is_none());
        Ok(())
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn native_policy_reenrollment_expands_metadata_without_rotating_slots() -> Result<()> {
        for encrypted in [false, true] {
            let mut fixture = ReenrollmentFixture::new(encrypted)?;
            fixture.add_installation_roots()?;
            let ReenrollmentFixture {
                store,
                vault,
                old_scope,
                expected,
                mut replacement,
                _temp,
            } = fixture;
            replacement["autoEnrollment"]["rootsComplete"] = json!(true);
            let new_scope = grant::tracking_scope(&serde_json::from_value(replacement.clone())?)?;
            let before = store.document()?;
            let writes = vault.access_log()?["writes"].clone();
            assert!(store
                .commit_metadata_reenrollment(&expected, &replacement, &|| true, &mut |seal| {
                    let mut source = metadata_source(&new_scope, "capture", seal)?;
                    source["captureReceiptHash"] = json!("ab".repeat(32));
                    Ok(source)
                })?
                .is_none());
            assert_eq!(store.document()?, before);

            let published = store
                .commit_metadata_reenrollment(&expected, &replacement, &|| true, &mut |seal| {
                    let mut source = metadata_source(&new_scope, "expanded", seal)?;
                    source["coverage"] = json!("full");
                    Ok(source)
                })?
                .context("different signed policy should admit installation and runtime roots")?;
            let mut want = expected.clone();
            want["roots"] = replacement["roots"].clone();
            want["autoEnrollment"] = replacement["autoEnrollment"].clone();
            want["trackingGrant"] = published.tracking_grant.clone();
            want["bundleIndexSource"] = published.bundle_index_source.clone();
            want["fileCount"] = json!(7);
            want["logicalBytes"] = json!(42);
            want["dirty"] = json!(true);
            want["dirtyGeneration"] = json!(6);
            want["status"] = json!("needs_backup");
            want["error"] = Value::Null;
            want["authorizationPending"] = json!(false);
            assert_eq!(store.software_record("isolated-app")?, want);
            assert_eq!(store.document()?.generation, before.generation + 1);
            assert!(store.verify_tracking_grant("isolated-app")?);
            assert_eq!(
                published.tracking_grant["nonce"],
                expected["trackingGrant"]["nonce"]
            );
            assert_eq!(
                published.tracking_grant["authorityRef"],
                expected["trackingGrant"]["authorityRef"]
            );
            assert!(store.verify_grant("tracking", &old_scope, &expected["trackingGrant"])?);
            assert!(!store.verify_grant("tracking", &new_scope, &expected["trackingGrant"])?);
            for (kind, label) in [("bundle_index", "index"), ("bundle_manifest", "manifest")] {
                let old_grant = &expected["bundleIndexSource"][label]["grant"];
                let new_grant = &published.bundle_index_source[label]["grant"];
                assert_eq!(new_grant["nonce"], old_grant["nonce"]);
                assert!(store.verify_grant(kind, &scope(&old_scope, "old", label), old_grant)?);
                assert!(store.verify_grant(
                    kind,
                    &scope(&new_scope, "expanded", label),
                    new_grant
                )?);
            }
            assert_eq!(vault.access_log()?["writes"], writes);
        }
        Ok(())
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn native_policy_reenrollment_refuses_root_changes_and_capture_history() -> Result<()> {
        let mut fixture = ReenrollmentFixture::new(false)?;
        fixture.add_installation_roots()?;
        let ReenrollmentFixture {
            store,
            vault,
            expected,
            replacement,
            ..
        } = &fixture;
        let before = store.document()?;
        let writes = vault.access_log()?["writes"].clone();
        let deny = |expected: &Value, candidate: &Value| -> Result<bool> {
            Ok(store
                .commit_metadata_reenrollment(expected, candidate, &|| true, &mut |_| {
                    panic!("must reject before signing")
                })?
                .is_none())
        };
        for (field, value) in [
            ("id", json!("replacement-save")),
            ("path", replacement["roots"][0]["path"].clone()),
            ("identity", replacement["roots"][0]["identity"].clone()),
            ("directory", json!(false)),
            ("role", json!("runtime")),
            ("allowedFiles", Value::Null),
        ] {
            let mut changed = replacement.clone();
            changed["roots"][1][field] = value;
            assert!(deny(expected, &changed)?, "unexpectedly admitted {field}");
        }
        let mut removed = replacement.clone();
        removed["roots"].as_array_mut().unwrap().remove(1);
        assert!(deny(expected, &removed)?);
        for role in ["save", "config"] {
            let mut added_data = replacement.clone();
            added_data["roots"][0]["role"] = json!(role);
            assert!(deny(expected, &added_data)?, "unexpectedly added {role}");
        }
        let outside = tempfile::tempdir()?;
        let mut wrong_base = replacement.clone();
        wrong_base["roots"][0]["path"] = json!(outside.path().canonicalize()?);
        assert!(deny(expected, &wrong_base)?);
        for (field, value) in [
            ("appId", json!("other.app")),
            ("sourceIdentity", json!({"app_id":"other.app"})),
            ("providerId", json!("other-provider")),
        ] {
            let mut changed = replacement.clone();
            changed[field] = value;
            assert!(deny(expected, &changed)?, "unexpectedly admitted {field}");
        }
        assert_eq!(store.document()?, before);

        let history = store.update_software(&json!({"id":"isolated-app",
            "backupDestinations":{"other-provider":{"captureReceipt":{"synthetic":true}}}
        }))?;
        assert!(deny(&history, replacement)?);
        assert_eq!(store.software_record("isolated-app")?, history);
        assert_eq!(vault.access_log()?["writes"], writes);
        Ok(())
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn native_reenrollment_requires_a_different_active_policy_even_for_exact_roots() -> Result<()> {
        let ReenrollmentFixture {
            store,
            vault,
            expected,
            replacement,
            _temp,
            ..
        } = ReenrollmentFixture::with_policy(false, false, false)?;
        let writes = vault.access_log()?["writes"].clone();
        assert!(store
            .commit_metadata_reenrollment(&expected, &replacement, &|| true, &mut |_| {
                panic!("fresh discovery under the same Linux policy is not a policy replacement")
            })?
            .is_none());
        assert_eq!(store.software_record("isolated-app")?, expected);
        assert_eq!(vault.access_log()?["writes"], writes);
        Ok(())
    }

    #[test]
    #[cfg(windows)]
    #[ignore = "requires real NTFS/ReFS volume-flush permission"]
    fn reenrollment_rejects_invalid_installation_projections_before_signing() -> Result<()> {
        let fixture = ReenrollmentFixture::with_installation(false, true)?;
        let ReenrollmentFixture {
            store,
            vault,
            expected,
            replacement,
            ..
        } = &fixture;
        let before = store.document()?;
        let writes = vault.access_log()?["writes"].clone();
        let deny = |candidate: &Value| -> Result<bool> {
            Ok(store
                .commit_metadata_reenrollment(expected, candidate, &|| true, &mut |_| {
                    panic!("must reject before signing")
                })?
                .is_none())
        };
        for (field, value) in [
            ("id", json!("replacement-install")),
            ("path", replacement["roots"][1]["path"].clone()),
            ("identity", replacement["roots"][1]["identity"].clone()),
            ("directory", json!(false)),
            ("role", json!("runtime")),
            ("allowedFiles", json!(["subdir"])),
        ] {
            let mut changed = replacement.clone();
            changed["roots"][0][field] = value;
            assert!(deny(&changed)?, "unexpectedly admitted {field}");
        }
        for files in [Value::Null, json!(["another.dat", "save.dat"])] {
            let mut expanded = replacement.clone();
            expanded["roots"][1]["allowedFiles"] = files;
            assert!(deny(&expanded)?);
        }
        let mut changed = replacement.clone();
        changed["roots"].as_array_mut().unwrap().swap(0, 1);
        assert!(deny(&changed)?);
        changed["roots"].as_array_mut().unwrap().remove(0);
        assert!(deny(&changed)?);
        let mut changed = replacement.clone();
        changed["autoEnrollment"]["rootsComplete"] = json!(true);
        assert!(deny(&changed)?);
        for (field, value) in [
            ("code", json!("unrelated")),
            ("rootId", json!("root")),
            ("preventsFullScopeCapture", json!(false)),
        ] {
            let mut wrong_diagnostic = replacement.clone();
            wrong_diagnostic["autoEnrollment"]["unresolvedRoots"][0][field] = value;
            assert!(
                deny(&wrong_diagnostic)?,
                "missing exact diagnostic: {field}"
            );
        }
        for files in [
            json!([]),
            json!(["subdir/other.dat"]),
            json!([r"subdir\other.dat"]),
        ] {
            let mut invalid = replacement.clone();
            invalid["roots"][0]["allowedFiles"] = files;
            assert!(store
                .commit_metadata_reenrollment(expected, &invalid, &|| true, &mut |_| {
                    panic!("must reject invalid allowlist before signing")
                })
                .is_err());
        }
        let install = Path::new(expected["roots"][0]["path"].as_str().unwrap());
        std::fs::remove_file(install.join("app.exe"))?;
        assert!(deny(replacement)?);
        std::fs::rename(install, install.with_file_name("moved-installation"))?;
        std::fs::create_dir(install)?;
        std::fs::write(install.join("app.exe"), b"replacement")?;
        std::fs::write(install.join("config.ini"), b"replacement")?;
        assert!(
            deny(replacement)?,
            "live native identity changed at the same path"
        );
        assert_eq!(store.document()?, before);
        assert_eq!(vault.access_log()?["writes"], writes);
        Ok(())
    }

    #[test]
    #[cfg(windows)]
    #[ignore = "requires real NTFS/ReFS volume-flush permission"]
    fn reenrollment_publishes_narrowed_installation_only_with_signed_partial_coverage() -> Result<()>
    {
        for encrypted in [false, true] {
            let ReenrollmentFixture {
                _temp,
                store,
                vault,
                old_scope,
                expected,
                mut replacement,
            } = ReenrollmentFixture::with_installation(encrypted, true)?;
            for (field, value) in [
                ("baseline", json!({"proposed":true})),
                ("baselineFullScope", json!(true)),
                ("captureReceipt", json!({"proposed":true})),
                ("previousBundleManifest", json!({"proposed":true})),
                ("lastConfirmedUploadedGeneration", json!(4)),
                ("lastConfirmedVersion", json!("proposed")),
                ("lastSavedAt", json!("proposed")),
                ("autosave", json!(true)),
                ("autosaveGrant", json!({"proposed":true})),
                ("unknownGeneration", json!(0)),
            ] {
                replacement[field] = value;
            }
            replacement["roots"][1]["source"] = json!({"report":"do not refresh"});
            let new_scope = grant::tracking_scope(&serde_json::from_value(replacement.clone())?)?;
            let before = store.document()?;
            let writes = vault.access_log()?["writes"].clone();
            for (field, value) in [
                ("coverage", json!("full")),
                ("trackingScopeHash", json!("00".repeat(32))),
            ] {
                assert!(store
                    .commit_metadata_reenrollment(&expected, &replacement, &|| true, &mut |seal| {
                        let mut source = metadata_source(&new_scope, "rejected", seal)?;
                        source[field] = value.clone();
                        Ok(source)
                    })?
                    .is_none());
            }
            assert_eq!(store.document()?, before);
            assert!(!store.verify_tracking_grant("isolated-app")?);

            let published = store
                .commit_metadata_reenrollment(&expected, &replacement, &|| true, &mut |seal| {
                    metadata_source(&new_scope, "projected", seal)
                })?
                .context("approved installation projection should publish")?;
            let after = store.software_record("isolated-app")?;
            let mut want = expected.clone();
            want["roots"][0]["allowedFiles"] = replacement["roots"][0]["allowedFiles"].clone();
            want["roots"][0]["source"] = replacement["roots"][0]["source"].clone();
            want["autoEnrollment"] = replacement["autoEnrollment"].clone();
            want["trackingGrant"] = published.tracking_grant.clone();
            want["bundleIndexSource"] = published.bundle_index_source.clone();
            want["fileCount"] = json!(7);
            want["logicalBytes"] = json!(42);
            want["dirty"] = json!(true);
            want["dirtyGeneration"] = json!(6);
            want["status"] = json!("needs_backup");
            want["error"] = Value::Null;
            want["authorizationPending"] = json!(false);
            assert_eq!(after, want);
            assert_eq!(store.document()?.generation, before.generation + 1);
            assert!(store.verify_tracking_grant("isolated-app")?);

            let old_grant = &expected["trackingGrant"];
            let new_grant = &published.tracking_grant;
            assert_eq!(new_grant["nonce"], old_grant["nonce"]);
            assert_eq!(new_grant["authorityRef"], old_grant["authorityRef"]);
            assert!(store.verify_grant("tracking", &old_scope, old_grant)?);
            assert!(store.verify_grant("tracking", &new_scope, new_grant)?);
            assert!(!store.verify_grant("tracking", &old_scope, new_grant)?);
            assert!(!store.verify_grant("tracking", &new_scope, old_grant)?);
            for (kind, label) in [("bundle_index", "index"), ("bundle_manifest", "manifest")] {
                let old_grant = &expected["bundleIndexSource"][label]["grant"];
                let new_grant = &published.bundle_index_source[label]["grant"];
                assert_eq!(new_grant["nonce"], old_grant["nonce"]);
                assert_eq!(new_grant["authorityRef"], old_grant["authorityRef"]);
                assert!(store.verify_grant(kind, &scope(&old_scope, "old", label), old_grant)?);
                assert!(store.verify_grant(
                    kind,
                    &scope(&new_scope, "projected", label),
                    new_grant
                )?);
            }
            assert_eq!(vault.access_log()?["writes"], writes);
        }
        Ok(())
    }

    #[test]
    #[cfg_attr(windows, ignore = "requires real NTFS/ReFS volume-flush permission")]
    fn guarded_workspace_commit_rejects_late_events_changed_rows_and_revocation() -> Result<()> {
        for encrypted in [false, true] {
            let temp = tempfile::tempdir()?;
            let root = temp.path().canonicalize()?;
            let workspace = root.join("isolated-workspace");
            let store =
                WorkspaceStore::open_with_vault(&workspace, Arc::new(MemoryVault::default()))?;
            let identity = quicksave_platform::SafeRoot::open(&root)?.identity()?;
            let id = "isolated-tracking";
            store.update_software(&json!({"id":id,"name":"Fixture","tracked":true,"dirtyGeneration":1,
                "roots":[{"id":"fixture-root","path":root,"role":"save","identity":{"device":identity.device,"fileId":identity.file_id}}]}))?;
            store.seal_tracking_grant(id)?;
            if encrypted {
                store.migrate_to_encrypted_state()?;
            }
            let tracking = grant::tracking_scope(&store.document()?.software[0])?;
            let initial = store.software_record(id)?;
            assert!(
                store.commit_tracking_reconcile(&initial, &|| true, &mut |seal| observation(
                    &tracking, "initial", seal
                ))?
            );
            let prior = store.software_record(id)?;
            let generation = store.document()?.generation;
            assert!(
                store.commit_tracking_reconcile(&prior, &|| true, &mut |_| observation(
                    &tracking,
                    "initial",
                    &|_, scope| {
                        let label = scope["kind"].as_str().unwrap();
                        Ok(prior["bundleIndexSource"][label]["grant"].clone())
                    }
                ))?
            );
            assert_eq!(
                store.document()?.generation,
                generation,
                "identical durable update"
            );

            let built = Cell::new(false);
            let after_build = Cell::new(0);
            let fence = || {
                if !built.get() {
                    return true;
                }
                let previous = after_build.get();
                after_build.set(previous + 1);
                previous == 0 // Pass post-builder validation, fail immediately before replacement.
            };
            assert!(
                !store.commit_tracking_reconcile(&prior, &fence, &mut |seal| {
                    let candidate = observation(&tracking, "abandoned", seal)?;
                    built.set(true);
                    Ok(candidate)
                })?
            );
            assert_eq!(after_build.get(), 2);
            assert!(store
                .commit_tracking_reconcile(&prior, &|| true, &mut |seal| {
                    let mut candidate = observation(&tracking, "invalid", seal)?;
                    candidate["trackingGrant"] = Value::Null;
                    Ok(candidate)
                })
                .is_err());
            assert_eq!(store.software_record(id)?, prior);
            assert_eq!(store.document()?.generation, generation);
            for (kind, label) in [("bundle_index", "index"), ("bundle_manifest", "manifest")] {
                assert!(store.verify_grant(
                    kind,
                    &scope(&tracking, "initial", label),
                    &prior["bundleIndexSource"][label]["grant"]
                )?);
            }

            store.mark_dirty(id)?;
            let latest = store.software_record(id)?;
            assert!(
                !store.commit_tracking_reconcile(&prior, &|| true, &mut |_| panic!(
                    "record CAS must run before signing"
                ))?
            );
            assert_eq!(store.software_record(id)?, latest);
            store.revoke_grant("tracking", &tracking)?;
            assert!(
                !store.commit_tracking_reconcile(&latest, &|| true, &mut |_| panic!(
                    "revocation must win before signing"
                ))?
            );
            assert_eq!(store.software_record(id)?, latest);
            assert!(!store.verify_grant("tracking", &tracking, &latest["trackingGrant"])?);
            for (kind, label) in [("bundle_index", "index"), ("bundle_manifest", "manifest")] {
                assert!(store.verify_grant(
                    kind,
                    &scope(&tracking, "initial", label),
                    &prior["bundleIndexSource"][label]["grant"]
                )?);
            }
        }
        Ok(())
    }
}
