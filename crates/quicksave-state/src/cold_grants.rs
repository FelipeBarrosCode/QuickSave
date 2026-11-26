// SPDX-License-Identifier: GPL-3.0-only
//! Bounded, native-only issuance for a new app's immutable bundle.
use super::*;
use secret_store::GrantInsertions;
use std::cell::RefCell;

const PURPOSES: [&str; 3] = ["tracking", "bundle_index", "bundle_manifest"];
const SIDECARS: [&str; 2] = ["index", "manifest"];

pub struct NewTrackingBundleGrants {
    pub tracking_grant: Value,
    pub bundle_index_source: Value,
}

impl WorkspaceStore {
    /// Issue tracking, index and manifest grants for one new software ID in one
    /// encrypted-vault commit. `build` receives a signer for the index, then the
    /// manifest (which can embed the index grant). It must durably stage those
    /// immutable files and return the exact Tracker `bundleIndexSource`.
    ///
    /// None means legacy storage, with no callback or mutation. Errors are not
    /// a signal to fall back to single issuance. An exact retry can recover from
    /// an ambiguous commit without rotating any live nonce. No software row is
    /// published here; the caller still owns native approval, root/epoch checks,
    /// and final guarded publication. The signer is provisional; do not expose
    /// its results except in unpublished sidecars. Do not reenter the workspace
    /// or Tracker from the builder (Tracker apps -> workspace -> state-file).
    pub fn issue_new_tracking_bundle_grants(
        &self,
        tracking: &Value,
        build: &mut TrackingReconcileBuilder<'_>,
    ) -> Result<Option<NewTrackingBundleGrants>> {
        let id = validate_tracking(tracking)?;
        self.with_locked_workspace_document(|locked, document| {
            let binding = self.encrypted_workspace_binding()?;
            if document.encrypted_secrets.is_none() {
                UnmigratedSecretAccess {
                    legacy: LegacySecretAccess(self.inner.vault.as_ref()),
                    device_key: &self.inner.device_key,
                }
                .ensure_unmigrated()?;
                return Ok(None);
            }
            let result = secret_store::LockedSecretAccess::insert_cold_grants(
                locked,
                self.inner.vault.as_ref(),
                binding,
                document,
                |document, vault| stage_bundle(document, vault, id, tracking, build),
                || {
                    ensure!(
                        self.encrypted_workspace_binding()? == binding,
                        "native workspace identity changed during cold grant issuance"
                    );
                    Ok(())
                },
            )?;
            Ok(Some(result))
        })
    }
}

fn validate_tracking(tracking: &Value) -> Result<&str> {
    bounded_json(tracking, 2 * 1024 * 1024)?;
    let fields = tracking
        .as_object()
        .context("expected native tracking scope")?;
    ensure!(
        fields.keys().all(|key| matches!(
            key.as_str(),
            "version" | "softwareId" | "appId" | "roots" | "autoEnrollment" | "sourceIdentity"
        )) && tracking["version"] == 1
            && tracking["roots"]
                .as_array()
                .is_some_and(|roots| !roots.is_empty() && roots.len() <= model::MAX_ROOTS),
        "expected exact native tracking scope with approved roots"
    );
    match fields.get("appId") {
        Some(Value::Null) => (),
        Some(Value::String(app)) => validate_text(app, 1024, "application ID")?,
        _ => bail!("tracking scope lacks native application identity field"),
    }
    let id = required_str(tracking, "softwareId")?;
    validate_id(id)?;
    Ok(id)
}

fn hex256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn fresh_authority_bytes() -> Result<Zeroizing<[u8; 32]>> {
    let mut random = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(random.as_mut())
        .map_err(|_| anyhow::anyhow!("OS randomness unavailable"))?;
    Ok(random)
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ColdGrantSlot {
    version: u32,
    active: bool,
    nonce: String,
    new_tracking_bundle: String,
}

fn stage_bundle(
    document: &WorkspaceDocument,
    vault: &dyn SecretAccess,
    id: &str,
    tracking: &Value,
    build: &mut TrackingReconcileBuilder<'_>,
) -> Result<(NewTrackingBundleGrants, GrantInsertions)> {
    ensure!(
        document.software.len() < model::MAX_SOFTWARE
            && !document.software.iter().any(|row| row.id == id),
        "cold grant issuance requires space for a new software record"
    );
    let tracking_hash = blake3::hash(&serde_json::to_vec(tracking)?).to_hex();
    // Registry slots use the software ID for all three purposes. Mark them with
    // the same exact approval so only an uninterrupted batch can be resumed.
    let accounts = [
        authority_account(PURPOSES[0], tracking)?,
        authority_account(PURPOSES[1], tracking)?,
        authority_account(PURPOSES[2], tracking)?,
    ];
    let mut stored = [None, None, None];
    for (value, account) in stored.iter_mut().zip(&accounts) {
        *value = vault.read(QUICKSAVE_VAULT_SERVICE, account)?;
    }
    let fresh = stored.iter().all(Option::is_none);
    let mut insertions = GrantInsertions::new();
    let mut nonces = [String::new(), String::new(), String::new()];
    for ((stored, nonce), account) in stored.iter().zip(&mut nonces).zip(&accounts) {
        if fresh {
            *nonce = hex::encode(fresh_authority_bytes()?.as_ref());
            insertions.push((account.clone(), Zeroizing::new(serde_json::to_string(&json!({
                "version":1, "active":true, "nonce":nonce, "newTrackingBundle":tracking_hash.as_str()
            }))?)));
        } else {
            let slot: ColdGrantSlot = serde_json::from_str(
                stored
                    .as_deref()
                    .context("cold grant slots are incomplete")?,
            )
            .map_err(|_| anyhow::anyhow!("cold grant slot is occupied or revoked"))?;
            ensure!(
                slot.version == 1
                    && slot.active
                    && hex256(&slot.nonce)
                    && slot.new_tracking_bundle == tracking_hash.as_str(),
                "cold grant slot does not authorize an exact retry"
            );
            *nonce = slot.nonce;
        }
    }
    let key = match read_device_key(vault)? {
        Some(key) => key,
        None if fresh => {
            let key = fresh_authority_bytes()?;
            insertions.push((
                DEVICE_KEY_ACCOUNT.into(),
                Zeroizing::new(hex::encode(key.as_ref())),
            ));
            key
        }
        None => bail!("cold grant retry is missing its device authority key"),
    };
    let sign = |position: usize, scope: &Value| -> Result<Value> {
        let (_, signature) = seal_bound_grant(
            &key,
            document,
            PURPOSES[position],
            scope,
            nonces[position].as_str(),
            accounts[position].as_str(),
        )?;
        Ok(signature)
    };
    let tracking_grant = sign(0, tracking)?;
    let signed = RefCell::new(Vec::<(String, String, Value)>::with_capacity(2));
    let source = build(&|kind, scope| {
        let mut signed = signed.borrow_mut();
        let position = signed.len();
        let (purpose, label) = PURPOSES
            .get(position + 1)
            .zip(SIDECARS.get(position))
            .context("cold bundle already has both sidecar signatures")?;
        bounded_json(scope, 2 * 1024 * 1024)?;
        ensure!(
            kind == *purpose
                && scope["kind"] == *label
                && scope["version"] == 1
                && scope["tracking"] == *tracking
                && scope.as_object().is_some_and(|fields| fields.len() == 7),
            "expected exact cold bundle sidecar scopes in index, manifest order"
        );
        let revision = required_str(scope, "revisionId")?;
        let snapshot = required_str(scope, "snapshotIdentity")?;
        let name = required_str(scope, "name")?;
        let hash = required_str(scope, "hash")?;
        validate_id(name)?;
        ensure!(
            revision
                .strip_prefix("bundle-revision-")
                .is_some_and(hex256)
                && hex256(snapshot)
                && name
                    .strip_prefix(label)
                    .is_some_and(|suffix| suffix.starts_with('-') && suffix.ends_with(".json"))
                && hex256(hash),
            "invalid cold bundle sidecar identity or file reference"
        );
        if let Some((index_revision, index_snapshot, _)) = signed.first() {
            ensure!(
                revision == index_revision && snapshot == index_snapshot,
                "index and manifest must bind the same cold bundle revision"
            );
        }
        let grant = sign(position + 1, scope)?;
        signed.push((
            revision.into(),
            snapshot.into(),
            json!({"name":name,"hash":hash,"grant":grant}),
        ));
        Ok(grant)
    })?;
    bounded_json(&source, 512 * 1024)?;
    model::reject_secret_keys(&source)?;
    let signed = signed.into_inner();
    ensure!(
        signed.len() == 2
            && source["version"] == 1
            && source["trackingScopeHash"] == tracking_hash.as_str()
            && signed
                .iter()
                .zip(SIDECARS)
                .all(|((revision, snapshot, reference), label)| {
                    source["revisionId"] == revision.as_str()
                        && source["snapshotIdentity"] == snapshot.as_str()
                        && source[label] == *reference
                }),
        "cold bundle source differs from the two signed sidecar references"
    );
    Ok((
        NewTrackingBundleGrants {
            tracking_grant,
            bundle_index_source: source,
        },
        insertions,
    ))
}

#[cfg(test)]
#[path = "cold_grants_tests.rs"]
mod tests;
