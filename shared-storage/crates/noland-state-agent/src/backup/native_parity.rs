// SPDX-License-Identifier: GPL-3.0-only
//! Native adaptations of No Land docker_upload.rs and docker_upload/filesystem.rs
//! at 6054cdf4d6223488f19a9a07ad10557b0b102b9f. GPL-3.0-only additions;
//! original source notices remain unchanged. No Docker lifecycle code is used.
use super::*;

/// Anchor the read ceiling to the caller's pre-read metadata, not a later stat.
/// The one extra byte detects growth without following an indefinitely appending
/// writer. Callers must still reject oversized chunks before retention and check
/// the final length and source identity; this adapter is only the I/O bound.
pub(super) fn frozen_input<R: std::io::Read>(input: R, size: u64) -> Result<std::io::Take<R>> {
    let limit = size
        .checked_add(1)
        .ok_or_else(|| StateError::Integrity("native capture input length overflow".into()))?;
    Ok(input.take(limit))
}

// Keep native resource ceilings in addition to the source format validation.
fn record_end(entry: &PackIndexEntry) -> Result<u64> {
    if u64::from(entry.plaintext_len) > constants::FASTCDC_MAX
        || u64::from(entry.ciphertext_len) > constants::FASTCDC_MAX + 1024
    {
        return Err(StateError::Integrity("invalid pack record bounds".into()));
    }
    let end = entry.record_end()?;
    if end > constants::PACK_MAX {
        return Err(StateError::Integrity("invalid pack record offset".into()));
    }
    Ok(end)
}

pub(super) fn validate_chunk_location(chunk: &ChunkRef, entry: &PackIndexEntry) -> Result<()> {
    if entry.chunk_hash != chunk.hash || u64::from(entry.plaintext_len) != chunk.size {
        return Err(StateError::Integrity(
            "reused chunk differs from its authenticated pack location".into(),
        ));
    }
    record_end(entry)?;
    Ok(())
}

#[cfg(test)]
mod live_receipt_tests {
    use super::*;

    #[tokio::test]
    async fn live_receipts_skip_new_pack_inventory_but_never_inherited_packs() {
        let root = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("verified-pack-inventory-{}", Uuid::new_v4()));
        let provider = noland_storage::LocalStorage::new(root.join("remote"));
        let master = MasterKey::generate();
        let packs = noland_pack::pack_chunks(
            &root.join("packs"),
            &master,
            [(
                format!("blake3:{}", blake3::hash(b"fixture")),
                b"fixture".to_vec(),
            )],
            |_| false,
        )
        .unwrap();
        let entries = &packs[0].entries;
        let live = BTreeSet::from([packs[0].pack_id.clone()]);
        assert!(verify_reused_packs(&provider, entries, &[]).await.is_err());
        verify_reused_packs_with_receipts(&provider, entries, &[], &live)
            .await
            .unwrap();
        let mut mixed = entries.clone();
        let mut inherited = mixed[0].clone();
        inherited.pack_id = Uuid::new_v4().to_string();
        mixed.push(inherited);
        assert!(
            verify_reused_packs_with_receipts(&provider, &mixed, &[], &live)
                .await
                .is_err()
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}

/// An authenticated index proves location, not continued payload availability.
/// Check inherited packs once per native publication, not once per file/chunk.
/// Newly uploaded packs keep their existing immutable upload receipt checks.
pub(super) async fn verify_reused_packs(
    provider: &dyn SharedStorageProvider,
    index: &[PackIndexEntry],
    uploaded: &[(String, PathBuf)],
) -> Result<()> {
    verify_reused_packs_with_receipts(provider, index, uploaded, &BTreeSet::new()).await
}

pub(super) async fn verify_reused_packs_with_receipts(
    provider: &dyn SharedStorageProvider,
    index: &[PackIndexEntry],
    uploaded: &[(String, PathBuf)],
    live_verified: &BTreeSet<String>,
) -> Result<()> {
    let uploaded = uploaded
        .iter()
        .map(|(id, _)| id.as_str())
        .collect::<BTreeSet<_>>();
    let mut required = BTreeMap::<&str, u64>::new();
    for entry in index {
        if !Uuid::parse_str(&entry.pack_id).is_ok_and(|id| id.to_string() == entry.pack_id) {
            return Err(StateError::Integrity("invalid reused pack ID".into()));
        }
        let end = record_end(entry)?;
        if !uploaded.contains(entry.pack_id.as_str()) && !live_verified.contains(&entry.pack_id) {
            required
                .entry(&entry.pack_id)
                .and_modify(|size| *size = (*size).max(end))
                .or_insert(end);
        }
    }
    if required.is_empty() {
        return Ok(());
    }
    let inventory =
        noland_storage::list_remote_known(provider, &noland_storage::RemoteKey::new("packs"))
            .await?;
    for (id, end) in required {
        if inventory
            .size(&noland_storage::RemoteKey::new(pack_key(id)))
            .is_none_or(|size| size < end)
        {
            return Err(StateError::Integrity(
                "native incremental upload cannot reuse a missing or truncated pack".into(),
            ));
        }
    }
    Ok(())
}
