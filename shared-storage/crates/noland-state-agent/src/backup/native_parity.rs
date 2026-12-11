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

/// An authenticated index proves location, not continued payload availability.
/// Check inherited packs once per native publication, not once per file/chunk.
/// Newly uploaded packs keep their existing immutable upload receipt checks.
pub(super) async fn verify_reused_packs(
    provider: &dyn SharedStorageProvider,
    index: &[PackIndexEntry],
    uploaded: &[(String, PathBuf)],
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
        if !uploaded.contains(entry.pack_id.as_str()) {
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
