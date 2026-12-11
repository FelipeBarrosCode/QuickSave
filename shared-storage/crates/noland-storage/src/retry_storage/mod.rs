// SPDX-License-Identifier: GPL-3.0-only
//! Authenticated retry backing, operation disk admission, and bounded prefix replay.
//!
//! Native authority is deliberately supplied by held-handle adapters, not paths in
//! receipts. This does not authorize publication, acquire credentials, or delete
//! cloud objects. See RETRY-STORAGE-CORE.md for adapter contracts and crash ordering.
//!
//! Source oracle (read only): No Land 6054cdf4d6223488f19a9a07ad10557b0b102b9f,
//! docker_upload/filesystem.rs::capture_files (remote-chunk retention) and
//! docker_upload.rs::verify_reused_packs (complete entry bounds/parent reuse).
//! New protocol implementation; reuses the audited noland-pack stream decoder.

mod budget;
mod journal;
mod replay;

pub use budget::*;
pub use journal::*;
pub use replay::*;

use noland_state_core::{Result, StateError};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub type Digest = [u8; 32];
pub const FORMAT: &str = "quicksave-retry-storage-v1";
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

pub(super) fn invalid(message: &str) -> StateError {
    StateError::Integrity(format!("retry storage: {message}"))
}
pub(super) fn digest(bytes: &[u8]) -> Digest {
    *blake3::hash(bytes).as_bytes()
}
// The existing CAS/NLPK wire identity includes this algorithm prefix.
pub(super) fn chunk_hash(bytes: &[u8]) -> String {
    format!("blake3:{}", blake3::hash(bytes).to_hex())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayPolicy {
    VerifiedRemotePrefix,
    RetainLocalPrefix,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub disk_bytes: u64,
    /// Core admission envelope. Host producer/provider/codec buffers need their
    /// own admission in the remaining operation memory budget.
    pub memory_bytes: u64,
    pub cache_bytes: u64,
    pub cache_packs: u32,
    pub workers: u32,
    pub queued_requests: u32,
    pub max_references: u64,
    /// Includes retired IDs: artifact identities are never reused in an operation.
    pub max_artifacts: u32,
    /// Includes retries/restarts, not just successfully cached bytes.
    pub remote_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParentBinding {
    pub bundle: Uuid,
    pub commit: Uuid,
    pub manifest_digest: Digest,
    pub index_digest: Digest,
}

/// Digests refer to host-authenticated canonical documents, never source paths.
/// The native authority digest must cover instance, roots/layout, selection,
/// ordering/ranges, consistency declaration and required native proof type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub format: String,
    pub operation: Uuid,
    pub revision: u64,
    pub scope_digest: Digest,
    pub native_authority_digest: Digest,
    pub repository: Digest,
    pub provider_identity: Digest,
    pub key_binding: Digest,
    pub parent: Option<ParentBinding>,
    /// Authenticated canonical FastCDC/hash parameters and pack/compression policy.
    pub capture_policy_digest: Digest,
    pub replay_policy: ReplayPolicy,
    pub limits: Limits,
}
impl Limits {
    /// Conservative bound for core-owned reference metadata, worker output,
    /// selective decoder input/output, cache metadata and journal frame staging.
    /// Does not include caller-owned tokens, provider buffers or native stacks.
    pub fn core_memory_bound(&self) -> Option<u64> {
        self.max_references
            .checked_mul(4096)?
            .checked_add(
                (u64::from(self.workers) + 3)
                    .checked_mul(noland_state_core::constants::FASTCDC_MAX)?,
            )?
            .checked_add(u64::from(self.cache_packs).checked_mul(4096)?)?
            .checked_add(u64::from(self.max_artifacts).checked_mul(256)?)?
            .checked_add(1024 * 1024)
    }
}
impl Header {
    pub fn validate(&self) -> Result<()> {
        let l = &self.limits;
        if self.format != FORMAT
            || self.operation.is_nil()
            || l.disk_bytes == 0
            || l.cache_bytes > l.disk_bytes
            || l.cache_packs == 0
            || l.cache_packs > 4096
            || l.workers == 0
            || l.workers > 256
            || l.queued_requests == 0
            || l.queued_requests > l.workers
            || l.max_references == 0
            || l.max_references > 16_000_000
            || l.max_artifacts == 0
            || l.max_artifacts > 1_000_000
            || l.core_memory_bound()
                .is_none_or(|bound| bound > l.memory_bytes)
        {
            return Err(invalid("unsupported header or limits"));
        }
        Ok(())
    }
    pub fn binding_digest(&self) -> Result<Digest> {
        self.validate()?;
        Ok(digest(&serde_json::to_vec(self)?))
    }
}

/// Strict equivalent of the full NLPK index entry (including nonce/compression).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExactEntry {
    pub chunk_hash: String,
    pub pack_id: String,
    pub offset: u64,
    pub ciphertext_len: u32,
    pub plaintext_len: u32,
    pub compression: noland_pack::PackCompression,
    pub nonce: Vec<u8>,
}
impl From<noland_pack::PackIndexEntry> for ExactEntry {
    fn from(e: noland_pack::PackIndexEntry) -> Self {
        Self {
            chunk_hash: e.chunk_hash,
            pack_id: e.pack_id,
            offset: e.offset,
            ciphertext_len: e.ciphertext_len,
            plaintext_len: e.plaintext_len,
            compression: e.compression,
            nonce: e.nonce,
        }
    }
}
impl From<&ExactEntry> for noland_pack::PackIndexEntry {
    fn from(e: &ExactEntry) -> Self {
        Self {
            chunk_hash: e.chunk_hash.clone(),
            pack_id: e.pack_id.clone(),
            offset: e.offset,
            ciphertext_len: e.ciphertext_len,
            plaintext_len: e.plaintext_len,
            compression: e.compression,
            nonce: e.nonce.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CiphertextIdentity {
    pub bytes: u64,
    /// Mandatory for uploaded packs; optional for legacy authenticated parent indexes.
    pub blake3: Option<Digest>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackReference {
    pub repository: Digest,
    pub entry: ExactEntry,
    pub ciphertext: CiphertextIdentity,
}
impl PackReference {
    pub fn remote_key(&self) -> crate::RemoteKey {
        crate::RemoteKey::new(noland_state_core::catalog::pack_key(&self.entry.pack_id))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalSlice {
    pub artifact: Uuid,
    pub offset: u64,
    pub object_bytes: u64,
    pub seal: Digest,
    pub native_proof: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Backing {
    LocalSlice {
        local: LocalSlice,
    },
    ParentPack {
        parent: ParentBinding,
        pack: PackReference,
    },
    UploadedPack {
        operation: Uuid,
        pack_plan: Uuid,
        /// Digest of the host-authenticated, durable immutable upload receipt.
        upload_receipt: Digest,
        pack: PackReference,
    },
}
impl Backing {
    pub fn pack(&self) -> Option<&PackReference> {
        match self {
            Self::LocalSlice { .. } => None,
            Self::ParentPack { pack, .. } | Self::UploadedPack { pack, .. } => Some(pack),
        }
    }
    pub fn local(&self) -> Option<&LocalSlice> {
        match self {
            Self::LocalSlice { local } => Some(local),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkReference {
    pub file: Uuid,
    pub ordinal: u64,
    pub file_offset: u64,
    pub plaintext_len: u32,
    pub chunk_hash: String,
    pub backing: Backing,
}
impl ChunkReference {
    pub fn validate(&self, header: &Header) -> Result<()> {
        use noland_state_core::constants::{FASTCDC_MAX, PACK_MAX};
        if self.file.is_nil()
            || self.plaintext_len == 0
            || u64::from(self.plaintext_len) > FASTCDC_MAX
            || self
                .file_offset
                .checked_add(u64::from(self.plaintext_len))
                .is_none()
            || self.chunk_hash.strip_prefix("blake3:").is_none_or(|hash| {
                hash.len() != 64
                    || !hash
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        {
            return Err(invalid("invalid chunk coordinates/hash/length"));
        }
        if let Some(local) = self.backing.local() {
            if local.artifact.is_nil()
                || local
                    .offset
                    .checked_add(u64::from(self.plaintext_len))
                    .is_none_or(|end| end > local.object_bytes)
            {
                return Err(invalid("local slice outside sealed object"));
            }
        }
        if let Some(pack) = self.backing.pack() {
            let e = &pack.entry;
            if header.replay_policy != ReplayPolicy::VerifiedRemotePrefix
                || pack.repository != header.repository
                || e.chunk_hash != self.chunk_hash
                || e.plaintext_len != self.plaintext_len
                || !Uuid::parse_str(&e.pack_id)
                    .is_ok_and(|id| !id.is_nil() && id.to_string() == e.pack_id)
                || pack.ciphertext.bytes > PACK_MAX
                || pack.ciphertext.bytes < 24
            {
                return Err(invalid("pack binding mismatch"));
            }
            let entry = noland_pack::PackIndexEntry::from(e);
            if entry.record_end()? > pack.ciphertext.bytes {
                return Err(invalid("pack extent mismatch"));
            }
            noland_pack::PackStreamDecoder::new(&e.pack_id, vec![entry])?;
        }
        match &self.backing {
            Backing::ParentPack { parent, .. } if header.parent.as_ref() != Some(parent) => {
                Err(invalid("parent selection/index mismatch"))
            }
            Backing::UploadedPack {
                operation,
                pack_plan,
                pack,
                ..
            } if *operation != header.operation
                || pack_plan.is_nil()
                || pack.ciphertext.blake3.is_none() =>
            {
                Err(invalid("upload binding lacks exact immutable identity"))
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests;
