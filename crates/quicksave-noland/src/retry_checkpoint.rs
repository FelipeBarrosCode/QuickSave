// SPDX-License-Identifier: GPL-3.0-only
//! Compact plaintext inside the existing authenticated checkpoint envelope.
//! The anchor still commits to the original, uncompressed checkpoint bytes.
use anyhow::{ensure, Result};
use std::{borrow::Cow, io::Read};

const MAGIC: &[u8] = b"QuickSave/checkpoint-zstd/v1\0";
const LIMIT: usize = 16 << 20;

/// Reuse unchanged compressed spans within one admitted operation. Each
/// durable generation remains independently readable: the existing decoder
/// consumes concatenated zstd frames, with one outer envelope and anchor.
#[derive(Default)]
pub(super) struct Encoder {
    frames: Vec<(blake3::Hash, Vec<u8>)>,
}

impl Encoder {
    pub(super) fn encode<'a>(&mut self, bytes: &'a [u8]) -> Result<Cow<'a, [u8]>> {
        const FRAME: usize = 128 << 10;
        const CACHE: usize = 2 << 20;
        ensure!(bytes.len() <= LIMIT, "Retry checkpoint exceeds 16 MiB");
        if bytes.len() < 2 * FRAME {
            return encode(bytes);
        }
        let mut output = MAGIC.to_vec();
        let mut retained = 0;
        let mut next = Vec::new();
        for chunk in bytes.chunks(FRAME) {
            let hash = blake3::hash(chunk);
            let compressed = match self.frames.iter().position(|(id, _)| *id == hash) {
                Some(i) => self.frames.swap_remove(i).1,
                None => zstd::bulk::compress(chunk, 1)?,
            };
            if output.len() + compressed.len() >= bytes.len() {
                self.frames.clear();
                return Ok(Cow::Borrowed(bytes));
            }
            output.extend_from_slice(&compressed);
            if retained + compressed.capacity() <= CACHE {
                retained += compressed.capacity();
                next.push((hash, compressed));
            }
        }
        self.frames = next;
        Ok(Cow::Owned(output))
    }
}

pub(super) fn encode(bytes: &[u8]) -> Result<Cow<'_, [u8]>> {
    ensure!(bytes.len() <= LIMIT, "Retry checkpoint exceeds 16 MiB");
    if bytes.len() < 4096 {
        return Ok(Cow::Borrowed(bytes));
    }
    let compressed = zstd::bulk::compress(bytes, 1)?;
    // Never enlarge the disk reservation, even for incompressible input.
    if MAGIC.len() + compressed.len() >= bytes.len() {
        return Ok(Cow::Borrowed(bytes));
    }
    let mut encoded = Vec::with_capacity(MAGIC.len() + compressed.len());
    encoded.extend_from_slice(MAGIC);
    encoded.extend_from_slice(&compressed);
    Ok(Cow::Owned(encoded))
}

pub(super) fn decode(bytes: Vec<u8>) -> Result<Vec<u8>> {
    ensure!(bytes.len() <= LIMIT, "Retry checkpoint exceeds 16 MiB");
    let Some(compressed) = bytes.strip_prefix(MAGIC) else {
        // Previously persisted checkpoints are uncompressed JSON.
        return Ok(bytes);
    };
    let mut decoder = zstd::stream::read::Decoder::new(compressed)?;
    // Bound decoder memory as well as decompressed output.
    decoder.window_log_max(24)?;
    let mut plain = Vec::new();
    decoder.take((LIMIT + 1) as u64).read_to_end(&mut plain)?;
    ensure!(
        plain.len() <= LIMIT,
        "Expanded retry checkpoint exceeds 16 MiB"
    );
    Ok(plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incremental_frames_are_independent_of_earlier_generations() -> Result<()> {
        let mut encoder = Encoder::default();
        let mut data = vec![7; 512 << 10];
        let first = encoder.encode(&data)?.into_owned();
        assert!(!encoder.frames.is_empty());
        data[170_000] = 19;
        data.extend_from_slice(b"new receipt");
        let second = encoder.encode(&data)?.into_owned();
        drop(encoder);
        assert_eq!(decode(second)?, data);
        assert_eq!(decode(first)?, vec![7; 512 << 10]);
        Ok(())
    }

    #[test]
    fn compact_checkpoint_preserves_exact_bytes_and_legacy_reads() -> Result<()> {
        let legacy = br#"{"completed":{},"inventory":{}}"#.to_vec();
        assert_eq!(decode(legacy.clone())?, legacy);
        let data = br#"{"file":"synthetic","size":8192,"hash":[1,2,3,4]}"#.repeat(10000);
        let encoded = encode(&data)?.into_owned();
        assert!(encoded.len() < data.len() / 10);
        assert_eq!(decode(encoded)?, data);
        assert!(encode(&vec![0; LIMIT + 1]).is_err());
        Ok(())
    }

    #[test]
    fn malformed_and_oversized_checkpoint_frames_are_rejected() -> Result<()> {
        let mut malformed = MAGIC.to_vec();
        malformed.extend_from_slice(b"not a zstd frame");
        assert!(decode(malformed).is_err());
        let mut oversized = MAGIC.to_vec();
        oversized.extend(zstd::bulk::compress(&vec![0; LIMIT + 1], 1)?);
        assert!(decode(oversized).is_err());
        let mut truncated = encode(&vec![0; 16384])?.into_owned();
        truncated.pop();
        assert!(decode(truncated).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "isolated CPU benchmark; run explicitly with --ignored --nocapture"]
    fn checkpoint_envelope_benchmark() -> Result<()> {
        use std::time::Instant;
        let receipts = (0..4096)
            .map(|index| {
                serde_json::json!({
                    "index": index,
                    "relative_path": format!("synthetic/file-{index}.dat"),
                    "size": 8192,
                    "file_hash": blake3::hash(&(index as u64).to_le_bytes()).to_hex().to_string(),
                    "state": "complete",
                })
            })
            .collect::<Vec<_>>();
        let data = serde_json::to_vec(&receipts)?;
        let key = [7; 32];
        let iterations = 12;
        for compact in [false, true] {
            let started = Instant::now();
            let mut total = 0;
            for _ in 0..iterations {
                let encoded = if compact {
                    encode(&data)?
                } else {
                    Cow::Borrowed(data.as_slice())
                };
                let ciphertext = noland_crypto::wrap_envelope(&key, b"synthetic", &encoded)?;
                total += ciphertext.len();
                let plain = noland_crypto::unwrap_envelope(&key, b"synthetic", &ciphertext)?;
                assert_eq!(decode(plain)?, data);
            }
            println!("checkpoint compact={compact} iterations={iterations} input_bytes={} ciphertext_bytes={total} elapsed_ms={}", data.len(), started.elapsed().as_millis());
        }
        Ok(())
    }
}
