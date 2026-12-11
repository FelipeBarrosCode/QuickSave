// SPDX-License-Identifier: GPL-3.0-only
//! Portable native adaptation of the held-file producer/reader boundary in
//! No Land 6054cdf4 docker_upload/filesystem.rs. Path authority stays with callers.
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{ChunkFileReader, ChunkStreamResult, SMALL_FILE_THRESHOLD};
use noland_state_core::{ChunkRef, Result, StateError};

#[derive(Default)]
pub struct DirectReader {
    chunker: ChunkFileReader,
}

impl DirectReader {
    pub fn from_chunker(chunker: ChunkFileReader) -> Self {
        Self { chunker }
    }
    pub fn into_chunker(self) -> ChunkFileReader {
        self.chunker
    }

    /// Frozen-size ceiling and growth rejection apply before payload retention.
    /// Counts actual successful reads, including the one-byte growth sentinel.
    pub fn capture(
        &mut self,
        input: impl Read,
        size: u64,
        max_chunks: usize,
        read_bytes: &AtomicU64,
        mut retain: impl FnMut(&ChunkRef, &[u8]) -> Result<()>,
    ) -> Result<ChunkStreamResult> {
        struct Counted<'a, R> {
            input: R,
            bytes: &'a AtomicU64,
        }
        impl<R: Read> Read for Counted<'_, R> {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                let n = self.input.read(out)?;
                self.bytes.fetch_add(n as u64, Ordering::Relaxed);
                Ok(n)
            }
        }
        let limit = size
            .checked_add(1)
            .ok_or_else(|| StateError::Integrity("native source size overflow".into()))?;
        let mut input = Counted {
            input: input.take(limit),
            bytes: read_bytes,
        };
        if size <= SMALL_FILE_THRESHOLD {
            self.chunker.buffer.resize(size as usize, 0);
            input.read_exact(&mut self.chunker.buffer)?;
            if input.read(&mut [0; 1])? != 0 {
                return Err(grew());
            }
            let file_hash = crate::blake3_hex(&self.chunker.buffer);
            let mut chunks = Vec::new();
            if size != 0 {
                if max_chunks == 0 {
                    return Err(bound());
                }
                let chunk = ChunkRef {
                    hash: file_hash.clone(),
                    size,
                };
                retain(&chunk, &self.chunker.buffer)?;
                chunks.push(chunk);
            }
            return Ok(ChunkStreamResult {
                file_hash,
                size,
                chunks,
            });
        }
        let mut bytes = 0u64;
        let mut chunks = 0usize;
        let result = self.chunker.chunk_reader(input, |chunk, payload| {
            bytes = bytes
                .checked_add(chunk.size)
                .filter(|&n| n <= size)
                .ok_or_else(grew)?;
            if chunks >= max_chunks {
                return Err(bound());
            }
            chunks += 1;
            retain(chunk, payload)
        })?;
        if result.size != size {
            return Err(changed());
        }
        Ok(result)
    }
}
fn grew() -> StateError {
    StateError::Conflict("native source grew during capture".into())
}
fn changed() -> StateError {
    StateError::Conflict("native capture source changed length".into())
}
fn bound() -> StateError {
    StateError::Integrity("native file chunk bound exceeded".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_reader_matches_chunker() {
        for size in [0, 1, SMALL_FILE_THRESHOLD as usize, 9 * 1024 * 1024] {
            let data: Vec<_> = (0..size)
                .map(|i| (i.wrapping_mul(31) % 251) as u8)
                .collect();
            let count = AtomicU64::new(0);
            let actual = DirectReader::default()
                .capture(&data[..], size as u64, usize::MAX, &count, |_, _| Ok(()))
                .unwrap();
            let expected = ChunkFileReader::default()
                .chunk_reader(&data[..], |_, _| Ok(()))
                .unwrap();
            assert_eq!(actual.file_hash, expected.file_hash);
            assert_eq!(actual.chunks, expected.chunks);
            assert_eq!(count.load(Ordering::Relaxed), size as u64);
        }
    }
    #[test]
    fn rejects_growth_before_retaining_and_bounds_infinite_input() {
        let count = AtomicU64::new(0);
        let mut retained = 0;
        assert!(DirectReader::default()
            .capture(std::io::repeat(1), 8, 10, &count, |_, _| {
                retained += 1;
                Ok(())
            })
            .is_err());
        assert_eq!(retained, 0);
        assert_eq!(count.load(Ordering::Relaxed), 9);
    }
    #[test]
    fn truncation_chunk_limit_and_callback_errors_fail_closed() {
        let count = AtomicU64::new(0);
        let mut reader = DirectReader::default();
        assert!(reader
            .capture(&b"short"[..], 10, 10, &count, |_, _| panic!(
                "truncated small file retained"
            ))
            .is_err());
        assert_eq!(count.load(Ordering::Relaxed), 5);
        assert!(reader
            .capture(&b"abc"[..], 3, 0, &count, |_, _| panic!(
                "chunk limit ignored"
            ))
            .is_err());
        let result = reader.capture(&b"abc"[..], 3, 1, &count, |_, _| {
            Err(StateError::Conflict("callback".into()))
        });
        assert!(matches!(result, Err(StateError::Conflict(s)) if s == "callback"));
        assert!(reader
            .capture(std::io::empty(), u64::MAX, 1, &count, |_, _| Ok(()))
            .is_err());
    }
}
