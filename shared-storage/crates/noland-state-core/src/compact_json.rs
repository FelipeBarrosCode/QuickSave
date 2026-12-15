// SPDX-License-Identifier: GPL-3.0-only
//! Extracted from No Land cc405b1b, noland-storage/src/metadata.rs
//! (compact_json_hash), with the native fork's capture document byte budget.
//! Keep the digest binary here: only storage wire hashes carry `blake3:`.

use crate::Result;
use serde::Serialize;
use std::io::{self, BufWriter, Write};

pub fn hash<T: Serialize + ?Sized>(
    value: &T,
    max: u64,
    limit_error: &'static str,
) -> Result<(blake3::Hash, u64)> {
    let mut writer = HashWriter {
        hash: blake3::Hasher::new(),
        remaining: max,
        limit_error,
    };
    {
        let mut buffered = BufWriter::with_capacity(max.min(64 * 1024) as usize, &mut writer);
        serde_json::to_writer(&mut buffered, value)?;
        buffered.flush()?;
    }
    Ok((writer.hash.finalize(), max - writer.remaining))
}

pub fn hex<T: Serialize + ?Sized>(
    value: &T,
    max: u64,
    limit_error: &'static str,
) -> Result<String> {
    Ok(hash(value, max, limit_error)?.0.to_hex().to_string())
}

struct HashWriter {
    hash: blake3::Hasher,
    remaining: u64,
    limit_error: &'static str,
}

impl Write for HashWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.remaining = self
            .remaining
            .checked_sub(bytes.len() as u64)
            .ok_or_else(|| io::Error::other(self.limit_error))?;
        self.hash.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
