// SPDX-License-Identifier: GPL-3.0-only
//! Bounded local JSON emission into the platform's durable staging callback.

use anyhow::{Context, Result};
use quicksave_platform::SafeRoot;
use serde::Serialize;
use std::io::{self, BufWriter, Write};

const BUFFER_BYTES: usize = 64 * 1024;

pub(crate) struct JsonEmission {
    pub hash: String,
    pub bytes: u64,
}

pub(crate) fn write_json<T: Serialize>(
    safe: &SafeRoot,
    name: &str,
    value: &T,
    max: u64,
    limit_error: &'static str,
) -> Result<String> {
    Ok(write_json_measured(safe, name, value, max, limit_error)?.hash)
}

pub(crate) fn write_json_measured<T: Serialize>(
    safe: &SafeRoot,
    name: &str,
    value: &T,
    max: u64,
    limit_error: &'static str,
) -> Result<JsonEmission> {
    let mut measurement = None;
    safe.write_new(name, |file| {
        measurement = Some(measure_json(file, value, max, limit_error)?);
        Ok(())
    })?;
    // The measurement is not available to the signer until publication succeeds.
    measurement.context("native sidecar write did not measure emitted bytes")
}

pub(crate) fn measure_json<W: Write, T: Serialize>(
    sink: W,
    value: &T,
    max: u64,
    limit_error: &'static str,
) -> Result<JsonEmission> {
    let mut hash = blake3::Hasher::new();
    let bytes = emit_json(sink, value, max, limit_error, &mut hash)?;
    Ok(JsonEmission {
        hash: hash.finalize().to_hex().to_string(),
        bytes,
    })
}

fn emit_json<W: Write, T: Serialize>(
    sink: W,
    value: &T,
    max: u64,
    limit_error: &'static str,
    hash: &mut blake3::Hasher,
) -> Result<u64> {
    let mut buffer = BufWriter::with_capacity(BUFFER_BYTES, HashWriter { sink, hash });
    let result = (|| {
        // Enforce the limit on each JSON fragment before accepting it, but hash
        // the larger chunks actually written by the buffer.
        let mut budget = BudgetWriter {
            sink: &mut buffer,
            remaining: max,
            limit_error,
        };
        serde_json::to_writer(&mut budget, value)?;
        budget.flush()?;
        Ok(max - budget.remaining)
    })();
    // On failure, leave staging cleanup to SafeRoot, not a best-effort Drop flush.
    let _ = buffer.into_parts();
    result
}

struct BudgetWriter<W> {
    sink: W,
    remaining: u64,
    limit_error: &'static str,
}

impl<W: Write> Write for BudgetWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let len = bytes.len() as u64;
        let remaining = self
            .remaining
            .checked_sub(len)
            .ok_or_else(|| io::Error::other(self.limit_error))?;
        self.sink.write_all(bytes)?;
        self.remaining = remaining;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sink.flush()
    }
}

struct HashWriter<'a, W> {
    sink: W,
    hash: &'a mut blake3::Hasher,
}

impl<W: Write> Write for HashWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.sink.write(bytes)?;
        self.hash.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sink.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const LIMIT_ERROR: &str = "synthetic sidecar exceeds limit";

    #[derive(Default)]
    struct Sink {
        bytes: Vec<u8>,
        writes: usize,
        flushes: usize,
        write_error: bool,
        flush_error: bool,
    }

    impl Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.writes += 1;
            if self.write_error {
                return Err(io::Error::other("synthetic write failure"));
            }
            self.bytes.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            if self.flush_error {
                return Err(io::Error::other("synthetic flush failure"));
            }
            Ok(())
        }
    }

    #[test]
    fn exact_bytes_and_digest_at_limit_with_coalesced_writes() {
        let value = vec![json!({"name": "a\\b\n雪", "count": 123, "ready": true}); 4096];
        let expected = serde_json::to_vec(&value).unwrap();
        assert!(expected.len() > 2 * BUFFER_BYTES);
        let mut sink = Sink::default();
        let mut hash = blake3::Hasher::new();
        let written = emit_json(
            &mut sink,
            &value,
            expected.len() as u64,
            LIMIT_ERROR,
            &mut hash,
        )
        .unwrap();
        assert_eq!(written, expected.len() as u64);
        assert_eq!(sink.bytes, expected);
        assert_eq!(hash.finalize(), blake3::hash(&expected));
        assert!(sink.writes <= expected.len().div_ceil(BUFFER_BYTES) + 1);
        assert_eq!(sink.flushes, 1);
    }

    #[test]
    fn over_budget_discards_buffer_without_draining() {
        let value = json!([1, 2]);
        let mut sink = Sink::default();
        let mut hash = blake3::Hasher::new();
        let error = emit_json(&mut sink, &value, 4, LIMIT_ERROR, &mut hash).unwrap_err();
        assert_eq!(error.to_string(), LIMIT_ERROR);
        assert_eq!((sink.writes, sink.flushes), (0, 0));
    }

    #[test]
    fn final_buffer_write_and_flush_errors_propagate_without_retry() {
        for (write_error, flush_error) in [(true, false), (false, true)] {
            let mut sink = Sink {
                write_error,
                flush_error,
                ..Sink::default()
            };
            let mut hash = blake3::Hasher::new();
            let error = emit_json(&mut sink, &42, 2, LIMIT_ERROR, &mut hash).unwrap_err();
            let expected = if write_error {
                "synthetic write failure"
            } else {
                "synthetic flush failure"
            };
            assert_eq!(
                error.downcast_ref::<io::Error>().unwrap().to_string(),
                expected
            );
            assert_eq!((sink.writes, sink.flushes), (1, usize::from(flush_error)));
        }
    }
}
