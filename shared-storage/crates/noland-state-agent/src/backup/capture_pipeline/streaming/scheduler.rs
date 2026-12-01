use super::*;

#[cfg(test)]
pub(super) use noland_storage::streaming_upload::{
    ready_group_len, upload_event, CHUNK_RECORD_BYTES, MAX_CHUNK_PACK_BYTES,
};
const PARTIAL_BUILDER_MAX_AGE: Duration = Duration::from_secs(1);

/// Admission estimates belong to the in-memory queue, not the frozen plan
/// format. In particular, old File sources must not be statted again on every
/// scheduler poll while upload bytes are exhausted. Workers still validate and
/// authenticate every source before sealing, and sealed bytes must fit this bound.
pub(super) struct QueuedPlan {
    pub plan: Plan,
    pub bytes: u64,
}
impl QueuedPlan {
    pub fn new(plan: Plan) -> Result<Self> {
        let bytes = plan.bytes()?;
        Ok(Self { plan, bytes })
    }
}

/// EOF flushes nonempty trailing builders immediately. During capture, retain
/// the existing one-second maximum age measured from the builder's first chunk.
pub(super) fn partial_builder_due(
    nonempty: bool,
    capture_closed: bool,
    age: Option<Duration>,
) -> bool {
    nonempty && (capture_closed || age.is_some_and(|age| age >= PARTIAL_BUILDER_MAX_AGE))
}

#[derive(Default)]
pub(super) struct WaitTime {
    since: Option<Instant>,
    elapsed_us: u64,
}
impl WaitTime {
    pub fn set(&mut self, waiting: bool) {
        if waiting {
            self.since.get_or_insert_with(Instant::now);
        } else if let Some(since) = self.since.take() {
            self.elapsed_us = self
                .elapsed_us
                .saturating_add(since.elapsed().as_micros() as u64);
        }
    }

    pub fn micros(&self) -> u64 {
        self.elapsed_us.saturating_add(
            self.since
                .map(|since| since.elapsed().as_micros() as u64)
                .unwrap_or(0),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_builder_flushes_at_one_second_or_eof_but_never_when_empty() {
        assert!(!partial_builder_due(true, false, None));
        assert!(!partial_builder_due(true, false, Some(Duration::ZERO)));
        assert!(!partial_builder_due(
            true,
            false,
            Some(Duration::from_secs(1) - Duration::from_nanos(1))
        ));
        assert!(partial_builder_due(
            true,
            false,
            Some(Duration::from_secs(1))
        ));
        assert!(partial_builder_due(
            true,
            false,
            Some(Duration::from_secs(1) + Duration::from_nanos(1))
        ));
        assert!(partial_builder_due(true, true, None));
        assert!(partial_builder_due(true, true, Some(Duration::ZERO)));
        for capture_closed in [false, true] {
            assert!(!partial_builder_due(false, capture_closed, None));
            assert!(!partial_builder_due(
                false,
                capture_closed,
                Some(Duration::from_secs(60))
            ));
        }
    }
}
