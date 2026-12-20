// SPDX-License-Identifier: GPL-3.0-only
//! Capture-range ordering, ready-pack admission and upload for V3 streaming backups.
// Moved from the active No Land state-agent streaming scheduler and capture
// pipeline, derived from e81238a7536aae201540956ce76981364fd36595. Original
// notices preserved.

use std::collections::{HashMap, VecDeque};
use std::future::{poll_fn, Future};
use std::sync::Mutex;
use std::task::Poll;
use std::time::Instant;

use noland_pack::BuiltPack;
use noland_state_core::{constants, Result, StateError};

use crate::{PackUploadSession, RollingUploadWindow, SharedStorageProvider, TransferTuning};

pub const PACK_HEADER_BYTES: u64 = 24;
pub const CHUNK_RECORD_BYTES: u64 = 52;
pub const MAX_CHUNK_PACK_BYTES: u64 =
    PACK_HEADER_BYTES + constants::FASTCDC_MAX + CHUNK_RECORD_BYTES;
const SMALL_GROUP_BYTES: u64 = 64 * 1024 * 1024;
pub const CAPTURE_SEGMENT_BYTES: u64 = 32 * 1024 * 1024;

/// Partition frozen ordinals without renumbering. A large file is its own
/// range, so capture workers can start on other files before it reaches EOF.
pub fn capture_ranges(
    sizes: impl IntoIterator<Item = u64>,
    max_files: usize,
) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut start = 0;
    let mut end = 0;
    let mut bytes = 0u64;
    let max_files = max_files.max(1);
    for size in sizes {
        if end > start
            && (end - start >= max_files || bytes.saturating_add(size) > CAPTURE_SEGMENT_BYTES)
        {
            ranges.push((start, end));
            start = end;
            bytes = 0;
        }
        bytes = bytes.saturating_add(size);
        end += 1;
    }
    if end > start {
        ranges.push((start, end));
    }
    ranges
}

pub fn upload_slots(tuning: &TransferTuning) -> usize {
    tuning
        .max_parallel_uploads
        .min(tuning.max_bulk_files)
        .clamp(1, 32)
}

/// Reorder only claims, never frozen ranges, file indices or receipt names.
/// With multiple readers, one takes long ranges and the others take short ones.
pub struct CaptureQueue {
    ranges: Mutex<VecDeque<usize>>,
}

impl CaptureQueue {
    pub fn new<R>(ranges: impl IntoIterator<Item = R>, small_file_bytes: u64) -> Self
    where
        R: IntoIterator<Item = u64>,
    {
        let mut ordered = ranges
            .into_iter()
            .enumerate()
            .map(|(index, sizes)| {
                let (multi_segment, cost) =
                    sizes
                        .into_iter()
                        .fold((false, 0u64), |(long, cost), bytes| {
                            // Empty sources still cost at least one filesystem work unit.
                            (
                                long || bytes > CAPTURE_SEGMENT_BYTES,
                                cost.saturating_add(bytes.div_ceil(small_file_bytes.max(1)).max(1)),
                            )
                        });
                (multi_segment, cost, index)
            })
            .collect::<Vec<_>>();
        ordered.sort_unstable();
        Self {
            ranges: Mutex::new(ordered.into_iter().map(|(_, _, index)| index).collect()),
        }
    }

    pub fn claim(&self, longest: bool) -> Option<usize> {
        let mut ranges = self.ranges.lock().unwrap_or_else(|e| e.into_inner());
        if longest {
            ranges.pop_back()
        } else {
            ranges.pop_front()
        }
    }
}

/// A target is not a reservation: an indivisible maximum-size chunk can exceed
/// it. Keep that worst-case next codec input available even for small targets.
pub struct Limits {
    pub slots: usize,
    pub capacity: usize,
    pub bytes: u64,
    pub pack_max: u64,
    pub target: u64,
    pub lookahead_bytes: u64,
}
impl Limits {
    pub fn new(slots: usize, bytes: u64, requested: u64) -> Self {
        let pack_max = constants::PACK_MAX.min(bytes);
        let target = requested
            .min(pack_max)
            .min((bytes / (slots as u64 + 1)).max(1));
        // Below two maximum chunks, overlap cannot be guaranteed. Do not hold
        // an impossible headroom reservation and deadlock an otherwise valid
        // small transfer. Frozen packs larger than this new target also retain
        // their identity and can drain alone.
        let lookahead_bytes = if bytes >= MAX_CHUNK_PACK_BYTES.saturating_mul(2) {
            target.max(MAX_CHUNK_PACK_BYTES)
        } else {
            0
        };
        Self {
            slots,
            capacity: slots.saturating_mul(2),
            bytes,
            pack_max,
            target,
            lookahead_bytes,
        }
    }

    pub fn can_upload<T>(
        &self,
        uploads: &RollingUploadWindow<'_, T>,
        count: usize,
        bytes: u64,
        prepare_more: bool,
    ) -> bool {
        uploads.can_push_count(count, bytes)
            && (!prepare_more
                || uploads.bytes().saturating_add(bytes)
                    <= self.bytes.saturating_sub(self.lookahead_bytes)
                || (uploads.is_empty() && count == 1))
    }

    pub fn group_limit(&self, provider: &dyn SharedStorageProvider) -> usize {
        if provider.supports_parallel_upload_groups() {
            (self.slots / 2).clamp(1, 8)
        } else {
            1
        }
    }
}

pub struct Ready {
    pub index: usize,
    pub pack: BuiltPack,
    pub since: Instant,
}
impl Ready {
    pub fn new(index: usize, pack: BuiltPack) -> Self {
        Self {
            index,
            pack,
            since: Instant::now(),
        }
    }
}

/// Inspect only the local ready prefix. Never await a codec to fill a group.
pub fn ready_group_len<T>(
    ready: &VecDeque<Ready>,
    uploads: &RollingUploadWindow<'_, T>,
    limits: &Limits,
    group_limit: usize,
    prepare_more: bool,
) -> usize {
    ready_group_sizes(
        ready.iter().take(group_limit).map(|item| item.pack.bytes),
        uploads,
        limits,
        prepare_more,
    )
}

pub fn ready_group_sizes<T>(
    sizes: impl Iterator<Item = u64>,
    uploads: &RollingUploadWindow<'_, T>,
    limits: &Limits,
    prepare_more: bool,
) -> usize {
    let mut count = 0;
    let mut bytes = 0u64;
    for size in sizes {
        let total = bytes.saturating_add(size);
        if (count > 0 && total > SMALL_GROUP_BYTES)
            || !limits.can_upload(uploads, count + 1, total, prepare_more)
        {
            break;
        }
        count += 1;
        bytes = total;
        if bytes >= SMALL_GROUP_BYTES {
            break;
        }
    }
    count
}

// No Land backup/capture_pipeline/streaming/scheduler.rs; shared by native callers.
fn prioritize_ready<T>(
    ready: &mut VecDeque<Ready>,
    uploads: &RollingUploadWindow<'_, T>,
    limits: &Limits,
    prepare_more: bool,
) {
    if ready.len() < 2 || uploads.len() >= limits.slots {
        return;
    }
    if !prepare_more && ready.len() > limits.slots - uploads.len() {
        ready
            .make_contiguous()
            .sort_by_key(|item| std::cmp::Reverse(item.pack.bytes));
    } else if ready[0].since.elapsed() >= std::time::Duration::from_secs(1) {
        return;
    }
    if let Some(index) = ready
        .iter()
        .position(|item| limits.can_upload(uploads, 1, item.pack.bytes, prepare_more))
    {
        if index != 0 {
            ready.make_contiguous()[..=index].rotate_right(1);
        }
    }
}

#[derive(Debug)]
pub struct AdmittedGroup {
    pub count: usize,
    pub ready_wait_us: u64,
    pub max_ready_wait_us: u64,
}

/// Move a ready prefix and its exact reservations into one tracked upload.
/// Callers supply durably sealed packs and must stop the stage on an error;
/// this only consumes in-memory state, never the retry receipts or ciphertext.
pub fn enqueue_ready_group<'a>(
    ready: &mut VecDeque<Ready>,
    reserved: &mut HashMap<usize, u64>,
    uploads: &mut RollingUploadWindow<'a, Vec<(usize, BuiltPack)>>,
    limits: &Limits,
    group_limit: usize,
    prepare_more: bool,
    session: &'a PackUploadSession<'_>,
) -> Result<Option<AdmittedGroup>> {
    prioritize_ready(ready, uploads, limits, prepare_more);
    let count = ready_group_len(ready, uploads, limits, group_limit, prepare_more);
    if count == 0 {
        return Ok(None);
    }
    let mut packs = Vec::with_capacity(count);
    let mut bytes = 0u64;
    let mut ready_wait_us = 0u64;
    let mut max_ready_wait_us = 0u64;
    for item in ready.drain(..count) {
        let wait = item.since.elapsed().as_micros() as u64;
        ready_wait_us = ready_wait_us.saturating_add(wait);
        max_ready_wait_us = max_ready_wait_us.max(wait);
        let owned = reserved
            .remove(&item.index)
            .ok_or_else(|| StateError::Integrity("missing ready pack reservation".into()))?;
        if owned != item.pack.bytes {
            return Err(StateError::Integrity(
                "ready pack reservation mismatch".into(),
            ));
        }
        bytes += item.pack.bytes;
        packs.push((item.index, item.pack));
    }
    uploads.push_tracked(count, bytes, |reservation| async move {
        let files = packs
            .iter()
            .map(|(_, pack)| (pack.pack_id.clone(), pack.path.clone()))
            .collect::<Vec<_>>();
        session.upload_reserved(&files, reservation).await?;
        Ok(packs)
    })?;
    Ok(Some(AdmittedGroup {
        count,
        ready_wait_us,
        max_ready_wait_us,
    }))
}

/// Sealing/ready packs and rolling uploads share one logical reservation.
/// Transfer ownership, rather than keeping a second map charged until a whole
/// group exits: durable member receipts immediately reduce uploads.bytes().
pub fn reservation_snapshot<T>(
    local: &HashMap<usize, u64>,
    uploads: &RollingUploadWindow<'_, T>,
) -> (usize, u64) {
    let (count, bytes) = uploads.usage();
    (
        local.len() + count,
        local.values().copied().sum::<u64>().saturating_add(bytes),
    )
}

pub enum UploadEvent<T> {
    Completed(Result<T>),
    CapacityReleased,
}

/// A partial group receipt need not finish the group's child. Surface its
/// reservation change to the scheduler in the same poll, without a timer or a
/// detached task, while the window retains the child's last process slot.
pub async fn upload_event<T>(uploads: &mut RollingUploadWindow<'_, T>) -> UploadEvent<T> {
    let before = uploads.usage();
    poll_fn(|cx| {
        let result = {
            let mut next = std::pin::pin!(uploads.next());
            next.as_mut().poll(cx)
        };
        match result {
            Poll::Ready(Some(result)) => Poll::Ready(UploadEvent::Completed(result)),
            Poll::Ready(None) => Poll::Ready(UploadEvent::Completed(Err(StateError::Integrity(
                "empty streaming upload window".into(),
            )))),
            Poll::Pending if before != uploads.usage() => {
                Poll::Ready(UploadEvent::CapacityReleased)
            }
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use super::*;
    use crate::LocalStorage;
    use noland_crypto::MasterKey;
    use noland_pack::{extract_chunk, pack_chunks};
    use noland_state_core::{pack_key, OperationRecord};
    use noland_state_db::StateDb;
    use std::path::PathBuf;
    use uuid::Uuid;

    struct TestRoot(PathBuf);

    #[test]
    fn blocked_head_allows_a_fitting_pack_then_tail_prioritizes_large_packs() {
        let limits = Limits::new(2, 100 << 20, 20 << 20);
        let mut uploads = RollingUploadWindow::<()>::new(2, 100 << 20);
        uploads.push(70 << 20, std::future::pending()).unwrap();
        let mut ready = VecDeque::from([18_u64, 4, 8].map(|size| {
            Ready::new(
                size as usize,
                BuiltPack {
                    pack_id: size.to_string(),
                    path: Default::default(),
                    bytes: size << 20,
                    entries: Vec::new(),
                    checksum: String::new(),
                },
            )
        }));
        prioritize_ready(&mut ready, &uploads, &limits, true);
        assert_eq!(ready[0].index, 4);
        prioritize_ready(&mut ready, &uploads, &limits, false);
        assert_eq!(
            ready.iter().map(|r| r.index).collect::<Vec<_>>(),
            [18, 8, 4]
        );
    }

    impl TestRoot {
        fn new() -> Self {
            let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
            let root = base.join(format!("noland-streaming-upload-{}", Uuid::new_v4()));
            crate::native_fs::create_private_directory(&root).unwrap();
            Self(root)
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn capture_ranges_bound_bytes_and_file_count_independently() {
        assert_eq!(
            capture_ranges(
                [
                    CAPTURE_SEGMENT_BYTES,
                    1,
                    0,
                    CAPTURE_SEGMENT_BYTES + 1,
                    2,
                    3,
                    4
                ],
                2
            ),
            [(0, 1), (1, 3), (3, 4), (4, 6), (6, 7)]
        );
        assert!(capture_ranges([], 2).is_empty());
    }

    #[test]
    fn capture_ranges_give_large_and_small_files_a_lane_without_renumbering() {
        let ranges: [&[u64]; 4] = [
            &[CAPTURE_SEGMENT_BYTES + 1],
            &[0, 0],
            &[1],
            &[2 * CAPTURE_SEGMENT_BYTES],
        ];
        let queue = CaptureQueue::new(ranges.map(|range| range.iter().copied()), 256 * 1024);
        assert_eq!(queue.claim(true), Some(3));
        assert_eq!(queue.claim(false), Some(2));
        assert_eq!(queue.claim(false), Some(1));
        assert_eq!(queue.claim(true), Some(0));
        assert_eq!(queue.claim(false), None);
    }

    #[tokio::test]
    async fn ready_group_transfers_two_real_packs_and_journals_each_member() {
        let root = TestRoot::new();
        let provider = LocalStorage::new(root.0.join("repository"));
        let db = StateDb::open_in_memory().unwrap();
        let operation = Uuid::new_v4();
        let now = chrono::Utc::now();
        db.upsert_operation(&OperationRecord {
            operation_id: operation,
            kind: "backup".into(),
            app_id: None,
            state: "UPLOADING".into(),
            created_at: now,
            updated_at: now,
            last_error: None,
            detail_json: serde_json::json!({}),
        })
        .unwrap();
        let master = MasterKey::generate();
        let payloads = [b"first pack".as_slice(), b"second pack".as_slice()];
        let mut ready = VecDeque::new();
        for (index, payload) in payloads.into_iter().enumerate() {
            let hash = format!("blake3:{}", blake3::hash(payload).to_hex());
            let pack = pack_chunks(
                &root.0.join("local-packs"),
                &master,
                [(hash, payload.to_vec())],
                |_| false,
            )
            .unwrap()
            .pop()
            .unwrap();
            ready.push_back(Ready::new(index, pack));
        }
        let mut reserved: HashMap<_, _> = ready
            .iter()
            .map(|item| (item.index, item.pack.bytes))
            .collect();
        let bytes = reserved.values().sum();
        let limits = Limits::new(2, bytes, constants::PACK_TARGET);
        let session = PackUploadSession::new(&provider, Some(&db), Some(operation));
        let mut uploads = RollingUploadWindow::new(limits.slots, limits.bytes);
        let admitted = enqueue_ready_group(
            &mut ready,
            &mut reserved,
            &mut uploads,
            &limits,
            2,
            false,
            &session,
        )
        .unwrap()
        .unwrap();
        assert_eq!(admitted.count, 2);
        assert!(admitted.ready_wait_us >= admitted.max_ready_wait_us);
        assert!(ready.is_empty() && reserved.is_empty());
        assert_eq!(reservation_snapshot(&reserved, &uploads), (2, bytes));
        assert!(!provider.root.exists(), "enqueue must not poll the upload");

        let uploaded = loop {
            match upload_event(&mut uploads).await {
                UploadEvent::CapacityReleased => continue,
                UploadEvent::Completed(result) => break result.unwrap(),
            }
        };
        assert_eq!(reservation_snapshot(&reserved, &uploads), (0, 0));
        assert_eq!(uploaded.len(), 2);
        for ((index, pack), (expected_index, payload)) in
            uploaded.into_iter().zip(payloads.into_iter().enumerate())
        {
            assert_eq!(index, expected_index);
            let key = pack_key(&pack.pack_id);
            assert!(db.sync_journal_completed(operation, &key).unwrap());
            let remote = provider.root.join(key);
            assert_eq!(
                std::fs::read(&remote).unwrap(),
                std::fs::read(&pack.path).unwrap()
            );
            assert_eq!(
                extract_chunk(&remote, &pack.entries[0], &master)
                    .unwrap()
                    .as_slice(),
                payload
            );
        }
    }

    #[test]
    fn reservation_mismatch_does_not_enqueue_a_partial_group() {
        let provider = LocalStorage::new(PathBuf::new()); // Never polled.
        let session = PackUploadSession::new(&provider, None, None);
        let limits = Limits::new(2, 10, constants::PACK_TARGET);
        let mut uploads = RollingUploadWindow::new(limits.slots, limits.bytes);
        let mut ready = VecDeque::from([0, 1].map(|index| {
            Ready::new(
                index,
                BuiltPack {
                    pack_id: index.to_string(),
                    path: PathBuf::new(),
                    bytes: 5,
                    entries: Vec::new(),
                    checksum: String::new(),
                },
            )
        }));
        let mut reserved = HashMap::from([(0, 5), (1, 4)]);
        let error = enqueue_ready_group(
            &mut ready,
            &mut reserved,
            &mut uploads,
            &limits,
            2,
            false,
            &session,
        )
        .unwrap_err();
        assert!(matches!(error, StateError::Integrity(_)));
        assert!(uploads.is_empty());
    }
}
