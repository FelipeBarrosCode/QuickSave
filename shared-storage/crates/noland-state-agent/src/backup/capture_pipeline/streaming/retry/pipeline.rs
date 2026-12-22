// SPDX-License-Identifier: GPL-3.0-only
//! A bounded rolling-upload consumer. Journal ownership stays on this task;
//! source hashing, joined codecs and admitted provider transfers overlap.
use super::upload::Uploads;
use super::*;

fn partial_flush_due(
    capture_closed: bool,
    first_pack: bool,
    capture_queued: bool,
    age: Option<Duration>,
) -> bool {
    // No Land 143c3a4: drain queued capture before the age-based flush.
    // Preserve QuickSave's fast first pack and immediate EOF flush.
    (capture_closed || first_pack || !capture_queued)
        && scheduler::partial_builder_due(true, capture_closed, age)
}

pub(super) async fn consume(
    runtime: &mut Runtime,
    mut receiver: tokio::sync::mpsc::Receiver<Message>,
    provider: &dyn SharedStorageProvider,
    master: &MasterKey,
    agent: &StateAgent,
    operation: Uuid,
    state: &State,
    prepared: &mut PreparedBackup,
) -> Result<()> {
    let policy = state
        .retry_storage
        .as_ref()
        .ok_or_else(|| bad("missing frozen pack policy"))?;
    let mut uploads = Uploads::new(runtime, provider, policy.pack_target, false)?;
    let limits = Limits::new(
        uploads.limits.slots,
        uploads.limits.bytes,
        policy.pack_target,
    );
    let (slots, bytes) = (limits.slots, limits.bytes);
    runtime.pack_target_admitted = limits.target;
    let codec_limit = runtime
        .live
        .schedule
        .lock()
        .map_err(|_| bad("diagnostic schedule lock"))?
        .codec_limit;
    // The outer producer guard owns the shared pool through bridge shutdown.
    // Recovery and synthetic streams without a producer own their workers here.
    let shared = runtime.live.pool.get().and_then(std::sync::Weak::upgrade);
    let mut codecs = codec::Codecs::new(limits.capacity);
    let capture_worker = if let Some(pool) = &shared {
        codecs.attach(pool.clone());
        capture_work::Worker::shared(pool.clone())
    } else {
        capture_work::Worker::new()?
    };
    let mut blocked: Option<Message> = None;
    let mut closed = false;
    let readers = runtime
        .live
        .schedule
        .lock()
        .map_err(|_| bad("diagnostic schedule lock"))?
        .reader_limit;
    let mut workers_remaining = if shared.is_some() { 1 } else { readers };
    let width = readers + codec_limit;
    let elastic = shared.is_some() && state.elastic && preparation::Budget::automatic_limits();
    let mut builder_started = [None::<Instant>; 2];
    let mut governor = noland_state_core::transfer_clock::UploadClock::new(
        readers,
        limits.capacity,
        if elastic {
            width.min(limits.capacity)
        } else {
            codec_limit
        },
        slots,
    )
    .with_width(width);
    let mut ready = 0;
    let mut target = limits.target;
    let mut refresh = None::<Instant>;
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        // A continuously ready capture channel can otherwise keep this future
        // in one poll across many synchronous durable transactions. Yield at
        // transaction boundaries so the outer progress/replay/cancel drivers
        // get polled even while the producer queue stays full.
        tokio::task::yield_now().await;
        if agent.operations.cancel_requested(operation) {
            return Err(cancellation_error());
        }
        while let Some(pack) = codecs.try_next()? {
            runtime.accept_seal(pack)?;
        }
        let before = runtime.live.counters.admission.current();
        if let Some(pool) = &shared {
            governor.remaining_readers(pool.remaining_readers());
        }
        let [_, lookahead, seal_limit, transfer_limit] = governor.sample_work(
            &runtime.live.counters.admission,
            Instant::now(),
            closed,
            !receiver.is_empty(),
            codecs.len(),
            uploads.len(),
            ready,
            usize::from(runtime.pending_bytes != 0),
        );
        if before != runtime.live.counters.admission.current() {
            if let Some(pool) = &shared {
                pool.changed();
            }
            if elastic {
                runtime.update_diagnostics(|s| s.codec_limit = seal_limit)?;
            }
        }
        uploads.transfer_limit = transfer_limit;
        let inventory = uploads.enqueue(
            runtime,
            !closed || runtime.pending_bytes > 0 || codecs.len() > 0,
        )?;
        let upload_waiting = inventory.waiting;
        ready = inventory.count.saturating_sub(uploads.len());
        let first_pack = inventory.no_uploads && inventory.count == 0 && codecs.len() == 0;
        let capture_queued = blocked.is_some() || !receiver.is_empty();
        // Only newly assembled packs can shrink. Frozen plans and retry
        // receipts retain their original identities and admitted bounds.
        if refresh.is_none_or(|at| at.elapsed() >= Duration::from_secs(1)) {
            let feedback = provider.upload_feedback();
            governor.provider_capacity(feedback.map_or(slots, |p| p.slots));
            target = feedback.map_or(limits.target, |p| p.provider_pack_target(limits.target, provider.capabilities()));
            runtime.pack_target_admitted = target;
            refresh = Some(Instant::now());
        }
        let targets = [
            if first_pack {
                FIRST_PACK_BYTES.min(target)
            } else {
                target
            },
            (16 << 20).min(limits.target),
        ];
        let incoming = match &blocked {
            Some(Message::Chunk {
                index,
                chunk,
                payload,
                ..
            }) if !payload.is_empty() && runtime.needs_payload(chunk)? => {
                let (job, identity) = state
                    .jobs
                    .get(*index)
                    .ok_or_else(|| bad("capture outside frozen scope"))?;
                let small = noland_cas::is_small_file(identity.size)
                    && matches!(
                        job.association.semantic_role,
                        SemanticRole::UserState | SemanticRole::Secret
                    );
                Some((chunk, small))
            }
            _ => None,
        };
        let (disk_waiting, blocked_needs_seal) = if let Some((chunk, small)) = incoming {
            let lane = runtime.builder_bytes(small);
            (
                !runtime.capture_fits_in_lane(chunk, small)?,
                lane > PACK_HEADER_BYTES
                    && lane.saturating_add(chunk.size + CHUNK_RECORD_BYTES)
                        > targets[usize::from(small)],
            )
        } else {
            (false, false)
        };
        let reserved_count = inventory.count + codecs.len();
        // Sealed inventory includes the ready and uploading packs, exactly
        // once each. Sealing plans use their uncompressed upper bound.
        let work_room = runtime
            .owner
            .lock()
            .map_err(|_| bad("owner lock"))?
            .work_available()?;
        let mut selected = None;
        let mut denied_disk = false;
        let mut denied_pack = false;
        for small in [false, true] {
            let kind = usize::from(small);
            let bound = runtime.builder_bytes(small);
            if bound == PACK_HEADER_BYTES
                || !(disk_waiting
                    || (blocked_needs_seal && incoming.is_some_and(|(_, lane)| lane == small))
                    || bound >= targets[kind]
                    || partial_flush_due(
                        closed,
                        first_pack,
                        capture_queued,
                        builder_started[kind].map(|t| t.elapsed()),
                    ))
            {
                continue;
            }
            if files::allocation(bound)? > work_room {
                denied_disk = true;
                continue;
            }
            if reserved_count >= lookahead
                || codecs.len() >= seal_limit
                || inventory.bytes + codecs.bytes() + bound > limits.bytes
                || !codecs.has_slot()
            {
                denied_pack = true;
                continue;
            }
            selected = Some((small, bound));
            break;
        }
        runtime.update_diagnostics(|s| {
            s.inflight_uploads = uploads.len();
            s.active_upload_bytes = uploads.bytes();
            s.upload_limit = slots;
            s.upload_byte_limit = bytes;
            s.queued_messages = receiver.len() + usize::from(blocked.is_some());
            s.waiting_on = if upload_waiting {
                Some("upload_capacity")
            } else if codecs.len() > 0 {
                Some("compression")
            } else if closed {
                Some("provider_completion")
            } else {
                Some("capture")
            };
            s.resource_waiting = upload_waiting;
        })?;
        if let Some((small, bound)) = selected {
            let plan = runtime.freeze_builder(bound, Some(small))?;
            codecs.submit(runtime, plan, master)?;
            builder_started[usize::from(small)] = None;
            continue;
        }
        if reserved_count == 0 && (disk_waiting || denied_disk || denied_pack) {
            return Err(bad("aggregate payload plus seal admission exhausted"));
        }
        let can_accept = blocked.is_some() && !blocked_needs_seal && !disk_waiting;
        let small_save = incoming.is_some_and(|(_, small)| small);
        runtime.update_diagnostics(|s| {
            if disk_waiting || denied_disk {
                s.waiting_on = Some("retained_disk");
                s.resource_waiting = true;
            } else if denied_pack {
                s.waiting_on = Some("pack_capacity");
                s.resource_waiting = true;
            } else if can_accept && !upload_waiting {
                s.waiting_on = None;
                s.resource_waiting = false;
            }
        })?;
        if can_accept {
            match blocked.take().unwrap() {
                Message::Chunk {
                    index,
                    ordinal,
                    chunk,
                    payload,
                    reply,
                } => {
                    if !payload.is_empty()
                        && runtime.needs_payload(&chunk)?
                        && chunk.size + CHUNK_RECORD_BYTES + PACK_HEADER_BYTES > limits.pack_max
                    {
                        return Err(bad("chunk exceeds current pack/transfer admission"));
                    }
                    let before = runtime.builder_bytes(small_save);
                    let result = async {
                        let hash = chunk.hash.clone();
                        if let Some(work) =
                            runtime.prepare_capture(index, ordinal, chunk, payload, small_save)?
                        {
                            let mut pending = capture_worker.submit(work)?;
                            let mut finished = Vec::new();
                            let captured = loop {
                                tokio::select! {
                                    result = pending.finish() => break result?,
                                    result = uploads.pump(), if !uploads.is_empty() => {
                                        finished.push(result?);
                                    },
                                    _ = tick.tick() => {
                                        if agent.operations.cancel_requested(operation) {
                                            return Err(cancellation_error());
                                        }
                                    },
                                }
                            };
                            runtime.accept_capture(hash, small_save, captured);
                            for completion in finished {
                                uploads.settle(runtime, completion)?;
                            }
                        }
                        Ok(())
                    }
                    .await;
                    if let Err(error) = result {
                        let _ = reply.send(Err(bad("capture journal rejected")));
                        return Err(error);
                    }
                    if before == PACK_HEADER_BYTES
                        && runtime.builder_bytes(small_save) > PACK_HEADER_BYTES
                    {
                        builder_started[usize::from(small_save)] = Some(Instant::now());
                    }
                    if !uploads.is_empty() {
                        runtime.chunks_during_upload += 1;
                    }
                    // Durable prefix acknowledgement does not wait for a codec
                    // or provider. Each admitted reader has at most one queued chunk.
                    let _ = reply.send(Ok(()));
                }
                Message::Complete {
                    index,
                    result,
                    reply,
                } => {
                    runtime.validate_file(index, &result.manifest_file)?;
                    let (_, identity) = &state.jobs[index];
                    crate::native_capture::record_file(
                        agent,
                        operation,
                        &result.manifest_file,
                        identity.native_stamp.as_ref(),
                        result.consistency == ConsistencyKind::Snapshot
                            && result.file_state.trust == FileStateTrust::Trusted,
                    )?;
                    {
                        let mut o = runtime.owner.lock().map_err(|_| bad("owner lock"))?;
                        let receipt = serde_json::to_vec(&result)?;
                        // A JSON string needs at most six bytes per input byte;
                        // map punctuation and the ordinal fit within 64 bytes.
                        let growth = (receipt.len() as u64).saturating_mul(6).saturating_add(64);
                        if o.checkpoint.completed.insert(index, receipt).is_some() {
                            return Err(bad("duplicate file completion"));
                        }
                        o.save_progress(growth)?;
                    }
                    apply_result(prepared, result);
                    let _ = reply.send(Ok(()));
                }
                Message::Finished(result) => {
                    result?;
                    workers_remaining = workers_remaining
                        .checked_sub(1)
                        .ok_or_else(|| bad("unexpected reader completion"))?;
                    closed = workers_remaining == 0;
                }
            }
            // Evaluate a newly full builder or EOF immediately, even if no
            // producer or upload is ready to wake the next select.
            continue;
        }
        if closed && runtime.pending_bytes == 0 && reserved_count == 0 && uploads.is_empty() {
            return Ok(());
        }
        // Poll network completions even when source messages are continuously
        // ready. A slow first pack cannot hold the remaining slots as a wave.
        tokio::select! {
            biased;
            result = uploads.next(runtime, || agent.operations.cancel_requested(operation)), if !uploads.is_empty() => result?,
            result = codecs.next(), if codecs.len() != 0 => {
                if agent.operations.cancel_requested(operation) {
                    return Err(cancellation_error());
                }
                runtime.accept_seal(result?)?;
            }
            message = receiver.recv(), if !closed && blocked.is_none() => {
                blocked = Some(message.ok_or_else(|| bad("capture worker stopped without completion"))?);
            }
            _ = tokio::time::sleep_until(governor.deadline().into()) => {},
        }
    }
}

#[cfg(test)]
#[test]
fn timed_partial_flush_drains_capture_except_for_first_pack_and_eof() {
    let aged = Some(Duration::from_secs(1));
    assert!(!partial_flush_due(false, false, true, aged));
    assert!(partial_flush_due(false, false, false, aged));
    assert!(partial_flush_due(false, true, true, aged));
    assert!(!partial_flush_due(false, true, true, Some(Duration::ZERO)));
    assert!(partial_flush_due(true, false, true, None));
}

/// Drain old local prefixes before exposing them to replay readers. Frozen
/// sealed packs enter the same rolling/group window as fresh capture; remaining
/// unsealed inputs can compress concurrently without pinning another plan.
pub(super) async fn drain(
    runtime: &mut Runtime,
    provider: &dyn SharedStorageProvider,
    master: &MasterKey,
    target: u64,
    cancelled: impl Fn() -> bool,
) -> Result<()> {
    if cancelled() {
        return Err(cancellation_error());
    }
    runtime.transition_and_release(None)?;
    runtime.release_uploaded_ciphertext(None)?;
    let stale = runtime
        .owner
        .lock()
        .map_err(|_| bad("owner lock"))?
        .checkpoint
        .inventory
        .iter()
        .filter_map(|(&id, artifact)| {
            (artifact.kind == files::TRANSFER_COPY && !artifact.retired).then_some(id)
        })
        .collect::<Vec<_>>();
    for id in stale {
        if cancelled() {
            return Err(cancellation_error());
        }
        runtime.release_transfer(id)?;
    }
    let mut uploads = Uploads::new(runtime, provider, target, true)?;
    let (slots, bytes, max, capacity) = (
        uploads.limits.slots,
        uploads.limits.bytes,
        uploads.limits.pack_max,
        uploads.limits.capacity,
    );
    let codec_limit = runtime
        .live
        .schedule
        .lock()
        .map_err(|_| bad("diagnostic schedule lock"))?
        .codec_limit;
    let mut codecs = codec::Codecs::new(codec_limit.min(capacity));
    let mut governor =
        noland_state_core::transfer_clock::UploadClock::new(0, capacity, codec_limit, slots);
    let mut waiting = false;
    loop {
        if cancelled() {
            return Err(cancellation_error());
        }
        while let Some(pack) = codecs.try_next()? {
            runtime.accept_seal(pack)?;
        }
        let [_, lookahead, seal_limit, transfer_limit] = governor.sample(
            &runtime.live.counters.admission,
            Instant::now(),
            true,
            false,
            codecs.len(),
            uploads.len(),
            usize::from(waiting),
        );
        uploads.transfer_limit = transfer_limit;
        let inventory =
            uploads.enqueue(runtime, runtime.pending_bytes != 0 || codecs.len() != 0)?;
        waiting = inventory.waiting;
        if inventory.count == 0
            && codecs.len() == 0
            && runtime.pending_bytes == 0
            && uploads.is_empty()
        {
            break;
        }
        runtime.update_diagnostics(|s| {
            s.inflight_uploads = uploads.len();
            s.active_upload_bytes = uploads.bytes();
            s.upload_limit = slots;
            s.upload_byte_limit = bytes;
            s.waiting_on = if inventory.waiting {
                Some("upload_capacity")
            } else if codecs.len() != 0 {
                Some("compression")
            } else {
                Some("retry_recovery")
            };
            s.resource_waiting = inventory.waiting;
        })?;
        if runtime.pending_bytes != 0
            && codecs.has_slot()
            && codecs.len() < seal_limit
            && inventory.count + codecs.len() < lookahead
        {
            let remaining = bytes
                .saturating_sub(inventory.bytes + codecs.bytes())
                .min(max);
            let disk = runtime
                .owner
                .lock()
                .map_err(|_| bad("owner lock"))?
                .work_available()?;
            if let Some(bound) = runtime.recovery_pack_bytes(remaining, disk)? {
                let plan = runtime.freeze_seal(bound)?;
                codecs.submit(runtime, plan, master)?;
                continue;
            }
            if uploads.is_empty() && codecs.len() == 0 {
                return Err(bad(
                    "recovered payload cannot fit current seal/transfer admission",
                ));
            }
        }
        tokio::select! {
            biased;
            result = uploads.next(runtime, &cancelled), if !uploads.is_empty() => result?,
            result = codecs.next(), if codecs.len() != 0 => {
                if cancelled() { return Err(cancellation_error()); }
                runtime.accept_seal(result?)?;
            }
            _ = tokio::time::sleep_until(governor.deadline().into()) => {},
        }
    }
    runtime
        .owner
        .lock()
        .map_err(|_| bad("owner lock"))?
        .transfer_headroom = 0;
    runtime.update_diagnostics(|s| {
        s.active_upload_bytes = 0;
        s.inflight_uploads = 0;
    })
}
