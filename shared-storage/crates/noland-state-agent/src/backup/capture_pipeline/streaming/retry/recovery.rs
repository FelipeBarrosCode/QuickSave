// SPDX-License-Identifier: GPL-3.0-only
//! Reopen only a settled checkpoint or an exact device-authorized syscall intent.
use super::*;
use files::{Artifact, FrameIntent, FrameMutation, JournalFile, Owner, ReleaseReason};
use std::io::{Read, Seek, SeekFrom};

pub(super) struct Opened {
    pub journal: rs::Journal,
    pub io: JournalFile,
    pub leases: BTreeMap<Uuid, rs::DiskLease>,
    pub local_by_hash: BTreeMap<String, rs::LocalSlice>,
    pub aliases: LocalAliases,
}

struct NativeInventory {
    leases: BTreeMap<Uuid, rs::DiskLease>,
    absent_creates: Vec<Uuid>,
}

fn check_name(id: Uuid, journal: Uuid, a: &Artifact) -> Result<()> {
    let valid = match a.kind {
        0 | 1 | 3 | files::TRANSFER_COPY => {
            (a.kind == 0) == (id == journal) && a.name == format!("{id}.data")
        }
        2 if a.identity.is_none() => id != journal && a.name == format!("pending-pack-{id}"),
        2 => {
            id != journal
                && a.name.strip_suffix(".pack").is_some_and(|name| {
                    Uuid::parse_str(name)
                        .is_ok_and(|uuid| !uuid.is_nil() && uuid.to_string() == name)
                })
        }
        _ => false,
    };
    if !valid || id.is_nil() || (a.identity.is_none() && a.sealed_proof.is_some()) {
        return Err(bad("noncanonical retry artifact identity or name"));
    }
    Ok(())
}

fn inspect(o: &Owner, budget: &rs::DiskBudget) -> Result<NativeInventory> {
    let cp = &o.checkpoint;
    if cp.releases.len() > cp.inventory.len() || cp.journal == cp.metadata || cp.journal.is_nil() {
        return Err(bad("invalid native retry inventory bounds"));
    }
    if let Some(frame) = &cp.pending_frame {
        frame.validate(cp)?;
        let bound = files::allocation(frame.end()?)?;
        if !cp.inventory.get(&cp.journal).is_some_and(|journal| {
            journal.identity.is_some() && !journal.retired && journal.bound >= bound
        }) {
            return Err(bad("append intent lacks its native journal reservation"));
        }
    }
    if cp.tip.is_none()
        && (!cp.tails.is_empty()
            || !cp.completed.is_empty()
            || !cp.uploads.is_empty()
            || !cp.sealed.is_empty()
            || !cp.releases.is_empty()
            || cp.inventory.keys().any(|id| *id != cp.journal))
    {
        return Err(bad("uninitialized journal has active retry state"));
    }
    let mut expected = BTreeSet::new();
    for (&id, artifact) in &cp.inventory {
        check_name(id, cp.journal, artifact)?;
        if !artifact.retired && !expected.insert(artifact.name.as_str()) {
            return Err(bad("duplicate native artifact name"));
        }
    }
    for (&id, release) in &cp.releases {
        o.validate_release(id, release)?;
    }
    let names = o.root.names()?.into_iter().collect::<BTreeSet<_>>();
    if names
        .iter()
        .any(|name| name != ".cas.lock" && !expected.contains(name.as_str()))
        || cp
            .inventory
            .values()
            .any(|a| a.retired && names.contains(&a.name))
    {
        return Err(bad("unknown retained artifact; native recovery required"));
    }
    let mut leases = BTreeMap::new();
    let mut absent_creates = Vec::new();
    for (&id, artifact) in &cp.inventory {
        let present = names.contains(&artifact.name);
        let release = cp.releases.get(&id);
        let (reserved, observed) = if artifact.retired {
            // Reserve zero to preserve the core's no-ID-reuse ceiling.
            (0, 0)
        } else if !present {
            files::require_absent(&o.root, &artifact.name)?;
            if artifact.identity.is_none() {
                if cp.sealed.contains_key(&id) || cp.uploads.iter().any(|upload| upload.plan == id)
                {
                    return Err(bad("absent reservation still owns a pack"));
                }
                absent_creates.push(id);
            } else if release.is_none() {
                return Err(bad("owned retry object disappeared without release intent"));
            }
            (artifact.bound, 0)
        } else {
            if matches!(artifact.kind, 3 | files::TRANSFER_COPY)
                && artifact.sealed_proof.is_none()
                && release.is_none()
            {
                return Err(bad(
                    "interrupted unsealed cache/transfer copy requires native recovery",
                ));
            }
            let mut held = Held::open(o.root.clone(), artifact)?;
            if let Some(release) = release {
                o.verify_release_file(id, release, &mut held)?;
            }
            let observed = held.allocated()?;
            if artifact.kind != 3 && observed > artifact.bound {
                return Err(bad(
                    "non-cache allocation exceeds native reservation; recovery required",
                ));
            }
            (artifact.bound.max(observed), observed)
        };
        let mut lease = budget.reserve(id, artifact.kind()?, reserved)?;
        lease.reconcile(observed)?;
        leases.insert(id, lease);
    }
    Ok(NativeInventory {
        leases,
        absent_creates,
    })
}

/// Compare the entire authenticated native tail map to the decoded core journal.
/// The only permitted overlay is the single capture named by the append intent.
fn check_tails(
    o: &Owner,
    journal: &rs::Journal,
    candidate: Option<&FrameIntent>,
) -> Result<(
    BTreeMap<String, rs::LocalSlice>,
    BTreeSet<Uuid>,
    LocalAliases,
)> {
    let cp = &o.checkpoint;
    let mut count_seen = 0usize;
    let mut locals = BTreeMap::new();
    let mut aliases = LocalAliases::new();
    let mut active = BTreeSet::new();
    let extra = candidate.and_then(|frame| match frame.mutation {
        FrameMutation::Capture {
            index,
            count,
            bytes,
            ..
        } => Some((index, (count, bytes))),
        _ => None,
    });
    for (index, (count, bytes)) in cp
        .tails
        .iter()
        .filter_map(|(&index, &tail)| {
            (extra.is_none_or(|(next, _)| next != index)).then_some((index, tail))
        })
        .chain(extra)
    {
        let count_usize =
            usize::try_from(count).map_err(|_| bad("native journal tail count overflow"))?;
        count_seen = count_seen
            .checked_add(count_usize)
            .ok_or_else(|| bad("native journal tail count overflow"))?;
        if count_seen > journal.reference_count() {
            return Err(bad("native tails exceed authoritative journal"));
        }
        let mut offset = 0u64;
        for ordinal in 0..count {
            let token = journal.replay_ref(file_id(cp.header.operation, index), ordinal)?;
            let r = token.reference();
            if r.file_offset != offset {
                return Err(bad("native journal tail offset mismatch"));
            }
            offset = offset
                .checked_add(u64::from(r.plaintext_len))
                .ok_or_else(|| bad("native journal tail length overflow"))?;
            if let Some(local) = r.backing.local() {
                if !cp
                    .inventory
                    .get(&local.artifact)
                    .is_some_and(|a| a.kind == 1 && a.identity.is_some() && !a.retired)
                    || cp.releases.contains_key(&local.artifact)
                {
                    return Err(bad(
                        "live journal payload is not available in native inventory",
                    ));
                }
                active.insert(local.artifact);
                aliases
                    .entry(local.artifact)
                    .or_default()
                    .push((r.file, r.ordinal));
                locals.insert(r.chunk_hash.clone(), local.clone());
            }
        }
        if offset != bytes {
            return Err(bad("native journal tail length mismatch"));
        }
    }
    if count_seen != journal.reference_count() {
        return Err(bad("native tails differ from authoritative journal"));
    }
    Ok((locals, active, aliases))
}

fn validate_candidate(
    journal: &rs::Journal,
    backing: &Authority,
    intent: &FrameIntent,
) -> Result<()> {
    use rs::BackingAuthority;
    match &intent.mutation {
        FrameMutation::Header => Ok(()),
        FrameMutation::Capture {
            index,
            count,
            new_local,
            ..
        } => {
            let token =
                journal.replay_ref(file_id(journal.header().operation, *index), count - 1)?;
            if new_local
                .as_ref()
                .is_some_and(|local| token.reference().backing.local() != Some(local))
            {
                return Err(bad(
                    "complete journal frame differs from intended new local backing",
                ));
            }
            backing.verify(journal.header(), token.reference())
        }
        FrameMutation::Transition { file, ordinal } => {
            let token = journal.replay_ref(*file, *ordinal)?;
            if !matches!(token.reference().backing, rs::Backing::UploadedPack { .. }) {
                return Err(bad(
                    "complete journal frame differs from intended uploaded transition",
                ));
            }
            backing.verify(journal.header(), token.reference())
        }
    }
}

fn restore_releases(
    o: &mut Owner,
    journal: &mut rs::Journal,
    local_by_hash: &BTreeMap<String, rs::LocalSlice>,
    active: &BTreeSet<Uuid>,
    leases: &mut BTreeMap<Uuid, rs::DiskLease>,
) -> Result<()> {
    let ids = o.checkpoint.releases.keys().copied().collect::<Vec<_>>();
    for id in ids {
        let release = o
            .checkpoint
            .releases
            .get(&id)
            .ok_or_else(|| bad("release intent lost"))?;
        o.validate_release(id, release)?;
        let artifact = &o.checkpoint.inventory[&id];
        let mut held = match o.root.metadata(&artifact.name) {
            Ok(_) => Some(Held::open(o.root.clone(), artifact)?),
            Err(StateError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        let lease = leases
            .get_mut(&id)
            .ok_or_else(|| bad("unaccounted native release"))?;
        let permit = match &release.reason {
            ReleaseReason::Payload(local) => {
                let permit = journal.release_permit(id)?;
                if permit.local() != local {
                    return Err(bad("pending release differs from journal seal"));
                }
                Some(permit)
            }
            ReleaseReason::UnappendedPayload(_) => {
                if active.contains(&id) {
                    return Err(bad("unappended payload is referenced"));
                }
                // No core release permit is possible for an artifact never in
                // the journal. Keep its charged lease and ID until the exact
                // native retirement is durable, then retain a zero-byte lease.
                o.finish_release(id, held.as_mut())?;
                lease.reconcile(0)?;
                lease.resize(0)?;
                continue;
            }
            ReleaseReason::Pack => {
                let upload = o
                    .checkpoint
                    .uploads
                    .iter()
                    .find(|u| u.plan == id)
                    .ok_or_else(|| bad("pack release lacks upload receipt"))?;
                if upload
                    .pack
                    .entries
                    .iter()
                    .any(|e| local_by_hash.contains_key(&e.chunk_hash))
                {
                    return Err(bad("pack release precedes its journal transitions"));
                }
                None
            }
            ReleaseReason::Cache | ReleaseReason::Transfer => None,
        };
        lease.release_owned(permit.as_ref(), || o.finish_release(id, held.as_mut()))?;
        leases.remove(&id);
    }
    Ok(())
}

fn retire_absent_creates(
    o: &mut Owner,
    ids: Vec<Uuid>,
    leases: &mut BTreeMap<Uuid, rs::DiskLease>,
) -> Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    for id in &ids {
        files::require_absent(&o.root, &o.checkpoint.inventory[id].name)?;
    }
    o.root.flush()?;
    for id in &ids {
        let a = o
            .checkpoint
            .inventory
            .get_mut(id)
            .ok_or_else(|| bad("creation intent lost"))?;
        files::require_absent(&o.root, &a.name)?;
        a.retired = true;
    }
    o.save()?;
    for id in ids {
        leases
            .get_mut(&id)
            .ok_or_else(|| bad("unaccounted creation intent"))?
            .resize(0)?;
    }
    Ok(())
}

pub(super) fn open(
    owner: &SharedOwner,
    backing: &Authority,
    budget: &rs::DiskBudget,
    header: rs::Header,
    fresh: bool,
) -> Result<Opened> {
    let (mut inventory, held, mut charge, mut key, old_tip, pending, old_bytes) = {
        let mut o = owner.lock().map_err(|_| bad("owner lock"))?;
        let mut inventory = inspect(&o, budget)?;
        let id = o.checkpoint.journal;
        let old_tip = o.checkpoint.tip;
        let pending = o.checkpoint.pending_frame.clone();
        let journal_absent = inventory.absent_creates.contains(&id);
        let exists = o.checkpoint.inventory.contains_key(&id);
        if (!exists || journal_absent) && (old_tip.is_some() || pending.is_some()) {
            return Err(bad("authoritative journal is missing"));
        }
        let observed = o
            .authority
            .checkpoint_allocated_bytes()?
            .checked_add(files::directory_allocation(&o.root)?)
            .ok_or_else(|| bad("metadata allocation overflow"))?;
        o.metadata.reconcile(observed)?;
        let key = o.authority.journal_key()?;
        if old_tip.is_none() && pending.is_none() {
            if o.checkpoint.journal_bytes.is_some_and(|bytes| bytes != 0) {
                return Err(bad("uninitialized native journal size changed"));
            }
            o.checkpoint.journal_bytes = Some(0);
        }
        if fresh {
            o.save()?;
        }
        let (held, charge) = if !exists {
            let bound = files::allocation(0)?;
            let charge = budget.reserve(id, rs::DiskKind::Journal, bound)?;
            o.intent(id, format!("{id}.data"), 0, bound)?;
            (files::create_intended(&mut o, id)?, charge)
        } else {
            let charge = inventory
                .leases
                .remove(&id)
                .ok_or_else(|| bad("missing journal reservation"))?;
            let held = if journal_absent {
                let name = &o.checkpoint.inventory[&id].name;
                files::require_absent(&o.root, name)?;
                o.root.flush()?;
                files::require_absent(&o.root, name)?;
                inventory.absent_creates.retain(|i| *i != id);
                files::create_intended(&mut o, id)?
            } else {
                Held::open(o.root.clone(), &o.checkpoint.inventory[&id])?
            };
            (held, charge)
        };
        (
            inventory,
            held,
            charge,
            key,
            old_tip,
            pending,
            o.checkpoint.journal_bytes,
        )
    };
    let mut io = JournalFile::new(held, owner.clone())?;
    let len = io.held.len()?;
    let mut stamp = io.held.proof()?;
    let candidate = if let Some(intent) = &pending {
        if len == intent.end()? {
            io.held.verify_frame(intent)?;
            stamp = io.sync_recovered(&mut charge)?;
            Some(intent)
        } else if let Some(frame) = &intent.redo_frame {
            let present = io.held.verify_redo_prefix(intent, stamp)?;
            // Prove the candidate without changing disk: the held settled bytes
            // followed by the exact device-authorized frame form a virtual EOF.
            io.held.seek(SeekFrom::Start(0))?;
            let mut reader = (&mut io.held).take(intent.offset).chain(frame.as_slice());
            let id = charge.artifact();
            let provisional = rs::Journal::recover_from_reader(
                header.clone(),
                key,
                charge,
                &mut reader,
                intent.tip,
            )?;
            {
                let o = owner.lock().map_err(|_| bad("owner lock"))?;
                check_tails(&o, &provisional, Some(intent))?;
            }
            validate_candidate(&provisional, backing, intent)?;
            // Dropping the provisional journal relinquishes only the handle
            // to the charge. Reattach it to reconcile writes and syncs before
            // reading the actual, now-complete journal from its held handle.
            drop(provisional);
            charge = budget.resume_lease(id)?;
            key = owner
                .lock()
                .map_err(|_| bad("owner lock"))?
                .authority
                .journal_key()?;
            stamp = io.finish_redo(intent, present, &mut charge)?;
            Some(intent)
        } else if len == intent.offset {
            // A digest-only intent can still be abandoned when no bytes were
            // written. It cannot authorize finishing a nonempty partial frame.
            None
        } else {
            return Err(bad(
                "torn or extra journal bytes without authenticated redo",
            ));
        }
    } else {
        if old_bytes.is_some_and(|expected| len != expected) {
            return Err(bad("journal length differs from settled checkpoint"));
        }
        None
    };
    let expected_tip = candidate.map(|c| c.tip).or(old_tip);
    let (mut journal, local_by_hash, active, aliases) = if let Some(tip) = expected_tip {
        io.held.seek(SeekFrom::Start(0))?;
        let journal =
            rs::Journal::recover_from_reader(header.clone(), key, charge, &mut io.held, tip)?;
        if io.held.proof()? != stamp {
            return Err(bad("journal changed during whole-chain recovery"));
        }
        let o = owner.lock().map_err(|_| bad("owner lock"))?;
        let (locals, active, aliases) = check_tails(&o, &journal, candidate)?;
        (journal, locals, active, aliases)
    } else {
        if len != 0 {
            return Err(bad("unanchored journal data cannot be adopted"));
        }
        if let Some(intent) = &pending {
            io.held.sync()?;
            if io.held.proof()? != stamp {
                return Err(bad("initial journal changed during absence verification"));
            }
            owner
                .lock()
                .map_err(|_| bad("owner lock"))?
                .settle_frame(intent, false)?;
        }
        let journal = rs::Journal::create(header.clone(), key, charge, &mut io)?;
        return Ok(Opened {
            journal,
            io,
            leases: inventory.leases,
            local_by_hash: BTreeMap::new(),
            aliases: LocalAliases::new(),
        });
    };
    if let Some(intent) = candidate {
        validate_candidate(&journal, backing, intent)?;
    }
    {
        let mut o = owner.lock().map_err(|_| bad("owner lock"))?;
        if let Some(intent) = &pending {
            if candidate.is_some() {
                io.held.verify_frame(intent)?;
            } else {
                io.held.sync()?;
            }
            if io.held.proof()? != stamp {
                return Err(bad("journal changed during recovery barrier"));
            }
            if let (
                None,
                FrameMutation::Capture {
                    new_local: Some(local),
                    ..
                },
            ) = (candidate, &intent.mutation)
            {
                // Keep the newly sealed payload unless the old complete chain
                // proves the append absent and does not use that artifact.
                if active.contains(&local.artifact) {
                    return Err(bad("absent append payload is already referenced"));
                }
                let artifact = o
                    .checkpoint
                    .inventory
                    .get(&local.artifact)
                    .ok_or_else(|| bad("absent append payload missing"))?;
                let mut held = Held::open(o.root.clone(), artifact)?;
                o.insert_release(
                    local.artifact,
                    &mut held,
                    ReleaseReason::UnappendedPayload(local.clone()),
                )?;
            }
            o.settle_frame(intent, candidate.is_some())?;
        } else if o.checkpoint.journal_bytes.is_none() {
            // Older checkpoints have an exact authenticated tip, but no byte
            // boundary. The successful complete-chain read established it.
            o.checkpoint.journal_bytes = Some(len);
        }
        if inventory
            .absent_creates
            .iter()
            .any(|id| active.contains(id))
        {
            return Err(bad("absent creation reservation is in use"));
        }
        retire_absent_creates(&mut o, inventory.absent_creates, &mut inventory.leases)?;
        restore_releases(
            &mut o,
            &mut journal,
            &local_by_hash,
            &active,
            &mut inventory.leases,
        )?;
    }
    Ok(Opened {
        journal,
        io,
        leases: inventory.leases,
        local_by_hash,
        aliases,
    })
}
