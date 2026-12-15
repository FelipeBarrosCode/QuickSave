// SPDX-License-Identifier: GPL-3.0-only
use super::*;

#[test]
fn retry_unix_new_cache_policy_preserves_old_frozen_limits_on_decode() {
    let current = RetryPolicy::for_readers(usize::MAX);
    assert_eq!(current.limits.disk_bytes, 4_294_967_296);
    assert_eq!(current.limits.cache_bytes, 2_147_614_720);
    assert_eq!(current.limits.cache_packs, 2);
    assert_eq!(current.pack_target, constants::PACK_TARGET);
    assert_eq!(constants::PACK_MAX, 1 << 30);
    for workers in [1, current.limits.workers] {
        let mut old = serde_json::to_value(&current).unwrap();
        old["limits"]["disk_bytes"] = serde_json::json!(384u64 << 20);
        old["limits"]["cache_bytes"] = serde_json::json!(128u64 << 20);
        old["limits"]["workers"] = serde_json::json!(workers);
        old["limits"]["queued_requests"] = serde_json::json!(workers);
        let decoded: RetryPolicy = serde_json::from_value(old.clone()).unwrap();
        decoded.validate().unwrap();
        assert_eq!(serde_json::to_value(&decoded).unwrap(), old);
        old.as_object_mut().unwrap().remove("pack_target");
        let earliest: RetryPolicy = serde_json::from_value(old).unwrap();
        earliest.validate().unwrap();
        assert_eq!(earliest.pack_target, 32 << 20);
        assert_eq!(earliest.limits.disk_bytes, 384 << 20);
        assert_eq!(earliest.limits.cache_bytes, 128 << 20);
    }
}

#[test]
fn retry_unix_exact_max_pack_cache_admission_includes_native_overhead() {
    let mut limits = RetryPolicy::new().limits;
    let maximum = files::allocation(constants::PACK_MAX).unwrap();
    assert_eq!(maximum, 1_073_807_360);
    assert_eq!(limits.cache_bytes, 2 * maximum);
    assert_eq!(
        files::remote_allocation(&limits, constants::PACK_MAX).unwrap(),
        maximum
    );
    assert_eq!(
        files::remote_allocation(&limits, constants::PACK_TARGET).unwrap(),
        536_936_448
    );
    assert!(files::remote_allocation(&limits, constants::PACK_MAX + 1).is_err());
    assert!(files::remote_allocation(&limits, u64::MAX).is_err());
    limits.cache_bytes = maximum;
    assert!(files::remote_allocation(&limits, constants::PACK_MAX).is_ok());
    limits.cache_bytes -= 1;
    assert!(files::remote_allocation(&limits, constants::PACK_MAX).is_err());
    limits.cache_bytes = 128 << 20;
    assert!(files::remote_allocation(&limits, (128 << 20) - (64 << 10)).is_ok());
    assert!(files::remote_allocation(&limits, (128 << 20) - (64 << 10) + 1).is_err());
}

#[test]
fn retry_unix_parent_and_uploaded_cache_fit_precedes_capture_acknowledgement() -> Result<()> {
    for parent_backing in [true, false] {
        for fits in [true, false] {
            let root = std::fs::canonicalize(std::env::temp_dir())?
                .join(format!("retry-pack-admission-{}", Uuid::new_v4()));
            let operation = Uuid::new_v4();
            let master = MasterKey::generate();
            let provider = LocalStorage::new(root.join("remote"));
            let authority = TestAuthority::new(&root.join("native"), operation);
            let payload = b"synthetic maximum-extent reference, not a maximum-size allocation";
            let chunk = chunk(payload);
            let mut packs = noland_pack::pack_chunks(
                &root.join("seed"),
                &master,
                [(chunk.hash.clone(), payload.to_vec())],
                |_| false,
            )?;
            let mut pack = packs.remove(0);
            // The synthetic native/index authority claims a maximum extent.
            // No download is attempted and no 1 GiB file or buffer is allocated.
            pack.bytes = constants::PACK_MAX;
            let mut header = header(operation, &master, &provider);
            header.limits.cache_bytes = files::allocation(pack.bytes)? - u64::from(!fits);
            let reference = rs::PackReference {
                repository: header.repository,
                entry: pack.entries[0].clone().into(),
                ciphertext: rs::CiphertextIdentity {
                    bytes: pack.bytes,
                    blake3: Some(checksum(&pack.checksum)?),
                },
            };
            let plan = Uuid::new_v4();
            let receipt = digest(&serde_json::to_vec(&(plan, &pack))?);
            let mut parent = BTreeMap::new();
            let backing = if parent_backing {
                let binding = rs::ParentBinding {
                    bundle: Uuid::new_v4(),
                    commit: Uuid::new_v4(),
                    manifest_digest: [5; 32],
                    index_digest: [6; 32],
                };
                header.parent = Some(binding.clone());
                parent.insert(chunk.hash.clone(), reference.clone());
                rs::Backing::ParentPack {
                    parent: binding,
                    pack: reference,
                }
            } else {
                rs::Backing::UploadedPack {
                    operation,
                    pack_plan: plan,
                    upload_receipt: receipt,
                    pack: reference,
                }
            };
            let mut runtime = Runtime::open(authority.clone(), header.clone(), parent)?;
            if !parent_backing {
                let mut o = runtime.owner.lock().unwrap();
                o.checkpoint.uploads.push(Uploaded {
                    plan,
                    pack,
                    receipt,
                });
                o.save()?;
                for (entry_index, entry) in o.checkpoint.uploads[0].pack.entries.iter().enumerate()
                {
                    runtime
                        .uploaded_by_hash
                        .insert(entry.chunk_hash.clone(), (0, entry_index));
                }
            }
            let candidate = rs::ChunkReference {
                file: file_id(operation, 0),
                ordinal: 0,
                file_offset: 0,
                plaintext_len: chunk.size as u32,
                chunk_hash: chunk.hash.clone(),
                backing,
            };
            assert_eq!(
                rs::BackingAuthority::verify(runtime.authority.as_ref(), &header, &candidate)
                    .is_ok(),
                fits
            );
            assert_eq!(runtime.capture(0, 0, chunk, payload).is_ok(), fits);
            assert_eq!(
                runtime.journal.lock().unwrap().reference_count(),
                usize::from(fits)
            );
            let o = runtime.owner.lock().unwrap();
            assert_eq!(o.checkpoint.tails.contains_key(&0), fits);
            assert!(!o.checkpoint.inventory.values().any(|a| a.kind == 1));
            drop(o);
            drop(runtime);
            drop(authority);
            std::fs::remove_dir_all(root)?;
        }
    }
    Ok(())
}

#[test]
fn retry_unix_full_working_lane_leaves_two_max_pack_replay_reservations() -> Result<()> {
    let root = std::fs::canonicalize(std::env::temp_dir())?
        .join(format!("retry-headroom-{}", Uuid::new_v4()));
    let operation = Uuid::new_v4();
    let master = MasterKey::generate();
    let provider = LocalStorage::new(root.join("remote"));
    let authority = TestAuthority::new(&root.join("native"), operation);
    let mut runtime = Runtime::open(
        authority.clone(),
        header(operation, &master, &provider),
        BTreeMap::new(),
    )?;
    let remaining = runtime.owner.lock().unwrap().work_available()?;
    let id = Uuid::new_v4();
    // Reservation/intent only: model an admitted sealed upload without creating
    // a huge file. Its shared-ledger charge remains held throughout this test.
    let work = runtime
        .budget
        .reserve(id, rs::DiskKind::SealedPack, remaining)?;
    runtime
        .owner
        .lock()
        .unwrap()
        .intent(id, format!("pending-pack-{id}"), 2, remaining)?;
    assert_eq!(runtime.owner.lock().unwrap().work_available()?, 0);
    let before = authority.data.names()?;
    assert!(!runtime.capture_fits_with_seal(&chunk(b"next"))?);
    assert!(runtime.capture(0, 0, chunk(b"next"), b"next").is_err());
    assert_eq!(authority.data.names()?, before);
    let old_journal_bound = {
        let o = runtime.owner.lock().unwrap();
        o.checkpoint.inventory[&o.checkpoint.journal].bound
    };
    assert!(
        rs::JournalIo::allocation_bound(&*runtime.io.lock().unwrap(), old_journal_bound).is_err()
    );
    let maximum = files::allocation(constants::PACK_MAX)?;
    let first = runtime
        .budget
        .reserve(Uuid::new_v4(), rs::DiskKind::DownloadCache, maximum)?;
    let second = runtime
        .budget
        .reserve(Uuid::new_v4(), rs::DiskKind::DownloadCache, maximum)?;
    let usage = runtime.budget.usage();
    assert_eq!(usage.charged, runtime.budget.limit());
    assert!(usage.allocated < 1 << 20); // Only small native/journal fixtures exist.
    assert!(runtime
        .budget
        .reserve(Uuid::new_v4(), rs::DiskKind::DownloadCache, 1)
        .is_err());
    assert_eq!(runtime.owner.lock().unwrap().work_available()?, 0);
    drop(first);
    drop(second);
    drop(work);
    drop(runtime);
    drop(authority);
    std::fs::remove_dir_all(root)?;
    Ok(())
}
