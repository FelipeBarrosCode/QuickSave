// SPDX-License-Identifier: GPL-3.0-only
//! Synthetic process-owner restart at genuine source capture and receipt boundaries.
//! LocalStorage + MemoryVault only; the ordinary fixture also exercises exact
//! source SDK submission replay without starting any provider client.
use super::*;
use noland_state_agent::native_retry::NativeRetryAuthority;
use noland_state_core::OperationProgress;
use noland_storage::retry_storage as rs;
use quicksave_noland::retry_control::{open_device_retry_authority, RetryAuthorityRoot};
use quicksave_noland::ProviderProbeFailure;
use std::sync::atomic::AtomicBool;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CrashBoundary {
    BeforeCheckpoint,
    StreamingPartial,
    StreamingComplete,
    StreamingUploaded,
    FinalBeforeReceipt,
    AcceptedReceipt,
    CompletedBeforeAck,
}

impl CrashBoundary {
    fn final_preparation(self) -> bool {
        matches!(
            self,
            Self::FinalBeforeReceipt | Self::AcceptedReceipt | Self::CompletedBeforeAck
        )
    }
}

struct CrashAtBoundary {
    inner: Arc<dyn NativeRetryAuthority>,
    boundary: CrashBoundary,
    reached: Arc<AtomicBool>,
}
impl NativeRetryAuthority for CrashAtBoundary {
    fn operation(&self) -> Uuid {
        self.inner.operation()
    }
    fn revision(&self) -> u64 {
        self.inner.revision()
    }
    fn directory(&self) -> SourceResult<RetryAuthorityRoot> {
        self.inner.directory()
    }
    fn journal_key(&self) -> SourceResult<rs::JournalKey> {
        self.inner.journal_key()
    }
    fn authorize(&self, header: &rs::Header) -> SourceResult<()> {
        if self.boundary == CrashBoundary::BeforeCheckpoint {
            if self.inner.load()?.is_some() {
                return Err(StateError::Integrity(
                    "checkpoint already exists at start hook".into(),
                ));
            }
            self.reached.store(true, Ordering::Release);
        }
        if self.reached.load(Ordering::Acquire) {
            return Err(StateError::Conflict(
                "synthetic interruption at the capture boundary".into(),
            ));
        }
        self.inner.authorize(header)
    }
    fn load(&self) -> SourceResult<Option<Vec<u8>>> {
        self.inner.load()
    }
    fn store(&self, previous: Option<rs::Digest>, bytes: &[u8]) -> SourceResult<()> {
        if self.reached.load(Ordering::Acquire) {
            return Err(StateError::Conflict(
                "interrupted process cannot persist".into(),
            ));
        }
        self.inner.store(previous, bytes)?;
        let checkpoint: Value = serde_json::from_slice(bytes)?;
        let stop = match self.boundary {
            CrashBoundary::StreamingPartial | CrashBoundary::StreamingComplete => {
                let completed = checkpoint["completed"].as_object().unwrap();
                let partial =
                    checkpoint["tails"]
                        .as_object()
                        .unwrap()
                        .iter()
                        .any(|(index, tail)| {
                            !completed.contains_key(index)
                                && tail[1].as_u64().unwrap() > 0
                                && tail[1].as_u64().unwrap() < 9 * 1024 * 1024
                        });
                if self.boundary == CrashBoundary::StreamingComplete {
                    completed.len() == 2
                } else {
                    !completed.is_empty() && partial
                }
            }
            CrashBoundary::StreamingUploaded => {
                checkpoint["completed"].as_object().unwrap().len() == 2
                    && checkpoint["uploads"]
                        .as_array()
                        .is_some_and(|uploads| !uploads.is_empty())
            }
            CrashBoundary::FinalBeforeReceipt => checkpoint["prepared_boundary_v1"].is_object(),
            CrashBoundary::BeforeCheckpoint
            | CrashBoundary::AcceptedReceipt
            | CrashBoundary::CompletedBeforeAck => false,
        };
        if stop {
            self.reached.store(true, Ordering::Release);
            // The source cannot promote final staging or acknowledge another
            // transition after this real device CAS has finished.
            return Err(StateError::Conflict(
                "synthetic interruption after real durable CAS".into(),
            ));
        }
        Ok(())
    }
    fn checkpoint_allocation_bound(&self, bytes: u64) -> SourceResult<u64> {
        self.inner.checkpoint_allocation_bound(bytes)
    }
    fn checkpoint_allocated_bytes(&self) -> SourceResult<u64> {
        self.inner.checkpoint_allocated_bytes()
    }
    fn prepared_boundary_mac(&self, message: &[u8]) -> SourceResult<Option<rs::Digest>> {
        self.inner.prepared_boundary_mac(message)
    }
}

type CommitSlot = Arc<Mutex<Option<Arc<LocalCommitWitness>>>>;
struct FirstReceipt(
    Arc<native_capture::NativeCaptureReceipt>,
    Option<CommitSlot>,
);
impl quicksave_tracking::NativeCaptureReceipt for FirstReceipt {
    fn evidence(&self) -> Result<Value> {
        Ok(self.0.evidence()?)
    }
    fn revalidate(&self) -> Result<()> {
        Ok(self.0.revalidate()?)
    }
    fn immutable_prepared_capture(&self) -> bool {
        true
    }
    fn verify_committed(&self) -> Result<()> {
        let committed = self.1.as_ref().context("fixture has no commit witness")?;
        let witness = committed
            .lock()
            .unwrap()
            .clone()
            .context("real COMMITTED witness not installed")?;
        witness.verify_for_receipt(&self.0)
    }
}
struct PendingSink {
    original: Arc<NativeFrozenWork>,
    tracking: Arc<dyn ServiceTracking>,
    agent: std::sync::Weak<StateAgent>,
    diagnostics: Mutex<Value>,
    accepted: Mutex<Option<Value>>,
    committed: Option<CommitSlot>,
}
impl native_capture::NativeCaptureSink for PendingSink {
    fn node_page(
        &self,
        scope: &CaptureScope,
        offset: usize,
        limit: usize,
    ) -> SourceResult<Vec<native_capture::NativeCaptureNode>> {
        let result = (|| -> Result<Vec<_>> {
            self.original.revalidate()?;
            let work = self.original.work()?;
            ensure!(
                work["workId"] == scope.work_id
                    && work["captureSource"]["snapshotIdentity"] == scope.metadata_identity,
                "original pending scope changed"
            );
            let page = self.original.node_page(offset, limit)?;
            page["nodes"]
                .as_array()
                .context("original nodes missing")?
                .iter()
                .map(|node| {
                    let root = dto::id(node, "rootId")?;
                    Ok(native_capture::NativeCaptureNode {
                        id: dto::id(node, "id")?.into(),
                        root_id: root.into(),
                        logical_root: quicksave_noland::native_capture_root_token(CANONICAL, root)?,
                        path: dto::text(node, "path", 32768)?.into(),
                        kind: dto::text(node, "kind", 32)?.into(),
                        size: node["size"].as_u64().context("size")?,
                        stamp: serde_json::from_value(node["stamp"].clone())?,
                        link_target_hash: node["linkTargetHash"].as_str().map(str::to_owned),
                    })
                })
                .collect()
        })();
        result.map_err(|error| StateError::Conflict(error.to_string()))
    }
    fn full_scope_authority(
        &self,
        _: &CaptureScope,
    ) -> SourceResult<Option<Arc<dyn native_capture::NativeFullScopeAuthority>>> {
        Ok(Some(Arc::new(OriginalFullScope(self.original.clone()))))
    }
    fn accept(&self, receipt: Arc<native_capture::NativeCaptureReceipt>) -> SourceResult<()> {
        let agent = self
            .agent
            .upgrade()
            .ok_or_else(|| StateError::Conflict("source owner ended".into()))?;
        let operation = receipt.evidence()?["sourceExpectedManifestAuth"]["operationId"]
            .as_str()
            .and_then(|id| Uuid::parse_str(id).ok())
            .ok_or_else(|| StateError::Integrity("actual source operation missing".into()))?;
        let detail = match agent.db.get_operation_progress(operation)? {
            Some(progress) => progress.detail_json,
            None if self
                .committed
                .as_ref()
                .is_some_and(|slot| slot.lock().unwrap().is_some()) =>
            {
                // A drained restart can retire volatile progress. Use the
                // terminal record only for diagnostics, never as commit proof.
                agent
                    .db
                    .get_operation(operation)?
                    .filter(|row| {
                        row.state == "COMPLETED" && row.detail_json["completion"]["durable"] == true
                    })
                    .ok_or_else(|| {
                        StateError::Integrity("actual completed diagnostics missing".into())
                    })?
                    .detail_json
            }
            None => {
                return Err(StateError::Integrity(
                    "actual retry diagnostics missing".into(),
                ))
            }
        };
        *self.diagnostics.lock().unwrap() = detail["retry_storage"].clone();
        let result = self
            .tracking
            .resume_pending(
                self.original.clone(),
                Arc::new(FirstReceipt(receipt, self.committed.clone())),
            )
            .map_err(|error| StateError::Conflict(error.to_string()))?;
        *self.accepted.lock().unwrap() = Some(result);
        Ok(())
    }
}

async fn crash_restart(boundary: CrashBoundary, ordinary: bool) -> Result<()> {
    crash_restart_with_probe(boundary, ordinary, None).await
}

async fn crash_restart_with_probe(
    boundary: CrashBoundary,
    ordinary: bool,
    probe_failure: Option<ProviderProbeFailure>,
) -> Result<()> {
    use crate::operations::StoreSigner;
    // Only the scripted source worker should reconcile the original work
    // before the crash. The reopened tracker starts normally below.
    let source_kind = if matches!(
        boundary,
        CrashBoundary::StreamingComplete | CrashBoundary::StreamingPartial
    ) {
        FixtureSource::PendingRestart
    } else if boundary.final_preparation() || boundary == CrashBoundary::StreamingUploaded {
        // These cases remove every original file and then index newer changes.
        // Omit the link before initial indexing/watch installation so setup
        // does not race asynchronous notifications during upload preparation.
        FixtureSource::AppWithoutLink
    } else {
        FixtureSource::App {
            session_leaf: false,
        }
    };
    let mut fixture = Fixture::with_explicit_scans(source_kind)?;
    let reached = Arc::new(AtomicBool::new(false));
    let prepared = if boundary == CrashBoundary::AcceptedReceipt {
        let reached = reached.clone();
        // Called only after the real receipt and all original publication
        // checks succeed, and before the first COMMITTED marker is written.
        fixture.prepare_with_publication_hook(
            None,
            Some(Arc::new(move || {
                reached.store(true, Ordering::Release);
                Err(StateError::Conflict(
                    "synthetic interruption after Tracker receipt acceptance".into(),
                ))
            })),
        )?
    } else {
        fixture.prepare(None)?
    };
    let operation = prepared.operation;
    let work = prepared.work.clone();
    let selection = prepared.selection.clone();
    let retry_scope = prepared.retry_scope.clone();
    let record = fixture.store.software_record(SOFTWARE)?;
    let document = serde_json::to_value(fixture.store.document()?)?;
    let provider = document["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|provider| provider["id"] == fixture.provider_id)
        .unwrap();
    let signed_batch = if ordinary {
        let mut params = json!({"softwareId":SOFTWARE,"providerId":fixture.provider_id,
            "_nativeRetryPolicy":quicksave_noland::retry_control::native_retry_policy()});
        let scope = WorkspaceService::source_scope_from(&document, &params, true)?;
        params["_manualUploadScope"] = json!(scope);
        let plan = crate::RetryPlan {
            action: "upload".into(),
            params,
            captured: None,
            scope,
        };
        let binding = quicksave_noland::retry_control::RetryProviderBinding {
            repository: retry_scope.repository,
            provider_identity: retry_scope.provider_identity,
            key_binding: retry_scope.key_binding,
        };
        let locator = crate::ordinary_retry::Locator::freeze(
            operation,
            &plan,
            &record,
            &prepared.retry_attempt.original,
            &selection.roots_fingerprint,
            &quicksave_noland::retry_control::ordinary_retry_provider_digest(provider)?,
            binding,
        )?;
        crate::ordinary_retry::Store::open(&fixture.data, fixture.store.clone())?
            .write(operation, &locator)?;
        None
    } else {
        let mut plan =
            crate::native_plans::FrozenNativePlan::from_record(Uuid::new_v4(), provider, &record)?;
        // This fixture produces the historical retained-work format. Fresh
        // plans intentionally omit the retired retry-storage policy.
        plan.retry_storage_policy = Some(quicksave_noland::retry_control::native_retry_policy());
        plan.source_id = operation;
        let capture = crate::native_plans::FrozenCaptureBinding::from_work(&plan, &work)?;
        let signed_binding = json!({"plan":plan,"capture":capture});
        let signature = crate::native_plans::WorkspaceOperationSigner::new(fixture.store.clone())
            .seal(&signed_binding)?;
        Some((plan, capture, signed_binding, signature))
    };
    let crash = Arc::new(CrashAtBoundary {
        inner: prepared.retry_owner.clone(),
        boundary,
        reached: reached.clone(),
    });
    fixture.agent.native_clear_retry_authority(operation);
    fixture.agent.native_set_retry_authority(crash.clone())?;
    // These are recovery tests for pre-replacement records, not fresh uploads.
    // Their producer is compiled only through the dev-dependency feature.
    let mut historical = fixture
        .agent
        .db
        .get_operation(operation)?
        .context("historical fixture operation missing")?;
    historical.detail_json["_historical_test_fixture"] = json!(true);
    fixture.agent.db.upsert_operation(&historical)?;
    let outcome = run_backup(
        &fixture.agent,
        &fixture.app,
        BackupMode::CompleteApplication,
        BackupPerformanceMode::Automatic,
        &fixture.storage,
        &fixture.master,
        Some(operation),
    )
    .await;
    let completed = if boundary == CrashBoundary::CompletedBeforeAck {
        assert!(ordinary);
        let published = outcome?;
        let row = fixture
            .agent
            .db
            .get_operation(operation)?
            .context("Genuine COMPLETED operation missing")?;
        assert_eq!(row.state, "COMPLETED");
        assert_eq!(row.detail_json["completion"]["durable"], true);
        assert_eq!(
            row.detail_json["bundle_id"],
            published.bundle_id.to_string()
        );
        assert_eq!(
            row.detail_json["commit_id"],
            published.commit_id.to_string()
        );
        Some(published)
    } else {
        assert!(outcome.is_err());
        assert!(
            reached.load(Ordering::Acquire),
            "fixture did not reach {boundary:?}: {}",
            outcome.unwrap_err()
        );
        None
    };
    assert!(!fixture.agent.operations.is_running(operation));
    let before = fixture.store.software_record(SOFTWARE)?;
    let accepted = if matches!(
        boundary,
        CrashBoundary::AcceptedReceipt | CrashBoundary::CompletedBeforeAck
    ) {
        assert_eq!(
            before["pendingWork"]["scope"]["stage"],
            "source_receipt_accepted"
        );
        assert!(before["captureReceipt"].is_object());
        assert_eq!(before["captureReceipt"]["scope"]["workId"], work["workId"]);
        assert_eq!(
            before["captureReceipt"]["scope"]["generation"],
            work["generation"]
        );
        Some(before["captureReceipt"].clone())
    } else {
        assert_eq!(before["pendingWork"]["scope"]["stage"], "metadata_frozen");
        assert!(before["captureReceipt"].is_null());
        None
    };
    let durable: Option<Value> = if completed.is_none() {
        prepared
            .retry_owner
            .load()?
            .as_deref()
            .map(serde_json::from_slice)
            .transpose()?
    } else {
        None
    };
    let (manifest, remaining) = if let Some(manifest) = completed {
        assert!(
            before["baseline"].is_null(),
            "Tracker had already acknowledged the completed backup"
        );
        assert_eq!(
            before["captureReceipt"]["scope"]["sourceSnapshotId"],
            manifest.bundle_id.to_string()
        );
        // No prepared transfer envelope is needed at this boundary. Remove the
        // old live files so a recapture cannot appear to succeed after restart.
        for path in fixture.initial_files.keys() {
            fs::remove_file(fixture.source.join(path))?;
        }
        (manifest, 0)
    } else {
        assert_eq!(
            durable.is_none(),
            boundary == CrashBoundary::BeforeCheckpoint
        );
        assert_eq!(
            durable
                .as_ref()
                .is_some_and(|value| value["prepared_boundary_v1"].is_object()),
            boundary.final_preparation()
        );
        let packs = SafeRoot::open(&fixture.agent.config.paths.packs)?;
        let (ticket, _) = packs.read_file(&format!("resume/{operation}.native-start"))?;
        quicksave_platform::verify_private_file(&ticket)?;
        let extension = if boundary == CrashBoundary::FinalBeforeReceipt {
            "partial"
        } else {
            "enc"
        };
        let (file, stamp) = packs.read_file(&format!("resume/{operation}.{extension}"))?;
        quicksave_platform::verify_private_file(&file)?;
        assert!(stamp.size <= MAX_DOCUMENT_BYTES);
        let mut bytes = Vec::new();
        file.take(MAX_DOCUMENT_BYTES + 1).read_to_end(&mut bytes)?;
        let envelope: Value = noland_storage::open_metadata_with_limit(
            &noland_crypto::derive_keys(&fixture.master).manifest,
            format!("backup-resume:{operation}").as_bytes(),
            bytes,
            MAX_DOCUMENT_BYTES,
        )?;
        let manifest: BundleManifest = serde_json::from_value(envelope["manifest"].clone())?;
        let committed_key = RemoteKey::new(format!(
            "{}/COMMITTED",
            bundle_dir(&fixture.app, manifest.bundle_id)
        ));
        assert!(
            fixture.storage.stat(&committed_key).await?.is_none(),
            "fixture already published"
        );
        let remaining = if boundary.final_preparation() {
            assert!(envelope["capture"].is_null());
            if let Some(seal) = &accepted {
                assert_eq!(
                    seal["scope"]["sourceSnapshotId"],
                    manifest.bundle_id.to_string()
                );
            }
            for (relative, bytes) in &fixture.initial_files {
                assert!(manifest
                    .files
                    .iter()
                    .any(|file| &file.relative_path == relative
                        && file.file_type == "file"
                        && file.size == bytes.len() as u64
                        && file.file_hash == format!("blake3:{}", blake3::hash(bytes).to_hex())));
                fs::remove_file(fixture.source.join(relative))?;
            }
            0
        } else if let Some(durable) = &durable {
            let jobs = envelope["capture"]["jobs"]
                .as_array()
                .context("original jobs")?;
            let remaining = jobs
                .iter()
                .enumerate()
                .filter(|(index, _)| durable["completed"].get(index.to_string()).is_none())
                .map(|(index, job)| {
                    job[1]["size"].as_u64().unwrap()
                        - durable["tails"][index.to_string()][1].as_u64().unwrap_or(0)
                })
                .sum::<u64>();
            if boundary == CrashBoundary::StreamingPartial {
                assert!(remaining > 0 && remaining < 9 * 1024 * 1024);
            } else {
                assert_eq!(remaining, 0);
            }
            for index in durable["completed"].as_object().unwrap().keys() {
                let index: usize = index.parse()?;
                let path: PathBuf = serde_json::from_value(jobs[index][0]["source"].clone())?;
                ensure!(
                    path.starts_with(&fixture.source),
                    "fixture source confinement"
                );
                fs::remove_file(path)?; // Retry must not open/stat this completed node.
            }
            remaining
        } else {
            assert!(envelope["capture"]["jobs"].is_array());
            fixture
                .initial_files
                .values()
                .map(|bytes| bytes.len() as u64)
                .sum()
        };
        (manifest, remaining)
    };
    prepared.retry_attempt.stop();
    fixture.agent.native_clear_retry_authority(operation);
    native_capture::remove(&fixture.agent, operation)?;
    fixture.agent.native_set_publication_guard(
        operation,
        Arc::new(|| Err(StateError::Conflict("old process ended".into()))),
    )?;
    drop(crash);
    drop(prepared); // Release the actual operation flock before reopen.
    let policy = fixture.tracking.bootstrap.as_ref().unwrap().policy.clone();
    fixture.tracking.shutdown()?;
    drop(fixture._background.take());
    let store = WorkspaceStore::open_with_vault(&fixture.data, fixture.vault.clone())?;
    fixture.tracking = Arc::new(TrackingAdapter {
        tracker: Mutex::new(None),
        saved_index_startup: Default::default(),
        store: store.clone(),
        engine: None,
        observation: Mutex::new(None),
        observation_enabled: false,
        bootstrap: Some(TrackingBootstrap {
            store: Arc::new(StoreAdapter {
                store: store.clone(),
                isolated: false,
            }),
            enqueue: Arc::new(|_| bail!("restart fixture has no autosave consent")),
            policy,
        }),
    });
    fixture.store = store;
    let old = &fixture.agent.config;
    let config = AgentConfig {
        instance_id: old.instance_id,
        image_id: old.image_id.clone(),
        paths: old.paths.clone(),
        home: old.home.clone(),
        user: old.user.clone(),
        converge_complete_backups: false,
        native_host: true,
        capture_exclusions: old.capture_exclusions.clone(),
    };
    fixture.agent = Arc::new(StateAgent::boot(config)?);
    // Direct run_backup has no RPC worker to mark failure. Exercise the real
    // native restart transition; native mode skips procfs and restore replay.
    fixture.agent.recover()?;
    assert_eq!(
        fixture.agent.db.get_operation(operation)?.unwrap().state,
        if boundary == CrashBoundary::CompletedBeforeAck {
            "COMPLETED"
        } else {
            "INTERRUPTED"
        }
    );
    let roots = record["roots"]
        .as_array()
        .unwrap()
        .iter()
        .map(|root| {
            let id: quicksave_state::NativeFileStampID =
                serde_json::from_value(root["identity"].clone())?;
            Ok(ApprovedNativeRoot {
                id: dto::id(root, "id")?.into(),
                path: serde_json::from_value(root["path"].clone())?,
                allowed_files: serde_json::from_value(root["allowedFiles"].clone())?,
                expected_identity: Some((id.device, id.file_id[0])),
                role: NativeRootRole::Save,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    fixture.agent.native_register(
        serde_json::from_value(record["sourceIdentity"].clone())?,
        roots,
    )?;
    if ordinary {
        let first_repository = if boundary == CrashBoundary::StreamingUploaded {
            let checkpoint = durable
                .as_ref()
                .context("Original streaming checkpoint missing")?;
            assert!(checkpoint["header"]["parent"].is_null());
            assert!(manifest.parent_bundle_id.is_none());
            let mut packs = BTreeMap::new();
            for upload in checkpoint["uploads"]
                .as_array()
                .context("Durable uploads missing")?
            {
                let pack = &upload["pack"];
                let key = pack_key(dto::id(pack, "pack_id")?);
                let bytes = pack["bytes"]
                    .as_u64()
                    .context("Confirmed pack extent missing")?;
                let remote = fixture.storage.stat(&RemoteKey::new(key.as_str())).await?;
                assert_eq!(remote.map(|meta| meta.size), Some(bytes));
                assert!(bytes > 0 && packs.insert(key, bytes).is_none());
            }
            assert!(!packs.is_empty());
            let latest = RemoteKey::new(noland_state_core::catalog_latest_key());
            assert!(fixture.storage.stat(&latest).await?.is_none());
            assert!(
                noland_storage::load_catalog_if_present(&fixture.storage, &fixture.master)
                    .await?
                    .is_none()
            );
            Some(FirstRepositoryCheckpoint {
                packs,
                remote_reserved: checkpoint["remote_reserved"]
                    .as_u64()
                    .context("Original remote reservation missing")?,
            })
        } else {
            None
        };
        return ordinary_service_restart(
            fixture,
            retry_scope,
            selection,
            manifest,
            work,
            RestartBoundary {
                kind: boundary,
                accepted,
                remaining,
                first_repository,
            },
            probe_failure,
        )
        .await;
    }
    let (plan, capture, signed_binding, signature) =
        signed_batch.context("signed batch fixture binding missing")?;
    assert!(
        crate::native_plans::WorkspaceOperationSigner::new(fixture.store.clone())
            .verify(&signed_binding, &signature)?
    );
    let original = fixture.tracking.original_work(
        &plan.registration_record(),
        dto::id(&work, "workId")?,
        work["generation"].as_u64().unwrap(),
    )?;
    assert!(original.accepted_receipt()?.is_none());
    assert_eq!(
        crate::native_plans::FrozenCaptureBinding::from_work(&plan, &original.work()?)?,
        capture
    );
    let pin = fixture.tracking.pin_scope(&record)?;
    let binding = quicksave_noland::retry_control::RetryProviderBinding {
        repository: retry_scope.repository,
        provider_identity: retry_scope.provider_identity,
        key_binding: retry_scope.key_binding,
    };
    let approval = Arc::new(crate::retry_authority::from_original(
        &original,
        operation,
        selection.roots_fingerprint.clone(),
        binding,
        plan.retry_storage_policy.clone().unwrap(),
        pin.clone(),
    )?);
    let attempt = crate::retry_authority::Attempt::new(approval.clone(), original.clone());
    let root = RetryAuthorityRoot::open(&fixture.data.join("retry-authority-fixture"))?;
    let owner =
        open_device_retry_authority(&root, fixture.store.clone(), retry_scope, approval, false)?;
    assert_eq!(owner.revision(), work["generation"].as_u64().unwrap());
    assert_eq!(
        Some(serde_json::from_slice::<Value>(&owner.load()?.unwrap())?),
        durable
    );
    let checkpoint = durable.as_ref().context("historical checkpoint missing")?;
    let inventory = checkpoint["inventory"]
        .as_object()
        .context("historical inventory missing")?;
    let expected_names = inventory
        .values()
        .filter(|artifact| artifact["retired"] != true)
        .filter_map(|artifact| artifact["name"].as_str())
        .collect::<std::collections::BTreeSet<_>>();
    let unexpected = owner
        .directory()?
        .names()?
        .into_iter()
        .filter(|name| name != ".cas.lock" && !expected_names.contains(name.as_str()))
        .collect::<Vec<_>>();
    assert!(
        unexpected.is_empty(),
        "Interrupted fixture left unregistered artifacts: {unexpected:?}"
    );
    fixture.agent.native_set_retry_authority(owner)?;
    let sink = Arc::new(PendingSink {
        original,
        tracking: fixture.tracking.clone(),
        agent: Arc::downgrade(&fixture.agent),
        diagnostics: Mutex::new(Value::Null),
        accepted: Mutex::new(None),
        committed: None,
    });
    let mut wrong = manifest.clone();
    wrong.bundle_id = Uuid::new_v4();
    assert!(native_capture::resume::reattach_pending_capture(
        &fixture.agent,
        operation,
        &selection,
        &wrong,
        sink.clone()
    )
    .is_err());
    assert!(!native_capture::is_installed(&fixture.agent, operation));
    let mut tampered = manifest.clone();
    let metadata = tampered
        .files
        .iter_mut()
        .find(|file| file.file_type != "file")
        .unwrap();
    metadata.mode = Some(metadata.mode.unwrap_or(0) ^ 0o100);
    assert!(native_capture::resume::reattach_pending_capture(
        &fixture.agent,
        operation,
        &selection,
        &tampered,
        sink.clone()
    )
    .is_err());
    assert!(!native_capture::is_installed(&fixture.agent, operation));
    native_capture::resume::reattach_pending_capture(
        &fixture.agent,
        operation,
        &selection,
        &manifest,
        sink.clone(),
    )?;
    let counters = native_capture::counters(&fixture.agent, operation)?.unwrap();
    assert_eq!(counters.metadata_file_opens, 0);
    assert_eq!(counters.inventory_nodes, 0);
    assert_eq!(counters.accepted_receipts, 0);
    let tracking = fixture.tracking.clone();
    let work_id = dto::id(&work, "workId")?.to_owned();
    fixture.agent.native_set_publication_guard(
        operation,
        Arc::new(move || {
            let receipt = tracking
                .call("verify_capture_receipt", &json!({"workId":work_id}))
                .map_err(|error| StateError::Conflict(error.to_string()))?;
            if receipt["verified"] != true {
                return Err(StateError::Conflict("real receipt not verified".into()));
            }
            Ok(())
        }),
    )?;
    let result = run_backup(
        &fixture.agent,
        &fixture.app,
        BackupMode::CompleteApplication,
        BackupPerformanceMode::Automatic,
        &fixture.storage,
        &fixture.master,
        Some(operation),
    )
    .await?;
    assert_eq!(result.bundle_id, manifest.bundle_id);
    let accepted = sink
        .accepted
        .lock()
        .unwrap()
        .clone()
        .context("first actual receipt not accepted")?;
    assert_eq!(accepted["workId"], work["workId"]);
    assert_eq!(accepted["generation"], work["generation"]);
    let diagnostics = sink.diagnostics.lock().unwrap().clone();
    assert_eq!(
        diagnostics["fresh_source_bytes"], remaining,
        "only the uncaptured suffix may be read"
    );
    if boundary == CrashBoundary::StreamingPartial {
        assert!(
            diagnostics["replay_local_bytes"].as_u64().unwrap_or(0)
                + diagnostics["replay_remote_bytes"].as_u64().unwrap_or(0)
                > 0,
            "partial prefix must use original authenticated backing"
        );
    }
    let committed = noland_storage::read_committed_manifest(
        &fixture.storage,
        &fixture.master,
        &fixture.app,
        result.bundle_id,
    )
    .await?;
    for (path, bytes) in &fixture.initial_files {
        assert_eq!(
            &fixture
                .read_payload_bounded(&committed, path, 16 * 1024 * 1024)
                .await?,
            bytes
        );
    }
    let status = fixture.agent.db.get_operation(operation)?.unwrap();
    assert_eq!(status.state, "COMPLETED");
    assert_eq!(
        native_capture::counters(&fixture.agent, operation)?
            .unwrap()
            .metadata_file_opens,
        0
    );
    attempt.stop();
    fixture.agent.native_clear_retry_authority(operation);
    Ok(())
}

#[tokio::test]
async fn original_pending_restart_replays_completed_files_without_sources() -> Result<()> {
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        crash_restart(CrashBoundary::StreamingComplete, false),
    )
    .await?
}

#[tokio::test]
async fn original_pending_restart_replays_old_partial_prefix_and_original_revision() -> Result<()> {
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        crash_restart(CrashBoundary::StreamingPartial, false),
    )
    .await?
}

/// Only the provider execution port is substituted: this invokes the same
/// native source recovery and PACK/COMMITTED path on real confined LocalStorage.
/// Unexpected service scans, new submissions and non-exact status lookups fail.
struct RestartBoundary {
    kind: CrashBoundary,
    accepted: Option<Value>,
    remaining: u64,
    first_repository: Option<FirstRepositoryCheckpoint>,
}

struct FirstRepositoryCheckpoint {
    packs: BTreeMap<String, u64>,
    remote_reserved: u64,
}

struct LocalOrdinaryEngine {
    agent: Arc<StateAgent>,
    store: WorkspaceStore,
    workspace: PathBuf,
    source: PathBuf,
    boundary: RestartBoundary,
    newer_generation: Mutex<Option<u64>>,
    scope: quicksave_noland::retry_control::RetryScope,
    selection: NativeSelection,
    manifest: BundleManifest,
    storage: Arc<FixtureStorage>,
    master: MasterKey,
    committed: CommitSlot,
    calls: AtomicUsize,
    completion_calls: AtomicUsize,
    probe_failure: Option<ProviderProbeFailure>,
}

impl LocalOrdinaryEngine {
    async fn index_newer(&self, tracking: Arc<dyn ServiceTracking>, work: &Value) -> Result<()> {
        // Record actual newer local data before the service can acknowledge
        // the completed old capture. This scan is Tracker-side, separate
        // from the source worker whose reads were checked above.
        let source = self.source.clone();
        let store = self.store.clone();
        let generation = tokio::task::spawn_blocking(move || -> Result<u64> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(source.join("after-restart.dat"))?;
            file.write_all(b"newer local changes, outside the original capture")?;
            file.sync_all()?;
            drop(file);
            // Keep the fixture's create/close batch out of the scan lease.
            #[cfg(target_os = "macos")]
            std::thread::sleep(std::time::Duration::from_millis(100));
            tracking.call("scan_metadata", &json!({"softwareId":SOFTWARE}))?;
            store.software_record(SOFTWARE)?["dirtyGeneration"]
                .as_u64()
                .context("Newer local dirty generation missing")
        })
        .await
        .context("Newer local state worker did not join")??;
        ensure!(
            generation
                > work["generation"]
                    .as_u64()
                    .context("Original revision missing")?,
            "Test must record genuinely newer local changes before acknowledgement"
        );
        *self.newer_generation.lock().unwrap() = Some(generation);
        Ok(())
    }
}

impl ServiceEngine for LocalOrdinaryEngine {
    fn retry_storage_supported(&self) -> bool {
        true
    }
    fn native_capture_supported(&self) -> bool {
        true
    }
    fn retry_provider_binding(
        &self,
        access: &ProviderAccess,
    ) -> Result<quicksave_noland::retry_control::RetryProviderBinding> {
        ensure!(
            access.provider_id == self.scope.provider
                && !access.read_only
                && access.repository_key == self.master.0,
            "Fixture original provider access changed"
        );
        let identity_bytes = serde_json::to_vec(
            &self
                .storage
                .storage_identity()
                .context("LocalStorage identity")?,
        )?;
        let mut repository = blake3::Hasher::new_keyed(&self.master.0);
        repository.update(b"noland-repository-cache-v2\0");
        repository.update(&identity_bytes);
        Ok(quicksave_noland::retry_control::RetryProviderBinding {
            repository: *blake3::hash(repository.finalize().to_hex().as_bytes()).as_bytes(),
            provider_identity: *blake3::hash(&identity_bytes).as_bytes(),
            key_binding: rs::replay_key_binding(&self.master),
        })
    }
    fn retry_roots_fingerprint(&self, app: &str) -> Result<String> {
        Ok(self.agent.native_binding_fingerprint(&AppId(app.into()))?)
    }
    fn bind_retry_operation(
        &self,
        operation: Uuid,
        approval: Arc<dyn quicksave_noland::retry_control::NativeRetryApproval>,
    ) -> Result<()> {
        ensure!(
            operation == self.scope.operation,
            "Wrong original device owner"
        );
        let root = RetryAuthorityRoot::open(&self.workspace.join("retry-authority-fixture"))?;
        let owner = open_device_retry_authority(
            &root,
            self.store.clone(),
            self.scope.clone(),
            approval,
            false,
        )?;
        ensure!(
            owner.load()?.is_some() == (self.boundary.kind != CrashBoundary::BeforeCheckpoint),
            "The reopened device authority did not retain exactly the original boundary"
        );
        self.agent.native_set_retry_authority(owner)?;
        Ok(())
    }
    fn release_retry_operation(&self, operation: Uuid) -> Result<()> {
        ensure!(
            operation == self.scope.operation && !self.agent.operations.is_running(operation),
            "Not the original drained operation"
        );
        self.agent.native_clear_retry_authority(operation);
        Ok(())
    }
    fn original_capture_retryable(&self, operation: Uuid) -> NativeFuture<'_, bool> {
        Box::pin(async move {
            ensure!(
                operation == self.scope.operation,
                "Service looked up a different source operation"
            );
            let row = self
                .agent
                .db
                .get_operation(operation)?
                .context("Original SDK row missing")?;
            Ok(row.state == "INTERRUPTED" && !self.agent.operations.is_running(operation))
        })
    }
    fn original_unix_completion_ready(&self, operation: Uuid) -> NativeFuture<'_, bool> {
        Box::pin(async move {
            Ok(operation == self.scope.operation
                && !self.agent.operations.is_running(operation)
                && self
                    .agent
                    .db
                    .get_operation(operation)?
                    .is_some_and(|row| row.kind == "backup" && row.state == "COMPLETED"))
        })
    }
    fn recover_completed_ordinary_capture(
        &self,
        access: ProviderAccess,
        binding: Value,
        original: Arc<NativeFrozenWork>,
        tracking: Arc<dyn ServiceTracking>,
        guard: PublishGuard,
    ) -> NativeFuture<'_, ()> {
        Box::pin(async move {
            assert_eq!(self.boundary.kind, CrashBoundary::CompletedBeforeAck);
            let operation = self.scope.operation;
            ensure!(
                access.read_only
                    && access.repository_key == self.master.0
                    && access.provider_id == self.scope.provider
                    && access.session["operation_id"] == operation.to_string()
                    && self.original_unix_completion_ready(operation).await?,
                "Completion-only service must provide the exact original read-only operation"
            );
            let work = original.work()?;
            ensure!(
                binding["sourceId"] == operation.to_string()
                    && binding["capture"]["workId"] == work["workId"]
                    && binding["capture"]["generation"] == work["generation"]
                    && original.accepted_receipt()? == self.boundary.accepted,
                "Completion-only service changed the accepted original binding"
            );
            let source_scans = self.agent.metrics.snapshot().reconciliations_total;
            let manifest = quicksave_noland::NativeEngine::read_published_ordinary_commit(
                self.storage.as_ref(),
                &self.master,
                &self.manifest.app.app_id,
                self.manifest.bundle_id,
                self.manifest.commit_id,
                guard.as_ref(),
            )
            .await?;
            ensure!(
                serde_json::to_value(&manifest)? == serde_json::to_value(&self.manifest)?,
                "Published LocalStorage manifest is not the original capture"
            );
            let witness = LocalCommitWitness::open_actual(
                &self.storage,
                &self.master,
                &manifest.app.app_id,
                manifest.bundle_id,
                operation,
            )
            .await?;
            *self.committed.lock().unwrap() = Some(witness);
            let authority =
                OriginalDeviceAuthority::open_in(&self.store, &self.workspace, original.clone())?;
            let sink = Arc::new(PendingSink {
                original,
                tracking: tracking.clone(),
                agent: Arc::downgrade(&self.agent),
                diagnostics: Mutex::new(Value::Null),
                accepted: Mutex::new(None),
                committed: Some(self.committed.clone()),
            });
            guard()?;
            let receipt = native_capture::resume::reattach_original_capture(
                &self.agent,
                operation,
                &self.selection,
                &self.master,
                &manifest,
                sink.clone(),
                authority,
            )?;
            ensure!(
                receipt.evidence()?["sourceSnapshotId"] == manifest.bundle_id.to_string(),
                "Completion reattached a different bundle"
            );
            let accepted = sink
                .accepted
                .lock()
                .unwrap()
                .clone()
                .context("Tracker did not reattach its accepted receipt")?;
            ensure!(
                accepted["workId"] == work["workId"]
                    && accepted["generation"] == work["generation"]
                    && Some(&accepted["captureSource"]["captureReceipt"])
                        == self.boundary.accepted.as_ref(),
                "Reattachment replaced the accepted Tracker receipt or revision"
            );
            let counters = native_capture::counters(&self.agent, operation)?
                .context("Original receipt counters missing")?;
            ensure!(
                counters.metadata_file_opens == 0
                    && counters.inventory_nodes == 0
                    && counters.source_proofs_recorded == 0
                    && self.agent.metrics.snapshot().reconciliations_total == source_scans,
                "Completion-only path inventoried or recaptured live source"
            );
            self.index_newer(tracking, &work).await?;
            guard()?;
            self.completion_calls.fetch_add(1, Ordering::AcqRel);
            Ok(())
        })
    }
    fn retry_recovered_ordinary_capture(
        &self,
        access: ProviderAccess,
        binding: Value,
        original: Arc<NativeFrozenWork>,
        tracking: Arc<dyn ServiceTracking>,
        guard: PublishGuard,
        reconcile_missing_catalog: bool,
    ) -> NativeFuture<'_, Value> {
        Box::pin(async move {
            assert_eq!(
                reconcile_missing_catalog,
                self.probe_failure == Some(ProviderProbeFailure::MissingCatalogHead)
            );
            let operation = self.scope.operation;
            ensure!(
                self.boundary.kind != CrashBoundary::CompletedBeforeAck,
                "Completion-only recovery reached the transfer-retry path"
            );
            let work = original.work()?;
            ensure!(
                binding["sourceId"] == operation.to_string()
                    && binding["capture"]["workId"] == work["workId"]
                    && binding["capture"]["generation"] == work["generation"]
                    && original.accepted_receipt()? == self.boundary.accepted,
                "Wrong original ordinary capture or accepted receipt"
            );
            guard()?;
            self.retry_provider_binding(&access)?;
            // The real source SDK must authenticate this exact original
            // submission without queueing it or opening any provider client.
            *self.agent.master_key.lock() = Some(MasterKey::from_bytes(access.repository_key));
            let mut params =
                source_submission_selection(&self.manifest.app.app_id, &self.selection);
            params["client_operation_id"] = json!(operation);
            params["session"] = access.session.clone();
            let replay = noland_state_agent::rpc_handler::AgentRpc(self.agent.clone())
                .handle(&RpcRequest {
                    id: Uuid::new_v4().to_string(),
                    method: "StartBackup".into(),
                    params,
                })
                .await?;
            ensure!(
                replay["operation_id"] == operation.to_string() && replay["running"] == false,
                "SDK replay did not preserve the original drained operation"
            );
            let source_scans = self.agent.metrics.snapshot().reconciliations_total;
            let sink = Arc::new(PendingSink {
                original: original.clone(),
                tracking: tracking.clone(),
                agent: Arc::downgrade(&self.agent),
                diagnostics: Mutex::new(Value::Null),
                accepted: Mutex::new(None),
                committed: Some(self.committed.clone()),
            });
            let local_repository = self
                .storage
                .storage_identity()
                .context("Fixture LocalStorage identity missing")?;
            let first_repository = self.boundary.first_repository.as_ref();
            assert_eq!(reconcile_missing_catalog, first_repository.is_some());
            if reconcile_missing_catalog {
                assert!(self.boundary.accepted.is_none());
                native_capture::resume::reattach_first_repository_retry(
                    &self.agent,
                    operation,
                    &self.selection,
                    &local_repository.cache_key(),
                    &self.master,
                    sink.clone(),
                )?;
            } else if self.boundary.accepted.is_some() {
                let authority =
                    OriginalDeviceAuthority::open_in(&self.store, &self.workspace, original)?;
                let receipt = native_capture::resume::reattach_original_capture(
                    &self.agent,
                    operation,
                    &self.selection,
                    &self.master,
                    &self.manifest,
                    sink.clone(),
                    authority,
                )?;
                ensure!(
                    receipt.evidence()?["sourceSnapshotId"] == self.manifest.bundle_id.to_string(),
                    "Reattached source receipt identifies another bundle"
                );
            } else {
                native_capture::resume::reattach_pending_prepared_capture(
                    &self.agent,
                    operation,
                    &self.selection,
                    &local_repository.cache_key(),
                    &self.master,
                    sink.clone(),
                )?;
            }
            if self.boundary.accepted.is_none() {
                ensure!(
                    sink.accepted.lock().unwrap().is_none(),
                    "Staging must not accept a first receipt"
                );
            }
            let counters = native_capture::counters(&self.agent, operation)?.unwrap();
            ensure!(
                counters.metadata_file_opens == 0 && counters.inventory_nodes == 0,
                "Original restart reopened completed source files"
            );
            let work_id = dto::id(&work, "workId")?.to_owned();
            let publication_tracking = tracking.clone();
            self.agent.native_set_publication_guard(
                operation,
                Arc::new(move || {
                    (|| -> Result<()> {
                        guard()?;
                        let result = publication_tracking
                            .call("verify_capture_receipt", &json!({"workId":work_id}))?;
                        ensure!(
                            result["verified"] == true,
                            "Real original receipt did not verify"
                        );
                        Ok(())
                    })()
                    .map_err(|error| StateError::Conflict(error.to_string()))
                }),
            )?;
            if reconcile_missing_catalog {
                // The fixture bypasses RetryOperation's provider worker, not
                // the queued-original precondition checked by run_backup.
                let mut row = self
                    .agent
                    .db
                    .get_operation(operation)?
                    .context("Original retry row missing")?;
                assert_eq!(row.state, "INTERRUPTED");
                assert_eq!(row.detail_json["retry_count"].as_u64().unwrap_or(0), 0);
                row.state = "QUEUED".into();
                row.updated_at = Utc::now();
                row.last_error = None;
                row.detail_json["retry_count"] = json!(1);
                self.agent.db.upsert_operation(&row)?;
                self.agent.db.set_operation_progress(
                    operation,
                    Some(&OperationProgress::new("queued", 0)),
                )?;
            }
            let result = run_backup(
                &self.agent,
                &self.manifest.app.app_id,
                BackupMode::CompleteApplication,
                BackupPerformanceMode::Automatic,
                self.storage.as_ref(),
                &self.master,
                Some(operation),
            )
            .await?;
            ensure!(
                result.bundle_id == self.manifest.bundle_id
                    && result.commit_id == self.manifest.commit_id,
                "Source replaced the original bundle or commit"
            );
            let accepted = sink
                .accepted
                .lock()
                .unwrap()
                .clone()
                .context("No actual receipt was admitted or reattached")?;
            ensure!(
                accepted["workId"] == work["workId"]
                    && accepted["generation"] == work["generation"],
                "The restarted source changed the original work/revision"
            );
            let receipt_seal = accepted
                .get("captureReceipt")
                .unwrap_or(&accepted["captureSource"]["captureReceipt"]);
            if let Some(prior) = &self.boundary.accepted {
                ensure!(
                    receipt_seal == prior
                        && self.store.software_record(SOFTWARE)?["captureReceipt"] == *prior,
                    "Already-accepted device receipt must be identical after ordinary retry"
                );
            }
            let counters = native_capture::counters(&self.agent, operation)?
                .context("Recovered coordinator counters missing")?;
            ensure!(
                counters.accepted_receipts == 1
                    && self.agent.metrics.snapshot().reconciliations_total == source_scans,
                "Recovery did not keep one original receipt without rediscovery"
            );
            if self.boundary.kind.final_preparation() {
                ensure!(
                    counters.checkpoint_read_bytes > 0
                        && counters.metadata_file_opens == 0
                        && counters.inventory_nodes == 0
                        && counters.source_proofs_recorded == 0,
                    "Already-complete capture must read its durable proof, not reopen source nodes"
                );
            } else {
                ensure!(
                    sink.diagnostics.lock().unwrap()["fresh_source_bytes"]
                        == self.boundary.remaining,
                    "Resume read a different amount than the previously uncaptured source bytes"
                );
            }

            if let Some(first) = first_repository {
                let row = self
                    .agent
                    .db
                    .get_operation(operation)?
                    .context("Completed retry row missing")?;
                assert_eq!(row.state, "COMPLETED");
                assert_eq!(row.detail_json["retry_count"], 1);
                let io = self.storage.snapshot();
                assert_eq!(io.deletions.len(), 1);
                let claim = &io.deletions[0];
                assert!(claim.starts_with("maintenance/activity/") && io.writes.contains(claim));
                assert!(self
                    .storage
                    .stat(&RemoteKey::new(claim.as_str()))
                    .await?
                    .is_none());
                assert!(first.packs.keys().all(|key| !io.writes.contains(key)));
                let diagnostics = sink.diagnostics.lock().unwrap();
                // LocalStorage calls restart before streaming. With all files
                // already complete there is no prefix replay to charge this I/O.
                let confirmed_bytes: u64 = first.packs.values().sum();
                assert_eq!(diagnostics["fresh_source_bytes"], 0);
                assert_eq!(diagnostics["replay_remote_bytes"], 0);
                let reserved = diagnostics["remote_reserved"]
                    .as_u64()
                    .context("Retry remote reservation missing")?;
                assert!(
                    reserved >= first.remote_reserved + 2 * confirmed_bytes,
                    "Retry did not reserve the ciphertext verification pass and stream restart"
                );
            }

            self.index_newer(tracking, &work).await?;
            self.calls.fetch_add(1, Ordering::AcqRel);
            Ok(json!({"operationId":operation}))
        })
    }
    fn verify_ordinary_retry_commit<'a>(&'a self, binding: &'a Value) -> NativeFuture<'a, ()> {
        Box::pin(async move {
            ensure!(
                binding["sourceId"] == self.scope.operation.to_string(),
                "Wrong exact source commit"
            );
            let commit = LocalCommitWitness::open_actual(
                &self.storage,
                &self.master,
                &self.manifest.app.app_id,
                self.manifest.bundle_id,
                self.scope.operation,
            )
            .await?;
            *self.committed.lock().unwrap() = Some(commit);
            Ok(())
        })
    }
    fn verify_capture_completion<'a>(
        &'a self,
        id: &'a str,
        binding: Value,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move {
            let witness = self
                .committed
                .lock()
                .unwrap()
                .clone()
                .context("Missing actual committed bytes")?;
            witness.revalidate_objects()?;
            let proof = &binding["sourceExpectedManifestAuth"];
            ensure!(
                id == self.scope.operation.to_string()
                    && proof["operationId"] == id
                    && proof["manifestHash"] == witness.manifest_hash
                    && binding["captureReceipt"]["scope"]["sourceSnapshotId"]
                        == witness.manifest.bundle_id.to_string(),
                "LocalStorage COMMITTED bytes differ from the original signed native receipt"
            );
            Ok(
                json!({"verified":true,"operationId":id,"workId":binding["workId"],"generation":binding["generation"]}),
            )
        })
    }
    fn call<'a>(
        &'a self,
        method: &'a str,
        _access: Option<ProviderAccess>,
        input: Value,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move {
            match method {
                "health_check" => Err(self
                    .probe_failure
                    .context("Unexpected restart probe")?
                    .into()),
                "register" => {
                    ensure!(
                        input["id"] == SOFTWARE
                            && input["appId"] == INSTANCE
                            && authority_roots(&input)?
                                == authority_roots(&self.store.software_record(SOFTWARE)?)?,
                        "Ordinary restart submitted a different registration"
                    );
                    self.agent
                        .native_binding_fingerprint(&self.manifest.app.app_id)?;
                    Ok(json!({}))
                }
                "status" | "joined_status" | "recent" => {
                    if method != "recent" {
                        ensure!(
                            input["operationId"] == self.scope.operation.to_string(),
                            "Status lookup was not by the exact original ID"
                        );
                    }
                    let row = self
                        .agent
                        .db
                        .get_operation(self.scope.operation)?
                        .context("Original source row missing")?;
                    // An engine-supplied hint is never accepted as service authority.
                    let status = json!({"id":self.scope.operation,"kind":"upload",
                        "state":row.state.to_ascii_lowercase(),"completionOnly":true});
                    Ok(if method == "recent" {
                        json!([status])
                    } else {
                        status
                    })
                }
                _ => bail!("Unexpected local restart service call: {method}"),
            }
        })
    }
    fn upload_guarded(
        &self,
        _: ProviderAccess,
        _: Value,
        _: PublishGuard,
    ) -> NativeFuture<'_, Value> {
        Box::pin(async { bail!("Ordinary restart must not submit a new upload") })
    }
    fn retry_guarded<'a>(&'a self, _: &'a str, _: PublishGuard) -> NativeFuture<'a, Value> {
        Box::pin(async {
            bail!("Ordinary restart must not dispatch by an unauthenticated legacy source row")
        })
    }
    fn shutdown(&self) -> NativeFuture<'_, ()> {
        Box::pin(async {
            ensure!(
                !self.agent.operations.is_running(self.scope.operation),
                "Source did not drain"
            );
            Ok(())
        })
    }
}

async fn ordinary_service_restart(
    fixture: Fixture,
    scope: quicksave_noland::retry_control::RetryScope,
    selection: NativeSelection,
    manifest: BundleManifest,
    work: Value,
    boundary: RestartBoundary,
    probe_failure: Option<ProviderProbeFailure>,
) -> Result<()> {
    // All original service/Tracker/agent and CAS owners have been dropped by the
    // caller. Construct a new service with no cached RetryPlan or native access.
    let native_id = scope.operation;
    let bundle = manifest.bundle_id;
    let engine = Arc::new(LocalOrdinaryEngine {
        agent: fixture.agent.clone(),
        store: fixture.store.clone(),
        workspace: fixture.data.clone(),
        source: fixture.source.clone(),
        boundary,
        newer_generation: Mutex::new(None),
        scope,
        selection,
        manifest,
        storage: Arc::new(FixtureStorage::new(fixture.storage.inner.root.clone())),
        master: MasterKey::from_bytes(fixture.master.0),
        committed: Arc::new(Mutex::new(None)),
        calls: AtomicUsize::new(0),
        completion_calls: AtomicUsize::new(0),
        probe_failure,
    });
    let service = WorkspaceService::with_components(
        Arc::new(StoreAdapter {
            store: fixture.store.clone(),
            isolated: false,
        }),
        engine.clone(),
        fixture.tracking.clone(),
        Arc::new(NativeDiscovery::new(
            &fixture.agent.config.home,
            &fixture.data,
            true,
        )?),
    )?;
    service
        .ordinary_retry
        .set(Arc::new(crate::ordinary_retry::Store::open(
            &fixture.data,
            fixture.store.clone(),
        )?))
        .ok()
        .context("new service already has a retry store")?;
    let snapshot = service.snapshot()?;
    let locator = service
        .read_ordinary_retry(&native_id.to_string())
        .await?
        .context("Original ordinary locator is missing after reopening")?;
    locator.check_snapshot(&snapshot)?;
    let mut changed_root = snapshot.clone();
    let source = changed_root["software"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|record| record["id"] == SOFTWARE)
        .unwrap();
    source["roots"][0]["path"] = json!(fixture.source.parent().unwrap());
    assert!(
        locator.check_snapshot(&changed_root).is_err(),
        "An ancestor root must not widen the original scope"
    );
    let mut changed_profile = snapshot.clone();
    let provider = changed_profile["providers"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|record| record["id"] == fixture.provider_id)
        .unwrap();
    provider["prefix"] = json!("not-the-original-prefix");
    assert!(
        locator.check_snapshot(&changed_profile).is_err(),
        "Provider profile substitution must fail closed"
    );
    let original_access = fixture
        .store
        .provider_access(&fixture.provider_id, &native_id.to_string())?;
    let mut changed_key = engine.retry_provider_binding(&original_access)?;
    locator.permit_provider(changed_key)?;
    changed_key.key_binding[0] ^= 1;
    assert_eq!(
        locator
            .permit_provider(changed_key)
            .unwrap_err()
            .downcast_ref::<quicksave_noland::NativeUploadFailure>(),
        Some(&quicksave_noland::NativeUploadFailure::RetryRepositoryKeyChanged),
    );
    let mut changed_session = engine.retry_provider_binding(&original_access)?;
    changed_session.provider_identity[0] ^= 1;
    assert_eq!(
        locator
            .permit_provider(changed_session)
            .unwrap_err()
            .downcast_ref::<quicksave_noland::NativeUploadFailure>(),
        Some(&quicksave_noland::NativeUploadFailure::RetryProviderSessionChanged),
    );
    let profile = dto::provider_record(&snapshot, &fixture.provider_id)?.clone();
    if probe_failure.is_none() {
        service.provider_health.lock().unwrap().insert(
            fixture.provider_id.clone(),
            crate::CheckedProviderHealth {
                scope: crate::provider_health_scope(&profile)?,
                issue: None,
            },
        );
    }
    let original_file = fixture
        .data
        .join("ordinary-retry-v1")
        .join(format!("{native_id}.json"));
    let raw = fs::read(&original_file)?;
    let mut edited: Value = serde_json::from_slice(&raw)?;
    edited["scope"]["payload"]["policy"]["packTargetBytes"] = json!(123);
    fs::write(&original_file, serde_json::to_vec(&edited)?)?;
    assert!(service.retry(&native_id.to_string(), None).await.is_err());
    let unbound = service
        .query("operation", json!({"operationId":native_id}))
        .await?;
    assert_eq!(unbound["canRetry"], false);
    assert!(unbound.get("completionOnly").is_none());
    fs::write(&original_file, &raw)?;
    let other = Uuid::new_v4();
    let copied = fixture
        .data
        .join("ordinary-retry-v1")
        .join(format!("{other}.json"));
    fs::hard_link(&original_file, &copied)?;
    assert!(service.retry(&native_id.to_string(), None).await.is_err());
    fs::remove_file(&copied)?;
    let mut copy = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&copied)?;
    copy.write_all(&raw)?;
    drop(copy);
    assert!(service.retry(&other.to_string(), None).await.is_err());
    assert_eq!(engine.calls.load(Ordering::Acquire), 0);
    assert!(service.operations.lock().unwrap().is_empty());
    let noncanonical = json!({"operationId":native_id.simple().to_string()});
    for error in [
        service
            .query("operation", noncanonical.clone())
            .await
            .unwrap_err(),
        service
            .confirmation_details("retry", &noncanonical)
            .await
            .unwrap_err(),
        service
            .execute_authorized("retry", noncanonical)
            .await
            .unwrap_err(),
    ] {
        assert!(error.to_string().contains("canonical operation UUID"));
    }
    let extra = json!({"operationId":native_id,"locatorPath":original_file});
    assert!(service.query("operation", extra.clone()).await.is_err());
    assert!(service.confirmation_details("retry", &extra).await.is_err());
    assert!(service.execute_authorized("retry", extra).await.is_err());
    assert!(service
        .execute_authorized(
            "retry",
            json!({"operationId":native_id,
        "_approvedPaths":[{"path":fixture.source}]})
        )
        .await
        .is_err());
    let request = json!({"operationId":native_id});
    let status = service.query("operation", request.clone()).await?;
    assert_eq!(status["id"], native_id.to_string());
    let completion_only = engine.boundary.kind == CrashBoundary::CompletedBeforeAck;
    assert_eq!(
        status["state"],
        if completion_only {
            "completed"
        } else {
            "interrupted"
        }
    );
    assert_eq!(status["canRetry"], true);
    assert_eq!(
        status["completionOnly"].as_bool(),
        completion_only.then_some(true)
    );
    let activity = service.query("activity", json!({})).await?;
    assert_eq!(activity["activity"], json!([status]));
    let approval = service.confirmation_details("retry", &request).await?;
    assert!(service
        .retry(&native_id.to_string(), Some(!completion_only))
        .await
        .is_err());
    if completion_only {
        // Polling and consent only project local metadata. The live proof
        // must wait for dispatch of the explicit completion-only attempt.
        let io = engine.storage.snapshot();
        assert_eq!(io.metadata.read_calls, 0);
        assert_eq!(io.operations.remote_list_calls, 0);
        assert_eq!(io.operations.remote_stat_calls, 0);
        assert_eq!(io.operations.remote_download_calls, 0);
        assert_eq!(engine.completion_calls.load(Ordering::Acquire), 0);
        assert_eq!(
            approval["operation"]["name"],
            "Verify completed backup (no upload)"
        );
    }
    assert_eq!(approval["completionOnly"] == true, completion_only);
    assert_eq!(approval["operation"]["id"], native_id.to_string());
    assert_eq!(approval["operation"]["softwareId"], SOFTWARE);
    for projection in [&status, &approval] {
        let json = serde_json::to_string(projection)?;
        assert!(!json.contains(fixture.data.to_str().unwrap()));
        assert!(!json.contains(fixture.source.to_str().unwrap()));
        for key in [
            "registration",
            "metadataFrameDigest",
            "workId",
            "captureReceipt",
            "credentialRef",
            "locatorPath",
        ] {
            assert!(
                !json.contains(key),
                "Private recovery field leaked in endpoint projection: {key}"
            );
        }
    }
    let result = service
        .execute_authorized(
            "retry",
            json!({"operationId":native_id,
        "_scopeFingerprint":approval["scopeFingerprint"]}),
        )
        .await?;
    let attempt = dto::id(&result, "operationId")?;
    let status = loop {
        let status = service.operation(attempt).await?;
        if dto::terminal(&status) {
            break status;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    if let Some(failure) = probe_failure {
        let saved = service.store.provider_profile(&fixture.provider_id)?;
        assert_eq!(
            saved, profile,
            "A failed probe must not update the saved profile"
        );
        assert!(!service.provider_verified(&fixture.provider_id, &saved)?);
        assert_eq!(
            service.provider_health.lock().unwrap()[&fixture.provider_id].issue,
            Some(failure.message())
        );
        if failure != ProviderProbeFailure::MissingCatalogHead {
            assert_eq!(status["state"], "failed");
            assert_eq!(status["error"], failure.message());
            assert!(service.operations.lock().unwrap()[attempt]
                .native_id
                .is_none());
            assert_eq!(engine.calls.load(Ordering::Acquire), 0);
            service.shutdown().await?;
            return Ok(());
        }
    }
    assert_eq!(
        status["state"], "completed",
        "ordinary process-restart attempt: {status}"
    );
    if completion_only {
        assert_eq!(engine.completion_calls.load(Ordering::Acquire), 1);
        assert_eq!(
            engine.calls.load(Ordering::Acquire),
            0,
            "No transfer retry or StartBackup replay"
        );
        let io = engine.storage.snapshot();
        assert_eq!(io.operations.remote_upload_calls, 0);
        assert_eq!(io.pack_uploads, 0);
        assert!(io.writes.is_empty() && io.deletions.is_empty());
        assert!(
            io.metadata.read_calls > 0,
            "The original publication must be read back live"
        );
    } else {
        assert_eq!(engine.calls.load(Ordering::Acquire), 1);
        assert_eq!(
            service.operations.lock().unwrap()[attempt]
                .native_id
                .as_deref(),
            Some(native_id.to_string().as_str())
        );
    }
    let committed = noland_storage::read_committed_manifest(
        &fixture.storage,
        &fixture.master,
        &fixture.app,
        bundle,
    )
    .await?;
    assert_eq!(committed.bundle_id, bundle);
    assert_eq!(committed.commit_id, engine.manifest.commit_id);
    for (path, bytes) in &fixture.initial_files {
        assert_eq!(
            &fixture
                .read_payload_bounded(&committed, path, 16 * 1024 * 1024)
                .await?,
            bytes
        );
    }
    assert!(!committed
        .files
        .iter()
        .any(|node| node.relative_path == "after-restart.dat"));
    let current = fixture.store.software_record(SOFTWARE)?;
    let receipt_scope = &current["captureReceipt"]["scope"];
    assert_eq!(receipt_scope["workId"], work["workId"]);
    assert_eq!(receipt_scope["generation"], work["generation"]);
    assert_eq!(receipt_scope["sourceSnapshotId"], bundle.to_string());
    let newer = engine
        .newer_generation
        .lock()
        .unwrap()
        .context("newer local state was not indexed")?;
    assert!(current["dirtyGeneration"].as_u64().unwrap() >= newer);
    assert!(current["lastConfirmedUploadedGeneration"].as_u64().unwrap() < newer);
    assert_eq!(current["dirty"], true);
    assert_ne!(current["status"], "saved");
    let files = fixture.tracking.call(
        "file_listing",
        &json!({"softwareId":SOFTWARE,"limit":MAX_APP_FILES}),
    )?;
    assert!(files["files"]
        .as_array()
        .unwrap()
        .iter()
        .any(|node| node["path"] == "after-restart.dat" && node["status"] != "saved"));
    assert!(
        current["pendingWork"].is_null(),
        "Real durable Tracker acknowledgement did not retire exact work"
    );
    assert!(
        engine
            .committed
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .verify_calls
            .load(Ordering::Acquire)
            > 0
    );
    let status = service.query("operation", request.clone()).await?;
    assert_eq!(status["state"], "completed");
    assert_eq!(status["canRetry"], false);
    assert!(status.get("completionOnly").is_none());
    assert!(
        service.execute_authorized("retry", request).await.is_err(),
        "The same locator must not reschedule a completed source operation"
    );
    assert_eq!(
        engine.calls.load(Ordering::Acquire),
        if completion_only { 0 } else { 1 }
    );
    assert_eq!(
        engine.completion_calls.load(Ordering::Acquire),
        if completion_only { 1 } else { 0 }
    );
    service.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn ordinary_completed_before_tracker_ack_recovers_without_provider_writes() -> Result<()> {
    tokio::time::timeout(
        std::time::Duration::from_secs(45),
        crash_restart(CrashBoundary::CompletedBeforeAck, true),
    )
    .await?
}

#[tokio::test]
async fn ordinary_retry_restarts_by_exact_id_and_acknowledges_committed_original_work() -> Result<()>
{
    tokio::time::timeout(
        std::time::Duration::from_secs(90),
        crash_restart(CrashBoundary::StreamingPartial, true),
    )
    .await?
}

#[tokio::test]
async fn ordinary_restart_requests_reconciliation_for_missing_catalog_head() -> Result<()> {
    tokio::time::timeout(
        std::time::Duration::from_secs(90),
        crash_restart_with_probe(
            CrashBoundary::StreamingUploaded,
            true,
            Some(ProviderProbeFailure::MissingCatalogHead),
        ),
    )
    .await?
}

#[tokio::test]
async fn ordinary_restart_rejects_catalog_verification_failure() -> Result<()> {
    tokio::time::timeout(
        std::time::Duration::from_secs(90),
        crash_restart_with_probe(
            CrashBoundary::FinalBeforeReceipt,
            true,
            Some(ProviderProbeFailure::CatalogVerification),
        ),
    )
    .await?
}

#[tokio::test]
async fn ordinary_retry_restarts_before_first_checkpoint() -> Result<()> {
    tokio::time::timeout(
        std::time::Duration::from_secs(90),
        crash_restart(CrashBoundary::BeforeCheckpoint, true),
    )
    .await?
}

#[tokio::test]
async fn ordinary_retry_restarts_after_final_cas_before_first_receipt_without_source_reads(
) -> Result<()> {
    tokio::time::timeout(
        std::time::Duration::from_secs(90),
        crash_restart(CrashBoundary::FinalBeforeReceipt, true),
    )
    .await?
}

#[tokio::test]
async fn ordinary_retry_restarts_after_receipt_acceptance_without_reissuing_receipt() -> Result<()>
{
    tokio::time::timeout(
        std::time::Duration::from_secs(90),
        crash_restart(CrashBoundary::AcceptedReceipt, true),
    )
    .await?
}
