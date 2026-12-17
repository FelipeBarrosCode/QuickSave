// SPDX-License-Identifier: GPL-3.0-only
//! Real device-signed service locator and Tracker owner, synthetic stopped source
//! boundary. The probe never runs a provider. Completion-only cases exercise
//! real Tracker acceptance/acknowledgement with an explicitly synthetic source proof.
use super::*;

use quicksave_noland::capture_control::NativeCaptureController;
use quicksave_platform::SafeRoot;
use quicksave_state::MemoryVault;
use std::{
    io::Write,
    sync::atomic::AtomicUsize,
    time::{Duration, Instant},
};
use uuid::Uuid;

#[derive(Debug)]
struct FastClock(Instant);
impl quicksave_tracking::TrackingClock for FastClock {
    fn now_millis(&self) -> u64 {
        (self.0.elapsed().as_millis() as u64) * 200
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompletionCase {
    Valid,
    Tampered,
    Revoked,
}

struct CompletedFixture {
    evidence: Value,
    seal: Value,
    case: CompletionCase,
    store: WorkspaceStore,
}

struct SyntheticReceipt(Value);
impl quicksave_tracking::NativeCaptureReceipt for SyntheticReceipt {
    fn evidence(&self) -> Result<Value> {
        Ok(self.0.clone())
    }
    fn revalidate(&self) -> Result<()> {
        Ok(())
    }
    fn immutable_prepared_capture(&self) -> bool {
        true
    }
    fn verify_committed(&self) -> Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct SourceBoundary {
    stopped: Mutex<Option<Uuid>>,
    submitted: Mutex<Vec<Value>>,
    reattached: Mutex<Vec<Value>>,
    registrations: AtomicUsize,
    completed: Option<CompletedFixture>,
    completion_calls: AtomicUsize,
}

impl ServiceEngine for SourceBoundary {
    fn shutdown(&self) -> NativeFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
    fn native_capture_supported(&self) -> bool {
        true
    }
    fn windows_capture_lookup(&self, id: Uuid) -> Result<Option<Value>> {
        Ok(self
            .completed
            .as_ref()
            .filter(|_| *self.stopped.lock().unwrap() == Some(id))
            .map(|fixture| {
                dto::copy_fields(
                    &fixture.seal["scope"],
                    &["workId", "providerId", "softwareId"],
                )
            }))
    }
    fn original_capture_retryable(&self, id: Uuid) -> NativeFuture<'_, bool> {
        Box::pin(async move {
            Ok(self.completed.is_none()
                && *self.stopped.lock().unwrap() == Some(id)
                && self.reattached.lock().unwrap().is_empty())
        })
    }
    fn original_windows_completion_ready(&self, id: Uuid) -> NativeFuture<'_, bool> {
        Box::pin(async move {
            Ok(self.completed.is_some() && *self.stopped.lock().unwrap() == Some(id))
        })
    }
    fn recover_completed_windows_capture(
        &self,
        access: ProviderAccess,
        id: Uuid,
        original: Arc<quicksave_tracking::NativeFrozenWork>,
        guard: PublishGuard,
    ) -> NativeFuture<'_, Arc<dyn quicksave_tracking::NativeCaptureReceipt>> {
        Box::pin(async move {
            self.completion_calls.fetch_add(1, Ordering::SeqCst);
            guard()?;
            ensure!(
                *self.stopped.lock().unwrap() == Some(id),
                "Wrong synthetic completed operation"
            );
            let fixture = self
                .completed
                .as_ref()
                .context("Missing synthetic source evidence")?;
            let work = original.work()?;
            assert_eq!(access.session["operation_id"], id.to_string());
            assert_eq!(work["providerId"], access.provider_id);
            assert_eq!(original.accepted_receipt()?.as_ref(), Some(&fixture.seal));
            let mut evidence = fixture.evidence.clone();
            match fixture.case {
                CompletionCase::Valid => {}
                CompletionCase::Tampered => {
                    evidence["sourceExpectedManifestAuth"]["fixture"] = json!("tampered");
                }
                CompletionCase::Revoked => fixture
                    .store
                    .revoke_grant("tracking_capture_receipt", &fixture.seal["scope"])?,
            }
            Ok(Arc::new(SyntheticReceipt(evidence))
                as Arc<dyn quicksave_tracking::NativeCaptureReceipt>)
        })
    }
    fn call<'a>(
        &'a self,
        method: &'a str,
        _: Option<ProviderAccess>,
        input: Value,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move {
            match method {
                "register" => {
                    self.registrations.fetch_add(1, Ordering::SeqCst);
                    Ok(json!({}))
                }
                "preflight" => Ok(json!({"available":true})),
                "health_check" => Ok(json!({"canList":true,"canRead":true,
                    "repositoryAccessible":true,"repositoryEmpty":false,"keyVerified":true})),
                "status" | "joined_status" | "recent" => {
                    let id = self
                        .stopped
                        .lock()
                        .unwrap()
                        .context("No original fixture operation")?;
                    if method != "recent" {
                        ensure!(
                            input["operationId"] == id.to_string(),
                            "Not the exact original source ID"
                        );
                    }
                    // Even a COMPLETED projection with a positive hint must
                    // not replace native receipt/COMMITTED verification.
                    let completed =
                        self.completed.is_some() || !self.reattached.lock().unwrap().is_empty();
                    let status = json!({"id":id,"kind":"upload","name":"Isolated capture","canRetry":!completed,
                        "state":if completed {"completed"} else {"interrupted"},"completionOnly":true,
                        "committedCaptureVerified":completed,"startedAt":chrono::Utc::now().to_rfc3339()});
                    Ok(if method == "recent" {
                        json!([status])
                    } else {
                        status
                    })
                }
                _ => bail!("Unexpected source action in isolated Windows retry fixture"),
            }
        })
    }
    fn upload_guarded<'a>(
        &'a self,
        _: ProviderAccess,
        _: Value,
        _: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async { bail!("Windows fixture requires the original capture controller") })
    }
    fn retry_guarded<'a>(&'a self, _: &'a str, _: PublishGuard) -> NativeFuture<'a, Value> {
        Box::pin(async { bail!("Generic retry must not replace Windows capture work") })
    }
    fn upload_captured_guarded<'a>(
        &'a self,
        access: ProviderAccess,
        selection: Value,
        guard: PublishGuard,
        _: Arc<dyn NativeCaptureController>,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move {
            guard()?;
            let id = dto::canonical_operation_uuid(dto::id(&selection, "operationId")?)?;
            assert_eq!(selection["providerId"], access.provider_id);
            self.submitted.lock().unwrap().push(selection);
            *self.stopped.lock().unwrap() = Some(id);
            Ok(json!({"operationId":id}))
        })
    }
    fn retry_windows_capture(
        &self,
        access: ProviderAccess,
        operation: Uuid,
        original: Arc<quicksave_tracking::NativeFrozenWork>,
        guard: PublishGuard,
        controller: Arc<dyn NativeCaptureController>,
    ) -> NativeFuture<'_, Value> {
        Box::pin(async move {
            guard()?;
            ensure!(
                *self.stopped.lock().unwrap() == Some(operation),
                "Not the original fixture operation"
            );
            original.revalidate()?;
            let work = original.work()?;
            assert_eq!(work["providerId"], access.provider_id);
            assert_eq!(access.session["operation_id"], operation.to_string());
            assert!(controller.verify_publication().is_err()); // No genuine source receipt.
            self.reattached.lock().unwrap().push(work);
            Ok(json!({"operationId":operation}))
        })
    }
}

fn isolated_service(
    data: &Path,
    home: &Path,
    store: WorkspaceStore,
    engine: Arc<SourceBoundary>,
) -> Result<(Arc<WorkspaceService>, Arc<TrackingAdapter>)> {
    let queue = Queue::new();
    let adapter = Arc::new(StoreAdapter {
        store: store.clone(),
        isolated: false,
    });
    let mut policy = TrackingPolicy::new(data).with_clock(Arc::new(FastClock(Instant::now())));
    policy.supports_metadata_snapshots = true;
    policy.supports_deletion_snapshots = true;
    let tracking = Arc::new(TrackingAdapter {
        tracker: Mutex::new(None),
        saved_index_startup: Default::default(),
        source_prepare_hook: None,
        store: store.clone(),
        engine: None,
        observation: Mutex::new(None),
        observation_enabled: false,
        bootstrap: Some(TrackingBootstrap {
            store: adapter.clone(),
            enqueue: queue.enqueue(),
            policy,
        }),
    });
    let service = WorkspaceService::assemble(
        adapter,
        engine,
        tracking.clone(),
        Arc::new(NativeDiscovery::new(home, data, true)?),
        Arc::new(crate::interfaces::UnavailableOAuth),
        queue,
    )?;
    assert!(service
        .ordinary_retry
        .set(Arc::new(crate::ordinary_retry::Store::open(data, store)?))
        .is_ok());
    Ok((service, tracking))
}

async fn terminal(service: &WorkspaceService, id: Uuid) -> Result<Value> {
    tokio::time::timeout(Duration::from_secs(25), async {
        loop {
            let row = service
                .query("operation", json!({"operationId":id}))
                .await?;
            if dto::terminal(&row) && !service.shutdown_blocked() {
                return Ok(row);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await?
}

async fn restart(automatic: bool, completion: Option<CompletionCase>) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let data = temp.path().join("PrivateWorkspace");
    let home = temp.path().join("Home");
    let source = home.join("SyntheticApp");
    std::fs::create_dir_all(&source)?;
    std::fs::write(source.join("save.dat"), b"immutable fixture bytes")?;
    let vault = Arc::new(MemoryVault::default());
    let store = WorkspaceStore::open_with_vault(&data, vault.clone())?;
    let configured = store.connect_provider(&json!({
        "kind":"generic_s3","name":"Synthetic only","bucket":"fixture-bucket","prefix":"restart",
        "readOnly":true,"fields":{"endpoint":"https://windows-restart.example.invalid"},
        "credentials":{"type":"s3","value":{"access_key_id":"FIXTURE","secret_access_key":"FIXTURE"}},
    }))?;
    let provider = dto::id(&configured["providers"][0], "id")?.to_owned();
    store.record_provider_health(
        &provider,
        &json!({"providerId":provider,"canList":true,
        "repositoryAccessible":true,"repositoryEmpty":true,"canRead":false,"keyVerified":false}),
    )?;
    store.grant_provider_write(&provider)?;
    let name = "Synthetic Windows capture";
    let identity = json!({"app_id":"steam:480","display_name":name,"steam_app_id":480,
        "launcher":"steam","aliases":[],"identity_confidence":1.0});
    let software = "synthetic-windows-restart";
    let initial = Arc::new(SourceBoundary::default());
    let (service, tracking) = isolated_service(&data, &home, store.clone(), initial.clone())?;
    let root_identity = SafeRoot::open(&source)?.identity()?;
    tracking.call("approve_software", &json!({
        "softwareId":software,"appId":"synthetic-windows-instance","name":name,"sourceIdentity":identity,
        "providerId":provider,"roots":[{"path":source,"role":"save"}],
        "_approvedPaths":[{"path":source,"kind":"directory","identity":root_identity}],
    }))?;
    let operation = if automatic {
        tracking
            .tracker()?
            .configure_autosave(software, &provider, true)?;
        tracking.tracker()?.scan_metadata(software)?;
        tokio::time::timeout(Duration::from_secs(25), async {
            loop {
                if let Some(id) = *initial.stopped.lock().unwrap() {
                    break id;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await?
    } else {
        let mut input = json!({"softwareId":software,"providerId":provider});
        input["_scopeFingerprint"] =
            service.confirmation_details("upload", &input).await?["scopeFingerprint"].clone();
        let submitted = service.execute_authorized("upload", input).await?;
        dto::canonical_operation_uuid(dto::id(&submitted, "operationId")?)?
    };
    assert_eq!(terminal(&service, operation).await?["state"], "interrupted");
    assert_eq!(initial.registrations.load(Ordering::SeqCst), 1);
    let mut expected = initial.submitted.lock().unwrap()[0].clone();
    expected.as_object_mut().unwrap().remove("operationId");
    assert_eq!(expected["automatic"], automatic);
    let path = data
        .join("ordinary-retry-v1")
        .join(format!("{operation}.json"));
    assert!(
        !path.exists(),
        "fresh captures must not produce retry locators"
    );
    if completion.is_none() {
        // Only the historical transfer fixtures predate source-owned selection.
        let original = tracking.original_work(
            &store.software_record(software)?,
            dto::id(&expected, "workId")?,
            expected["generation"].as_u64().unwrap(),
        )?;
        let mut params = json!({"softwareId":software,"providerId":provider});
        let scope = WorkspaceService::source_scope_from(&service.snapshot()?, &params, !automatic)?;
        if !automatic {
            params["_manualUploadScope"] = json!(scope);
        }
        let plan = crate::RetryPlan {
            action: "upload".into(),
            params,
            captured: None,
            scope,
        };
        let locator = crate::windows_retry::Locator::freeze(operation, &plan, &original)?;
        crate::ordinary_retry::Store::open(&data, store.clone())?.write(operation, &locator)?;
    }
    let completed = if let Some(case) = completion {
        let work_id = dto::id(&expected, "workId")?;
        let generation = expected["generation"].as_u64().unwrap();
        let original =
            tracking.original_work(&store.software_record(software)?, work_id, generation)?;
        let page = original.node_page(0, 500)?;
        let mut nodes = page["nodes"].clone();
        assert_eq!(nodes.as_array().unwrap().len(), 1);
        nodes[0]["fileHash"] = json!(blake3::hash(b"immutable fixture bytes")
            .to_hex()
            .to_string());
        let evidence = json!({"workId":work_id,"metadataIdentity":expected["captureSource"]["snapshotIdentity"],
            "sourceSnapshotId":Uuid::new_v4(),"sourceExpectedManifestAuth":{"operationId":operation,"fixture":"synthetic"},
            "nodes":nodes});
        let attached = tracking
            .accept_capture_receipt(work_id, Arc::new(SyntheticReceipt(evidence.clone())))?;
        let seal = attached["captureSource"]["captureReceipt"].clone();
        assert!(seal["scope"].is_object());
        // These newer bytes and index must survive an acknowledgement of the
        // already-published historical snapshot.
        std::fs::write(
            source.join("save.dat"),
            b"genuinely newer data which remains dirty",
        )?;
        tracking.tracker()?.scan_metadata(software)?;
        let current = store.software_record(software)?;
        assert_ne!(
            current["bundleIndexSource"]["snapshotIdentity"],
            expected["captureSource"]["snapshotIdentity"]
        );
        Some((
            case,
            evidence,
            seal,
            current["bundleIndexSource"]["snapshotIdentity"].clone(),
            current["dirtyGeneration"].clone(),
        ))
    } else {
        None
    };
    service.shutdown().await?;
    drop((service, tracking, store, initial));

    let store = WorkspaceStore::open_with_vault(&data, vault)?;
    let reopened = Arc::new(SourceBoundary {
        stopped: Mutex::new(Some(operation)),
        completed: completed
            .as_ref()
            .map(|(case, evidence, seal, ..)| CompletedFixture {
                case: *case,
                evidence: evidence.clone(),
                seal: seal.clone(),
                store: store.clone(),
            }),
        ..Default::default()
    });
    let (service, tracking) = isolated_service(&data, &home, store.clone(), reopened.clone())?;
    if completed.is_none() {
        let bytes = std::fs::read(&path)?;
        let wrong = Uuid::new_v4();
        let locators = SafeRoot::open(&data.join("ordinary-retry-v1"))?;
        locators.write_new(&format!("{wrong}.json"), |file| {
            file.write_all(&bytes)?;
            Ok(())
        })?;
        assert!(service
            .confirmation_details("retry", &json!({"operationId":wrong}))
            .await
            .is_err());
        let mut changed: Value = serde_json::from_slice(&bytes)?;
        changed["scope"]["payload"]["binding"]["generation"] = json!(u64::MAX);
        std::fs::write(&path, serde_json::to_vec(&changed)?)?;
        assert!(service
            .execute_authorized("retry", json!({"operationId":operation}))
            .await
            .is_err());
        std::fs::write(&path, &bytes)?;
    } else {
        assert!(!path.exists());
    }
    assert!(service
        .execute_authorized(
            "retry",
            json!({"operationId":operation,"providerId":provider})
        )
        .await
        .is_err());

    let old = service
        .query("operation", json!({"operationId":operation}))
        .await?;
    let kind = if automatic { "autosave" } else { "upload" };
    assert_eq!(old["kind"], kind);
    assert_eq!(old["canRetry"], true);
    assert_eq!(
        old["completionOnly"].as_bool(),
        completed.is_some().then_some(true)
    );
    let activity = service.query("activity", json!({})).await?;
    let source_row = &activity["activity"][0];
    for field in ["id", "kind", "state", "canRetry", "completionOnly"] {
        assert_eq!(source_row[field], old[field]);
    }
    let input = json!({"operationId":operation});
    let reviewed = service.confirmation_details("retry", &input).await?;
    assert_eq!(reviewed["operation"]["kind"], kind);
    assert_eq!(reviewed["completionOnly"], completed.is_some());
    assert!(service
        .retry(&operation.to_string(), Some(completed.is_none()))
        .await
        .is_err());
    assert_eq!(reopened.completion_calls.load(Ordering::SeqCst), 0);
    assert!(!reviewed.to_string().contains(dto::id(&expected, "workId")?));
    let attempt = service
        .execute_authorized(
            "retry",
            json!({"operationId":operation,
        "_scopeFingerprint":reviewed["scopeFingerprint"]}),
        )
        .await?;
    let attempt = dto::canonical_operation_uuid(dto::id(&attempt, "operationId")?)?;
    assert_ne!(operation, attempt);
    let result = terminal(&service, attempt).await?;
    if let Some((case, _, seal, current_snapshot, dirty_generation)) = completed {
        assert_eq!(
            reviewed["operation"]["name"],
            "Verify completed backup (no upload)"
        );
        assert_eq!(reopened.completion_calls.load(Ordering::SeqCst), 1);
        assert!(reopened.submitted.lock().unwrap().is_empty());
        assert!(reopened.reattached.lock().unwrap().is_empty());
        assert_eq!(reopened.registrations.load(Ordering::SeqCst), 0);
        let record = store.software_record(software)?;
        assert_eq!(record["captureReceipt"], seal);
        assert_eq!(record["dirty"], true);
        assert_eq!(
            record["bundleIndexSource"]["snapshotIdentity"],
            current_snapshot
        );
        let observed_dirty = record["dirtyGeneration"]
            .as_u64()
            .context("Dirty generation absent")?;
        assert!(
            observed_dirty
                >= dirty_generation
                    .as_u64()
                    .context("Fixture dirty generation absent")?
        );
        assert!(observed_dirty > expected["generation"].as_u64().unwrap());
        assert_eq!(
            std::fs::read(source.join("save.dat"))?,
            b"genuinely newer data which remains dirty"
        );
        if case == CompletionCase::Valid {
            assert_eq!(result["state"], "completed");
            let baseline_name = dto::id(&record["baseline"], "name")?;
            let baseline: Value = serde_json::from_slice(&std::fs::read(
                data.join("tracking-baselines").join(baseline_name),
            )?)?;
            let original_hash = blake3::hash(b"immutable fixture bytes")
                .to_hex()
                .to_string();
            let original_node = dto::id(&json!({"id":expected["fileIds"][0]}), "id")?.to_owned();
            assert_eq!(
                baseline["nodes"][original_node.as_str()]["hash"],
                original_hash
            );
            assert!(
                store.software_record_for_backup_destination(software, &provider)?["pendingWork"]
                    .is_null()
            );
            let source_row = service
                .query("operation", json!({"operationId":operation}))
                .await?;
            assert_eq!(source_row["canRetry"], false);
            assert!(source_row.get("completionOnly").is_none());
            assert!(service
                .execute_authorized("retry", json!({"operationId":operation}))
                .await
                .is_err());
        } else {
            assert_eq!(result["state"], "failed");
            assert_eq!(result["error"], dto::UNVERIFIED_CAPTURE_COMPLETION);
            assert!(record["baseline"].is_null());
            assert!(
                store.software_record_for_backup_destination(software, &provider)?["pendingWork"]
                    .is_object()
            );
        }
        return service.shutdown().await;
    }
    assert_eq!(
        result["state"], "failed",
        "A fabricated COMMITTED projection is not Saved"
    );
    assert_eq!(result["canRetry"], false);
    assert_eq!(result["error"], dto::UNVERIFIED_CAPTURE_COMPLETION);
    assert_eq!(
        reopened.reattached.lock().unwrap().as_slice(),
        &[expected.clone()]
    );
    assert!(reopened.submitted.lock().unwrap().is_empty());
    assert_eq!(reopened.registrations.load(Ordering::SeqCst), 0);
    let record = store.software_record(software)?;
    let original = tracking.original_work(
        &record,
        dto::id(&expected, "workId")?,
        expected["generation"].as_u64().unwrap(),
    )?;
    assert!(original.accepted_receipt()?.is_none());
    assert!(record["baseline"].is_null());
    assert_eq!(record["dirty"], true);
    service.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Windows private ACLs and volume-flush privilege for real Tracker and locator persistence"]
async fn windows_manual_original_frame_survives_service_restart() -> Result<()> {
    restart(false, None).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Windows private ACLs and volume-flush privilege for real Tracker and locator persistence"]
async fn windows_autosave_original_frame_survives_service_restart() -> Result<()> {
    restart(true, None).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Windows private ACLs and volume-flush privilege for real Tracker persistence"]
async fn windows_completed_before_ack_only_confirms_historical_work() -> Result<()> {
    restart(false, Some(CompletionCase::Valid)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Windows private ACLs and volume-flush privilege for real Tracker persistence"]
async fn windows_completed_before_ack_rejects_tampered_source_proof() -> Result<()> {
    restart(false, Some(CompletionCase::Tampered)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Windows private ACLs and volume-flush privilege for real Tracker persistence"]
async fn windows_completed_before_ack_rejects_revoked_receipt_grant() -> Result<()> {
    restart(false, Some(CompletionCase::Revoked)).await
}
