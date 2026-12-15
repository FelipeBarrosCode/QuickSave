// SPDX-License-Identifier: GPL-3.0-only
//! Isolated service capture -> source restore -> explicit source deletion.
//! Restore fixture wiring derived from shared-storage/noland-testkit's
//! native_optimized_pipeline.rs; all storage and recovery keys are ephemeral.
use super::*;
use noland_restore::{
    NativeConflictMode, NativeRecoveryAuthority, NativeRestoreControl, NativeRestorePreview,
};
use noland_state_agent::native_host::native_restore_roots;
use std::os::unix::fs::MetadataExt;

struct RecoveryAuthority(MasterKey);

impl NativeRecoveryAuthority for RecoveryAuthority {
    fn mac(&self, bytes: &[u8]) -> SourceResult<[u8; 32]> {
        Ok(noland_crypto::pack_key(
            &self.0,
            &format!("isolated-folder-restore:{}", blake3::hash(bytes).to_hex()),
        ))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approved_whole_folder_capture_restore_and_explicit_deletion() -> Result<()> {
    let mut fixture = Fixture::create_with_source(FixtureSource::Unassigned { leaf: false })?;
    let prepared = fixture.prepare(None)?;
    fixture
        .agent
        .native_clear_retry_authority(prepared.operation);
    let upload_session = EphemeralRcloneSession {
        operation_id: prepared.operation.to_string(),
        provider: "local".into(),
        backend_type: "local".into(),
        remote_name: "fixture".into(),
        root: fixture.storage.inner.root.to_string_lossy().into_owned(),
        config_ini: "[fixture]\ntype = local\n".into(),
        expires_at_unix: 0,
        upload_concurrency: None,
    };
    assert!(fixture
        .agent
        .native_complete_backup_after_session(prepared.operation)
        .is_err());
    let manifest = noland_state_agent::backup::run_native_backup_with_provider(
        &fixture.agent,
        &fixture.app,
        BackupMode::CompleteApplication,
        BackupPerformanceMode::Automatic,
        &upload_session,
        &fixture.master,
        prepared.operation,
        &fixture.storage,
    )
    .await?;
    let binding = fixture.tracking.call(
        "capture_completion_binding",
        &json!({
            "workId":prepared.work["workId"],
        }),
    )?;
    let auth = &binding["sourceExpectedManifestAuth"];
    let uploaded = fixture.agent.db.get_operation(prepared.operation)?.unwrap();
    assert_ne!(
        uploaded.state, "COMPLETED",
        "native credential handoff still owns completion"
    );
    assert_eq!(
        uploaded.detail_json["repository_admission"]["status"],
        "RELEASED"
    );
    assert!(fixture
        .agent
        .native_completed_capture_manifest(prepared.operation, &upload_session, &fixture.master,)
        .is_err());
    assert!(native_capture::verify_completed(
        &fixture.agent,
        prepared.operation,
        &upload_session,
        &fixture.master,
        auth,
    )
    .is_err());
    fixture
        .agent
        .native_complete_backup_after_session(prepared.operation)?;
    let recovery_manifest = fixture.agent.native_completed_capture_manifest(
        prepared.operation,
        &upload_session,
        &fixture.master,
    )?;
    assert_eq!(
        noland_storage::compact_json_hash(&recovery_manifest)?,
        noland_storage::compact_json_hash(&manifest)?
    );
    assert_eq!(
        native_capture::verify_completed(
            &fixture.agent,
            prepared.operation,
            &upload_session,
            &fixture.master,
            auth,
        )?,
        noland_storage::compact_json_hash(&manifest)?
    );
    let mut wrong_auth = auth.clone();
    wrong_auth["envelopeHex"] = json!("00");
    assert!(native_capture::verify_completed(
        &fixture.agent,
        prepared.operation,
        &upload_session,
        &fixture.master,
        &wrong_auth,
    )
    .is_err());
    let mut wrong_repository = upload_session.clone();
    wrong_repository.root.push_str("-other");
    assert!(native_capture::verify_completed(
        &fixture.agent,
        prepared.operation,
        &wrong_repository,
        &fixture.master,
        auth,
    )
    .is_err());
    fixture.assert_real_receipt(&prepared, &manifest)?;
    assert!(prepared.retry_owner.load()?.is_none());
    let saved = fixture.save_completed_before_ack(&prepared).await?;
    drop(prepared);
    fixture.restart_tracker_before_ack(&saved)?;
    let before_recovery = fixture.storage.snapshot();
    assert!(
        native_capture::verify_completed(
            &fixture.agent,
            saved.operation,
            &upload_session,
            &fixture.master,
            auth,
        )
        .is_err(),
        "a terminal row alone cannot replace the original source receipt"
    );
    assert!(fixture
        .agent
        .native_completed_capture_manifest(saved.operation, &wrong_repository, &fixture.master,)
        .is_err());
    assert!(
        fixture
            .agent
            .native_completed_capture_manifest(
                saved.operation,
                &upload_session,
                &MasterKey::generate(),
            )
            .is_err()
    );
    let recovered_manifest = fixture.agent.native_completed_capture_manifest(
        saved.operation,
        &upload_session,
        &fixture.master,
    )?;
    let original = fixture.load_original(&saved)?;
    let authority = OriginalDeviceAuthority::open(&fixture, original.clone())?;
    let sink = Arc::new(OriginalRecoverySink {
        original,
        tracker: fixture.tracking.tracker()?,
        authority: authority.clone(),
        scope: saved.selection.capture_scope.clone().unwrap(),
        committed: saved.witness.clone(),
        accepted: Mutex::new(None),
    });
    let recovered = native_capture::resume::reattach_original_capture(
        &fixture.agent,
        saved.operation,
        &saved.selection,
        &fixture.master,
        &recovered_manifest,
        sink.clone(),
        authority,
    )?;
    assert_eq!(recovered.evidence()?["sourceExpectedManifestAuth"], *auth);
    assert_eq!(
        native_capture::verify_completed(
            &fixture.agent,
            saved.operation,
            &upload_session,
            &fixture.master,
            auth,
        )?,
        noland_storage::compact_json_hash(&manifest)?
    );
    let recovery_counters = native_capture::counters(&fixture.agent, saved.operation)?.unwrap();
    assert_eq!(recovery_counters.inventory_nodes, 0);
    assert_eq!(recovery_counters.source_proofs_recorded, 0);
    assert!(recovery_counters.checkpoint_read_bytes > 0);
    assert_no_source_recapture(&fixture, &saved, &before_recovery)?;
    assert_eq!(
        fixture.tracking.call(
            "complete_upload",
            &json!({
                "workId":saved.work["workId"],"generation":saved.work["generation"],"success":true,
            })
        )?["sourceConfirmed"],
        true
    );
    assert_marker_order(&fixture.storage.snapshot());

    let destination = fixture._temporary.path().join("restore-destination");
    fs::create_dir(&destination)?;
    fs::set_permissions(&destination, fs::Permissions::from_mode(0o700))?;
    let restore_id = Uuid::new_v4();
    noland_state_core::native_layout::native_root_layouts(&manifest)?;
    let roots = native_restore_roots(&destination, &manifest)?;
    let held = Arc::new(SourcePath::new(&destination)?.open_directory()?);
    let metadata = held.metadata()?;
    let identity = (metadata.dev(), metadata.ino());
    let preview = NativeRestorePreview::prepare(
        restore_id,
        &manifest,
        &roots,
        &destination,
        identity,
        NativeConflictMode::CreateOnly,
    )?;
    assert!(!preview.has_conflicts());
    let target = destination.clone();
    let control = NativeRestoreControl::approve(
        preview,
        Arc::new(RecoveryAuthority(MasterKey::generate())),
        Arc::new(move || {
            let current = SourcePath::new(&target)?.metadata()?;
            let pinned = held.metadata()?;
            if current.is_dir()
                && !current.is_symlink()
                && (current.dev(), current.ino()) == identity
                && (pinned.dev(), pinned.ino()) == identity
            {
                Ok(())
            } else {
                Err(StateError::Conflict("isolated restore root changed".into()))
            }
        }),
    )?;
    let selection = NativeSelection {
        version: 1,
        file_keys: None,
        roots_fingerprint: control.preview().root_mapping_digest()?,
        destination: Some(destination.clone()),
        destination_identity: Some(identity),
        snapshot_identity: None,
        expected_files: None,
        capture_scope: None,
        coverage: NativeCoverage::SelectedNodes,
        software_instance_id: None,
    };
    let mut operation = OperationRecord {
        operation_id: restore_id,
        kind: "restore".into(),
        app_id: Some(fixture.app.clone()),
        state: "QUEUED".into(),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        last_error: None,
        detail_json: json!({
            "bundle_id":manifest.bundle_id,
            "native_selection":selection,
            "native_manifest_revision":{
                "commit_id":manifest.commit_id,
                "manifest_hash":"blake3:incorrect-frozen-revision",
            },
        }),
    };
    fixture.agent.db.upsert_operation(&operation)?;
    fixture
        .agent
        .native_install_restore_control(restore_id, Arc::new(control))?;
    let session = EphemeralRcloneSession {
        operation_id: restore_id.to_string(),
        provider: "local".into(),
        backend_type: "local".into(),
        remote_name: "fixture".into(),
        root: fixture.storage.inner.root.to_string_lossy().into_owned(),
        config_ini: "[fixture]\ntype = local\n".into(),
        expires_at_unix: 0,
        upload_concurrency: None,
    };
    let error = noland_state_agent::restore::run_native_restore_with_provider(
        &fixture.agent,
        &fixture.app,
        manifest.bundle_id,
        &session,
        &fixture.master,
        restore_id,
        &fixture.storage,
    )
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("original frozen revision"),
        "{error}"
    );
    assert_eq!(fs::read_dir(&destination)?.count(), 0);
    operation.detail_json["native_manifest_revision"]["manifest_hash"] =
        json!(noland_storage::compact_json_hash(&manifest)?);
    fixture.agent.db.upsert_operation(&operation)?;
    noland_state_agent::restore::run_native_restore_with_provider(
        &fixture.agent,
        &fixture.app,
        manifest.bundle_id,
        &session,
        &fixture.master,
        restore_id,
        &fixture.storage,
    )
    .await?;
    let restored = fixture.agent.db.get_operation(restore_id)?.unwrap();
    assert_eq!(
        restored.state, "VALIDATING",
        "host credentials must finalize before COMPLETED"
    );
    assert_eq!(
        restored.detail_json["repository_admission"]["status"],
        "RELEASED"
    );
    assert_eq!(
        restored.detail_json["native_restore_filesystem_committed"],
        true
    );
    assert_eq!(
        restored.detail_json["native_restore_attempts"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let reports = fixture.agent.native_recover_restore(restore_id)?;
    assert!(reports
        .iter()
        .all(|report| report.committed && report.owned_artifacts_clean));
    noland_state_agent::restore::run_native_restore_with_provider(
        &fixture.agent,
        &fixture.app,
        manifest.bundle_id,
        &session,
        &fixture.master,
        restore_id,
        &fixture.storage,
    )
    .await?;
    let recovered = fixture.agent.db.get_operation(restore_id)?.unwrap();
    assert_eq!(
        recovered.detail_json["native_restore_attempts"],
        restored.detail_json["native_restore_attempts"]
    );
    fixture
        .agent
        .native_complete_restore_after_session(restore_id)?;
    assert_eq!(
        fixture.agent.db.get_operation(restore_id)?.unwrap().state,
        "COMPLETED"
    );
    for entry in &manifest.files {
        let root = roots
            .resolve(&entry.logical_root_parsed().unwrap())
            .unwrap();
        let path = root.join(&entry.relative_path);
        match entry.file_type.as_str() {
            "file" => assert_eq!(fs::read(path)?, fixture.initial_files[&entry.relative_path]),
            "directory" => assert!(fs::symlink_metadata(path)?.is_dir()),
            "symlink" => assert_eq!(
                fs::read_link(path)?.to_str(),
                entry.symlink_target.as_deref()
            ),
            other => panic!("unexpected fixture node: {other}"),
        }
    }

    // Only this explicit, frozen application selection permits cloud deletion.
    // The inner provider remains the same confined local fixture repository.
    let deletion = noland_storage::prepare_application_deletion(
        &fixture.storage.inner,
        &fixture.master,
        &BTreeSet::from([fixture.app.clone()]),
        Uuid::new_v4(),
        "isolated-whole-folder-acceptance",
    )
    .await?;
    let lease = noland_storage::RepositoryGuard::acquire(
        &fixture.storage.inner,
        &fixture.master,
        deletion.operation_id,
        "isolated-whole-folder-acceptance",
    )
    .await?;
    noland_storage::execute_full_deletion(&fixture.storage.inner, &fixture.master, &deletion)
        .await?;
    lease.release().await?;
    let catalog = noland_storage::load_catalog(&fixture.storage, &fixture.master).await?;
    assert!(!catalog
        .apps
        .iter()
        .any(|app| app.app_id == fixture.app && !app.bundles.is_empty()));
    assert!(fixture
        .storage
        .stat(&RemoteKey::new(format!(
            "{}/COMMITTED",
            bundle_dir(&fixture.app, manifest.bundle_id)
        )))
        .await?
        .is_none());
    for (relative, bytes) in &fixture.initial_files {
        assert_eq!(fs::read(fixture.source.join(relative))?, *bytes);
    }
    Ok(())
}
