// SPDX-License-Identifier: GPL-3.0-only
//! Offline synthetic device/store fixtures, never native vault or live state.
use super::*;
use quicksave_state::{MemoryVault, WorkspaceStore};
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn drive_oauth_refresh_changes_legacy_retry_identity_without_changing_key() -> Result<()> {
    let access = |token: &str, expiry: i64| quicksave_state::ProviderAccess {
        managed: None,
        provider_id: "synthetic-drive".into(),
        repository_key: [7; 32],
        read_only: false,
        session: json!({
            "operation_id": "synthetic-operation",
            "provider": "google_drive",
            "backend_type": "drive",
            "remote_name": "synthetic",
            "root": "backups",
            "config_ini": format!(
                "[synthetic]\ntype = drive\ntoken = {}\n",
                json!({"access_token": token, "refresh_token": "synthetic-refresh"})
            ),
            "expires_at_unix": expiry,
        }),
    };
    let before = retry_provider_binding(&access("synthetic-before", 1_800_000_000))?;
    let after = retry_provider_binding(&access("synthetic-after", 1_800_003_600))?;
    assert_eq!(before.key_binding, after.key_binding);
    assert_ne!(before.provider_identity, after.provider_identity);
    assert_ne!(before.repository, after.repository);

    let pinned = |token, account: &str, folder: &str| -> Result<_> {
        let mut access = access(token, 1_800_000_000);
        let mut session: noland_rclone_adapter::EphemeralRcloneSession =
            serde_json::from_value(access.session.clone())?;
        session.pin_drive_destination(&noland_rclone_adapter::VerifiedDriveDestination {
            account_id: account.into(),
            folder_id: folder.into(),
        })?;
        assert!(session.root.is_empty());
        assert!(session
            .config_ini
            .contains(&format!("root_folder_id = {folder}")));
        access.session = serde_json::to_value(&session)?;
        retry_provider_binding(&access)
    };
    let original = pinned("synthetic-before", "account_1", "folder_1")?;
    let refreshed = pinned("synthetic-after", "account_1", "folder_1")?;
    assert!(original == refreshed);
    assert!(original != before);
    assert!(original != pinned("synthetic-after", "account_2", "folder_1")?);
    assert!(original != pinned("synthetic-after", "account_1", "folder_2")?);
    Ok(())
}

struct Lease {
    restart_only: bool,
    allowed: AtomicBool,
    revision: u64,
    pack_target: u64,
}
impl NativeRetryLease for Lease {
    fn restart_only(&self) -> bool {
        self.restart_only
    }
    fn revision(&self) -> u64 {
        self.revision
    }
    fn pack_target_bytes(&self) -> u64 {
        self.pack_target
    }
    fn revalidate(&self) -> Result<()> {
        ensure!(
            self.allowed.load(Ordering::Acquire),
            "Synthetic grant revoked"
        );
        Ok(())
    }
}
struct Approval(Arc<Lease>);

pub(crate) fn rclone_fixture_engine(engine: NativeEngine, data: &std::path::Path) -> Result<NativeEngine> {
    let store = WorkspaceStore::open_with_vault(data, Arc::new(MemoryVault::default()))?;
    store.operation_mac(b"isolated rclone fixture")?;
    engine.with_workspace(store)?.with_retry_storage_authority(Arc::new(Approval(Arc::new(Lease {
        restart_only: false,
        allowed: AtomicBool::new(true),
        revision: 1,
        pack_target: noland_state_core::constants::PACK_TARGET,
    }))))
}

impl NativeRetryApproval for Approval {
    fn approve(&self, scope: &RetryScope) -> Result<Arc<dyn NativeRetryLease>> {
        ensure!(
            scope.limits == historical_limits()
                && scope.replay_policy == rs::ReplayPolicy::VerifiedRemotePrefix,
            "Synthetic policy consent does not cover these limits"
        );
        self.0.revalidate()?;
        Ok(self.0.clone())
    }
}
/// Explicit fixture consent over the actual registered root/selection and
/// LocalStorage identity. Persistence is the production device adapter, not a
/// fake checkpoint store. Kept test-only so no production caller can mint it.
pub(crate) fn install_local_fixture(
    engine: &NativeEngine,
    operation: Uuid,
    app: &AppId,
    native: &NativeSelection,
    provider: &noland_storage::LocalStorage,
    master: &MasterKey,
) -> Result<()> {
    use noland_storage::SharedStorageProvider;
    struct LocalLease {
        agent: std::sync::Weak<noland_state_agent::StateAgent>,
        operation: Uuid,
        app: AppId,
        roots: String,
        selection: String,
    }
    impl NativeRetryLease for LocalLease {
        fn revision(&self) -> u64 {
            1
        }
        fn revalidate(&self) -> Result<()> {
            let agent = self.agent.upgrade().context("Fixture source owner ended")?;
            ensure!(
                agent.native_binding_fingerprint(&self.app)? == self.roots,
                "Fixture root authority changed"
            );
            let record = agent
                .db
                .get_operation(self.operation)?
                .context("Fixture operation missing")?;
            ensure!(
                batch_control::hash_serialized(&record.detail_json["native_selection"], 64 << 20)?
                    == self.selection,
                "Fixture original selection changed"
            );
            Ok(())
        }
    }
    struct LocalApproval {
        scope: String,
        lease: Arc<LocalLease>,
    }
    impl NativeRetryApproval for LocalApproval {
        fn approve(&self, scope: &RetryScope) -> Result<Arc<dyn NativeRetryLease>> {
            ensure!(
                batch_control::hash_serialized(scope, 64 << 20)? == self.scope,
                "Fixture approval cannot widen its scope/policy/provider"
            );
            self.lease.revalidate()?;
            Ok(self.lease.clone())
        }
    }
    let parent = engine
        .agent
        .config
        .paths
        .state_root
        .parent()
        .context("Fixture storage parent missing")?;
    let store = match &engine.workspace {
        Some(store) => store.clone(),
        None => WorkspaceStore::open_with_vault(
            &parent.join(format!("fixture-device-{operation}")),
            Arc::new(MemoryVault::default()),
        )?,
    };
    store.operation_mac(b"explicit isolated fixture retry approval")?;
    let identity = serde_json::to_vec(
        &provider
            .storage_identity()
            .context("Fixture provider identity missing")?,
    )?;
    let mut repository = blake3::Hasher::new_keyed(&master.0);
    repository.update(b"noland-repository-cache-v2\0");
    repository.update(&identity);
    let scope = RetryScope {
        operation,
        app: app.as_str().into(),
        provider: "isolated-local-fixture".into(),
        native_selection: serde_json::to_value(native)?,
        repository: hash(repository.finalize().to_hex().as_bytes()),
        provider_identity: hash(&identity),
        key_binding: rs::replay_key_binding(master),
        replay_policy: rs::ReplayPolicy::VerifiedRemotePrefix,
        limits: reader_ceiling_limits(),
    };
    let approval = Arc::new(LocalApproval {
        scope: batch_control::hash_serialized(&scope, 64 << 20)?,
        lease: Arc::new(LocalLease {
            agent: Arc::downgrade(&engine.agent),
            operation,
            app: app.clone(),
            roots: native.roots_fingerprint.clone(),
            selection: batch_control::hash_serialized(&scope.native_selection, 64 << 20)?,
        }),
    });
    let root = PrivateRoot::create(&parent.join("fixture-retry-authorities"))?;
    let owner = open_device_retry_authority(&root, store, scope, approval, true)?;
    engine.agent.native_set_retry_authority(owner)?;
    Ok(())
}

struct Fixture {
    _temp: tempfile::TempDir,
    parent: PrivateRoot,
    store: WorkspaceStore,
    vault: MemoryVault,
    scope: RetryScope,
    lease: Arc<Lease>,
}
impl Fixture {
    fn new() -> Result<Self> {
        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?;
        let vault = MemoryVault::default();
        let store =
            WorkspaceStore::open_with_vault(&base.join("workspace"), Arc::new(vault.clone()))?;
        // Explicit fixture-only initial consent. Production only uses existing.
        store.operation_mac(b"synthetic device initialization")?;
        let parent = PrivateRoot::create(&base.join("owners"))?;
        let scope = RetryScope {
            operation: Uuid::new_v4(),
            app: "quicksave:synthetic".into(),
            provider: "isolated".into(),
            native_selection: json!({"syntheticOriginalRoots":"never a live application"}),
            repository: [5; 32],
            provider_identity: [6; 32],
            key_binding: [7; 32],
            replay_policy: rs::ReplayPolicy::VerifiedRemotePrefix,
            limits: historical_limits(),
        };
        Ok(Self {
            _temp: temp,
            parent,
            store,
            vault,
            scope,
            lease: Arc::new(Lease {
                restart_only: false,
                allowed: AtomicBool::new(true),
                revision: 42,
                pack_target: noland_state_core::constants::PACK_TARGET,
            }),
        })
    }
    fn binding(&self) -> Result<rs::Digest> {
        Ok(hash(&serde_json::to_vec(&(
            batch_control::hash_serialized(&self.scope, 64 << 20)?,
            self.lease.revision(),
        ))?))
    }
    fn open(&self, fresh: bool) -> Result<DeviceRetryAuthority> {
        let store = self.store.clone();
        DeviceRetryAuthority::open(
            &self.parent,
            self.scope.clone(),
            self.binding()?,
            Arc::new(move |messages| store.retry_owner_macs_existing(messages)),
            self.lease.clone(),
            fresh,
        )
    }
    fn header(&self) -> Result<rs::Header> {
        header(&HeaderScope::from(&self.scope), self.lease.revision())
    }
}
fn header(scope: &HeaderScope, revision: u64) -> Result<rs::Header> {
    Ok(rs::Header {
        format: rs::FORMAT.into(),
        operation: scope.operation,
        revision,
        scope_digest: [1; 32],
        native_authority_digest: [2; 32],
        repository: scope.repository,
        provider_identity: scope.provider_identity,
        key_binding: scope.key_binding,
        parent: None,
        capture_policy_digest: capture_policy()?,
        replay_policy: scope.replay_policy,
        limits: scope.limits.clone(),
    })
}

#[test]
fn fresh_start_policy_is_authenticated_and_survives_owner_reopen() -> Result<()> {
    let mut f = Fixture::new()?;
    Arc::get_mut(&mut f.lease).unwrap().restart_only = true;
    let owner = f.open(true)?;
    assert!(owner.restart_only());
    owner.verify_never_prepared()?;
    owner.authorize(&f.header()?)?;
    owner.store(None, b"ownership barrier")?;
    drop(owner);
    // Today's caller cannot reinterpret an old fresh-start capture as resumable.
    Arc::get_mut(&mut f.lease).unwrap().restart_only = false;
    let owner = f.open(false)?;
    assert!(owner.restart_only());
    assert_eq!(owner.load()?.unwrap(), b"ownership barrier");
    let marker = owner.receipts.path().join("restart-only");
    drop(owner);
    std::fs::write(marker, b"forged mode")?;
    assert!(f.open(false).is_err());
    Ok(())
}

#[test]
fn fresh_progress_keeps_revocation_scope_and_full_durable_namespace_checks() -> Result<()> {
    let mut f = Fixture::new()?;
    Arc::get_mut(&mut f.lease).unwrap().restart_only = true;
    let owner = f.open(true)?;
    let header = f.header()?;
    assert!(
        owner.authorize_progress(&header).is_err(),
        "no progress before full admission"
    );
    owner.authorize(&header)?;
    owner.authorize_progress(&header)?;
    let mut other = header.clone();
    other.scope_digest = [99; 32];
    assert!(owner.authorize_progress(&other).is_err());
    f.lease.allowed.store(false, Ordering::Release);
    assert!(owner.authorize_progress(&header).is_err());
    f.lease.allowed.store(true, Ordering::Release);
    std::fs::write(owner.receipts.path().join("foreign"), b"retain")?;
    assert!(owner.authorize(&header).is_err());
    assert!(owner.store(None, b"must not publish").is_err());
    assert_eq!(
        std::fs::read(owner.receipts.path().join("foreign"))?,
        b"retain"
    );
    Ok(())
}

#[test]
fn new_retry_budget_covers_two_maximum_packs_without_expanding_memory() -> Result<()> {
    use noland_state_core::constants::{PACK_MAX, PACK_TARGET};
    let policy = native_retry_policy();
    let current: rs::Limits = serde_json::from_value(policy["limits"].clone())?;
    assert_eq!(PACK_TARGET, 512_u64 << 20);
    assert_eq!(PACK_MAX, 1_u64 << 30);
    assert_eq!(current.disk_bytes, 4_294_967_296);
    assert_eq!(current.cache_bytes, 2_147_614_720);
    assert_eq!(current.cache_bytes, 2 * (PACK_MAX + (64 << 10)));
    assert_eq!(current.cache_packs, 2);
    assert!(current.disk_bytes > current.cache_bytes + PACK_MAX);
    assert!(current.core_memory_bound().unwrap() <= current.memory_bytes);
    let mut unchanged = current.clone();
    unchanged.disk_bytes = 384 << 20;
    unchanged.cache_bytes = 128 << 20;
    assert_eq!(unchanged, historical_reader_ceiling_limits());
    assert!(supported_retry_policy(&policy));
    let fixture = Fixture::new()?;
    assert_eq!(
        Approval(fixture.lease).approved_limits()?,
        historical_limits()
    );

    // No mixed budget/target, arbitrary reader ceiling, or extra consent fields.
    for field in 0..6 {
        let mut changed = policy.clone();
        match field {
            0 => changed["limits"]["disk_bytes"] = json!(384_u64 << 20),
            1 => changed["limits"]["cache_bytes"] = json!(128_u64 << 20),
            2 => changed["packTargetBytes"] = json!(32_u64 << 20),
            3 => changed["limits"]["cache_packs"] = json!(3),
            4 => changed["limits"]["workers"] = json!(1),
            _ => changed["unapproved"] = json!(true),
        }
        assert!(!supported_retry_policy(&changed));
    }
    Ok(())
}

#[test]
fn historical_retry_budgets_reopen_without_scope_key_or_header_migration() -> Result<()> {
    for old_limits in [historical_limits(), historical_reader_ceiling_limits()] {
        for target in [32_u64 << 20, 512_u64 << 20] {
            let mut fixture = Fixture::new()?;
            fixture.scope.limits = old_limits.clone();
            Arc::get_mut(&mut fixture.lease).unwrap().pack_target = target;
            let scope_bytes = serde_json::to_vec(&fixture.scope)?;
            let binding = fixture.binding()?;
            let policy = fixture.scope.policy_for_pack_target(target);
            let policy_bytes = serde_json::to_vec(&policy)?;
            assert!(supported_retry_policy(&policy));
            assert_eq!(serde_json::to_vec(&policy)?, policy_bytes);
            let owner = fixture.open(true)?;
            let key_binding = hash(&owner.journal_secret.0);
            let mut frozen = fixture.header()?;
            frozen.capture_policy_digest = capture_policy_for(target)?;
            owner.authorize(&frozen)?;
            owner.store(None, b"small frozen-budget checkpoint")?;
            drop(owner);

            let reopened = fixture.open(false)?;
            reopened.authorize(&frozen)?;
            assert_eq!(hash(&reopened.journal_secret.0), key_binding);
            assert_eq!(reopened.load()?.unwrap(), b"small frozen-budget checkpoint");
            assert_eq!(serde_json::to_vec(&fixture.scope)?, scope_bytes);
            assert_eq!(fixture.binding()?, binding);
            let mut enlarged = frozen.clone();
            enlarged.limits.disk_bytes = limits().disk_bytes;
            enlarged.limits.cache_bytes = limits().cache_bytes;
            assert!(reopened.authorize(&enlarged).is_err());
            drop(reopened);

            let original_limits = fixture.scope.limits.clone();
            fixture.scope.limits = enlarged.limits;
            assert!(fixture.open(false).is_err());
            fixture.scope.limits = original_limits;
            fixture.open(false)?.authorize(&frozen)?;
        }
    }
    Ok(())
}

#[test]
fn approved_reader_ceiling_keeps_the_exact_first_header_on_reopen() -> Result<()> {
    let mut fixture = Fixture::new()?;
    fixture.scope.limits = reader_ceiling_limits();
    let owner = fixture.open(true)?;
    let mut frozen = fixture.header()?;
    frozen.limits.workers = 1;
    frozen.limits.queued_requests = 1;
    owner.authorize(&frozen)?;
    drop(owner);
    let owner = fixture.open(false)?;
    owner.authorize(&frozen)?;
    let mut changed = frozen.clone();
    changed.limits.remote_bytes += 1;
    assert!(owner.authorize(&changed).is_err());
    if fixture.scope.limits.workers > 1 {
        changed = frozen.clone();
        changed.limits.workers = 2;
        changed.limits.queued_requests = 2;
        assert!(
            owner.authorize(&changed).is_err(),
            "admitted count must not change after first header"
        );
    }
    let mut legacy = native_retry_policy();
    legacy["limits"] = json!(historical_limits());
    assert!(supported_retry_policy(&legacy));
    assert!(supported_retry_policy(&native_retry_policy()));
    legacy["limits"]["remote_bytes"] = json!(u64::MAX);
    assert!(!supported_retry_policy(&legacy));
    Ok(())
}

#[test]
fn early_v4_single_reader_32mib_policy_reopens_without_key_or_header_drift() -> Result<()> {
    let mut f = Fixture::new()?;
    let original_binding = f.binding()?;
    let original_scope = serde_json::to_vec(&f.scope)?;
    Arc::get_mut(&mut f.lease).unwrap().pack_target = 32 << 20;
    let policy = f.scope.policy_for_pack_target(32 << 20);
    assert!(supported_retry_policy(&policy));
    assert_eq!(original_scope, serde_json::to_vec(&f.scope)?);
    assert_eq!(original_binding, f.binding()?);
    let owner = f.open(true)?;
    let mut frozen = f.header()?;
    frozen.capture_policy_digest = capture_policy_for(32 << 20)?;
    owner.authorize(&frozen)?;
    owner.store(None, b"original early-v4 checkpoint")?;
    assert!(owner.authorize(&f.header()?).is_err());
    let replacement = Arc::new(Lease {
        restart_only: false,
        allowed: AtomicBool::new(true),
        revision: f.lease.revision(),
        pack_target: noland_state_core::constants::PACK_TARGET,
    });
    assert!(owner.replace_lease(replacement).is_err());
    drop(owner);
    let reopened = f.open(false)?;
    reopened.authorize(&frozen)?;
    assert_eq!(reopened.load()?.unwrap(), b"original early-v4 checkpoint");
    drop(reopened);
    Arc::get_mut(&mut f.lease).unwrap().pack_target = noland_state_core::constants::PACK_TARGET;
    assert!(
        f.open(false).is_err(),
        "current policy cannot replace the original 32 MiB header"
    );
    let mut widened = policy.clone();
    widened["packTargetBytes"] = json!(64_u64 << 20);
    assert!(!supported_retry_policy(&widened));
    Ok(())
}

#[test]
fn retry_authority_device_cas_reopens_without_journal_and_does_not_read_vault_per_frame(
) -> Result<()> {
    let f = Fixture::new()?;
    let owner = f.open(true)?;
    let before = f.vault.access_log()?;
    owner.authorize(&f.header()?)?;
    assert!(owner.load()?.is_none());
    owner.store(None, b"first original checkpoint")?;
    assert!(owner.store(None, b"stale writer").is_err());
    assert_eq!(owner.load()?.unwrap(), b"first original checkpoint");
    owner.store(
        Some(hash(b"first original checkpoint")),
        b"second original checkpoint",
    )?;
    let encrypted = std::fs::read(owner.receipts.path().join(slot(2)))?;
    assert!(!encrypted
        .windows(26)
        .any(|bytes| bytes == b"second original checkpoint"));
    assert_eq!(before, f.vault.access_log()?);
    assert!(
        owner.checkpoint_allocated_bytes()? <= owner.checkpoint_allocation_bound(MAX_CHECKPOINT)?
    );
    assert!(!exists(&owner.receipts, &slot(1))?);
    // The opaque checkpoint's freshness is not obtained from any journal file.
    assert!(owner.data.names()?.is_empty());
    drop(owner);
    let reopened = f.open(false)?;
    reopened.authorize(&f.header()?)?;
    assert_eq!(reopened.load()?.unwrap(), b"second original checkpoint");
    reopened.store(
        Some(hash(b"second original checkpoint")),
        b"third checkpoint",
    )?;
    Ok(())
}

#[test]
fn retry_authority_compressed_checkpoint_reopens_with_original_cas_digest() -> Result<()> {
    let f = Fixture::new()?;
    let owner = f.open(true)?;
    owner.authorize(&f.header()?)?;
    let bytes = br#"{"completed":"synthetic-receipt","inventory":[]}"#.repeat(20000);
    owner.store(None, &bytes)?;
    let stored = std::fs::metadata(owner.receipts.path().join(slot(1)))?.len();
    assert!(stored < bytes.len() as u64 / 10);
    assert_eq!(owner.load()?.unwrap(), bytes);
    drop(owner);
    let reopened = f.open(false)?;
    assert_eq!(reopened.load()?.unwrap(), bytes);
    assert!(reopened.store(Some(hash(b"wrong")), b"next").is_err());
    reopened.store(Some(hash(&bytes)), b"next")?;
    assert_eq!(reopened.load()?.unwrap(), b"next");
    Ok(())
}

#[test]
fn retry_authority_prepared_ticket_mac_survives_reopen_and_binds_original_owner() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let ticket = b"synthetic bounded native start ticket";
    let owner = fixture.open(true)?;
    let tag = owner
        .prepared_boundary_mac(ticket)?
        .context("Device ticket MAC is required")?;
    assert_ne!(owner.prepared_boundary_mac(b"different ticket")?, Some(tag));
    assert!(owner.prepared_boundary_mac(&[0; 16 * 1024 + 1]).is_err());
    assert!(
        owner.load()?.is_none(),
        "Signing the start ticket must not initialize a capture checkpoint"
    );
    drop(owner);
    let reopened = fixture.open(false)?;
    assert_eq!(reopened.prepared_boundary_mac(ticket)?, Some(tag));
    drop(reopened);
    fixture.scope.operation = Uuid::new_v4();
    let other = fixture.open(true)?;
    assert_ne!(other.prepared_boundary_mac(ticket)?, Some(tag));
    fixture.lease.allowed.store(false, Ordering::Release);
    assert!(other.prepared_boundary_mac(ticket).is_err());
    Ok(())
}

#[test]
fn retry_authority_rejects_checkpoint_replay_missing_anchor_and_missing_device_key() -> Result<()> {
    let f = Fixture::new()?;
    let owner = f.open(true)?;
    owner.authorize(&f.header()?)?;
    owner.store(None, b"one")?;
    let older = std::fs::read(owner.receipts.path().join(slot(1)))?;
    owner.store(Some(hash(b"one")), b"two")?;
    let receipts = owner.receipts.path().to_path_buf();
    drop(owner);
    std::fs::write(receipts.join(slot(2)), older)?;
    assert!(f.open(false).is_err());
    std::fs::remove_file(receipts.join("anchor"))?;
    assert!(f.open(false).is_err());
    assert!(f.open(true).is_err()); // Existing operation never means uninitialized.

    let other = Fixture::new()?;
    let absent = WorkspaceStore::open_with_vault(
        &other
            ._temp
            .path()
            .canonicalize()?
            .join("missing-key-workspace"),
        Arc::new(MemoryVault::default()),
    )?;
    assert!(DeviceRetryAuthority::open(
        &other.parent,
        other.scope.clone(),
        other.binding()?,
        Arc::new(move |messages| absent.retry_owner_macs_existing(messages)),
        other.lease.clone(),
        true
    )
    .is_err());
    Ok(())
}

#[test]
fn retry_authority_rejects_scope_policy_revision_and_concurrent_owners() -> Result<()> {
    let f = Fixture::new()?;
    let owner = f.open(true)?;
    assert!(f.open(false).is_err()); // Nonblocking operation flock, no test hang.
    let original = f.header()?;
    owner.authorize(&original)?;
    type HeaderMutation = Box<dyn Fn(&mut rs::Header)>;
    let mutations: Vec<HeaderMutation> = vec![
        Box::new(|h| h.operation = Uuid::new_v4()),
        Box::new(|h| h.revision += 1),
        Box::new(|h| h.scope_digest[0] ^= 1),
        Box::new(|h| h.native_authority_digest[0] ^= 1),
        Box::new(|h| h.repository[0] ^= 1),
        Box::new(|h| h.provider_identity[0] ^= 1),
        Box::new(|h| h.key_binding[0] ^= 1),
        Box::new(|h| h.capture_policy_digest[0] ^= 1),
        Box::new(|h| h.limits.remote_bytes += 1),
        Box::new(|h| h.limits.disk_bytes += 1),
        Box::new(|h| h.replay_policy = rs::ReplayPolicy::RetainLocalPrefix),
        Box::new(|h| {
            h.parent = Some(rs::ParentBinding {
                bundle: Uuid::new_v4(),
                commit: Uuid::new_v4(),
                manifest_digest: [1; 32],
                index_digest: [2; 32],
            })
        }),
    ];
    for mutate in mutations {
        let mut changed = original.clone();
        mutate(&mut changed);
        assert!(owner.authorize(&changed).is_err());
    }
    f.lease.allowed.store(false, Ordering::Release);
    assert!(owner.authorize(&original).is_err());
    assert!(owner.load().is_err());
    assert!(owner.journal_key().is_err());
    Ok(())
}

#[test]
fn retry_authority_failure_retains_staged_allocation_and_blocks_restart() -> Result<()> {
    let f = Fixture::new()?;
    let owner = f.open(true)?;
    owner.authorize(&f.header()?)?;
    owner.store(None, b"original")?;
    let before = owner.checkpoint_allocated_bytes()?;
    owner.fail_after_checkpoint.store(true, Ordering::Release);
    assert!(owner
        .store(Some(hash(b"original")), &[0x55; 128 * 1024])
        .is_err());
    assert!(owner.checkpoint_allocated_bytes()? > before);
    assert!(owner.load().is_err());
    assert!(owner
        .store(Some(hash(b"original")), b"cannot recover by replacing")
        .is_err());
    assert!(exists(&owner.receipts, &slot(1))? && exists(&owner.receipts, &slot(2))?);
    drop(owner);
    assert!(f.open(false).is_err());
    Ok(())
}

#[test]
fn retry_authority_bounded_load_links_and_root_replacement_fail_closed() -> Result<()> {
    let f = Fixture::new()?;
    let owner = f.open(true)?;
    owner.authorize(&f.header()?)?;
    owner.store(None, b"original")?;
    let checkpoint = owner.receipts.path().join(slot(1));
    std::fs::hard_link(&checkpoint, f.parent.path().join("outside-hardlink"))?;
    assert!(owner.load().is_err());
    std::fs::remove_file(f.parent.path().join("outside-hardlink"))?;
    drop(owner);
    // Reopen observes a new stamp but still authenticates the checkpoint.
    let owner = f.open(false)?;
    let file = std::fs::OpenOptions::new().write(true).open(&checkpoint)?;
    file.set_len(MAX_CHECKPOINT + ENVELOPE_OVERHEAD + 1)?;
    drop(file);
    assert!(owner.load().is_err());
    drop(owner);
    assert!(f.open(false).is_err());

    let f = Fixture::new()?;
    let owner = f.open(true)?;
    let original = owner.data.path().to_path_buf();
    let moved = f.parent.path().join("retained-original-data");
    std::fs::rename(&original, &moved)?;
    std::os::unix::fs::symlink(&moved, &original)?;
    assert!(owner.directory().is_err());
    assert!(moved.is_dir());
    Ok(())
}

#[tokio::test]
async fn retry_authority_native_engine_installs_device_owner_only_with_explicit_original_lease(
) -> Result<()> {
    use noland_state_agent::native_host::NativeCoverage;
    let temp = tempfile::tempdir()?;
    let base = temp.path().canonicalize()?;
    let home = base.join("home");
    std::fs::create_dir(&home)?;
    let data = base.join("workspace");
    let store = WorkspaceStore::open_with_vault(&data, Arc::new(MemoryVault::default()))?;
    store.operation_mac(b"synthetic operation approval")?;
    let engine = NativeEngine::open(&data, &home)?.with_workspace(store)?;
    let id = Uuid::new_v4();
    let app = AppId("quicksave:synthetic".into());
    let native = NativeSelection {
        version: 1,
        file_keys: Some(vec![]),
        roots_fingerprint: "synthetic".into(),
        destination: None,
        destination_identity: None,
        snapshot_identity: Some("original".into()),
        expected_files: None,
        capture_scope: None,
        coverage: NativeCoverage::SelectedNodes,
        software_instance_id: Some("synthetic-instance".into()),
    };
    let private = PrivateAccess::from_access(&quicksave_state::ProviderAccess {
        managed: None,
        provider_id: "synthetic-local".into(),
        repository_key: [0x71; 32],
        read_only: false,
        session: json!({"operation_id":id,"provider":"local","backend_type":"local",
            "remote_name":"fixture","root":base.join("provider-not-opened"),
            "config_ini":"[fixture]\ntype = local\n","expires_at_unix":0,"upload_concurrency":null}),
    })?;
    assert!(engine
        .install_native_retry(id, &app, &native, &private, true)
        .is_err());
    let lease = Arc::new(Lease {
        restart_only: false,
        allowed: AtomicBool::new(true),
        revision: 17,
        pack_target: noland_state_core::constants::PACK_TARGET,
    });
    let engine = engine.with_retry_storage_authority(Arc::new(Approval(lease.clone())))?;
    engine.install_native_retry(id, &app, &native, &private, true)?;
    let owner = engine.retry_storage.lock().unwrap().owners[&id].clone();
    owner.authorize(&header(&owner.scope, 17)?)?;
    owner.store(None, b"original engine checkpoint")?;
    assert_eq!(owner.revision(), 17);
    assert_ne!(owner.journal_secret.0, private.master.0);
    drop(owner);
    engine.clear_native_retry(id)?;
    engine.install_native_retry(id, &app, &native, &private, false)?;
    let owner = engine.retry_storage.lock().unwrap().owners[&id].clone();
    assert_eq!(owner.load()?.unwrap(), b"original engine checkpoint");
    let mut changed = native.clone();
    changed.snapshot_identity = Some("replacement capture".into());
    assert!(engine
        .install_native_retry(id, &app, &changed, &private, false)
        .is_err());
    // The real operation manager owns a bounded blocking worker. Revocation is
    // immediate, but an active worker must keep the native lock registered.
    let (started, entered) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    assert!(engine.agent.operations.spawn(
        id,
        async move {
            let _ = started.send(());
            blocked
                .recv_timeout(std::time::Duration::from_secs(3))
                .unwrap();
        },
        |_| {}
    ));
    tokio::time::timeout(std::time::Duration::from_secs(2), entered).await??;
    engine.revoke_native_retry(id)?;
    engine.agent.operations.cancel(id);
    assert!(owner.load().is_err());
    assert!(owner.directory().is_err());
    assert!(owner.journal_key().is_err());
    assert!(engine.release_retry_operation_authority(id).is_err());
    assert!(engine
        .retry_storage
        .lock()
        .unwrap()
        .owners
        .contains_key(&id));
    release.send(())?;
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while engine.agent.operations.is_running(id) {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await?;
    lease.allowed.store(false, Ordering::Release);
    assert!(owner.load().is_err());
    drop(owner);
    engine.shutdown().await?;
    assert!(engine.retry_storage_operations()?.is_empty());
    Ok(())
}
