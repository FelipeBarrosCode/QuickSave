// SPDX-License-Identifier: GPL-3.0-only
//! Dedicated managed bucket. No ambient AWS configuration, RPC or rclone session.
use async_trait::async_trait;
use bytes::Bytes;
use noland_crypto::MasterKey;
use noland_state_core::{AppId, BundleManifest, Result, StateError};
use noland_storage::{
    DownloadObserver, DownloadStreamConsumer, Health, RemoteEntry, RemoteKey, RemoteMeta,
    SharedStorageProvider, MAX_SMALL_READ_BYTES,
};
use quicksave_faststore::{Binding, Grant, Operation, ReadLease, SignerInput};
use quicksave_state::{ProviderAccess, WorkspaceStore};
use serde_json::{json, Value};
use std::{
    ffi::{c_char, c_int, c_long, c_void},
    io::Write,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

const PAGE: usize = 1000;
const MAX_PAGES: usize = 128;
const MAX_OBJECT: u64 = 128 * 1024 * 1024;
use noland_state_core::constants::PACK_MAX;

fn invalid() -> StateError {
    StateError::Integrity("Invalid managed R2 response".into())
}
fn denied() -> StateError {
    StateError::Storage("Managed R2 access denied".into())
}
fn unavailable() -> StateError {
    StateError::Storage("Managed R2 read unavailable".into())
}

unsafe extern "C" {
    fn qs_r2_ready() -> c_int;
    fn qs_r2_read(
        url: *const c_char,
        head: c_int,
        id: *const c_char,
        secret: *const c_char,
        token: *const c_char,
        timeout: c_long,
        range: *const c_char,
        receive: unsafe extern "C" fn(*const c_char, usize, c_long, *mut c_void) -> usize,
        sink: *mut c_void,
        status: *mut c_long,
        length: *mut i64,
        etag: *mut c_char,
        capacity: usize,
    ) -> c_int;
}

struct Sink {
    range: Option<(u64, u64)>,
    data: Vec<u8>,
    limit: usize,
    stream: Option<mpsc::Sender<Bytes>>,
    streamed: usize,
}
impl Sink {
    fn push(&mut self, status: c_long, bytes: &[u8]) -> bool {
        if let Some(tx) = &self.stream {
            if status == if self.range.is_some() { 206 } else { 200 } {
                if bytes.len() > self.limit.saturating_sub(self.streamed) {
                    return false;
                }
                for chunk in bytes.chunks(16 * 1024) {
                    if tx.blocking_send(Bytes::copy_from_slice(chunk)).is_err() {
                        return false;
                    }
                }
                self.streamed += bytes.len();
                return true;
            }
        }
        let bound = if status == 200 { self.limit } else { 8192 };
        if bytes.len() > bound.saturating_sub(self.data.len())
            || self.data.try_reserve(bytes.len()).is_err()
        {
            return false;
        }
        self.data.extend_from_slice(bytes);
        true
    }
}
unsafe extern "C" fn receive(
    ptr: *const c_char,
    n: usize,
    status: c_long,
    sink: *mut c_void,
) -> usize {
    if n == 0 {
        return 0;
    }
    // Synchronous callback on the blocking worker. No unwind across the C ABI.
    let sink = unsafe { &mut *sink.cast::<Sink>() };
    let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), n) };
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sink.push(status, bytes))) {
        Ok(true) => n,
        _ => 0,
    }
}

fn encode(value: &str, path: bool) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) || (path && b == b'/') {
            out.push(b as char)
        } else {
            use std::fmt::Write;
            write!(out, "%{b:02X}").unwrap();
        }
    }
    out
}
fn key_ok(s: &str) -> bool {
    s.len() <= 1024
        && !s.chars().any(char::is_control)
        && !s.contains('\\')
        && s.split('/').all(|v| !matches!(v, "" | "." | ".."))
}
#[cfg(test)]
#[path = "managed_r2_tests.rs"]
mod tests;

enum Read {
    Get(String),
    Head(String),
    List(String, Option<String>),
}
impl Read {
    fn operation(&self) -> Operation {
        match self {
            Self::Get(_) => Operation::Get,
            Self::Head(_) => Operation::Head,
            Self::List(..) => Operation::List,
        }
    }
    fn suffix(&self) -> Result<String> {
        match self {
            Self::Head(key) | Self::Get(key) if key_ok(key) => {
                Ok(format!("/{}", encode(key, true)))
            }
            Self::List(prefix, token)
                if prefix.is_empty() || prefix.strip_suffix('/').is_some_and(key_ok) =>
            {
                let mut query = String::from("?");
                if let Some(token) = token {
                    query.push_str(&format!("continuation-token={}&", encode(token, false)));
                }
                Ok(format!(
                    "{query}list-type=2&max-keys={PAGE}&prefix={}",
                    encode(prefix, false)
                ))
            }
            _ => Err(StateError::UnsafePath("Invalid managed object key".into())),
        }
    }
}
struct Reply {
    etag: Option<String>,
    signed_by: Option<Arc<Grant>>,
    status: c_long,
    size: i64,
    body: Vec<u8>,
}
fn perform(s: SignerInput<'_>, op: Operation, suffix: &str, sink: &mut Sink) -> Result<Reply> {
    // Large pack streams may take minutes; never run past this grant's safe deadline.
    let cap = if sink.stream.is_some() {
        840_000
    } else {
        30_000
    };
    let timeout = s.remaining.as_millis().min(cap) as c_long;
    if timeout == 0 || s.region != "auto" {
        return Err(denied());
    }
    // Binding and credentials were validated as canonical DNS/bucket, hex and Base64.
    let url = format!("{}/{}{}\0", s.endpoint, s.bucket, suffix);
    let id = Zeroizing::new(format!("{}\0", s.access_key_id));
    let secret = Zeroizing::new(format!("{}\0", s.secret_access_key));
    let token = Zeroizing::new(format!("x-amz-security-token: {}\0", s.session_token));
    let (mut status, mut size) = (0, -1);
    let mut tag = [0u8; 257];
    let range = sink
        .range
        .map(|(start, length)| format!("{start}-{}\0", start + length - 1));
    // All buffers remain live through curl_easy_cleanup. No callbacks escape this call.
    let ok = unsafe {
        qs_r2_read(
            url.as_ptr().cast(),
            (op == Operation::Head).into(),
            id.as_ptr().cast(),
            secret.as_ptr().cast(),
            token.as_ptr().cast(),
            timeout,
            range
                .as_ref()
                .map_or(std::ptr::null(), |v| v.as_ptr().cast()),
            receive,
            std::ptr::from_mut(sink).cast(),
            &mut status,
            &mut size,
            tag.as_mut_ptr().cast(),
            tag.len(),
        )
    };
    if ok == 0 {
        return Err(unavailable());
    }
    Ok(Reply {
        etag: std::ffi::CStr::from_bytes_until_nul(&tag)
            .ok()
            .and_then(|s| s.to_str().ok())
            .filter(|s| {
                (3..=256).contains(&s.len())
                    && s.starts_with('"')
                    && s.ends_with('"')
                    && s.as_bytes()[1..s.len() - 1]
                        .iter()
                        .all(|c| c.is_ascii_graphic() && *c != b'"')
            })
            .map(str::to_owned),
        signed_by: None,
        status,
        size,
        body: std::mem::take(&mut sink.data),
    })
}

struct Lease {
    binding: Binding,
    grants: Arc<ReadLease>,
    read_only: bool,
    store: WorkspaceStore,
    revision: u64,
}
impl Lease {
    fn check(&self, grant: &Grant, op: Operation) -> Result<()> {
        let id = self.binding.profile_id();
        let doc = self.store.metadata_document().map_err(|_| denied())?;
        if !doc.providers.iter().any(|p| {
            p.id == id
                && p.kind == "faststore"
                && p.status != "disconnected"
                && p.read_only == self.read_only
                && p.authority_revision == self.revision
        }) {
            return Err(denied());
        }
        grant
            .with_credentials(&self.binding, op, |_| ())
            .map_err(|_| denied())
    }
}
enum Transport {
    Signed(Lease),
    #[cfg(test)]
    Fixture(Box<dyn Fn(&Read) -> Result<Reply> + Send + Sync>),
}
struct Client {
    transport: Transport,
    revoked: AtomicBool,
    range_get: bool,
}
impl Client {
    fn revoke(&self) -> StateError {
        self.revoked.store(true, Ordering::Release);
        denied()
    }
    fn check_reply(&self, reply: &Reply, op: Operation) -> Result<()> {
        match &self.transport {
            Transport::Signed(lease) => {
                let grant = reply.signed_by.as_deref().ok_or_else(|| self.revoke())?;
                lease.check(grant, op).map_err(|_| self.revoke())?;
            }
            #[cfg(test)]
            Transport::Fixture(_) => (),
        }
        if self.revoked.load(Ordering::Acquire) {
            return Err(denied());
        }
        Ok(())
    }

    fn request(
        &self,
        read: Read,
        limit: usize,
        stream: Option<mpsc::Sender<Bytes>>,
        range: Option<(u64, u64)>,
    ) -> Result<Reply> {
        if let Some((start, len)) = range {
            if !self.range_get
                || !matches!(read, Read::Get(_))
                || stream.is_none()
                || len == 0
                || len != limit as u64
                || start.checked_add(len).is_none_or(|end| end > PACK_MAX)
            {
                return Err(invalid());
            }
        }
        let mut sink = Sink {
            range,
            data: Vec::new(),
            limit,
            stream,
            streamed: 0,
        };
        let suffix = read.suffix()?;
        let op = read.operation();
        if self.revoked.load(Ordering::Acquire)
            || sink.stream.as_ref().is_some_and(mpsc::Sender::is_closed)
        {
            return Err(denied());
        }
        let reply = match &self.transport {
            Transport::Signed(lease) => {
                let grant = lease
                    .grants
                    .checkout(|key| {
                        anyhow::ensure!(
                            !self.revoked.load(Ordering::Acquire),
                            "Managed reader revoked"
                        );
                        lease.store.validate_faststore_read(
                            &lease.binding,
                            lease.revision,
                            lease.read_only,
                            key,
                        )
                    })
                    .map_err(|_| self.revoke())?;
                lease.check(&grant, op).map_err(|_| self.revoke())?;
                if self.revoked.load(Ordering::Acquire)
                    || sink.stream.as_ref().is_some_and(mpsc::Sender::is_closed)
                {
                    return Err(denied());
                }
                let mut reply = grant
                    .with_credentials(&lease.binding, op, |s| perform(s, op, &suffix, &mut sink))
                    .map_err(|_| self.revoke())??;
                reply.signed_by = Some(grant);
                reply
            }
            #[cfg(test)]
            Transport::Fixture(f) => {
                let mut reply = f(&read)?;
                if sink.stream.is_some() {
                    if !sink.push(reply.status, &reply.body) && !matches!(reply.status, 401 | 403) {
                        return Err(invalid());
                    }
                    reply.body = std::mem::take(&mut sink.data);
                }
                reply
            }
        };
        if matches!(reply.status, 401 | 403) {
            self.revoked.store(true, Ordering::Release);
        }
        if self.revoked.load(Ordering::Acquire) {
            return Err(denied());
        }
        self.check_reply(&reply, op)?;
        match reply.status {
            // HEAD has no error code body: confirm absence with an exact GET.
            404 if op == Operation::Head => Ok(reply),
            404 if op == Operation::Get
                && reply.body.len() <= 8192
                && (reply.size == -1 || reply.size == reply.body.len() as i64) =>
            {
                let doc = xml(&reply.body)?;
                let root = doc.root_element();
                if root.has_tag_name("Error") && field(root, "Code")? == "NoSuchKey" {
                    Err(StateError::NotFound("Managed object absent".into()))
                } else {
                    Err(unavailable())
                }
            }
            200 | 206 if sink.stream.is_some() => {
                if op != Operation::Get
                    || (reply.status == 206) != range.is_some()
                    || range.is_some_and(|(_, len)| len != sink.streamed as u64)
                    || sink.streamed == 0
                    || reply.size != sink.streamed as i64
                    || !reply.body.is_empty()
                {
                    return Err(invalid());
                }
                Ok(reply)
            }
            200 if op == Operation::Head && reply.size >= 0 && reply.body.is_empty() => Ok(reply),
            200 if op != Operation::Head
                && reply.body.len() <= limit
                && (reply.size == -1 || reply.size == reply.body.len() as i64) =>
            {
                Ok(reply)
            }
            200 => Err(invalid()),
            429 => Err(StateError::Storage("Managed R2 rate limited".into())),
            500..=599 => Err(StateError::Storage("Managed R2 temporary failure".into())),
            _ => Err(unavailable()),
        }
    }
}
pub(super) struct Reader {
    downloads: Arc<noland_storage::AdaptiveConcurrency>,
    client: Arc<Client>,
    bucket: String,
    pub(super) master: MasterKey,
}
impl Reader {
    pub(super) fn transfer_session(
        &self,
        job: uuid::Uuid,
        backup: bool,
        guard: Arc<dyn Fn() -> anyhow::Result<()> + Send + Sync>,
    ) -> Result<(
        noland_rclone_adapter::EphemeralRcloneSession,
        noland_storage::NativeR2RenewalRegistration,
    )> {
        let client = self.client.clone();
        let renew = Arc::new(move || {
            let lease = match &client.transport {
                Transport::Signed(lease) => lease,
                #[cfg(test)]
                Transport::Fixture(_) => return Err(denied()),
            };
            let grant = lease
                .grants
                .transfer_grant(backup, |key| {
                    guard()?;
                    lease.store.validate_faststore_read(
                        &lease.binding,
                        lease.revision,
                        lease.read_only,
                        key,
                    )?;
                    anyhow::ensure!(
                        !backup
                            || (!lease.read_only
                                && lease.store.provider_writable(&lease.binding.profile_id())?),
                        "FastStore backup approval required"
                    );
                    Ok(())
                })
                .map_err(|_| denied())?;
            grant.with_credentials(&lease.binding,if backup {Operation::Put} else {Operation::Get},|s| {
                noland_rclone_adapter::EphemeralRcloneSession {
                    operation_id: job.to_string(),provider:noland_rclone_adapter::ProviderKind::FastStore.as_str().into(),backend_type:"s3".into(),
                    remote_name:"faststore".into(),root:s.bucket.into(),upload_concurrency:None,
                    expires_at_unix:chrono::Utc::now().timestamp()+s.remaining.as_secs() as i64,
                    config_ini:format!("[faststore]\ntype = s3\nprovider = Cloudflare\nendpoint = {}\nregion = auto\nno_check_bucket = true\naccess_key_id = {}\nsecret_access_key = {}\nsession_token = {}\n",s.endpoint,s.access_key_id,s.secret_access_key,s.session_token),
                }
            }).map_err(|_|denied())
        });
        let session = renew()?;
        let registration = noland_storage::register_native_r2_renewal(&session, renew)?;
        Ok((session, registration))
    }
    pub(super) fn open(
        access: &ProviderAccess,
        store: Option<&WorkspaceStore>,
    ) -> anyhow::Result<Self> {
        use anyhow::{ensure, Context};
        let managed = access
            .managed
            .as_ref()
            .context("Missing managed authority")?;
        ensure!(
            access.session["native_faststore_read_only"] == true && unsafe { qs_r2_ready() } != 0,
            crate::ProviderProbeFailure::FastStoreTransferUnavailable
        );
        let lease = Lease {
            binding: managed.binding().clone(),
            grants: Arc::new(ReadLease::new(
                managed.read_lease(&access.provider_id)?,
                managed.binding(),
                &access.repository_key,
            )?),
            read_only: access.read_only,
            store: store.context("Missing managed workspace")?.clone(),
            revision: access.session["native_authority_revision"]
                .as_u64()
                .context("Missing managed revision")?,
        };
        Ok(Self {
            downloads: noland_storage::AdaptiveConcurrency::new(4, 1, 4),
            bucket: lease.binding.bucket.clone(),
            client: Arc::new(Client {
                range_get: lease.binding.capabilities.range_get,
                transport: Transport::Signed(lease),
                revoked: AtomicBool::new(false),
            }),
            master: MasterKey::from_bytes(access.repository_key),
        })
    }
    async fn request(&self, read: Read, limit: usize) -> Result<Reply> {
        self.transfer(read, limit, None, None).await
    }
    async fn transfer(
        &self,
        read: Read,
        limit: usize,
        stream: Option<mpsc::Sender<Bytes>>,
        range: Option<(u64, u64)>,
    ) -> Result<Reply> {
        // A cancelled future cannot stop a running curl call. Keep its slot until cleanup.
        static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
        let slot = SLOTS.acquire().await.map_err(|_| unavailable())?;
        let client = self.client.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            client.request(read, limit, stream, range)
        })
        .await
        .map_err(|_| unavailable())?;
        result
    }
    pub(super) async fn catalog(&self, id: &str) -> anyhow::Result<Value> {
        let started = chrono::Utc::now();
        let (catalog, pending) = tokio::try_join!(
            noland_storage::load_catalog_if_present(self, &self.master),
            noland_storage::pending_deletions(self, &self.master)
        )
        .map_err(crate::native::public_source_error)?;
        let mut value =
            serde_json::to_value(catalog.ok_or(crate::ProviderProbeFailure::MissingCatalogHead)?)?;
        value["pending_deletions"] = Value::Array(
            pending
                .iter()
                .map(|plan| {
                    let names = plan
                        .targets
                        .iter()
                        .map(|target| &target.name)
                        .collect::<Vec<_>>();
                    json!({"plan_id":plan.plan_id, "names":names})
                })
                .collect(),
        );
        value["catalog_freshness"] = json!({
            "source":"live_remote_validation", "refresh_started_at":started,
            "observed_at":chrono::Utc::now(), "coalesced":false,
            "authoritative_for_execution":false
        });
        crate::catalog_control::catalog_projection_from_rpc(id, &value, &Default::default())
    }
    pub(super) async fn manifest(
        &self,
        app: &AppId,
        bundle: uuid::Uuid,
    ) -> anyhow::Result<BundleManifest> {
        let manifest = noland_storage::read_committed_manifest(self, &self.master, app, bundle)
            .await
            .map_err(crate::native::public_source_error)?;
        anyhow::ensure!(
            manifest.files.len() <= crate::native::MAX_MANIFEST_FILES,
            "Managed manifest too large"
        );
        Ok(manifest)
    }
}

fn field<'a>(node: roxmltree::Node<'a, '_>, name: &str) -> Result<&'a str> {
    let mut fields = node.children().filter(|n| n.has_tag_name(name));
    let f = fields.next().ok_or_else(invalid)?;
    if fields.next().is_some() || f.children().count() > 1 || f.children().any(|n| !n.is_text()) {
        return Err(invalid());
    }
    Ok(f.text().unwrap_or(""))
}
fn xml(data: &[u8]) -> Result<roxmltree::Document<'_>> {
    let text = std::str::from_utf8(data).map_err(|_| invalid())?;
    roxmltree::Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 50000,
        },
    )
    .map_err(|_| invalid())
}
fn parse_page(
    data: &[u8],
    bucket: &str,
    prefix: &str,
    entries: &mut Vec<RemoteEntry>,
) -> Result<Option<String>> {
    let doc = xml(data)?;
    let root = doc.root_element();
    if !root.has_tag_name("ListBucketResult")
        || field(root, "Name")? != bucket
        || field(root, "Prefix")? != prefix
        || root
            .children()
            .any(|n| n.has_tag_name("CommonPrefixes") || n.has_tag_name("EncodingType"))
    {
        return Err(invalid());
    }
    let before = entries.len();
    for item in root.children().filter(|n| n.has_tag_name("Contents")) {
        let key = field(item, "Key")?;
        if !key_ok(key)
            || !key.starts_with(prefix)
            || entries.last().is_some_and(|last| last.key.as_str() >= key)
            || entries.len() - before >= PAGE
        {
            return Err(invalid());
        }
        entries.push(RemoteEntry {
            key: RemoteKey::new(key),
            size: field(item, "Size")?.parse().map_err(|_| invalid())?,
            is_prefix: false,
        });
    }
    if field(root, "KeyCount")?.parse::<usize>().ok() != Some(entries.len() - before) {
        return Err(invalid());
    }
    match field(root, "IsTruncated")? {
        "false"
            if !root
                .children()
                .any(|n| n.has_tag_name("NextContinuationToken")) =>
        {
            Ok(None)
        }
        "true" if entries.len() > before => {
            let token = field(root, "NextContinuationToken")?;
            if token.is_empty() || token.len() > 4096 || token.chars().any(char::is_control) {
                return Err(invalid());
            }
            Ok(Some(token.into()))
        }
        _ => Err(invalid()),
    }
}

#[async_trait]
impl SharedStorageProvider for Reader {
    async fn health_check(&self) -> Result<Health> {
        let page = self
            .request(Read::List(String::new(), None), 2 * 1024 * 1024)
            .await?;
        parse_page(&page.body, &self.bucket, "", &mut Vec::new())?;
        Ok(Health {
            ok: true,
            provider: "cloudflare-r2".into(),
            detail: "managed bucket listed".into(),
        })
    }
    async fn stat(&self, key: &RemoteKey) -> Result<Option<RemoteMeta>> {
        match self.request(Read::Head(key.0.clone()), 0).await {
            Ok(r) if r.status == 404 => match self.request(Read::Get(key.0.clone()), 0).await {
                Err(StateError::NotFound(_)) => Ok(None),
                Err(e) => Err(e),
                Ok(_) => Err(invalid()),
            },
            Ok(r) => Ok(Some(RemoteMeta {
                key: key.clone(),
                size: r.size as u64,
            })),
            Err(e) => Err(e),
        }
    }
    async fn read_small(&self, key: &RemoteKey, limit: u64) -> Result<Vec<u8>> {
        if limit > MAX_SMALL_READ_BYTES {
            return Err(invalid());
        }
        Ok(self
            .request(Read::Get(key.0.clone()), limit.min(MAX_OBJECT) as usize)
            .await?
            .body)
    }
    async fn prepare_download(&self, _: u64) -> Option<noland_storage::link::Profile> {
        // No external speed probe or process-global link history. Budget one
        // MiB per extra round trip as a planning cost, not a measured speed.
        self.client
            .range_get
            .then(|| noland_storage::link::Profile {
                bytes_per_sec: 1 << 20,
                latency_us: 1_000_000,
                slots: self.downloads.current(),
            })
    }
    fn supports_streaming_downloads(&self) -> bool {
        true
    }
    async fn download_stream_observed(
        &self,
        key: &RemoteKey,
        _scratch: &Path,
        consumer: &dyn DownloadStreamConsumer,
        observer: Option<&(dyn DownloadObserver + '_)>,
    ) -> Result<()> {
        let _permit = self.downloads.acquire().await?;
        let started = std::time::Instant::now();
        let range = consumer.byte_range();
        if !key_ok(key.as_str()) {
            return Err(denied());
        }
        if let Some(observer) = observer {
            observer.transfer_started()?;
        }
        consumer.restart().await?;
        // Backpressure limits queued ciphertext to four curl-sized chunks. Dropping
        // the receiver also unblocks a cancelled worker without retrying its GET.
        let (tx, mut rx) = mpsc::channel::<Bytes>(4);
        let pump = async move {
            let mut total = 0u64;
            let mut reported = 0;
            while let Some(chunk) = rx.recv().await {
                if self.client.revoked.load(Ordering::Acquire) {
                    return Err(denied());
                }
                consumer.write(&chunk).await?;
                total += chunk.len() as u64;
                if total - reported >= 1024 * 1024 {
                    if let Some(observer) = observer {
                        observer.transfer_progress(total)?;
                    }
                    reported = total;
                }
            }
            Ok((total, reported))
        };
        // Channel EOF alone is not a completed request. Require final HTTP length,
        // grant and workspace validation before asking No Land to finish the pack.
        let (reply, (total, reported)) = tokio::try_join!(
            self.transfer(
                Read::Get(key.0.clone()),
                range.map_or(PACK_MAX, |(_, len)| len) as usize,
                Some(tx),
                range
            ),
            pump
        )?;
        if total != reply.size as u64 {
            return Err(invalid());
        }
        if let Some(observer) = observer.filter(|_| total != reported) {
            observer.transfer_progress(total)?;
        }
        if self.client.revoked.load(Ordering::Acquire) {
            return Err(denied());
        }
        let client = self.client.clone();
        tokio::task::spawn_blocking(move || client.check_reply(&reply, Operation::Get))
            .await
            .map_err(|_| unavailable())??;
        consumer.finish().await?;
        self.downloads.record_success(total, started.elapsed());
        Ok(())
    }
    async fn download(&self, key: &RemoteKey, dest: &Path) -> Result<()> {
        let parent = dest.parent().ok_or_else(denied)?;
        let name = dest
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(denied)?;
        let root = quicksave_platform::SafeRoot::open(parent).map_err(|_| denied())?;
        let data = self
            .request(Read::Get(key.0.clone()), MAX_OBJECT as usize)
            .await?
            .body;
        root.write_new(name, |file| Ok(file.write_all(&data)?))
            .map_err(|_| denied())
    }
    async fn list_prefix(&self, prefix: &RemoteKey) -> Result<Vec<RemoteEntry>> {
        let prefix = if prefix.0.is_empty() {
            String::new()
        } else {
            format!("{}/", prefix.0.strip_suffix('/').unwrap_or(&prefix.0))
        };
        let mut out = Vec::new();
        let mut token = None;
        let mut seen = std::collections::HashSet::new();
        for _ in 0..MAX_PAGES {
            let r = self
                .request(Read::List(prefix.clone(), token), 2 * 1024 * 1024)
                .await?;
            token = parse_page(&r.body, &self.bucket, &prefix, &mut out)?;
            match &token {
                None => return Ok(out),
                Some(t) if seen.insert(t.clone()) => (),
                _ => return Err(invalid()),
            }
        }
        Err(invalid())
    }
    async fn ensure_root(&self) -> Result<()> {
        Err(denied())
    }
    async fn upload_immutable_bulk_observed(
        &self,
        _: &[noland_storage::ImmutableUpload],
        _: Option<&(dyn noland_storage::ImmutableUploadObserver + '_)>,
    ) -> Result<Vec<RemoteMeta>> {
        Err(denied())
    }
    async fn upload_immutable(&self, _: &Path, _: &RemoteKey) -> Result<RemoteMeta> {
        Err(denied())
    }
    async fn put_small_versioned(&self, _: Bytes, _: &RemoteKey) -> Result<RemoteMeta> {
        Err(denied())
    }
    async fn check_full_deletion_support(&self) -> Result<()> {
        Err(denied())
    }
    async fn remove_empty_bundle(&self, _: &AppId, _: uuid::Uuid) -> Result<()> {
        Err(denied())
    }
}
