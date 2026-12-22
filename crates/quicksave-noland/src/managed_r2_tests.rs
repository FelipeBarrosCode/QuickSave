// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use std::{collections::BTreeMap, fs, sync::atomic::AtomicUsize};
use uuid::Uuid;

fn fixture(f: impl Fn(&Read) -> Result<Reply> + Send + Sync + 'static) -> Reader {
    Reader {
        downloads: noland_storage::AdaptiveConcurrency::new(4, 1, 4),
        bucket: "fixture".into(),
        master: MasterKey::generate(),
        client: Arc::new(Client {
            transport: Transport::Fixture(Box::new(f)),
            range_get: true,
            revoked: AtomicBool::new(false),
        }),
    }
}
fn reply(status: c_long, body: &[u8]) -> Result<Reply> {
    Ok(Reply {
        signed_by: None,
        etag: None,
        status,
        size: body.len() as i64,
        body: body.to_vec(),
    })
}
#[tokio::test]
async fn ranges_require_exact_partial_responses() {
    for (status, body, ok) in [
        (206, &b"abc"[..], true),
        (200, b"abc", false),
        (206, b"ab", false),
        (206, b"abcd", false),
    ] {
        let reader = fixture(move |_| reply(status, body));
        let (tx, mut rx) = mpsc::channel(2);
        let result = reader
            .transfer(Read::Get("packs/a.pack".into()), 3, Some(tx), Some((7, 3)))
            .await;
        assert_eq!(result.is_ok(), ok);
        if ok {
            assert_eq!(rx.recv().await.unwrap(), &b"abc"[..]);
        }
    }
}
fn page(prefix: &str, keys: &[(&str, usize)], next: Option<&str>) -> String {
    let items = keys
        .iter()
        .map(|(key, size)| format!("<Contents><Key>{key}</Key><Size>{size}</Size></Contents>"))
        .collect::<String>();
    let continuation = next
        .map(|s| format!("<NextContinuationToken>{s}</NextContinuationToken>"))
        .unwrap_or_default();
    format!("<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>fixture</Name><Prefix>{prefix}</Prefix><KeyCount>{}</KeyCount>{items}<IsTruncated>{}</IsTruncated>{continuation}</ListBucketResult>",keys.len(),next.is_some())
}
#[test]
fn signer_and_exact_targets() {
    assert_ne!(unsafe { qs_r2_ready() }, 0);
    let get = Read::Get("x/é +%?#".into());
    assert_eq!(get.operation(), Operation::Get);
    assert_eq!(get.suffix().unwrap(), "/x/%C3%A9%20%2B%25%3F%23");
    assert_eq!(Read::Head("x".into()).operation(), Operation::Head);
    let list = Read::List("x/".into(), Some("a+/=".into()));
    assert_eq!(list.operation(), Operation::List);
    assert_eq!(
        list.suffix().unwrap(),
        "?continuation-token=a%2B%2F%3D&list-type=2&max-keys=1000&prefix=x%2F"
    );
    for key in ["", "/x", "x//y", "x/..", "./x", "x\\y", "x\0", "x\n", "a/"] {
        assert!(Read::Get(key.into()).suffix().is_err());
    }
    let mut sink = Sink {
        range: None,
        data: vec![],
        limit: 2,
        stream: None,
        streamed: 0,
    };
    let bytes = [0u8; 3];
    assert_eq!(
        unsafe {
            receive(
                bytes.as_ptr().cast(),
                3,
                200,
                std::ptr::from_mut(&mut sink).cast(),
            )
        },
        0
    );
    assert!(sink.data.is_empty());
}
#[tokio::test]
async fn recursive_pages_require_progress_and_exact_scope() {
    for looped in [false, true] {
        let r = fixture(move |read| {
            let Read::List(prefix, token) = read else {
                panic!()
            };
            assert_eq!(prefix, "x/");
            let key = match token.as_deref() {
                None => "x/a",
                Some("+/=") => "x/b",
                _ => panic!(),
            };
            reply(
                200,
                page(
                    prefix,
                    &[(key, 9)],
                    (looped || token.is_none()).then_some("+/="),
                )
                .as_bytes(),
            )
        });
        let result = r.list_prefix(&RemoteKey::new("x")).await;
        if looped {
            assert!(result.is_err())
        } else {
            let entries = result.unwrap();
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[1].key.as_str(), "x/b");
        }
    }
    let valid = page("x/", &[("x/b", 1)], None);
    for bad in [
        valid.replace("fixture", "wrong"),
        valid.replace("<Prefix>x/", "<Prefix>y/"),
        valid.replace("x/b", "y/b"),
        valid.replace("x/b", "x/.."),
        valid.replace("false", "true"),
        valid.replace("Count>1", "Count>2"),
        valid.replace("<Name>", "<Name>fixture</Name><Name>"),
        format!("<!DOCTYPE ListBucketResult [<!ENTITY x 'test'>]>{valid}"),
        page("x/", &[("x/b", 1), ("x/b", 1)], None),
        page("x/", &[("x/b", 1), ("x/a", 1)], None),
    ] {
        assert!(parse_page(bad.as_bytes(), "fixture", "x/", &mut vec![]).is_err());
    }
}
#[tokio::test]
async fn auth_is_sticky_and_absence_requires_evidence() {
    let key = RemoteKey::new("x");
    for status in [401, 403] {
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let r = fixture(move |_| {
            count.fetch_add(1, Ordering::Relaxed);
            reply(status, b"")
        });
        assert!(r.stat(&key).await.is_err());
        assert!(r.health_check().await.is_err());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }
    for status in [301, 307, 404, 429, 500] {
        let r = fixture(move |_| reply(status, b"<Error><Code>NoSuchBucket</Code></Error>"));
        assert!(r.stat(&key).await.is_err());
        assert!(r.health_check().await.is_err());
    }
    let absent = fixture(|_| reply(404, b"<Error><Code>NoSuchKey</Code></Error>"));
    assert!(absent.stat(&key).await.unwrap().is_none());
    assert!(matches!(
        absent.read_small(&key, 4).await,
        Err(StateError::NotFound(_))
    ));
    assert!(fixture(|_| reply(200, b"abc"))
        .read_small(&key, 2)
        .await
        .is_err());
    assert!(fixture(|_| Ok(Reply {
        signed_by: None,
        etag: None,
        status: 200,
        size: 4,
        body: vec![0]
    }))
    .read_small(&key, 4)
    .await
    .is_err());
}
#[tokio::test]
async fn no_mutations_or_local_replacement() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let dest = root.join("target");
    let key = RemoteKey::new("x");
    let r = fixture(|_| panic!("unexpected transport"));
    assert!(r.list_prefix(&RemoteKey::new("x//")).await.is_err());
    assert!(r.ensure_root().await.is_err());
    assert!(r.upload_immutable(&dest, &key).await.is_err());
    assert!(r.upload_immutable_bulk(&[]).await.is_err());
    assert!(r.put_small_versioned(Bytes::new(), &key).await.is_err());
    assert!(r.delete_object(&key).await.is_err());
    assert!(r.check_full_deletion_support().await.is_err());
    assert!(r
        .remove_empty_bundle(&AppId::desktop("fixture"), Uuid::new_v4())
        .await
        .is_err());
    let r = fixture(|read| {
        if matches!(read, Read::Head(_)) {
            Ok(Reply {
                signed_by: None,
                etag: None,
                status: 200,
                size: 6,
                body: vec![],
            })
        } else {
            reply(200, b"packed")
        }
    });
    assert_eq!(r.stat(&key).await.unwrap().unwrap().size, 6);
    r.download(&key, &dest).await.unwrap();
    assert_eq!(fs::read(&dest).unwrap(), b"packed");
    fs::write(&dest, b"existing").unwrap();
    let link = root.join("link");
    std::os::unix::fs::symlink(&dest, &link).unwrap();
    for p in [&dest, &link] {
        assert!(r.download(&key, p).await.is_err());
    }
    assert_eq!(fs::read(dest).unwrap(), b"existing");
}

#[derive(Default)]
struct StreamProbe {
    bytes: std::sync::Mutex<Vec<u8>>,
    progress: std::sync::Mutex<Vec<u64>>,
    finished: AtomicBool,
    fail_write: bool,
    fail_progress: bool,
    revoke_on_progress: Option<Arc<Client>>,
}
#[async_trait]
impl DownloadStreamConsumer for StreamProbe {
    async fn restart(&self) -> Result<()> {
        self.bytes.lock().unwrap().clear();
        Ok(())
    }
    async fn write(&self, bytes: &[u8]) -> Result<()> {
        if self.fail_write {
            return Err(denied());
        }
        assert!(bytes.len() <= 16 * 1024);
        self.bytes.lock().unwrap().extend_from_slice(bytes);
        Ok(())
    }
    async fn finish(&self) -> Result<()> {
        self.finished.store(true, Ordering::Release);
        Ok(())
    }
}
impl DownloadObserver for StreamProbe {
    fn transfer_started(&self) -> Result<()> {
        self.progress.lock().unwrap().push(0);
        Ok(())
    }
    fn transfer_progress(&self, total: u64) -> Result<()> {
        if let Some(client) = &self.revoke_on_progress {
            client.revoked.store(true, Ordering::Release);
        }
        if self.fail_progress {
            return Err(denied());
        }
        self.progress.lock().unwrap().push(total);
        Ok(())
    }
}
#[tokio::test]
async fn streaming_is_ordered_bounded_and_stops_on_consumer_or_observer_error() {
    let tmp = tempfile::tempdir().unwrap();
    let scratch = tmp.path().join("sentinel");
    fs::write(&scratch, b"unchanged").unwrap();
    let payload: Vec<u8> = (0..=255).cycle().take(2 * 1024 * 1024 + 17).collect();
    let expected = payload.clone();
    let reader = fixture(move |_| reply(200, &payload));
    assert!(reader.supports_streaming_downloads());
    for (fail_write, fail_progress) in [(true, false), (false, true), (false, false)] {
        let probe = StreamProbe {
            fail_write,
            fail_progress,
            ..Default::default()
        };
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            reader.download_stream_observed(
                &RemoteKey::new("pack"),
                &scratch,
                &probe,
                Some(&probe),
            ),
        )
        .await
        .unwrap();
        assert_eq!(result.is_ok(), !fail_write && !fail_progress);
        assert_eq!(probe.finished.load(Ordering::Acquire), result.is_ok());
        if result.is_ok() {
            assert_eq!(*probe.bytes.lock().unwrap(), expected);
            assert_eq!(
                *probe.progress.lock().unwrap(),
                [0, 1048576, 2097152, 2097169]
            );
        }
    }
    assert_eq!(fs::read(scratch).unwrap(), b"unchanged");
}
#[tokio::test]
async fn streaming_requires_complete_success_before_finish() {
    let tmp = tempfile::tempdir().unwrap();
    let scratch = tmp.path().join("unused");
    for (status, size) in [
        (200, -1),
        (200, 2),
        (200, 4),
        (200, 0),
        (307, 3),
        (401, 3),
        (403, 3),
        (500, 3),
    ] {
        let reader = fixture(move |_| {
            Ok(Reply {
                signed_by: None,
                etag: None,
                status,
                size,
                body: if size == 0 { vec![] } else { vec![1, 2, 3] },
            })
        });
        let probe = StreamProbe::default();
        assert!(reader
            .download_stream_observed(&RemoteKey::new("pack"), &scratch, &probe, None)
            .await
            .is_err());
        assert!(!probe.finished.load(Ordering::Acquire));
        if status != 200 {
            assert!(probe.bytes.lock().unwrap().is_empty());
        }
    }
    assert!(!scratch.exists());
}

fn repository(objects: BTreeMap<String, Vec<u8>>) -> Reader {
    fixture(move |read| serve(&objects, read))
}
fn serve(objects: &BTreeMap<String, Vec<u8>>, read: &Read) -> Result<Reply> {
    match read {
        Read::List(prefix, None) => {
            let keys = objects
                .iter()
                .filter(|(k, _)| k.starts_with(prefix))
                .map(|(k, v)| (k.as_str(), v.len()))
                .collect::<Vec<_>>();
            reply(200, page(prefix, &keys, None).as_bytes())
        }
        Read::List(..) => panic!(),
        Read::Get(k) | Read::Head(k) => match objects.get(k) {
            Some(bytes) if matches!(read, Read::Head(_)) => Ok(Reply {
                signed_by: None,
                etag: None,
                status: 200,
                size: bytes.len() as i64,
                body: vec![],
            }),
            Some(bytes) => reply(200, bytes),
            None => reply(404, b"<Error><Code>NoSuchKey</Code></Error>"),
        },
    }
}

#[tokio::test]
async fn revocation_at_stream_completion_is_reader_local() {
    let tmp = tempfile::tempdir().unwrap();
    let first = fixture(|_| reply(200, b"pack"));
    let second = fixture(|_| reply(200, b"other"));
    let probe = StreamProbe {
        revoke_on_progress: Some(first.client.clone()),
        ..Default::default()
    };
    let key = RemoteKey::new("pack");
    assert!(first
        .download_stream_observed(&key, tmp.path(), &probe, Some(&probe))
        .await
        .is_err());
    assert!(!probe.finished.load(Ordering::Acquire));
    assert!(first.read_small(&key, 10).await.is_err());
    assert_eq!(second.read_small(&key, 10).await.unwrap(), b"other");
    assert!(tmp.path().read_dir().unwrap().next().is_none());
}

