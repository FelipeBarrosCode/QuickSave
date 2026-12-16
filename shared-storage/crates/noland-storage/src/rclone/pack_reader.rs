// SPDX-License-Identifier: GPL-3.0-only
//! Source: No Land cc405b1b8cb5b40e6bc18337f446015ba2d02624,
//! state-agent/crates/noland-storage/src/rclone/pack_reader.rs.
//! One rclone backend and connection pool shared by a restore's pack workers.
//! Native adaptations: pinned rclone executable, credential-attempt lifetime,
//! and relative socket names for macOS's short sockaddr_un path limit.

use std::fs::Metadata;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::process::Command;
use tokio::sync::OnceCell;

use super::ReapedChild;
use crate::native_credentials::{NativeConfigHandoff, NativeCredentialAttempt};
use crate::RemoteKey;

pub(super) struct PackReader {
    config: PathBuf,
    current: Mutex<Option<PackGeneration>>,
    handoff: Option<Arc<NativeConfigHandoff>>,
    upload: bool,
}

struct PackGeneration {
    config_identity: (u64, u64, i64, i64),
    server: Arc<PackServer>,
}

fn config_identity(metadata: &Metadata) -> (u64, u64, i64, i64) {
    (
        metadata.dev(),
        metadata.ino(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

// Field order reaps the process before checking refreshed credentials.
struct PackProcess {
    child: ReapedChild,
    _attempt: Option<NativeCredentialAttempt>,
}

pub(super) struct PackServer {
    socket: PathBuf,
    server: OnceCell<Option<Mutex<PackProcess>>>,
    handoff: Option<Arc<NativeConfigHandoff>>,
    password: Option<uuid::Uuid>,
}

impl PackReader {
    pub(super) fn in_private_session(
        config: &Path,
        handoff: Option<Arc<NativeConfigHandoff>>,
    ) -> Option<Self> {
        // A temporary R2 grant is admitted at each process boundary. Neither
        // restore nor inventory may serve later requests from an old backend.
        if handoff.as_ref().is_some_and(|guard| guard.renewable_r2()) {
            return None;
        }
        let directory = config.parent()?;
        let info = directory.symlink_metadata().ok()?;
        if !directory.is_absolute() || !info.is_dir() || info.permissions().mode() & 0o077 != 0 {
            return None;
        }
        Some(Self {
            config: config.to_owned(),
            current: Mutex::new(None),
            handoff,
            upload: false,
        })
    }

    pub(super) fn for_upload(
        config: &Path,
        handoff: Option<Arc<NativeConfigHandoff>>,
    ) -> Option<Self> {
        let mut pool = Self::in_private_session(config, handoff)?;
        pool.upload = true;
        Some(pool)
    }

    pub(super) async fn inventory_server(
        &self,
        args: &[String],
        invocations: &AtomicU64,
    ) -> Option<Arc<PackServer>> {
        let server = self.server_for_config()?;
        server.password?;
        server.ready(args, "", invocations).await?;
        Some(server)
    }

    fn server_for_config(&self) -> Option<Arc<PackServer>> {
        let mut current = self.current.lock().ok()?;
        let metadata = self.config.symlink_metadata().ok()?;
        if !metadata.is_file() {
            return None;
        }
        // Config renewal rotates the pool; in-flight streams retain their lease.
        let config_identity = config_identity(&metadata);
        if let Some(generation) = current.as_ref() {
            if generation.config_identity == config_identity {
                return Some(Arc::clone(&generation.server));
            }
        }
        let server = Arc::new(PackServer {
            socket: self
                .config
                .parent()?
                .join(format!("p-{}.sock", uuid::Uuid::new_v4().simple())),
            server: OnceCell::new(),
            handoff: self.handoff.clone(),
            password: self.upload.then(uuid::Uuid::new_v4),
        });
        *current = Some(PackGeneration {
            config_identity,
            server: Arc::clone(&server),
        });
        Some(server)
    }

    pub(super) async fn stream_command(
        &self,
        extra_args: &[String],
        packs_remote: &str,
        key: &RemoteKey,
        invocations: &AtomicU64,
    ) -> Option<(Command, Arc<PackServer>)> {
        let server = self.server_for_config()?;
        let command = server
            .stream_command(extra_args, packs_remote, key, invocations)
            .await?;
        Some((command, server))
    }

    #[cfg(test)]
    pub(super) fn running_fixture(socket: PathBuf) -> Self {
        Self::running_with_attempt(socket, None)
    }

    #[cfg(test)]
    pub(super) fn running_with_attempt(
        socket: PathBuf,
        attempt: Option<NativeCredentialAttempt>,
    ) -> Self {
        let config = socket.with_extension("conf");
        std::fs::write(&config, "").unwrap();
        let metadata = config.symlink_metadata().unwrap();
        let mut child = Command::new("sleep");
        child.arg("30").kill_on_drop(true);
        let server = OnceCell::new();
        assert!(server
            .set(Some(Mutex::new(PackProcess {
                child: ReapedChild(
                    child.spawn().unwrap(),
                    attempt.as_ref().map(|a| a.config_handoff())
                ),
                _attempt: attempt,
            })))
            .is_ok());
        Self {
            config,
            current: Mutex::new(Some(PackGeneration {
                config_identity: config_identity(&metadata),
                server: Arc::new(PackServer {
                    socket,
                    server,
                    handoff: None,
                    password: None,
                }),
            })),
            handoff: None,
            upload: false,
        }
    }
}

impl PackServer {
    pub(super) fn inventory_socket(&self) -> Option<(&Path, uuid::Uuid)> {
        Some((&self.socket, self.password?))
    }

    async fn stream_command(
        &self,
        extra_args: &[String],
        packs_remote: &str,
        key: &RemoteKey,
        invocations: &AtomicU64,
    ) -> Option<Command> {
        let mut command = pack_request(&self.socket, key)?;
        self.ready(extra_args, packs_remote, invocations).await?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        Some(command)
    }

    async fn ready(
        &self,
        extra_args: &[String],
        packs_remote: &str,
        invocations: &AtomicU64,
    ) -> Option<()> {
        let server = self
            .server
            .get_or_init(|| async {
                self.start(extra_args, packs_remote, invocations)
                    .await
                    .map(Mutex::new)
            })
            .await
            .as_ref()?;
        if server.lock().ok()?.child.try_wait().ok()?.is_some() {
            return None;
        }
        Some(())
    }

    async fn start(
        &self,
        extra_args: &[String],
        packs_remote: &str,
        invocations: &AtomicU64,
    ) -> Option<PackProcess> {
        let attempt = match &self.handoff {
            Some(handoff) => Some(handoff.attempt().await.ok()?),
            None => None,
        };
        let address = format!("unix://{}", self.socket.file_name()?.to_str()?);
        let mut command = crate::native_runtime::command().ok()?;
        command.args(extra_args);
        if let Some(password) = self.password {
            // The socket lives beside the private config. Never expose a TCP
            // listener or put the per-generation credential on the command line.
            command
                .env("RCLONE_RC_USER", "quicksave")
                .env("RCLONE_RC_PASS", password.simple().to_string())
                .args([
                    "rcd",
                    "--rc-addr",
                    &address,
                    "--rc-no-auth=false",
                    "--retries",
                    "1",
                    "--low-level-retries",
                    "1",
                ]);
        } else {
            command
                .args(["serve", "http", packs_remote, "--addr", &address])
                .args([
                    "--rc=false",
                    "--read-only",
                    "--disable-dir-list",
                    "--disable-zip",
                    "--poll-interval",
                    "0",
                    "--vfs-cache-mode",
                    "off",
                    "--vfs-read-chunk-size",
                    "0",
                    "--vfs-handle-caching",
                    "0s",
                    "--server-write-timeout",
                    "0s",
                ]);
        }
        let mut process = PackProcess {
            child: ReapedChild(
                command
                    .current_dir(self.socket.parent()?)
                    .env_remove("LISTEN_FDS")
                    .env_remove("LISTEN_PID")
                    .env_remove("LISTEN_FDNAMES")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .kill_on_drop(true)
                    .spawn()
                    .ok()?,
                self.handoff.clone(),
            ),
            _attempt: attempt,
        };
        invocations.fetch_add(1, Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if process.child.try_wait().ok()?.is_some() {
                    return None;
                }
                if self
                    .socket
                    .symlink_metadata()
                    .is_ok_and(|info| info.file_type().is_socket())
                {
                    return Some(process);
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .ok()?
    }
}

impl Drop for PackServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
    }
}

fn pack_request(socket: &Path, key: &RemoteKey) -> Option<Command> {
    let (shard, file) = key.as_str().strip_prefix("packs/")?.split_once('/')?;
    let id = file.strip_suffix(".pack")?;
    if shard.len() != 2
        || !shard.bytes().all(|byte| byte.is_ascii_alphanumeric())
        || id.is_empty()
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
    {
        return None;
    }
    let mut command = Command::new("/usr/bin/curl");
    command.args([
        "--disable",
        "--silent",
        "--show-error",
        "--fail",
        "--globoff",
        "--noproxy",
        "*",
        "--proto",
        "=http",
        "--connect-timeout",
        "5",
        "--location",
        "--max-redirs",
        "0",
        "--unix-socket",
    ]);
    command
        .current_dir(socket.parent()?)
        .arg(socket.file_name()?)
        .arg(format!("http://localhost/{shard}/{file}"));
    Some(command)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn atomic_config_replacement_rotates_the_pool_without_invalidating_existing_leases() {
        let directory = super::super::StagingTree::new("pack-reader").unwrap();
        std::fs::set_permissions(&directory.root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = directory.root.join("rclone.conf");
        std::fs::write(&config, "original").unwrap();
        let reader = PackReader::in_private_session(&config, None).unwrap();
        let first = reader.server_for_config().unwrap();
        assert!(Arc::ptr_eq(&first, &reader.server_for_config().unwrap()));
        let replacement = directory.root.join("renewed.conf");
        std::fs::write(&replacement, "renewed").unwrap();
        std::fs::rename(replacement, config).unwrap();
        let renewed = reader.server_for_config().unwrap();
        assert_ne!(first.socket, renewed.socket);
        assert_eq!(Arc::strong_count(&first), 1);
        assert!(Arc::ptr_eq(&renewed, &reader.server_for_config().unwrap()));
    }

    #[test]
    fn a_pack_request_is_bound_to_the_private_socket_and_cannot_redirect() {
        let socket = Path::new("/run/noland/private/packs.sock");
        let command = pack_request(socket, &RemoteKey::new("packs/ab/ab01-23.pack")).unwrap();
        let args = command.as_std().get_args().collect::<Vec<_>>();
        assert_eq!(args.first().copied(), Some(OsStr::new("--disable")));
        assert_eq!(command.as_std().get_current_dir(), socket.parent());
        assert!(args
            .windows(2)
            .any(|pair| pair == [OsStr::new("--unix-socket"), OsStr::new("packs.sock")]));
        assert!(args
            .windows(2)
            .any(|pair| pair == [OsStr::new("--max-redirs"), OsStr::new("0")]));
        assert_eq!(
            args.last().copied(),
            Some(OsStr::new("http://localhost/ab/ab01-23.pack"))
        );
        for key in [
            "packs/ab/a%2f.pack",
            "packs/ab/nested/x.pack",
            "catalog/LATEST",
            "packs/../a.pack",
        ] {
            assert!(pack_request(socket, &RemoteKey::new(key)).is_none());
        }
    }
}
